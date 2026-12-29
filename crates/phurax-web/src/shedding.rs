//! Load shedding (`[http.load_shedding]`): a limit on concurrent requests.
//! Requests over the limit wait a moment (`queue_ms`) for a free slot and
//! then get `503` with `Retry-After`, so an overloaded service answers fast
//! instead of queueing until every request times out.
//!
//! ```toml
//! [http.load_shedding]
//! mode = "adaptive"        # "off" (default), "fixed" or "adaptive"
//! max_in_flight = 100      # fixed: the limit; adaptive: where it starts
//! queue_ms = 50            # how long a request may wait for a slot
//! min_limit = 10           # adaptive: bounds of the limit
//! max_limit = 1000
//! exempt = ["/internal/"]  # routes never shed (health, metrics, Dev UI never are)
//! ```
//!
//! `adaptive` follows the gradient algorithm of Netflix's concurrency-limits
//! (Gradient2): it compares the recent latency with a long-term baseline,
//! raises the limit while latency stays stable and lowers it when latency
//! grows. Time a request spends waiting for its client's body bytes does
//! not count: clients that send slowly must not shrink everyone's limit.
//! Nor does such a request hold its slot while it waits: it gives it back
//! and takes it again when bytes arrive, so slow clients cannot take every
//! slot. Taking it again respects the limit: the bytes wait for a free slot.

use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use phurax_core::error::Problem;
use phurax_core::{Error, Result};
use phurax_http::extract::Request;
use phurax_http::http::{HeaderValue, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::sync::Notify;

/// Paths that are never shed: the platform's probes, the metrics that show
/// the overload, the Dev UI.
const ALWAYS_EXEMPT: [&str; 3] = ["/q/health", "/q/metrics", "/q/dev"];

/// Whether the prefix `p` covers `path`, whole segments: `/q/health` covers
/// `/q/health/ready`, not `/q/healthy`; a prefix ending in `/` covers what
/// starts with it.
fn covers(p: &str, path: &str) -> bool {
    p.ends_with('/') && path.starts_with(p)
        || path
            .strip_prefix(p)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// How often a warning says that requests are being shed.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// Longest `queue_ms` accepted: a long queue is what load shedding avoids.
const MAX_QUEUE_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    #[default]
    Off,
    Fixed,
    Adaptive,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct LoadSheddingConfig {
    mode: Mode,
    max_in_flight: usize,
    queue_ms: u64,
    min_limit: usize,
    max_limit: usize,
    exempt: Vec<String>,
}

impl Default for LoadSheddingConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            max_in_flight: 100,
            queue_ms: 50,
            min_limit: 10,
            max_limit: 1000,
            exempt: Vec::new(),
        }
    }
}

impl LoadSheddingConfig {
    fn check(&self) -> Result<()> {
        if self.max_in_flight == 0 {
            return Err(Error::config(
                "http.load_shedding.max_in_flight must be at least 1 (or set mode = \"off\")",
            ));
        }
        if self.queue_ms > MAX_QUEUE_MS {
            return Err(Error::config(format!(
                "http.load_shedding.queue_ms = {}: at most {MAX_QUEUE_MS}; a long queue is what \
                 load shedding avoids (50 is a good start)",
                self.queue_ms
            )));
        }
        if self.mode == Mode::Adaptive {
            if self.min_limit == 0 || self.min_limit > self.max_limit {
                return Err(Error::config(
                    "http.load_shedding: set min_limit to at least 1 and at most max_limit",
                ));
            }
            if !(self.min_limit..=self.max_limit).contains(&self.max_in_flight) {
                return Err(Error::config(format!(
                    "http.load_shedding.max_in_flight = {} is where the adaptive limit starts: set \
                     it between min_limit ({}) and max_limit ({})",
                    self.max_in_flight, self.min_limit, self.max_limit
                )));
            }
        }
        for p in &self.exempt {
            if !p.starts_with('/') {
                return Err(Error::config(format!(
                    "http.load_shedding.exempt: `{p}` is not a path prefix (it must start with `/`)"
                )));
            }
        }
        Ok(())
    }
}

/// The adaptive limit: Gradient2 from Netflix's concurrency-limits, without
/// clocks or randomness (latencies come in as samples).
#[derive(Debug)]
pub(crate) struct Gradient {
    limit: f64,
    min: f64,
    max: f64,
    /// Long-term baseline latency in seconds (exponential moving average).
    long_rtt: Option<f64>,
    window_sum: f64,
    window_len: u32,
    window_in_flight: usize,
}

/// Samples per window: the limit is updated once per window.
const WINDOW: u32 = 10;
/// Weight of a window in the long-term baseline (about 20 windows).
const LONG_WEIGHT: f64 = 0.05;
/// Latency may grow this much over the baseline before the limit drops.
const TOLERANCE: f64 = 1.5;
/// Weight of a new limit against the current one.
const SMOOTHING: f64 = 0.2;

impl Gradient {
    pub(crate) fn new(initial: usize, min: usize, max: usize) -> Self {
        Self {
            limit: initial as f64,
            min: min as f64,
            max: max as f64,
            long_rtt: None,
            window_sum: 0.0,
            window_len: 0,
            window_in_flight: 0,
        }
    }

    /// The current limit.
    pub(crate) fn limit(&self) -> usize {
        self.limit as usize
    }

    /// Records a completed request: its latency and how many requests were
    /// in flight when it started. Returns the new limit once a window closes.
    pub(crate) fn sample(&mut self, rtt: Duration, in_flight: usize) -> Option<usize> {
        self.window_sum += rtt.as_secs_f64();
        self.window_len += 1;
        self.window_in_flight = self.window_in_flight.max(in_flight);
        if self.window_len < WINDOW {
            return None;
        }
        let short = (self.window_sum / f64::from(self.window_len)).max(1e-6);
        let in_flight = self.window_in_flight;
        self.window_sum = 0.0;
        self.window_len = 0;
        self.window_in_flight = 0;

        let mut long = match self.long_rtt {
            None => short,
            Some(l) => l * (1.0 - LONG_WEIGHT) + short * LONG_WEIGHT,
        };
        // After an overload, latency falls well below the baseline: let the
        // baseline follow faster so the limit can grow again.
        if long / short > 2.0 {
            long *= 0.95;
        }
        self.long_rtt = Some(long);

        // The application did not use the limit: no evidence to change it.
        if (in_flight as f64) < self.limit / 2.0 {
            return Some(self.limit());
        }
        let gradient = (TOLERANCE * long / short).clamp(0.5, 1.0);
        let target = self.limit * gradient + self.limit.sqrt();
        self.limit =
            (self.limit * (1.0 - SMOOTHING) + target * SMOOTHING).clamp(self.min, self.max);
        Some(self.limit())
    }
}

/// The load-shedding layer's state.
pub(crate) struct Shedder {
    in_flight: AtomicUsize,
    waiting: AtomicUsize,
    limit: AtomicUsize,
    adaptive: Option<Mutex<Gradient>>,
    queue: Duration,
    /// `exempt` of the configuration.
    exempt: Vec<String>,
    freed: Notify,
    warned: Mutex<Option<Instant>>,
    shed_since_warning: AtomicU64,
}

impl Shedder {
    /// The layer's state for `[http.load_shedding]`, `None` when it is off.
    pub(crate) fn from_config(cfg: &LoadSheddingConfig) -> Result<Option<Self>> {
        if cfg.mode == Mode::Off {
            return Ok(None);
        }
        cfg.check()?;
        let adaptive = (cfg.mode == Mode::Adaptive).then(|| {
            Mutex::new(Gradient::new(
                cfg.max_in_flight,
                cfg.min_limit,
                cfg.max_limit,
            ))
        });
        metrics::gauge!("http_server_concurrency_limit").set(cfg.max_in_flight as f64);
        Ok(Some(Self {
            in_flight: AtomicUsize::new(0),
            waiting: AtomicUsize::new(0),
            limit: AtomicUsize::new(cfg.max_in_flight),
            adaptive,
            queue: Duration::from_millis(cfg.queue_ms),
            exempt: cfg.exempt.clone(),
            freed: Notify::new(),
            warned: Mutex::new(None),
            shed_since_warning: AtomicU64::new(0),
        }))
    }

    /// Whether a request is never shed, by the route it matched (its
    /// template), not the raw path: a path that names an exempt prefix but
    /// reaches an application route with a parameter or a catch-all, or the
    /// fallback, is shed like any other. The framework's own routes count
    /// only with a fixed template; the `exempt` prefixes of the configuration
    /// match any template that starts with them.
    fn is_exempt(&self, req: &Request) -> bool {
        if crate::hardening::fixed_route(req)
            .is_some_and(|t| ALWAYS_EXEMPT.iter().any(|p| covers(p, t)))
        {
            return true;
        }
        req.extensions()
            .get::<phurax_http::extract::MatchedPath>()
            .is_some_and(|t| self.exempt.iter().any(|p| covers(p, t.as_str())))
    }

    /// Takes a slot if one is free; returns the requests in flight with it.
    fn try_acquire(&self) -> Option<usize> {
        let limit = self.limit.load(Ordering::Acquire);
        let mut n = self.in_flight.load(Ordering::Acquire);
        loop {
            if n >= limit {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                n,
                n + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
        metrics::gauge!("http_server_requests_in_flight").set((n + 1) as f64);
        Some(n + 1)
    }

    /// Takes a slot, waiting up to `queue_ms` for one. At most as many
    /// requests wait as the limit allows in flight.
    async fn acquire(&self) -> Option<usize> {
        if let Some(n) = self.try_acquire() {
            return Some(n);
        }
        if self.queue.is_zero() {
            return None;
        }
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.limit.load(Ordering::Acquire) {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let _waiting = Waiting(&self.waiting);
        let deadline = tokio::time::Instant::now() + self.queue;
        loop {
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(n) = self.try_acquire() {
                return Some(n);
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                return self.try_acquire();
            }
        }
    }

    fn release(&self) {
        let n = self.in_flight.fetch_sub(1, Ordering::AcqRel) - 1;
        metrics::gauge!("http_server_requests_in_flight").set(n as f64);
        self.freed.notify_one();
    }

    fn record(&self, rtt: Duration, in_flight: usize) {
        let Some(gradient) = &self.adaptive else {
            return;
        };
        let changed = gradient
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sample(rtt, in_flight);
        if let Some(limit) = changed
            && self.limit.swap(limit, Ordering::AcqRel) != limit
        {
            metrics::gauge!("http_server_concurrency_limit").set(limit as f64);
            // A higher limit may admit a waiting request.
            self.freed.notify_one();
        }
    }

    fn shed(&self) -> Response {
        metrics::counter!("http_server_requests_shed_total").increment(1);
        self.shed_since_warning.fetch_add(1, Ordering::AcqRel);
        let now = Instant::now();
        let warn = {
            let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
            let due = warned.is_none_or(|t| now.duration_since(t) >= WARN_EVERY);
            if due {
                *warned = Some(now);
            }
            due
        };
        if warn {
            tracing::warn!(
                limit = self.limit.load(Ordering::Acquire),
                in_flight = self.in_flight.load(Ordering::Acquire),
                shed = self.shed_since_warning.swap(0, Ordering::AcqRel),
                "overloaded: refusing requests with 503 (http.load_shedding); \
                 next report in a minute at the earliest"
            );
        }
        let mut res = Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("the service is overloaded: try again shortly".into()),
        )
        .into_response();
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        res
    }

    /// The middleware: admits the request, waits for a slot or sheds it.
    pub(crate) async fn handle(self: Arc<Self>, req: Request, next: Next) -> Response {
        if self.is_exempt(&req) {
            return next.run(req).await;
        }
        let Some(in_flight) = self.acquire().await else {
            return self.shed();
        };
        // Released also when the client goes away and the request is dropped.
        let slot = Arc::new(Slot {
            shedder: self.clone(),
            state: AtomicU8::new(HELD),
        });
        let _done = Done(slot.clone());
        let started = Instant::now();
        let waited = Arc::new(AtomicU64::new(0));
        let req = req.map(|body| {
            phurax_http::body::Body::new(ClientPaced {
                inner: body,
                waited: waited.clone(),
                pending_since: None,
                slot: slot.clone(),
                held: None,
                retaking: None,
            })
        });
        let res = next.run(req).await;
        let client = Duration::from_nanos(waited.load(Ordering::Acquire));
        self.record(started.elapsed().saturating_sub(client), in_flight);
        res
    }
}

type Polled =
    Option<std::result::Result<http_body::Frame<phurax_http::body::Bytes>, phurax_http::Error>>;

/// A request body that adds up how long reading it waited for the client,
/// and gives the request's slot back while it does. What arrives while the
/// slot is given back is handed on once the request has a slot again.
struct ClientPaced {
    inner: phurax_http::body::Body,
    waited: Arc<AtomicU64>,
    pending_since: Option<Instant>,
    slot: Arc<Slot>,
    /// A frame that arrived while no slot was free.
    held: Option<Polled>,
    /// Waits for a free slot for `held`.
    retaking: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

impl http_body::Body for ClientPaced {
    type Data = phurax_http::body::Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>>
    {
        use std::task::Poll;
        let res = if let Some(retaking) = self.retaking.as_mut() {
            if retaking.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.retaking = None;
            self.held.take().unwrap_or(None)
        } else {
            match std::pin::Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => {
                    self.pending_since.get_or_insert_with(Instant::now);
                    self.slot.pause();
                    return Poll::Pending;
                }
                Poll::Ready(res) => {
                    if !self.slot.try_resume() {
                        // No free slot: the frame waits until one is.
                        self.held = Some(res);
                        let mut retaking = Box::pin(self.slot.clone().resume());
                        if retaking.as_mut().poll(cx).is_pending() {
                            self.retaking = Some(retaking);
                            return Poll::Pending;
                        }
                        self.held.take().unwrap_or(None)
                    } else {
                        res
                    }
                }
            }
        };
        if let Some(since) = self.pending_since.take() {
            let ns = u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.waited.fetch_add(ns, Ordering::AcqRel);
        }
        Poll::Ready(res)
    }

    fn is_end_stream(&self) -> bool {
        self.held.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// A request's slot: held, given back while the request waits for its
/// client's body, or done (the handler has answered, or the request was
/// dropped: a body read later, by a task the handler started, takes no
/// slot).
struct Slot {
    shedder: Arc<Shedder>,
    state: AtomicU8,
}

const HELD: u8 = 0;
const PAUSED: u8 = 1;
const DONE: u8 = 2;

impl Slot {
    fn pause(&self) {
        if self
            .state
            .compare_exchange(HELD, PAUSED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.shedder.release();
        }
    }

    /// Takes the slot again if it was given back and one is free (within
    /// the limit, without waiting: the request was admitted already).
    /// `false` when the request has to wait for a slot.
    fn try_resume(&self) -> bool {
        if self.state.load(Ordering::Acquire) != PAUSED {
            return true;
        }
        if self.shedder.try_acquire().is_none() {
            return false;
        }
        if self
            .state
            .compare_exchange(PAUSED, HELD, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Done meanwhile: the request no longer needs it.
            self.shedder.release();
        }
        true
    }

    /// Waits until [`Slot::try_resume`] succeeds. Not bounded here: the
    /// request timeout bounds the request.
    async fn resume(self: Arc<Self>) {
        loop {
            let freed = self.shedder.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if self.try_resume() {
                return;
            }
            freed.await;
        }
    }

    fn finish(&self) {
        if self.state.swap(DONE, Ordering::AcqRel) == HELD {
            self.shedder.release();
        }
    }
}

/// Ends the slot when the middleware returns or its future is dropped.
struct Done(Arc<Slot>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.finish();
    }
}

struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Feeds `windows` windows of samples at a latency and in-flight count;
    /// returns the limit afterwards.
    fn run(g: &mut Gradient, windows: u32, rtt: Duration, in_flight: usize) -> usize {
        for _ in 0..windows * WINDOW {
            g.sample(rtt, in_flight);
        }
        g.limit()
    }

    #[test]
    fn grows_while_latency_is_stable_and_the_limit_is_used() {
        let mut g = Gradient::new(20, 10, 200);
        let mut last = g.limit();
        for _ in 0..20 {
            let l = g.limit();
            let now = run(&mut g, 1, ms(20), l);
            assert!(now >= last, "{now} < {last}");
            last = now;
        }
        assert!(last > 30, "{last}");
        // Bounded by max_limit.
        for _ in 0..2000 {
            let l = g.limit();
            run(&mut g, 1, ms(20), l);
        }
        assert_eq!(g.limit(), 200);
    }

    #[test]
    fn drops_when_latency_grows_and_stays_bounded() {
        let mut g = Gradient::new(100, 10, 1000);
        run(&mut g, 30, ms(20), 100);
        let before = g.limit();
        // Latency triples under load: the limit falls.
        let after = run(&mut g, 5, ms(60), before);
        assert!(after < before, "{after} >= {before}");
        // A sustained overload cannot push it below min_limit.
        let mut rtt = 0.06;
        for _ in 0..40 {
            rtt *= 1.5;
            let l = g.limit();
            run(&mut g, 1, Duration::from_secs_f64(rtt), l);
        }
        assert_eq!(g.limit(), 10);
    }

    #[test]
    fn unused_limit_does_not_grow() {
        let mut g = Gradient::new(100, 10, 1000);
        assert_eq!(run(&mut g, 50, ms(20), 5), 100);
        // Slow but idle: no evidence of overload either.
        assert_eq!(run(&mut g, 50, ms(500), 5), 100);
    }

    #[test]
    fn recovers_after_an_overload() {
        let mut g = Gradient::new(100, 10, 1000);
        run(&mut g, 20, ms(20), 100);
        for _ in 0..30 {
            let l = g.limit();
            run(&mut g, 1, ms(200), l);
        }
        let low = g.limit();
        for _ in 0..200 {
            let l = g.limit();
            run(&mut g, 1, ms(20), l);
        }
        assert!(g.limit() > low * 2, "{} <= 2 * {low}", g.limit());
    }

    #[test]
    fn same_samples_same_limit() {
        let series = |g: &mut Gradient| {
            (0..500u64)
                .map(|i| {
                    let l = g.limit();
                    g.sample(ms(10 + (i * 7) % 40), l);
                    g.limit()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            series(&mut Gradient::new(50, 5, 500)),
            series(&mut Gradient::new(50, 5, 500))
        );
    }

    fn shedder(toml: &str) -> Result<Option<Shedder>> {
        let cfg: LoadSheddingConfig = phurax_core::Config::from_toml_str(
            &format!("[http.load_shedding]\n{toml}"),
            phurax_core::Profile::Test,
        )?
        .get_section("http.load_shedding")?;
        Shedder::from_config(&cfg)
    }

    #[tokio::test]
    async fn a_slow_client_body_does_not_count_as_latency() {
        let shedder = Arc::new(shedder("mode = \"adaptive\"").unwrap().unwrap());
        let layer = shedder.clone();
        let router = phurax_http::Router::new()
            .route(
                "/",
                phurax_http::routing::post(|body: phurax_http::body::Bytes| async move {
                    body.len().to_string()
                }),
            )
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    let shedder = layer.clone();
                    async move { shedder.handle(req, next).await }
                },
            ));
        // The client trickles its body: 3 pieces, 100 ms apart.
        let pieces = futures_util::StreamExt::then(futures_util::stream::iter(0..3), |_| async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, std::io::Error>(phurax_http::body::Bytes::from_static(b"marker"))
        });
        let req = Request::builder()
            .method("POST")
            .uri("/")
            .body(phurax_http::body::Body::from_stream(pieces))
            .unwrap();
        let started = Instant::now();
        let res = phurax_http::Router::oneshot(router, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(started.elapsed() >= ms(300));
        let g = shedder.adaptive.as_ref().unwrap().lock().unwrap();
        assert_eq!(g.window_len, 1);
        assert!(
            g.window_sum < 0.1,
            "the sample must leave out the client's pace: {}s",
            g.window_sum
        );
    }

    /// F-020: a client that sends its body slowly holds no slot while the
    /// handler waits for its bytes; other requests are served meanwhile,
    /// and the slot count is right afterwards.
    #[tokio::test]
    async fn a_slow_client_body_holds_no_slot() {
        let shedder = Arc::new(
            shedder("mode = \"fixed\"\nmax_in_flight = 1\nqueue_ms = 50")
                .unwrap()
                .unwrap(),
        );
        let layer = shedder.clone();
        let router = phurax_http::Router::new()
            .route(
                "/",
                phurax_http::routing::post(|body: phurax_http::body::Bytes| async move {
                    body.len().to_string()
                }),
            )
            .route("/fast", phurax_http::routing::get(|| async { "fast" }))
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    let shedder = layer.clone();
                    async move { shedder.handle(req, next).await }
                },
            ));
        // The slow client: one piece now, the next after 400 ms.
        let pieces =
            futures_util::StreamExt::then(futures_util::stream::iter(0..2), |i| async move {
                if i == 1 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                Ok::<_, std::io::Error>(phurax_http::body::Bytes::from_static(b"marker"))
            });
        let slow = Request::builder()
            .method("POST")
            .uri("/")
            .body(phurax_http::body::Body::from_stream(pieces))
            .unwrap();
        let slow = tokio::spawn(phurax_http::Router::oneshot(router.clone(), slow));
        tokio::time::sleep(ms(100)).await;
        for _ in 0..3 {
            let fast = Request::builder()
                .uri("/fast")
                .body(phurax_http::body::Body::empty())
                .unwrap();
            let res = phurax_http::Router::oneshot(router.clone(), fast)
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::OK,
                "shed while a slow body was read"
            );
        }
        let res = slow.await.unwrap().unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = phurax_http::body::to_bytes(res.into_body(), 64)
            .await
            .unwrap();
        assert_eq!(&body[..], b"12");
        assert_eq!(shedder.in_flight.load(Ordering::Acquire), 0);
    }

    /// Requests that gave their slot back while their clients stalled take
    /// it again only within the limit: when all their bodies arrive at
    /// once, their handlers run one after the other, not side by side.
    #[tokio::test]
    async fn slots_taken_again_stay_within_the_limit() {
        use std::sync::atomic::AtomicUsize;

        let shedder = Arc::new(
            shedder("mode = \"fixed\"\nmax_in_flight = 1\nqueue_ms = 50")
                .unwrap()
                .unwrap(),
        );
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let most_in_flight = Arc::new(AtomicUsize::new(0));
        let layer = shedder.clone();
        let (r, m, f, s) = (
            running.clone(),
            most.clone(),
            most_in_flight.clone(),
            shedder.clone(),
        );
        let router = phurax_http::Router::new()
            .route(
                "/",
                phurax_http::routing::post(move |body: phurax_http::body::Bytes| {
                    let (r, m, f, s) = (r.clone(), m.clone(), f.clone(), s.clone());
                    async move {
                        let now = r.fetch_add(1, Ordering::AcqRel) + 1;
                        m.fetch_max(now, Ordering::AcqRel);
                        f.fetch_max(s.in_flight.load(Ordering::Acquire), Ordering::AcqRel);
                        tokio::time::sleep(ms(50)).await;
                        r.fetch_sub(1, Ordering::AcqRel);
                        body.len().to_string()
                    }
                }),
            )
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    let shedder = layer.clone();
                    async move { shedder.handle(req, next).await }
                },
            ));
        let start = tokio::time::Instant::now();
        let mut calls = Vec::new();
        for _ in 0..4 {
            // One piece now, the rest at the same moment for every client.
            let pieces = futures_util::StreamExt::then(
                futures_util::stream::iter(0..2),
                move |i| async move {
                    if i == 1 {
                        tokio::time::sleep_until(start + ms(200)).await;
                    }
                    Ok::<_, std::io::Error>(phurax_http::body::Bytes::from_static(b"marker"))
                },
            );
            let req = Request::builder()
                .method("POST")
                .uri("/")
                .body(phurax_http::body::Body::from_stream(pieces))
                .unwrap();
            calls.push(tokio::spawn(phurax_http::Router::oneshot(
                router.clone(),
                req,
            )));
            tokio::time::sleep(ms(10)).await;
        }
        for call in calls {
            let res = call.await.unwrap().unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }
        assert_eq!(most.load(Ordering::Acquire), 1, "handlers ran side by side");
        assert_eq!(most_in_flight.load(Ordering::Acquire), 1);
        assert_eq!(shedder.in_flight.load(Ordering::Acquire), 0);
    }

    #[test]
    fn off_by_default() {
        assert!(shedder("").unwrap().is_none());
    }

    #[test]
    fn configuration_errors_name_the_key() {
        let err = |t: &str| match shedder(t) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected an error for {t}"),
        };
        // The allowed values, never the configured one (it may be a secret).
        let mode = err("mode = \"fast\"");
        assert!(
            mode.contains("adaptive") && !mode.contains("fast"),
            "{mode}"
        );
        assert!(err("mode = \"fixed\"\nmax_in_flight = 0").contains("max_in_flight"));
        assert!(err("mode = \"fixed\"\nqueue_ms = 60000").contains("queue_ms"));
        assert!(err("mode = \"adaptive\"\nmin_limit = 0").contains("min_limit"));
        assert!(err("mode = \"adaptive\"\nmax_in_flight = 5").contains("max_in_flight"));
        assert!(err("mode = \"fixed\"\nexempt = [\"q\"]").contains("exempt"));
        assert!(err("mode = \"fixed\"\nlimit = 3").contains("limit"));
    }

    /// Whether a request for `path` is exempt once routed by a router with
    /// the framework's routes and application routes a `/q/…` path can reach.
    async fn exempt_when_routed(s: Arc<Shedder>, path: &str) -> bool {
        let hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = hit.clone();
        let marker = || async { "marker" };
        let mut router = phurax_http::Router::new();
        for route in [
            "/q/health",
            "/q/health/ready",
            "/q/metrics",
            "/q/dev/security",
            "/internal",
            "/internal/{id}",
            "/static/{*file}",
            "/{a}/{b}/{c}",
            "/{a}/{b}",
        ] {
            router = router.route(route, phurax_http::routing::get(marker));
        }
        let router = router
            .fallback(marker)
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    seen.store(s.is_exempt(&req), Ordering::Release);
                    next.run(req)
                },
            ));
        let req = Request::builder()
            .uri(path)
            .body(phurax_http::body::Body::empty())
            .unwrap();
        phurax_http::Router::oneshot(router, req).await.unwrap();
        hit.load(Ordering::Acquire)
    }

    #[tokio::test]
    async fn exempt_prefixes_match_whole_segments_of_the_route() {
        let s = Arc::new(
            shedder("mode = \"fixed\"\nexempt = [\"/internal\", \"/static/\"]")
                .unwrap()
                .unwrap(),
        );
        for p in [
            "/q/health",
            "/q/health/ready",
            "/q/metrics",
            "/q/dev/security",
            "/internal",
            "/internal/x",
            "/static/app.js",
        ] {
            assert!(exempt_when_routed(s.clone(), p).await, "{p}");
        }
        // A look-alike prefix is no way around the limit, and neither is a
        // path below an exempt prefix that reaches an application route
        // with parameters or the fallback.
        for p in [
            "/q/healthy",
            "/q/metricsx",
            "/internals",
            "/static",
            "/api/q/health",
            "/q/health/marker",
            "/q/metrics/x",
            "/q/dev/x",
            "/q/health/x/y/z",
            "/internal/x/y",
        ] {
            assert!(!exempt_when_routed(s.clone(), p).await, "{p}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_a_slot_then_sheds() {
        let s = shedder("mode = \"fixed\"\nmax_in_flight = 1\nqueue_ms = 50")
            .unwrap()
            .unwrap();
        assert_eq!(s.acquire().await, Some(1));
        // Full: the second request waits for the queue time, then is shed.
        assert_eq!(s.acquire().await, None);
        // A slot freed while waiting is taken.
        let (got, ()) = tokio::join!(s.acquire(), async {
            tokio::time::sleep(ms(10)).await;
            s.release();
        });
        assert_eq!(got, Some(1));
        s.release();
        assert_eq!(s.in_flight.load(Ordering::Acquire), 0);
        assert_eq!(s.waiting.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_queue_is_bounded_by_the_limit() {
        let s = shedder("mode = \"fixed\"\nmax_in_flight = 1\nqueue_ms = 50")
            .unwrap()
            .unwrap();
        assert_eq!(s.acquire().await, Some(1));
        // One may wait (the limit is 1); a second waiter is shed at once.
        let (a, b) = tokio::join!(s.acquire(), async {
            tokio::task::yield_now().await;
            let t = tokio::time::Instant::now();
            let r = s.acquire().await;
            assert_eq!(t.elapsed(), Duration::ZERO);
            r
        });
        assert_eq!((a, b), (None, None));
    }
}

//! Observability: structured logging, health checks and Prometheus metrics.
//!
//! | Path                | Content                                   |
//! |---------------------|-------------------------------------------|
//! | `/q/health/live`    | liveness, always `UP` while serving       |
//! | `/q/health/ready`   | readiness, runs all registered checks     |
//! | `/q/metrics`        | Prometheus metrics                        |
//!
//! Configuration (`phurax.toml`):
//!
//! ```toml
//! [log]
//! level = "info"      # or RUST_LOG
//! format = "json"     # "pretty" (default in dev/test) or "json" (default in prod)
//!
//! [metrics]
//! enabled = true
//! # token = "…"     # prod: scrapers send `Authorization: Bearer <token>`
//! # allow_private_peers = true   # prod: serve direct requests from private addresses
//! # public = true   # prod: serve /q/metrics to everyone
//! ```
//!
//! In prod `/q/metrics` is not public: with `metrics.token` a request
//! needs it as a Bearer token; with `metrics.allow_private_peers = true`
//! direct requests from loopback or private addresses (a scraper in the
//! same cluster or network, no proxy in between: no forwarding header, not
//! HTTP/1.0, not a peer in `http.rate_limit.trusted_proxies`) get the
//! metrics. Without either (or `public = true`) everyone gets `404`, and
//! the start logs a warning naming these keys: behind a source-NAT hop
//! that adds no header, internet clients look like private peers.
//!
//! With the feature `otel`, spans are exported via OTLP (see [`otel`]).
//! Request spans carry method, route template and status – never the URL
//! with its query string, which may hold secrets.

#[cfg(feature = "otel")]
pub mod otel;

/// The `metrics` facade: `metrics::counter!("orders_placed_total").increment(1)`.
pub use metrics;
#[cfg(feature = "otel")]
mod otel_metrics;

mod span_fields;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use async_trait::async_trait;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use phurax_core::{Config, Container, Extension, HealthStatus, Profile, RequestId, Result};
use phurax_http::Router;
use phurax_http::body::{Body, Bytes, HttpBody};
use phurax_http::extract::{MatchedPath, Request};
use phurax_http::http::{HeaderValue, StatusCode};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync>;

/// The span of one HTTP request: method, route template, status.
fn request_span(req: &Request) -> tracing::Span {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str())
        .unwrap_or("unmatched");
    let method = method_label(req.method());
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(RequestId::as_str)
        .unwrap_or_default();
    let span = tracing::info_span!(
        "http.request",
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        http.request.method = %method,
        http.route = %route,
        request.id = %request_id,
        http.response.status_code = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
    );
    span
}

/// [`request_span`], continuing the caller's W3C trace (feature `otel`) when
/// `otel.trust_incoming_context` trusts the peer.
#[cfg(feature = "otel")]
fn traced_request_span(req: &Request, incoming: &otel::IncomingContext) -> tracing::Span {
    let span = request_span(req);
    let peer = req
        .extensions()
        .get::<phurax_http::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    otel::set_parent_from(&span, req.headers(), peer, incoming);
    span
}

/// Who may read `/q/metrics`. In prod the metrics (routes, upstream hosts,
/// counters of refusals and leaks) are not public by default: with
/// `metrics.token` a request needs `Authorization: Bearer <token>`; with
/// `metrics.allow_private_peers = true` a direct request from a loopback or
/// private address (a scraper in the same cluster or network; see
/// [`phurax_core::net::direct_peer`]: no header a proxy adds when it
/// forwards, not HTTP/1.0, not a peer in `http.rate_limit.trusted_proxies`)
/// gets them; `metrics.public = true` serves everyone. Without any of them
/// nobody does: a source-NAT hop (a cloud load balancer, a node port) makes
/// internet clients look like direct private peers. Others get `404`.
/// Dev and test serve everyone.
#[derive(Debug)]
enum MetricsAccess {
    Everyone,
    Token(String),
    /// With `http.rate_limit.trusted_proxies`.
    PrivateNetwork(Vec<phurax_core::IpNet>),
    /// Prod without `metrics.token`, `metrics.allow_private_peers` or
    /// `metrics.public`.
    Nobody,
}

impl MetricsAccess {
    fn from_config(config: &Config) -> Result<Self> {
        let token: Option<String> = config.get_opt("metrics.token")?;
        if let Some(t) = token {
            if t.len() < 16 {
                return Err(phurax_core::Error::config(
                    "metrics.token must be at least 16 characters",
                ));
            }
            return Ok(Self::Token(t));
        }
        if config.profile() != phurax_core::Profile::Prod
            || config.get_or("metrics.public", false)?
        {
            return Ok(Self::Everyone);
        }
        if config.get_or("metrics.allow_private_peers", false)? {
            return Ok(Self::PrivateNetwork(phurax_core::net::trusted_proxies(
                config,
            )?));
        }
        tracing::warn!(
            "/q/metrics answers 404 to everyone in prod: set metrics.token (scrapers send \
             `Authorization: Bearer <token>`), metrics.allow_private_peers = true (direct \
             requests from private addresses) or metrics.public = true"
        );
        Ok(Self::Nobody)
    }

    fn allows(&self, req: &Request) -> bool {
        match self {
            Self::Everyone => true,
            Self::Token(token) => req
                .headers()
                .get(phurax_http::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .is_some_and(|given| constant_time_eq(given.as_bytes(), token.as_bytes())),
            Self::PrivateNetwork(trusted) => {
                phurax_core::net::direct_peer(req, trusted).is_some_and(is_private)
            }
            Self::Nobody => false,
        }
    }
}

/// Loopback, RFC 1918, link-local, carrier-grade NAT (RFC 6598) and IPv6
/// unique local addresses.
fn is_private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xFE00) == 0xFC00
                || (v6.segments()[0] & 0xFFC0) == 0xFE80
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Takes the caller's `X-Request-Id` if it is a plain token, or makes one;
/// puts it into the request and the response.
/// The id, the span and the metrics of every request, in one layer.
struct Observe<F> {
    make_span: F,
    metrics: bool,
}

impl<F> phurax_http::middleware::Layer for Observe<F>
where
    F: Fn(&Request) -> tracing::Span + Send + Sync + 'static,
{
    fn call(&self, mut req: Request, next: Next) -> phurax_http::BoxFuture<Response> {
        use tracing::Instrument as _;
        let started = Instant::now();
        let id = req
            .headers()
            .get(RequestId::HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(RequestId::from_header)
            .unwrap_or_else(RequestId::random);
        req.extensions_mut().insert(id.clone());
        let span = (self.make_span)(&req);
        let labels = self.metrics.then(|| {
            let route = req.extensions().get::<MatchedPath>().cloned();
            (method_label(req.method()), route)
        });
        Box::pin(async move {
            let mut res = next.run(req).instrument(span.clone()).await;
            let latency = started.elapsed();
            if let Some((method, route)) = labels {
                count_request(method, route, res.status(), latency);
            }
            span.in_scope(|| record_response(&res, latency, &span));
            if let Ok(value) = HeaderValue::from_str(id.as_str()) {
                res.headers_mut().insert(RequestId::HEADER, value);
            }
            // Nothing runs while a complete body is sent; the span of
            // another body ends with it.
            if res.body().is_complete() {
                return res;
            }
            res.map(|inner| Body::new(SpannedBody { inner, span }))
        })
    }
}

/// A body whose stream runs in the request's span.
struct SpannedBody {
    inner: Body,
    span: tracing::Span,
}

impl HttpBody for SpannedBody {
    type Data = Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<http_body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let _in_span = this.span.enter();
        let frame = std::pin::Pin::new(&mut this.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Err(e))) = &frame {
            tracing::error!(error = %e, "response body failed");
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

fn record_response(res: &Response, latency: std::time::Duration, span: &tracing::Span) {
    let status = res.status();
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
        tracing::error!(
            status = status.as_u16(),
            latency_ms = latency.as_millis() as u64,
            "response failed"
        );
    }
    tracing::debug!(
        status = status.as_u16(),
        latency_ms = latency.as_millis() as u64,
        "request finished"
    );
}

/// The observability extension (enabled by default).
#[derive(Default)]
pub struct ObservabilityExtension;

static PROMETHEUS: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

/// How often histogram samples are drained into their distributions.
const UPKEEP_INTERVAL: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(10)
} else {
    std::time::Duration::from_secs(5)
};

/// Completed upkeep passes, for tests.
static UPKEEP_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A recorder installed as global leaves upkeep to the caller: without it
/// histogram samples pile up until a scrape renders them, and with
/// `/q/metrics` closed (the prod default) none ever does. Drains them
/// every [`UPKEEP_INTERVAL`] for the life of the process.
fn spawn_upkeep(handle: PrometheusHandle) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("phurax-metrics-upkeep".into())
        .spawn(move || {
            loop {
                std::thread::sleep(UPKEEP_INTERVAL);
                handle.run_upkeep();
                UPKEEP_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        })
        .map(drop)
}

fn prometheus() -> Option<PrometheusHandle> {
    PROMETHEUS
        .get_or_init(|| {
            let handle = PrometheusBuilder::new().install_recorder().ok()?;
            if let Err(e) = spawn_upkeep(handle.clone()) {
                // Rendering still drains; the scrape endpoint may be open.
                tracing::warn!(error = %e, "metrics upkeep thread did not start");
            }
            Some(handle)
        })
        .clone()
}

/// Installs the global metrics recorder once per process: Prometheus, and
/// with `otel` metric export also OpenTelemetry.
fn init_metrics(config: &Config) -> Result<()> {
    if PROMETHEUS.get().is_some() {
        return Ok(());
    }
    #[cfg(feature = "otel")]
    if let Some(provider) = otel_metrics::provider(config)? {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let fanout = otel_metrics::Fanout::new(recorder, &provider, otel_metrics::names(config)?);
        let installed = metrics::set_global_recorder(fanout).is_ok();
        if installed {
            spawn_upkeep(handle.clone()).map_err(phurax_core::Error::internal)?;
        }
        let _ = PROMETHEUS.set(installed.then_some(handle));
        return Ok(());
    }
    let _ = config;
    prometheus();
    Ok(())
}

/// Targets logged at `info` whatever the log level: the audit trail and
/// security events must not vanish with a quieter level.
const FORCED_TARGETS: [&str; 2] = ["phurax::audit", "phurax::security_events"];

/// The log filter: `RUST_LOG` when set and valid, else `log.level`. The
/// [`FORCED_TARGETS`] stay at `info` on top of either, unless `RUST_LOG`
/// names such a target itself (an explicit operator decision).
fn log_filter(env: Option<&str>, level: &str) -> EnvFilter {
    let Some((env, mut filter)) = env.and_then(|e| Some((e, EnvFilter::try_new(e).ok()?))) else {
        return EnvFilter::new(format!(
            "{level},phurax::audit=info,phurax::security_events=info,sqlx=warn"
        ));
    };
    // A directive is `target[span{field=value}]=level`, or a bare level.
    let named = |target: &str| {
        env.split(',').any(|d| {
            d.split(['[', '='])
                .next()
                .is_some_and(|t| t.trim() == target)
        })
    };
    for target in FORCED_TARGETS {
        if !named(target)
            && let Ok(directive) = format!("{target}=info").parse()
        {
            filter = filter.add_directive(directive);
        }
    }
    filter
}

/// Initialises the global tracing subscriber (only once per process).
pub fn init_logging(config: &Config) -> Result<()> {
    let level: String = config.get_or("log.level", "info".to_string())?;
    let default_format = if config.profile() == Profile::Prod {
        "json"
    } else {
        "pretty"
    };
    let format: String = config.get_or("log.format", default_format.to_string())?;
    let env = std::env::var(EnvFilter::DEFAULT_ENV).ok();
    let filter = || log_filter(env.as_deref(), &level);
    #[cfg(feature = "otel")]
    otel::validate(config)?;
    // One subscriber per process. A later start (several applications in
    // one test binary) must not create exporters it never attaches: their
    // batch processors would run on that start's runtime and outlive it.
    if tracing::dispatcher::has_been_set() {
        return Ok(());
    }
    let fmt = tracing_subscriber::fmt::layer();
    let fmt: BoxedLayer = if format == "json" {
        fmt.json()
            .flatten_event(true)
            .fmt_fields(span_fields::SpanFields)
            .with_filter(filter())
            .boxed()
    } else {
        fmt.compact().with_filter(filter()).boxed()
    };
    #[allow(unused_mut)]
    let mut layers = vec![fmt];
    // `phurax::audit` events also go to the audit trail, when one runs. Its
    // own filter keeps every other callsite as cheap as before.
    layers.push(AuditForward.with_filter(AuditOnly).boxed());
    #[cfg(feature = "otel")]
    if let Some(otel) = otel::layer::<Registry>(config)? {
        layers.push(otel.with_filter(filter()).boxed());
    }
    #[cfg(feature = "otel")]
    if let Some((logs, logs_level)) = otel::log_layer(config)? {
        let mut log_filter = match logs_level {
            Some(l) => EnvFilter::new(format!(
                "{l},phurax::audit=info,phurax::security_events=info"
            )),
            None => filter(),
        };
        for target in otel::LOG_EXCLUDED {
            log_filter = log_filter.add_directive(
                format!("{target}=off")
                    .parse()
                    .map_err(|e| phurax_core::Error::config(format!("log filter: {e}")))?,
            );
        }
        layers.push(logs.with_filter(log_filter).boxed());
    }
    // `try_init` fails if a subscriber already exists (e.g. in tests); that is fine.
    let _ = tracing_subscriber::registry().with(layers).try_init();
    Ok(())
}

/// Lets only `phurax::audit` events through, and has every layer's filter
/// evaluated again for each of them.
///
/// A library that only asks whether a log target is enabled
/// (`log::log_enabled!`) leaves the "disabled" answer of the per-layer
/// filters behind on its thread. An event whose callsite is always enabled
/// does not ask the filters again, takes that answer for its own and is
/// lost. `Interest::sometimes` makes it ask.
struct AuditOnly;

impl<S> tracing_subscriber::layer::Filter<S> for AuditOnly {
    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        _: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        meta.target() == "phurax::audit"
    }

    fn callsite_enabled(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if meta.target() == "phurax::audit" {
            tracing::subscriber::Interest::sometimes()
        } else {
            tracing::subscriber::Interest::never()
        }
    }
}

/// Hands `phurax::audit` events to [`phurax_core::audit::forward`].
struct AuditForward;

impl<S: tracing::Subscriber> Layer<S> for AuditForward {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        phurax_core::audit::note_event();
        if !phurax_core::audit::has_sink() {
            return;
        }
        let mut fields = Fields(serde_json::Map::new());
        event.record(&mut fields);
        phurax_core::audit::forward(event.metadata().level().as_str(), fields.0);
    }
}

struct Fields(serde_json::Map<String, serde_json::Value>);

impl tracing::field::Visit for Fields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().into(), format!("{value:?}").into());
    }
}

#[async_trait]
impl Extension for ObservabilityExtension {
    fn name(&self) -> &'static str {
        "observability"
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        init_logging(config)?;
        if config.get_or("metrics.enabled", true)? {
            init_metrics(config)?;
        }
        Ok(())
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        let ready_container = container.clone();
        let mut router = Router::new()
            .route(
                "/q/health/live",
                phurax_http::routing::get(|| async {
                    phurax_http::Json(serde_json::json!({ "status": "UP" }))
                }),
            )
            .route(
                "/q/health/ready",
                phurax_http::routing::get(move || readiness(ready_container.clone())),
            );
        let health_container = container.clone();
        router = router.route(
            "/q/health",
            phurax_http::routing::get(move || readiness(health_container.clone())),
        );
        if container.config().get_or("metrics.enabled", true)?
            && let Some(handle) = prometheus()
        {
            let access = Arc::new(MetricsAccess::from_config(container.config())?);
            router = router.route(
                "/q/metrics",
                phurax_http::routing::get(move |req: Request| {
                    let handle = handle.clone();
                    let access = access.clone();
                    async move {
                        if access.allows(&req) {
                            handle.render().into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }),
            );
        }
        Ok(Some(router))
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let metrics = container.config().get_or("metrics.enabled", true)? && prometheus().is_some();
        #[cfg(feature = "otel")]
        let make_span = {
            let incoming = Arc::new(otel::IncomingContext::load(container.config())?);
            move |req: &Request| traced_request_span(req, &incoming)
        };
        #[cfg(not(feature = "otel"))]
        let make_span = request_span as fn(&Request) -> tracing::Span;
        Ok(router.layer(Observe { make_span, metrics }))
    }

    async fn on_stop(&self) {
        #[cfg(feature = "otel")]
        otel::flush();
        #[cfg(feature = "otel")]
        otel_metrics::flush();
    }
}

/// Readiness for the public probes: the checks run at most about once a
/// second however many probes arrive (`Container::readiness` shares one
/// run and reuses it briefly), since the probes skip rate limiting and load
/// shedding.
async fn readiness(container: Arc<Container>) -> Response {
    // The error text of a failing check (driver messages with user names,
    // hosts, TLS details) is logged, never returned: the endpoint is public.
    let checks: Vec<HealthStatus> = container
        .readiness()
        .await
        .iter()
        .map(|c| HealthStatus {
            name: c.name.clone(),
            status: if c.error.is_none() { "UP" } else { "DOWN" },
            error: None,
        })
        .collect();
    let up = checks.iter().all(|c| c.status == "UP");
    let status = if up {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        phurax_http::Json(serde_json::json!({
            "status": if up { "UP" } else { "DOWN" },
            "checks": checks,
        })),
    )
        .into_response()
}

/// A bounded label for the HTTP method: clients can send any method token,
/// and every distinct label value would be a new series kept forever.
fn method_label(method: &phurax_http::http::Method) -> &'static str {
    use phurax_http::http::Method;
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        Method::TRACE => "TRACE",
        Method::CONNECT => "CONNECT",
        _ => "other",
    }
}

/// The metrics of one combination of labels.
type Series = (metrics::Counter, metrics::Histogram);
/// By method and status, then by route.
type AllSeries = HashMap<(&'static str, u16), HashMap<Arc<str>, Series>>;

thread_local! {
    /// The recorder's handles: looking them up
    /// there costs more than the update. Per thread, so requests do not wait
    /// for each other; as bounded as the metrics themselves.
    static SERIES: std::cell::RefCell<AllSeries> = std::cell::RefCell::default();
}

fn count_request(
    method: &'static str,
    route: Option<MatchedPath>,
    status: StatusCode,
    latency: std::time::Duration,
) {
    let route = route.as_ref().map_or("unmatched", MatchedPath::as_str);
    let count = |(counter, histogram): &Series| {
        counter.increment(1);
        histogram.record(latency.as_secs_f64());
    };
    SERIES.with_borrow_mut(|series| {
        let routes = series.entry((method, status.as_u16())).or_default();
        if let Some(series) = routes.get(route) {
            return count(series);
        }
        let labels = [
            ("method", method.to_string()),
            ("route", route.to_string()),
            ("status", status.as_u16().to_string()),
        ];
        let new = (
            metrics::counter!("http_server_requests_total", &labels),
            metrics::histogram!("http_server_request_duration_seconds", &labels),
        );
        count(&new);
        routes.insert(route.into(), new);
    });
}

#[cfg(test)]
mod metrics_access_tests {
    use super::*;
    use phurax_core::Profile;

    fn access(toml: &str, profile: Profile) -> Result<MetricsAccess> {
        MetricsAccess::from_config(&Config::from_toml_str(toml, profile).unwrap())
    }

    fn req(peer: &str, headers: &[(&str, &str)]) -> Request {
        let mut b = phurax_http::http::Request::builder().uri("/q/metrics");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut r = b.body(phurax_http::body::Body::empty()).unwrap();
        r.extensions_mut().insert(phurax_http::extract::ConnectInfo(
            std::net::SocketAddr::new(peer.parse().unwrap(), 4711),
        ));
        r
    }

    /// F-007 / K07: in prod nobody gets `/q/metrics` until a key says who
    /// may: a source-NAT hop in front of the app (a cloud load balancer,
    /// a node port) makes internet clients look like direct private peers.
    #[test]
    fn prod_metrics_need_a_token_or_an_explicit_opt_in() {
        let prod = access("", Profile::Prod).unwrap();
        for peer in ["203.0.113.7", "10.1.2.3", "127.0.0.1", "fd00::1"] {
            assert!(!prod.allows(&req(peer, &[])), "{peer}");
        }
        let opted_out = access("[metrics]\nallow_private_peers = false\n", Profile::Prod).unwrap();
        assert!(!opted_out.allows(&req("10.1.2.3", &[])));
    }

    /// F-004: with `metrics.allow_private_peers`, `/q/metrics` is still not
    /// served to the internet; in-cluster scrapers (private addresses,
    /// direct) get it, a token or `metrics.public` say otherwise.
    #[test]
    fn prod_metrics_are_not_public() {
        let prod = access("[metrics]\nallow_private_peers = true\n", Profile::Prod).unwrap();
        for peer in ["203.0.113.7", "2001:db8::1", "8.8.8.8"] {
            assert!(!prod.allows(&req(peer, &[])), "{peer}");
        }
        for peer in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.9",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
            "::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(prod.allows(&req(peer, &[])), "{peer}");
        }
        // Forwarded by a proxy on the private network: the client is not.
        for h in ["x-forwarded-for", "forwarded", "x-real-ip", "via"] {
            assert!(!prod.allows(&req("10.0.0.5", &[(h, "203.0.113.7")])), "{h}");
        }
        // HTTP/1.0 is what nginx's `proxy_pass` sends, without any header.
        let mut old_http = req("10.0.0.5", &[]);
        *old_http.version_mut() = phurax_http::http::Version::HTTP_10;
        assert!(!prod.allows(&old_http));
        // A peer listed as a proxy forwards others' requests, headers or not.
        let behind = access(
            "[metrics]\nallow_private_peers = true\n\
             [http.rate_limit]\ntrusted_proxies = [\"10.0.0.5\", \"fd00::/64\"]\n",
            Profile::Prod,
        )
        .unwrap();
        for peer in ["10.0.0.5", "::ffff:10.0.0.5", "fd00::7"] {
            assert!(!behind.allows(&req(peer, &[])), "{peer}");
        }
        assert!(behind.allows(&req("10.0.0.6", &[])));
        // Without a known peer: refused.
        let mut no_peer = req("10.0.0.5", &[]);
        no_peer
            .extensions_mut()
            .remove::<phurax_http::extract::ConnectInfo<std::net::SocketAddr>>();
        assert!(!prod.allows(&no_peer));

        let token = access(
            "[metrics]\ntoken = \"0123456789abcdef-scrape\"\n",
            Profile::Prod,
        )
        .unwrap();
        let bearer = [("authorization", "Bearer 0123456789abcdef-scrape")];
        assert!(token.allows(&req("203.0.113.7", &bearer)));
        assert!(!token.allows(&req("203.0.113.7", &[])));
        assert!(!token.allows(&req("10.0.0.5", &[])));
        assert!(!token.allows(&req(
            "203.0.113.7",
            &[("authorization", "Bearer 0123456789abcdef-scrapX")]
        )));
        assert!(access("[metrics]\ntoken = \"short\"\n", Profile::Prod).is_err());

        let public = access("[metrics]\npublic = true\n", Profile::Prod).unwrap();
        assert!(public.allows(&req("203.0.113.7", &[])));
        // Dev and test, as before.
        assert!(
            access("", Profile::Dev)
                .unwrap()
                .allows(&req("203.0.113.7", &[]))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::method_label;
    use phurax_http::http::Method;

    struct Failing;

    #[async_trait::async_trait]
    impl phurax_core::HealthCheck for Failing {
        fn name(&self) -> &str {
            "db"
        }
        async fn check(&self) -> std::result::Result<(), String> {
            Err("password authentication failed for user \"MARKER_USER\"".into())
        }
    }

    #[tokio::test]
    async fn readiness_does_not_leak_check_errors() {
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Prod).unwrap();
        let container = std::sync::Arc::new(phurax_core::Container::new(config));
        container.add_health_check(std::sync::Arc::new(Failing));
        let response = super::readiness(container).await;
        assert_eq!(response.status(), 503);
        let body = phurax_http::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("DOWN"), "{body}");
        assert!(!body.contains("MARKER_USER"), "{body}");
    }

    struct Slow(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl phurax_core::HealthCheck for Slow {
        fn name(&self) -> &str {
            "db"
        }
        async fn check(&self) -> std::result::Result<(), String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_flood_of_readiness_probes_runs_the_checks_once() {
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Prod).unwrap();
        let container = std::sync::Arc::new(phurax_core::Container::new(config));
        let check = std::sync::Arc::new(Slow(Default::default()));
        container.add_health_check(check.clone());
        let probes: Vec<_> = (0..200)
            .map(|_| tokio::spawn(super::readiness(container.clone())))
            .collect();
        for p in probes {
            assert_eq!(p.await.unwrap().status(), 200);
        }
        assert_eq!(check.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Counts the events of the audit and security-event targets.
    #[derive(Clone, Default)]
    struct Seen(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Seen {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.0
                .lock()
                .unwrap()
                .push(event.metadata().target().to_string());
        }
    }

    fn passes(env: Option<&str>) -> Vec<String> {
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::SubscriberExt;
        let seen = Seen::default();
        let subscriber = tracing_subscriber::registry()
            .with(seen.clone().with_filter(super::log_filter(env, "info")));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "phurax::audit", "audit");
            tracing::info!(target: "phurax::security_events", "security");
            tracing::info!(target: "app", "app");
        });
        seen.0.lock().unwrap().clone()
    }

    /// F-005: `RUST_LOG` adds to the forced audit and security-event
    /// directives instead of replacing them, unless it names those targets.
    #[test]
    fn rust_log_keeps_audit_and_security_events() {
        let forced = ["phurax::audit", "phurax::security_events"];
        for env in [
            None,
            Some("warn"),
            Some("off"),
            Some("phurax=off"),
            Some("app=info,error"),
        ] {
            let seen = passes(env);
            for target in forced {
                assert!(seen.iter().any(|t| t == target), "{env:?}: {seen:?}");
            }
        }
        assert!(!passes(Some("warn")).iter().any(|t| t == "app"));
        assert!(passes(Some("warn,app=info")).iter().any(|t| t == "app"));
        // Named explicitly, the operator's directive stands.
        let seen = passes(Some("info,phurax::audit=off"));
        assert!(!seen.iter().any(|t| t == "phurax::audit"), "{seen:?}");
        assert!(
            seen.iter().any(|t| t == "phurax::security_events"),
            "{seen:?}"
        );
        // An invalid RUST_LOG falls back to log.level.
        assert_eq!(passes(Some("=[bad")).len(), 3);
    }

    /// The default recorder drains histogram samples on its own, without
    /// a scrape ever rendering them (`/q/metrics` is closed in prod).
    #[test]
    fn default_recorder_drains_histograms_without_a_scrape() {
        use std::sync::atomic::Ordering;
        assert!(super::prometheus().is_some());
        for _ in 0..1000 {
            metrics::histogram!("marker_upkeep_seconds").record(0.5);
        }
        let start = super::UPKEEP_RUNS.load(Ordering::Relaxed);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while super::UPKEEP_RUNS.load(Ordering::Relaxed) < start + 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "no upkeep ran on the default recorder"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // The samples were drained into the distribution, not lost.
        let rendered = super::prometheus().unwrap().render();
        assert!(
            rendered.contains("marker_upkeep_seconds_count 1000"),
            "{rendered}"
        );
    }

    #[test]
    fn method_label_is_bounded() {
        assert_eq!(method_label(&Method::GET), "GET");
        assert_eq!(method_label(&Method::DELETE), "DELETE");
        let custom = Method::from_bytes(b"MARKER0001").unwrap();
        assert_eq!(method_label(&custom), "other");
        let long = Method::from_bytes("X".repeat(100_000).as_bytes()).unwrap();
        assert_eq!(method_label(&long), "other");
    }
}

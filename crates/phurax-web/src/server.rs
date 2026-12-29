//! The TCP listener behind HTTP/1.1 and HTTP/2 (plain and TLS): a cap on
//! open connections and time limits for connections that never send a
//! request or stop talking, so slow or silent clients cannot hold every
//! socket of the process.
//!
//! ```toml
//! [http]
//! max_connections = 10000           # more wait in the accept backlog
//! max_connections_per_client = 256  # per client address (0 = off)
//! header_read_timeout_secs = 30     # until a request's headers are complete
//! idle_timeout_secs = 300           # no request or no byte (0 = off)
//! ```
//!
//! - `max_connections` counts every open connection, also those upgraded
//!   to another protocol (WebSockets): their slot is given back when the
//!   upgraded socket closes.
//! - `max_connections_per_client`: one client address (IPv6: its
//!   `http.rate_limit.ipv6_prefix` network, /64 by default) holds at most
//!   that many connections; more are closed right after the accept, so one
//!   host cannot take every slot. Peers listed in
//!   `http.rate_limit.trusted_proxies` (addresses or CIDR ranges: only the
//!   proxies themselves, e.g. a Kubernetes ingress controller's pod IPs, not
//!   a whole pod network whose every pod could then forge its client
//!   address) are not limited:
//!   behind a proxy the peer is the proxy, which carries many clients (limit
//!   connections per client on the proxy itself). Behind a proxy that is
//!   not listed, every client shares the proxy's share, so list it or raise
//!   the limit; the first time a client address reaches the limit, the log
//!   says so with the address. The share is one for all listeners of the
//!   process: connections over TCP and over HTTP/3 (`[server.http3]`, also
//!   WebTransport) count against the same share of an address.
//! - `header_read_timeout_secs` applies to every HTTP/1.1 request, also
//!   while a kept-alive connection waits for its next one, and to the first
//!   request of any connection (HTTP/2 included), counted from the accept.
//! - `idle_timeout_secs` closes a connection on which nothing was read or
//!   written for that long (a stalled body), and a connection that had no
//!   request open for that long, even if it keeps sending HTTP/2 `PING` or
//!   `WINDOW_UPDATE` frames. Upgraded connections (WebSockets) have their
//!   own idle limit (`http.websockets.idle_timeout_secs`).
//! - An HTTP/2 connection carries at most 100 requests at once (as an
//!   HTTP/3 connection by default), so `max_connections_per_client` also
//!   bounds a client's open requests. The server sends a `PING` every
//!   `header_read_timeout_secs` and closes a connection whose peer does not
//!   answer within that time.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use phurax_core::{Config, Error, Result};
use phurax_http::Router;
use phurax_http::extract::ConnectInfo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// Requests one HTTP/2 connection carries at once (the default
/// `server.http3.max_streams` of an HTTP/3 connection).
const HTTP2_MAX_STREAMS: u32 = 100;

/// Streams a client may open and reset before the server accepted them
/// (rapid reset, CVE-2023-44487), per HTTP/2 connection.
const HTTP2_MAX_PENDING_RESETS: usize = 20;

/// The most bytes of a request's headers over HTTP/2 (the default
/// `server.http3.max_header_bytes`). hyper's default of 16 KB is less than an
/// access token and a DPoP proof with ML-DSA signatures need.
const HTTP2_MAX_HEADER_BYTES: u32 = 64 * 1024;

/// The limits of the TCP listener (`[http]` `max_connections`,
/// `max_connections_per_client`, `header_read_timeout_secs`,
/// `idle_timeout_secs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Open connections at most; further clients wait in the backlog.
    pub max_connections: usize,
    /// Open connections of one client address at most (`0`: no limit);
    /// further ones are closed after the accept.
    pub max_connections_per_client: usize,
    /// Peers not limited per client: proxies that carry many clients
    /// (`http.rate_limit.trusted_proxies`, addresses or CIDR ranges).
    pub trusted_proxies: Vec<phurax_core::IpNet>,
    /// IPv6 clients are counted per network of this prefix length
    /// (`http.rate_limit.ipv6_prefix`).
    pub ipv6_prefix: u8,
    /// How long a client may take to send a request's headers (also the
    /// first request of a connection, from the accept).
    pub header_read_timeout: Duration,
    /// A connection without a byte read or written for this long is closed
    /// (`None`: never).
    pub idle_timeout: Option<Duration>,
    /// The open connections per client address. Every listener given a
    /// clone of these limits (TCP and HTTP/3) counts against the same
    /// share; [`ConnectionLimits::load`] and `default` start a fresh count.
    pub shares: ClientShares,
}

/// Open connections per client address, shared by the listeners that get
/// clones of one [`ConnectionLimits`]: one address holds
/// `max_connections_per_client` connections over TCP and HTTP/3 together.
/// Not configuration: two counts always compare equal.
#[derive(Clone, Default)]
pub struct ClientShares {
    pub(crate) clients: Arc<Clients>,
    pub(crate) warned: Arc<Mutex<WarnedClients>>,
}

impl std::fmt::Debug for ClientShares {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientShares")
    }
}

impl PartialEq for ClientShares {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ClientShares {}

impl ClientShares {
    /// Logs that `key` reached its share on `listener`, once per address.
    pub(crate) fn at_limit(&self, key: IpAddr, peer: IpAddr, max: usize, listener: &str) {
        let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
        at_client_limit(&mut warned, key, peer, max, listener);
    }
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 10_000,
            max_connections_per_client: 256,
            trusted_proxies: Vec::new(),
            ipv6_prefix: 64,
            header_read_timeout: Duration::from_secs(30),
            idle_timeout: Some(Duration::from_secs(300)),
            shares: ClientShares::default(),
        }
    }
}

impl ConnectionLimits {
    /// The limits from `[http]`, checked.
    pub fn load(config: &Config) -> Result<Self> {
        let d = Self::default();
        let max_connections: usize = config.get_or("http.max_connections", d.max_connections)?;
        if max_connections == 0 {
            return Err(Error::config(
                "http.max_connections: use at least 1 (default 10000)",
            ));
        }
        let header: u64 = config.get_or(
            "http.header_read_timeout_secs",
            d.header_read_timeout.as_secs(),
        )?;
        if !(1..=3600).contains(&header) {
            return Err(Error::config(
                "http.header_read_timeout_secs: use 1 to 3600 (default 30)",
            ));
        }
        let idle: u64 = config.get_or("http.idle_timeout_secs", 300u64)?;
        if idle > 86_400 {
            return Err(Error::config(
                "http.idle_timeout_secs: use 0 (off) to 86400 (default 300)",
            ));
        }
        let max_connections_per_client: usize = config.get_or(
            "http.max_connections_per_client",
            d.max_connections_per_client,
        )?;
        let trusted_proxies = phurax_core::net::trusted_proxies(config)?;
        let ipv6_prefix: u8 = config.get_or("http.rate_limit.ipv6_prefix", d.ipv6_prefix)?;
        if !(1..=128).contains(&ipv6_prefix) {
            return Err(Error::config(format!(
                "http.rate_limit.ipv6_prefix: `{ipv6_prefix}` is not a prefix length (use 1 to 128; default 64)"
            )));
        }
        Ok(Self {
            max_connections,
            max_connections_per_client,
            trusted_proxies,
            ipv6_prefix,
            header_read_timeout: Duration::from_secs(header),
            idle_timeout: (idle > 0).then(|| Duration::from_secs(idle)),
            shares: ClientShares::default(),
        })
    }

    pub(crate) fn builder(
        &self,
    ) -> hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor> {
        let mut builder =
            hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        // Without a timer hyper silently drops its header read timeout.
        builder
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(self.header_read_timeout);
        // hyper's default lets one HTTP/2 connection carry 200 requests at
        // once, so the per-client connection cap would not bound a client's
        // open requests; as many as one HTTP/3 connection (`max_streams`).
        // Keep-alive PINGs find dead peers holding streams; their answers
        // do not keep an idle connection open (`watchdog`).
        builder
            .http2()
            .timer(hyper_util::rt::TokioTimer::new())
            .max_concurrent_streams(HTTP2_MAX_STREAMS)
            .max_header_list_size(HTTP2_MAX_HEADER_BYTES)
            .max_pending_accept_reset_streams(HTTP2_MAX_PENDING_RESETS)
            .keep_alive_interval(self.header_read_timeout)
            .keep_alive_timeout(self.header_read_timeout);
        builder
    }
}

/// When a connection last moved a byte, whether it sent a request, how
/// many of its requests are open and when the last one began or ended.
struct Activity {
    started: Instant,
    last_ms: AtomicU64,
    requested: AtomicBool,
    open: AtomicUsize,
    request_ms: AtomicU64,
    /// When a request or response body last moved a frame: what keeps a
    /// connection with open requests from being idle (HTTP/2 PING and
    /// WINDOW_UPDATE frames move bytes, not requests).
    progress_ms: AtomicU64,
    /// Set by [`ConnectionActivity::close`]: every read and write fails
    /// from then on, also through an upgraded socket's halves.
    closed: AtomicBool,
    /// Tasks waiting to read or write, woken when the connection is closed.
    wakers: Mutex<[Option<std::task::Waker>; 2]>,
}

impl Activity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last_ms: AtomicU64::new(0),
            requested: AtomicBool::new(false),
            open: AtomicUsize::new(0),
            request_ms: AtomicU64::new(0),
            progress_ms: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            wakers: Mutex::new([None, None]),
        }
    }

    /// `true` when closed; otherwise `cx` is woken if it is closed later
    /// (`slot` 0 for reads, 1 for writes).
    fn closed_or_register(&self, slot: usize, cx: &Context<'_>) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return true;
        }
        {
            let mut wakers = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
            if !wakers[slot]
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                wakers[slot] = Some(cx.waker().clone());
            }
        }
        self.closed.load(Ordering::Acquire)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch(&self) {
        self.last_ms.fetch_max(self.now_ms(), Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.started + Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }

    /// When the last request began or ended.
    fn last_request(&self) -> Instant {
        self.started + Duration::from_millis(self.request_ms.load(Ordering::Relaxed))
    }

    fn progress(&self) {
        self.progress_ms.fetch_max(self.now_ms(), Ordering::Relaxed);
    }

    /// When a request began or ended or a body moved a frame.
    fn last_progress(&self) -> Instant {
        let ms = self
            .progress_ms
            .load(Ordering::Relaxed)
            .max(self.request_ms.load(Ordering::Relaxed));
        self.started + Duration::from_millis(ms)
    }
}

/// One open request of a connection: from its head until its response
/// body is sent or dropped.
struct OpenRequest(Arc<Activity>);

impl OpenRequest {
    fn new(activity: Arc<Activity>) -> Self {
        activity.requested.store(true, Ordering::Relaxed);
        activity.open.fetch_add(1, Ordering::Relaxed);
        activity
            .request_ms
            .fetch_max(activity.now_ms(), Ordering::Relaxed);
        Self(activity)
    }
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        self.0
            .request_ms
            .fetch_max(self.0.now_ms(), Ordering::Relaxed);
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A request body that records progress when it yields a frame.
struct Progressing {
    inner: hyper::body::Incoming,
    activity: Arc<Activity>,
}

impl http_body::Body for Progressing {
    type Data = phurax_http::body::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let res = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(res, Poll::Ready(Some(Ok(_)))) {
            self.activity.progress();
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// A response body that keeps its request counted as open.
struct Counted {
    inner: phurax_http::body::Body,
    _open: OpenRequest,
}

impl http_body::Body for Counted {
    type Data = phurax_http::body::Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let res = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(res, Poll::Ready(Some(Ok(_)))) {
            self._open.0.progress();
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// The connection a request came in on, as a request extension: lets
/// long-lived exchanges (WebSockets) see when it last moved a byte.
#[derive(Clone)]
pub(crate) struct ConnectionActivity(Arc<Activity>);

impl ConnectionActivity {
    /// Resolves once nothing was read or written for `idle`.
    #[cfg_attr(not(feature = "ws"), allow(dead_code))]
    pub(crate) async fn idle(&self, idle: Duration) {
        loop {
            let deadline = self.0.last() + idle;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }

    /// Closes the connection under every holder of it: reads and writes
    /// fail from now on (pending ones are woken) and the socket is shut
    /// down on the next use. Stops an upgraded socket whose halves were
    /// moved into other tasks, which dropping one handler cannot do.
    #[cfg_attr(not(feature = "ws"), allow(dead_code))]
    pub(crate) fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
        let wakers = std::mem::take(&mut *self.0.wakers.lock().unwrap_or_else(|e| e.into_inner()));
        for w in wakers.into_iter().flatten() {
            w.wake();
        }
    }

    /// Whether [`close`](Self::close) was called (tests).
    #[cfg(all(test, feature = "ws"))]
    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }

    /// Records traffic now (tests).
    #[cfg(all(test, feature = "ws"))]
    pub(crate) fn for_tests() -> Self {
        let a = Activity::new();
        a.touch();
        Self(Arc::new(a))
    }
}

/// Marks requests the server received over TLS (`[server.tls]`).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(any(feature = "tls", feature = "ws")), allow(dead_code))]
pub(crate) struct SecureTransport;

/// Resolves when the connection broke a time limit.
async fn watchdog(
    activity: Arc<Activity>,
    header_read_timeout: Duration,
    idle_timeout: Option<Duration>,
) {
    loop {
        let mut deadline = None::<Instant>;
        if !activity.requested.load(Ordering::Relaxed) {
            deadline = Some(activity.started + header_read_timeout);
        }
        if let Some(idle) = idle_timeout {
            let mut d = activity.last() + idle;
            // Frames that open no request (HTTP/2 PING, WINDOW_UPDATE) move
            // bytes but do not keep a connection open: without requests
            // only a request counts, with open ones a body that moves
            // (a response the client never accepts does not).
            if activity.open.load(Ordering::Relaxed) == 0 {
                d = d.min(activity.last_request() + idle);
            } else {
                d = d.min(activity.last_progress() + idle);
            }
            deadline = Some(deadline.map_or(d, |x| x.min(d)));
        }
        let Some(deadline) = deadline else {
            return std::future::pending().await;
        };
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

/// A connection's IO that records when bytes moved. It holds the
/// connection's slots, so a connection upgraded to another protocol (whose
/// IO hyper hands to the upgrade) keeps them until the socket closes.
struct Tracked<T> {
    inner: T,
    activity: Arc<Activity>,
    _hold: Hold,
}

/// The slots a connection takes: one of `max_connections` and one of its
/// client's `max_connections_per_client`.
struct Hold {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _client: Option<ClientSlot>,
}

/// Open connections per client address.
#[derive(Default)]
pub(crate) struct Clients(Mutex<HashMap<IpAddr, usize>>);

/// One connection of a client, counted until dropped.
pub(crate) struct ClientSlot {
    clients: Arc<Clients>,
    key: IpAddr,
}

impl Clients {
    /// How many connections `key` has open.
    #[cfg(feature = "http3")]
    pub(crate) fn open(&self, key: IpAddr) -> usize {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key).copied().unwrap_or(0)
    }

    /// A slot for `key`, or `None` when it already has `max` open.
    pub(crate) fn take(self: &Arc<Self>, key: IpAddr, max: usize) -> Option<ClientSlot> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(key).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(ClientSlot {
            clients: self.clone(),
            key,
        })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut map = self.clients.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// The error of reads and writes on a closed connection.
fn closed() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "connection closed by the server",
    )
}

impl<T: AsyncRead + AsyncWrite + Unpin> Tracked<T> {
    /// When the connection was closed: shuts the socket down (best effort)
    /// and fails.
    fn refuse<R>(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<R>> {
        let _ = Pin::new(&mut self.inner).poll_shutdown(cx);
        Poll::Ready(Err(closed()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.activity.closed_or_register(0, cx) {
            return self.refuse(cx);
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
        }
        res
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.activity.closed_or_register(1, cx) {
            return self.refuse(cx);
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        res
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if self.activity.closed_or_register(1, cx) {
            return self.refuse(cx);
        }
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.activity.closed.load(Ordering::Acquire) {
            return self.refuse(cx);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What a connection task gets: the shared server state and its slot.
pub(crate) struct Slot {
    builder: hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>,
    watcher: hyper_util::server::graceful::Watcher,
    header_read_timeout: Duration,
    idle_timeout: Option<Duration>,
    activity: Arc<Activity>,
    hold: Hold,
}

impl Slot {
    /// When the TLS handshake (or anything before HTTP) must be done by:
    /// the connection's header read deadline.
    #[cfg(feature = "tls")]
    pub(crate) fn header_deadline(&self) -> Instant {
        self.activity.started + self.header_read_timeout
    }

    /// Serves HTTP on `io` until the client is done, a time limit is
    /// broken or the server shuts down. `extensions` go into every request,
    /// next to the client's address.
    pub(crate) async fn serve<IO>(
        self,
        io: IO,
        addr: SocketAddr,
        router: Router,
        extensions: phurax_http::http::Extensions,
    ) where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let activity = self.activity.clone();
        let marker = activity.clone();
        let service =
            hyper::service::service_fn(
                move |req: phurax_http::http::Request<hyper::body::Incoming>| {
                    // Counted from the head until the response body is done
                    // (or the request is dropped).
                    let open = OpenRequest::new(marker.clone());
                    let mut req = req.map(|inner| {
                        phurax_http::body::Body::new(Progressing {
                            inner,
                            activity: marker.clone(),
                        })
                    });
                    req.extensions_mut().insert(ConnectInfo(addr));
                    req.extensions_mut()
                        .insert(ConnectionActivity(marker.clone()));
                    req.extensions_mut().extend(extensions.clone());
                    let response = phurax_http::Router::oneshot(router.clone(), req);
                    async move {
                        let response = response.await?;
                        Ok::<_, std::convert::Infallible>(response.map(|inner| {
                            phurax_http::body::Body::new(Counted { inner, _open: open })
                        }))
                    }
                },
            );
        let limits = (self.header_read_timeout, self.idle_timeout);
        let io = Tracked {
            inner: io,
            activity: activity.clone(),
            _hold: self.hold,
        };
        let connection = self
            .builder
            .serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(io), service)
            .into_owned();
        let connection = self.watcher.watch(connection);
        tokio::select! {
            result = connection => {
                if let Err(e) = result {
                    tracing::debug!(%addr, error = %e, "connection ended with an error");
                }
            }
            () = watchdog(activity, limits.0, limits.1) => {
                tracing::debug!(%addr, "connection closed: no request or no traffic in time");
            }
        }
    }
}

/// Client addresses already named in a "per-client limit reached"
/// warning: each once (a proxy that is not in `trusted_proxies` shows up at
/// once, a client that keeps hitting the limit does not flood the log).
/// Bounded: past `WARNED_CLIENTS` addresses, at most one warning a minute.
#[derive(Default)]
pub(crate) struct WarnedClients {
    seen: std::collections::HashSet<IpAddr>,
    last_overflow: Option<Instant>,
}

const WARNED_CLIENTS: usize = 1024;

/// Logs that `key` (the address `peer`, IPv6 as its network) reached the
/// per-client connection limit of `listener` (`http` or `http3`), once per
/// address.
pub(crate) fn at_client_limit(
    warned: &mut WarnedClients,
    key: IpAddr,
    peer: IpAddr,
    max: usize,
    listener: &str,
) {
    if warned.seen.contains(&key) {
        return;
    }
    if warned.seen.len() >= WARNED_CLIENTS {
        if warned
            .last_overflow
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        warned.last_overflow = Some(Instant::now());
    } else {
        warned.seen.insert(key);
    }
    tracing::warn!(
        client = %key,
        %peer,
        max,
        listener,
        "http.max_connections_per_client reached by {peer}: its further connections are closed. \
         If {peer} is a proxy or load balancer that carries many clients, list it (or a range \
         only such proxies use) in http.rate_limit.trusted_proxies; otherwise raise \
         http.max_connections_per_client (0 = off) if one host legitimately needs more"
    );
}

/// Accepts connections until `shutdown` resolves, at most
/// `limits.max_connections` at a time, and hands each to `handle` in its own
/// task. Then lets open connections finish (up to 30 s).
pub(crate) async fn accept_loop<H, F>(
    listener: tokio::net::TcpListener,
    limits: ConnectionLimits,
    shutdown: impl Future<Output = ()>,
    handle: H,
) -> Result<()>
where
    H: Fn(tokio::net::TcpStream, SocketAddr, Slot) -> F,
    F: Future<Output = ()> + Send + 'static,
{
    let builder = limits.builder();
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    let clients = limits.shares.clients.clone();
    let mut warned = false;
    tokio::pin!(shutdown);
    loop {
        // A free slot first, then the next client: past the cap, clients
        // wait in the kernel's backlog instead of taking sockets.
        let permit = tokio::select! {
            p = slots.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
            () = &mut shutdown => break,
        };
        if slots.available_permits() == 0 && !warned {
            warned = true;
            tracing::warn!(
                max = limits.max_connections,
                "http.max_connections reached: new clients wait until a connection closes"
            );
        } else if slots.available_permits() > limits.max_connections / 10 {
            warned = false;
        }
        let (tcp, addr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        // One client address gets its share of the slots, not all of
        // them; a proxy that carries many clients is not limited here.
        let peer = addr.ip().to_canonical();
        let client = if limits.max_connections_per_client == 0
            || phurax_core::net::is_trusted_proxy(&limits.trusted_proxies, peer)
        {
            None
        } else {
            let key = crate::hardening::rate_key(peer, limits.ipv6_prefix);
            match clients.take(key, limits.max_connections_per_client) {
                Some(c) => Some(c),
                None => {
                    limits
                        .shares
                        .at_limit(key, peer, limits.max_connections_per_client, "http");
                    // Closed at once; the slot is free again.
                    drop(tcp);
                    continue;
                }
            }
        };
        let _ = tcp.set_nodelay(true);
        let slot = Slot {
            builder: builder.clone(),
            watcher: graceful.watcher(),
            header_read_timeout: limits.header_read_timeout,
            idle_timeout: limits.idle_timeout,
            activity: Arc::new(Activity::new()),
            hold: Hold {
                _permit: permit,
                _client: client,
            },
        };
        tokio::spawn(handle(tcp, addr, slot));
    }
    drop(listener);
    let _ = tokio::time::timeout(Duration::from_secs(30), graceful.shutdown()).await;
    Ok(())
}

/// Serves the router over plain HTTP (HTTP/1.1, and HTTP/2 with prior
/// knowledge) with these limits until `shutdown` resolves.
pub async fn serve_with(
    router: Router,
    listener: tokio::net::TcpListener,
    limits: ConnectionLimits,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    accept_loop(listener, limits, shutdown, move |tcp, addr, slot| {
        let router = router.clone();
        async move {
            slot.serve(tcp, addr, router, phurax_http::http::Extensions::new())
                .await;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn limits(max: usize, header_ms: u64, idle_ms: Option<u64>) -> ConnectionLimits {
        ConnectionLimits {
            max_connections: max,
            header_read_timeout: Duration::from_millis(header_ms),
            idle_timeout: idle_ms.map(Duration::from_millis),
            ..ConnectionLimits::default()
        }
    }

    async fn start(limits: ConnectionLimits) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/",
            phurax_http::routing::get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                peer.ip().to_string()
            }),
        );
        let task = tokio::spawn(async move {
            serve_with(router, listener, limits, std::future::pending())
                .await
                .unwrap();
        });
        (addr, task)
    }

    /// Reads until the server closes the connection; `None` if it stays
    /// open for `within`.
    async fn closed_within(
        stream: &mut tokio::net::TcpStream,
        within: Duration,
    ) -> Option<Vec<u8>> {
        let mut all = Vec::new();
        let read = async {
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => all.extend_from_slice(&buf[..n]),
                }
            }
        };
        tokio::time::timeout(within, read).await.ok()?;
        Some(all)
    }

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

    #[tokio::test]
    async fn a_slow_request_head_is_cut_off() {
        let (addr, task) = start(limits(100, 300, None)).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: local").await.unwrap();
        // Slowloris: one byte at a time, never the end of the headers.
        let trickle = async {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if s.write_all(b"h").await.is_err() {
                    break;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(3), trickle)
            .await
            .unwrap();
        assert!(
            closed_within(&mut s, Duration::from_secs(3))
                .await
                .is_some(),
            "the connection must be closed after header_read_timeout"
        );
        task.abort();
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed() {
        // Nothing at all: hyper's protocol detection would wait forever.
        let (addr, task) = start(limits(100, 300, None)).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert!(
            closed_within(&mut s, Duration::from_secs(3))
                .await
                .is_some()
        );
        // An HTTP/2 preface without a request is no exception.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        assert!(
            closed_within(&mut s, Duration::from_secs(3))
                .await
                .is_some()
        );
        task.abort();
    }

    #[tokio::test]
    async fn requests_are_served_and_idle_connections_closed() {
        let (addr, task) = start(limits(100, 5_000, Some(300))).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(REQUEST).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = s.read(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(
            head.ends_with("127.0.0.1"),
            "ConnectInfo reaches handlers: {head}"
        );
        // Kept alive, then closed for idleness well before the header timeout.
        assert!(
            closed_within(&mut s, Duration::from_secs(3))
                .await
                .is_some()
        );
        task.abort();
    }

    #[tokio::test]
    async fn connections_are_capped() {
        let (addr, task) = start(limits(1, 60_000, None)).await;
        let hog = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(REQUEST).await.unwrap();
        let mut buf = [0u8; 1024];
        assert!(
            tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf))
                .await
                .is_err(),
            "the second connection waits while the only slot is taken"
        );
        drop(hog);
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        task.abort();
    }

    /// An HTTP/2 frame header: length, type, flags, stream id.
    fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let mut f = vec![len[1], len[2], len[3], kind, flags];
        f.extend_from_slice(&stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// F-015: a request whose response the client never accepts (flow
    /// control window 0) is no progress; PINGs do not keep its connection
    /// open past the idle timeout either.
    #[tokio::test]
    async fn http2_pings_do_not_keep_a_stalled_response_open() {
        let (addr, task) = start(limits(100, 5_000, Some(400))).await;
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut rd, mut wr) = s.into_split();
        let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        // SETTINGS_INITIAL_WINDOW_SIZE = 0: no DATA can be sent to us.
        hello.extend(h2_frame(0x4, 0, 0, &[0, 4, 0, 0, 0, 0]));
        hello.extend(h2_frame(0x1, 0x5, 1, &[0x82, 0x86, 0x84]));
        wr.write_all(&hello).await.unwrap();
        let closed = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });
        let pinger = tokio::spawn(async move {
            for i in 0u64..80 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if wr
                    .write_all(&h2_frame(0x6, 0, 0, &i.to_be_bytes()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(4), closed)
            .await
            .expect("a stalled response must not keep the connection open past idle_timeout")
            .unwrap();
        pinger.abort();
        task.abort();
    }

    #[tokio::test]
    async fn http2_pings_do_not_keep_an_idle_connection_open() {
        let (addr, task) = start(limits(100, 5_000, Some(400))).await;
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut rd, mut wr) = s.into_split();
        let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        hello.extend(h2_frame(0x4, 0, 0, &[]));
        // GET / (static table: :method GET, :scheme http, :path /),
        // END_STREAM | END_HEADERS.
        hello.extend(h2_frame(0x1, 0x5, 1, &[0x82, 0x86, 0x84]));
        wr.write_all(&hello).await.unwrap();
        let closed = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut got = Vec::new();
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => return got,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
        });
        // A PING every 100 ms: bytes move both ways, no request is open.
        let pinger = tokio::spawn(async move {
            for i in 0u64..60 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if wr
                    .write_all(&h2_frame(0x6, 0, 0, &i.to_be_bytes()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let got = tokio::time::timeout(Duration::from_secs(4), closed)
            .await
            .expect("an HTTP/2 connection without requests must close after idle_timeout")
            .unwrap();
        // The request was answered first (a HEADERS frame on stream 1).
        let mut rest = &got[..];
        let mut answered = false;
        while rest.len() >= 9 {
            let len = usize::from(rest[0]) << 16 | usize::from(rest[1]) << 8 | usize::from(rest[2]);
            answered |= rest[3] == 0x1 && rest[5..9] == [0, 0, 0, 1];
            rest = &rest[(9 + len).min(rest.len())..];
        }
        assert!(answered, "the request was served");
        pinger.abort();
        task.abort();
    }

    /// An HTTP/2 connection announces at most 100 concurrent streams, not
    /// hyper's default of 200.
    #[tokio::test]
    async fn http2_limits_concurrent_streams() {
        let (addr, task) = start(limits(100, 5_000, None)).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        hello.extend(h2_frame(0x4, 0, 0, &[]));
        s.write_all(&hello).await.unwrap();
        let mut got = Vec::new();
        let settings = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 4096];
            loop {
                // The server's first frame is its SETTINGS (stream 0, no ACK).
                if got.len() >= 9 {
                    let len =
                        usize::from(got[0]) << 16 | usize::from(got[1]) << 8 | usize::from(got[2]);
                    if got.len() >= 9 + len {
                        assert_eq!((got[3], got[4]), (0x4, 0), "SETTINGS first");
                        return got[9..9 + len].to_vec();
                    }
                }
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed before SETTINGS");
                got.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .unwrap();
        let max =
            settings.as_chunks::<6>().0.iter().find_map(|e| {
                (e[..2] == [0, 3]).then(|| u32::from_be_bytes([e[2], e[3], e[4], e[5]]))
            });
        assert_eq!(max, Some(HTTP2_MAX_STREAMS));
        task.abort();
    }

    /// Headers with a post-quantum token and proof (about 20 KB) pass over
    /// HTTP/2; there still is a limit.
    #[tokio::test]
    async fn http2_takes_post_quantum_headers_up_to_the_limit() {
        let (addr, task) = start(limits(100, 5_000, None)).await;
        for (bytes, accepted) in [(20_000usize, true), (80_000, false)] {
            // GET http://x/ and `dpop: aaa…` as a literal, HPACK encoded.
            let mut block = vec![0x82, 0x86, 0x84, 0x41, 1, b'x', 0, 4];
            block.extend_from_slice(b"dpop");
            block.push(0x7f);
            let mut rest = bytes - 127;
            while rest >= 128 {
                block.push((rest % 128) as u8 | 0x80);
                rest /= 128;
            }
            block.push(rest as u8);
            block.extend(std::iter::repeat_n(b'a', bytes));
            let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
            out.extend(h2_frame(0x4, 0, 0, &[]));
            let chunks: Vec<&[u8]> = block.chunks(16_000).collect();
            for (i, chunk) in chunks.iter().enumerate() {
                // HEADERS with END_STREAM, then CONTINUATION; the last one
                // has END_HEADERS.
                let (kind, stream_end) = if i == 0 { (0x1, 0x1) } else { (0x9, 0) };
                let end = if i + 1 == chunks.len() { 0x4 } else { 0 };
                out.extend(h2_frame(kind, stream_end | end, 1, chunk));
            }
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut read, mut write) = s.split();
            // The server may refuse before it has read everything.
            let _ = write.write_all(&out).await;
            let ok = tokio::time::timeout(Duration::from_secs(5), async {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let mut at = 0;
                    while got.len() >= at + 9 {
                        let len = usize::from(got[at]) << 16
                            | usize::from(got[at + 1]) << 8
                            | usize::from(got[at + 2]);
                        if got.len() < at + 9 + len {
                            break;
                        }
                        // The response's HEADERS: `:status 200` is 0x88.
                        if got[at + 3] == 0x1 {
                            return got[at + 9] == 0x88;
                        }
                        at += 9 + len;
                    }
                    match read.read(&mut buf).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return false,
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(ok, accepted, "{bytes} bytes of headers");
        }
        task.abort();
    }

    #[tokio::test]
    async fn upgraded_connections_keep_their_slot() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .route(
                "/up",
                phurax_http::routing::get(|mut req: phurax_http::extract::Request| async move {
                    let on = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(up) = on.await {
                            let mut io = hyper_util::rt::TokioIo::new(up);
                            let mut b = [0u8; 16];
                            while matches!(io.read(&mut b).await, Ok(n) if n > 0) {}
                        }
                    });
                    phurax_http::response::Response::builder()
                        .status(phurax_http::http::StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "upgrade")
                        .header("upgrade", "test")
                        .body(phurax_http::body::Body::empty())
                        .unwrap()
                }),
            )
            .route("/", phurax_http::routing::get(|| async { "ok" }));
        let task = tokio::spawn(async move {
            serve_with(
                router,
                listener,
                limits(1, 60_000, None),
                std::future::pending(),
            )
            .await
            .unwrap();
        });
        let mut up = tokio::net::TcpStream::connect(addr).await.unwrap();
        up.write_all(
            b"GET /up HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1024];
        let n = up.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 101"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(REQUEST).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf))
                .await
                .is_err(),
            "an upgraded connection still holds its slot"
        );
        drop(up);
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        task.abort();
    }

    #[tokio::test]
    async fn one_client_cannot_take_every_slot() {
        let mut l = limits(100, 60_000, None);
        l.max_connections_per_client = 2;
        let (addr, task) = start(l).await;
        let _a = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _b = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The third of the same address is closed at once.
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = c.write_all(REQUEST).await;
        let got = closed_within(&mut c, Duration::from_secs(2)).await;
        assert!(
            got.is_some_and(|b| !b.starts_with(b"HTTP/1.1 200")),
            "past its share a client's connection is closed"
        );
        // Its share comes back when one closes.
        drop(_a);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut d = tokio::net::TcpStream::connect(addr).await.unwrap();
        d.write_all(REQUEST).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), d.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        task.abort();

        // A trusted proxy carries many clients: not limited per client.
        let mut l = limits(100, 60_000, None);
        l.max_connections_per_client = 1;
        l.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()];
        let (addr, task) = start(l).await;
        let _a = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut b = tokio::net::TcpStream::connect(addr).await.unwrap();
        b.write_all(REQUEST).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(3), b.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        task.abort();
    }

    #[tokio::test]
    async fn closing_reaches_an_upgraded_socket_held_by_other_tasks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<ConnectionActivity>();
        let tx = Arc::new(Mutex::new(Some(tx)));
        let router = Router::new().route(
            "/up",
            phurax_http::routing::get(move |mut req: phurax_http::extract::Request| {
                let tx = tx.clone();
                async move {
                    let activity = req.extensions().get::<ConnectionActivity>().cloned();
                    let on = hyper::upgrade::on(&mut req);
                    // The socket goes to a task of its own (as with a
                    // WebSocket split into send and receive loops): an echo.
                    tokio::spawn(async move {
                        if let Ok(up) = on.await {
                            let (mut r, mut w) = tokio::io::split(hyper_util::rt::TokioIo::new(up));
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                        }
                    });
                    if let (Some(a), Some(tx)) = (activity, tx.lock().unwrap().take()) {
                        let _ = tx.send(a);
                    }
                    phurax_http::response::Response::builder()
                        .status(phurax_http::http::StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "upgrade")
                        .header("upgrade", "test")
                        .body(phurax_http::body::Body::empty())
                        .unwrap()
                }
            }),
        );
        let task = tokio::spawn(async move {
            serve_with(
                router,
                listener,
                limits(10, 60_000, None),
                std::future::pending(),
            )
            .await
            .unwrap();
        });
        let mut up = tokio::net::TcpStream::connect(addr).await.unwrap();
        up.write_all(
            b"GET /up HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: test\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1024];
        let n = up.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 101"));
        up.write_all(b"ping").await.unwrap();
        let n = up.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping", "the echo runs");
        rx.await.unwrap().close();
        // The echo task still holds the socket, but it is shut down.
        let _ = up.write_all(b"again").await;
        let got = closed_within(&mut up, Duration::from_secs(3)).await;
        assert_eq!(got.as_deref(), Some(&b""[..]), "closed, nothing echoed");
        task.abort();
    }

    #[test]
    fn client_shares_are_counted_per_network() {
        let clients = Arc::new(Clients::default());
        let key = crate::hardening::rate_key("2001:db8::1".parse().unwrap(), 64);
        let a = clients.take(key, 2).unwrap();
        let _b = clients.take(key, 2).unwrap();
        assert!(clients.take(key, 2).is_none());
        let other = crate::hardening::rate_key("2001:db8:0:1::1".parse().unwrap(), 64);
        let o = clients.take(other, 2).unwrap();
        drop(a);
        assert!(clients.take(key, 2).is_some());
        drop(o);
        // Entries of clients without connections go: the table never
        // holds more than the open connections.
        assert!(!clients.0.lock().unwrap().contains_key(&other));
    }

    #[test]
    fn a_client_at_its_limit_is_named_once() {
        let mut warned = WarnedClients::default();
        let ip = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        at_client_limit(&mut warned, ip(1), ip(1), 256, "http");
        at_client_limit(&mut warned, ip(1), ip(1), 256, "http");
        assert_eq!(warned.seen.len(), 1);
        assert!(warned.last_overflow.is_none());
        // Bounded: past the cap, at most one warning a minute.
        for i in 2..=(WARNED_CLIENTS as u32 + 10) {
            at_client_limit(&mut warned, ip(i), ip(i), 256, "http");
        }
        assert_eq!(warned.seen.len(), WARNED_CLIENTS);
        assert!(warned.last_overflow.is_some());
    }

    #[test]
    fn configuration() {
        let load = |toml: &str| {
            ConnectionLimits::load(&Config::from_toml_str(toml, Profile::Prod).unwrap())
        };
        assert_eq!(load("").unwrap(), ConnectionLimits::default());
        let l = load(
            "[http]\nmax_connections = 5\nheader_read_timeout_secs = 7\nidle_timeout_secs = 0\n",
        )
        .unwrap();
        assert_eq!(l, limits(5, 7_000, None));
        let l = load(
            "[http]\nmax_connections_per_client = 3\n[http.rate_limit]\ntrusted_proxies = [\"::ffff:10.0.0.1\", \"10.244.0.0/16\"]\nipv6_prefix = 48\n",
        )
        .unwrap();
        assert_eq!(l.max_connections_per_client, 3);
        assert_eq!(
            l.trusted_proxies,
            vec![
                "10.0.0.1".parse::<phurax_core::IpNet>().unwrap(),
                "10.244.0.0/16".parse().unwrap()
            ]
        );
        assert!(load("[http.rate_limit]\ntrusted_proxies = [\"::/0\"]\n").is_err());
        assert_eq!(l.ipv6_prefix, 48);
        assert!(load("[http.rate_limit]\nipv6_prefix = 0\n").is_err());
        assert!(load("[http]\nmax_connections = 0\n").is_err());
        assert!(load("[http]\nheader_read_timeout_secs = 0\n").is_err());
        assert!(load("[http]\nidle_timeout_secs = 100000\n").is_err());
    }
}

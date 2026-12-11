//! The TCP listener behind HTTP/1.1 and HTTP/2 (plain and TLS): a cap on
//! open connections and time limits for connections that never send a
//! request or stop talking, so slow or silent clients cannot hold every
//! socket of the process.
//!
//! ```toml
//! [http]
//! max_connections = 10000           # more wait in the accept backlog
//! header_read_timeout_secs = 30     # until a request's headers are complete
//! idle_timeout_secs = 300           # no byte in either direction (0 = off)
//! ```
//!
//! - `header_read_timeout_secs` applies to every HTTP/1.1 request, also
//!   while a kept-alive connection waits for its next one, and to the first
//!   request of any connection (HTTP/2 included), counted from the accept.
//! - `idle_timeout_secs` closes a connection on which nothing was read or
//!   written for that long (an HTTP/2 connection without streams, a stalled
//!   body). Upgraded connections (WebSockets) are not affected.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use phurax_core::{Config, Error, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// The limits of the TCP listener (`[http]` `max_connections`,
/// `header_read_timeout_secs`, `idle_timeout_secs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Open connections at most; further clients wait in the backlog.
    pub max_connections: usize,
    /// How long a client may take to send a request's headers (also the
    /// first request of a connection, from the accept).
    pub header_read_timeout: Duration,
    /// A connection without a byte read or written for this long is closed
    /// (`None`: never).
    pub idle_timeout: Option<Duration>,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 10_000,
            header_read_timeout: Duration::from_secs(30),
            idle_timeout: Some(Duration::from_secs(300)),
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
        Ok(Self {
            max_connections,
            header_read_timeout: Duration::from_secs(header),
            idle_timeout: (idle > 0).then(|| Duration::from_secs(idle)),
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
        builder.http2().timer(hyper_util::rt::TokioTimer::new());
        builder
    }
}

/// When a connection last moved a byte, and whether it sent a request.
struct Activity {
    started: Instant,
    last_ms: AtomicU64,
    requested: AtomicBool,
}

impl Activity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last_ms: AtomicU64::new(0),
            requested: AtomicBool::new(false),
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.fetch_max(ms, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.started + Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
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
async fn watchdog(activity: Arc<Activity>, limits: ConnectionLimits) {
    loop {
        let mut deadline = None::<Instant>;
        if !activity.requested.load(Ordering::Relaxed) {
            deadline = Some(activity.started + limits.header_read_timeout);
        }
        if let Some(idle) = limits.idle_timeout {
            let d = activity.last() + idle;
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

/// A connection's IO that records when bytes moved.
struct Tracked<T> {
    inner: T,
    activity: Arc<Activity>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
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
    limits: ConnectionLimits,
    activity: Arc<Activity>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Slot {
    /// When the TLS handshake (or anything before HTTP) must be done by:
    /// the connection's header read deadline.
    #[cfg(feature = "tls")]
    pub(crate) fn header_deadline(&self) -> Instant {
        self.activity.started + self.limits.header_read_timeout
    }

    /// Serves HTTP on `io` until the client is done, a time limit is
    /// broken or the server shuts down. `extensions` go into every request,
    /// next to the client's address.
    pub(crate) async fn serve<IO>(
        self,
        io: IO,
        addr: SocketAddr,
        router: Router,
        extensions: axum::http::Extensions,
    ) where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let activity = self.activity.clone();
        let marker = activity.clone();
        let service = tower::ServiceExt::map_request(
            router,
            move |mut req: axum::http::Request<hyper::body::Incoming>| {
                marker.requested.store(true, Ordering::Relaxed);
                req.extensions_mut().insert(ConnectInfo(addr));
                req.extensions_mut()
                    .insert(ConnectionActivity(marker.clone()));
                req.extensions_mut().extend(extensions.clone());
                req
            },
        );
        let service = hyper_util::service::TowerToHyperService::new(service);
        let io = Tracked {
            inner: io,
            activity: activity.clone(),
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
            () = watchdog(activity, self.limits) => {
                tracing::debug!(%addr, "connection closed: no request or no traffic in time");
            }
        }
    }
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
        let _ = tcp.set_nodelay(true);
        let slot = Slot {
            builder: builder.clone(),
            watcher: graceful.watcher(),
            limits,
            activity: Arc::new(Activity::new()),
            _permit: permit,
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
            slot.serve(tcp, addr, router, axum::http::Extensions::new())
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
        }
    }

    async fn start(limits: ConnectionLimits) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/",
            axum::routing::get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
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
        assert!(load("[http]\nmax_connections = 0\n").is_err());
        assert!(load("[http]\nheader_read_timeout_secs = 0\n").is_err());
        assert!(load("[http]\nidle_timeout_secs = 100000\n").is_err());
    }
}

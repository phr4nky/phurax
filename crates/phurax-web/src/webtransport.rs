//! WebTransport over HTTP/3: bidirectional and unidirectional streams and
//! unreliable datagrams between a browser and an endpoint, on the
//! application's QUIC listener.
//!
//! ```toml
//! [server.http3]
//! enabled = true
//! cert_file = "…"
//! key_file = "…"
//! [server.http3.webtransport]
//! enabled = true
//! allowed_origins = ["https://app.example.com"]
//! ```
//!
//! ```ignore
//! #[get("/live")]
//! #[authenticated]
//! async fn live(&self, wt: WebTransport, principal: Principal) -> Result<Response> {
//!     Ok(wt.on_session(move |session| async move {
//!         // Echo every stream the client opens.
//!         while let Some(stream) = session.accept_bi().await {
//!             let (mut read, mut write) = tokio::io::split(stream);
//!             tokio::spawn(async move { tokio::io::copy(&mut read, &mut write).await });
//!         }
//!     }))
//! }
//! ```
//!
//! The session request (an extended `CONNECT` with `:protocol =
//! webtransport`) reaches the router as a `GET` of its path, so the endpoint's
//! access rule, middleware and rate limits decide before a session exists.
//!
//! Protection:
//! - Deny-by-default access rules as for every endpoint; a `GET` over TCP
//!   or without the HTTP/3 handshake cannot produce a session (`400`).
//! - **Cross-site sessions** are refused: a request with an `Origin` must come
//!   from the same origin as `:authority` or from `allowed_origins` (`403`).
//! - A session ends when the credential it was opened with expires or must
//!   be checked again (a token's `exp`, a signed link's expiry; passkey
//!   sessions after 5 minutes, API keys and client certificates after 15;
//!   see `Principal::revalidate_at`): its QUIC connection is closed then, so
//!   streams and an `Arc<Session>` held by spawned tasks stop working too,
//!   also after the handler returned.
//! - When the handler returned and no spawned task holds the session or one
//!   of its streams any more, the connection is closed. Until then it counts
//!   against the connection limits.
//! - One session per connection; streams waiting for the endpoint are bounded
//!   (`max_pending_streams`), further ones are reset. Stream counts, idle
//!   timeout and connection limits are those of `[server.http3]`.
//! - A session that moved no data for `server.http3.idle_timeout_secs` (no
//!   stream opened, no byte read or written on its streams, no datagram,
//!   no other request open on the connection) is closed, even when the
//!   client sends QUIC `PING`s and the handler never returns. Send a
//!   datagram or stream data now and then to keep a quiet session open.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3_datagram::datagram_handler::{DatagramReader, DatagramSender};
use h3_datagram::quic_traits::DatagramConnectionExt;
use h3_webtransport::server::{AcceptedBi, WebTransportSession};
use phurax_core::{BoxFuture, Error, Result};
use phurax_http::Router;
use phurax_http::body::Body;
use phurax_http::extract::FromRequestParts;
use phurax_http::http::request::Parts;
use phurax_http::http::{Method, Request, StatusCode, header};
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::http3::{Http3Config, Stream};
use crate::tls::PeerCertificate;

type Conn = crate::http3::frames::Limited;
type Wt = WebTransportSession<Conn, Bytes>;
type WtBidi = h3_webtransport::stream::BidiStream<
    crate::http3::frames::BidiStream<h3_quinn::BidiStream<Bytes>>,
    Bytes,
>;
type WtRecv = h3_webtransport::stream::RecvStream<
    crate::http3::frames::RecvStream<h3_quinn::RecvStream>,
    Bytes,
>;
type WtSend = h3_webtransport::stream::SendStream<h3_quinn::SendStream<Bytes>, Bytes>;
type Reader = DatagramReader<<Conn as DatagramConnectionExt<Bytes>>::RecvDatagramHandler>;
type Sender = DatagramSender<<Conn as DatagramConnectionExt<Bytes>>::SendDatagramHandler, Bytes>;

/// `[server.http3.webtransport]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebTransportConfig {
    /// Turns WebTransport on.
    pub enabled: bool,
    /// Origins other than the server's own whose pages may open sessions.
    pub allowed_origins: Vec<String>,
    /// Incoming streams waiting for the endpoint at most.
    pub max_pending_streams: usize,
}

impl Default for WebTransportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_origins: Vec::new(),
            max_pending_streams: 32,
        }
    }
}

impl WebTransportConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if !(1..=1024).contains(&self.max_pending_streams) {
            return Err(Error::config(
                "server.http3.webtransport.max_pending_streams must be 1 to 1024",
            ));
        }
        for o in &self.allowed_origins {
            if !(o.starts_with("https://") || o.starts_with("http://localhost")) || o.ends_with('/')
            {
                return Err(Error::config(format!(
                    "server.http3.webtransport.allowed_origins: `{o}` must be https://host[:port]"
                )));
            }
        }
        Ok(())
    }

    /// `None` if a request with these headers may open a session.
    fn refuse_origin(&self, parts: &Parts) -> Option<&'static str> {
        let origin = parts.headers.get(header::ORIGIN)?;
        let Ok(origin) = origin.to_str() else {
            return Some("unreadable Origin");
        };
        let origin = origin.trim_end_matches('/').to_ascii_lowercase();
        if self
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(&origin))
        {
            return None;
        }
        let Some(authority) = origin.strip_prefix("https://") else {
            return Some("Origin from another site");
        };
        let host = parts
            .uri
            .authority()
            .map(|a| a.as_str().to_ascii_lowercase());
        if host.as_deref() == Some(authority) {
            None
        } else {
            Some("Origin from another site")
        }
    }
}

type Handler = Box<dyn FnOnce(Session) -> BoxFuture<'static, ()> + Send>;

/// An endpoint's answer to a session request: the handler, and when the
/// credential the session is opened with ends.
struct Accepted {
    handler: Handler,
    expires_at: Option<std::time::SystemTime>,
}

/// The session slot of a WebTransport request: only the HTTP/3 listener puts
/// one into a request.
#[derive(Clone)]
struct Slot(Arc<Mutex<Option<Accepted>>>);

/// An extractor for endpoints that take WebTransport sessions: the request
/// was a WebTransport `CONNECT` over HTTP/3 and passed the endpoint's access
/// rule. Answer with [`WebTransport::on_session`].
pub struct WebTransport {
    slot: Slot,
    /// When the credential the session is opened with expires (a signed
    /// link's expiry for a link without a subject).
    expires_at: Option<std::time::SystemTime>,
}

impl<S: Send + Sync> FromRequestParts<S> for WebTransport {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Response> {
        let expires_at = crate::sse::credential_end(&parts.extensions);
        parts
            .extensions
            .get::<Slot>()
            .cloned()
            .map(|slot| Self { slot, expires_at })
            .ok_or_else(|| {
                Error::bad_request(
                    "expected a WebTransport session request over HTTP/3 \
                     ([server.http3.webtransport] enabled = true)",
                )
                .into_response()
            })
    }
}

impl WebTransport {
    /// Accepts the session: `handler` runs with it once the client is told.
    /// The session ends when `handler` returns and no task it gave the
    /// session or a stream to holds one any more, or when the credential it
    /// was opened with expires (a token's `exp`, a signed link's expiry):
    /// its QUIC connection is closed then, under the handler and every such
    /// task, and the client must open a new session with a fresh one. A
    /// session that moved no data for `server.http3.idle_timeout_secs` is
    /// closed as well.
    pub fn on_session<F, Fut>(self, handler: F) -> Response
    where
        F: FnOnce(Session) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // The session runs after the request's audit scope ended: carry it
        // over, so the handler's audit events still name the client.
        let scope = phurax_core::audit::Scope::current();
        *self.slot.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(Accepted {
            handler: Box::new(move |s| match scope {
                Some(scope) => Box::pin(scope.enter(handler(s))),
                None => Box::pin(handler(s)),
            }),
            expires_at: self.expires_at,
        });
        StatusCode::OK.into_response()
    }
}

/// Resolves when the credential a session was opened with expires; never
/// for one without an expiry.
async fn expiry(expires_at: Option<std::time::SystemTime>) {
    let Some(at) = expires_at else {
        return std::future::pending().await;
    };
    let left = at
        .duration_since(std::time::SystemTime::now())
        .unwrap_or_default();
    tokio::time::sleep(left).await;
}

/// Closes a session's connection at its credential's expiry: dropping the
/// handler does not reach streams or an `Arc<Session>` it gave to other
/// tasks, closing the connection does (one session each).
fn close_expired(quic: &quinn::Connection, remote: SocketAddr) {
    tracing::info!(target: "phurax::audit", action = "webtransport.expired", %remote, client_ip = %remote.ip().to_canonical(), "WebTransport session closed: its credential expired");
    quic.close(0u32.into(), b"credential expired");
}

/// When a session last moved data, and how many other requests of its
/// connection are open: QUIC `PING`s keep the transport alive, so a session
/// without either for the idle timeout is closed by this.
struct SessionIdle {
    start: tokio::time::Instant,
    last_ms: AtomicU64,
    open: AtomicUsize,
}

impl SessionIdle {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: tokio::time::Instant::now(),
            last_ms: AtomicU64::new(0),
            open: AtomicUsize::new(0),
        })
    }

    /// Records data moving now.
    fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// One open request; counts as activity until it is dropped.
    fn busy(self: &Arc<Self>) -> SessionBusy {
        self.open.fetch_add(1, Ordering::Relaxed);
        self.touch();
        SessionBusy(self.clone())
    }

    /// Resolves once nothing moved and no request was open for `limit`.
    async fn idle(&self, limit: Duration) {
        loop {
            if self.open.load(Ordering::Relaxed) > 0 {
                tokio::time::sleep(limit).await;
                continue;
            }
            let last = self.start + Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let deadline = last + limit;
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// A request open on a session's connection.
struct SessionBusy(Arc<SessionIdle>);

impl Drop for SessionBusy {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
        self.0.touch();
    }
}

/// Records progress of a stream poll as session activity.
fn moved<T>(activity: &SessionIdle, poll: Poll<std::io::Result<T>>) -> Poll<std::io::Result<T>> {
    if matches!(poll, Poll::Ready(Ok(_))) {
        activity.touch();
    }
    poll
}

/// A WebTransport session: streams and datagrams with one client. All
/// methods take `&self`: wait for streams and datagrams in one `select!`, or
/// share the session in an `Arc`.
pub struct Session {
    wt: Arc<Wt>,
    bi: tokio::sync::Mutex<mpsc::Receiver<BiStream>>,
    uni: tokio::sync::Mutex<mpsc::Receiver<RecvStream>>,
    datagrams: tokio::sync::Mutex<Reader>,
    sender: Mutex<Sender>,
    remote: SocketAddr,
    activity: Arc<SessionIdle>,
    /// Held by the session and its streams: the connection is closed once
    /// the handler returned and none of them is left.
    alive: Alive,
}

/// Dropped with the last holder of a session or one of its streams.
type Alive = mpsc::Sender<()>;

impl Session {
    /// The next stream the client opened in both directions; `None` once the
    /// session is over.
    pub async fn accept_bi(&self) -> Option<BiStream> {
        self.bi.lock().await.recv().await
    }

    /// The next stream the client opened towards the server.
    pub async fn accept_uni(&self) -> Option<RecvStream> {
        self.uni.lock().await.recv().await
    }

    /// Opens a stream in both directions.
    pub async fn open_bi(&self) -> Result<BiStream> {
        let s = self
            .wt
            .open_bi(self.wt.session_id())
            .await
            .map_err(|e| Error::unavailable(format!("WebTransport stream: {e}")))?;
        self.activity.touch();
        Ok(BiStream(
            Box::pin(s),
            self.activity.clone(),
            self.alive.clone(),
        ))
    }

    /// Opens a stream towards the client.
    pub async fn open_uni(&self) -> Result<SendStream> {
        let s = self
            .wt
            .open_uni(self.wt.session_id())
            .await
            .map_err(|e| Error::unavailable(format!("WebTransport stream: {e}")))?;
        self.activity.touch();
        Ok(SendStream(
            Box::pin(s),
            self.activity.clone(),
            self.alive.clone(),
        ))
    }

    /// Sends an unreliable datagram (it may be lost; it must fit in one
    /// QUIC packet, about 1 200 bytes).
    pub fn send_datagram(&self, data: impl Into<Bytes>) -> Result<()> {
        self.sender
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send_datagram(data.into())
            .map_err(|e| Error::bad_request(format!("datagram not sent: {e:?}")))?;
        self.activity.touch();
        Ok(())
    }

    /// The next datagram of this session; `None` once the session is over.
    pub async fn read_datagram(&self) -> Option<Bytes> {
        let id = self.wt.session_id();
        let mut reader = self.datagrams.lock().await;
        loop {
            let d = reader.read_datagram().await.ok()?;
            if h3_webtransport::SessionId::from(d.stream_id()) == id {
                self.activity.touch();
                let mut payload = d.into_payload();
                return Some(payload.copy_to_bytes(payload.remaining()));
            }
        }
    }

    /// The client's address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

// The `Alive` of a stream is only held: the session's connection stays open
// while a task has one of its streams.
/// A stream in both directions ([`AsyncRead`] + [`AsyncWrite`]).
pub struct BiStream(
    Pin<Box<WtBidi>>,
    Arc<SessionIdle>,
    #[allow(dead_code)] Alive,
);
/// A stream from the client ([`AsyncRead`]).
pub struct RecvStream(
    Pin<Box<WtRecv>>,
    Arc<SessionIdle>,
    #[allow(dead_code)] Alive,
);
/// A stream to the client ([`AsyncWrite`]).
pub struct SendStream(
    Pin<Box<WtSend>>,
    Arc<SessionIdle>,
    #[allow(dead_code)] Alive,
);

impl AsyncRead for BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let poll = self.0.as_mut().poll_read(cx, buf);
        moved(&self.1, poll)
    }
}

impl AsyncWrite for BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = self.0.as_mut().poll_write(cx, buf);
        moved(&self.1, poll)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = self.0.as_mut().poll_flush(cx);
        moved(&self.1, poll)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = self.0.as_mut().poll_shutdown(cx);
        moved(&self.1, poll)
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let poll = self.0.as_mut().poll_read(cx, buf);
        moved(&self.1, poll)
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = self.0.as_mut().poll_write(cx, buf);
        moved(&self.1, poll)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = self.0.as_mut().poll_flush(cx);
        moved(&self.1, poll)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let poll = self.0.as_mut().poll_shutdown(cx);
        moved(&self.1, poll)
    }
}

fn is_session_request(req: &Request<()>) -> bool {
    req.method() == Method::CONNECT
        && req.extensions().get::<h3::ext::Protocol>() == Some(&h3::ext::Protocol::WEB_TRANSPORT)
}

/// An HTTP/3 connection with WebTransport on: requests as usual, until a
/// session request an endpoint accepts takes the connection over.
pub(crate) async fn connection(
    router: Router,
    quic: quinn::Connection,
    mut h3: h3::server::Connection<Conn, Bytes>,
    remote: SocketAddr,
    peer: Option<PeerCertificate>,
    cfg: &Http3Config,
) -> std::result::Result<(), h3::error::ConnectionError> {
    let limit = std::time::Duration::from_secs(cfg.idle_timeout_secs);
    // QUIC `PING`s keep the transport open: without a request (or a
    // session) for `idle_timeout_secs` the connection is closed here.
    let idle = crate::http3::RequestIdle::new();
    let headers = cfg.header_timeout();
    loop {
        let resolver = tokio::select! {
            // Idle first: a client that keeps opening streams cannot hold
            // the close off.
            biased;
            () = idle.idle(limit) => {
                crate::http3::close_idle(&quic, remote);
                return Ok(());
            }
            accepted = h3.accept() => match accepted? {
                Some(resolver) => resolver,
                None => break,
            },
        };
        // A request is open once its headers arrived (within
        // `http.header_read_timeout_secs`, else the stream is reset): a
        // stream that never sends them does not hold the idle close off.
        let resolved = tokio::select! {
            biased;
            () = idle.idle(limit) => {
                crate::http3::close_idle(&quic, remote);
                return Ok(());
            }
            resolved = crate::http3::request_head(resolver, headers, remote) => resolved,
        };
        let (req, stream) = match resolved {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(e) => {
                tracing::debug!(%remote, error = %phurax_core::log::text(&e), "invalid HTTP/3 request");
                continue;
            }
        };
        if !is_session_request(&req) {
            let router = router.clone();
            let peer = peer.clone();
            let busy = idle.busy();
            tokio::spawn(async move {
                let _busy = busy;
                if let Err(e) =
                    crate::http3::request(router, req, stream, remote, peer, limit).await
                {
                    tracing::debug!(%remote, error = %phurax_core::log::text(&e), "HTTP/3 request failed");
                }
            });
            continue;
        }
        match decide(&router, &req, remote, peer.as_ref(), &cfg.webtransport).await {
            Ok(accepted) => {
                let uri = req.uri().clone();
                match Wt::accept(req, stream, h3).await {
                    Ok(wt) => {
                        tracing::info!(target: "phurax::audit", action = "webtransport.session", %remote, client_ip = %remote.ip().to_canonical(), path = uri.path(), "WebTransport session");
                        run(
                            router,
                            quic,
                            Arc::new(wt),
                            accepted,
                            remote,
                            peer,
                            &cfg.webtransport,
                            limit,
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::debug!(%remote, error = %phurax_core::log::text(&e), "WebTransport session failed")
                    }
                }
                return Ok(());
            }
            Err(res) => {
                let (mut send, _recv) = stream.split();
                if let Err(e) = crate::http3::respond(&mut send, res, limit).await {
                    tracing::debug!(%remote, error = %phurax_core::log::text(&e), "HTTP/3 response failed");
                }
            }
        }
    }
    Ok(())
}

/// Runs the session request through the router as a `GET`: the handler if
/// an endpoint accepted it, otherwise the response to send.
async fn decide(
    router: &Router,
    req: &Request<()>,
    remote: SocketAddr,
    peer: Option<&PeerCertificate>,
    cfg: &WebTransportConfig,
) -> std::result::Result<Accepted, Response> {
    let mut parts = Request::builder()
        .method(Method::GET)
        .uri(req.uri().clone())
        .body(())
        .map_err(|_| StatusCode::BAD_REQUEST.into_response())?
        .into_parts()
        .0;
    parts.headers = req.headers().clone();
    crate::http3::prepare(&mut parts, remote, peer);
    if let Some(reason) = cfg.refuse_origin(&parts) {
        // Outside the router, so outside the request scope that gives other
        // audit events their `client_ip`: name it, or every refusal counts
        // against one empty source in the audit trail. The QUIC peer is the
        // client; no proxy forwards QUIC with a header naming another one.
        tracing::warn!(target: "phurax::audit", action = "webtransport.refused", %remote, client_ip = %remote.ip().to_canonical(), reason, "WebTransport session refused");
        return Err(Error::forbidden("WebTransport session from another origin").into_response());
    }
    let slot = Slot(Arc::new(Mutex::new(None)));
    parts.extensions.insert(slot.clone());
    let res = match router
        .clone()
        .oneshot(Request::from_parts(parts, Body::empty()))
        .await
    {
        Ok(res) => res,
        Err(never) => match never {},
    };
    let accepted = slot.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    match accepted {
        Some(h) if res.status().is_success() => Ok(h),
        _ if !res.status().is_success() => Err(res),
        // A plain endpoint answered: it does not take sessions.
        _ => {
            Err(Error::bad_request("this endpoint takes no WebTransport sessions").into_response())
        }
    }
}

/// Feeds the session's streams to the handler and serves the connection's
/// other requests until the handler returns. The connection stays counted
/// (connection limits) until it is closed: when the handler returned and no
/// task holds the session or one of its streams any more, at the
/// credential's expiry, or when the session moved nothing for `idle`, also
/// while tasks the handler gave the session to keep using it. `idle` also
/// bounds each stalled read or write of the connection's other requests.
#[allow(clippy::too_many_arguments)]
async fn run(
    router: Router,
    quic: quinn::Connection,
    wt: Arc<Wt>,
    accepted: Accepted,
    remote: SocketAddr,
    peer: Option<PeerCertificate>,
    cfg: &WebTransportConfig,
    idle: Duration,
) {
    let id = wt.session_id();
    let activity = SessionIdle::new();
    activity.touch();
    let (alive, mut held) = mpsc::channel::<()>(1);
    let (bi_tx, bi) = mpsc::channel(cfg.max_pending_streams);
    let (uni_tx, uni) = mpsc::channel(cfg.max_pending_streams);
    let session = Session {
        wt: wt.clone(),
        bi: tokio::sync::Mutex::new(bi),
        uni: tokio::sync::Mutex::new(uni),
        datagrams: tokio::sync::Mutex::new(wt.datagram_reader()),
        sender: Mutex::new(wt.datagram_sender()),
        remote,
        activity: activity.clone(),
        alive: alive.clone(),
    };
    let expired = expiry(accepted.expires_at);
    tokio::pin!(expired);
    let driver = async {
        loop {
            tokio::select! {
                accepted = wt.accept_bi() => match accepted {
                    // The first frame says whether the stream belongs to a
                    // session or is a plain request; it is read in its own
                    // task, bounded by `idle`, so a client that opens a
                    // stream and sends nothing holds up no other stream.
                    Ok(Some(resolver)) => {
                        let router = router.clone();
                        let peer = peer.clone();
                        let activity = activity.clone();
                        let alive = alive.clone();
                        let bi_tx = bi_tx.clone();
                        tokio::spawn(async move {
                            // A stream that never says what it is does not
                            // count as activity of the session.
                            match tokio::time::timeout(idle, resolver.resolve()).await {
                                Ok(Ok(AcceptedBi::BidiStream(sid, s))) if sid == id => {
                                    activity.touch();
                                    // Full: the stream is dropped, which resets it.
                                    let _ = bi_tx.try_send(BiStream(Box::pin(s), activity.clone(), alive.clone()));
                                }
                                Ok(Ok(AcceptedBi::Request(req, stream))) => {
                                    let _busy = activity.busy();
                                    let _alive = alive;
                                    let _ = other_request(router, req, stream, remote, peer, idle).await;
                                }
                                Ok(Ok(AcceptedBi::BidiStream(..))) | Ok(Err(_)) | Err(_) => {}
                            }
                        });
                    }
                    Ok(None) | Err(_) => break,
                },
                accepted = wt.accept_uni() => match accepted {
                    Ok(Some((sid, s))) if sid == id => {
                        activity.touch();
                        let _ = uni_tx.try_send(RecvStream(Box::pin(s), activity.clone(), alive.clone()));
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                },
            }
        }
    };
    tokio::select! {
        () = &mut expired => {
            close_expired(&quic, remote);
            return;
        }
        () = driver => {}
        () = (accepted.handler)(session) => {}
        // A handler that never returns, on a connection the client keeps
        // open with PINGs, does not hold the session forever.
        () = activity.idle(idle) => {
            tracing::debug!(%remote, "WebTransport session closed: no data for idle_timeout_secs");
            crate::http3::close_idle(&quic, remote);
            return;
        }
    }
    // The handler returned (or the client stopped the session). Tasks it
    // gave the session or a stream to may still use the connection: the
    // credential's expiry and the idle close hold for them too, and the
    // connection stays counted until it is closed.
    drop((alive, bi_tx, uni_tx));
    tokio::select! {
        () = &mut expired => close_expired(&quic, remote),
        () = activity.idle(idle) => {
            tracing::debug!(%remote, "WebTransport session closed: no data for idle_timeout_secs");
            crate::http3::close_idle(&quic, remote);
        }
        // Nothing holds the session any more.
        None = held.recv() => quic.close(crate::http3::NO_ERROR.into(), b"session ended"),
        _ = quic.closed() => {}
    }
}

/// A request on a connection that holds a session: served as usual, but a
/// second session is refused (one per connection).
async fn other_request(
    router: Router,
    req: Request<()>,
    stream: Stream,
    remote: SocketAddr,
    peer: Option<PeerCertificate>,
    stall: std::time::Duration,
) -> std::result::Result<(), h3::error::StreamError> {
    if is_session_request(&req) {
        let (mut send, _recv) = stream.split();
        let res = Error::conflict("one WebTransport session per connection").into_response();
        return crate::http3::respond(&mut send, res, stall).await;
    }
    crate::http3::request(router, req, stream, remote, peer, stall).await
}

#[cfg(test)]
mod tests {

    #[tokio::test(start_paused = true)]
    async fn a_session_ends_when_its_credential_expires() {
        let at = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        tokio::time::timeout(std::time::Duration::from_secs(61), super::expiry(Some(at)))
            .await
            .expect("closed at expiry");
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(3600), super::expiry(None))
                .await
                .is_err(),
            "no expiry without a credential that ends"
        );
    }
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_session_without_data_goes_idle() {
        let limit = Duration::from_secs(30);
        let activity = SessionIdle::new();
        activity.touch();
        let start = tokio::time::Instant::now();
        activity.idle(limit).await;
        assert_eq!(start.elapsed(), limit, "idle after the limit without data");

        // Data moving now and then keeps it open; it goes idle a limit
        // after the last of it.
        let activity = SessionIdle::new();
        let start = tokio::time::Instant::now();
        let feeder = {
            let activity = activity.clone();
            tokio::spawn(async move {
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    activity.touch();
                }
            })
        };
        activity.idle(limit).await;
        assert_eq!(start.elapsed(), Duration::from_secs(200) + limit);
        feeder.await.unwrap();

        // An open request on the connection holds it off; idle a limit
        // after it ends.
        let activity = SessionIdle::new();
        let busy = activity.busy();
        let start = tokio::time::Instant::now();
        assert!(
            tokio::time::timeout(Duration::from_secs(600), activity.idle(limit))
                .await
                .is_err()
        );
        drop(busy);
        activity.idle(limit).await;
        assert!(start.elapsed() >= Duration::from_secs(600) + limit);
    }

    fn parts(origin: Option<&str>) -> Parts {
        let mut b = Request::builder().uri("https://app.example.com:8443/live");
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        b.body(()).unwrap().into_parts().0
    }

    #[test]
    fn origins_are_checked() {
        let cfg = WebTransportConfig {
            allowed_origins: vec!["https://partner.example".into()],
            ..Default::default()
        };
        assert!(cfg.refuse_origin(&parts(None)).is_none(), "not a browser");
        assert!(
            cfg.refuse_origin(&parts(Some("https://app.example.com:8443")))
                .is_none()
        );
        assert!(
            cfg.refuse_origin(&parts(Some("https://partner.example")))
                .is_none()
        );
        for evil in [
            "https://evil.example",
            "http://app.example.com:8443",
            "https://app.example.com",
            "null",
        ] {
            assert!(cfg.refuse_origin(&parts(Some(evil))).is_some(), "{evil}");
        }
        assert!(
            WebTransportConfig {
                allowed_origins: vec!["http://evil".into()],
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}

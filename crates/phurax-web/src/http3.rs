//! HTTP/3 (QUIC) next to HTTP/1.1 and HTTP/2: the same router, on a UDP
//! port, with TLS 1.3 in the application.
//!
//! ```toml
//! [server.http3]
//! enabled = true
//! port = 8443                       # UDP; default: server.port
//! cert_file = "/run/tls/tls.crt"    # PEM chain
//! key_file = "/run/tls/tls.key"     # PEM private key
//! ```
//!
//! Every response over HTTP/1.1 and HTTP/2 announces it with
//! `Alt-Svc: h3=":8443"; ma=86400` (`advertise = false` turns that off,
//! `advertise_port` names the port clients see behind a load balancer).
//!
//! Protection:
//! - TLS 1.3 only (QUIC requires it), with the process's key exchange
//!   policy: post-quantum X25519MLKEM768 first, or only (`[network]
//!   post_quantum = "require"`).
//! - Bounded: concurrent connections (`max_connections`), streams per
//!   connection (`max_streams`), header size (`max_header_bytes`: a
//!   `HEADERS` frame, or any other frame but `DATA`, that declares more is
//!   refused from its length, before it is buffered: the stream is stopped
//!   and reset with `H3_EXCESSIVE_LOAD`), idle
//!   connections close (`idle_timeout_secs`), also when the client keeps
//!   them alive with QUIC `PING`s but has no request open for that long. A
//!   stream counts as an open request only once its headers arrived; one
//!   without complete headers within `http.header_read_timeout_secs` is
//!   reset (`H3_REQUEST_INCOMPLETE`). After the headers, every wait on the
//!   client is bounded by `idle_timeout_secs` too: a request body that
//!   sends nothing for that long fails (`H3_REQUEST_INCOMPLETE`), and a
//!   response the client takes nothing of for that long (no flow-control
//!   credit) is reset (`H3_REQUEST_CANCELLED`); the request then ends and
//!   no longer keeps the connection open.
//! - Flow control: a client may send at most 1 MiB per stream and 2 MiB per
//!   connection ahead of what the server read (quinn's connection window
//!   is unbounded by default). The server keeps at most 2 MiB of response
//!   data per connection the client has not acknowledged (quinn: 10 MB), so
//!   one connection moves at most 2 MiB per round trip. QUIC `DATAGRAM`
//!   frames are refused unless WebTransport is on (nothing else reads
//!   them); with it, at most 64 KiB of datagrams a session has not read are
//!   kept per connection, the oldest dropped first (quinn: 1.25 MB).
//! - Handshakes: one that is not done within `handshake_timeout_secs`
//!   (default 10) is dropped, whatever the client sends meanwhile (QUIC
//!   `PING`s do not extend it). New addresses must prove they can receive
//!   (QUIC retry) once a quarter of the connections are in use or many
//!   handshakes are under way, so a spoofed flood cannot fill the server.
//! - One client address (IPv6: its `http.rate_limit.ipv6_prefix` network)
//!   holds at most `http.max_connections_per_client` connections, together
//!   with its connections over TCP; peers in
//!   `http.rate_limit.trusted_proxies` are exempt. A connection counts once
//!   its address is proven: from its first packet after a QUIC retry,
//!   otherwise once its handshake is done (a client at its share is then
//!   closed with `H3_EXCESSIVE_LOAD`). An address may have one unproven
//!   handshake under way; it takes no place of the share, so a spoofed
//!   packet cannot keep the real client off TCP. Further connections of
//!   that address must prove it first, and the unproven handshake counts
//!   against their share (except for the address's first proven
//!   connection), so unfinished handshakes stay within the share. Past its
//!   share, a proven address is refused.
//! - 0-RTT is off: no replayable early data reaches the endpoints.
//! - Client certificates: `[server.tls] client_auth` and `client_ca_file`
//!   apply here too (and to WebTransport), with the same verifier as over
//!   TCP, so `client_auth = "require"` cannot be bypassed over QUIC; the
//!   verified certificate reaches the request as
//!   [`PeerCertificate`](crate::tls::PeerCertificate), as over TCP.
//! - The certificate and key are read again when their files change (every
//!   `[server.tls] reload_secs`, 60), as over TCP; a broken pair keeps the
//!   old one.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use phurax_core::{Config, Error, Result};
use phurax_http::Router;
use phurax_http::body::Body;
use phurax_http::extract::ConnectInfo;
use phurax_http::http::{HeaderValue, Request, header};
use rustls::pki_types::CertificateDer;
use serde::Deserialize;

use crate::tls::PeerCertificate;

pub(crate) mod frames;

/// `[server.http3]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http3Config {
    /// Turns HTTP/3 on.
    pub enabled: bool,
    /// The UDP port; default: the TCP port (`server.port`).
    pub port: Option<u16>,
    /// The certificate chain (PEM).
    pub cert_file: Option<String>,
    /// The private key (PEM: PKCS#8, PKCS#1 or SEC1).
    pub key_file: Option<String>,
    /// Announce HTTP/3 with `Alt-Svc` on HTTP/1.1 and HTTP/2 responses.
    pub advertise: bool,
    /// The port in `Alt-Svc`, if clients reach it under another one.
    pub advertise_port: Option<u16>,
    /// Concurrent connections at most.
    pub max_connections: usize,
    /// Concurrent request streams per connection.
    pub max_streams: u32,
    /// Size of a request's headers at most.
    pub max_header_bytes: u64,
    /// Idle connections close after this, and a request whose body or
    /// response makes no progress for this long ends.
    pub idle_timeout_secs: u64,
    /// A QUIC handshake (and the HTTP/3 setup after it) not done within
    /// this is dropped.
    pub handshake_timeout_secs: u64,
    /// `[server.http3.webtransport]`.
    #[cfg(feature = "webtransport")]
    pub webtransport: crate::webtransport::WebTransportConfig,
    /// `[server.tls]`, for its client certificate settings.
    #[serde(skip)]
    tls: Option<crate::tls::TlsConfig>,
    /// `[http]`, for the per-client share of the connections.
    #[serde(skip)]
    limits: crate::ConnectionLimits,
    /// The revocation lists of the endpoint's client certificate verifier
    /// (set by [`bind`](Self::bind)): requests check their connection's
    /// certificate against newer ones.
    #[serde(skip)]
    revocation: Arc<Mutex<crate::tls::Revocation>>,
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            port: None,
            cert_file: None,
            key_file: None,
            advertise: true,
            advertise_port: None,
            max_connections: 10_000,
            max_streams: 100,
            max_header_bytes: 64 * 1024,
            idle_timeout_secs: 30,
            handshake_timeout_secs: 10,
            #[cfg(feature = "webtransport")]
            webtransport: Default::default(),
            tls: None,
            limits: crate::ConnectionLimits::default(),
            revocation: Arc::default(),
        }
    }
}

impl Http3Config {
    /// `[server.http3]`, checked: `None` when off.
    pub fn load(config: &Config) -> Result<Option<Self>> {
        let mut cfg: Self = config.get_section("server.http3")?;
        if !cfg.enabled {
            return Ok(None);
        }
        if cfg.cert_file.is_none() || cfg.key_file.is_none() {
            return Err(Error::config(
                "server.http3 needs cert_file and key_file (PEM): QUIC always uses TLS",
            ));
        }
        if cfg.max_connections == 0 || cfg.max_streams == 0 || cfg.max_header_bytes < 1024 {
            return Err(Error::config(
                "server.http3: max_connections and max_streams must be positive, \
                 max_header_bytes at least 1024",
            ));
        }
        if !(1..=600).contains(&cfg.idle_timeout_secs) {
            return Err(Error::config(
                "server.http3.idle_timeout_secs must be 1 to 600",
            ));
        }
        if !(1..=60).contains(&cfg.handshake_timeout_secs) {
            return Err(Error::config(
                "server.http3.handshake_timeout_secs must be 1 to 60",
            ));
        }
        #[cfg(feature = "webtransport")]
        cfg.webtransport.validate()?;
        // The client certificate requirement of `[server.tls]` holds on the
        // QUIC listener too: one that skipped it would bypass mTLS.
        cfg.tls = crate::tls::TlsConfig::load(config)?;
        cfg.limits = crate::ConnectionLimits::load(config)?;
        Ok(Some(cfg))
    }

    /// Uses `limits` (those of the TCP listener) for the per-client share,
    /// so one client address holds its share over TCP and HTTP/3 together
    /// instead of once on each.
    pub fn with_connection_limits(mut self, limits: crate::ConnectionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// How long a request stream may take to send its headers.
    pub(crate) fn header_timeout(&self) -> Duration {
        self.limits.header_read_timeout
    }

    fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }

    #[cfg(feature = "webtransport")]
    fn webtransport(&self) -> bool {
        self.webtransport.enabled
    }

    #[cfg(not(feature = "webtransport"))]
    fn webtransport(&self) -> bool {
        false
    }

    /// The `Alt-Svc` value for UDP port `port`, if announced.
    pub fn alt_svc(&self, port: u16) -> Option<HeaderValue> {
        if !self.advertise {
            return None;
        }
        let port = self.advertise_port.unwrap_or(port);
        HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).ok()
    }

    fn tls(&self) -> Result<rustls::ServerConfig> {
        let provider = phurax_core::net::tls_provider();
        // Read again when the files change, every `[server.tls]
        // reload_secs` (60), as over TCP: a rotated certificate takes effect
        // on QUIC without a restart.
        let every = self.tls.as_ref().map_or(60, |t| t.reload_secs);
        let resolver = crate::tls::Reloading::watched(
            self.cert_file.clone().unwrap_or_default().into(),
            self.key_file.clone().unwrap_or_default().into(),
            provider.clone(),
            "server.http3",
            Duration::from_secs(every),
        )?;
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::config(format!("server.http3: {e}")))?;
        let (verifier, revocation) = match &self.tls {
            Some(tls) => tls.client_verifier_with_revocation(provider)?,
            None => (None, crate::tls::Revocation::default()),
        };
        *self.revocation.lock().unwrap_or_else(|e| e.into_inner()) = revocation;
        let client_auth = verifier.is_some();
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut tls = builder.with_cert_resolver(resolver);
        if client_auth {
            crate::tls::without_resumption(&mut tls);
        }
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.max_early_data_size = 0;
        Ok(tls)
    }

    /// Binds the UDP socket on `addr` (port replaced by `port` if set).
    pub fn bind(&self, addr: SocketAddr) -> Result<quinn::Endpoint> {
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(self.tls()?)
            .map_err(|e| Error::config(format!("server.http3: {e}")))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));
        server.transport_config(Arc::new(self.transport()?));
        let addr = SocketAddr::new(addr.ip(), self.port.unwrap_or(addr.port()));
        quinn::Endpoint::server(server, addr)
            .map_err(|e| Error::config(format!("server.http3: cannot listen on udp {addr}: {e}")))
    }

    /// The QUIC transport settings of every connection.
    fn transport(&self) -> Result<quinn::TransportConfig> {
        let mut transport = quinn::TransportConfig::default();
        transport
            // Unread request data, as over HTTP/2 (1 MiB per stream and
            // per connection there): quinn's connection window is
            // unbounded by default.
            .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
            .receive_window(RECEIVE_WINDOW.into())
            // Response data the client has not acknowledged yet: quinn
            // keeps 10 MB per connection by default.
            .send_window(SEND_WINDOW.into())
            // QUIC `DATAGRAM` frames: only WebTransport reads them. Without
            // it none are accepted (quinn buffers 1.25 MB per connection by
            // default, which nothing would read); with it, those a session
            // does not read are bounded, the oldest dropped first.
            .datagram_receive_buffer_size(self.webtransport().then_some(DATAGRAM_BUFFER))
            .datagram_send_buffer_size(DATAGRAM_BUFFER)
            .max_concurrent_bidi_streams(self.max_streams.into())
            // Clients open control and QPACK streams: three are enough,
            // plus WebTransport's own.
            .max_concurrent_uni_streams(if self.webtransport() {
                (3 + self.max_streams).into()
            } else {
                3u32.into()
            })
            .max_idle_timeout(Some(
                Duration::from_secs(self.idle_timeout_secs)
                    .try_into()
                    .map_err(Error::internal)?,
            ));
        Ok(transport)
    }
}

/// Bytes a client may send on one stream ahead of what the server read.
const STREAM_RECEIVE_WINDOW: u32 = 1 << 20;

/// Bytes a client may send on all streams of a connection ahead of what
/// the server read.
const RECEIVE_WINDOW: u32 = 2 << 20;

/// Bytes of response data per connection the client has not acknowledged
/// yet, as many as it may send ahead.
const SEND_WINDOW: u32 = 2 << 20;

/// Bytes of WebTransport datagrams buffered per connection, in each
/// direction: about 40 full-size ones (1452 bytes at most on the path).
const DATAGRAM_BUFFER: usize = 64 << 10;

/// `H3_NO_ERROR`: closed without a fault (idle).
pub(crate) const NO_ERROR: u32 = 0x0100;

/// `H3_EXCESSIVE_LOAD`: the client holds its share of the connections.
const EXCESSIVE_LOAD: u32 = 0x0107;

/// What happens to a new QUIC connection.
#[derive(Debug, PartialEq, Eq)]
enum Admit<S> {
    /// Handshake now, counted against the client's share by this slot
    /// (`None`: not limited, a trusted proxy).
    Accept(Option<S>),
    /// Handshake now with an address not proven yet (its source may be
    /// spoofed): not counted against the client's share, which it would
    /// take from the real client's TCP connections too, but as the one
    /// unproven handshake of its address. It takes a place of the share
    /// once the handshake is done (that proves the address).
    Unproven,
    /// The address must prove it can receive first (QUIC retry).
    Retry,
    /// Refused: the proven address holds its share.
    Refuse,
}

/// Decides on a new connection from `share`'s client while `open`
/// connections (handshakes included) and `pending` handshakes are under
/// way. `held` says how many places of its share the client holds (over
/// TCP and HTTP/3), `unproven` how many unproven handshakes it has under
/// way, and `take` claims a place of its share.
#[allow(clippy::too_many_arguments)]
fn admit<S>(
    cfg: &Http3Config,
    validated: bool,
    open: usize,
    pending: usize,
    share: Option<(std::net::IpAddr, usize)>,
    held: impl Fn(std::net::IpAddr) -> usize,
    unproven: impl Fn(std::net::IpAddr) -> usize,
    take: impl FnOnce(std::net::IpAddr, usize) -> Option<S>,
) -> Admit<S> {
    if !validated {
        // Proof first when the server is busy, when many handshakes are
        // under way, or when the address already holds a connection or an
        // unproven handshake: a spoofed source then holds at most one
        // unproven handshake per address, and none of its share.
        let busy = open >= cfg.max_connections / 4 || pending >= (cfg.max_connections / 16).max(16);
        if busy || share.is_some_and(|(key, _)| held(key) > 0 || unproven(key) > 0) {
            return Admit::Retry;
        }
        return match share {
            None => Admit::Accept(None),
            Some(_) => Admit::Unproven,
        };
    }
    match share {
        None => Admit::Accept(None),
        Some((key, max)) => {
            let held = held(key);
            // The address's unproven handshake (possibly a spoofed one)
            // counts here, so unfinished handshakes stay within the share,
            // but never against its first proven connection, and never
            // over TCP.
            if held > 0 && held + unproven(key) >= max {
                return Admit::Refuse;
            }
            match take(key, max) {
                Some(slot) => Admit::Accept(Some(slot)),
                None => Admit::Refuse,
            }
        }
    }
}

/// Serves `router` over HTTP/3 on `endpoint` until `shutdown` resolves.
pub async fn serve(
    router: Router,
    endpoint: quinn::Endpoint,
    cfg: Http3Config,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    let pending = Arc::new(AtomicUsize::new(0));
    let shares = cfg.limits.shares.clone();
    // Unproven handshakes per client address: at most one each, and not
    // counted against the share (which TCP uses too).
    let unproven = Arc::new(crate::server::Clients::default());
    let cfg = Arc::new(cfg);
    // Every request checks its connection's certificate again: one that
    // expired or was revoked since the handshake is refused.
    let router = router.layer(phurax_http::middleware::from_fn(
        crate::tls::refuse_ended_certificate,
    ));
    tokio::pin!(shutdown);
    loop {
        let incoming = tokio::select! {
            incoming = endpoint.accept() => incoming,
            () = &mut shutdown => break,
        };
        let Some(incoming) = incoming else { break };
        let n = open.load(Ordering::Relaxed);
        if n >= cfg.max_connections {
            incoming.refuse();
            continue;
        }
        let remote = incoming.remote_address();
        let share = cfg.client_share(remote);
        let admitted = admit(
            &cfg,
            incoming.remote_address_validated(),
            n,
            pending.load(Ordering::Relaxed),
            share,
            |key| shares.clients.open(key),
            |key| unproven.open(key),
            |key, max| shares.clients.take(key, max),
        );
        let (slot, unproven_slot) = match admitted {
            Admit::Accept(slot) => (slot, None),
            Admit::Unproven => match share.and_then(|(key, _)| unproven.take(key, 1)) {
                Some(u) => (None, Some(u)),
                None => {
                    if let Err(e) = incoming.retry() {
                        tracing::debug!(error = %e, "QUIC retry failed");
                    }
                    continue;
                }
            },
            Admit::Retry => {
                if let Err(e) = incoming.retry() {
                    tracing::debug!(error = %e, "QUIC retry failed");
                }
                continue;
            }
            Admit::Refuse => {
                if let Some((key, max)) = share {
                    shares.at_limit(key, remote.ip().to_canonical(), max, "http3");
                }
                incoming.refuse();
                continue;
            }
        };
        let router = router.clone();
        let cfg = cfg.clone();
        let open = open.clone();
        let pending = pending.clone();
        let shares = shares.clone();
        open.fetch_add(1, Ordering::Relaxed);
        pending.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            // Taken before the handshake: a reload during it is checked
            // again on the first request.
            let verified_at = cfg.revocation().generation();
            // The handshake has its own deadline: QUIC's idle timer is
            // reset by every packet, PINGs included.
            let handshake = tokio::time::timeout(cfg.handshake_timeout(), incoming).await;
            pending.fetch_sub(1, Ordering::Relaxed);
            let mut slot = slot;
            match handshake {
                Ok(Ok(conn)) => {
                    // A finished handshake proves the address: only now
                    // does an unproven one take a place of its share.
                    let proven = unproven_slot.is_some();
                    drop(unproven_slot);
                    if proven && let Some((key, max)) = share {
                        slot = shares.clients.take(key, max);
                        if slot.is_none() {
                            shares.at_limit(key, remote.ip().to_canonical(), max, "http3");
                            conn.close(EXCESSIVE_LOAD.into(), b"too many connections");
                        }
                    }
                    if (!proven || slot.is_some())
                        && let Err(e) = connection(router, conn, remote, &cfg, verified_at).await
                    {
                        tracing::debug!(%remote, error = %phurax_core::log::text(&e), "HTTP/3 connection ended");
                    }
                }
                Ok(Err(e)) => {
                    tracing::debug!(%remote, error = %phurax_core::log::text(&e), "QUIC handshake failed")
                }
                // Dropping the handshake closes it.
                Err(_) => tracing::debug!(%remote, "QUIC handshake not done in time"),
            }
            drop(slot);
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
    endpoint.close(0u32.into(), b"shutting down");
    endpoint.wait_idle().await;
    Ok(())
}

impl Http3Config {
    fn revocation(&self) -> crate::tls::Revocation {
        self.revocation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The client key of `remote` and its share of the connections, or
    /// `None` when it is not limited (off, or a trusted proxy).
    fn client_share(&self, remote: SocketAddr) -> Option<(std::net::IpAddr, usize)> {
        let max = self.limits.max_connections_per_client;
        let peer = remote.ip().to_canonical();
        if max == 0 || phurax_core::net::is_trusted_proxy(&self.limits.trusted_proxies, peer) {
            return None;
        }
        Some((
            crate::hardening::rate_key(peer, self.limits.ipv6_prefix),
            max,
        ))
    }
}

/// Whether an HTTP/3 connection has a request open, and since when it has
/// had none: QUIC `PING`s keep the transport alive, so a connection without
/// requests is closed by this instead.
#[derive(Debug)]
pub(crate) struct RequestIdle(Mutex<(usize, tokio::time::Instant)>);

/// One open request; the connection counts as busy until it is dropped.
pub(crate) struct Busy(Arc<RequestIdle>);

impl RequestIdle {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new((0, tokio::time::Instant::now()))))
    }

    pub(crate) fn busy(self: &Arc<Self>) -> Busy {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).0 += 1;
        Busy(self.clone())
    }

    /// Resolves once no request has been open for `limit`.
    pub(crate) async fn idle(&self, limit: Duration) {
        loop {
            let wait = {
                let (open, since) = *self.0.lock().unwrap_or_else(|e| e.into_inner());
                if open > 0 {
                    limit
                } else {
                    let left =
                        (since + limit).saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        return;
                    }
                    left
                }
            };
            tokio::time::sleep(wait).await;
        }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        state.0 = state.0.saturating_sub(1);
        state.1 = tokio::time::Instant::now();
    }
}

/// Closes `conn` for having no request open for `idle_timeout_secs`.
pub(crate) fn close_idle(conn: &quinn::Connection, remote: SocketAddr) {
    tracing::debug!(%remote, "HTTP/3 connection closed: no request for idle_timeout_secs");
    conn.close(NO_ERROR.into(), b"idle");
}

async fn connection(
    router: Router,
    conn: quinn::Connection,
    remote: SocketAddr,
    cfg: &Http3Config,
    verified_at: u64,
) -> std::result::Result<(), h3::error::ConnectionError> {
    let mut builder = h3::server::builder();
    builder.max_field_section_size(cfg.max_header_bytes);
    if cfg.webtransport() {
        builder
            .enable_webtransport(true)
            .enable_extended_connect(true)
            .enable_datagram(true)
            .max_webtransport_sessions(1);
    }
    let peer = peer_certificate(&conn, &cfg.revocation(), verified_at);
    let quic = conn.clone();
    // The HTTP/3 setup is part of the handshake's time.
    let Ok(h3) = tokio::time::timeout(
        cfg.handshake_timeout(),
        builder.build(frames::Limited::new(conn, cfg.max_header_bytes)),
    )
    .await
    else {
        quic.close(NO_ERROR.into(), b"setup not done in time");
        return Ok(());
    };
    let mut h3 = h3?;
    #[cfg(feature = "webtransport")]
    if cfg.webtransport() {
        return crate::webtransport::connection(router, quic, h3, remote, peer, cfg).await;
    }
    let limit = Duration::from_secs(cfg.idle_timeout_secs);
    let headers = cfg.header_timeout();
    let idle = RequestIdle::new();
    loop {
        let resolver = tokio::select! {
            // Idle first: a client that keeps opening streams cannot hold
            // the close off.
            biased;
            () = idle.idle(limit) => {
                close_idle(&quic, remote);
                return Ok(());
            }
            accepted = h3.accept() => match accepted? {
                Some(resolver) => resolver,
                None => break,
            },
        };
        let router = router.clone();
        let peer = peer.clone();
        let idle = idle.clone();
        tokio::spawn(async move {
            // A request is open once its headers arrived: a stream that
            // never sends them does not keep the connection from idling.
            match request_head(resolver, headers, remote).await {
                Ok(Some((req, stream))) => {
                    let _busy = idle.busy();
                    if let Err(e) = request(router, req, stream, remote, peer, limit).await {
                        tracing::debug!(%remote, error = %phurax_core::log::text(&e), "HTTP/3 request failed");
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(%remote, error = %phurax_core::log::text(&e), "invalid HTTP/3 request")
                }
            }
        });
    }
    Ok(())
}

pub(crate) type Resolver = h3::server::RequestResolver<frames::Limited, Bytes>;

/// `H3_REQUEST_INCOMPLETE`: the stream ended (or stalled) before its headers.
const REQUEST_INCOMPLETE: u64 = 0x010d;

/// The request headers of a new stream, or `None` when they did not arrive
/// within `within` (`http.header_read_timeout_secs`): the stream is then
/// reset (`H3_REQUEST_INCOMPLETE`).
pub(crate) async fn request_head(
    mut resolver: Resolver,
    within: Duration,
    remote: SocketAddr,
) -> std::result::Result<Option<(Request<()>, Stream)>, h3::error::StreamError> {
    use h3::quic::SendStream as _;
    let deadline = tokio::time::Instant::now() + within;
    let first = tokio::time::timeout_at(
        deadline,
        std::future::poll_fn(|cx| resolver.frame_stream.poll_next(cx)),
    )
    .await;
    let Ok(first) = first else {
        tracing::debug!(%remote, "HTTP/3 request headers did not arrive in time");
        resolver.frame_stream.reset(REQUEST_INCOMPLETE);
        return Ok(None);
    };
    let resolved = resolver.accept_with_frame(first)?;
    match tokio::time::timeout_at(deadline, resolved.resolve()).await {
        Ok(r) => r.map(Some),
        Err(_) => {
            tracing::debug!(%remote, "HTTP/3 request headers did not arrive in time");
            Ok(None)
        }
    }
}

/// The verified client certificate of a QUIC connection, if it sent one.
fn peer_certificate(
    conn: &quinn::Connection,
    revocation: &crate::tls::Revocation,
    verified_at: u64,
) -> Option<PeerCertificate> {
    let identity = conn.peer_identity()?;
    let chain = identity.downcast_ref::<Vec<CertificateDer<'static>>>()?;
    PeerCertificate::from_chain(chain, revocation, verified_at)
}

pub(crate) type Stream =
    h3::server::RequestStream<frames::BidiStream<h3_quinn::BidiStream<Bytes>>, Bytes>;
pub(crate) type SendHalf = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// What every request over HTTP/3 gets: `Host` from `:authority` (endpoints
/// read `Host`), the client address and its verified certificate.
pub(crate) fn prepare(
    parts: &mut phurax_http::http::request::Parts,
    remote: SocketAddr,
    peer: Option<&PeerCertificate>,
) {
    if !parts.headers.contains_key(header::HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(v) = HeaderValue::from_str(authority.as_str())
    {
        parts.headers.insert(header::HOST, v);
    }
    parts.extensions.insert(ConnectInfo(remote));
    // h3 sets it too; the client address relies on it (forwarding headers
    // are not read over HTTP/3).
    parts.version = phurax_http::http::Version::HTTP_3;
    // Only the listener sets it: a value from elsewhere never stays.
    parts.extensions.remove::<PeerCertificate>();
    parts
        .extensions
        .remove::<phurax_core::ClientCertThumbprint>();
    if let Some(peer) = peer {
        parts.extensions.insert(peer.thumbprint().clone());
        parts.extensions.insert(peer.clone());
    }
}

/// Serves one request. `stall` (`idle_timeout_secs`) bounds every wait on
/// the client: a request body that sends nothing for that long fails (the
/// stream is stopped with `H3_REQUEST_INCOMPLETE`), and a response the
/// client takes nothing of for that long is reset (`H3_REQUEST_CANCELLED`),
/// so a stalled request does not keep its connection busy (QUIC `PING`s
/// keep the transport open). Waits on the handler are not bounded here
/// (`http.request_timeout_secs` does that).
pub(crate) async fn request(
    router: Router,
    req: Request<()>,
    stream: Stream,
    remote: SocketAddr,
    peer: Option<PeerCertificate>,
    stall: Duration,
) -> std::result::Result<(), h3::error::StreamError> {
    let (mut send, recv) = stream.split();
    let (mut parts, ()) = req.into_parts();
    prepare(&mut parts, remote, peer.as_ref());
    let body = futures_util::stream::unfold(Some(recv), move |recv| async move {
        let mut recv = recv?;
        match tokio::time::timeout(stall, recv.recv_data()).await {
            Ok(Ok(Some(mut chunk))) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                Some((Ok::<_, BodyError>(bytes), Some(recv)))
            }
            Ok(Ok(None)) => None,
            Ok(Err(e)) => Some((Err(e.into()), None)),
            Err(_) => {
                tracing::debug!(%remote, "HTTP/3 request body stalled for idle_timeout_secs");
                recv.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                Some((Err("request body stalled".into()), None))
            }
        }
    });
    let req = Request::from_parts(parts, Body::from_stream(body));
    let res = match router.oneshot(req).await {
        Ok(res) => res,
        Err(never) => match never {},
    };
    respond(&mut send, res, stall).await
}

type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// Sends `res` (head, body, trailers) on `send`; a write the client takes
/// nothing of for `stall` resets the stream (`H3_REQUEST_CANCELLED`).
pub(crate) async fn respond(
    send: &mut SendHalf,
    res: phurax_http::response::Response,
    stall: Duration,
) -> std::result::Result<(), h3::error::StreamError> {
    /// Resets the stream when the client did not take a write in time.
    macro_rules! within {
        ($write:expr) => {
            match tokio::time::timeout(stall, $write).await {
                Ok(r) => r?,
                Err(_) => {
                    tracing::debug!("HTTP/3 response stalled for idle_timeout_secs");
                    send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    return Ok(());
                }
            }
        };
    }
    let (parts, mut body) = res.into_parts();
    within!(send.send_response(phurax_http::http::Response::from_parts(parts, ())));
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            // The body failed midway: end the stream with an error.
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return Ok(());
        };
        match frame.into_data() {
            Ok(data) => within!(send.send_data(data)),
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    within!(send.send_trailers(trailers));
                    return Ok(());
                }
            }
        }
    }
    within!(send.finish());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_checked() {
        let on = |extra: &str| {
            Config::from_toml_str(
                &format!("[server.http3]\nenabled = true\n{extra}"),
                phurax_core::Profile::Test,
            )
            .unwrap()
        };
        assert!(
            Http3Config::load(&on("")).is_err(),
            "needs certificate and key"
        );
        assert!(
            Http3Config::load(&on("cert_file = \"a\"\nkey_file = \"b\"\nmax_streams = 0")).is_err()
        );
        assert!(
            Http3Config::load(&on(
                "cert_file = \"a\"\nkey_file = \"b\"\nhandshake_timeout_secs = 0"
            ))
            .is_err()
        );
        let cfg = Http3Config::load(&on("cert_file = \"a\"\nkey_file = \"b\""))
            .unwrap()
            .unwrap();
        assert!(
            cfg.bind("127.0.0.1:0".parse().unwrap()).is_err(),
            "missing files"
        );
        assert_eq!(cfg.alt_svc(8443).unwrap(), "h3=\":8443\"; ma=86400");
        let off = Config::from_toml_str("", phurax_core::Profile::Test).unwrap();
        assert!(Http3Config::load(&off).unwrap().is_none());
    }

    /// Unread request data is bounded per stream and per connection as
    /// over HTTP/2 (1 MiB each there), not by quinn's default connection
    /// window (`VarInt::MAX`).
    #[test]
    fn receive_windows_are_bounded() {
        let transport = format!("{:?}", Http3Config::default().transport().unwrap());
        assert!(
            transport.contains("stream_receive_window: 1048576,"),
            "{transport}"
        );
        assert!(
            transport.contains(" receive_window: 2097152,"),
            "{transport}"
        );
    }

    /// Without WebTransport nothing reads QUIC `DATAGRAM` frames: none are
    /// accepted (quinn's default buffers 1.25 MB of them per connection,
    /// beyond the receive window). Unacknowledged response data is bounded
    /// too (quinn's default: 10 MB per connection).
    #[test]
    fn datagrams_and_send_data_are_bounded() {
        let transport = format!("{:?}", Http3Config::default().transport().unwrap());
        assert!(
            transport.contains("datagram_receive_buffer_size: None,"),
            "{transport}"
        );
        assert!(transport.contains("send_window: 2097152,"), "{transport}");
    }

    /// With WebTransport, datagrams a session does not read are bounded
    /// (the oldest are dropped), far below quinn's default.
    #[cfg(feature = "webtransport")]
    #[test]
    fn webtransport_datagrams_are_bounded() {
        let mut cfg = Http3Config::default();
        cfg.webtransport.enabled = true;
        let transport = format!("{:?}", cfg.transport().unwrap());
        assert!(
            transport.contains("datagram_receive_buffer_size: Some(65536),"),
            "{transport}"
        );
        assert!(
            transport.contains("datagram_send_buffer_size: 65536,"),
            "{transport}"
        );
    }

    /// An unproven address (its source may be spoofed) handshakes without
    /// a place of its client's share, which TCP uses too: at most one such
    /// handshake per address, a second one proves itself first. Proven
    /// connections take a place at once, and the unproven handshake counts
    /// against the share for them (not for the first one).
    #[test]
    fn unproven_handshakes_take_no_place_of_the_share() {
        let cfg = Http3Config::default();
        let shares = crate::ClientShares::default();
        let unproven = Arc::new(crate::server::Clients::default());
        let key: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let share = Some((key, 2));
        let decide = |validated: bool, open: usize, pending: usize| {
            admit(
                &cfg,
                validated,
                open,
                pending,
                share,
                |k| shares.clients.open(k),
                |k| unproven.open(k),
                |k, max| shares.clients.take(k, max),
            )
        };
        // First packet of an unproven address: a handshake, no place.
        assert_eq!(decide(false, 0, 0).map_debug(), Admit::Unproven);
        let first = unproven.take(key, 1).unwrap();
        assert_eq!(shares.clients.open(key), 0, "the share is untouched");
        // The next one from there proves its address first.
        assert_eq!(decide(false, 1, 1).map_debug(), Admit::Retry);
        // A proven one takes a place, also beside the unproven handshake
        // when it is the address's first (a spoofed packet cannot keep the
        // real client out)...
        let second = match decide(true, 1, 1) {
            Admit::Accept(Some(slot)) => slot,
            other => panic!("{:?}", other.map_debug()),
        };
        assert_eq!(shares.clients.open(key), 1);
        // ... and unfinished handshakes stay within the share.
        assert_eq!(decide(true, 2, 2).map_debug(), Admit::Refuse);
        drop(first);
        let third = match decide(true, 1, 1) {
            Admit::Accept(Some(slot)) => slot,
            other => panic!("{:?}", other.map_debug()),
        };
        assert_eq!(decide(true, 2, 2).map_debug(), Admit::Refuse);
        // An address that holds a place proves itself before a handshake.
        assert_eq!(decide(false, 2, 2).map_debug(), Admit::Retry);
        drop((second, third));
        // Many connections or handshakes: every unproven address proves
        // itself first; a proven one is let in.
        let other: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        let fresh = |validated: bool, open: usize, pending: usize| {
            admit(
                &cfg,
                validated,
                open,
                pending,
                Some((other, 2)),
                |k| shares.clients.open(k),
                |k| unproven.open(k),
                |k, max| shares.clients.take(k, max),
            )
            .map_debug()
        };
        assert_eq!(fresh(false, cfg.max_connections / 4, 0), Admit::Retry);
        assert_eq!(fresh(false, 100, cfg.max_connections / 16), Admit::Retry);
        assert_eq!(
            fresh(true, 100, cfg.max_connections / 16),
            Admit::Accept(Some(()))
        );
        // Trusted proxies (no share) are not counted.
        assert_eq!(
            admit(&cfg, false, 0, 0, None, |_| 0, |_| 0, |_, _| None::<()>),
            Admit::Accept(None)
        );
    }

    impl<S> Admit<S> {
        fn map_debug(self) -> Admit<()> {
            match self {
                Admit::Accept(s) => Admit::Accept(s.map(|_| ())),
                Admit::Unproven => Admit::Unproven,
                Admit::Retry => Admit::Retry,
                Admit::Refuse => Admit::Refuse,
            }
        }
    }

    /// `[server.tls] client_auth` holds on the QUIC listener too: the client
    /// CA is part of its TLS setup (a missing one stops the start, where the
    /// listener used to accept clients without a certificate).
    #[test]
    fn client_auth_of_server_tls_applies() {
        let dir = std::env::temp_dir().join(format!("phurax-h3-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("no-such-ca.crt");
        let toml = format!(
            "[server.tls]\ncert_file = \"a\"\nkey_file = \"b\"\nclient_auth = \"require\"\n\
             client_ca_file = \"{}\"\n[server.http3]\nenabled = true\ncert_file = \"a\"\n\
             key_file = \"b\"\n",
            missing.display()
        );
        let config = Config::from_toml_str(&toml, phurax_core::Profile::Test).unwrap();
        let cfg = Http3Config::load(&config).unwrap().unwrap();
        let tls = cfg.tls.as_ref().expect("server.tls is read for HTTP/3");
        assert_eq!(tls.client_auth, crate::tls::ClientAuth::Require);
        let e = tls
            .client_verifier_with_revocation(phurax_core::net::tls_provider())
            .expect_err("the client CA is loaded for HTTP/3");
        assert!(e.to_string().contains("client_ca_file"), "{e}");

        // `client_auth` without a CA: refused as for TCP.
        let config = Config::from_toml_str(
            "[server.tls]\ncert_file = \"a\"\nkey_file = \"b\"\nclient_auth = \"require\"\n\
             [server.http3]\nenabled = true\ncert_file = \"a\"\nkey_file = \"b\"\n",
            phurax_core::Profile::Test,
        )
        .unwrap();
        let e = Http3Config::load(&config).unwrap_err();
        assert!(e.to_string().contains("client_ca_file"), "{e}");
    }
}

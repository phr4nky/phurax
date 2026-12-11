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
//!   connection (`max_streams`), header size (`max_header_bytes`), idle
//!   connections close (`idle_timeout_secs`), also when the client keeps
//!   them alive with QUIC `PING`s but has no request open for that long.
//!   New addresses must prove they can receive (QUIC retry) once a quarter
//!   of the connections are in use, so a spoofed flood cannot fill the
//!   server.
//! - One client address (IPv6: its `http.rate_limit.ipv6_prefix` network)
//!   holds at most `http.max_connections_per_client` connections, as over
//!   TCP; peers in `http.rate_limit.trusted_proxies` are exempt. A client
//!   is counted once its handshake is done (its address is proven then, so
//!   a spoofed address cannot use up another client's share); past its
//!   share, new connections are closed (`H3_EXCESSIVE_LOAD`).
//! - 0-RTT is off: no replayable early data reaches the endpoints.
//! - Client certificates: `[server.tls] client_auth` and `client_ca_file`
//!   apply here too (and to WebTransport), with the same verifier as over
//!   TCP, so `client_auth = "require"` cannot be bypassed over QUIC; the
//!   verified certificate reaches the request as
//!   [`PeerCertificate`](crate::tls::PeerCertificate), as over TCP.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, header};
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use phurax_core::{Config, Error, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use tower::ServiceExt;

use crate::tls::PeerCertificate;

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
    /// Idle connections close after this.
    pub idle_timeout_secs: u64,
    /// `[server.http3.webtransport]`.
    #[cfg(feature = "webtransport")]
    pub webtransport: crate::webtransport::WebTransportConfig,
    /// `[server.tls]`, for its client certificate settings.
    #[serde(skip)]
    tls: Option<crate::tls::TlsConfig>,
    /// `[http]`, for the per-client share of the connections.
    #[serde(skip)]
    limits: crate::ConnectionLimits,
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
            #[cfg(feature = "webtransport")]
            webtransport: Default::default(),
            tls: None,
            limits: crate::ConnectionLimits::default(),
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
        #[cfg(feature = "webtransport")]
        cfg.webtransport.validate()?;
        // The client certificate requirement of `[server.tls]` holds on the
        // QUIC listener too: one that skipped it would bypass mTLS.
        cfg.tls = crate::tls::TlsConfig::load(config)?;
        cfg.limits = crate::ConnectionLimits::load(config)?;
        Ok(Some(cfg))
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
        let read = |key: &str, path: &str| {
            std::fs::read(path)
                .map_err(|e| Error::config(format!("server.http3.{key}: cannot read {path}: {e}")))
        };
        let cert_file = self.cert_file.as_deref().unwrap_or_default();
        let key_file = self.key_file.as_deref().unwrap_or_default();
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&read("cert_file", cert_file)?)
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| {
                    Error::config("server.http3.cert_file is not a PEM certificate chain")
                })?;
        if certs.is_empty() {
            return Err(Error::config("server.http3.cert_file holds no certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(&read("key_file", key_file)?)
            .map_err(|_| Error::config("server.http3.key_file is not a PEM private key"))?;
        let provider = phurax_core::net::tls_provider();
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Error::config(format!("server.http3: {e}")))?;
        let verifier = match &self.tls {
            Some(tls) => tls.client_verifier(provider)?,
            None => None,
        };
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut tls = builder
            .with_single_cert(certs, key)
            .map_err(|e| Error::config(format!("server.http3: certificate and key: {e}")))?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.max_early_data_size = 0;
        Ok(tls)
    }

    /// Binds the UDP socket on `addr` (port replaced by `port` if set).
    pub fn bind(&self, addr: SocketAddr) -> Result<quinn::Endpoint> {
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(self.tls()?)
            .map_err(|e| Error::config(format!("server.http3: {e}")))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut transport = quinn::TransportConfig::default();
        transport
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
        server.transport_config(Arc::new(transport));
        let addr = SocketAddr::new(addr.ip(), self.port.unwrap_or(addr.port()));
        quinn::Endpoint::server(server, addr)
            .map_err(|e| Error::config(format!("server.http3: cannot listen on udp {addr}: {e}")))
    }
}

/// `H3_EXCESSIVE_LOAD`: the client has too many connections open.
const EXCESSIVE_LOAD: u32 = 0x0107;
/// `H3_NO_ERROR`: closed without a fault (idle).
const NO_ERROR: u32 = 0x0100;

/// Serves `router` over HTTP/3 on `endpoint` until `shutdown` resolves.
pub async fn serve(
    router: Router,
    endpoint: quinn::Endpoint,
    cfg: Http3Config,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let open = Arc::new(AtomicUsize::new(0));
    let clients = Arc::new(crate::server::Clients::default());
    let warned = Arc::new(Mutex::new(crate::server::WarnedClients::default()));
    let cfg = Arc::new(cfg);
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
        if let Some((key, max)) = share
            && clients.open(key) >= max
        {
            if incoming.remote_address_validated() {
                // A proven address past its share: refused before the
                // handshake costs anything.
                at_share(&warned, key, remote, max);
                incoming.refuse();
            } else if let Err(e) = incoming.retry() {
                // Unproven: it may be spoofed, so it must prove it first.
                tracing::debug!(error = %e, "QUIC retry failed");
            }
            continue;
        }
        if n >= cfg.max_connections / 4 && !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                tracing::debug!(error = %e, "QUIC retry failed");
            }
            continue;
        }
        let router = router.clone();
        let cfg = cfg.clone();
        let open = open.clone();
        let clients = clients.clone();
        let warned = warned.clone();
        open.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    // Counted once the handshake proved the address.
                    let slot = match share {
                        Some((key, max)) => match clients.take(key, max) {
                            Some(slot) => Some(slot),
                            None => {
                                at_share(&warned, key, remote, max);
                                conn.close(
                                    EXCESSIVE_LOAD.into(),
                                    b"too many connections from this client",
                                );
                                open.fetch_sub(1, Ordering::Relaxed);
                                return;
                            }
                        },
                        None => None,
                    };
                    if let Err(e) = connection(router, conn, remote, &cfg).await {
                        tracing::debug!(%remote, error = %e, "HTTP/3 connection ended");
                    }
                    drop(slot);
                }
                Err(e) => tracing::debug!(%remote, error = %e, "QUIC handshake failed"),
            }
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
    endpoint.close(0u32.into(), b"shutting down");
    endpoint.wait_idle().await;
    Ok(())
}

impl Http3Config {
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

fn at_share(
    warned: &Mutex<crate::server::WarnedClients>,
    key: std::net::IpAddr,
    remote: SocketAddr,
    max: usize,
) {
    let mut warned = warned.lock().unwrap_or_else(|e| e.into_inner());
    crate::server::at_client_limit(&mut warned, key, remote.ip().to_canonical(), max, "http3");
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
    let peer = peer_certificate(&conn);
    let quic = conn.clone();
    let mut h3 = builder.build(h3_quinn::Connection::new(conn)).await?;
    #[cfg(feature = "webtransport")]
    if cfg.webtransport() {
        return crate::webtransport::connection(router, quic, h3, remote, peer, cfg).await;
    }
    let limit = Duration::from_secs(cfg.idle_timeout_secs);
    let idle = RequestIdle::new();
    loop {
        let resolver = tokio::select! {
            accepted = h3.accept() => match accepted? {
                Some(resolver) => resolver,
                None => break,
            },
            () = idle.idle(limit) => {
                close_idle(&quic, remote);
                return Ok(());
            }
        };
        let router = router.clone();
        let peer = peer.clone();
        let busy = idle.busy();
        tokio::spawn(async move {
            let _busy = busy;
            // Request headers arrive within the idle timeout or not at all.
            match tokio::time::timeout(limit, resolver.resolve_request()).await {
                Ok(Ok((req, stream))) => {
                    if let Err(e) = request(router, req, stream, remote, peer).await {
                        tracing::debug!(%remote, error = %e, "HTTP/3 request failed");
                    }
                }
                Ok(Err(e)) => tracing::debug!(%remote, error = %e, "invalid HTTP/3 request"),
                Err(_) => tracing::debug!(%remote, "HTTP/3 request headers did not arrive in time"),
            }
        });
    }
    Ok(())
}

/// The verified client certificate of a QUIC connection, if it sent one.
fn peer_certificate(conn: &quinn::Connection) -> Option<PeerCertificate> {
    let identity = conn.peer_identity()?;
    let chain = identity.downcast_ref::<Vec<CertificateDer<'static>>>()?;
    PeerCertificate::from_chain(chain)
}

pub(crate) type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
pub(crate) type SendHalf = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// What every request over HTTP/3 gets: `Host` from `:authority` (endpoints
/// read `Host`), the client address and its verified certificate.
pub(crate) fn prepare(
    parts: &mut axum::http::request::Parts,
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

pub(crate) async fn request(
    router: Router,
    req: Request<()>,
    stream: Stream,
    remote: SocketAddr,
    peer: Option<PeerCertificate>,
) -> std::result::Result<(), h3::error::StreamError> {
    let (mut send, recv) = stream.split();
    let (mut parts, ()) = req.into_parts();
    prepare(&mut parts, remote, peer.as_ref());
    let body = futures_util::stream::unfold(recv, |mut recv| async move {
        match recv.recv_data().await {
            Ok(Some(mut chunk)) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                Some((Ok::<_, h3::error::StreamError>(bytes), recv))
            }
            Ok(None) => None,
            Err(e) => Some((Err(e), recv)),
        }
    });
    let req = Request::from_parts(parts, Body::from_stream(body));
    let res = match router.oneshot(req).await {
        Ok(res) => res,
        Err(never) => match never {},
    };
    respond(&mut send, res).await
}

/// Sends `res` (head, body, trailers) on `send`.
pub(crate) async fn respond(
    send: &mut SendHalf,
    res: axum::response::Response,
) -> std::result::Result<(), h3::error::StreamError> {
    let (parts, mut body) = res.into_parts();
    send.send_response(axum::http::Response::from_parts(parts, ()))
        .await?;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            // The body failed midway: end the stream with an error.
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return Ok(());
        };
        match frame.into_data() {
            Ok(data) => send.send_data(data).await?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    send.send_trailers(trailers).await?;
                    return Ok(());
                }
            }
        }
    }
    send.finish().await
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
            .client_verifier(phurax_core::net::tls_provider())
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

//! HTTP/3 end to end: the same endpoints and access rules over QUIC, the
//! Alt-Svc announcement over HTTP/1.1, request and response bodies, TLS 1.3
//! with post-quantum key exchange, and limits.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use phurax::prelude::*;
use phurax::testing::TestApp;

#[service]
struct Echo;

#[controller("/echo")]
impl Echo {
    #[get("/hello")]
    #[permit_all]
    async fn hello(&self) -> Result<String> {
        Ok("hello over h3".into())
    }

    #[post("/")]
    #[permit_all]
    async fn echo(&self, body: String) -> Result<String> {
        Ok(format!("{} bytes", body.len()))
    }

    /// More than a client's flow-control window takes at once.
    #[get("/big")]
    #[permit_all]
    async fn big(&self) -> Result<String> {
        Ok("x".repeat(8 << 20))
    }
}

struct Tls {
    dir: std::path::PathBuf,
    cert_der: Vec<u8>,
}

fn tls() -> Tls {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("phurax-h3-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tls.crt"), cert.pem()).unwrap();
    std::fs::write(dir.join("tls.key"), key.serialize_pem()).unwrap();
    Tls {
        dir,
        cert_der: cert.der().to_vec(),
    }
}

async fn app(tls: &Tls, extra: &[(&str, toml::Value)]) -> TestApp {
    let mut b = Phurax::builder_bare()
        .set("server.http3.enabled", true)
        .set("server.http3.port", 0)
        .set(
            "server.http3.cert_file",
            tls.dir.join("tls.crt").to_str().unwrap(),
        )
        .set(
            "server.http3.key_file",
            tls.dir.join("tls.key").to_str().unwrap(),
        );
    for (k, v) in extra {
        b = b.set(k, v.clone());
    }
    TestApp::start_with(b).await
}

/// The UDP port from the Alt-Svc header of an HTTP/1.1 response.
async fn h3_port(app: &TestApp) -> u16 {
    let res = reqwest::get(app.url("/echo/hello")).await.unwrap();
    let alt = res.headers()["alt-svc"].to_str().unwrap().to_string();
    assert!(
        alt.starts_with("h3=\":") && alt.ends_with("; ma=86400"),
        "{alt}"
    );
    alt[5..alt.find("\";").unwrap()].parse().unwrap()
}

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn client(tls: &Tls, port: u16, kx_mlkem_only: bool) -> Result<Sender, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls.cert_der.clone().into()).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if kx_mlkem_only {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let conn = endpoint
        .connect(addr, "localhost")
        .unwrap()
        .await
        .map_err(|e| e.to_string())?;
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        drop(endpoint);
    });
    Ok(send)
}

async fn call(
    send: &mut Sender,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, axum::http::HeaderMap, String) {
    let req = axum::http::Request::builder()
        .method(method)
        .uri(format!("https://localhost{path}"))
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .unwrap();
    }
    stream.finish().await.unwrap();
    let res = stream.recv_response().await.unwrap();
    let mut out = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (
        res.status().as_u16(),
        res.headers().clone(),
        String::from_utf8(out).unwrap(),
    )
}

#[phurax::test]
async fn endpoints_over_http3() {
    let tls = tls();
    let app = app(&tls, &[]).await;
    let port = h3_port(&app).await;
    let mut h3 = client(&tls, port, false).await.unwrap();

    let (status, headers, body) = call(&mut h3, "GET", "/echo/hello", b"").await;
    assert_eq!((status, body.as_str()), (200, "hello over h3"));
    // The security headers apply as over TCP.
    assert_eq!(headers["x-content-type-options"], "nosniff");

    // A request body larger than one QUIC packet.
    let big = vec![b'x'; 200_000];
    let (status, _, body) = call(&mut h3, "POST", "/echo", &big).await;
    assert_eq!((status, body.as_str()), (200, "200000 bytes"));

    let (status, _, _) = call(&mut h3, "GET", "/nowhere", b"").await;
    assert_eq!(status, 404);

    // Concurrent requests on one connection.
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let mut h3 = h3.clone();
        tasks.push(tokio::spawn(async move {
            call(&mut h3, "GET", "/echo/hello", b"").await.0
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), 200);
    }

    // Post-quantum key exchange: a client that offers only X25519MLKEM768.
    let mut pq = client(&tls, port, true).await.unwrap();
    assert_eq!(call(&mut pq, "GET", "/echo/hello", b"").await.0, 200);
}

#[phurax::test]
async fn advertising_can_be_turned_off_or_redirected() {
    let tls = tls();
    let redirected = app(&tls, &[("server.http3.advertise_port", 443.into())]).await;
    let res = reqwest::get(redirected.url("/echo/hello")).await.unwrap();
    assert_eq!(res.headers()["alt-svc"], "h3=\":443\"; ma=86400");
    let silent = app(&tls, &[("server.http3.advertise", false.into())]).await;
    let res = reqwest::get(silent.url("/echo/hello")).await.unwrap();
    assert!(res.headers().get("alt-svc").is_none());
}

/// A raw QUIC connection that sends `PING`s every 100 ms (keeps the
/// transport alive), with an HTTP/3 sender on it.
async fn pinging(tls: &Tls, port: u16) -> Result<(quinn::Connection, Sender), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls.cert_der.clone().into()).unwrap();
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_millis(100)));
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let conn = endpoint
        .connect(addr, "localhost")
        .unwrap()
        .await
        .map_err(|e| e.to_string())?;
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        drop(endpoint);
    });
    Ok((conn, send))
}

/// The application error code a connection was closed with, if the server
/// closed it within `within`.
async fn closed_with(conn: &quinn::Connection, within: std::time::Duration) -> Option<u64> {
    match tokio::time::timeout(within, conn.closed()).await {
        Ok(quinn::ConnectionError::ApplicationClosed(close)) => Some(close.error_code.into_inner()),
        Ok(other) => panic!("closed otherwise: {other}"),
        Err(_) => None,
    }
}

/// One client address holds at most `http.max_connections_per_client`
/// QUIC connections, as over TCP; and a connection kept alive with QUIC
/// `PING`s but without requests is closed after `idle_timeout_secs`.
#[phurax::test]
async fn a_client_gets_its_share_and_idle_connections_close() {
    let tls = tls();
    let app = app(
        &tls,
        &[
            ("http.max_connections_per_client", 2.into()),
            ("server.http3.idle_timeout_secs", 2.into()),
        ],
    )
    .await;
    let port = h3_port(&app).await;
    let (a, mut sa) = pinging(&tls, port).await.unwrap();
    let (b, mut sb) = pinging(&tls, port).await.unwrap();
    assert_eq!(call(&mut sa, "GET", "/echo/hello", b"").await.0, 200);
    assert_eq!(call(&mut sb, "GET", "/echo/hello", b"").await.0, 200);
    // The third of the same address: refused before or right after its
    // handshake, with H3_EXCESSIVE_LOAD.
    match pinging(&tls, port).await {
        Err(_) => {}
        Ok((c, _)) => assert_eq!(
            closed_with(&c, std::time::Duration::from_secs(3)).await,
            Some(0x0107)
        ),
    }
    // PINGs keep the transport alive, yet without a request the server
    // closes both (H3_NO_ERROR), and the share is free again.
    assert_eq!(
        closed_with(&a, std::time::Duration::from_secs(6)).await,
        Some(0x0100)
    );
    assert_eq!(
        closed_with(&b, std::time::Duration::from_secs(6)).await,
        Some(0x0100)
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (_c, mut sc) = pinging(&tls, port).await.unwrap();
    assert_eq!(call(&mut sc, "GET", "/echo/hello", b"").await.0, 200);
}

/// Opens a QUIC connection on its own thread whose handshake never
/// finishes: the client's certificate check blocks until `gate` opens (the
/// client neither finishes nor gives up, as an attacker's would not).
fn stalled_handshake(
    port: u16,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
) -> std::thread::JoinHandle<()> {
    #[derive(Debug)]
    struct Stall(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
    impl rustls::client::danger::ServerCertVerifier for Stall {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            let (open, cv) = &*self.0;
            let mut open = open.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
            Err(rustls::Error::General("released".into()))
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Stall(gate)))
            .with_no_client_auth();
            crypto.alpn_protocols = vec![b"h3".to_vec()];
            let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let connecting = endpoint.connect(addr, "localhost").unwrap();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(30), connecting).await;
        });
    })
}

/// Handshakes that are never finished count against the client's share
/// from their first packet, and are dropped after `handshake_timeout_secs`
/// (QUIC's own idle timer would keep them for `idle_timeout_secs`, and
/// longer if the client sends PINGs).
#[phurax::test]
async fn unfinished_handshakes_hold_only_their_share_and_only_briefly() {
    let tls = tls();
    let app = app(
        &tls,
        &[
            ("http.max_connections_per_client", 2.into()),
            ("server.http3.idle_timeout_secs", 30.into()),
            ("server.http3.handshake_timeout_secs", 2.into()),
        ],
    )
    .await;
    let port = h3_port(&app).await;
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let stalled: Vec<_> = (0..2)
        .map(|_| stalled_handshake(port, gate.clone()))
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // The share is held by the two unfinished handshakes.
    assert!(
        client(&tls, port, false).await.is_err(),
        "a third connection while two handshakes of this address are under way"
    );
    // The handshake timeout frees it, whatever the stalled clients do.
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let mut h3 = client(&tls, port, false)
        .await
        .expect("the stalled handshakes were dropped");
    assert_eq!(call(&mut h3, "GET", "/echo/hello", b"").await.0, 200);
    {
        let (open, cv) = &*gate;
        *open.lock().unwrap() = true;
        cv.notify_all();
    }
    for t in stalled {
        t.join().unwrap();
    }
}

/// A stream that never sends its request headers is no open request: it
/// is reset after `http.header_read_timeout_secs` (`H3_REQUEST_INCOMPLETE`)
/// and does not keep the connection from closing when idle.
#[phurax::test]
async fn streams_without_headers_do_not_keep_a_connection_open() {
    let tls = tls();
    let app = app(
        &tls,
        &[
            ("server.http3.idle_timeout_secs", 2.into()),
            ("http.header_read_timeout_secs", 1.into()),
        ],
    )
    .await;
    let port = h3_port(&app).await;
    let (conn, _send) = pinging(&tls, port).await.unwrap();
    // The start of a HEADERS frame (type 1, 32 bytes), and nothing more.
    let stall = |conn: quinn::Connection| async move {
        let (mut send, recv) = conn.open_bi().await.ok()?;
        send.write_all(&[0x01, 0x20]).await.ok()?;
        Some((send, recv))
    };
    let (_s, mut recv) = stall(conn.clone()).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(std::time::Duration::from_millis(1800), recv.read(&mut buf))
        .await
        .expect("the stream is ended within header_read_timeout_secs");
    match read {
        Err(quinn::ReadError::Reset(code)) => assert_eq!(code.into_inner(), 0x010d),
        other => panic!("reset with H3_REQUEST_INCOMPLETE expected: {other:?}"),
    }
    // A new header-less stream before each idle period ends: the
    // connection is closed anyway.
    let keep = tokio::spawn({
        let conn = conn.clone();
        async move {
            let mut held = Vec::new();
            loop {
                match stall(conn.clone()).await {
                    Some(s) => held.push(s),
                    None => return,
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
    });
    assert_eq!(
        closed_with(&conn, std::time::Duration::from_secs(5)).await,
        Some(0x0100)
    );
    keep.abort();
}

/// One client address holds `http.max_connections_per_client` connections
/// over TCP and HTTP/3 together, not that many on each.
#[phurax::test]
async fn tcp_and_http3_share_one_per_client_count() {
    let tls = tls();
    let app = app(&tls, &[("http.max_connections_per_client", 2.into())]).await;
    let port = h3_port(&app).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let tcp_a = tokio::net::TcpStream::connect(app.addr()).await.unwrap();
    let tcp_b = tokio::net::TcpStream::connect(app.addr()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        client(&tls, port, false).await.is_err(),
        "two TCP connections hold the address's share"
    );
    drop((tcp_a, tcp_b));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (_a, mut sa) = pinging(&tls, port).await.unwrap();
    let (_b, _sb) = pinging(&tls, port).await.unwrap();
    assert_eq!(call(&mut sa, "GET", "/echo/hello", b"").await.0, 200);
    // Now the QUIC connections hold it: a TCP connection is closed at once.
    let mut tcp = tokio::net::TcpStream::connect(app.addr()).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = tcp
        .write_all(b"GET /echo/hello HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), tcp.read_to_end(&mut out))
        .await
        .expect("closed at once");
    assert!(
        out.is_empty(),
        "no response: {}",
        String::from_utf8_lossy(&out)
    );
}

/// A spoofed Initial (here: a handshake that never gets past the server's
/// first flight) takes no place of its address's share, which TCP uses
/// too: with a share of one, a TCP connection of that address is served.
#[phurax::test]
async fn an_unproven_handshake_takes_no_tcp_place() {
    let tls = tls();
    let app = app(
        &tls,
        &[
            ("http.max_connections_per_client", 1.into()),
            ("server.http3.handshake_timeout_secs", 10.into()),
        ],
    )
    .await;
    let port = h3_port(&app).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let stalled = stalled_handshake(port, gate.clone());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let res = reqwest::get(app.url("/echo/hello"))
        .await
        .expect("TCP is served while an unproven QUIC handshake is under way");
    assert_eq!(res.status(), 200);
    // QUIC too: the address's first proven connection gets in.
    let mut h3 = client(&tls, port, false).await.unwrap();
    assert_eq!(call(&mut h3, "GET", "/echo/hello", b"").await.0, 200);
    {
        let (open, cv) = &*gate;
        *open.lock().unwrap() = true;
        cv.notify_all();
    }
    stalled.join().unwrap();
}

/// A request whose body stops arriving does not keep its connection open:
/// the body read fails after `idle_timeout_secs` without data, the
/// request ends, and the connection closes as idle, PINGs or not.
#[phurax::test]
async fn a_stalled_request_body_does_not_keep_a_connection_open() {
    let tls = tls();
    let app = app(&tls, &[("server.http3.idle_timeout_secs", 2.into())]).await;
    let port = h3_port(&app).await;
    let (conn, mut send) = pinging(&tls, port).await.unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("https://localhost/echo")
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    stream.send_data(Bytes::from_static(b"part")).await.unwrap();
    // Never finished.
    assert_eq!(
        closed_with(&conn, std::time::Duration::from_secs(8)).await,
        Some(0x0100)
    );
    drop(stream);
}

/// A response the client takes nothing of (it grants no flow-control
/// credit) does not keep its connection open: the stream is reset after
/// `idle_timeout_secs` without progress, and the connection closes as
/// idle, PINGs or not.
#[phurax::test]
async fn a_stalled_response_does_not_keep_a_connection_open() {
    let tls = tls();
    let app = app(&tls, &[("server.http3.idle_timeout_secs", 2.into())]).await;
    let port = h3_port(&app).await;
    let (conn, mut send) = pinging(&tls, port).await.unwrap();
    let req = axum::http::Request::builder()
        .uri("https://localhost/echo/big")
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let res = stream.recv_response().await.unwrap();
    assert_eq!(res.status(), 200);
    // The body is never read.
    assert_eq!(
        closed_with(&conn, std::time::Duration::from_secs(8)).await,
        Some(0x0100)
    );
    drop(stream);
}

#[test]
fn startup_errors_name_the_key() {
    let config =
        phurax::Config::from_toml_str("[server.http3]\nenabled = true\n", phurax::Profile::Test)
            .unwrap();
    let e = phurax::web::http3::Http3Config::load(&config).unwrap_err();
    assert!(e.to_string().contains("cert_file"), "{e}");
}

/// `[server.tls] client_auth = "require"` holds over QUIC as over TCP: a
/// client without a certificate gets no answer, and the verified certificate
/// reaches `[auth.mtls]` as on TCP.
#[cfg(all(feature = "tls", feature = "security"))]
mod client_certificates {
    use super::*;
    use rustls::pki_types::pem::PemObject;

    #[service]
    struct Billing;

    #[controller("/h3-mtls")]
    impl Billing {
        #[get("/")]
        #[roles_allowed("service")]
        async fn whoami(&self, principal: Principal) -> Result<String> {
            Ok(principal.subject)
        }

        #[get("/open")]
        #[permit_all]
        async fn open(&self) -> Result<String> {
            Ok("open".into())
        }
    }

    struct Ca {
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
        pem: String,
    }

    fn ca(name: &str) -> Ca {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let pem = params.self_signed(&key).unwrap().pem();
        Ca {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    fn leaf(ca: &Ca, name: &str, client: bool) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![if client {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    async fn connect(
        ca: &Ca,
        port: u16,
        identity: Option<(String, String)>,
    ) -> Result<Sender, String> {
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(ca.pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
        let mut crypto = match identity {
            None => builder.with_no_client_auth(),
            Some((cert, key)) => {
                let chain = rustls::pki_types::CertificateDer::pem_slice_iter(cert.as_bytes())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .unwrap();
                let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
                builder.with_client_auth_cert(chain, key).unwrap()
            }
        };
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let conn = endpoint
            .connect(addr, "localhost")
            .unwrap()
            .await
            .map_err(|e| e.to_string())?;
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            drop(endpoint);
        });
        Ok(send)
    }

    /// A GET whose failures are values, not panics.
    async fn get(send: &mut Sender, path: &str) -> Result<(u16, String), String> {
        let req = axum::http::Request::builder()
            .uri(format!("https://localhost{path}"))
            .body(())
            .unwrap();
        let mut stream = send.send_request(req).await.map_err(|e| e.to_string())?;
        stream.finish().await.map_err(|e| e.to_string())?;
        let res = stream.recv_response().await.map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
            out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        Ok((res.status().as_u16(), String::from_utf8(out).unwrap()))
    }

    async fn anonymous_get(ca: &Ca, port: u16, path: &str) -> Result<(u16, String), String> {
        let mut send = connect(ca, port, None).await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), get(&mut send, path))
            .await
            .map_err(|_| "timed out".to_string())?
    }

    #[phurax::test]
    async fn client_auth_require_holds_over_http3() {
        let ca = ca("phurax h3 test CA");
        let (cert, key) = leaf(&ca, "localhost", false);
        let dir = super::tls().dir;
        std::fs::write(dir.join("srv.crt"), &cert).unwrap();
        std::fs::write(dir.join("srv.key"), &key).unwrap();
        std::fs::write(dir.join("ca.crt"), &ca.pem).unwrap();
        let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let b = Phurax::builder()
            .set("server.tls.cert_file", path("srv.crt"))
            .set("server.tls.key_file", path("srv.key"))
            .set("server.tls.client_ca_file", path("ca.crt"))
            .set("server.tls.client_auth", "require")
            .set("auth.mtls.clients.billing.name", "billing.shop.internal")
            .set("auth.mtls.clients.billing.roles", vec!["service"])
            .set("server.http3.enabled", true)
            .set("server.http3.port", i64::from(port))
            .set("server.http3.cert_file", path("srv.crt"))
            .set("server.http3.key_file", path("srv.key"));
        let _app = TestApp::start_with(b).await;

        // No certificate: not even a #[permit_all] endpoint answers.
        assert!(anonymous_get(&ca, port, "/h3-mtls/open").await.is_err());

        // A certificate from another CA: refused as well.
        let other = self::ca("attacker CA");
        let forged = leaf(&other, "billing.shop.internal", true);
        let refused = match connect(&ca, port, Some(forged)).await {
            Err(_) => true,
            Ok(mut send) => tokio::time::timeout(
                std::time::Duration::from_secs(5),
                get(&mut send, "/h3-mtls/open"),
            )
            .await
            .map_or(true, |r| r.is_err()),
        };
        assert!(refused, "a foreign client certificate must not pass");

        // A valid client certificate: the mTLS principal, as over TCP.
        let mut billing = connect(&ca, port, Some(leaf(&ca, "billing.shop.internal", true)))
            .await
            .unwrap();
        assert_eq!(
            get(&mut billing, "/h3-mtls").await.unwrap(),
            (200, "mtls:billing".to_string())
        );
    }
}

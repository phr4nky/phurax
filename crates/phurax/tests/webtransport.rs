//! WebTransport end to end with a minimal hand-written client (h3 has no
//! WebTransport client): the session request goes through the endpoint's
//! access rule and the origin check; streams and datagrams echo; plain HTTP/3
//! requests keep working on the same connection.

use std::net::SocketAddr;
use std::sync::Arc;

use phurax::prelude::*;
use phurax::testing::TestApp;
use phurax::webtransport::WebTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[service]
struct Live;

#[controller("/live")]
impl Live {
    /// Echoes streams (both kinds) and datagrams.
    #[get("/echo")]
    #[permit_all]
    async fn echo(&self, wt: WebTransport) -> Result<phurax_http::response::Response> {
        Ok(wt.on_session(|session| async move {
            loop {
                tokio::select! {
                    Some(stream) = session.accept_bi() => {
                        let (mut r, mut w) = tokio::io::split(stream);
                        tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                            let _ = w.shutdown().await;
                        });
                    }
                    Some(mut stream) = session.accept_uni() => {
                        let mut data = Vec::new();
                        let _ = stream.read_to_end(&mut data).await;
                        if let Ok(mut out) = session.open_uni().await {
                            let _ = out.write_all(&data).await;
                            let _ = out.shutdown().await;
                        }
                    }
                    Some(d) = session.read_datagram() => {
                        let _ = session.send_datagram(d);
                    }
                    else => break,
                }
            }
        }))
    }

    /// Hands the session to a task that echoes datagrams, and returns.
    #[get("/spawn")]
    #[permit_all]
    async fn spawn(&self, wt: WebTransport) -> Result<phurax_http::response::Response> {
        Ok(wt.on_session(spawn_echo))
    }

    /// Ends the session at once.
    #[get("/done")]
    #[permit_all]
    async fn done(&self, wt: WebTransport) -> Result<phurax_http::response::Response> {
        Ok(wt.on_session(|_session| async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }))
    }

    /// Holds the session and never returns.
    #[get("/hold")]
    #[permit_all]
    async fn hold(&self, wt: WebTransport) -> Result<phurax_http::response::Response> {
        Ok(wt.on_session(|_session| std::future::pending::<()>()))
    }

    /// Takes no sessions: a plain endpoint.
    #[get("/plain")]
    #[permit_all]
    async fn plain(&self) -> Result<String> {
        Ok("plain".into())
    }
}

/// A handler that gives the session to a task (echoing datagrams) and
/// returns at once.
async fn spawn_echo(session: phurax::webtransport::Session) {
    let session = Arc::new(session);
    tokio::spawn(async move {
        while let Some(d) = session.read_datagram().await {
            let _ = session.send_datagram(d);
        }
    });
}

// ------------------------------------------------------------ wire format

fn varint(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend(((v as u16) | 0x4000).to_be_bytes()),
        16384..=1_073_741_823 => out.extend(((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend((v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// QPACK prefix integer with `bits` bits in the first byte (after `flags`).
fn prefix_int(flags: u8, bits: u8, mut v: usize, out: &mut Vec<u8>) {
    let max = (1usize << bits) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v % 128) as u8 | 0x80);
        v /= 128;
    }
    out.push(v as u8);
}

/// A HEADERS frame of literal fields (no Huffman, no tables).
fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = vec![0, 0];
    for (name, value) in fields {
        prefix_int(0x20, 3, name.len(), &mut block);
        block.extend(name.as_bytes());
        prefix_int(0x00, 7, value.len(), &mut block);
        block.extend(value.as_bytes());
    }
    let mut frame = Vec::new();
    varint(0x01, &mut frame);
    varint(block.len() as u64, &mut frame);
    frame.extend(block);
    frame
}

/// The `:status` of a QPACK field block (static-table answers only, which
/// is what h3 sends for the statuses used here).
fn status(block: &[u8]) -> u16 {
    let first = block[2];
    // `:status` by name with a literal value (e.g. 409): not one of these.
    if first == 0x5f && block[3] == 0x09 {
        return 0;
    }
    assert_eq!(first & 0xc0, 0xc0, "indexed static field: {block:x?}");
    match first & 0x3f {
        25 => 200,
        27 => 404,
        // Indexes over 62 continue in the next byte.
        63 => match block[3] {
            4 => 400,
            5 => 403,
            6 => 421,
            other => panic!("static index {}", 63 + other as usize),
        },
        i => panic!("static index {i}"),
    }
}

struct Client {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
}

async fn connect(tls: &Tls, port: u16) -> Client {
    connect_with(tls, port, false).await
}

/// `ping`: the client sends a QUIC PING every 100 ms.
async fn connect_with(tls: &Tls, port: u16, ping: bool) -> Client {
    try_connect(tls, port, ping).await.unwrap()
}

async fn try_connect(tls: &Tls, port: u16, ping: bool) -> Result<Client, String> {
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
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    if ping {
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(std::time::Duration::from_millis(100)));
        config.transport_config(Arc::new(transport));
    }
    endpoint.set_default_client_config(config);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let conn = endpoint
        .connect(addr, "localhost")
        .unwrap()
        .await
        .map_err(|e| e.to_string())?;
    // Control stream with SETTINGS: extended CONNECT, datagrams, WebTransport.
    let mut control = conn.open_uni().await.map_err(|e| e.to_string())?;
    let mut settings = Vec::new();
    for (id, value) in [(0x08, 1), (0x33, 1), (0x2b60_3742, 1)] {
        varint(id, &mut settings);
        varint(value, &mut settings);
    }
    let mut out = Vec::new();
    varint(0x00, &mut out); // control stream type
    varint(0x04, &mut out); // SETTINGS
    varint(settings.len() as u64, &mut out);
    out.extend(settings);
    control.write_all(&out).await.map_err(|e| e.to_string())?;
    std::mem::forget(control); // the control stream stays open
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    Ok(Client { conn, endpoint })
}

impl Client {
    /// Sends a request; returns the status and the stream id.
    async fn request(
        &self,
        fields: &[(&str, &str)],
    ) -> (u16, u64, quinn::SendStream, quinn::RecvStream) {
        let (mut send, mut recv) = self.conn.open_bi().await.unwrap();
        let id = send.id().index() * 4; // client bidi stream ids: 0, 4, 8, …
        send.write_all(&headers(fields)).await.unwrap();
        let mut kind = [0u8; 1];
        recv.read_exact(&mut kind).await.unwrap();
        assert_eq!(kind[0], 0x01, "HEADERS");
        let mut len = [0u8; 1];
        recv.read_exact(&mut len).await.unwrap();
        let len = if len[0] & 0xc0 == 0x40 {
            let mut second = [0u8; 1];
            recv.read_exact(&mut second).await.unwrap();
            (usize::from(len[0] & 0x3f) << 8) | usize::from(second[0])
        } else {
            usize::from(len[0])
        };
        let mut block = vec![0u8; len];
        recv.read_exact(&mut block).await.unwrap();
        (status(&block), id, send, recv)
    }

    async fn session(&self, path: &str, origin: Option<&str>) -> (u16, u64, quinn::SendStream) {
        let mut fields = vec![
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", path),
        ];
        if let Some(o) = origin {
            fields.push(("origin", o));
        }
        let (status, id, send, _recv) = self.request(&fields).await;
        (status, id, send)
    }
}

// ----------------------------------------------------------------- setup

struct Tls {
    dir: std::path::PathBuf,
    cert_der: Vec<u8>,
}

fn tls() -> Tls {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let dir = std::env::temp_dir().join(format!("phurax-wt-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("tls.crt"), cert.pem()).unwrap();
    std::fs::write(dir.join("tls.key"), key.serialize_pem()).unwrap();
    Tls {
        dir,
        cert_der: cert.der().to_vec(),
    }
}

async fn app(tls: &Tls) -> (TestApp, u16) {
    app_with(tls, &[]).await
}

async fn app_with(tls: &Tls, extra: &[(&str, toml::Value)]) -> (TestApp, u16) {
    app_from(tls, Phurax::builder_bare(), extra).await
}

async fn app_from(
    tls: &Tls,
    mut builder: phurax::PhuraxBuilder,
    extra: &[(&str, toml::Value)],
) -> (TestApp, u16) {
    for (k, v) in extra {
        builder = builder.set(k, v.clone());
    }
    let app = TestApp::start_with(
        builder
            .set("server.http3.enabled", true)
            .set("server.http3.port", 0)
            .set(
                "server.http3.cert_file",
                tls.dir.join("tls.crt").to_str().unwrap(),
            )
            .set(
                "server.http3.key_file",
                tls.dir.join("tls.key").to_str().unwrap(),
            )
            .set("server.http3.webtransport.enabled", true),
    )
    .await;
    let res = reqwest::get(app.url("/live/plain")).await.unwrap();
    let alt = res.headers()["alt-svc"].to_str().unwrap().to_string();
    let port = alt[5..alt.find("\";").unwrap()].parse().unwrap();
    (app, port)
}

// ----------------------------------------------------------------- tests

#[phurax::test]
async fn streams_and_datagrams_echo() {
    let tls = tls();
    let (_app, port) = app(&tls).await;
    let client = connect(&tls, port).await;
    let (status, session, _connect) = client.session("/live/echo", None).await;
    assert_eq!(status, 200);

    // A bidirectional stream: 0x41, the session id, then data.
    let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
    let mut head = Vec::new();
    varint(0x41, &mut head);
    varint(session, &mut head);
    send.write_all(&head).await.unwrap();
    send.write_all(b"ping over webtransport").await.unwrap();
    send.finish().unwrap();
    let echoed = recv.read_to_end(1 << 16).await.unwrap();
    assert_eq!(echoed, b"ping over webtransport");

    // A unidirectional stream comes back on a server-opened one.
    let mut uni = client.conn.open_uni().await.unwrap();
    let mut head = Vec::new();
    varint(0x54, &mut head);
    varint(session, &mut head);
    uni.write_all(&head).await.unwrap();
    uni.write_all(b"one way").await.unwrap();
    uni.finish().unwrap();
    let reply = loop {
        // Skip the server's control and QPACK streams.
        let mut r = client.conn.accept_uni().await.unwrap();
        // Control and QPACK streams start with one byte (0x00, 0x02, 0x03);
        // WebTransport's with the two-byte varint 0x54.
        let mut first = [0u8; 1];
        r.read_exact(&mut first).await.unwrap();
        if first[0] == 0x40 {
            let mut second = [0u8; 1];
            r.read_exact(&mut second).await.unwrap();
            if second[0] == 0x54 {
                break r.read_to_end(1 << 16).await.unwrap();
            }
        }
    };
    assert!(reply.ends_with(b"one way"), "{reply:x?}");
    assert!(
        reply.len() <= 16,
        "session id varint and payload only: {reply:x?}"
    );

    // A datagram: the quarter stream id, then the payload.
    let mut d = Vec::new();
    varint(session / 4, &mut d);
    d.extend(b"dgram");
    client.conn.send_datagram(d.clone().into()).unwrap();
    let back = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.conn.read_datagram(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&back[..], &d[..]);

    // Plain HTTP/3 requests still work on the connection.
    let (status, _, _, _) = client
        .request(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/live/plain"),
        ])
        .await;
    assert_eq!(status, 200);

    // One session per connection (409).
    let (status, _, _) = client.session("/live/echo", None).await;
    assert_eq!(status, 0);
}

#[phurax::test]
async fn sessions_are_refused_where_they_must_be() {
    let tls = tls();
    let (app, port) = app(&tls).await;

    // From another site's page.
    let client = connect(&tls, port).await;
    let (status, _, _) = client
        .session("/live/echo", Some("https://evil.example"))
        .await;
    assert_eq!(status, 403);
    // From the server's own origin.
    let (status, _, _) = client
        .session("/live/echo", Some("https://localhost"))
        .await;
    assert_eq!(status, 200);

    // An endpoint that takes no sessions, and an unknown path.
    let client = connect(&tls, port).await;
    let (status, _, _) = client.session("/live/plain", None).await;
    assert_eq!(status, 400);
    let (status, _, _) = client.session("/nowhere", None).await;
    assert_eq!(status, 404);

    // Over TCP the extractor refuses: no session without HTTP/3.
    let res = reqwest::get(app.url("/live/echo")).await.unwrap();
    assert_eq!(res.status(), 400);
}

/// A refused session is audited with the client's address (the QUIC peer),
/// so the audit trail counts it against that client, not against one
/// shared empty source.
#[phurax::test]
async fn refused_sessions_are_audited_with_the_client_address() {
    let tls = tls();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink: phurax::core::audit::AuditSink = {
        let seen = seen.clone();
        Arc::new(move |_level, fields| {
            if fields.get("action").and_then(|a| a.as_str()) == Some("webtransport.refused") {
                seen.lock().unwrap().push(fields);
            }
        })
    };
    phurax::core::audit::add_sink(sink.clone());
    // With the default extensions: logging forwards `phurax::audit` events.
    let (_app, port) = app_from(&tls, Phurax::builder(), &[("log.level", "error".into())]).await;
    let client = connect(&tls, port).await;
    let (status, _, _) = client
        .session("/live/echo", Some("https://evil.example"))
        .await;
    assert_eq!(status, 403);
    phurax::core::audit::clear_sink(&sink);
    // The sink is global: only the refusal of this client counts, not one of
    // a test that runs at the same time.
    let remote = client.endpoint.local_addr().unwrap().to_string();
    let mut seen = seen.lock().unwrap();
    seen.retain(|f| f.get("remote").and_then(|r| r.as_str()) == Some(remote.as_str()));
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        seen[0].get("client_ip").and_then(|ip| ip.as_str()),
        Some("127.0.0.1"),
        "{seen:?}"
    );
}

/// Before a session, a stream that never sends its request headers is no
/// open request: it is reset after `http.header_read_timeout_secs`
/// (`H3_REQUEST_INCOMPLETE`), and such streams do not keep the connection
/// from closing when idle.
#[phurax::test]
async fn streams_without_headers_do_not_keep_a_connection_open() {
    let tls = tls();
    let (_app, port) = app_with(
        &tls,
        &[
            ("server.http3.idle_timeout_secs", 2.into()),
            ("http.header_read_timeout_secs", 1.into()),
        ],
    )
    .await;
    let client = connect(&tls, port).await;
    // The start of a HEADERS frame (type 1, 32 bytes), and nothing more.
    let stall = |conn: quinn::Connection| async move {
        let (mut send, recv) = conn.open_bi().await.ok()?;
        send.write_all(&[0x01, 0x20]).await.ok()?;
        Some((send, recv))
    };
    let (_s, mut recv) = stall(client.conn.clone()).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(std::time::Duration::from_millis(1800), recv.read(&mut buf))
        .await
        .expect("the stream is ended within header_read_timeout_secs");
    match read {
        Err(quinn::ReadError::Reset(code)) => assert_eq!(code.into_inner(), 0x010d),
        other => panic!("reset with H3_REQUEST_INCOMPLETE expected: {other:?}"),
    }
    let keep = tokio::spawn({
        let conn = client.conn.clone();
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
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), client.conn.closed())
        .await
        .expect("closed although header-less streams keep coming");
    match closed {
        quinn::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.error_code.into_inner(), 0x0100)
        }
        other => panic!("closed otherwise: {other}"),
    }
    keep.abort();
}

/// An accepted session whose handler never returns is closed after
/// `server.http3.idle_timeout_secs` without data, although the client sends
/// QUIC PINGs; datagrams now and then keep a session open.
#[phurax::test]
async fn sessions_without_data_are_closed_despite_pings() {
    let tls = tls();
    let (_app, port) = app_with(&tls, &[("server.http3.idle_timeout_secs", 2.into())]).await;

    let client = connect_with(&tls, port, true).await;
    let (status, _, _connect) = client.session("/live/hold", None).await;
    assert_eq!(status, 200);
    let closed = tokio::time::timeout(std::time::Duration::from_secs(6), client.conn.closed())
        .await
        .expect("the idle session was closed although the client sends PINGs");
    match closed {
        quinn::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.error_code.into_inner(), 0x0100)
        }
        other => panic!("closed otherwise: {other}"),
    }

    // A session that sends a datagram every 500 ms stays open.
    let client = connect_with(&tls, port, true).await;
    let (status, session, _connect) = client.session("/live/echo", None).await;
    assert_eq!(status, 200);
    let mut d = Vec::new();
    varint(session / 4, &mut d);
    d.extend(b"keep");
    for _ in 0..10 {
        client.conn.send_datagram(d.clone().into()).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(
        client.conn.close_reason().is_none(),
        "a session with data was closed: {:?}",
        client.conn.close_reason()
    );
}

/// Sends a datagram on `session` and waits for its echo.
async fn echoes(client: &Client, session: u64, payload: &[u8]) -> bool {
    let mut d = Vec::new();
    varint(session / 4, &mut d);
    d.extend(payload);
    if client.conn.send_datagram(d.clone().into()).is_err() {
        return false;
    }
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.conn.read_datagram(),
        )
        .await,
        Ok(Ok(back)) if back[..] == d[..]
    )
}

/// A handler that gives the session to a task and returns: the session
/// keeps working for that task, and its connection keeps counting against
/// `max_connections` while it is open (it used to be released when the
/// handler returned, with the connection still usable).
#[phurax::test]
async fn a_session_handed_to_a_task_keeps_working_and_counting() {
    let tls = tls();
    let (_app, port) = app_with(&tls, &[("server.http3.max_connections", 1.into())]).await;
    let client = connect(&tls, port).await;
    let (status, session, _connect) = client.session("/live/spawn", None).await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        echoes(&client, session, b"after return").await,
        "the task holding the session serves it"
    );
    let second = match try_connect(&tls, port, false).await {
        Err(_) => true,
        Ok(c) => tokio::time::timeout(std::time::Duration::from_secs(3), c.conn.closed())
            .await
            .is_ok(),
    };
    assert!(
        second,
        "a second connection was let in: the session's was no longer counted"
    );
    drop(client);
}

/// A handler that returns without giving the session away ends it: the
/// connection is closed.
#[phurax::test]
async fn a_session_whose_handler_returns_is_closed() {
    let tls = tls();
    let (_app, port) = app(&tls).await;
    let client = connect(&tls, port).await;
    let (status, _, _connect) = client.session("/live/done", None).await;
    assert_eq!(status, 200);
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), client.conn.closed())
        .await
        .expect("the connection of an ended session stays open");
    match closed {
        quinn::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.error_code.into_inner(), 0x0100)
        }
        other => panic!("closed otherwise: {other}"),
    }
}

/// A session opened through a signed link without a subject ends when the
/// link expires, also when the handler gave it to a task and returned.
#[cfg(feature = "signed-urls")]
mod signed_links {
    use super::*;
    use base64::Engine;

    #[service]
    struct Links;

    #[controller("/link")]
    impl Links {
        #[get("/spawn")]
        #[signed_url]
        async fn spawn(&self, wt: WebTransport) -> Result<phurax_http::response::Response> {
            Ok(wt.on_session(spawn_echo))
        }
    }

    #[phurax::test]
    async fn a_session_ends_with_its_signed_link() {
        let tls = tls();
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let mut builder = Phurax::builder_bare()
            .set("signed_urls.current", "k1")
            .set("signed_urls.keys.k1", key.as_str())
            .extension(phurax::signed_urls::SignedUrlsExtension);
        builder = builder
            .set("server.http3.enabled", true)
            .set("server.http3.port", 0)
            .set(
                "server.http3.cert_file",
                tls.dir.join("tls.crt").to_str().unwrap(),
            )
            .set(
                "server.http3.key_file",
                tls.dir.join("tls.key").to_str().unwrap(),
            )
            .set("server.http3.idle_timeout_secs", 60)
            .set("server.http3.webtransport.enabled", true);
        let app = TestApp::start_with(builder).await;
        let res = reqwest::get(app.url("/live/plain")).await.unwrap();
        let alt = res.headers()["alt-svc"].to_str().unwrap().to_string();
        let port: u16 = alt[5..alt.find("\";").unwrap()].parse().unwrap();
        let links = app.container().try_get::<SignedUrls>().unwrap();
        let link = links
            .sign("/link/spawn", std::time::Duration::from_secs(3))
            .unwrap();

        let client = connect_with(&tls, port, true).await;
        let (status, session, _connect) = client.session(&link, None).await;
        assert_eq!(status, 200);
        assert!(echoes(&client, session, b"before expiry").await);
        // Kept busy past the link's expiry: closed then.
        let keep = tokio::spawn({
            let conn = client.conn.clone();
            async move {
                let mut d = Vec::new();
                varint(session / 4, &mut d);
                d.extend(b"keep");
                while conn.send_datagram(d.clone().into()).is_ok() {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        });
        let closed = tokio::time::timeout(std::time::Duration::from_secs(8), client.conn.closed())
            .await
            .expect("the session outlived its signed link");
        match closed {
            quinn::ConnectionError::ApplicationClosed(c) => {
                assert_eq!(&c.reason[..], b"credential expired")
            }
            other => panic!("closed otherwise: {other}"),
        }
        keep.abort();
    }
}

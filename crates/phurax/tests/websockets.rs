//! WebSocket endpoints: access rules on the handshake, origin checks,
//! message size and connection limits.

use futures_util::{SinkExt, StreamExt};
use phurax::prelude::*;
use phurax::sse::{Event, Sse};
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::ws::{Message, Response, WsUpgrade};
use phurax::{Config, Profile};
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, http::HeaderValue};

#[service]
struct Live;

#[controller("/live")]
impl Live {
    /// Echoes text messages, prefixed with the caller.
    #[get("/echo")]
    #[roles_allowed("trader")]
    async fn echo(&self, ws: WsUpgrade, principal: Principal) -> Response {
        ws.on_upgrade(move |mut socket| async move {
            while let Some(Ok(msg)) = socket.recv().await {
                if let Message::Text(t) = msg {
                    let reply = format!("{}: {}", principal.subject, t.as_str());
                    if socket.send(Message::text(reply)).await.is_err() {
                        break;
                    }
                }
            }
        })
    }

    /// Server-sent events: three ticks, 600 ms apart (longer than the
    /// request timeout, which only covers the time to the headers).
    #[get("/ticks")]
    #[authenticated]
    async fn ticks(
        &self,
    ) -> Sse<
        impl futures_util::Stream<Item = std::result::Result<Event, std::convert::Infallible>> + use<>,
    > {
        let s = futures_util::stream::unfold(0u32, |n| async move {
            if n == 3 {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            Some((Ok(Event::default().data(format!("tick {n}"))), n + 1))
        });
        Sse::new(s)
    }

    /// Server-sent events without an end: one tick every 200 ms.
    #[get("/forever")]
    #[authenticated]
    async fn forever(
        &self,
    ) -> Sse<
        impl futures_util::Stream<Item = std::result::Result<Event, std::convert::Infallible>> + use<>,
    > {
        Sse::new(endless_ticks())
    }
}

fn endless_ticks()
-> impl futures_util::Stream<Item = std::result::Result<Event, std::convert::Infallible>> {
    futures_util::stream::unfold(0u32, |n| async move {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        Some((Ok(Event::default().data(format!("tick {n}"))), n + 1))
    })
}

/// An identity whose token expires: `x-expires-in: <secs>` authenticates
/// `bob` with an `exp` that many seconds ahead. Its routes include a plain
/// (non-controller) event stream.
struct ExpiringIdentity;

#[async_trait::async_trait]
impl phurax::core::Extension for ExpiringIdentity {
    fn name(&self) -> &'static str {
        "expiring-identity"
    }

    fn provides_identity(&self) -> bool {
        true
    }

    fn routes(
        &self,
        _: &std::sync::Arc<phurax::core::Container>,
    ) -> Result<Option<phurax_http::Router>> {
        Ok(Some(phurax_http::Router::new().route(
            "/plain/forever",
            phurax_http::routing::get(|| async { Sse::new(endless_ticks()) }),
        )))
    }

    fn wrap(
        &self,
        router: phurax_http::Router,
        _: &std::sync::Arc<phurax::core::Container>,
    ) -> Result<phurax_http::Router> {
        Ok(router.layer(phurax_http::middleware::from_fn(
            |mut req: phurax_http::extract::Request, next: phurax_http::middleware::Next| async move {
                let secs = req
                    .headers()
                    .get("x-expires-in")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                if let Some(secs) = secs {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let mut p = Principal::new("bob", ["user"]);
                    p.claims = serde_json::json!({"sub": "bob", "exp": now + secs});
                    req.extensions_mut().insert(p);
                }
                next.run(req).await
            },
        )))
    }
}

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .config(
                Config::from_toml_str(
                    "[http]\nrequest_timeout_secs = 1\n[http.websockets]\nmax_message_bytes = 1024\nmax_connections = 2\nallowed_origins = [\"https://app.example.com\"]\n",
                    Profile::Test,
                )
                .unwrap(),
            )
            .extension(TestIdentity),
    )
    .await
}

fn request(
    app: &TestApp,
    user: Option<&str>,
    origin: Option<&str>,
) -> tungstenite::handshake::client::Request {
    let url = app.url("/live/echo").replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().unwrap();
    if let Some(u) = user {
        req.headers_mut()
            .insert(TEST_USER_HEADER, HeaderValue::from_str(u).unwrap());
    }
    if let Some(o) = origin {
        req.headers_mut()
            .insert("origin", HeaderValue::from_str(o).unwrap());
    }
    req
}

fn status(err: tungstenite::Error) -> u16 {
    match err {
        tungstenite::Error::Http(r) => r.status().as_u16(),
        other => panic!("expected an HTTP refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn websocket_endpoints() {
    let app = app().await;

    // Access rule on the handshake.
    let err = tokio_tungstenite::connect_async(request(&app, None, None))
        .await
        .unwrap_err();
    assert_eq!(status(err), 401);
    let err = tokio_tungstenite::connect_async(request(&app, Some("bob; user"), None))
        .await
        .unwrap_err();
    assert_eq!(status(err), 403);

    // A trader without Origin (not a browser) connects.
    let (mut ws, _) = tokio_tungstenite::connect_async(request(&app, Some("alice; trader"), None))
        .await
        .unwrap();
    ws.send(tungstenite::Message::text("hi")).await.unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap().as_str(), "alice: hi");

    // Cross-site WebSocket hijacking: another origin is refused even with
    // valid credentials; the same origin and listed origins pass.
    let err = tokio_tungstenite::connect_async(request(
        &app,
        Some("alice; trader"),
        Some("https://evil.test"),
    ))
    .await
    .unwrap_err();
    assert_eq!(status(err), 403);
    let same = format!("http://{}", app.addr());
    let (ws2, _) =
        tokio_tungstenite::connect_async(request(&app, Some("alice; trader"), Some(&same)))
            .await
            .unwrap();

    // max_connections = 2: a third connection waits for one to close.
    let err = tokio_tungstenite::connect_async(request(
        &app,
        Some("alice; trader"),
        Some("https://app.example.com"),
    ))
    .await
    .unwrap_err();
    assert_eq!(status(err), 503);
    drop(ws2);
    let mut ok = false;
    for _ in 0..50 {
        if let Ok((mut ws3, _)) = tokio_tungstenite::connect_async(request(
            &app,
            Some("alice; trader"),
            Some("https://app.example.com"),
        ))
        .await
        {
            ws3.close(None).await.ok();
            ok = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(ok, "a slot frees up when a connection closes");

    // Messages over max_message_bytes end the connection.
    ws.send(tungstenite::Message::text("x".repeat(4096)))
        .await
        .ok();
    let next = ws.next().await;
    assert!(
        !matches!(next, Some(Ok(tungstenite::Message::Text(_)))),
        "oversized message was answered: {next:?}"
    );
}

#[tokio::test]
async fn server_sent_events_follow_the_access_rule() {
    let app = app().await;
    let client = reqwest::Client::new();
    let r = client.get(app.url("/live/ticks")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = client
        .get(app.url("/live/ticks"))
        .header(TEST_USER_HEADER, "alice")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "text/event-stream");
    let body = r.text().await.unwrap();
    assert!(body.contains("data: tick 2"), "{body}");
}

/// An event stream ends when the credential it was opened with expires,
/// on controller endpoints and on plain routes alike; one without expiry
/// keeps going.
#[tokio::test]
async fn server_sent_events_end_when_the_credential_expires() {
    let app = TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str("", Profile::Test).unwrap())
            .extension(TestIdentity)
            .extension(ExpiringIdentity),
    )
    .await;
    let client = reqwest::Client::new();
    for path in ["/live/forever", "/plain/forever"] {
        let r = client
            .get(app.url(path))
            .header("x-expires-in", "2")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let body = tokio::time::timeout(std::time::Duration::from_secs(8), r.text())
            .await
            .unwrap_or_else(|_| panic!("{path}: the stream outlived the credential"))
            .unwrap();
        assert!(body.contains("data: tick 3"), "{path}: {body}");
    }
    // A test identity has no expiry: the stream goes on.
    let mut r = client
        .get(app.url("/live/forever"))
        .header(TEST_USER_HEADER, "alice")
        .send()
        .await
        .unwrap();
    let open = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        while r.chunk().await.unwrap().is_some() {}
    })
    .await;
    assert!(open.is_err(), "a stream without expiry was ended");
}

/// The audit event of an event stream that ends at its credential's expiry
/// is raised while the body streams, after the handler returned: it still
/// names the client (F-007).
#[tokio::test]
async fn expired_event_streams_are_audited_with_the_client_address() {
    use std::sync::{Arc, Mutex};
    let seen: Arc<Mutex<Vec<serde_json::Map<String, serde_json::Value>>>> = Arc::default();
    let sink: phurax::core::audit::AuditSink = {
        let seen = seen.clone();
        Arc::new(move |_level, fields| {
            if fields.get("action").and_then(|a| a.as_str()) == Some("sse.expired") {
                seen.lock().unwrap().push(fields);
            }
        })
    };
    phurax::core::audit::add_sink(sink.clone());
    let app = TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str("", Profile::Test).unwrap())
            .extension(TestIdentity)
            .extension(ExpiringIdentity),
    )
    .await;
    let r = reqwest::Client::new()
        .get(app.url("/plain/forever"))
        .header("x-expires-in", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    tokio::time::timeout(std::time::Duration::from_secs(8), r.text())
        .await
        .expect("the stream outlived the credential")
        .unwrap();
    phurax::core::audit::clear_sink(&sink);
    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty(), "no sse.expired event");
    for record in seen.iter() {
        assert_eq!(
            record.get("client_ip").and_then(|ip| ip.as_str()),
            Some("127.0.0.1"),
            "{record:?}"
        );
    }
}

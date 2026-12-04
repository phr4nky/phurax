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

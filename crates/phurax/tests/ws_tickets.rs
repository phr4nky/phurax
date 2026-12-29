//! Browser authentication for WebSockets: short-lived, single-use tickets
//! offered as a subprotocol, never in the URL.

use futures_util::StreamExt;
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::ws::{Message, Response, WsTicket, WsTickets, WsUpgrade};
use phurax::{Config, Profile};
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, http::HeaderValue};

#[service]
struct Live {
    #[inject]
    tickets: WsTickets,
}

#[controller("/live")]
impl Live {
    /// Hands out a ticket to the logged-in caller.
    #[post("/ticket")]
    #[authenticated]
    async fn ticket(&self, principal: Principal) -> Result<WsTicket> {
        self.tickets.issue(&principal).await
    }

    /// Who am I (a plain request, not a handshake).
    #[get("/me")]
    #[authenticated]
    async fn me(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }

    /// Who am I, for anyone (anonymous callers too).
    #[get("/whoami")]
    #[permit_all]
    async fn whoami(&self, principal: Option<Principal>) -> Result<String> {
        Ok(principal.map_or_else(|| "anonymous".into(), |p| p.subject))
    }

    /// Greets the caller once and closes.
    #[get("/hello")]
    #[roles_allowed("trader")]
    async fn hello(&self, ws: WsUpgrade, principal: Principal) -> Response {
        ws.protocols(["chat"])
            .on_upgrade(move |mut socket| async move {
                let msg = format!("hello {} ({})", principal.subject, principal.claims);
                let _ = socket.send(Message::text(msg)).await;
            })
    }
}

async fn app(store: &str) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .config(
                Config::from_toml_str(
                    &format!(
                        "[http.websockets]\nticket_ttl_secs = 1\nticket_store = \"{store}\"\n"
                    ),
                    Profile::Test,
                )
                .unwrap(),
            )
            .extension(TestIdentity),
    )
    .await
}

async fn issue(app: &TestApp, user: &str) -> String {
    let res = reqwest::Client::new()
        .post(app.url("/live/ticket"))
        .header(TEST_USER_HEADER, user)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["expires_in_secs"], 1);
    body["protocol"].as_str().unwrap().to_string()
}

fn handshake(app: &TestApp, protocols: &str) -> tungstenite::handshake::client::Request {
    handshake_to(app, "/live/hello", protocols)
}

fn handshake_to(
    app: &TestApp,
    path: &str,
    protocols: &str,
) -> tungstenite::handshake::client::Request {
    let url = app.url(path).replacen("http://", "ws://", 1);
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(protocols).unwrap(),
    );
    req
}

/// Opens the socket and returns the greeting and the selected subprotocol,
/// or the HTTP status of the refusal.
async fn connect(app: &TestApp, protocols: &str) -> Result<(String, String), u16> {
    match tokio_tungstenite::connect_async(handshake(app, protocols)).await {
        Ok((mut ws, res)) => {
            let selected = res.headers()["sec-websocket-protocol"]
                .to_str()
                .unwrap()
                .to_string();
            let msg = ws.next().await.unwrap().unwrap();
            Ok((msg.into_text().unwrap().to_string(), selected))
        }
        Err(tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(other) => panic!("unexpected handshake error: {other:?}"),
    }
}

#[tokio::test]
async fn tickets_authenticate_browser_handshakes() {
    let app = app("memory").await;

    // Without a ticket the handshake is anonymous.
    assert_eq!(connect(&app, "chat").await, Err(401));

    let ticket = issue(&app, "alice; trader").await;
    assert!(ticket.starts_with("phurax.ticket."), "{ticket}");
    let (greeting, selected) = connect(&app, &format!("chat, {ticket}")).await.unwrap();
    assert!(greeting.starts_with("hello alice"), "{greeting}");
    // The ticket is never echoed back as the selected subprotocol.
    assert_eq!(selected, "chat");

    // Single use.
    assert_eq!(connect(&app, &format!("chat, {ticket}")).await, Err(401));
    // Unknown and malformed tickets.
    let forged = format!("phurax.ticket.{}", "0".repeat(64));
    assert_eq!(connect(&app, &format!("chat, {forged}")).await, Err(401));
    assert_eq!(connect(&app, "chat, phurax.ticket.../../x").await, Err(401));

    // The endpoint's access rule still applies to the ticket's principal.
    let bob = issue(&app, "bob; user").await;
    assert_eq!(connect(&app, &format!("chat, {bob}")).await, Err(403));

    // Tickets expire.
    let late = issue(&app, "alice; trader").await;
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    assert_eq!(connect(&app, &format!("chat, {late}")).await, Err(401));
}

#[tokio::test]
async fn tickets_only_work_on_handshakes() {
    let app = app("memory").await;
    let ticket = issue(&app, "alice; trader").await;
    // A plain request offering the ticket stays anonymous ...
    let res = reqwest::Client::new()
        .get(app.url("/live/me"))
        .header("sec-websocket-protocol", &ticket)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    // ... and does not use the ticket up.
    let (greeting, _) = connect(&app, &format!("chat, {ticket}")).await.unwrap();
    assert!(greeting.starts_with("hello alice"), "{greeting}");
}

/// A real handshake with a valid ticket sent to an endpoint that is not a
/// WebSocket does not run as the ticket's owner.
#[tokio::test]
async fn tickets_only_authenticate_websocket_endpoints() {
    let app = app("memory").await;
    let client = reqwest::Client::new();
    let full_handshake = |path: &str, ticket: &str| {
        client
            .get(app.url(path))
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", ticket.to_string())
            .send()
    };

    // An authenticated GET endpoint: 401, as without credentials.
    let ticket = issue(&app, "alice; trader").await;
    let res = full_handshake("/live/me", &ticket).await.unwrap();
    assert_eq!(res.status(), 401);
    // The same through a WebSocket client.
    let ticket = issue(&app, "alice; trader").await;
    match tokio_tungstenite::connect_async(handshake_to(&app, "/live/me", &ticket)).await {
        Err(tungstenite::Error::Http(r)) => assert_eq!(r.status().as_u16(), 401),
        other => panic!("handshake to a plain endpoint: {other:?}"),
    }

    // A public endpoint runs, but anonymously.
    let ticket = issue(&app, "alice; trader").await;
    let res = full_handshake("/live/whoami", &ticket).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "anonymous");

    // The WebSocket endpoint still accepts a ticket.
    let ticket = issue(&app, "alice; trader").await;
    let (greeting, _) = connect(&app, &format!("chat, {ticket}")).await.unwrap();
    assert!(greeting.starts_with("hello alice"), "{greeting}");
}

#[tokio::test]
async fn ticket_store_is_validated() {
    for (toml, expected) in [
        ("ticket_ttl_secs = 0", "ticket_ttl_secs"),
        ("ticket_ttl_secs = 3600", "ticket_ttl_secs"),
        ("ticket_store = \"disk\"", "ticket_store"),
        ("max_tickets = 0", "max_tickets"),
        ("max_tickets_per_subject = 0", "max_tickets_per_subject"),
    ] {
        let err = TestApp::try_start_with(
            Phurax::builder()
                .config(
                    Config::from_toml_str(&format!("[http.websockets]\n{toml}\n"), Profile::Test)
                        .unwrap(),
                )
                .extension(TestIdentity),
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("{toml} was accepted"));
        assert!(err.to_string().contains(expected), "{toml}: {err}");
    }
}

/// With Redis, a ticket issued by one instance works on another, once.
#[cfg(feature = "redis")]
#[tokio::test]
async fn redis_tickets_are_shared_between_instances() {
    let a = app("redis").await;
    let b = app("redis").await;
    let ticket = issue(&a, "alice; trader").await;
    let (greeting, _) = connect(&b, &format!("chat, {ticket}")).await.unwrap();
    assert!(greeting.starts_with("hello alice"), "{greeting}");
    assert_eq!(connect(&a, &format!("chat, {ticket}")).await, Err(401));
    assert_eq!(connect(&b, &format!("chat, {ticket}")).await, Err(401));
}

async fn limited_app(store: &str) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .config(
                Config::from_toml_str(
                    &format!(
                        "[http.websockets]\nticket_ttl_secs = 30\nmax_tickets_per_subject = 3\nticket_store = \"{store}\"\n"
                    ),
                    Profile::Test,
                )
                .unwrap(),
            )
            .extension(TestIdentity),
    )
    .await
}

async fn issue_status(app: &TestApp, user: &str) -> (u16, String) {
    let res = reqwest::Client::new()
        .post(app.url("/live/ticket"))
        .header(TEST_USER_HEADER, user)
        .send()
        .await
        .unwrap();
    let status = res.status().as_u16();
    let body: serde_json::Value = res.json().await.unwrap();
    (
        status,
        body["protocol"].as_str().unwrap_or_default().to_string(),
    )
}

/// One principal cannot hoard tickets (and fill the store for everyone).
async fn per_subject_limit(one: &TestApp, two: &TestApp) {
    let user = format!("u{}; trader", uuid::Uuid::new_v4().simple());
    let mut tickets = Vec::new();
    for app in [one, two, one] {
        let (status, ticket) = issue_status(app, &user).await;
        assert_eq!(status, 200);
        tickets.push(ticket);
    }
    assert_eq!(issue_status(two, &user).await.0, 429);
    assert_eq!(issue_status(one, &user).await.0, 429);
    // Others are not affected.
    assert_eq!(issue_status(one, "bob; trader").await.0, 200);
    // A redeemed ticket frees its place.
    let (greeting, _) = connect(two, &format!("chat, {}", tickets[0]))
        .await
        .unwrap();
    assert!(greeting.starts_with("hello u"), "{greeting}");
    assert_eq!(issue_status(one, &user).await.0, 200);
    assert_eq!(issue_status(two, &user).await.0, 429);
}

#[tokio::test]
async fn unused_tickets_are_limited_per_subject() {
    let app = limited_app("memory").await;
    per_subject_limit(&app, &app).await;
}

/// With Redis the count is shared: the limit holds across instances.
#[cfg(feature = "redis")]
#[tokio::test]
async fn redis_limits_unused_tickets_across_instances() {
    let (a, b) = (limited_app("redis").await, limited_app("redis").await);
    per_subject_limit(&a, &b).await;
}

//! A2A: `#[agent]`s published to other agents, with an Agent Card and
//! `message/send`, under the caller's rights.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct OrderId {
    id: u32,
}

#[derive(Serialize)]
struct Order {
    id: u32,
    status: &'static str,
    asked_by: String,
}

#[service]
#[derive(Default)]
struct Orders;

#[tools]
impl Orders {
    /// The status of an order.
    #[tool(read_only)]
    #[roles_allowed("support")]
    async fn order_status(&self, principal: Principal, args: OrderId) -> Result<Order> {
        Ok(Order {
            id: args.id,
            status: "shipped",
            asked_by: principal.subject,
        })
    }
}

/// SECRET-INSTRUCTIONS: you answer questions about orders. Look an order up
/// before you answer.
#[agent(purpose = "order-support", tools = ["order_status"], max_steps = 4)]
pub struct OrderAgent;

/// Not published.
#[agent(purpose = "order-support", tools = ["order_status"])]
pub struct InternalAgent;

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set(
                "llm.purposes.order-support.description",
                "Answers customer questions about their orders",
            )
            .set("llm.purposes.order-support.roles", vec!["support"])
            .set(
                "a2a.agents.OrderAgent.description",
                "Answers questions about orders and their delivery.",
            )
            .set("a2a.agents.OrderAgent.examples", vec!["Where is order 7?"])
            .extension(TestIdentity),
    )
    .await
}

fn send(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": "r1", "method": "message/send", "params": {"message": {
        "kind": "message", "role": "user", "messageId": "m1", "contextId": "ctx-9",
        "parts": [{"kind": "text", "text": text}]}}})
}

async fn post(app: &TestApp, path: &str, user: Option<&str>, body: &Value) -> (u16, Value) {
    let mut req = reqwest::Client::new().post(app.url(path)).json(body);
    if let Some(user) = user {
        req = req.header(TEST_USER_HEADER, user);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

#[phurax::test]
async fn published_agents_have_a_card_without_their_instructions() {
    let app = app().await;
    let card: Value = reqwest::get(app.url("/a2a/OrderAgent/.well-known/agent-card.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(card["name"], "OrderAgent");
    assert_eq!(card["protocolVersion"], "0.3.0");
    assert_eq!(
        card["description"],
        "Answers questions about orders and their delivery."
    );
    assert!(card["url"].as_str().unwrap().ends_with("/a2a/OrderAgent"));
    assert_eq!(card["skills"][0]["id"], "order-agent");
    assert_eq!(card["skills"][0]["examples"][0], "Where is order 7?");
    assert_eq!(card["capabilities"]["streaming"], false);
    // The scheme callers authenticate with: the identity provider's, when
    // there is one (Dev Services start Keycloak here).
    let scheme = card["security"][0]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let declared = &card["securitySchemes"][&scheme];
    match declared["type"].as_str() {
        Some("openIdConnect") => assert!(
            declared["openIdConnectUrl"]
                .as_str()
                .unwrap()
                .ends_with("/.well-known/openid-configuration")
        ),
        other => assert_eq!(other, Some("http")),
    }
    assert!(!card.to_string().contains("SECRET-INSTRUCTIONS"));
    // The only published agent: also at the well-known root.
    let root: Value = reqwest::get(app.url("/.well-known/agent-card.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root, card);

    // Agents that are not listed under [a2a.agents] do not exist.
    let res = reqwest::get(app.url("/a2a/InternalAgent/.well-known/agent-card.json"))
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
    let (status, _) = post(
        &app,
        "/a2a/InternalAgent",
        Some("sam; support"),
        &send("hi"),
    )
    .await;
    assert_eq!(status, 404);
}

#[phurax::test]
async fn message_send_runs_the_agent_as_the_caller() {
    let app = app().await;
    // Anonymous callers are refused before anything runs.
    let (status, body) = post(&app, "/a2a/OrderAgent", None, &send("hi")).await;
    assert_eq!(status, 401, "{body}");

    let (status, body) = post(
        &app,
        "/a2a/OrderAgent",
        Some("sam@acme; support"),
        &send(r#"call:order_status {"id": 7}"#),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let result = &body["result"];
    assert_eq!(body["id"], "r1");
    assert_eq!(result["kind"], "message");
    assert_eq!(result["role"], "agent");
    assert_eq!(result["contextId"], "ctx-9");
    let text = result["parts"][0]["text"].as_str().unwrap();
    assert!(text.contains("shipped") && text.contains("sam"), "{text}");

    // The declared use decides who may run it, as for any caller.
    let (_, body) = post(&app, "/a2a/OrderAgent", Some("bob@acme; user"), &send("hi")).await;
    assert_eq!(body["error"]["code"], -32600, "{body}");
}

#[phurax::test]
async fn unsupported_requests_get_a2a_errors() {
    let app = app().await;
    let user = Some("sam@acme; support");
    let mut file = send("x");
    file["params"]["message"]["parts"] =
        json!([{"kind": "file", "file": {"uri": "file:///etc/passwd"}}]);
    let (_, body) = post(&app, "/a2a/OrderAgent", user, &file).await;
    assert_eq!(body["error"]["code"], -32005, "{body}");

    let rpc = |method: &str| json!({"jsonrpc": "2.0", "id": 2, "method": method, "params": {}});
    let (_, body) = post(&app, "/a2a/OrderAgent", user, &rpc("tasks/get")).await;
    assert_eq!(body["error"]["code"], -32001);
    let (_, body) = post(&app, "/a2a/OrderAgent", user, &rpc("message/stream")).await;
    assert_eq!(body["error"]["code"], -32004);
    let (_, body) = post(&app, "/a2a/OrderAgent", user, &rpc("nope")).await;
    assert_eq!(body["error"]["code"], -32601);
    let (_, body) = post(&app, "/a2a/OrderAgent", user, &send(&"x".repeat(40_000))).await;
    assert_eq!(body["error"]["code"], -32602);
    let (_, body) = post(&app, "/a2a/OrderAgent", user, &send("  ")).await;
    assert_eq!(body["error"]["code"], -32602);
}

/// K68: polling (`tasks/get`) and other methods that run nothing do not
/// use up the caller's runs.
#[phurax::test]
async fn only_message_send_counts_as_a_run() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set(
                "llm.purposes.order-support.description",
                "Answers customer questions about their orders",
            )
            .set("llm.purposes.order-support.roles", vec!["support"])
            .set(
                "a2a.agents.OrderAgent.description",
                "Answers questions about orders and their delivery.",
            )
            .set("a2a.max_runs_per_minute", 2)
            .extension(TestIdentity),
    )
    .await;
    let user = Some("sam@acme; support");
    let rpc = |method: &str| json!({"jsonrpc": "2.0", "id": 2, "method": method, "params": {}});
    for _ in 0..5 {
        let (status, body) = post(&app, "/a2a/OrderAgent", user, &rpc("tasks/get")).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["error"]["code"], -32001);
    }
    for _ in 0..2 {
        let (status, body) = post(&app, "/a2a/OrderAgent", user, &send("hi")).await;
        assert_eq!(status, 200, "{body}");
    }
    let (status, _) = post(&app, "/a2a/OrderAgent", user, &send("hi")).await;
    assert_eq!(status, 429);
}

#[phurax::test]
async fn answers_disclose_that_a_model_wrote_them() {
    let app = app().await;
    let res = reqwest::Client::new()
        .post(app.url("/a2a/OrderAgent"))
        .header(TEST_USER_HEADER, "sam@acme; support")
        .json(&send("Where is my order?"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let header = res.headers()["ai-disclosure"].to_str().unwrap().to_string();
    assert!(
        header.starts_with("mode=machine-generated, model=\"echo-1\", provider=\"mock\", date=@"),
        "{header}"
    );
    let body: Value = res.json().await.unwrap();
    let disclosure = &body["result"]["metadata"]["ai-disclosure"];
    assert_eq!(disclosure["mode"], "machine-generated");
    assert_eq!(disclosure["model"], "echo-1");
    assert_eq!(disclosure["provider"], "mock");

    // Errors are not content: no disclosure.
    let res = reqwest::Client::new()
        .post(app.url("/a2a/OrderAgent"))
        .header(TEST_USER_HEADER, "bob@acme; user")
        .json(&send("hi"))
        .send()
        .await
        .unwrap();
    assert!(res.headers().get("ai-disclosure").is_none());
}

/// `#[middleware(global)]` reaches the A2A endpoint as it reaches
/// `#[controller]` endpoints: it records the paths it saw.
#[derive(Default)]
#[service]
struct GlobalProbe;

static GLOBAL_SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[middleware(global)]
impl Middleware for GlobalProbe {
    async fn handle(
        &self,
        req: phurax::middleware::Request,
        next: phurax::middleware::Next,
    ) -> Result<phurax::middleware::Response> {
        GLOBAL_SEEN
            .lock()
            .unwrap()
            .push(req.uri().path().to_string());
        Ok(next.run(req).await)
    }
}

fn global_middleware_saw(path: &str) -> bool {
    GLOBAL_SEEN.lock().unwrap().iter().any(|p| p == path)
}

#[phurax::test]
async fn global_middleware_runs_on_a2a() {
    let app = app().await;
    let (status, _) = post(&app, "/a2a/OrderAgent", Some("sam; support"), &send("hi")).await;
    assert_eq!(status, 200);
    assert!(global_middleware_saw("/a2a/OrderAgent"));
}

#[phurax::test]
async fn message_send_bodies_stay_bounded() {
    let app = app().await;
    // Over the endpoint's 64 KiB, behind the global middleware.
    let (status, got) = post(
        &app,
        "/a2a/OrderAgent",
        Some("sam; support"),
        &send(&"x".repeat(70 << 10)),
    )
    .await;
    assert_eq!(status, 413, "{got}");
}

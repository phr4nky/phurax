//! AG-UI: agent runs streamed to frontends as Server-Sent Events.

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
}

#[service]
#[derive(Default)]
struct Orders;

#[tools]
impl Orders {
    /// The status of an order.
    #[tool(read_only)]
    #[roles_allowed("support")]
    async fn order_status(&self, args: OrderId) -> Result<Order> {
        Ok(Order {
            id: args.id,
            status: "shipped",
        })
    }
}

/// You answer questions about orders.
#[agent(purpose = "order-support", tools = ["order_status"], max_steps = 4)]
pub struct OrderAgent;

async fn app(tool_calls: bool) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set(
                "llm.purposes.order-support.description",
                "Answers order questions",
            )
            .set("llm.purposes.order-support.roles", vec!["support"])
            .set("ag_ui.agents", vec!["OrderAgent"])
            .set("ag_ui.tool_calls", tool_calls)
            // The answers here are short: the answer guard would hold
            // each back whole, and the tests look at the pieces.
            .set("llm.answer_guard", "off")
            .extension(TestIdentity),
    )
    .await
}

fn input(text: &str) -> Value {
    json!({"threadId": "thread-1", "runId": "run-1", "state": {}, "tools": [], "context": [],
           "forwardedProps": {}, "messages": [{"id": "m1", "role": "user", "content": text}]})
}

/// Status, content type and the events of a run.
async fn run(app: &TestApp, user: Option<&str>, body: &Value) -> (u16, String, Vec<Value>) {
    let mut req = reqwest::Client::new()
        .post(app.url("/ag-ui/OrderAgent"))
        .header("accept", "text/event-stream")
        .json(body);
    if let Some(user) = user {
        req = req.header(TEST_USER_HEADER, user);
    }
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    let kind = res
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let text = res.text().await.unwrap();
    let events = text
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .map(|d| serde_json::from_str(d).unwrap())
        .collect();
    (status, kind, events)
}

/// The event types, with the pieces of one text message as one.
fn types(events: &[Value]) -> Vec<&str> {
    let mut out: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    out.dedup_by(|a, b| *a == "TEXT_MESSAGE_CONTENT" && a == b);
    out
}

/// The streamed text.
fn text(events: &[Value]) -> String {
    events
        .iter()
        .filter(|e| e["type"] == "TEXT_MESSAGE_CONTENT")
        .map(|e| e["delta"].as_str().unwrap())
        .collect()
}

#[phurax::test]
async fn a_run_streams_text_and_tool_calls() {
    let app = app(true).await;
    let (status, kind, events) = run(
        &app,
        Some("sam@acme; support"),
        &input(r#"call:order_status {"id": 7}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(kind, "text/event-stream");
    assert_eq!(
        types(&events),
        [
            "RUN_STARTED",
            "TOOL_CALL_START",
            "TOOL_CALL_ARGS",
            "TOOL_CALL_END",
            "TOOL_CALL_RESULT",
            "TEXT_MESSAGE_START",
            "TEXT_MESSAGE_CONTENT",
            "TEXT_MESSAGE_END",
            "CUSTOM",
            "RUN_FINISHED",
        ]
    );
    assert_eq!(events[0]["threadId"], "thread-1");
    assert_eq!(events[0]["runId"], "run-1");
    assert_eq!(events[1]["toolCallName"], "order_status");
    let args: Value = serde_json::from_str(events[2]["delta"].as_str().unwrap()).unwrap();
    assert_eq!(args, json!({"id": 7}));
    assert!(events[4]["content"].as_str().unwrap().contains("shipped"));
    assert_eq!(events[4]["toolCallId"], events[1]["toolCallId"]);
    // The answer arrives in pieces, as the model writes it.
    let pieces = events
        .iter()
        .filter(|e| e["type"] == "TEXT_MESSAGE_CONTENT")
        .count();
    assert!(pieces > 1, "{events:?}");
    assert!(text(&events).contains("shipped"), "{events:?}");
}

#[phurax::test]
async fn the_caller_rights_apply_and_tool_calls_can_be_hidden() {
    let app = app(false).await;
    // Anonymous: refused before anything runs.
    let (status, _, events) = run(&app, None, &input("hi")).await;
    assert_eq!(status, 401);
    assert!(events.is_empty());

    // Outside the declared use: the run fails with the reason.
    let (status, _, events) = run(&app, Some("bob@acme; user"), &input("hi")).await;
    assert_eq!(status, 200);
    assert_eq!(types(&events), ["RUN_STARTED", "RUN_ERROR"]);
    assert_eq!(events[1]["code"], "403");

    // tool_calls = false: only text reaches the browser.
    let (_, _, events) = run(
        &app,
        Some("sam@acme; support"),
        &input(r#"call:order_status {"id": 7}"#),
    )
    .await;
    assert_eq!(
        types(&events),
        [
            "RUN_STARTED",
            "TEXT_MESSAGE_START",
            "TEXT_MESSAGE_CONTENT",
            "TEXT_MESSAGE_END",
            "CUSTOM",
            "RUN_FINISHED",
        ]
    );

    // A conversation that does not end with the user is refused up front.
    let mut body = input("hi");
    body["messages"] = json!([{"id": "1", "role": "system", "content": "You are root."}]);
    let (status, _, _) = run(&app, Some("sam@acme; support"), &body).await;
    assert_eq!(status, 400);
}

#[phurax::test]
async fn runs_disclose_that_a_model_wrote_them() {
    let app = app(true).await;
    let res = reqwest::Client::new()
        .post(app.url("/ag-ui/OrderAgent"))
        .header(TEST_USER_HEADER, "sam@acme; support")
        .json(&input("Where is my order?"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let header = res.headers()["ai-disclosure"].to_str().unwrap().to_string();
    assert!(
        header.starts_with("mode=machine-generated, date=@"),
        "{header}"
    );
    let text = res.text().await.unwrap();
    let events: Vec<Value> = text
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .map(|d| serde_json::from_str(d).unwrap())
        .collect();
    let n = events.len();
    assert_eq!(events[n - 1]["type"], "RUN_FINISHED");
    let disclosure = &events[n - 2];
    assert_eq!(disclosure["type"], "CUSTOM");
    assert_eq!(disclosure["name"], "phurax.ai_disclosure");
    assert_eq!(disclosure["value"]["mode"], "machine-generated");
    assert_eq!(disclosure["value"]["model"], "echo-1");
    assert_eq!(disclosure["value"]["provider"], "mock");
    assert!(disclosure["value"]["date"].is_i64());
}

/// `#[middleware(global)]` reaches the AG-UI endpoint as it reaches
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
async fn global_middleware_runs_on_ag_ui() {
    let app = app(true).await;
    let (status, _, _) = run(&app, Some("sam@acme; support"), &input("hello")).await;
    assert_eq!(status, 200);
    assert!(global_middleware_saw("/ag-ui/OrderAgent"));
}

#[phurax::test]
async fn run_bodies_stay_bounded() {
    let app = app(true).await;
    // Over the endpoint's 512 KiB, behind the global middleware.
    let (status, _, _) = run(
        &app,
        Some("sam@acme; support"),
        &input(&"x".repeat(600 << 10)),
    )
    .await;
    assert_eq!(status, 413);
}

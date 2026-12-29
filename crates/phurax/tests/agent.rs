//! `#[agent]` in an application: tools called with the caller's rights.

use std::sync::atomic::{AtomicUsize, Ordering};

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use serde::{Deserialize, Serialize};

static CANCELLED: AtomicUsize = AtomicUsize::new(0);

#[derive(Deserialize, schemars::JsonSchema)]
struct OrderId {
    id: u32,
}

#[derive(Serialize)]
struct Order {
    id: u32,
    status: &'static str,
    customer: String,
}

#[service]
#[derive(Default)]
struct Orders;

#[tools]
impl Orders {
    /// The status of an order.
    #[tool(read_only)]
    #[roles_allowed("support", "admin")]
    async fn order_status(&self, principal: Principal, args: OrderId) -> Result<Order> {
        Ok(Order {
            id: args.id,
            status: "shipped",
            customer: format!("asked by {}", principal.subject),
        })
    }

    /// Cancels an order.
    #[tool(destructive)]
    #[roles_allowed("admin")]
    async fn cancel_order(&self, args: OrderId) -> Result<String> {
        CANCELLED.fetch_add(1, Ordering::SeqCst);
        Ok(format!("order {} cancelled", args.id))
    }

    /// Mails the customer about an order (its arguments leave the
    /// application).
    #[tool(outbound)]
    #[roles_allowed("mailer")]
    async fn mail_customer(&self, args: OrderId) -> Result<String> {
        Ok(format!("mailed about order {}", args.id))
    }
}

/// F-004: `#[tool(outbound)]` reaches the registration agents read; other
/// tools are not outbound.
#[test]
fn outbound_tools_are_registered_as_such() {
    let outbound = |name: &str| {
        phurax::ai::tools()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap()
            .outbound
    };
    assert!(outbound("mail_customer"));
    assert!(!outbound("order_status") && !outbound("cancel_order"));
}

/// You answer questions about orders. Look an order up before you answer.
#[agent(purpose = "order-support", tools = ["order_status", "cancel_order"], max_steps = 4)]
pub struct OrderAgent;

/// You handle cancellations. Cancel only orders the customer names.
#[agent(
    purpose = "order-support",
    tools = ["order_status", "cancel_order"],
    approve = ["cancel_order"],
    approvers = ["lead"]
)]
pub struct CancelAgent;

#[service]
struct Support {
    #[inject]
    agent: OrderAgent,
}

#[controller("/support")]
impl Support {
    #[post("/ask")]
    #[authenticated]
    async fn ask(&self, principal: Principal, question: String) -> Result<String> {
        Ok(self.agent.run(&principal, question).await?.text)
    }
}

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set(
                "llm.purposes.order-support.description",
                "Answers customer questions about their orders",
            )
            .set("llm.purposes.order-support.roles", vec!["support", "admin"])
            .extension(TestIdentity),
    )
    .await
}

async fn ask(app: &TestApp, user: &str, question: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(app.url("/support/ask"))
        .header(TEST_USER_HEADER, user)
        .body(question.to_string())
        .send()
        .await
        .unwrap()
}

#[phurax::test]
async fn the_agent_calls_tools_as_the_caller() {
    let app = app().await;
    let res = ask(&app, "sam@acme; support", r#"call:order_status {"id": 7}"#).await;
    assert_eq!(res.status(), 200);
    let text = res.text().await.unwrap();
    assert!(
        text.contains("shipped") && text.contains("asked by sam"),
        "{text}"
    );

    // A tool the caller may not use is not offered, so it is never called.
    let res = ask(&app, "sam@acme; support", r#"call:cancel_order {"id": 7}"#).await;
    assert_eq!(res.status(), 200);
    assert_eq!(CANCELLED.load(Ordering::SeqCst), 0);
    let res = ask(&app, "ada@acme; admin", r#"call:cancel_order {"id": 7}"#).await;
    assert!(res.text().await.unwrap().contains("order 7 cancelled"));
    assert_eq!(CANCELLED.load(Ordering::SeqCst), 1);

    // The declared use still decides who may run the agent at all.
    assert_eq!(ask(&app, "bob@acme; user", "hi").await.status(), 403);

    let llm = app.container().get::<Llm>().await.unwrap();
    let register = llm.register();
    let agent = register
        .agents
        .iter()
        .find(|a| a.name == "OrderAgent")
        .unwrap();
    assert_eq!(agent.name, "OrderAgent");
    assert_eq!(agent.purpose.as_deref(), Some("order-support"));
    assert_eq!(agent.tools, ["order_status", "cancel_order"]);
    assert!(
        agent
            .instructions
            .starts_with("You answer questions about orders.")
    );
}

async fn mcp(app: &TestApp, user: &str, body: serde_json::Value) -> serde_json::Value {
    reqwest::Client::new()
        .post(app.url("/mcp"))
        .header(TEST_USER_HEADER, user)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// K63: a tool an agent calls only after approval is not served over MCP,
/// where the client's model would call it with no review.
#[phurax::test]
async fn tools_that_wait_for_approval_are_not_served_over_mcp() {
    let app = app().await;
    let list = mcp(
        &app,
        "ada@acme; admin",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, ["order_status"], "{list}");
    let call = mcp(
        &app,
        "ada@acme; admin",
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "cancel_order", "arguments": {"id": 9}}}),
    )
    .await;
    assert_eq!(call["error"]["message"], "unknown tool", "{call}");

    // Served when the operator says so.
    let app = TestApp::start_with(
        Phurax::builder()
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set(
                "llm.purposes.order-support.description",
                "Answers customer questions about their orders",
            )
            .set("mcp.serve_approval_tools", true)
            .extension(TestIdentity),
    )
    .await;
    let list = mcp(
        &app,
        "ada@acme; admin",
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    assert_eq!(
        list["result"]["tools"].as_array().unwrap().len(),
        2,
        "{list}"
    );
}

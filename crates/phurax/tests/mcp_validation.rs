//! MCP tool arguments with #[derive(Validate)] are checked before the call;
//! the agent gets field errors it can act on, never its values echoed.

use std::sync::atomic::{AtomicU32, Ordering};

use phurax::prelude::*;
use phurax::testing::TestApp;
use phurax::{Config, Profile};
use serde::Deserialize;
use serde_json::{Value, json};

static CALLS: AtomicU32 = AtomicU32::new(0);

#[derive(Deserialize, schemars::JsonSchema, Validate)]
struct Feedback {
    #[validate(email)]
    email: String,
    #[validate(length(min = 10, max = 500), not_blank)]
    text: String,
    #[validate(range(min = 1, max = 5))]
    stars: u8,
}

#[service]
struct Support;

#[tools]
impl Support {
    /// Stores customer feedback.
    #[tool]
    #[permit_all]
    async fn send_feedback(&self, args: Feedback) -> Result<String> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(format!("thanks, {} stars", args.stars))
    }
}

async fn call(app: &TestApp, args: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "send_feedback", "arguments": args } });
    reqwest::Client::new()
        .post(app.url("/mcp"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn tool_arguments_are_validated() {
    let app = TestApp::start_with(
        Phurax::builder().config(Config::from_toml_str("", Profile::Test).unwrap()),
    )
    .await;

    let ok = call(
        &app,
        json!({ "email": "a@b.example", "text": "Great service, thanks!", "stars": 5 }),
    )
    .await;
    assert_eq!(ok["result"]["isError"], false, "{ok}");
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);

    let bad = call(
        &app,
        json!({ "email": "not-an-email-s3cr3t", "text": "          ", "stars": 9 }),
    )
    .await;
    let result = &bad["result"];
    assert_eq!(result["isError"], true, "{bad}");
    // The handler never ran.
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    let fields: Vec<&str> = result["structuredContent"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["field"].as_str().unwrap())
        .collect();
    assert!(
        fields.contains(&"email") && fields.contains(&"text") && fields.contains(&"stars"),
        "{fields:?}"
    );
    assert!(
        !bad.to_string().contains("s3cr3t"),
        "values are never echoed: {bad}"
    );
}

//! Against a local fake of the provider APIs.

use std::collections::VecDeque;
use std::sync::Mutex;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::json;

use super::*;

#[derive(Default)]
struct Fake {
    /// Answers in order: (status, body).
    answers: Mutex<VecDeque<(u16, Value)>>,
    /// Requests seen: (path, headers, body).
    seen: Mutex<Vec<(String, HeaderMap, Value)>>,
}

async fn answer(
    State(fake): State<Arc<Fake>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    fake.seen
        .lock()
        .unwrap()
        .push((uri.path().to_string(), headers, body));
    let (status, body) = fake
        .answers
        .lock()
        .unwrap()
        .pop_front()
        .expect("an answer is queued");
    (StatusCode::from_u16(status).unwrap(), Json(body))
}

async fn fake() -> (Arc<Fake>, String) {
    let fake = Arc::new(Fake::default());
    let app = Router::new()
        .route("/a/v1/messages", post(answer))
        .route("/o/v1/chat/completions", post(answer))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (fake, format!("http://{addr}"))
}

impl Fake {
    fn queue(&self, status: u16, body: Value) {
        self.answers.lock().unwrap().push_back((status, body));
    }

    fn seen(&self) -> Vec<(String, HeaderMap, Value)> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

fn anthropic_text(text: &str, input: u64, output: u64) -> Value {
    json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": input, "output_tokens": output, "cache_read_input_tokens": 2},
    })
}

fn openai_text(text: &str) -> Value {
    json!({
        "model": "llama3.3",
        "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 3},
    })
}

fn config(base: &str, extra: &str) -> Config {
    Config::from_toml_str(
        &format!(
            r#"
[llm]
default = "claude"

[llm.models.claude]
provider = "anthropic"
model = "claude-opus-5-5"
api_key = "sk-test"
base_url = "{base}/a/v1"
fallback = ["local"]

[llm.models.local]
provider = "openai"
model = "llama3.3"
base_url = "{base}/o/v1"
{extra}
"#
        ),
        Profile::Test,
    )
    .unwrap()
}

#[tokio::test]
async fn anthropic_request_with_personal_data_kept_inside() {
    let (fake, base) = fake().await;
    let llm = Llm::from_config(&config(&base, "")).unwrap();
    fake.queue(200, anthropic_text("I wrote to [EMAIL_1].", 10, 5));
    let reply = llm
        .chat(
            Chat::new()
                .system("Be brief.")
                .user("Mail ada@example.com about\u{200B} the order.")
                .max_tokens(300),
        )
        .await
        .unwrap();
    assert_eq!(reply.text, "I wrote to ada@example.com.");
    assert_eq!((reply.model.as_str(), reply.stop), ("claude", Stop::End));
    assert_eq!(
        reply.usage,
        Usage {
            input_tokens: 12,
            output_tokens: 5
        }
    );

    let seen = fake.seen();
    let (path, headers, body) = &seen[0];
    assert_eq!(path, "/a/v1/messages");
    assert_eq!(headers["x-api-key"], "sk-test");
    assert_eq!(headers["anthropic-version"], provider::ANTHROPIC_VERSION);
    assert_eq!(headers["anthropic-beta"], "server-side-fallback-2026-07-01");
    assert_eq!(
        body["messages"][0]["content"],
        "Mail [EMAIL_1] about the order."
    );
    assert_eq!(body["system"], "Be brief.");
    assert_eq!(body["max_tokens"], 300);
    assert!(!body.to_string().contains("ada@example.com"));
}

#[tokio::test]
async fn unavailable_models_fall_back() {
    let (fake, base) = fake().await;
    let llm = Llm::from_config(&config(&base, "")).unwrap();
    fake.queue(
        529,
        json!({"type": "error", "error": {"type": "overloaded_error", "message": "x"}}),
    );
    fake.queue(200, openai_text("from local"));
    let reply = llm.chat(Chat::new().user("Hi")).await.unwrap();
    assert_eq!(
        (reply.text.as_str(), reply.model.as_str()),
        ("from local", "local")
    );
    assert_eq!(reply.provider_model, "llama3.3");
    let seen = fake.seen();
    assert_eq!(seen[1].0, "/o/v1/chat/completions");
    // No key for the local model.
    assert!(seen[1].1.get("authorization").is_none());

    // Refusals fall back too.
    fake.queue(200, json!({"content": [], "stop_reason": "refusal", "usage": {"input_tokens": 3, "output_tokens": 0}}));
    fake.queue(200, openai_text("ok"));
    let reply = llm.chat(Chat::new().user("Hi")).await.unwrap();
    assert_eq!(reply.model, "local");
    assert_eq!(
        reply.usage.input_tokens,
        3 + 7,
        "tokens of every attempt count"
    );

    // The last model's failure is the answer.
    fake.queue(503, json!({}));
    fake.queue(503, json!({}));
    let err = llm.chat(Chat::new().user("Hi")).await.unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err:?}");
}

#[tokio::test]
async fn client_errors_do_not_fall_back_or_leak() {
    let (fake, base) = fake().await;
    let llm = Llm::from_config(&config(&base, "")).unwrap();
    fake.queue(
        400,
        json!({"type": "error", "error": {"type": "invalid_request_error", "message": "secret upstream detail"}}),
    );
    let err = llm.chat(Chat::new().user("Hi")).await.unwrap_err();
    assert!(matches!(err, Error::Internal(_)));
    assert_eq!(err.status(), 500);
    assert!(!format!("{err}").contains("secret upstream detail"));
    assert_eq!(fake.seen().len(), 1, "no fallback on a client error");

    fake.queue(401, json!({"error": {"type": "authentication_error"}}));
    let err = llm.chat(Chat::new().user("Hi")).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("llm.models.claude.api_key"),
        "{err:#}"
    );
}

#[tokio::test]
async fn budgets_per_tenant() {
    let (fake, base) = fake().await;
    let llm = Llm::from_config(&config(
        &base,
        "[llm.budget]\ntokens_per_day = 20\ntenants = { big = 1000 }",
    ))
    .unwrap();
    let acme = Tenant::new_unchecked("acme");
    fake.queue(200, anthropic_text("a", 10, 10));
    llm.chat(Chat::new().user("Hi").tenant(&acme))
        .await
        .unwrap();
    assert_eq!(llm.used_today(Some("acme")).await.unwrap(), 22);
    let err = llm
        .chat(Chat::new().user("Hi").tenant(&acme))
        .await
        .unwrap_err();
    assert_eq!(err.status(), 429);
    assert_eq!(
        fake.seen().len(),
        1,
        "refused before the provider is called"
    );

    // Other tenants have their own budget.
    let mut p = Principal::new("bob", Vec::<String>::new());
    p.tenant = Some("big".into());
    fake.queue(200, anthropic_text("b", 10, 10));
    fake.queue(200, anthropic_text("c", 10, 10));
    llm.chat(Chat::new().user("Hi").on_behalf_of(&p))
        .await
        .unwrap();
    llm.chat(Chat::new().user("Hi").on_behalf_of(&p))
        .await
        .unwrap();
}

#[derive(Debug, Deserialize, schemars::JsonSchema, PartialEq)]
struct Triage {
    category: String,
    urgent: bool,
    contact: Option<String>,
    score: u8,
}

#[tokio::test]
async fn extract_asks_for_a_schema_and_decodes() {
    let (fake, base) = fake().await;
    let llm = Llm::from_config(&config(&base, "")).unwrap();
    fake.queue(
        200,
        anthropic_text(
            r#"{"category":"billing","urgent":true,"contact":"[EMAIL_1]","score":3}"#,
            5,
            5,
        ),
    );
    let t: Triage = llm
        .extract(Chat::new().user("Refund please! eve@example.org"))
        .await
        .unwrap();
    assert_eq!(
        t,
        Triage {
            category: "billing".into(),
            urgent: true,
            contact: Some("eve@example.org".into()),
            score: 3
        }
    );
    let seen = fake.seen();
    let format = &seen[0].2["output_config"]["format"];
    assert_eq!(format["type"], "json_schema");
    assert_eq!(format["schema"]["additionalProperties"], false);
    assert!(format["schema"].get("$schema").is_none());
    assert!(
        format["schema"]["properties"]["score"]
            .get("maximum")
            .is_none()
    );

    fake.queue(200, anthropic_text("not json", 1, 1));
    let err = llm
        .extract::<Triage>(Chat::new().user("x"))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("no JSON"), "{err:#}");
}

#[tokio::test]
async fn a_rotated_secret_wins_over_the_configured_key() {
    let (fake, base) = fake().await;
    let secrets = Secrets::fixed([(
        "llm.models.claude.api_key".to_string(),
        "sk-rotated".to_string(),
    )]);
    let llm = Llm::build(
        &config(&base, ""),
        Some(secrets),
        Arc::new(MemoryBudgetStore::default()),
    )
    .unwrap();
    fake.queue(200, anthropic_text("a", 1, 1));
    llm.ask("Hi").await.unwrap();
    assert_eq!(fake.seen()[0].1["x-api-key"], "sk-rotated");
}

#[tokio::test]
async fn mock_provider() {
    let cfg = Config::from_toml_str(
        "[llm.models.m]\nprovider = \"mock\"\nmodel = \"m1\"\n[llm.pii]\nrestore = false",
        Profile::Test,
    )
    .unwrap();
    let llm = Llm::from_config(&cfg).unwrap();
    // One model is the default; the mock sees the redacted text.
    assert_eq!(
        llm.ask("call 0170 1234567").await.unwrap(),
        "mock: call [PHONE_1]"
    );
}

#[test]
fn configuration_errors_say_what_to_fix() {
    let err = |toml: &str, profile: Profile| {
        Llm::from_config(&Config::from_toml_str(toml, profile).unwrap())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    let m = "provider = \"mock\"\nmodel = \"x\"";
    assert!(
        err(
            &format!("[llm.models.a]\n{m}\n[llm.models.b]\n{m}"),
            Profile::Test
        )
        .contains("llm.default is missing")
    );
    assert!(
        err(
            &format!("[llm]\ndefault = \"z\"\n[llm.models.a]\n{m}"),
            Profile::Test
        )
        .contains("add [llm.models.z]")
    );
    assert!(
        err(
            &format!("[llm.models.a]\n{m}\nfallback = [\"b\"]"),
            Profile::Test
        )
        .contains("llm.models.a.fallback")
    );
    assert!(err(&format!("[llm.models.a]\n{m}"), Profile::Prod).contains("for dev and test"));
    assert!(
        err(
            "[llm.models.a]\nprovider = \"anthropic\"\nmodel = \"x\"\neffort = \"huge\"",
            Profile::Test
        )
        .contains("effort `huge`")
    );
    assert!(
        err(
            "[llm.models.a]\nprovider = \"gpt\"\nmodel = \"x\"",
            Profile::Test
        )
        .contains("provider `gpt` is unknown")
    );
    // Plain http to a provider is refused in prod unless allowed.
    assert!(
        err(
            "[llm.models.a]\nprovider = \"openai\"\nmodel = \"x\"\nbase_url = \"http://ollama:11434/v1\"",
            Profile::Prod
        )
        .contains("allow_http")
    );
}

#[tokio::test]
async fn requests_need_a_model_and_a_user_message() {
    let llm = Llm::from_config(&Config::from_toml_str("", Profile::Test).unwrap()).unwrap();
    let err = llm.ask("Hi").await.unwrap_err();
    assert!(err.to_string().contains("[llm.models.<name>]"), "{err}");
    let llm = Llm::from_config(
        &Config::from_toml_str(
            "[llm.models.m]\nprovider = \"mock\"\nmodel = \"m\"",
            Profile::Test,
        )
        .unwrap(),
    )
    .unwrap();
    let err = llm.chat(Chat::new().assistant("Hi")).await.unwrap_err();
    assert!(format!("{err:#}").contains("start with a user message"));
}

//! `Llm` in an application: injected into a service, called on behalf of
//! the caller, the tenant's budget enforced as `429`.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};

#[service]
struct Assistant {
    #[inject]
    llm: Llm,
}

#[controller("/assistant")]
impl Assistant {
    #[post("/ask")]
    #[authenticated]
    async fn ask(&self, principal: Principal, question: String) -> Result<String> {
        let reply = self
            .llm
            .chat(
                Chat::new()
                    .system("Answer briefly.")
                    .user(question)
                    .on_behalf_of(&principal)
                    .purpose("assistant"),
            )
            .await?;
        Ok(reply.text)
    }

    /// A summary a model wrote, disclosed as such.
    #[post("/summary")]
    #[authenticated]
    async fn summary(&self, principal: Principal, text: String) -> Result<AiGenerated<Summary>> {
        let reply = self
            .llm
            .chat(Chat::new().user(text).on_behalf_of(&principal))
            .await?;
        let summary = Summary {
            text: reply.text.clone(),
        };
        Ok(AiGenerated::from_reply(&reply, summary))
    }

    /// The same, after an editor looked at it.
    #[post("/reviewed")]
    #[authenticated]
    async fn reviewed(&self, principal: Principal, text: String) -> Result<AiGenerated<Summary>> {
        let reply = self
            .llm
            .chat(Chat::new().user(text).on_behalf_of(&principal))
            .await?;
        let summary = Summary {
            text: reply.text.clone(),
        };
        Ok(AiGenerated::from_reply(&reply, summary).reviewed_by("editor \"in chief\""))
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
struct Summary {
    text: String,
}

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set("llm.budget.tokens_per_day", 30)
            .extension(TestIdentity),
    )
    .await
}

async fn ask(app: &TestApp, user: &str, question: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(app.url("/assistant/ask"))
        .header(TEST_USER_HEADER, user)
        .body(question.to_string())
        .send()
        .await
        .unwrap()
}

#[phurax::test]
async fn answers_with_personal_data_restored() {
    let app = app().await;
    let res = ask(&app, "alice@acme; user", "Is ada@example.com a customer?").await;
    assert_eq!(res.status(), 200);
    // The mock echoes what it received (placeholders); the answer has the
    // address back.
    assert_eq!(
        res.text().await.unwrap(),
        "mock: Is ada@example.com a customer?"
    );
}

#[phurax::test]
async fn a_tenant_over_its_budget_gets_429() {
    let app = app().await;
    let long = "word ".repeat(40);
    assert_eq!(ask(&app, "alice@acme; user", &long).await.status(), 200);
    let res = ask(&app, "alice@acme; user", "again").await;
    assert_eq!(res.status(), 429);
    assert_eq!(res.headers()["content-type"], "application/problem+json");
    // Another tenant is not affected.
    assert_eq!(ask(&app, "bob@globex; user", "hi").await.status(), 200);
    let llm = app.container().get::<Llm>().await.unwrap();
    assert!(llm.used_today(Some("acme")).await.unwrap() >= 30);
}

#[phurax::test]
async fn the_endpoint_still_needs_its_access_rule() {
    let app = app().await;
    let res = reqwest::Client::new()
        .post(app.url("/assistant/ask"))
        .body("hi")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
}

#[phurax::test]
async fn generated_responses_carry_the_disclosure_header() {
    let app = app().await;
    let post = |path: &'static str| {
        reqwest::Client::new()
            .post(app.url(path))
            .header(TEST_USER_HEADER, "alice@acme; user")
            .body("Summarize this.")
            .send()
    };
    let res = post("/assistant/summary").await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["content-type"], "application/json");
    let header = res.headers()["ai-disclosure"].to_str().unwrap().to_string();
    assert!(
        header.starts_with("mode=machine-generated, model=\"echo-1\", provider=\"mock\", date=@"),
        "{header}"
    );
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["text"], "mock: Summarize this.");

    // A reviewer makes it ai-originated; quotes in the name stay inside the string.
    let res = post("/assistant/reviewed").await.unwrap();
    let header = res.headers()["ai-disclosure"].to_str().unwrap().to_string();
    assert!(
        header.starts_with(
            r#"mode=ai-originated, model="echo-1", provider="mock", reviewed-by="editor \"in chief\"", date=@"#
        ),
        "{header}"
    );

    // Plain endpoints disclose nothing.
    let res = ask(&app, "alice@acme; user", "hi").await;
    assert!(res.headers().get("ai-disclosure").is_none());

    let route = phurax::web::routes()
        .into_iter()
        .find(|r| r.path == "/assistant/summary")
        .unwrap();
    assert!(route.ai_disclosure);
    #[cfg(feature = "openapi")]
    {
        let doc: serde_json::Value = reqwest::get(app.url("/q/openapi"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ok = &doc["paths"]["/assistant/summary"]["post"]["responses"]["200"];
        assert!(ok["headers"]["AI-Disclosure"].is_object(), "{ok}");
        assert!(
            ok["content"]["application/json"]["schema"].is_object(),
            "{ok}"
        );
        let plain = &doc["paths"]["/assistant/ask"]["post"]["responses"]["200"];
        assert!(plain["headers"].is_null(), "{plain}");
    }
}

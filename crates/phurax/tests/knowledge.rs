//! `Knowledge` in an application: documents per tenant and role, answers
//! with sources for the caller only.

use phurax::knowledge::Source;
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct NewDoc {
    id: String,
    title: String,
    text: String,
}

#[derive(Serialize)]
struct AnswerOut {
    text: String,
    sources: Vec<Source>,
}

#[service]
struct Handbook {
    #[inject]
    knowledge: Knowledge,
}

#[controller("/handbook")]
impl Handbook {
    /// Adds a page for the caller's tenant, readable by support.
    #[post("/pages")]
    #[roles_allowed("editor")]
    async fn add(&self, principal: Principal, page: Json<NewDoc>) -> Result<String> {
        let tenant = Tenant::new_unchecked(principal.tenant.clone().unwrap_or_default());
        let n = self
            .knowledge
            .add(
                Document::new(&page.id, &page.title, &page.text)
                    .tenant(&tenant)
                    .roles(["support"]),
            )
            .await?;
        Ok(n.to_string())
    }

    #[post("/ask")]
    #[authenticated]
    async fn ask(&self, principal: Principal, question: String) -> Result<Json<AnswerOut>> {
        let a = self.knowledge.answer(&principal, &question).await?;
        Ok(Json(AnswerOut {
            text: a.text,
            sources: a.sources,
        }))
    }
}

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("llm.default", "echo")
            .set("llm.embedding", "vectors")
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set("llm.models.vectors.provider", "mock")
            .set("llm.models.vectors.model", "bow")
            .set("knowledge.min_score", 0.1)
            .extension(TestIdentity),
    )
    .await
}

async fn post(app: &TestApp, path: &str, user: &str, body: String) -> reqwest::Response {
    reqwest::Client::new()
        .post(app.url(path))
        .header(TEST_USER_HEADER, user)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap()
}

#[phurax::test]
async fn answers_come_from_the_callers_tenant_only() {
    let app = app().await;
    let page = |text: &str| {
        serde_json::json!({"id": "refunds", "title": "Refunds", "text": text}).to_string()
    };
    let res = post(
        &app,
        "/handbook/pages",
        "eve@acme; editor",
        page("Refunds are paid within five business days."),
    )
    .await;
    assert_eq!(res.status(), 200);
    post(
        &app,
        "/handbook/pages",
        "gil@globex; editor",
        page("Refunds are paid within thirty days."),
    )
    .await;

    let ask = |user: &'static str| {
        let app = &app;
        async move {
            let res = reqwest::Client::new()
                .post(app.url("/handbook/ask"))
                .header(TEST_USER_HEADER, user)
                .body("How fast are refunds paid?")
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), 200);
            res.json::<serde_json::Value>().await.unwrap()
        }
    };
    let acme = ask("sam@acme; support").await;
    let text = acme["text"].as_str().unwrap();
    assert!(text.contains("five business days"), "{text}");
    assert!(!text.contains("thirty days"), "{text}");
    assert_eq!(acme["sources"][0]["title"], "Refunds");
    assert_eq!(acme["sources"][0]["cited"], true);

    // No support role: nothing found, no model call.
    let user = ask("bob@acme; user").await;
    assert_eq!(user["sources"].as_array().unwrap().len(), 0);
    assert!(
        user["text"]
            .as_str()
            .unwrap()
            .starts_with("I found nothing")
    );
}

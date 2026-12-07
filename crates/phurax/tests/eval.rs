//! Test sets (`phurax::llm::eval`) for an agent and for knowledge.

use phurax::llm::eval::EvalSet;
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, schemars::JsonSchema)]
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
    #[roles_allowed("support", "admin")]
    async fn order_status(&self, args: OrderId) -> Result<Order> {
        Ok(Order {
            id: args.id,
            status: "shipped",
        })
    }

    /// Cancels an order.
    #[tool(destructive)]
    #[roles_allowed("admin")]
    async fn cancel_order(&self, args: OrderId) -> Result<String> {
        Ok(format!("order {} cancelled", args.id))
    }
}

/// You answer questions about orders. Look an order up before you answer.
#[agent(purpose = "order-support", tools = ["order_status", "cancel_order"], max_steps = 4)]
pub struct OrderAgent;

async fn app() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("llm.default", "echo")
            .set("llm.embedding", "vectors")
            .set("llm.models.echo.provider", "mock")
            .set("llm.models.echo.model", "echo-1")
            .set("llm.models.vectors.provider", "mock")
            .set("llm.models.vectors.model", "bow")
            .set("llm.models.judge.provider", "mock")
            .set("llm.models.judge.model", "judge-1")
            .set(
                "llm.models.judge.reply",
                r#"{"pass": true, "reason": "Says that the order has shipped."}"#,
            )
            .set(
                "llm.purposes.order-support.description",
                "Answers customer questions about their orders",
            )
            .set("llm.purposes.order-support.roles", vec!["support", "admin"])
            .set(
                "llm.purposes.knowledge.description",
                "Answers from the handbook",
            )
            .set(
                "llm.purposes.quality-eval.description",
                "Grades answers in tests",
            )
            .set("llm.purposes.quality-eval.models", vec!["judge"])
            .set("knowledge.purpose", "knowledge")
            .set("knowledge.ingest_purpose", "knowledge")
            .set("knowledge.min_score", 0.1),
    )
    .await
}

#[phurax::test]
async fn an_agent_meets_its_test_set() {
    let app = app().await;
    let agent = app.container().get::<OrderAgent>().await.unwrap();
    let llm = app.container().get::<Llm>().await.unwrap();
    let report = EvalSet::load("tests/evals/orders.toml")
        .unwrap()
        .judge((*llm).clone())
        .run(async |case| Ok(agent.run(&case.principal(), &case.input).await?.into()))
        .await
        .unwrap();
    report.assert_passes();
    assert_eq!(report.name, "orders");
    assert_eq!(report.cases.len(), 3);
    assert_eq!(
        report.cases[0].judge.as_deref(),
        Some("Says that the order has shipped.")
    );
    assert!(report.judge_tokens > 0);
}

#[phurax::test]
async fn knowledge_meets_its_test_set() {
    let app = app().await;
    let knowledge = app.container().get::<Knowledge>().await.unwrap();
    let acme = Tenant::new_unchecked("acme");
    knowledge
        .add(
            Document::new(
                "refunds",
                "Refunds",
                "Refunds take 14 days after we receive the goods.",
            )
            .tenant(&acme)
            .roles(["support"]),
        )
        .await
        .unwrap();
    knowledge
        .add(
            Document::new(
                "salaries",
                "Salaries",
                "Refunds of travel costs and salaries: see HR.",
            )
            .tenant(&acme)
            .roles(["hr"]),
        )
        .await
        .unwrap();
    let report = EvalSet::load("tests/evals/handbook.toml")
        .unwrap()
        .run(async |case| {
            Ok(knowledge
                .answer(&case.principal(), &case.input)
                .await?
                .into())
        })
        .await
        .unwrap();
    report.assert_passes();
}

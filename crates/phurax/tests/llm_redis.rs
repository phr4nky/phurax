//! `[llm.budget] store = "redis"`: two instances share a tenant's budget,
//! and Redis holds no tenant ids.

use phurax::prelude::*;
use phurax::redis::AsyncCommands;
use phurax::{Config, Profile, Redis, Tenant};

async fn instance() -> phurax::App {
    Phurax::builder()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .set("server.port", 0i64)
        .set("llm.models.echo.provider", "mock")
        .set("llm.models.echo.model", "echo-1")
        .set("llm.budget.store", "redis")
        .set("llm.budget.tokens_per_day", 40)
        .build()
        .await
        .unwrap()
}

#[tokio::test]
async fn instances_share_the_budget() {
    let a = instance().await;
    let b = instance().await;
    let llm_a = a.container().get::<Llm>().await.unwrap();
    let llm_b = b.container().get::<Llm>().await.unwrap();
    // A tenant of this run: the Dev Service container is reused.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = Tenant::new_unchecked(format!("t{nanos:x}"));

    let long = "word ".repeat(40);
    llm_a
        .chat(Chat::new().user(long).tenant(&tenant))
        .await
        .unwrap();
    let used = llm_b.used_today(Some(tenant.id())).await.unwrap();
    assert!(used >= 40, "the other instance sees {used}");
    let err = llm_b
        .chat(Chat::new().user("again").tenant(&tenant))
        .await
        .unwrap_err();
    assert_eq!(err.status(), 429);

    let redis = a.container().get::<Redis>().await.unwrap();
    let keys: Vec<String> = redis
        .connection()
        .keys("phurax:*:llm:budget:*")
        .await
        .unwrap();
    assert!(!keys.is_empty());
    assert!(keys.iter().all(|k| !k.contains(tenant.id())), "{keys:?}");
}

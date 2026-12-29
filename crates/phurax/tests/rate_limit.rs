//! Rate limits per principal and per tenant, in memory and shared between
//! two instances through Redis.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};

#[service]
struct Reports;

#[controller("/reports")]
impl Reports {
    #[get("/")]
    #[authenticated]
    async fn list(&self) -> Result<Vec<&'static str>> {
        Ok(vec!["q3"])
    }

    #[get("/public")]
    #[permit_all]
    async fn public(&self) -> Result<&'static str> {
        Ok("hello")
    }
}

async fn app(store: &str) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("http.rate_limit.per_principal", 3i64)
            .set("http.rate_limit.per_tenant", 5i64)
            .set("http.rate_limit.store", store)
            .extension(TestIdentity),
    )
    .await
}

async fn call(app: &TestApp, path: &str, user: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new().get(app.url(path));
    if let Some(u) = user {
        req = req.header(TEST_USER_HEADER, u);
    }
    req.send().await.unwrap()
}

/// Waits out the end of a minute, so a test's requests share one window.
async fn fresh_window() {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        % 60;
    if secs > 50 {
        tokio::time::sleep(std::time::Duration::from_secs(61 - secs)).await;
    }
}

fn unique(prefix: &str) -> String {
    format!("{prefix}{}", uuid::Uuid::new_v4().simple())
}

#[phurax::test]
async fn principals_and_tenants_are_limited() {
    let app = app("memory").await;
    fresh_window().await;
    let tenant = unique("t");
    let alice = format!("alice@{tenant}");
    for _ in 0..3 {
        assert_eq!(call(&app, "/reports", Some(&alice)).await.status(), 200);
    }
    let refused = call(&app, "/reports", Some(&alice)).await;
    assert_eq!(refused.status(), 429);
    let retry: u64 = refused.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    assert!(refused.text().await.unwrap().contains("principal"));

    // Bob has his own budget, but the tenant's (5) runs out: 3 used by
    // alice (her refused requests do not count), bob gets two more.
    for _ in 0..5 {
        assert_eq!(call(&app, "/reports", Some(&alice)).await.status(), 429);
    }
    let bob = format!("bob@{tenant}");
    for _ in 0..2 {
        assert_eq!(call(&app, "/reports", Some(&bob)).await.status(), 200);
    }
    let refused = call(&app, "/reports", Some(&bob)).await;
    assert_eq!(refused.status(), 429);
    assert!(refused.text().await.unwrap().contains("tenant"));

    // Another tenant is not affected; anonymous calls and health probes
    // are left to the per-IP limit.
    let carol = format!("carol@{}", unique("t"));
    assert_eq!(call(&app, "/reports", Some(&carol)).await.status(), 200);
    for _ in 0..10 {
        assert_eq!(call(&app, "/reports/public", None).await.status(), 200);
    }
    assert_eq!(
        call(&app, "/q/health/live", Some(&alice)).await.status(),
        200
    );
}

#[cfg(feature = "redis")]
#[phurax::test]
async fn instances_share_the_counters_in_redis() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let (one, two) = (app("redis").await, app("redis").await);
    fresh_window().await;
    let dave = unique("dave");
    assert_eq!(call(&one, "/reports", Some(&dave)).await.status(), 200);
    assert_eq!(call(&two, "/reports", Some(&dave)).await.status(), 200);
    assert_eq!(call(&one, "/reports", Some(&dave)).await.status(), 200);
    // The fourth call, on either instance, is over the shared limit.
    assert_eq!(call(&two, "/reports", Some(&dave)).await.status(), 429);

    // Keys hold hashes, never the subject.
    let redis = one.container().get::<phurax::Redis>().await.unwrap();
    let mut c = redis.connection();
    let keys: Vec<String> = phurax::redis::AsyncCommands::keys(&mut c, "phurax:*:rl:*")
        .await
        .unwrap();
    assert!(!keys.is_empty());
    assert!(keys.iter().all(|k| !k.contains("dave")), "{keys:?}");
}

#[phurax::test]
async fn unknown_store_stops_the_startup() {
    let err = TestApp::try_start_with(
        Phurax::builder()
            .set("http.rate_limit.per_principal", 3i64)
            .set("http.rate_limit.store", "disk"),
    )
    .await
    .err()
    .unwrap();
    assert!(err.to_string().contains("http.rate_limit.store"), "{err}");
}

//! `#[rate_limit]` on single endpoints: per principal, per client address
//! for anonymous requests, separate per endpoint, with `Retry-After`, and
//! shared between instances through Redis.

use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};

#[service]
struct Account;

#[controller("/account")]
impl Account {
    #[post("/login")]
    #[permit_all]
    #[rate_limit(per_hour = 3)]
    async fn login(&self) -> Result<&'static str> {
        Ok("ok")
    }

    #[post("/export")]
    #[authenticated]
    #[rate_limit(per_hour = 2)]
    async fn export(&self) -> Result<&'static str> {
        Ok("ok")
    }

    #[post("/ping")]
    #[authenticated]
    #[rate_limit(per_second = 1)]
    async fn ping(&self) -> Result<&'static str> {
        Ok("ok")
    }

    #[post("/guarded")]
    #[authenticated]
    #[rate_limit(per_minute = 1)]
    async fn guarded(&self) -> Result<&'static str> {
        Ok("ok")
    }

    #[post("/admin")]
    #[roles_allowed("admin")]
    #[rate_limit(per_hour = 2)]
    async fn admin(&self) -> Result<&'static str> {
        Ok("ok")
    }

    #[get("/free")]
    #[authenticated]
    async fn free(&self) -> Result<&'static str> {
        Ok("ok")
    }
}

async fn app(store: &str) -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .set("http.rate_limit.store", store)
            .extension(TestIdentity),
    )
    .await
}

async fn post(app: &TestApp, path: &str, user: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new().post(app.url(path));
    if let Some(u) = user {
        req = req.header(TEST_USER_HEADER, u);
    }
    req.send().await.unwrap()
}

fn unique(prefix: &str) -> String {
    format!("{prefix}{}", uuid::Uuid::new_v4().simple())
}

#[phurax::test]
async fn limits_per_principal_and_endpoint() {
    let app = app("memory").await;
    let (alice, bob) = (unique("alice"), unique("bob"));
    for _ in 0..2 {
        assert_eq!(
            post(&app, "/account/export", Some(&alice)).await.status(),
            200
        );
    }
    let refused = post(&app, "/account/export", Some(&alice)).await;
    assert_eq!(refused.status(), 429);
    let retry: u64 = refused.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=3600).contains(&retry), "{retry}");
    // Another principal has its own counter; other endpoints are not affected.
    assert_eq!(
        post(&app, "/account/export", Some(&bob)).await.status(),
        200
    );
    let free = reqwest::Client::new()
        .get(app.url("/account/free"))
        .header(TEST_USER_HEADER, &alice)
        .send()
        .await
        .unwrap();
    assert_eq!(free.status(), 200);

    // The limit shows in the OpenAPI document and the route list.
    let routes = phurax::web::routes();
    let export = routes.iter().find(|r| r.path == "/account/export").unwrap();
    assert_eq!(export.rate_limit.unwrap().to_string(), "2/h");
    #[cfg(feature = "openapi")]
    {
        let doc: serde_json::Value = reqwest::get(app.url("/q/openapi"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let op = &doc["paths"]["/account/export"]["post"];
        assert_eq!(op["x-phurax-rate-limit"], "2/h");
        assert!(op["responses"]["429"].is_object(), "{op}");
    }
}

#[phurax::test]
async fn anonymous_requests_count_per_address() {
    let app = app("memory").await;
    for _ in 0..3 {
        assert_eq!(post(&app, "/account/login", None).await.status(), 200);
    }
    assert_eq!(post(&app, "/account/login", None).await.status(), 429);
    // A forged X-Forwarded-For does not open a new counter (no trusted proxy).
    let forged = reqwest::Client::new()
        .post(app.url("/account/login"))
        .header("x-forwarded-for", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 429);
}

#[phurax::test]
async fn refused_requests_count_too() {
    let app = app("memory").await;
    // Unauthenticated attempts at a limited endpoint use up the address's
    // budget (brute force is limited whether it succeeds or not).
    // A one-minute window: both attempts fall into it however slow the
    // machine is.
    assert_eq!(post(&app, "/account/guarded", None).await.status(), 401);
    assert_eq!(post(&app, "/account/guarded", None).await.status(), 429);
}

#[phurax::test]
async fn windows_end() {
    let app = app("memory").await;
    let carol = unique("carol");
    // Inside one second at most one request passes.
    let mut statuses = Vec::new();
    for _ in 0..3 {
        statuses.push(
            post(&app, "/account/ping", Some(&carol))
                .await
                .status()
                .as_u16(),
        );
    }
    assert!(statuses.contains(&429), "{statuses:?}");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        post(&app, "/account/ping", Some(&carol)).await.status(),
        200
    );
}

#[cfg(feature = "redis")]
#[phurax::test]
async fn redis_counters_are_shared() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let (a, b) = (app("redis").await, app("redis").await);
    let dave = unique("dave");
    assert_eq!(post(&a, "/account/export", Some(&dave)).await.status(), 200);
    assert_eq!(post(&b, "/account/export", Some(&dave)).await.status(), 200);
    assert_eq!(post(&a, "/account/export", Some(&dave)).await.status(), 429);
    assert_eq!(post(&b, "/account/export", Some(&dave)).await.status(), 429);
}

/// F-014: own accounts from one client address share a budget of ten times
/// the endpoint's limit, so more accounts do not multiply it without end.
#[phurax::test]
async fn accounts_of_one_address_share_a_budget() {
    let app = app("memory").await;
    let mut statuses = Vec::new();
    for _ in 0..11 {
        let user = unique("mallory");
        for _ in 0..2 {
            statuses.push(post(&app, "/account/export", Some(&user)).await.status());
        }
    }
    let passed = statuses.iter().filter(|s| s.as_u16() == 200).count();
    assert_eq!(passed, 20, "{statuses:?}");
    assert!(
        statuses[20..].iter().all(|s| s.as_u16() == 429),
        "{statuses:?}"
    );
}

/// F-005: requests an account's own limit refuses do not spend the budget
/// it shares with the other accounts at its address: one account cannot
/// lock out every other account behind the same NAT or IPv6 network.
#[phurax::test]
async fn one_account_cannot_exhaust_its_address() {
    let app = app("memory").await;
    let (mallory, victim) = (unique("mallory"), unique("victim"));
    let mut statuses = Vec::new();
    // More requests than the shared budget (10 times the limit of 2).
    for _ in 0..25 {
        statuses.push(post(&app, "/account/export", Some(&mallory)).await.status());
    }
    assert!(
        statuses[..2].iter().all(|s| s.as_u16() == 200)
            && statuses[2..].iter().all(|s| s.as_u16() == 429),
        "{statuses:?}"
    );
    assert_eq!(
        post(&app, "/account/export", Some(&victim)).await.status(),
        200
    );
}

/// F-005: requests the access rule refuses count against the principal
/// (they stay limited) but not against the budget of its address.
#[phurax::test]
async fn forbidden_requests_do_not_exhaust_the_address() {
    let app = app("memory").await;
    let mallory = format!("{}; user", unique("mallory"));
    let admin = format!("{}; admin", unique("admin"));
    let mut statuses = Vec::new();
    for _ in 0..25 {
        statuses.push(post(&app, "/account/admin", Some(&mallory)).await.status());
    }
    assert!(
        statuses[..2].iter().all(|s| s.as_u16() == 403)
            && statuses[2..].iter().all(|s| s.as_u16() == 429),
        "{statuses:?}"
    );
    assert_eq!(
        post(&app, "/account/admin", Some(&admin)).await.status(),
        200
    );
}

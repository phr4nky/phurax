//! Recipe: tests through HTTP, with a test identity instead of a login
//! server. Tests the service of `rest.rs`.
//!
//! In a project this is `tests/api.rs` and starts with:
//!
//! ```ignore
//! #[path = "../src/main.rs"]
//! #[allow(dead_code)]
//! mod app;
//! ```
//!
//! Dev-dependencies: `phurax` with the `testing` feature, `reqwest`, `serde_json`.

use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::{Config, Phurax, Profile};
use serde_json::{Value, json};

/// The configuration of the test, in place of phurax.toml.
///
/// Three ways to configure a test:
/// - `TestApp::start()`: phurax.toml with the `test` profile, as it is.
/// - `.set("shop.max_quantity", 10i64)`: phurax.toml with single keys changed.
/// - `.config(…)`: only what the test states (below). Nothing is read from
///   phurax.toml then, so every section the application needs must be here.
const CONFIG: &str = r#"
[shop]
currency = "EUR"
max_quantity = 1000

# Role -> permissions. A role without an entry has none.
[auth.permissions]
clerk = ["orders:read", "orders:write"]
auditor = ["orders:read"]
manager = ["orders:read", "orders:manage"]
"#;

async fn start() -> TestApp {
    TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str(CONFIG, Profile::Test).unwrap())
            .set("shop.max_quantity", 10i64)
            // No login server in tests (and so no Docker for it): leave the
            // real mechanism out and let the `x-phurax-test-user` header say
            // who is calling.
            .without("oidc")
            .extension(TestIdentity),
    )
    .await
}

/// For every protected endpoint: one call that is allowed, one that is not.
#[phurax::test]
async fn orders_follow_the_access_rules() {
    let app = start().await;
    let http = reqwest::Client::new();
    // "subject; role, role"
    let clerk = "carla; clerk";
    let auditor = "anton; auditor";

    let created = http
        .post(app.url("/api/orders"))
        .header(TEST_USER_HEADER, clerk)
        .json(&json!({ "sku": "sku-1", "quantity": 2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let order: Value = created.json().await.unwrap();
    assert_eq!(order["ordered_by"], "carla");
    assert_eq!(order["currency"], "EUR");

    // Read-only role: may list, may not create.
    let listed = http
        .get(app.url("/api/orders"))
        .header(TEST_USER_HEADER, auditor)
        .send()
        .await
        .unwrap();
    assert_eq!(listed.status(), 200);
    let refused = http
        .post(app.url("/api/orders"))
        .header(TEST_USER_HEADER, auditor)
        .json(&json!({ "sku": "sku-1", "quantity": 2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);

    // Nobody: 401. The public endpoint: 200.
    let anonymous = http.get(app.url("/api/orders")).send().await.unwrap();
    assert_eq!(anonymous.status(), 401);
    let public = http
        .get(app.url("/api/orders/currency"))
        .send()
        .await
        .unwrap();
    assert_eq!(public.status(), 200);

    // The policy: not another clerk, but a manager (or the owner).
    let cancel = |user: &'static str| {
        http.delete(app.url("/api/orders/1"))
            .header(TEST_USER_HEADER, user)
            .send()
    };
    assert_eq!(cancel("otto; clerk").await.unwrap().status(), 403);
    assert_eq!(cancel("mara; manager").await.unwrap().status(), 204);
    assert_eq!(cancel("mara; manager").await.unwrap().status(), 404);

    // Ids are never reused: after the delete a new order gets a new id.
    let again: Value = http
        .post(app.url("/api/orders"))
        .header(TEST_USER_HEADER, clerk)
        .json(&json!({ "sku": "sku-2", "quantity": 1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(again["id"], 2);

    // A role: only administrators clear the list.
    let clear = |user: &'static str| {
        http.delete(app.url("/api/orders"))
            .header(TEST_USER_HEADER, user)
            .send()
    };
    assert_eq!(clear(clerk).await.unwrap().status(), 403);
    assert_eq!(clear("ada; admin").await.unwrap().status(), 204);
}

#[phurax::test]
async fn invalid_orders_are_refused_with_the_failing_fields() {
    let app = start().await;
    let http = reqwest::Client::new();
    let post = |body: Value| {
        http.post(app.url("/api/orders"))
            .header(TEST_USER_HEADER, "carla; clerk")
            .json(&body)
            .send()
    };

    // A body that is not the expected JSON: 422 (not JSON at all: 400).
    let wrong_shape = post(json!({ "sku": "sku-1" })).await.unwrap();
    assert_eq!(wrong_shape.status(), 422);

    // Field validation: 422 and the fields to fix.
    let invalid = post(json!({ "sku": " ", "quantity": 0 })).await.unwrap();
    assert_eq!(invalid.status(), 422);
    let problem: Value = invalid.json().await.unwrap();
    let fields: Vec<&str> = problem["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["field"].as_str())
        .collect();
    assert!(
        fields.contains(&"sku") && fields.contains(&"quantity"),
        "{problem}"
    );

    // The business rule: 400.
    let too_many = post(json!({ "sku": "sku-1", "quantity": 11 }))
        .await
        .unwrap();
    assert_eq!(too_many.status(), 400);

    // Unknown order: 404.
    let missing = http
        .get(app.url("/api/orders/99"))
        .header(TEST_USER_HEADER, "carla; clerk")
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
}

/// Middleware is tested through HTTP like the endpoints it wraps.
#[phurax::test]
async fn read_only_mode_refuses_changes() {
    let app = TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str(CONFIG, Profile::Test).unwrap())
            .set("shop.read_only", true)
            .without("oidc")
            .extension(TestIdentity),
    )
    .await;
    let http = reqwest::Client::new();
    let create = http
        .post(app.url("/api/orders"))
        .header(TEST_USER_HEADER, "carla; clerk")
        .json(&json!({ "sku": "sku-1", "quantity": 2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), 503);
    let list = http
        .get(app.url("/api/orders"))
        .header(TEST_USER_HEADER, "carla; clerk")
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
}

/// Lost updates: a change needs the ETag of the version it was based on.
#[phurax::test]
async fn stale_changes_are_refused() {
    let app = start().await;
    let http = reqwest::Client::new();
    let clerk = "carla; clerk";
    http.post(app.url("/api/orders"))
        .header(TEST_USER_HEADER, clerk)
        .json(&json!({ "sku": "sku-1", "quantity": 2 }))
        .send()
        .await
        .unwrap();
    let read = http
        .get(app.url("/api/orders/1"))
        .header(TEST_USER_HEADER, clerk)
        .send()
        .await
        .unwrap();
    let etag = read.headers()["etag"].to_str().unwrap().to_string();
    let change = |if_match: Option<&str>, quantity: u32| {
        let mut req = http
            .patch(app.url("/api/orders/1"))
            .header(TEST_USER_HEADER, clerk)
            .json(&json!({ "quantity": quantity }));
        if let Some(tag) = if_match {
            req = req.header("if-match", tag);
        }
        req.send()
    };
    // Another clerk's order: 403 from the policy, whatever the ETag.
    let other = http
        .patch(app.url("/api/orders/1"))
        .header(TEST_USER_HEADER, "otto; clerk")
        .header("if-match", &etag)
        .json(&json!({ "quantity": 9 }))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 403);
    // Without If-Match: 428. With the current ETag: 200.
    assert_eq!(change(None, 3).await.unwrap().status(), 428);
    assert_eq!(change(Some(&etag), 3).await.unwrap().status(), 200);
    // The same ETag again is stale now: 412, the first change stays.
    assert_eq!(change(Some(&etag), 4).await.unwrap().status(), 412);
}

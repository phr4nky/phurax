//! Runs against real Postgres and Redis containers (Dev Services); skipped
//! when Docker is not available. Authentication uses `TestIdentity`, so no
//! Keycloak is needed here.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod app;

use phurax::Phurax;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

async fn start() -> Option<TestApp> {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return None;
    }
    Some(TestApp::start_with(Phurax::builder().without("oidc").extension(TestIdentity)).await)
}

#[phurax::test]
async fn crud_with_roles() {
    let Some(app) = start().await else { return };
    let http = reqwest::Client::new();
    let admin = "alice; admin, user";
    let user = "bob; user";
    let email = format!("{}@example.com", std::process::id());

    let denied = http
        .post(app.url("/api/users"))
        .header(TEST_USER_HEADER, user)
        .json(&serde_json::json!({ "name": "Eve", "email": email }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);

    let created = http
        .post(app.url("/api/users"))
        .header(TEST_USER_HEADER, admin)
        .json(&serde_json::json!({ "name": "Ada", "email": email }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let created: serde_json::Value = created.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let duplicate = http
        .post(app.url("/api/users"))
        .header(TEST_USER_HEADER, admin)
        .json(&serde_json::json!({ "name": "Ada", "email": email }))
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), 409);

    let found: serde_json::Value = http
        .get(app.url(&format!("/api/users/{id}")))
        .header(TEST_USER_HEADER, user)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(found["name"], "Ada");

    let anonymous = http
        .get(app.url(&format!("/api/users/{id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);

    let deleted = http
        .delete(app.url(&format!("/api/users/{id}")))
        .header(TEST_USER_HEADER, admin)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 204);

    let gone = http
        .get(app.url(&format!("/api/users/{id}")))
        .header(TEST_USER_HEADER, user)
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), 404);

    let ready = http.get(app.url("/q/health/ready")).send().await.unwrap();
    assert_eq!(ready.status(), 200);
}

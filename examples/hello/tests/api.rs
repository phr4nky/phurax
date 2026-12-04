#[path = "../src/main.rs"]
#[allow(dead_code)]
mod app;

use phurax::testing::TestApp;

#[phurax::test]
async fn greets_by_name() {
    let app = TestApp::start().await;
    let resp = reqwest::get(app.url("/hello/world")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["message"], "Hello, world!");
}

#[phurax::test]
async fn creates_greeting_from_json() {
    let app = TestApp::start().await;
    let resp = reqwest::Client::new()
        .post(app.url("/hello"))
        .json(&serde_json::json!({ "name": "Ferris" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["message"], "Hello, Ferris!");
}

#[phurax::test]
async fn unknown_route_is_problem_json() {
    let app = TestApp::start().await;
    let resp = reqwest::get(app.url("/nope")).await.unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.headers()["content-type"], "application/problem+json");
}

#[phurax::test]
async fn health_and_openapi() {
    let app = TestApp::start().await;
    let live = reqwest::get(app.url("/q/health/ready")).await.unwrap();
    assert_eq!(live.status(), 200);
    let spec: serde_json::Value = reqwest::get(app.url("/q/openapi"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(
        spec["paths"]["/hello/{name}"]["get"].is_object(),
        "{spec:#}"
    );
}

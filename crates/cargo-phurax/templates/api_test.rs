#[path = "../src/main.rs"]
#[allow(dead_code)]
mod app;

use phurax::testing::TestApp;

#[phurax::test]
async fn says_hello() {
    let app = TestApp::start().await;
    let body: serde_json::Value = reqwest::get(app.url("/hello/world"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["message"], "Hello, world!");
}

# Testing

```rust
use phurax::testing::{TestApp, TestIdentity, TEST_USER_HEADER};

#[phurax::test]
async fn admins_can_create_users() {
    let app = TestApp::start_with(Phurax::builder().without("oidc").extension(TestIdentity)).await;
    let resp = reqwest::Client::new()
        .post(app.url("/api/users"))
        .header(TEST_USER_HEADER, "alice; admin")
        .json(&serde_json::json!({ "name": "Ada", "email": "ada@example.com" }))
        .send().await.unwrap();
    assert_eq!(resp.status(), 201);
}
```

`TestApp` runs the real application on a random port in the `test` profile, with Dev Services.
`TestIdentity` refuses to start outside the `test` profile. A dev or test server bound to localhost
answers only requests whose `Host` names localhost (`403` otherwise), so a web page cannot reach it
through DNS rebinding; in-process requests without a `Host` (`App::router`) work in test.

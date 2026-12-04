//! End-to-end checks of the OIDC extension and the access rules.

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use phurax::prelude::*;
use phurax::security::OidcExtension;
use phurax::testing::TestApp;
use serde_json::json;

const ISSUER: &str = "https://issuer.test/realms/phurax";
const PRIVATE_KEY: &[u8] =
    include_bytes!("../../phurax-security/tests/fixtures/test-only-private.pem");
const JWKS: &str = include_str!("../../phurax-security/tests/fixtures/test-only-jwks.json");

#[service]
struct Reports;

#[controller("/reports")]
impl Reports {
    #[get("/public")]
    #[permit_all]
    async fn public(&self) -> &'static str {
        "public"
    }

    #[get("/mine")]
    #[authenticated]
    async fn mine(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }

    #[delete("/{id}")]
    #[roles_allowed("admin")]
    #[audited]
    async fn delete(&self, id: u32) -> Result<()> {
        let _ = id;
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn token(claims: serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(PRIVATE_KEY).unwrap(),
    )
    .unwrap()
}

fn user(sub: &str, roles: &[&str]) -> String {
    token(json!({
        "iss": ISSUER, "sub": sub, "exp": now() + 300,
        "realm_access": { "roles": roles }
    }))
}

async fn jwks_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = axum::Router::new().route(
        "/jwks",
        axum::routing::get(|| async { ([("content-type", "application/json")], JWKS) }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}/jwks")
}

async fn app() -> TestApp {
    let jwks = jwks_server().await;
    TestApp::start_with(
        Phurax::builder_bare()
            .set("auth.oidc.issuer", ISSUER)
            .set("auth.oidc.jwks_url", jwks.as_str())
            .set("devservices.enabled", false)
            .extension(OidcExtension),
    )
    .await
}

async fn call(app: &TestApp, method: reqwest::Method, path: &str, token: Option<&str>) -> u16 {
    let mut req = reqwest::Client::new().request(method, app.url(path));
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    req.send().await.unwrap().status().as_u16()
}

#[phurax::test]
async fn deny_by_default_rules_are_enforced() {
    let app = app().await;
    let get = reqwest::Method::GET;
    let delete = reqwest::Method::DELETE;

    assert_eq!(call(&app, get.clone(), "/reports/public", None).await, 200);
    assert_eq!(call(&app, get.clone(), "/reports/mine", None).await, 401);
    assert_eq!(
        call(
            &app,
            get.clone(),
            "/reports/mine",
            Some(&user("bob", &["user"]))
        )
        .await,
        200
    );
    assert_eq!(call(&app, delete.clone(), "/reports/1", None).await, 401);
    assert_eq!(
        call(
            &app,
            delete.clone(),
            "/reports/1",
            Some(&user("bob", &["user"]))
        )
        .await,
        403
    );
    assert_eq!(
        call(
            &app,
            delete.clone(),
            "/reports/1",
            Some(&user("alice", &["admin"]))
        )
        .await,
        204
    );
}

#[phurax::test]
async fn principal_is_passed_to_the_handler() {
    let app = app().await;
    let body = reqwest::Client::new()
        .get(app.url("/reports/mine"))
        .bearer_auth(user("alice", &[]))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "alice");
}

#[phurax::test]
async fn forged_and_invalid_tokens_are_rejected() {
    let app = app().await;
    let get = reqwest::Method::GET;

    // HS256 signed with the public JWKS as secret: classic algorithm confusion.
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test-key".into());
    let hs = jsonwebtoken::encode(
        &header,
        &json!({ "iss": ISSUER, "sub": "mallory", "exp": now() + 300 }),
        &EncodingKey::from_secret(JWKS.as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&hs)).await,
        401
    );

    let expired = token(json!({ "iss": ISSUER, "sub": "bob", "exp": now() - 3600 }));
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&expired)).await,
        401
    );

    let wrong_issuer =
        token(json!({ "iss": "https://evil.test", "sub": "bob", "exp": now() + 300 }));
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&wrong_issuer)).await,
        401
    );

    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some("not-a-jwt")).await,
        401
    );

    // A broken token is rejected even on a public endpoint (no silent downgrade).
    assert_eq!(
        call(&app, get.clone(), "/reports/public", Some("not-a-jwt")).await,
        401
    );
}

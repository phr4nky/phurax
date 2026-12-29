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

#[derive(serde::Deserialize)]
struct NewReport {
    #[allow(dead_code)]
    title: String,
}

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

    #[post("/")]
    #[roles_allowed("admin")]
    #[audited]
    async fn create(&self, Json(report): Json<NewReport>) -> Result<()> {
        let _ = report;
        Ok(())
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
    jwks_server_with(JWKS.to_string()).await
}

async fn jwks_server_with(jwks: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = phurax_http::Router::new().route(
        "/jwks",
        phurax_http::routing::get(move || {
            let jwks = jwks.clone();
            async move { ([("content-type", "application/json")], jwks) }
        }),
    );
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    format!("http://{addr}/jwks")
}

async fn app() -> TestApp {
    app_with_audience(None).await
}

async fn app_with_audience(audience: Option<&str>) -> TestApp {
    let jwks = jwks_server().await;
    let mut builder = Phurax::builder_bare()
        .set("auth.oidc.issuer", ISSUER)
        .set("auth.oidc.jwks_url", jwks.as_str())
        .set("devservices.enabled", false)
        .extension(OidcExtension);
    if let Some(aud) = audience {
        builder = builder.set("auth.oidc.audience", aud);
    }
    TestApp::start_with(builder).await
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

#[phurax::test]
async fn configured_audience_requires_the_aud_claim() {
    let app = app_with_audience(Some("my-api")).await;
    let get = reqwest::Method::GET;
    let claims = |aud: Option<&str>| {
        let mut c = json!({ "iss": ISSUER, "sub": "bob", "exp": now() + 300 });
        if let Some(aud) = aud {
            c["aud"] = json!(aud);
        }
        token(c)
    };
    // A token without `aud` used to pass the audience check.
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&claims(None))).await,
        401
    );
    assert_eq!(
        call(
            &app,
            get.clone(),
            "/reports/mine",
            Some(&claims(Some("other")))
        )
        .await,
        401
    );
    assert_eq!(
        call(
            &app,
            get.clone(),
            "/reports/mine",
            Some(&claims(Some("my-api")))
        )
        .await,
        200
    );
}

#[phurax::test]
async fn id_and_other_non_access_tokens_are_rejected() {
    let app = app().await;
    let get = reqwest::Method::GET;
    let id_token = token(json!({ "iss": ISSUER, "sub": "bob", "exp": now() + 300, "typ": "ID" }));
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&id_token)).await,
        401
    );
    let access = token(json!({ "iss": ISSUER, "sub": "bob", "exp": now() + 300, "typ": "Bearer" }));
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&access)).await,
        200
    );
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    header.typ = Some("logout+jwt".into());
    let logout = jsonwebtoken::encode(
        &header,
        &json!({ "iss": ISSUER, "sub": "bob", "exp": now() + 300 }),
        &EncodingKey::from_rsa_pem(PRIVATE_KEY).unwrap(),
    )
    .unwrap();
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&logout)).await,
        401
    );
}

#[phurax::test]
async fn access_rule_is_checked_before_the_body_is_parsed() {
    let app = app().await;
    let client = reqwest::Client::new();
    // Anonymous, malformed body: 401, not a 422 that describes the schema.
    let anon = client
        .post(app.url("/reports"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), 401);
    assert!(!anon.text().await.unwrap().contains("missing field"));
    let forbidden = client
        .post(app.url("/reports"))
        .bearer_auth(user("bob", &["user"]))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 403);
    let admin = client
        .post(app.url("/reports"))
        .bearer_auth(user("alice", &["admin"]))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(admin.status(), 422);
}

#[phurax::test]
async fn prod_requires_an_audience_and_https() {
    let build = |issuer: &str, audience: Option<&str>| {
        let mut b = Phurax::builder_bare()
            .profile(phurax::Profile::Prod)
            .set("auth.oidc.issuer", issuer)
            .extension(OidcExtension);
        if let Some(aud) = audience {
            b = b.set("auth.oidc.audience", aud);
        }
        b.build()
    };
    let err = build(ISSUER, None)
        .await
        .err()
        .expect("must not start without an audience");
    assert!(err.to_string().contains("auth.oidc.audience"), "{err}");
    let err = build("http://issuer.test/realms/phurax", Some("my-api"))
        .await
        .err()
        .expect("must not start with an http issuer");
    assert!(err.to_string().contains("https"), "{err}");
    let err = build(ISSUER, Some("my-api"))
        .await
        .err()
        .expect("must not start while the ID-token check is off only by default");
    assert!(
        err.to_string().contains("auth.oidc.id_token_clients"),
        "{err}"
    );
    let explicit = Phurax::builder_bare()
        .profile(phurax::Profile::Prod)
        .set("auth.oidc.issuer", ISSUER)
        .set("auth.oidc.audience", "my-api")
        .set("auth.oidc.id_token_clients", toml::Value::Array(vec![]))
        .extension(OidcExtension)
        .build()
        .await;
    assert!(explicit.is_ok());
}

#[phurax::test]
async fn array_issuer_and_empty_subject_are_rejected() {
    let app = app().await;
    let get = reqwest::Method::GET;
    let array_iss =
        token(json!({ "iss": [ISSUER, "https://other.test"], "sub": "bob", "exp": now() + 300 }));
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&array_iss)).await,
        401
    );
    let empty_sub = token(json!({ "iss": ISSUER, "sub": "", "exp": now() + 300 }));
    assert_eq!(
        call(&app, get.clone(), "/reports/mine", Some(&empty_sub)).await,
        401
    );
}

#[phurax::test]
async fn encryption_keys_and_other_algorithms_do_not_verify() {
    for (field, value) in [("use", "enc"), ("alg", "PS256")] {
        let mut jwks: serde_json::Value = serde_json::from_str(JWKS).unwrap();
        jwks["keys"][0][field] = json!(value);
        let url = jwks_server_with(jwks.to_string()).await;
        let app = TestApp::start_with(
            Phurax::builder_bare()
                .set("auth.oidc.issuer", ISSUER)
                .set("auth.oidc.jwks_url", url.as_str())
                .set("devservices.enabled", false)
                .extension(OidcExtension),
        )
        .await;
        assert_eq!(
            call(
                &app,
                reqwest::Method::GET,
                "/reports/mine",
                Some(&user("bob", &[]))
            )
            .await,
            401,
            "{field}={value}"
        );
    }
}

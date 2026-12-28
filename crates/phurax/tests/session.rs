//! Cookie sessions end to end against a mock identity provider: login with
//! PKCE, the session cookie, token refresh, CSRF protection and logout.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use phurax::prelude::*;
use phurax::security::OidcExtension;
use phurax::session::SessionExtension;
use phurax::testing::TestApp;
use phurax_http::extract::{Form, Query, State};
use phurax_http::http::{HeaderMap, StatusCode};
use phurax_http::response::{IntoResponse, Redirect};
use serde_json::json;
use sha2::{Digest, Sha256};

const PRIVATE_KEY: &[u8] =
    include_bytes!("../../phurax-security/tests/fixtures/test-only-private.pem");
const JWKS: &str = include_str!("../../phurax-security/tests/fixtures/test-only-jwks.json");
/// base64("web:s3cret")
const CLIENT_BASIC: &str = "Basic d2ViOnMzY3JldA==";

#[service]
struct Reports;

/// A global middleware: it must run around the session endpoints too.
#[derive(Default)]
#[service]
struct Stamp;

#[middleware(global)]
impl phurax::middleware::Middleware for Stamp {
    async fn handle(
        &self,
        req: phurax::middleware::Request,
        next: phurax::middleware::Next,
    ) -> Result<phurax_http::response::Response> {
        let mut res = next.run(req).await;
        res.headers_mut()
            .insert("x-global-middleware", "1".parse().expect("header"));
        Ok(res)
    }
}

#[controller("/reports")]
impl Reports {
    #[get("/mine")]
    #[authenticated]
    async fn mine(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }

    #[post("/")]
    #[authenticated]
    async fn create(&self, principal: Principal) -> Result<String> {
        Ok(format!("created by {}", principal.subject))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ------------------------------------------------------------- mock IdP

#[derive(Default)]
struct Idp {
    issuer: Mutex<String>,
    /// code → (code_challenge, redirect_uri)
    codes: Mutex<HashMap<String, (String, String)>>,
    refresh_tokens: Mutex<Vec<String>>,
    token_calls: Mutex<Vec<String>>,
    /// Lifetime of the next access token.
    lifetime: Mutex<u64>,
}

impl Idp {
    fn access_token(&self, sub: &str) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        jsonwebtoken::encode(
            &header,
            &json!({
                "iss": *self.issuer.lock().unwrap(), "sub": sub,
                "exp": now() + *self.lifetime.lock().unwrap(),
                "realm_access": { "roles": ["user"] }
            }),
            &EncodingKey::from_rsa_pem(PRIVATE_KEY).unwrap(),
        )
        .unwrap()
    }

    fn tokens(&self) -> phurax_http::response::Response {
        let n = self.refresh_tokens.lock().unwrap().len();
        let refresh = format!("refresh-{n}");
        self.refresh_tokens.lock().unwrap().push(refresh.clone());
        phurax_http::Json(json!({
            "access_token": self.access_token("alice"),
            "token_type": "Bearer",
            "expires_in": *self.lifetime.lock().unwrap(),
            "refresh_token": refresh,
            "id_token": "id-token-for-logout",
        }))
        .into_response()
    }
}

async fn authorize(
    State(idp): State<Arc<Idp>>,
    Query(q): Query<HashMap<String, String>>,
) -> phurax_http::response::Response {
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "web");
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(!q.contains_key("code_verifier"));
    let code = format!("code-{}", idp.codes.lock().unwrap().len());
    idp.codes.lock().unwrap().insert(
        code.clone(),
        (q["code_challenge"].clone(), q["redirect_uri"].clone()),
    );
    if q.get("scope").is_some_and(|s| s.contains("deny")) {
        return Redirect::to(&format!(
            "{}?error=access_denied&state={}",
            q["redirect_uri"], q["state"]
        ))
        .into_response();
    }
    Redirect::to(&format!(
        "{}?code={code}&state={}",
        q["redirect_uri"], q["state"]
    ))
    .into_response()
}

async fn token(
    State(idp): State<Arc<Idp>>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> phurax_http::response::Response {
    let refused = (
        StatusCode::BAD_REQUEST,
        phurax_http::Json(json!({"error": "invalid_grant", "error_description": "secret details"})),
    );
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(CLIENT_BASIC) {
        return (
            StatusCode::UNAUTHORIZED,
            phurax_http::Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    idp.token_calls
        .lock()
        .unwrap()
        .push(f["grant_type"].clone());
    match f["grant_type"].as_str() {
        "authorization_code" => {
            let Some((challenge, redirect_uri)) = idp.codes.lock().unwrap().remove(&f["code"])
            else {
                return refused.into_response();
            };
            let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(f["code_verifier"].as_bytes()));
            if computed != challenge || redirect_uri != f["redirect_uri"] {
                return refused.into_response();
            }
            idp.tokens()
        }
        "refresh_token" => {
            // Rotation: only the newest refresh token works.
            let newest = idp.refresh_tokens.lock().unwrap().last().cloned();
            if newest.as_deref() != Some(f["refresh_token"].as_str()) {
                return refused.into_response();
            }
            *idp.lifetime.lock().unwrap() = 3600;
            idp.tokens()
        }
        _ => refused.into_response(),
    }
}

async fn mock_idp() -> (String, Arc<Idp>) {
    let idp = Arc::new(Idp::default());
    *idp.lifetime.lock().unwrap() = 3600;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    *idp.issuer.lock().unwrap() = base.clone();
    let discovery = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "end_session_endpoint": format!("{base}/logout"),
        "jwks_uri": format!("{base}/jwks"),
    });
    let router = phurax_http::Router::new()
        .route(
            "/.well-known/openid-configuration",
            phurax_http::routing::get(move || {
                let d = discovery.clone();
                async move { phurax_http::Json(d) }
            }),
        )
        .route(
            "/jwks",
            phurax_http::routing::get(|| async { ([("content-type", "application/json")], JWKS) }),
        )
        .route("/authorize", phurax_http::routing::get(authorize))
        .route("/token", phurax_http::routing::post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    (base, idp)
}

// ------------------------------------------------------------- browser

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// `name=value` of a Set-Cookie header, checking the attributes.
fn set_cookie(res: &reqwest::Response, name: &str) -> Option<String> {
    res.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(&format!("{name}=")))
        .map(|c| {
            for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
                assert!(c.contains(attr), "{attr} missing in {c}");
            }
            c.split(';').next().unwrap().to_string()
        })
}

fn location(res: &reqwest::Response) -> String {
    res.headers()["location"].to_str().unwrap().to_string()
}

/// Logs in like a browser; returns the session cookie (`name=value`).
async fn login(app: &TestApp) -> String {
    let http = client();
    let res = http
        .get(app.url("/auth/login?return_to=/reports/mine"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 302);
    let login_cookie = set_cookie(&res, "__Host-phurax-login").unwrap();
    let at_idp = http.get(location(&res)).send().await.unwrap();
    let callback = location(&at_idp);
    assert!(
        callback.starts_with(&app.url("/auth/callback")),
        "{callback}"
    );

    // Login CSRF: the callback without this browser's login cookie fails
    // (and does not use up the login).
    let res = http.get(&callback).send().await.unwrap();
    assert_eq!(res.status(), 400);

    let res = http
        .get(&callback)
        .header("cookie", &login_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 303, "{}", res.text().await.unwrap());
    assert_eq!(location(&res), "/reports/mine");
    let session = set_cookie(&res, "__Host-phurax-session").unwrap();
    assert!(session.len() > 40);

    // A login finishes once.
    let replay = http
        .get(&callback)
        .header("cookie", &login_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 400);
    session
}

async fn get(app: &TestApp, path: &str, cookie: &str) -> (u16, String) {
    let res = client()
        .get(app.url(path))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap();
    (res.status().as_u16(), res.text().await.unwrap())
}

async fn app(issuer: &str, extra: &[(&str, &str)]) -> TestApp {
    let mut builder = Phurax::builder_bare()
        .set("auth.oidc.issuer", issuer)
        .set("devservices.enabled", false)
        .set("auth.session.enabled", true)
        .set("auth.session.client_id", "web")
        .set("auth.session.client_secret", "s3cret")
        .set("auth.session.post_logout_redirect_uri", "/")
        .extension(OidcExtension)
        .extension(SessionExtension);
    for (k, v) in extra {
        builder = builder.set(k, *v);
    }
    TestApp::start_with(builder).await
}

#[phurax::test]
async fn login_session_csrf_and_logout() {
    let (issuer, idp) = mock_idp().await;
    let app = app(&issuer, &[]).await;
    let (_, anonymous) = get(&app, "/auth/session", "").await;
    assert_eq!(anonymous, r#"{"authenticated":false}"#);

    // The first access token is about to expire: the first request renews it.
    *idp.lifetime.lock().unwrap() = 20;
    let session = login(&app).await;
    assert_eq!(
        get(&app, "/reports/mine", &session).await,
        (200, "alice".into())
    );
    assert_eq!(
        *idp.token_calls.lock().unwrap(),
        ["authorization_code", "refresh_token"]
    );
    assert_eq!(get(&app, "/reports/mine", &session).await.0, 200);
    assert_eq!(idp.token_calls.lock().unwrap().len(), 2, "renewed once");

    let (_, info) = get(&app, "/auth/session", &session).await;
    let info: serde_json::Value = serde_json::from_str(&info).unwrap();
    assert_eq!(info["authenticated"], true);
    assert_eq!(info["subject"], "alice");
    let csrf = info["csrf_token"].as_str().unwrap().to_string();

    // CSRF: changing requests need the token and must not be cross-site.
    let post = |token: Option<&str>, site: Option<&str>| {
        let mut req = client()
            .post(app.url("/reports"))
            .header("cookie", &session);
        if let Some(t) = token {
            req = req.header("x-csrf-token", t);
        }
        if let Some(s) = site {
            req = req.header("sec-fetch-site", s);
        }
        req.send()
    };
    assert_eq!(post(None, None).await.unwrap().status(), 403);
    assert_eq!(post(Some("wrong"), None).await.unwrap().status(), 403);
    assert_eq!(
        post(Some(&csrf), Some("cross-site"))
            .await
            .unwrap()
            .status(),
        403
    );
    let ok = post(Some(&csrf), Some("same-origin")).await.unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.text().await.unwrap(), "created by alice");

    // Bearer tokens are not affected by CSRF rules.
    let bearer = client()
        .post(app.url("/reports"))
        .bearer_auth(idp.access_token("bob"))
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.text().await.unwrap(), "created by bob");

    // Logout needs the CSRF token too, then the cookie no longer works.
    let refused = client()
        .post(app.url("/auth/logout"))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);
    let res = client()
        .post(app.url("/auth/logout"))
        .header("cookie", &session)
        .header("x-csrf-token", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert!(
        res.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let body: serde_json::Value = res.json().await.unwrap();
    let url = body["logout_url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{issuer}/logout?")), "{url}");
    // The browser never sees a token, not even the ID token as a hint.
    assert!(!url.contains("id_token_hint"), "{url}");
    assert!(!url.contains("id-token-for-logout"), "{url}");
    assert!(url.contains("post_logout_redirect_uri="), "{url}");
    let after = client()
        .get(app.url("/reports/mine"))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401);
    assert!(
        after.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0"),
        "an unknown session cookie is cleared"
    );
}

#[phurax::test]
async fn refused_logins_and_open_redirects() {
    let (issuer, idp) = mock_idp().await;
    let app = app(&issuer, &[("auth.session.scopes", "openid deny")]).await;
    let http = client();
    for bad in ["https://evil.example/", "//evil.example", "/\\evil.example"] {
        let encoded: String = url::form_urlencoded::byte_serialize(bad.as_bytes()).collect();
        let res = http
            .get(app.url(&format!("/auth/login?return_to={encoded}")))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "{bad}");
    }
    let res = http.get(app.url("/auth/login")).send().await.unwrap();
    let login_cookie = set_cookie(&res, "__Host-phurax-login").unwrap();
    let callback = location(&http.get(location(&res)).send().await.unwrap());
    let res = http
        .get(&callback)
        .header("cookie", &login_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    assert!(res.text().await.unwrap().contains("access_denied"));
    assert!(idp.token_calls.lock().unwrap().is_empty());

    // A forged session cookie is anonymous.
    let (status, _) = get(&app, "/reports/mine", "__Host-phurax-session=forged").await;
    assert_eq!(status, 401);
}

#[phurax::test]
async fn refresh_refused_ends_the_session() {
    let (issuer, idp) = mock_idp().await;
    let app = app(&issuer, &[]).await;
    *idp.lifetime.lock().unwrap() = 20;
    let session = login(&app).await;
    // The refresh token was revoked at the identity provider.
    idp.refresh_tokens
        .lock()
        .unwrap()
        .push("rotated-elsewhere".into());
    assert_eq!(get(&app, "/reports/mine", &session).await.0, 401);
}

/// With Redis, a session started on one instance works on another.
#[cfg(feature = "redis")]
#[phurax::test]
async fn redis_sessions_are_shared() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let (issuer, _idp) = mock_idp().await;
    let start = |namespace: &'static str| {
        let issuer = issuer.clone();
        async move {
            TestApp::start_with(
                Phurax::builder()
                    .set("app.namespace", namespace)
                    .set("auth.oidc.issuer", issuer.as_str())
                    .set("auth.session.enabled", true)
                    .set("auth.session.client_id", "web")
                    .set("auth.session.client_secret", "s3cret")
                    .set("auth.session.store", "redis"),
            )
            .await
        }
    };
    let (one, two) = (start("reports").await, start("reports").await);
    let session = login(&one).await;
    assert_eq!(
        get(&two, "/reports/mine", &session).await,
        (200, "alice".into())
    );
    // Another application on the same Redis does not know the session.
    let other = start("billing").await;
    assert_eq!(get(&other, "/reports/mine", &session).await.0, 401);
    // Redis holds neither the cookie value nor tokens in clear text.
    let redis = one.container().get::<phurax::Redis>().await.unwrap();
    let mut c = redis.connection();
    let keys: Vec<String> = phurax::redis::AsyncCommands::keys(&mut c, "phurax:reports:session:*")
        .await
        .unwrap();
    let id = session.split_once('=').unwrap().1;
    assert!(
        !keys.is_empty() && keys.iter().all(|k| !k.contains(id)),
        "{keys:?}"
    );
    for k in keys {
        let v: Vec<u8> = phurax::redis::AsyncCommands::get(&mut c, &k).await.unwrap();
        assert!(
            !v.windows(7).any(|w| w == b"refresh"),
            "token in clear text"
        );
    }
}

/// The ID token goes into the logout URL only when the operator asks.
#[phurax::test]
async fn id_token_hint_only_on_request() {
    let (issuer, _idp) = mock_idp().await;
    let app = TestApp::start_with(
        Phurax::builder_bare()
            .set("auth.oidc.issuer", issuer.as_str())
            .set("devservices.enabled", false)
            .set("auth.session.enabled", true)
            .set("auth.session.client_id", "web")
            .set("auth.session.client_secret", "s3cret")
            .set("auth.session.logout_id_token_hint", true)
            .extension(OidcExtension)
            .extension(SessionExtension),
    )
    .await;
    let session = login(&app).await;
    let (_, info) = get(&app, "/auth/session", &session).await;
    let info: serde_json::Value = serde_json::from_str(&info).unwrap();
    let res = client()
        .post(app.url("/auth/logout"))
        .header("cookie", &session)
        .header("x-csrf-token", info["csrf_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = res.json().await.unwrap();
    let url = body["logout_url"].as_str().unwrap();
    assert!(url.contains("id_token_hint=id-token-for-logout"), "{url}");
}

/// `#[middleware(global)]` runs around the login endpoints as well, and a
/// re-authentication is asked of the identity provider on request.
#[phurax::test]
async fn global_middleware_and_reauthentication_on_login_routes() {
    let (issuer, _idp) = mock_idp().await;
    let app = app(&issuer, &[]).await;
    let res = client()
        .get(app.url("/auth/login?reauth=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 302);
    assert_eq!(res.headers()["x-global-middleware"], "1");
    let to = location(&res);
    assert!(
        to.contains("max_age=0") && to.contains("prompt=login"),
        "{to}"
    );
    let res = client().get(app.url("/auth/login")).send().await.unwrap();
    assert!(!location(&res).contains("max_age"));
    let (_, _) = get(&app, "/auth/session", "").await;
    let res = client().get(app.url("/auth/session")).send().await.unwrap();
    assert_eq!(res.headers()["x-global-middleware"], "1");
}

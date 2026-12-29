//! Passkeys end to end: a user logs in at the (mock) identity provider,
//! registers a passkey from a software authenticator, and later logs in with
//! it alone. Attacks on the endpoints fail.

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

#[controller("/reports")]
impl Reports {
    #[get("/mine")]
    #[authenticated]
    async fn mine(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }

    /// Seconds until long-lived connections of the principal close, and
    /// until its credential expires: `<close> <expiry>`.
    #[get("/expiry")]
    #[authenticated]
    async fn expiry(&self, principal: Principal) -> Result<String> {
        let left = |at: Option<SystemTime>| {
            at.and_then(|at| at.duration_since(SystemTime::now()).ok())
                .map_or("none".into(), |left| left.as_secs().to_string())
        };
        Ok(format!(
            "{} {}",
            left(principal.revalidate_at()),
            left(principal.expires_at())
        ))
    }

    /// Keeps the principal, as a paused agent run does.
    #[get("/keep")]
    #[authenticated]
    async fn keep(&self, principal: Principal) -> Result<String> {
        *KEPT.lock().unwrap() = Some(principal);
        Ok("kept".into())
    }

    #[post("/")]
    #[authenticated]
    async fn create(&self, principal: Principal) -> Result<String> {
        Ok(format!("created by {}", principal.subject))
    }

    /// Needs a permission that only `[auth.permissions]` grants.
    #[get("/approve")]
    #[permissions_allowed("reports:approve")]
    async fn approve(&self, principal: Principal) -> Result<String> {
        Ok(format!("approved by {}", principal.subject))
    }
}

/// The principal kept by `/reports/keep` (only one test asks for it).
static KEPT: Mutex<Option<Principal>> = Mutex::new(None);

/// Keeps the principal of `cookie`'s session, and tells whether its
/// session still holds, as an approval of a paused agent run asks.
async fn kept(app: &TestApp, cookie: &str) -> Principal {
    assert_eq!(get(app, "/reports/keep", cookie).await.0, 200);
    KEPT.lock().unwrap().take().expect("kept")
}

async fn holds(app: &TestApp, principal: &Principal) -> Option<bool> {
    phurax::core::CredentialChecks::of(app.container())
        .still_valid(principal)
        .await
        .unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const ORIGIN: &str = "http://localhost:8080";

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
    /// `auth_time` of the next access token.
    auth_time: Mutex<Option<u64>>,
}

impl Idp {
    fn access_token(&self, sub: &str) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        jsonwebtoken::encode(
            &header,
            &{
                let mut claims = json!({
                    "iss": *self.issuer.lock().unwrap(), "sub": sub,
                    "exp": now() + *self.lifetime.lock().unwrap(),
                    "realm_access": { "roles": ["user"] }
                });
                if let Some(at) = *self.auth_time.lock().unwrap() {
                    claims["auth_time"] = at.into();
                }
                claims
            },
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
    // The user authenticated just now (the session counts as recent).
    *idp.auth_time.lock().unwrap() = Some(now());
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
        .set("auth.passkeys.enabled", true)
        .set("auth.passkeys.rp_id", "localhost")
        .set("auth.passkeys.origins", vec![ORIGIN.to_string()])
        .extension(OidcExtension)
        .extension(SessionExtension);
    for (k, v) in extra {
        builder = builder.set(k, *v);
    }
    TestApp::start_with(builder).await
}

// -------------------------------------------------- software authenticator

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

/// CBOR head for `major` with length/value `n` (n < 65536).
fn head(major: u8, n: usize, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 256 {
        out.extend([m | 24, n as u8]);
    } else {
        out.push(m | 25);
        out.extend((n as u16).to_be_bytes());
    }
}

fn int(i: i64, out: &mut Vec<u8>) {
    if i >= 0 {
        head(0, i as usize, out)
    } else {
        head(1, (-1 - i) as usize, out)
    }
}

fn bytes(b: &[u8], out: &mut Vec<u8>) {
    head(2, b.len(), out);
    out.extend(b);
}

fn text(t: &str, out: &mut Vec<u8>) {
    head(3, t.len(), out);
    out.extend(t.as_bytes());
}

struct Authenticator {
    key: EcdsaKeyPair,
    id: Vec<u8>,
    count: u32,
}

impl Authenticator {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        Self {
            key,
            id: (0..16u8)
                .map(|i| i.wrapping_mul(37).wrapping_add(now() as u8))
                .collect(),
            count: 0,
        }
    }

    fn auth_data(&self, attested: bool) -> Vec<u8> {
        let mut d = Sha256::digest(b"localhost").to_vec();
        d.push(0x05 | if attested { 0x40 } else { 0 }); // UP, UV (, AT)
        d.extend(self.count.to_be_bytes());
        if attested {
            d.extend([0u8; 16]);
            d.extend((self.id.len() as u16).to_be_bytes());
            d.extend(&self.id);
            let point = self.key.public_key().as_ref();
            head(5, 5, &mut d);
            int(1, &mut d);
            int(2, &mut d);
            int(3, &mut d);
            int(-7, &mut d);
            int(-1, &mut d);
            int(1, &mut d);
            int(-2, &mut d);
            bytes(&point[1..33], &mut d);
            int(-3, &mut d);
            bytes(&point[33..65], &mut d);
        }
        d
    }

    fn client(kind: &str, challenge: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind, "challenge": challenge, "origin": ORIGIN, "crossOrigin": false
        }))
        .unwrap()
    }

    fn create(&self, options: &serde_json::Value) -> serde_json::Value {
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let mut object = Vec::new();
        head(5, 3, &mut object);
        text("fmt", &mut object);
        text("none", &mut object);
        text("attStmt", &mut object);
        head(5, 0, &mut object);
        text("authData", &mut object);
        bytes(&self.auth_data(true), &mut object);
        json!({
            "id": b64(&self.id), "rawId": b64(&self.id), "type": "public-key",
            "response": {
                "clientDataJSON": b64(&Self::client("webauthn.create", challenge)),
                "attestationObject": b64(&object),
            }
        })
    }

    fn get(&mut self, options: &serde_json::Value) -> serde_json::Value {
        self.count += 1;
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let client = Self::client("webauthn.get", challenge);
        let auth = self.auth_data(false);
        let mut signed = auth.clone();
        signed.extend(Sha256::digest(&client));
        let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": b64(&self.id), "rawId": b64(&self.id), "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client),
                "authenticatorData": b64(&auth),
                "signature": b64(sig.as_ref()),
            }
        })
    }
}

// ----------------------------------------------------------------- tests

async fn csrf(app: &TestApp, session: &str) -> String {
    let (_, info) = get(app, "/auth/session", session).await;
    let info: serde_json::Value = serde_json::from_str(&info).unwrap();
    info["csrf_token"].as_str().unwrap().to_string()
}

async fn post(
    app: &TestApp,
    path: &str,
    cookie: &str,
    csrf: Option<&str>,
    body: &serde_json::Value,
) -> reqwest::Response {
    let mut req = client()
        .post(app.url(path))
        .header("cookie", cookie)
        .json(body);
    if let Some(t) = csrf {
        req = req.header("x-csrf-token", t);
    }
    req.send().await.unwrap()
}

/// A passkey login: options (binding cookie), then the assertion.
async fn passkey_login(app: &TestApp, a: &mut Authenticator) -> reqwest::Response {
    let res = post(app, "/auth/passkeys/login/options", "", None, &json!({})).await;
    assert_eq!(res.status(), 200);
    let binding = set_cookie(&res, "__Host-phurax-passkey").unwrap();
    let options: serde_json::Value = res.json().await.unwrap();
    assert_eq!(options["publicKey"]["rpId"], "localhost");
    post(
        app,
        "/auth/passkeys/login",
        &binding,
        None,
        &a.get(&options),
    )
    .await
}

#[phurax::test]
async fn register_a_passkey_and_log_in_with_it() {
    let (issuer, _idp) = mock_idp().await;
    let app = app(&issuer, &[]).await;
    let session = login(&app).await;
    let token = csrf(&app, &session).await;

    // Registering needs the CSRF token like every changing request.
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &session,
        None,
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 403);
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &session,
        Some(&token),
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let options: serde_json::Value = res.json().await.unwrap();
    assert_eq!(options["publicKey"]["attestation"], "none");
    assert_eq!(
        options["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    // The user handle is random, not the subject.
    assert_ne!(
        unb64(options["publicKey"]["user"]["id"].as_str().unwrap()),
        b"alice"
    );
    let mut a = Authenticator::new();
    let res = post(
        &app,
        "/auth/passkeys/register",
        &session,
        Some(&token),
        &a.create(&options),
    )
    .await;
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());

    let (status, list) = get(&app, "/auth/passkeys", &session).await;
    assert_eq!(status, 200);
    assert!(list.contains(&b64(&a.id)), "{list}");

    // Log in with the passkey alone: a new session as alice, with her roles.
    let res = passkey_login(&app, &mut a).await;
    assert_eq!(res.status(), 200);
    let passkey_session = set_cookie(&res, "__Host-phurax-session").unwrap();
    assert_ne!(passkey_session, session);
    assert_eq!(
        get(&app, "/reports/mine", &passkey_session).await,
        (200, "alice".into())
    );
    // Work that runs as it later (an approved agent tool call) can ask
    // whether the session still holds: it does, as does the IdP session.
    let by_passkey = kept(&app, &passkey_session).await;
    assert_eq!(holds(&app, &by_passkey).await, Some(true));
    let by_idp = kept(&app, &session).await;
    assert_eq!(holds(&app, &by_idp).await, Some(true));
    // WebSockets opened with it close within minutes (`revalidate_at`), so
    // a logout or a removed passkey reaches them. That is no `exp`: paused
    // agent runs of the caller are not cut to minutes.
    let (status, left) = get(&app, "/reports/expiry", &passkey_session).await;
    assert_eq!(status, 200);
    let (left, exp) = left.split_once(' ').unwrap();
    let left: u64 = left.parse().expect("the passkey principal has a bound");
    assert!((1..=300).contains(&left), "{left}");
    assert_eq!(exp, "none");
    let token2 = csrf(&app, &passkey_session).await;
    let res = client()
        .post(app.url("/reports"))
        .header("cookie", &passkey_session)
        .header("x-csrf-token", &token2)
        .send()
        .await
        .unwrap();
    assert_eq!(res.text().await.unwrap(), "created by alice");

    // A passkey session cannot add passkeys (a stolen session must not
    // become a permanent login).
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &passkey_session,
        Some(&token2),
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 403);

    // Removed: the passkey no longer logs in.
    let res = client()
        .delete(app.url(&format!("/auth/passkeys/{}", b64(&a.id))))
        .header("cookie", &session)
        .header("x-csrf-token", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 204);
    assert_eq!(passkey_login(&app, &mut a).await.status(), 401);
    // ... and the session it started has ended, also for work kept from
    // it (F-047).
    assert_eq!(get(&app, "/reports/mine", &passkey_session).await.0, 401);
    assert_eq!(holds(&app, &by_passkey).await, Some(false));
    // The IdP session is not affected ...
    assert_eq!(get(&app, "/reports/mine", &session).await.0, 200);
    assert_eq!(holds(&app, &by_idp).await, Some(true));
    // ... until its logout.
    let res = client()
        .post(app.url("/auth/logout"))
        .header("cookie", &session)
        .header("x-csrf-token", &token)
        .send()
        .await
        .unwrap();
    assert!(
        res.status().is_success() || res.status().is_redirection(),
        "{}",
        res.status()
    );
    assert_eq!(holds(&app, &by_idp).await, Some(false));
    // Principals of other credentials are not the session's to judge.
    let bearer = Principal::new("alice", ["user"]);
    assert_eq!(holds(&app, &bearer).await, None);
}

/// A stolen session cookie cannot add a passkey once the user's
/// authentication at the identity provider is old: re-authenticate first.
#[phurax::test]
async fn adding_a_passkey_needs_a_recent_authentication() {
    let (issuer, idp) = mock_idp().await;
    let app = app(&issuer, &[]).await;
    // An SSO login: the user authenticated at the IdP an hour ago.
    *idp.auth_time.lock().unwrap() = Some(now() - 3600);
    let session = login(&app).await;
    let token = csrf(&app, &session).await;
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &session,
        Some(&token),
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 403);
    let text = res.text().await.unwrap();
    assert!(text.contains("reauth=true"), "{text}");
    let res = post(
        &app,
        "/auth/passkeys/register",
        &session,
        Some(&token),
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 403);
    // Authenticated again just now: allowed.
    *idp.auth_time.lock().unwrap() = Some(now());
    let session = login(&app).await;
    let token = csrf(&app, &session).await;
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &session,
        Some(&token),
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 200);
}

#[phurax::test]
async fn attacks_on_passkey_logins_fail() {
    let (issuer, _idp) = mock_idp().await;
    let app = app(&issuer, &[]).await;
    let session = login(&app).await;
    let token = csrf(&app, &session).await;
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &session,
        Some(&token),
        &json!({}),
    )
    .await;
    let options: serde_json::Value = res.json().await.unwrap();
    let mut a = Authenticator::new();
    let res = post(
        &app,
        "/auth/passkeys/register",
        &session,
        Some(&token),
        &a.create(&options),
    )
    .await;
    assert_eq!(res.status(), 200);

    // Registering without a session.
    let res = post(
        &app,
        "/auth/passkeys/register/options",
        "",
        None,
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 401);

    // Login CSRF: an assertion without the browser's binding cookie.
    let res = post(&app, "/auth/passkeys/login/options", "", None, &json!({})).await;
    let options: serde_json::Value = res.json().await.unwrap();
    let assertion = a.get(&options);
    let res = post(&app, "/auth/passkeys/login", "", None, &assertion).await;
    assert_eq!(res.status(), 401);
    assert!(set_cookie(&res, "__Host-phurax-session").is_none());
    // The error says nothing about why.
    let text = res.text().await.unwrap();
    assert!(
        !text.contains("binding") && !text.contains("browser"),
        "{text}"
    );

    // Cross-site requests are refused.
    let res = client()
        .post(app.url("/auth/passkeys/login/options"))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);

    // A replayed assertion (same challenge, same counter).
    let res = post(&app, "/auth/passkeys/login/options", "", None, &json!({})).await;
    let binding = set_cookie(&res, "__Host-phurax-passkey").unwrap();
    let options: serde_json::Value = res.json().await.unwrap();
    let assertion = a.get(&options);
    assert_eq!(
        post(&app, "/auth/passkeys/login", &binding, None, &assertion)
            .await
            .status(),
        200
    );
    assert_eq!(
        post(&app, "/auth/passkeys/login", &binding, None, &assertion)
            .await
            .status(),
        401
    );

    // Another user's passkey cannot be removed (404 like an unknown one).
    let res = client()
        .delete(app.url("/auth/passkeys/not-mine"))
        .header("cookie", &session)
        .header("x-csrf-token", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
}

/// The permissions of the session's principal as the session layer sets
/// it, before `[auth.permissions]` adds the mapped ones (for a passkey
/// session: the stored snapshot). Only `register_with_mapping` adds it.
static UNMAPPED: Mutex<Option<std::collections::BTreeSet<String>>> = Mutex::new(None);

struct UnmappedProbe;

#[async_trait::async_trait]
impl phurax::core::Extension for UnmappedProbe {
    fn name(&self) -> &'static str {
        "unmapped-probe"
    }

    // Not an identity extension: wrapped inside the session layer, outside
    // the role -> permission mapping.
    fn wrap(
        &self,
        router: phurax_http::Router,
        _: &std::sync::Arc<phurax::core::Container>,
    ) -> Result<phurax_http::Router> {
        Ok(router.layer(phurax_http::middleware::from_fn(
            |req: phurax_http::extract::Request, next: phurax_http::middleware::Next| async move {
                if req.uri().path() == "/reports/approve" {
                    *UNMAPPED.lock().unwrap() = req
                        .extensions()
                        .get::<Principal>()
                        .map(|p| p.permissions.clone());
                }
                next.run(req).await
            },
        )))
    }
}

/// A passkey stores the identity provider's principal, not the permissions
/// `[auth.permissions]` added to it: they are applied again on every use,
/// so removing a mapping also takes it from passkey sessions (as from IdP
/// sessions, whose snapshot each login refreshes unmapped).
#[phurax::test]
async fn a_passkey_stores_the_principal_without_mapped_permissions() {
    let (issuer, _idp) = mock_idp().await;
    let app = TestApp::start_with(
        Phurax::builder_bare()
            .set("auth.oidc.issuer", issuer.as_str())
            .set("devservices.enabled", false)
            .set("auth.session.enabled", true)
            .set("auth.session.client_id", "web")
            .set("auth.session.client_secret", "s3cret")
            .set("auth.passkeys.enabled", true)
            .set("auth.passkeys.rp_id", "localhost")
            .set("auth.passkeys.origins", vec![ORIGIN.to_string()])
            .set("auth.permissions.user", vec!["reports:approve".to_string()])
            .extension(OidcExtension)
            .extension(SessionExtension)
            .extension(UnmappedProbe),
    )
    .await;
    let session = login(&app).await;
    let token = csrf(&app, &session).await;

    // The IdP session gets the mapped permission; its own principal has it
    // only through the mapping.
    assert_eq!(
        get(&app, "/reports/approve", &session).await,
        (200, "approved by alice".into())
    );
    let unmapped = UNMAPPED.lock().unwrap().take().expect("probe ran");
    assert!(!unmapped.contains("reports:approve"), "{unmapped:?}");

    let res = post(
        &app,
        "/auth/passkeys/register/options",
        &session,
        Some(&token),
        &json!({}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let options: serde_json::Value = res.json().await.unwrap();
    let mut a = Authenticator::new();
    let res = post(
        &app,
        "/auth/passkeys/register",
        &session,
        Some(&token),
        &a.create(&options),
    )
    .await;
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());

    let res = passkey_login(&app, &mut a).await;
    assert_eq!(res.status(), 200);
    let passkey_session = set_cookie(&res, "__Host-phurax-session").unwrap();
    // Positive: the mapping still applies to the passkey session on use.
    assert_eq!(
        get(&app, "/reports/approve", &passkey_session).await,
        (200, "approved by alice".into())
    );
    // ... but the snapshot it runs from does not carry it: without the
    // mapping, the passkey session would not have the permission.
    let snapshot = UNMAPPED.lock().unwrap().take().expect("probe ran");
    assert!(
        !snapshot.contains("reports:approve"),
        "the passkey snapshot kept a mapped permission: {snapshot:?}"
    );
}

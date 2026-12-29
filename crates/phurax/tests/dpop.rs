//! DPoP (RFC 9449) end to end: a token bound to a key works only with a
//! fresh proof of that key for this request.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use phurax::prelude::*;
use phurax::security::OidcExtension;
use phurax::security::dpop::thumbprint;
use phurax::testing::TestApp;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ISSUER: &str = "https://issuer.test/realms/phurax";
const IDP_KEY: &[u8] = include_bytes!("../../phurax-security/tests/fixtures/test-only-private.pem");
const JWKS: &str = include_str!("../../phurax-security/tests/fixtures/test-only-jwks.json");
const CLIENT_KEY: &[u8] =
    include_bytes!("../../phurax-security/tests/fixtures/test-only-dpop-ec.pem");
const CLIENT_JWK: &str =
    include_str!("../../phurax-security/tests/fixtures/test-only-dpop-ec.jwk.json");

#[service]
struct Orders;

#[controller("/orders")]
impl Orders {
    #[get("/mine")]
    #[authenticated]
    async fn mine(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn client_jwk() -> Value {
    serde_json::from_str(CLIENT_JWK).unwrap()
}

/// An access token from the identity provider, bound to `jkt` if given.
fn token(jkt: Option<&str>) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    let mut claims = json!({"iss": ISSUER, "sub": "ada", "exp": now() + 300});
    if let Some(jkt) = jkt {
        claims["cnf"] = json!({"jkt": jkt});
    }
    jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(IDP_KEY).unwrap(),
    )
    .unwrap()
}

/// A proof signed by the client's EC key.
fn proof(method: &str, url: &str, token: &str) -> String {
    let header: Header =
        serde_json::from_value(json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": client_jwk()}))
            .unwrap();
    let claims = json!({
        "htm": method, "htu": url, "iat": now(),
        "jti": uuid::Uuid::new_v4().to_string(),
        "ath": b64(&Sha256::digest(token.as_bytes())),
    });
    jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_ec_pem(CLIENT_KEY).unwrap(),
    )
    .unwrap()
}

async fn app(extra: &[(&str, &str)]) -> TestApp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = phurax_http::Router::new().route(
        "/jwks",
        phurax_http::routing::get(|| async { ([("content-type", "application/json")], JWKS) }),
    );
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    let mut builder = Phurax::builder_bare()
        .set("auth.oidc.issuer", ISSUER)
        .set("auth.oidc.jwks_url", format!("http://{addr}/jwks"))
        .set("devservices.enabled", false)
        .extension(OidcExtension);
    for (k, v) in extra {
        builder = builder.set(k, *v);
    }
    TestApp::start_with(builder).await
}

/// Status and `WWW-Authenticate`.
async fn call(app: &TestApp, scheme: &str, token: &str, proofs: &[String]) -> (u16, String) {
    let mut req = reqwest::Client::new()
        .get(app.url("/orders/mine"))
        .header("authorization", format!("{scheme} {token}"));
    for p in proofs {
        req = req.header("dpop", p);
    }
    let res = req.send().await.unwrap();
    let challenge = res
        .headers()
        .get("www-authenticate")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    (res.status().as_u16(), challenge)
}

#[phurax::test]
async fn bound_tokens_need_a_fresh_proof_of_their_key() {
    let app = app(&[]).await;
    let jkt = thumbprint(&client_jwk()).unwrap();
    let bound = token(Some(&jkt));
    let url = app.url("/orders/mine");

    let good = proof("GET", &url, &bound);
    assert_eq!(
        call(&app, "DPoP", &bound, std::slice::from_ref(&good))
            .await
            .0,
        200
    );
    // The same proof again: a replay.
    assert_eq!(call(&app, "DPoP", &bound, &[good]).await.0, 401);

    // A stolen bound token sent as a bearer token.
    let (status, challenge) = call(&app, "Bearer", &bound, &[]).await;
    assert_eq!(status, 401);
    assert!(
        challenge.starts_with("DPoP error=\"invalid_dpop_proof\""),
        "{challenge}"
    );
    // Without a proof, with two, or with a proof for another request.
    assert_eq!(call(&app, "DPoP", &bound, &[]).await.0, 401);
    let two = [proof("GET", &url, &bound), proof("GET", &url, &bound)];
    assert_eq!(call(&app, "DPoP", &bound, &two).await.0, 401);
    let other_path = proof("GET", &app.url("/orders/all"), &bound);
    assert_eq!(call(&app, "DPoP", &bound, &[other_path]).await.0, 401);
    let other_method = proof("DELETE", &url, &bound);
    assert_eq!(call(&app, "DPoP", &bound, &[other_method]).await.0, 401);

    // A proof by another key (the attacker's) for a token bound to the client's.
    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("dpop+jwt".into());
    let jwks: Value = serde_json::from_str(JWKS).unwrap();
    header.jwk = Some(serde_json::from_value(jwks["keys"][0].clone()).unwrap());
    let claims = json!({"htm": "GET", "htu": url, "iat": now(), "jti": "x1",
        "ath": b64(&Sha256::digest(bound.as_bytes()))});
    let theirs = jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(IDP_KEY).unwrap(),
    )
    .unwrap();
    assert_eq!(call(&app, "DPoP", &bound, &[theirs]).await.0, 401);

    // A proof of the client's key for another token.
    let unbound = token(None);
    let for_other_token = proof("GET", &url, &unbound);
    assert_eq!(call(&app, "DPoP", &bound, &[for_other_token]).await.0, 401);
    // The DPoP scheme with a token that is not bound.
    let p = proof("GET", &url, &unbound);
    assert_eq!(call(&app, "DPoP", &unbound, &[p]).await.0, 401);
    // Tokens without binding still work as bearer tokens (mode "allow").
    assert_eq!(call(&app, "Bearer", &unbound, &[]).await.0, 200);
}

#[phurax::test]
async fn require_mode_and_the_public_url() {
    let app = app(&[
        ("auth.dpop.mode", "require"),
        ("auth.dpop.public_url", "https://api.example.com/base"),
    ])
    .await;
    let jkt = thumbprint(&client_jwk()).unwrap();
    let bound = token(Some(&jkt));
    // Every token must be bound.
    let (status, challenge) = call(&app, "Bearer", &token(None), &[]).await;
    assert_eq!(status, 401);
    assert!(challenge.starts_with("DPoP"), "{challenge}");
    // Proofs name the public URL, whatever Host the request came with.
    let public = proof("GET", "https://api.example.com/base/orders/mine", &bound);
    assert_eq!(call(&app, "DPoP", &bound, &[public]).await.0, 200);
    let local = proof("GET", &app.url("/orders/mine"), &bound);
    assert_eq!(call(&app, "DPoP", &bound, &[local]).await.0, 401);
}

/// A client with an ML-DSA key (RFC 9964), for each parameter set: its proofs
/// are accepted once, also when classical ones no longer are.
#[phurax::test]
async fn post_quantum_proofs() {
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    };
    let open = app(&[]).await;
    let strict = app(&[("auth.dpop.post_quantum", "require")]).await;
    for (alg, signing) in [
        ("ML-DSA-44", &ML_DSA_44_SIGNING),
        ("ML-DSA-65", &ML_DSA_65_SIGNING),
        ("ML-DSA-87", &ML_DSA_87_SIGNING),
    ] {
        let pair = PqdsaKeyPair::from_seed(signing, &[9; 32]).unwrap();
        let jwk = json!({"kty": "AKP", "alg": alg, "pub": b64(pair.public_key().as_ref())});
        let bound = token(Some(&thumbprint(&jwk).unwrap()));
        for app in [&open, &strict] {
            let header = json!({"typ": "dpop+jwt", "alg": alg, "jwk": jwk});
            let claims = json!({
                "htm": "GET", "htu": app.url("/orders/mine"), "iat": now(),
                "jti": uuid::Uuid::new_v4().to_string(),
                "ath": b64(&Sha256::digest(bound.as_bytes())),
            });
            let part = |v: &Value| b64(v.to_string().as_bytes());
            let message = format!("{}.{}", part(&header), part(&claims));
            let mut signature = vec![0; signing.signature_len()];
            pair.sign(message.as_bytes(), &mut signature).unwrap();
            let proof = format!("{message}.{}", b64(&signature));
            let sent = std::slice::from_ref(&proof);
            assert_eq!(call(app, "DPoP", &bound, sent).await.0, 200, "{alg}");
            assert_eq!(call(app, "DPoP", &bound, sent).await.0, 401, "{alg} again");
        }
    }
    // A classical proof: accepted by default, refused with `require`.
    let bound = token(Some(&thumbprint(&client_jwk()).unwrap()));
    let classical = |app: &TestApp| proof("GET", &app.url("/orders/mine"), &bound);
    let sent = [classical(&open)];
    assert_eq!(call(&open, "DPoP", &bound, &sent).await.0, 200);
    let (status, challenge) = call(&strict, "DPoP", &bound, &[classical(&strict)]).await;
    assert_eq!(status, 401);
    assert!(
        challenge.contains("algs=\"ML-DSA-44 ML-DSA-65"),
        "{challenge}"
    );
}

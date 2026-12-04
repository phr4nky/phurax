//! OpenID Connect bearer-token authentication.
//!
//! Every request with `Authorization: Bearer <jwt>` is verified against the
//! identity provider's keys (JWKS). On success the request carries a
//! [`Principal`]; the access rules of the endpoints (`#[authenticated]`,
//! `#[roles_allowed]`) are then checked against it. Requests without a token
//! continue anonymously and only reach `#[permit_all]` endpoints.
//!
//! Hardening built in:
//! - only asymmetric algorithms (RS*, PS*, ES*, EdDSA); `HS*` and `none` are
//!   rejected, which rules out algorithm-confusion attacks,
//! - issuer, expiry and not-before are always checked (30 s leeway),
//!   audience when configured,
//! - unknown key ids trigger at most one JWKS refresh per 30 s,
//! - tokens and verification details never appear in responses.
//!
//! ```toml
//! [auth.oidc]
//! issuer = "https://idp.example.com/realms/main"  # omitted in dev/test: Keycloak Dev Service
//! audience = "my-api"                             # optional
//! roles_claim = "realm_access.roles"              # default (Keycloak); e.g. "groups"
//! tenant_claim = "tenant"                         # optional, fills Principal::tenant
//! jwks_url = "…"                                  # optional, default from discovery
//! ```

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use phurax_core::error::Problem;
use phurax_core::{Config, Container, Error, Extension, Principal, Result};
use serde::Deserialize;
use tokio::sync::RwLock;

/// Algorithms accepted for signatures.
const ALLOWED: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

const JWKS_TTL: Duration = Duration::from_secs(600);
const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Settings under `auth.oidc`.
#[derive(Clone, Debug, Deserialize)]
pub struct OidcConfig {
    /// Expected `iss` claim; also the base for discovery.
    pub issuer: String,
    /// Expected `aud` claim, if any.
    #[serde(default)]
    pub audience: Option<String>,
    /// Dotted path to the roles array in the claims.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// Dotted path to the tenant claim.
    #[serde(default)]
    pub tenant_claim: Option<String>,
    /// JWKS endpoint; discovered from the issuer if omitted.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// Clock skew tolerance in seconds.
    #[serde(default = "default_leeway")]
    pub leeway: u64,
}

fn default_roles_claim() -> String {
    "realm_access.roles".into()
}

fn default_leeway() -> u64 {
    30
}

struct Keys {
    set: JwkSet,
    fetched: Instant,
}

/// Verifies bearer tokens.
pub struct Verifier {
    config: OidcConfig,
    http: reqwest::Client,
    jwks_url: RwLock<Option<String>>,
    keys: RwLock<Option<Keys>>,
}

/// Why a token was rejected (logged at debug level, never sent to clients).
#[derive(Debug)]
pub struct Rejected(pub String);

impl Verifier {
    /// Creates a verifier. Keys are fetched lazily on the first token.
    pub fn new(config: OidcConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        let jwks_url = config.jwks_url.clone();
        Self {
            config,
            http,
            jwks_url: RwLock::new(jwks_url),
            keys: RwLock::new(None),
        }
    }

    async fn jwks_url(&self) -> std::result::Result<String, Rejected> {
        if let Some(u) = self.jwks_url.read().await.clone() {
            return Ok(u);
        }
        #[derive(Deserialize)]
        struct Discovery {
            jwks_uri: String,
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let d: Discovery = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| Rejected(format!("OIDC discovery failed: {e}")))?
            .json()
            .await
            .map_err(|e| Rejected(format!("invalid discovery document: {e}")))?;
        *self.jwks_url.write().await = Some(d.jwks_uri.clone());
        Ok(d.jwks_uri)
    }

    async fn fetch_keys(&self) -> std::result::Result<(), Rejected> {
        let url = self.jwks_url().await?;
        let set: JwkSet = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| Rejected(format!("JWKS fetch failed: {e}")))?
            .json()
            .await
            .map_err(|e| Rejected(format!("invalid JWKS: {e}")))?;
        *self.keys.write().await = Some(Keys {
            set,
            fetched: Instant::now(),
        });
        Ok(())
    }

    async fn key_for(&self, kid: Option<&str>) -> std::result::Result<DecodingKey, Rejected> {
        for attempt in 0..2 {
            let refresh = {
                let keys = self.keys.read().await;
                match keys.as_ref() {
                    None => true,
                    Some(k) => {
                        let found = match kid {
                            Some(kid) => k.set.find(kid),
                            None if k.set.keys.len() == 1 => k.set.keys.first(),
                            None => None,
                        };
                        if let Some(jwk) = found
                            && k.fetched.elapsed() < JWKS_TTL
                        {
                            return DecodingKey::from_jwk(jwk)
                                .map_err(|e| Rejected(format!("unusable key: {e}")));
                        }
                        attempt == 0 && k.fetched.elapsed() > REFRESH_COOLDOWN
                            || k.fetched.elapsed() >= JWKS_TTL
                    }
                }
            };
            if !refresh {
                break;
            }
            self.fetch_keys().await?;
        }
        Err(Rejected("no matching signing key".into()))
    }

    /// Verifies a token and maps its claims to a [`Principal`].
    pub async fn verify(&self, token: &str) -> std::result::Result<Principal, Rejected> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| Rejected(format!("malformed token: {e}")))?;
        if !ALLOWED.contains(&header.alg) {
            return Err(Rejected(format!(
                "algorithm {:?} is not accepted",
                header.alg
            )));
        }
        let key = self.key_for(header.kid.as_deref()).await?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.leeway = self.config.leeway;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        match &self.config.audience {
            Some(aud) => validation.set_audience(&[aud.as_str()]),
            None => validation.validate_aud = false,
        }
        let data = jsonwebtoken::decode::<serde_json::Value>(token, &key, &validation)
            .map_err(|e| Rejected(format!("invalid token: {e}")))?;
        Ok(self.principal(data.claims))
    }

    fn principal(&self, claims: serde_json::Value) -> Principal {
        let roles: BTreeSet<String> = claim_path(&claims, &self.config.roles_claim)
            .map(|v| match v {
                serde_json::Value::Array(a) => a
                    .iter()
                    .filter_map(|r| r.as_str().map(String::from))
                    .collect(),
                serde_json::Value::String(s) => s.split_whitespace().map(String::from).collect(),
                _ => BTreeSet::new(),
            })
            .unwrap_or_default();
        let tenant = self
            .config
            .tenant_claim
            .as_deref()
            .and_then(|p| claim_path(&claims, p))
            .and_then(|v| v.as_str().map(String::from));
        let name = claims
            .get("preferred_username")
            .or_else(|| claims.get("name"))
            .and_then(|v| v.as_str())
            .map(String::from);
        Principal {
            subject: claims
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            name,
            roles,
            tenant,
            claims,
        }
    }
}

fn claim_path<'a>(claims: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.split('.').try_fold(claims, |v, part| v.get(part))
}

fn unauthorized() -> Response {
    let mut r = Problem::new(
        StatusCode::UNAUTHORIZED,
        Some("invalid or expired token".into()),
    )
    .into_response();
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer error=\"invalid_token\""),
    );
    r
}

/// The middleware: verifies the bearer token, if any, and attaches the principal.
pub async fn authenticate(verifier: Arc<Verifier>, mut req: Request, next: Next) -> Response {
    let Some(value) = req.headers().get(header::AUTHORIZATION) else {
        return next.run(req).await;
    };
    let token = match value.to_str().ok().and_then(|v| {
        let (scheme, token) = v.split_once(' ')?;
        scheme
            .eq_ignore_ascii_case("bearer")
            .then(|| token.trim().to_string())
    }) {
        Some(t) if !t.is_empty() => t,
        _ => return unauthorized(),
    };
    match verifier.verify(&token).await {
        Ok(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Err(Rejected(reason)) => {
            tracing::debug!(%reason, "bearer token rejected");
            unauthorized()
        }
    }
}

/// The OIDC extension.
#[derive(Default)]
pub struct OidcExtension;

#[async_trait]
impl Extension for OidcExtension {
    fn name(&self) -> &'static str {
        "oidc"
    }

    #[allow(unused_variables)]
    async fn configure(&self, config: &mut Config) -> Result<()> {
        #[cfg(feature = "devservices")]
        if !config.contains("auth.oidc.issuer") && phurax_devservices::enabled(config) {
            devservice::start_keycloak(config).await?;
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        if !config.contains("auth.oidc.issuer") {
            return Err(Error::config(
                "the oidc extension needs `auth.oidc.issuer` (or Docker for the Keycloak Dev Service in dev/test)",
            ));
        }
        let oidc: OidcConfig = config.get_section("auth.oidc")?;
        container.insert(Verifier::new(oidc));
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let verifier = container
            .try_get::<Verifier>()
            .ok_or_else(|| Error::Injection("OIDC verifier missing".into()))?;
        Ok(router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| authenticate(verifier.clone(), req, next),
        )))
    }
}

#[cfg(feature = "devservices")]
mod devservice {
    use super::*;

    const REALM: &str = include_str!("../devservices/phurax-realm.json");

    pub async fn start_keycloak(config: &mut Config) -> Result<()> {
        let dir = std::env::temp_dir().join("phurax-devservices");
        std::fs::create_dir_all(&dir).map_err(Error::internal)?;
        let realm_file = dir.join("phurax-realm.json");
        std::fs::write(&realm_file, REALM).map_err(Error::internal)?;
        let image: String = config.get_or(
            "devservices.keycloak.image",
            "quay.io/keycloak/keycloak:26.4".to_string(),
        )?;
        let spec = phurax_devservices::DevService::new("keycloak", image, 8080)
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            .env("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
            .args(["start-dev", "--import-realm"])
            .mount(realm_file, "/opt/keycloak/data/import/phurax-realm.json");
        let running = phurax_devservices::start(config, &spec).await?;
        let issuer = format!("http://localhost:{}/realms/phurax", running.port);
        let discovery = format!("{issuer}/.well-known/openid-configuration");
        let http = reqwest::Client::new();
        let start = Instant::now();
        loop {
            if http
                .get(&discovery)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                break;
            }
            if start.elapsed() > Duration::from_secs(180) {
                return Err(Error::config(
                    "the Keycloak Dev Service did not become ready within 180 s",
                ));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tracing::info!(
            %issuer,
            "Dev Services: Keycloak ready (users alice/alice: admin+user, bob/bob: user; client phurax-app)"
        );
        config.set("auth.oidc.issuer", issuer);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_claims() {
        let v = Verifier::new(OidcConfig {
            issuer: "x".into(),
            audience: None,
            roles_claim: "realm_access.roles".into(),
            tenant_claim: Some("org.id".into()),
            jwks_url: None,
            leeway: 0,
        });
        let p = v.principal(serde_json::json!({
            "sub": "123", "preferred_username": "alice",
            "realm_access": { "roles": ["admin", "user"] },
            "org": { "id": "acme" }
        }));
        assert_eq!(p.subject, "123");
        assert_eq!(p.name.as_deref(), Some("alice"));
        assert!(p.has_role("admin"));
        assert_eq!(p.tenant.as_deref(), Some("acme"));
    }
}

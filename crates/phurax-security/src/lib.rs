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
//! - outside `dev`/`test` an `audience` is mandatory and the `aud` claim is
//!   required, so tokens issued to other clients of the same IdP are rejected,
//! - ID tokens and other non-access tokens (`typ` header or claim) are rejected,
//! - outside `dev`/`test` the issuer, JWKS URL and discovered `jwks_uri` must be
//!   `https`, redirects are not followed, and the discovery document's
//!   `issuer` must match the configured one,
//! - unknown key ids trigger at most one JWKS refresh per 30 s; concurrent
//!   refreshes are coalesced and failed fetches are not retried for 5 s,
//! - tokens and verification details never appear in responses.
//!
//! ```toml
//! [auth.oidc]
//! issuer = "https://idp.example.com/realms/main"  # omitted in dev/test: Keycloak Dev Service
//! audience = "my-api"                             # required outside dev/test
//! roles_claim = "realm_access.roles"              # default (Keycloak); e.g. "groups"
//! tenant_claim = "tenant"                         # optional, fills Principal::tenant
//! permissions_claim = "scope"                     # optional, fills Principal::permissions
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

pub mod session;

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
/// How long cached keys stay usable while the IdP cannot be reached.
const MAX_STALE: Duration = Duration::from_secs(24 * 60 * 60);
/// Minimum time between two JWKS/discovery fetches, successful or not.
const MIN_FETCH_INTERVAL: Duration = Duration::from_secs(5);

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
    /// Dotted path to granted permissions (array or space-separated string,
    /// e.g. `scope` or `permissions`). Off by default.
    #[serde(default)]
    pub permissions_claim: Option<String>,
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
    /// Serializes fetches and remembers when the last one started.
    last_fetch: tokio::sync::Mutex<Option<Instant>>,
    allow_http: bool,
}

/// Why a token was rejected (logged at debug level, never sent to clients).
#[derive(Debug)]
pub struct Rejected(pub String);

impl Verifier {
    /// Creates a verifier that only talks to the IdP over `https`. Keys are
    /// fetched lazily on the first token.
    pub fn new(config: OidcConfig) -> Self {
        Self::build(config, false)
    }

    /// Like [`Verifier::new`], but also accepts plain-`http` issuer and JWKS
    /// URLs. Only for `dev` and `test` (e.g. the Keycloak Dev Service).
    pub fn new_allowing_http(config: OidcConfig) -> Self {
        Self::build(config, true)
    }

    fn build(config: OidcConfig, allow_http: bool) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .https_only(!allow_http)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        let jwks_url = config.jwks_url.clone();
        Self {
            config,
            http,
            jwks_url: RwLock::new(jwks_url),
            keys: RwLock::new(None),
            last_fetch: tokio::sync::Mutex::new(None),
            allow_http,
        }
    }

    fn check_scheme(&self, what: &str, url: &str) -> std::result::Result<(), Rejected> {
        if self.allow_http || url.starts_with("https://") {
            Ok(())
        } else {
            Err(Rejected(format!("{what} must use https: {url}")))
        }
    }

    async fn jwks_url(&self) -> std::result::Result<String, Rejected> {
        if let Some(u) = self.jwks_url.read().await.clone() {
            return Ok(u);
        }
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        self.check_scheme("the OIDC issuer", &self.config.issuer)?;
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
        if d.issuer.trim_end_matches('/') != self.config.issuer.trim_end_matches('/') {
            return Err(Rejected(format!(
                "discovery document names issuer {}, expected {}",
                d.issuer, self.config.issuer
            )));
        }
        self.check_scheme("the discovered jwks_uri", &d.jwks_uri)?;
        *self.jwks_url.write().await = Some(d.jwks_uri.clone());
        Ok(d.jwks_uri)
    }

    /// Fetches the keys unless another request did so (or tried to) in the
    /// last [`MIN_FETCH_INTERVAL`]: concurrent refreshes are coalesced and an
    /// unreachable IdP is not hammered by every incoming token.
    async fn refresh_keys(&self) -> std::result::Result<(), Rejected> {
        let mut last = self.last_fetch.lock().await;
        if last.is_some_and(|t| t.elapsed() < MIN_FETCH_INTERVAL) {
            return Ok(());
        }
        *last = Some(Instant::now());
        self.fetch_keys().await
    }

    async fn fetch_keys(&self) -> std::result::Result<(), Rejected> {
        let url = self.jwks_url().await?;
        self.check_scheme("the JWKS URL", &url)?;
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

    async fn key_for(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> std::result::Result<DecodingKey, Rejected> {
        // A key whose cache has expired, kept in case the refresh fails.
        let mut stale: Option<jsonwebtoken::jwk::Jwk> = None;
        for attempt in 0..2 {
            let refresh = {
                let keys = self.keys.read().await;
                match keys.as_ref() {
                    None => true,
                    Some(k) => {
                        let usable: Vec<&jsonwebtoken::jwk::Jwk> =
                            k.set.keys.iter().filter(|j| signs_with(j, alg)).collect();
                        let found = match kid {
                            Some(kid) => usable
                                .iter()
                                .find(|j| j.common.key_id.as_deref() == Some(kid))
                                .copied(),
                            None if usable.len() == 1 => usable.first().copied(),
                            None => None,
                        };
                        if let Some(jwk) = found {
                            if k.fetched.elapsed() < JWKS_TTL {
                                return DecodingKey::from_jwk(jwk)
                                    .map_err(|e| Rejected(format!("unusable key: {e}")));
                            }
                            if k.fetched.elapsed() < MAX_STALE {
                                stale = Some(jwk.clone());
                            }
                        }
                        attempt == 0 && k.fetched.elapsed() > REFRESH_COOLDOWN
                            || k.fetched.elapsed() >= JWKS_TTL
                    }
                }
            };
            if !refresh {
                break;
            }
            if let Err(e) = self.refresh_keys().await {
                // The IdP is unreachable: keep accepting tokens signed with a
                // key we already trusted instead of locking everybody out.
                return match stale {
                    Some(jwk) => {
                        tracing::warn!(error = %e.0, "JWKS refresh failed; using cached keys");
                        DecodingKey::from_jwk(&jwk)
                            .map_err(|e| Rejected(format!("unusable key: {e}")))
                    }
                    None => Err(e),
                };
            }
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
        if let Some(typ) = &header.typ {
            let typ = typ.to_ascii_lowercase();
            let typ = typ.strip_prefix("application/").unwrap_or(&typ);
            if typ != "jwt" && typ != "at+jwt" {
                return Err(Rejected(format!(
                    "token type {typ:?} is not an access token"
                )));
            }
        }
        let key = self.key_for(header.kid.as_deref(), header.alg).await?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.leeway = self.config.leeway;
        validation.validate_nbf = true;
        match &self.config.audience {
            Some(aud) => {
                // jsonwebtoken only compares `aud` when the claim is present;
                // requiring it closes the gap for tokens without `aud`.
                validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
                validation.set_audience(&[aud.as_str()]);
            }
            None => {
                validation.set_required_spec_claims(&["exp", "iss", "sub"]);
                validation.validate_aud = false;
            }
        }
        let data = jsonwebtoken::decode::<serde_json::Value>(token, &key, &validation)
            .map_err(|e| Rejected(format!("invalid token: {e}")))?;
        // jsonwebtoken also accepts an array `iss` with one matching element,
        // and an empty `sub`: neither is a token this API should trust.
        if !data.claims.get("iss").is_some_and(|v| v.is_string()) {
            return Err(Rejected("the iss claim must be a single string".into()));
        }
        if data
            .claims
            .get("sub")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(Rejected("the sub claim must not be empty".into()));
        }
        // Keycloak marks its tokens with a `typ` claim: `Bearer` for access
        // tokens, `ID`, `Refresh`, `Logout` … for the others.
        if let Some(typ) = data.claims.get("typ").and_then(|v| v.as_str())
            && !typ.eq_ignore_ascii_case("bearer")
        {
            return Err(Rejected(format!(
                "token type {typ:?} is not an access token"
            )));
        }
        Ok(self.principal(data.claims))
    }

    fn principal(&self, claims: serde_json::Value) -> Principal {
        let roles = string_set(claim_path(&claims, &self.config.roles_claim));
        let permissions = match self.config.permissions_claim.as_deref() {
            Some(path) => string_set(claim_path(&claims, path)),
            None => BTreeSet::new(),
        };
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
            permissions,
            claims,
        }
    }
}

/// `true` if the JWK may verify a signature made with `alg`: keys published
/// for encryption (`use: enc`) or for a different algorithm are skipped.
fn signs_with(jwk: &jsonwebtoken::jwk::Jwk, alg: Algorithm) -> bool {
    use jsonwebtoken::jwk::{KeyOperations, PublicKeyUse};
    if matches!(
        jwk.common.public_key_use,
        Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))
    ) {
        return false;
    }
    if let Some(ops) = &jwk.common.key_operations
        && !ops.iter().any(|o| matches!(o, KeyOperations::Verify))
    {
        return false;
    }
    match &jwk.common.key_algorithm {
        Some(key_alg) => format!("{key_alg:?}") == format!("{alg:?}"),
        None => true,
    }
}

/// Reads an array of strings or a space-separated string.
fn string_set(value: Option<&serde_json::Value>) -> BTreeSet<String> {
    match value {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|r| r.as_str().map(String::from))
            .collect(),
        Some(serde_json::Value::String(s)) => s.split_whitespace().map(String::from).collect(),
        _ => BTreeSet::new(),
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
        if config.profile().is_dev_or_test() {
            container.insert(Verifier::new_allowing_http(oidc));
            return Ok(());
        }
        if oidc.audience.as_deref().is_none_or(str::is_empty) {
            return Err(Error::config(
                "the oidc extension needs `auth.oidc.audience` outside dev/test, otherwise tokens \
                 issued to any other client of the identity provider are accepted: set it in \
                 phurax.toml under [auth.oidc] or via PHURAX_AUTH__OIDC__AUDIENCE",
            ));
        }
        for (key, url) in [
            ("auth.oidc.issuer", Some(&oidc.issuer)),
            ("auth.oidc.jwks_url", oidc.jwks_url.as_ref()),
        ] {
            if let Some(url) = url
                && !url.starts_with("https://")
            {
                return Err(Error::config(format!(
                    "`{key}` must be an https URL outside dev/test (got {url}): plain http lets \
                     anyone on the network path replace the signing keys"
                )));
            }
        }
        container.insert(Verifier::new(oidc));
        Ok(())
    }

    fn provides_identity(&self) -> bool {
        true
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
        let dir = private_dir()?;
        let realm_file = dir.join("phurax-realm.json");
        write_replacing(&realm_file, REALM.as_bytes())?;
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

    /// Writes `content` to `path`, replacing what is there in one step.
    ///
    /// Several applications start at once (tests run in parallel), so the
    /// file is written under a name of its own and renamed over the target:
    /// no caller sees a missing or half-written file, and none fails because
    /// another one was faster. A symlink planted at the path is replaced,
    /// never written through.
    pub(super) fn write_replacing(path: &std::path::Path, content: &[u8]) -> Result<()> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let tmp = path.with_file_name(name);
        // Left behind by a process with the same id that died half-way.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::internal(e)),
        }
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut f| std::io::Write::write_all(&mut f, content))
            .and_then(|()| std::fs::rename(&tmp, path));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written.map_err(Error::internal)
    }

    /// A directory only the current user can write to. The shared temp
    /// directory is not used: on multi-user hosts another user could pre-create
    /// it and swap the realm file before Keycloak imports it.
    fn private_dir() -> Result<std::path::PathBuf> {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::home_dir().map(|h| h.join(".cache")))
            .ok_or_else(|| {
                Error::config(
                    "Dev Services need a home directory (HOME) for the Keycloak realm file",
                )
            })?;
        let dir = base.join("phurax").join("devservices");
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir).map_err(Error::internal)?;
        let meta = std::fs::symlink_metadata(&dir).map_err(Error::internal)?;
        if !meta.is_dir() {
            return Err(Error::config(format!(
                "{} must be a directory, not a symlink",
                dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(Error::config(format!(
                    "{} is writable by other users; run `chmod 700` on it",
                    dir.display()
                )));
            }
        }
        Ok(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests start applications in parallel, and each one writes the realm
    /// file of the Keycloak Dev Service.
    #[cfg(feature = "devservices")]
    #[test]
    fn the_realm_file_survives_parallel_starts() {
        let dir = std::env::temp_dir().join(format!("phurax-realm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("realm.json");
        let content = vec![b'x'; 64 * 1024];
        std::thread::scope(|scope| {
            let writers: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        for _ in 0..20 {
                            devservice::write_replacing(&file, &content).unwrap();
                            // Never missing, never half-written.
                            assert_eq!(std::fs::read(&file).unwrap().len(), content.len());
                        }
                    })
                })
                .collect();
            for writer in writers {
                writer.join().unwrap();
            }
        });
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["realm.json"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_nested_claims() {
        let v = Verifier::new(OidcConfig {
            issuer: "x".into(),
            audience: None,
            roles_claim: "realm_access.roles".into(),
            tenant_claim: Some("org.id".into()),
            permissions_claim: Some("scope".into()),
            jwks_url: None,
            leeway: 0,
        });
        let p = v.principal(serde_json::json!({
            "sub": "123", "preferred_username": "alice",
            "realm_access": { "roles": ["admin", "user"] },
            "org": { "id": "acme" },
            "scope": "openid documents:read"
        }));
        assert_eq!(p.subject, "123");
        assert_eq!(p.name.as_deref(), Some("alice"));
        assert!(p.has_role("admin"));
        assert_eq!(p.tenant.as_deref(), Some("acme"));
        assert!(p.has_permission("documents:read"));
        assert!(!p.has_permission("documents:write"));
    }
}

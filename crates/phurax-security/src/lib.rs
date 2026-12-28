//! OpenID Connect bearer-token authentication.
//!
//! Every request with `Authorization: Bearer <jwt>` is verified against the
//! identity provider's keys (JWKS). On success the request carries a
//! [`Principal`]; the access rules of the endpoints (`#[authenticated]`,
//! `#[roles_allowed]`) are then checked against it. Requests without a token
//! continue anonymously and only reach `#[permit_all]` endpoints.
//!
//! Hardening built in:
//! - only asymmetric algorithms (RS*, PS*, ES*, EdDSA, and the post-quantum
//!   ML-DSA-44/65/87 of RFC 9964); `HS*` and `none` are rejected, which rules
//!   out algorithm-confusion attacks; `post_quantum = "require"` accepts
//!   ML-DSA only,
//! - issuer, expiry and not-before are always checked (30 s leeway),
//! - outside `dev`/`test` an `audience` is mandatory and the `aud` claim is
//!   required, so tokens issued to other clients of the same IdP are rejected,
//! - ID tokens and other non-access tokens (`typ` header or claim) are rejected,
//!   as are untyped tokens with ID-token claims (`nonce`, `at_hash`, …); a
//!   minimal ID token (code flow, no `nonce`) is told apart only for the
//!   clients in `id_token_clients`, which outside `dev`/`test` must be set
//!   (or `[]`) unless `[auth.session]` provides its client as the default,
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
//! permissions_claim_wildcards = false             # default: `x:*` / `*` from tokens are ignored
//! jwks_url = "…"                                  # optional, default from discovery
//! id_token_clients = ["my-spa"]                   # clients whose ID tokens could reach the API
//! post_quantum = "allow"                          # default; "require": only ML-DSA signatures
//! ```
//!
//! `id_token_clients` defaults to the `[auth.session] client_id` when
//! sessions are on. Without sessions, and for every provider under
//! `[auth.oidc.issuers.<name>]`, there is no default: list the client ids
//! of single-page or mobile apps whose ID tokens carry the API's audience
//! (an app registered with the same client id as the API): their ID tokens
//! are then refused as access tokens unless they carry an access-token
//! claim (`scope`, `scp`, `client_id`, …). Outside dev/test the application
//! does not start while a provider's key is unset and no default applies;
//! `[]` turns the check off and accepts the risk (for identity providers
//! that issue access tokens without any of those claims). In dev/test an
//! unset key is named in a warning.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use phurax_core::error::Problem;
use phurax_core::{Config, Container, Error, Extension, Principal, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderValue, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::sync::RwLock;

pub mod dpop;
mod ml_dsa;
pub mod passkeys;
pub mod session;
mod webauthn;

pub use dpop::{Dpop, DpopConfig, DpopMode, ReplayStore};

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
/// How long cached keys stay usable, counted from the last successful JWKS
/// fetch, while the IdP cannot be reached. Only keys of that last good set
/// qualify: a successful fetch replaces the whole set, so a key the IdP
/// has withdrawn (rotated out after a compromise) is never used again.
/// Short, because whoever can keep the IdP unreachable (a network attacker
/// between the application and the IdP) also keeps a withdrawn key alive
/// until the application learns of the withdrawal.
const MAX_STALE: Duration = Duration::from_secs(60 * 60);
/// Minimum time between two JWKS/discovery fetches, successful or not.
const MIN_FETCH_INTERVAL: Duration = Duration::from_secs(5);

/// Largest discovery document or JWKS read from an identity provider.
pub(crate) const MAX_IDP_DOCUMENT: usize = 1 << 20;
/// Largest token endpoint answer: three tokens with their claims.
pub(crate) const MAX_TOKEN_RESPONSE: usize = 256 << 10;

/// Settings under `auth.oidc`.
#[derive(Clone, Debug, Deserialize)]
pub struct OidcConfig {
    /// Expected `iss` claim; also the base for discovery.
    pub issuer: String,
    /// Expected `aud` claim, if any.
    #[serde(default)]
    pub audience: Option<String>,
    /// Dotted path to the roles array in the claims. A string there is one
    /// role (split on spaces only for `scope`/`scp`).
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// Dotted path to the tenant claim. An empty (or blank) value counts
    /// as no tenant.
    #[serde(default)]
    pub tenant_claim: Option<String>,
    /// Dotted path to granted permissions: an array, or a space-separated
    /// string in a scope claim (`scope`, `scp`); a string in any other claim
    /// is one permission. E.g. `scope` or `permissions`. Off by default.
    #[serde(default)]
    pub permissions_claim: Option<String>,
    /// `true` reads values of `permissions_claim` that end in `*` (`documents:*`,
    /// `*`) as wildcard grants. Off by default: such values are dropped, so
    /// a scope a client can request at the IdP never grants a whole family
    /// of permissions; wildcards come only from `[auth.permissions]`.
    #[serde(default)]
    pub permissions_claim_wildcards: bool,
    /// JWKS endpoint; discovered from the issuer if omitted.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// Clock skew tolerance in seconds.
    #[serde(default = "default_leeway")]
    pub leeway: u64,
    /// Maps values of `roles_claim` to roles of the application, e.g. the
    /// object id of a directory group to `admin`. With a mapping, only
    /// mapped values grant roles.
    #[serde(default)]
    pub role_mapping: BTreeMap<String, Roles>,
    /// Further identity providers whose tokens are accepted, by name:
    /// `[auth.oidc.issuers.<name>]` with the same keys as `[auth.oidc]`.
    /// Their users get the subject `oidc:<name>:<sub>` and the tenant
    /// `oidc:<name>:<tenant>`, so they never collide with users of another
    /// provider (a `sub` is unique only within its issuer); the raw `sub`
    /// and `iss` stay in the claims.
    #[serde(default)]
    pub issuers: BTreeMap<String, OidcConfig>,
    /// Only under `[auth.oidc.issuers.<name>]`: `true` keeps `sub` and the
    /// tenant as the provider sends them, for providers that share their
    /// users with `[auth.oidc]` (the same directory behind two issuers).
    /// Off by default: a provider's admin could otherwise issue the `sub`
    /// of a user of another provider and act as them.
    #[serde(default)]
    pub shared_subjects: bool,
    /// Only under `[auth.oidc.issuers.<name>]`: `true` takes the roles
    /// (`roles_claim`) and permissions (`permissions_claim`) in this
    /// provider's tokens as they are. Off by default: without a
    /// `role_mapping` such a provider grants no roles and no permissions,
    /// so its admin cannot hand out the application's `admin` role.
    #[serde(default)]
    pub trust_roles: bool,
    /// Client ids whose ID tokens this application can come across (its
    /// own `[auth.session]` login, a single-page app of the same
    /// registration). An untyped token whose `aud` names one of them is
    /// taken as an ID token, and refused, unless it carries a claim only
    /// access tokens have (`scope`, `scp`, `client_id`, `cid`, `azpacr`,
    /// `appidacr`, or `token_use = "access"`). Unset: the
    /// `[auth.session] client_id` when sessions are on; `[]` turns the
    /// check off. Outside dev/test it must be set whenever no session
    /// default applies (sessions off, and always for each provider under
    /// `[auth.oidc.issuers.<name>]`, which has its own list), or the
    /// application does not start.
    #[serde(default)]
    pub id_token_clients: Option<Vec<String>>,
    /// Which signatures this provider's tokens may have. `"require"`
    /// refuses all but ML-DSA, so a quantum computer that breaks a
    /// classical key the provider still publishes cannot forge tokens.
    /// Every provider under `[auth.oidc.issuers.<name>]` has its own.
    #[serde(default)]
    pub post_quantum: PostQuantumSignatures,
}

/// `auth.oidc.post_quantum`: the token signatures that are accepted.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PostQuantumSignatures {
    /// Classical signatures (RSA, ECDSA, EdDSA) and ML-DSA.
    #[default]
    Allow,
    /// Only ML-DSA (RFC 9964): `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`.
    Require,
}

/// The roles a mapped value grants: one name or a list.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Roles {
    /// `"<group>" = "admin"`
    One(String),
    /// `"<group>" = ["reader", "auditor"]`
    Many(Vec<String>),
}

impl Roles {
    fn names(&self) -> &[String] {
        match self {
            Roles::One(role) => std::slice::from_ref(role),
            Roles::Many(roles) => roles,
        }
    }
}

impl OidcConfig {
    /// This provider and the ones under `issuers`, with the name to use in
    /// error messages (`auth.oidc`, `auth.oidc.issuers.<name>`).
    fn providers(&self) -> Vec<(String, &OidcConfig)> {
        let mut all = vec![("auth.oidc".to_string(), self)];
        all.extend(
            self.issuers
                .iter()
                .map(|(name, cfg)| (format!("auth.oidc.issuers.{name}"), cfg)),
        );
        all
    }

    /// Mistakes that would only show as refused tokens later.
    fn check(&self) -> Result<()> {
        if self.shared_subjects {
            return Err(Error::config(
                "`auth.oidc.shared_subjects` only applies to [auth.oidc.issuers.<name>]: remove it",
            ));
        }
        if self.trust_roles {
            return Err(Error::config(
                "`auth.oidc.trust_roles` only applies to [auth.oidc.issuers.<name>]: remove it \
                 (the roles of [auth.oidc] are always taken)",
            ));
        }
        if let Some(name) = self.issuers.keys().find(|n| {
            n.is_empty()
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }) {
            return Err(Error::config(format!(
                "`auth.oidc.issuers.{name}`: use only letters, digits, `-` and `_` in the name \
                 (it becomes part of the subjects, `oidc:<name>:<sub>`)"
            )));
        }
        let mut seen = BTreeSet::new();
        for (key, cfg) in self.providers() {
            if cfg.issuer.trim().is_empty() {
                return Err(Error::config(format!("`{key}.issuer` is missing")));
            }
            if !seen.insert(cfg.issuer.trim_end_matches('/')) {
                return Err(Error::config(format!(
                    "`{key}.issuer` {} is configured twice: every identity provider needs its own issuer",
                    cfg.issuer
                )));
            }
            if key != "auth.oidc" && !cfg.issuers.is_empty() {
                return Err(Error::config(format!(
                    "`{key}.issuers` is not supported: list every identity provider under [auth.oidc.issuers.<name>]"
                )));
            }
            if key != "auth.oidc" && cfg.permissions_claim.is_some() && !cfg.trust_roles {
                return Err(Error::config(format!(
                    "`{key}.permissions_claim` would take permissions from another identity \
                     provider's tokens as they are, so its admin could grant any of them: set \
                     `{key}.trust_roles = true` if you trust that provider with this \
                     application's permissions, or remove permissions_claim"
                )));
            }
            if let Some((from, _)) = cfg
                .role_mapping
                .iter()
                .find(|(_, to)| to.names().iter().any(|r| r.trim().is_empty()))
            {
                return Err(Error::config(format!(
                    "`{key}.role_mapping`: \"{from}\" maps to an empty role name"
                )));
            }
        }
        Ok(())
    }
}

fn default_roles_claim() -> String {
    "realm_access.roles".into()
}

fn default_leeway() -> u64 {
    30
}

struct Keys {
    set: JwkSet,
    /// The `AKP` keys, which `JwkSet` does not read.
    ml_dsa: Vec<ml_dsa::Key>,
    fetched: Instant,
}

impl Keys {
    /// From a JWKS document, fetched now.
    fn parse(jwks: &[u8]) -> serde_json::Result<Self> {
        let raw: serde_json::Value = serde_json::from_slice(jwks)?;
        Ok(Self {
            ml_dsa: ml_dsa::keys(&raw),
            set: serde_json::from_slice(jwks)?,
            fetched: Instant::now(),
        })
    }

    /// The key a token names; without a `kid`, the only one for `alg`.
    fn find(&self, kid: Option<&str>, alg: TokenAlg) -> Option<FoundKey> {
        fn pick<'a, K>(
            mut usable: impl Iterator<Item = &'a K>,
            kid: Option<&str>,
            id: impl Fn(&K) -> Option<&str>,
        ) -> Option<&'a K> {
            match kid {
                Some(kid) => usable.find(|k| id(k) == Some(kid)),
                None => usable.next().filter(|_| usable.next().is_none()),
            }
        }
        match alg {
            TokenAlg::Classical(alg) => {
                let usable = self.set.keys.iter().filter(|j| signs_with(j, alg));
                let jwk = pick(usable, kid, |j| j.common.key_id.as_deref())?;
                Some(
                    DecodingKey::from_jwk(jwk)
                        .map(VerifyKey::Classical)
                        .map_err(|e| Rejected(format!("unusable key: {e}"))),
                )
            }
            TokenAlg::MlDsa(alg) => {
                let usable = self.ml_dsa.iter().filter(|k| k.alg == alg);
                let key = pick(usable, kid, |k| k.kid.as_deref())?;
                Some(Ok(VerifyKey::MlDsa(key.clone())))
            }
        }
    }
}

/// The signature algorithm of a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenAlg {
    Classical(Algorithm),
    MlDsa(ml_dsa::MlDsa),
}

impl TokenAlg {
    /// Empty claim rules for tokens with this algorithm.
    fn validation(self) -> Validation {
        match self {
            Self::Classical(alg) => Validation::new(alg),
            Self::MlDsa(_) => {
                // `jsonwebtoken` has no name for ML-DSA. Without an
                // algorithm it would refuse every token; `VerifyKey::decode`
                // does not ask it.
                let mut rules = Validation::new(Algorithm::EdDSA);
                rules.algorithms.clear();
                rules
            }
        }
    }
}

/// What a token's header says.
struct TokenHeader {
    alg: TokenAlg,
    kid: Option<String>,
    typ: Option<String>,
}

/// A key of the identity provider that verifies tokens.
enum VerifyKey {
    Classical(DecodingKey),
    MlDsa(ml_dsa::Key),
}

/// A matching key, or why it cannot be used.
type FoundKey = std::result::Result<VerifyKey, Rejected>;

impl VerifyKey {
    /// The claims of a token this key signed, checked as `rules` says.
    fn decode(
        &self,
        token: &str,
        rules: &Validation,
    ) -> std::result::Result<serde_json::Value, String> {
        match self {
            Self::Classical(key) => jsonwebtoken::decode(token, key, rules)
                .map(|data| data.claims)
                .map_err(|e| e.to_string()),
            Self::MlDsa(key) => key.decode(token, rules),
        }
    }
}

/// The HTTP client for the identity provider: no redirects, `https` only
/// outside dev/test, routed and trusted as `[network]` says.
pub(crate) fn idp_client(
    allow_http: bool,
    network: &phurax_core::NetworkConfig,
) -> Result<reqwest::Client> {
    network
        .apply(
            reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .https_only(!allow_http)
                .redirect(reqwest::redirect::Policy::none()),
        )?
        .build()
        .map_err(|e| {
            Error::config(format!(
                "the HTTP client for the identity provider could not be built (check [network]): {e}"
            ))
        })
}

/// The body of an identity provider's answer, at most `max` bytes: a
/// larger one (declared or sent) is refused before it is buffered, so a
/// compromised or misbehaving provider cannot exhaust memory.
pub(crate) async fn read_capped(
    mut res: reqwest::Response,
    max: usize,
) -> std::result::Result<Vec<u8>, String> {
    if res.content_length().is_some_and(|l| l > max as u64) {
        return Err(format!("response larger than {max} bytes"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > max {
            return Err(format!("response larger than {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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
    /// Verifiers for `auth.oidc.issuers`.
    additional: Vec<Verifier>,
    /// Prefix of subjects and tenants (`oidc:<name>:`) for a provider under
    /// `auth.oidc.issuers` without `shared_subjects`.
    namespace: Option<String>,
    /// Whether roles and permissions are taken from the claims as they are:
    /// always for `[auth.oidc]`, for a further provider only with
    /// `trust_roles` (its `role_mapping` applies either way).
    trusted_claims: bool,
}

/// Prefixes of subjects and tenants that other authenticators give out
/// (`oidc:<name>:` for further identity providers, `mtls:` for client
/// certificates, `api-key:` for API keys). A token of a provider whose
/// subjects are not namespaced is refused when its `sub` or tenant starts
/// with one, in any ASCII case: it would act as that other principal.
pub const RESERVED_SUBJECT_PREFIXES: &[&str] = &["oidc:", "mtls:", "api-key:"];

/// Claims only ID tokens carry (OpenID Connect Core 3.1.3.6, 3.3.2.11 and
/// Financial-grade API `s_hash`): a token with one is not an access token.
const ID_TOKEN_CLAIMS: &[&str] = &["nonce", "at_hash", "c_hash", "s_hash"];

/// Claims of access tokens that ID tokens do not have: RFC 9068
/// `client_id` and `scope`, Okta `cid`, Microsoft Entra `scp`, `azpacr`
/// and `appidacr`.
const ACCESS_TOKEN_CLAIMS: &[&str] = &["scope", "scp", "client_id", "cid", "azpacr", "appidacr"];

/// Why a token was rejected (logged at debug level, never sent to clients).
#[derive(Debug)]
pub struct Rejected(pub String);

/// Why a token could not be verified: the token itself was refused, or the
/// identity provider's signing keys could not be fetched (an outage, not a
/// verdict on the token). A cookie session keeps its record on the second.
#[derive(Debug)]
pub(crate) enum Unverified {
    /// The token is not acceptable.
    Invalid(Rejected),
    /// The keys to check it could not be fetched; it may be fine.
    KeysUnavailable(Rejected),
}

impl From<Rejected> for Unverified {
    fn from(r: Rejected) -> Self {
        Self::Invalid(r)
    }
}

impl Unverified {
    pub(crate) fn into_rejected(self) -> Rejected {
        match self {
            Self::Invalid(r) | Self::KeysUnavailable(r) => r,
        }
    }
}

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

    /// A verifier that reaches the identity provider as `[network]` says:
    /// through the egress proxy, trusting the internal certificate
    /// authorities. `allow_http` only in dev/test.
    pub fn with_network(
        config: OidcConfig,
        allow_http: bool,
        network: &phurax_core::NetworkConfig,
    ) -> Result<Self> {
        config.check()?;
        let http = idp_client(allow_http, network)?;
        Ok(Self::with_client(config, allow_http, http))
    }

    fn build(config: OidcConfig, allow_http: bool) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .https_only(!allow_http)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self::with_client(config, allow_http, http)
    }

    fn with_client(mut config: OidcConfig, allow_http: bool, http: reqwest::Client) -> Self {
        let additional = std::mem::take(&mut config.issuers)
            .into_iter()
            .map(|(name, cfg)| {
                let mut v = Self::with_client(cfg, allow_http, http.clone());
                if !v.config.shared_subjects {
                    v.namespace = Some(format!("oidc:{name}:"));
                }
                v.trusted_claims = v.config.trust_roles;
                if !v.trusted_claims && v.config.role_mapping.is_empty() {
                    tracing::warn!(
                        provider = %name,
                        "auth.oidc.issuers.{name}: roles in this provider's tokens are ignored; \
                         map them with role_mapping, or set trust_roles = true to take them as they are"
                    );
                }
                v
            })
            .collect();
        let jwks_url = config.jwks_url.clone();
        Self {
            additional,
            namespace: None,
            trusted_claims: true,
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
        let res = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| Rejected(format!("OIDC discovery failed: {e}")))?;
        let d: Discovery = read_capped(res, MAX_IDP_DOCUMENT)
            .await
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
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
        let res = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| Rejected(format!("JWKS fetch failed: {e}")))?;
        let keys = read_capped(res, MAX_IDP_DOCUMENT)
            .await
            .and_then(|b| Keys::parse(&b).map_err(|e| e.to_string()))
            .map_err(|e| Rejected(format!("invalid JWKS: {e}")))?;
        *self.keys.write().await = Some(keys);
        Ok(())
    }

    async fn key_for(
        &self,
        kid: Option<&str>,
        alg: TokenAlg,
    ) -> std::result::Result<VerifyKey, Unverified> {
        // A key whose cache has expired, kept in case the refresh fails.
        let mut stale: Option<FoundKey> = None;
        for attempt in 0..2 {
            let refresh = {
                let keys = self.keys.read().await;
                match keys.as_ref() {
                    None => true,
                    Some(k) => {
                        if let Some(found) = k.find(kid, alg) {
                            if k.fetched.elapsed() < JWKS_TTL {
                                return found.map_err(Unverified::Invalid);
                            }
                            if k.fetched.elapsed() < MAX_STALE {
                                stale = Some(found);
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
                    Some(key) => Self::stale_key(&e.0, key),
                    None => Err(Unverified::KeysUnavailable(e)),
                };
            }
        }
        // No fresh key matched. Without a successful fetch within the TTL the
        // refresh was skipped because another request's fetch had just
        // failed (MIN_FETCH_INTERVAL): the IdP is unreachable, as above. Only
        // a current key set without the key refuses the token itself.
        let fresh = self
            .keys
            .read()
            .await
            .as_ref()
            .is_some_and(|k| k.fetched.elapsed() < JWKS_TTL);
        if !fresh {
            return match stale {
                Some(key) => Self::stale_key("the last JWKS fetch failed", key),
                None => Err(Unverified::KeysUnavailable(Rejected(
                    "the identity provider's signing keys could not be fetched".into(),
                ))),
            };
        }
        Err(Unverified::Invalid(Rejected(
            "no matching signing key".into(),
        )))
    }

    fn stale_key(why: &str, key: FoundKey) -> std::result::Result<VerifyKey, Unverified> {
        tracing::warn!(error = %why, "JWKS refresh failed; using cached keys");
        key.map_err(Unverified::Invalid)
    }

    /// Verifies a token and maps its claims to a [`Principal`].
    ///
    /// With several identity providers the token's `iss` claim only selects
    /// whose keys and rules apply; the signature decides.
    pub async fn verify(&self, token: &str) -> std::result::Result<Principal, Rejected> {
        self.verify_checked(token)
            .await
            .map_err(Unverified::into_rejected)
    }

    /// Like [`Verifier::verify`], but tells a refused token from signing
    /// keys that could not be fetched.
    pub(crate) async fn verify_checked(
        &self,
        token: &str,
    ) -> std::result::Result<Principal, Unverified> {
        let mut principal = if self.additional.is_empty() {
            self.verify_own(token).await?
        } else {
            let issuer = unverified_issuer(token)?;
            let provider = std::iter::once(self)
                .chain(&self.additional)
                .find(|v| v.config.issuer == issuer)
                .ok_or_else(|| Rejected(format!("issuer {issuer:?} is not accepted")))?;
            Box::pin(provider.verify_own(token)).await?
        };
        // Kept for token exchange (RFC 8693) by REST clients.
        principal.access_token = Some(phurax_core::AccessToken::new(token));
        Ok(principal)
    }

    async fn verify_own(&self, token: &str) -> std::result::Result<Principal, Unverified> {
        let header = self.access_header(token)?;
        let key = self.key_for(header.kid.as_deref(), header.alg).await?;
        Ok(self.check_access(token, &header, &key)?)
    }

    /// The header of a token whose algorithm this provider accepts.
    fn token_header(&self, token: &str) -> std::result::Result<TokenHeader, Rejected> {
        if let Some(header) = ml_dsa::header(token) {
            let (alg, header) = header.map_err(Rejected)?;
            return Ok(TokenHeader {
                alg: TokenAlg::MlDsa(alg),
                kid: header.kid,
                typ: header.typ,
            });
        }
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| Rejected(format!("malformed token: {e}")))?;
        if !ALLOWED.contains(&header.alg) {
            return Err(Rejected(format!(
                "algorithm {:?} is not accepted",
                header.alg
            )));
        }
        if self.config.post_quantum == PostQuantumSignatures::Require {
            return Err(Rejected(format!(
                "algorithm {:?} is not accepted: post_quantum = \"require\" takes only ML-DSA \
                 signatures from {}",
                header.alg, self.config.issuer
            )));
        }
        Ok(TokenHeader {
            alg: TokenAlg::Classical(header.alg),
            kid: header.kid,
            typ: header.typ,
        })
    }

    fn access_header(&self, token: &str) -> std::result::Result<TokenHeader, Rejected> {
        let header = self.token_header(token)?;
        if let Some(typ) = &header.typ {
            let typ = typ.to_ascii_lowercase();
            let typ = typ.strip_prefix("application/").unwrap_or(&typ);
            if typ != "jwt" && typ != "at+jwt" {
                return Err(Rejected(format!(
                    "token type {typ:?} is not an access token"
                )));
            }
        }
        Ok(header)
    }

    fn check_access(
        &self,
        token: &str,
        header: &TokenHeader,
        key: &VerifyKey,
    ) -> std::result::Result<Principal, Rejected> {
        let mut validation = header.alg.validation();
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
        let claims = key
            .decode(token, &validation)
            .map_err(|e| Rejected(format!("invalid token: {e}")))?;
        // jsonwebtoken also accepts an array `iss` with one matching element,
        // and an empty `sub`: neither is a token this API should trust.
        if !claims.get("iss").is_some_and(|v| v.is_string()) {
            return Err(Rejected("the iss claim must be a single string".into()));
        }
        if claims
            .get("sub")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(Rejected("the sub claim must not be empty".into()));
        }
        // Keycloak marks its tokens with a `typ` claim: `Bearer` for access
        // tokens, `ID`, `Refresh`, `Logout` … for the others.
        let keycloak_typ = claims.get("typ").and_then(|v| v.as_str());
        if let Some(typ) = keycloak_typ
            && !typ.eq_ignore_ascii_case("bearer")
        {
            return Err(Rejected(format!(
                "token type {typ:?} is not an access token"
            )));
        }
        // Other identity providers mark ID tokens by nothing but their
        // claims: `nonce` and the `*_hash` claims are defined for ID tokens
        // only. A token typed as an access token (RFC 9068 `at+jwt`, or
        // Keycloak's `Bearer`) is judged by its type instead.
        let typed_access = keycloak_typ.is_some()
            || header.typ.as_deref().is_some_and(|t| {
                t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
            });
        if !typed_access
            && let Some(claim) = ID_TOKEN_CLAIMS.iter().find(|c| claims.get(**c).is_some())
        {
            return Err(Rejected(format!(
                "the token carries the ID-token claim `{claim}`: an ID token is not an access token"
            )));
        }
        // Amazon Cognito names the kind of token.
        if let Some(token_use) = claims.get("token_use")
            && token_use.as_str() != Some("access")
        {
            return Err(Rejected(format!(
                "token_use {token_use} is not an access token"
            )));
        }
        // An ID token without `nonce` (code flow, as `[auth.session]` logs
        // in) looks like a minimal access token. For audiences that are
        // clients receiving ID tokens, an access token must show what it is.
        if !typed_access
            && let Some(client) = self.id_token_client(&claims)
            && !ACCESS_TOKEN_CLAIMS.iter().any(|c| claims.get(*c).is_some())
            && claims.get("token_use").is_none()
        {
            return Err(Rejected(format!(
                "the token is issued to the client {client:?}, which receives ID tokens, and \
                 carries no access-token claim (scope, scp, client_id, …): an ID token is not \
                 an access token. If the identity provider issues such minimal access tokens, \
                 set `auth.oidc.id_token_clients = []` or give the API its own audience"
            )));
        }
        let principal = self.principal(claims);
        if self.namespace.is_none() {
            for (what, value) in [
                ("sub", Some(principal.subject.as_str())),
                ("tenant", principal.tenant.as_deref()),
            ] {
                if let Some(value) = value
                    && let Some(prefix) = RESERVED_SUBJECT_PREFIXES.iter().find(|p| {
                        value
                            .get(..p.len())
                            .is_some_and(|start| start.eq_ignore_ascii_case(p))
                    })
                {
                    return Err(Rejected(format!(
                        "the {what} claim starts with `{prefix}`, which names principals of \
                         another authenticator"
                    )));
                }
            }
        }
        Ok(principal)
    }

    /// Verifies an ID token this provider issued to the client `client_id`
    /// (OpenID Connect Core 3.1.3.7): signature, `iss`, `aud` naming the
    /// client (and `azp` the client if it names several), `exp`; returns its
    /// claims. Only for what a login learns from it (`auth_time`), never to
    /// authorize a request: that takes an access token ([`Verifier::verify`]).
    pub async fn verify_id_token(
        &self,
        token: &str,
        client_id: &str,
    ) -> std::result::Result<serde_json::Value, Rejected> {
        if client_id.is_empty() {
            return Err(Rejected("no client id to check the ID token's aud".into()));
        }
        let header = self.token_header(token)?;
        let key = self
            .key_for(header.kid.as_deref(), header.alg)
            .await
            .map_err(Unverified::into_rejected)?;
        let mut validation = header.alg.validation();
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.leeway = self.config.leeway;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        validation.set_audience(&[client_id]);
        let claims = key
            .decode(token, &validation)
            .map_err(|e| Rejected(format!("invalid ID token: {e}")))?;
        if !claims.get("iss").is_some_and(|v| v.is_string()) {
            return Err(Rejected("the iss claim must be a single string".into()));
        }
        let several = claims
            .get("aud")
            .and_then(|a| a.as_array())
            .is_some_and(|a| a.len() > 1);
        let azp = claims.get("azp").and_then(|a| a.as_str());
        if (several || azp.is_some()) && azp != Some(client_id) {
            return Err(Rejected("the ID token's azp is not this client".into()));
        }
        Ok(claims)
    }

    /// The configured ID-token client the token's `aud` names, if any.
    fn id_token_client<'a>(&'a self, claims: &serde_json::Value) -> Option<&'a str> {
        let clients = self.config.id_token_clients.as_deref()?;
        let named = |c: &str| match claims.get("aud") {
            Some(serde_json::Value::String(a)) => a == c,
            Some(serde_json::Value::Array(all)) => all.iter().any(|a| a.as_str() == Some(c)),
            _ => false,
        };
        clients
            .iter()
            .map(String::as_str)
            .find(|c| !c.is_empty() && named(c))
    }

    fn principal(&self, claims: serde_json::Value) -> Principal {
        let mut roles = claim_set(&claims, &self.config.roles_claim);
        if !self.config.role_mapping.is_empty() {
            roles = roles
                .iter()
                .filter_map(|value| self.config.role_mapping.get(value))
                .flat_map(|mapped| mapped.names().iter().cloned())
                .collect();
        } else if !self.trusted_claims {
            // A further provider's admin must not grant this application's
            // roles: only mapped values count, unless the operator trusts it.
            roles.clear();
        }
        let mut permissions = match self.config.permissions_claim.as_deref() {
            Some(path) if self.trusted_claims => claim_set(&claims, path),
            _ => BTreeSet::new(),
        };
        if !self.config.permissions_claim_wildcards {
            // `Principal::has_permission` reads a trailing `*` as a wildcard;
            // from a token it is taken literally, i.e. it grants nothing.
            permissions.retain(|p| {
                let wildcard = p.ends_with('*');
                if wildcard {
                    tracing::debug!(
                        permission = %p,
                        "wildcard permission in token ignored: set auth.oidc.permissions_claim_wildcards = true to honour it"
                    );
                }
                !wildcard
            });
        }
        let tenant = self
            .config
            .tenant_claim
            .as_deref()
            .and_then(|p| claim_path(&claims, p))
            .and_then(|v| v.as_str())
            // An empty tenant claim is no tenant: namespaced below it would
            // be the tenant `oidc:<name>:` shared by every such user.
            .filter(|t| !t.trim().is_empty())
            .map(String::from);
        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        // A `sub` (and a tenant) is unique only within its issuer.
        let (subject, tenant) = match &self.namespace {
            Some(ns) => (format!("{ns}{sub}"), tenant.map(|t| format!("{ns}{t}"))),
            None => (sub, tenant),
        };
        let name = claims
            .get("preferred_username")
            .or_else(|| claims.get("name"))
            .and_then(|v| v.as_str())
            .map(String::from);
        Principal {
            subject,
            name,
            roles,
            tenant,
            permissions,
            claims,
            access_token: None,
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

/// The `iss` claim of a token whose signature has not been checked yet.
fn unverified_issuer(token: &str) -> std::result::Result<String, Rejected> {
    use base64::Engine;
    let malformed = || Rejected("malformed token: no readable iss claim".into());
    let payload = token.split('.').nth(1).ok_or_else(malformed)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| malformed())?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    claims
        .get("iss")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(malformed)
}

/// Reads the claim at `path`: an array of strings, or a string. A string
/// is one value (a role or group may hold spaces: `"Billing admin"` is not
/// `admin`), except in scope claims (`scope`, `scp`, also nested), which
/// are space-separated lists (RFC 6749 3.3, RFC 9068 2.2.3).
fn claim_set(claims: &serde_json::Value, path: &str) -> BTreeSet<String> {
    let scope_like = matches!(path.rsplit('.').next(), Some("scope" | "scp"));
    match claim_path(claims, path) {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|r| r.as_str().map(String::from))
            .collect(),
        Some(serde_json::Value::String(s)) if scope_like => {
            s.split_whitespace().map(String::from).collect()
        }
        Some(serde_json::Value::String(s)) => BTreeSet::from([s.clone()]),
        _ => BTreeSet::new(),
    }
}

fn claim_path<'a>(claims: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.split('.').try_fold(claims, |v, part| v.get(part))
}

fn unauthorized() -> Response {
    challenge("Bearer error=\"invalid_token\"")
}

/// `401` with a `WWW-Authenticate` challenge.
fn challenge(value: &'static str) -> Response {
    let mut r = Problem::new(
        StatusCode::UNAUTHORIZED,
        Some("invalid or expired token".into()),
    )
    .into_response();
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(value));
    r
}

/// Whether every confirmation method of a `cnf` claim is one this
/// middleware enforces: `x5t#S256` (RFC 8705) and `jkt` (RFC 9449), both
/// strings.
fn understood_binding(cnf: &serde_json::Value) -> bool {
    cnf.as_object().is_some_and(|methods| {
        methods.iter().all(|(method, value)| {
            matches!(method.as_str(), "x5t#S256" | "jkt") && value.is_string()
        })
    })
}

/// The challenge for a missing or invalid DPoP proof (RFC 9449 §7.1).
const DPOP_CHALLENGE: &str = "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 ES384 RS256 RS384 RS512 PS256 PS384 PS512 EdDSA\"";

/// The middleware: verifies the bearer token, if any, and attaches the
/// principal. Tokens bound to a key (`cnf.jkt`) need a DPoP proof, tokens
/// bound to a client certificate (`cnf.x5t#S256`) that certificate; any
/// other key binding in `cnf` is refused. See [`authenticate_with`].
pub async fn authenticate(verifier: Arc<Verifier>, req: Request, next: Next) -> Response {
    static DEFAULT: std::sync::LazyLock<Dpop> = std::sync::LazyLock::new(|| {
        Dpop::new(DpopConfig::default(), false).expect("the default DPoP settings are valid")
    });
    check_request(&verifier, &DEFAULT, req, next).await
}

/// [`authenticate`] with the DPoP settings of `[auth.dpop]`.
pub async fn authenticate_with(
    verifier: Arc<Verifier>,
    dpop: Arc<Dpop>,
    req: Request,
    next: Next,
) -> Response {
    check_request(&verifier, &dpop, req, next).await
}

async fn check_request(verifier: &Verifier, dpop: &Dpop, mut req: Request, next: Next) -> Response {
    let Some(value) = req.headers().get(header::AUTHORIZATION) else {
        return next.run(req).await;
    };
    let Some((scheme, token)) = value.to_str().ok().and_then(|v| {
        let (scheme, token) = v.split_once(' ')?;
        let scheme = if scheme.eq_ignore_ascii_case("bearer") {
            "bearer"
        } else if scheme.eq_ignore_ascii_case("dpop") {
            "dpop"
        } else {
            return None;
        };
        Some((scheme, token.trim().to_string()))
    }) else {
        return unauthorized();
    };
    if token.is_empty() {
        return unauthorized();
    }
    let principal = match verifier.verify(&token).await {
        Ok(p) => p,
        Err(Rejected(reason)) => {
            tracing::debug!(reason = %phurax_core::log::text(&reason), "access token rejected");
            return unauthorized();
        }
    };
    // A token bound to a key in a way not checked here (RFC 7800 `jwk`,
    // `kid`, `jku`, a `jkt` that is not a thumbprint) is refused: used as a
    // plain bearer token it would lose its binding.
    if let Some(cnf) = principal.claims.get("cnf")
        && !understood_binding(cnf)
    {
        tracing::debug!("a token with a key binding (cnf) that is not understood");
        return unauthorized();
    }
    // A token bound to a client certificate (RFC 8705) is accepted only
    // over a TLS connection that presented that certificate.
    if let Some(x5t) = principal.claims.get("cnf").and_then(|c| c.get("x5t#S256")) {
        let presented = req.extensions().get::<phurax_core::ClientCertThumbprint>();
        let bound = x5t.as_str().is_some_and(|x5t| {
            presented.is_some_and(|p| {
                x5t.len() == p.0.len()
                    && x5t
                        .bytes()
                        .zip(p.0.bytes())
                        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                        == 0
            })
        });
        if !bound {
            tracing::debug!(
                with_certificate = presented.is_some(),
                "a certificate-bound token (cnf.x5t#S256) without its client certificate"
            );
            return unauthorized();
        }
    }
    let jkt = principal
        .claims
        .pointer("/cnf/jkt")
        .and_then(|v| v.as_str())
        .map(String::from);
    match (scheme, jkt) {
        // A bound token without its proof is as good as stolen.
        ("bearer", Some(_)) => {
            tracing::debug!("a DPoP-bound token was sent as a bearer token");
            return challenge(DPOP_CHALLENGE);
        }
        ("bearer", None) if dpop.mode() == DpopMode::Require => {
            tracing::debug!("auth.dpop.mode = require: a token without key binding");
            return challenge(DPOP_CHALLENGE);
        }
        ("bearer", None) => {}
        (_, None) => {
            tracing::debug!("the DPoP scheme with a token not bound to a key");
            return challenge(DPOP_CHALLENGE);
        }
        (_, Some(jkt)) => {
            let mut proofs = req.headers().get_all("dpop").iter();
            let (Some(proof), None) = (proofs.next(), proofs.next()) else {
                tracing::debug!("not exactly one DPoP header");
                return challenge(DPOP_CHALLENGE);
            };
            let Ok(proof) = proof.to_str() else {
                return challenge(DPOP_CHALLENGE);
            };
            let checked = dpop.check(dpop::Proof {
                proof,
                method: req.method().as_str(),
                path: req.uri().path(),
                host: req
                    .headers()
                    .get(header::HOST)
                    .and_then(|h| h.to_str().ok()),
                token: &token,
                jkt: &jkt,
                subject: &principal.subject,
            });
            // The shared replay store is asked once the request is no longer
            // borrowed (the body is not `Sync`).
            let checked = match checked {
                Ok(fresh) => dpop.first_use_shared(fresh).await,
                Err(e) => Err(e),
            };
            if let Err(Rejected(reason)) = checked {
                tracing::debug!(reason = %phurax_core::log::text(&reason), "DPoP proof rejected");
                return challenge(DPOP_CHALLENGE);
            }
        }
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// `auth.oidc.id_token_clients`, or by default the application's own login
/// client (`[auth.session] client_id`, when sessions are on).
fn id_token_clients(oidc: &OidcConfig, config: &Config) -> Result<Vec<String>> {
    if let Some(explicit) = &oidc.id_token_clients {
        return Ok(explicit.clone());
    }
    // The application's own login receives ID tokens for its client.
    let session: session::SessionConfig = config.get_section("auth.session")?;
    Ok(session
        .client_id
        .filter(|c| session.enabled && !c.is_empty())
        .into_iter()
        .collect())
}

/// The `id_token_clients` keys of the providers whose ID-token check is off
/// only because nothing was configured (no list, no session login client):
/// an ID token of an app registered with the API's audience as its client id
/// would then be taken as an access token. Outside dev/test the extension
/// refuses to start while any is left; in dev/test they are named in a
/// warning. Setting the key (to the app's client ids, or `[]`) clears it.
fn id_token_check_unset(oidc: &OidcConfig, config: &Config) -> Result<Vec<String>> {
    let mut unset = Vec::new();
    for (section, provider) in oidc.providers() {
        let off = if section == "auth.oidc" {
            provider.id_token_clients.is_none() && id_token_clients(provider, config)?.is_empty()
        } else {
            provider.id_token_clients.is_none()
        };
        if off {
            unset.push(format!("{section}.id_token_clients"));
        }
    }
    Ok(unset)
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
        let mut oidc: OidcConfig = config.get_section("auth.oidc")?;
        let dev = config.profile().is_dev_or_test();
        let unset = id_token_check_unset(&oidc, config)?;
        if dev {
            for key in &unset {
                tracing::warn!(
                    key,
                    "`{key}` is not set: if a single-page or mobile app is registered at the \
                     identity provider with this API's audience as its client id, its ID tokens \
                     are accepted as access tokens. List such client ids there, or set it to `[]` \
                     if there are none; outside dev/test the application does not start without it"
                );
            }
        }
        oidc.id_token_clients = Some(id_token_clients(&oidc, config)?);
        let network = phurax_core::NetworkConfig::load(config)?;
        let dpop: DpopConfig = config.get_section("auth.dpop")?;
        // Seen proofs go to the session store when it is shared by the
        // instances (Redis), so a replay to another instance is refused; the
        // session extension connects it.
        let sessions_cfg: session::SessionConfig = config.get_section("auth.session")?;
        let shared = dpop
            .replay_store
            .uses_session_store(sessions_cfg.enabled && sessions_cfg.store == "redis")?;
        let mut checker = Dpop::new(dpop, dev)?;
        if shared {
            checker = checker.with_shared_replay_store();
        }
        container.insert(checker);
        if dev {
            container.insert(Verifier::with_network(oidc, true, &network)?);
            return Ok(());
        }
        for (section, provider) in oidc.providers() {
            if provider.audience.as_deref().is_none_or(str::is_empty) {
                let env = section.replace('.', "__").to_uppercase();
                return Err(Error::config(format!(
                    "the oidc extension needs `{section}.audience` outside dev/test, otherwise \
                     tokens issued to any other client of the identity provider are accepted: \
                     set it in phurax.toml under [{section}] or via PHURAX_{env}__AUDIENCE"
                )));
            }
            for (key, url) in [
                ("issuer", Some(&provider.issuer)),
                ("jwks_url", provider.jwks_url.as_ref()),
            ] {
                if let Some(url) = url
                    && !url.starts_with("https://")
                {
                    return Err(Error::config(format!(
                        "`{section}.{key}` must be an https URL outside dev/test (got {url}): \
                         plain http lets anyone on the network path replace the signing keys"
                    )));
                }
            }
        }
        // Off only because nothing was configured: refused, so an app's ID
        // token never passes as an access token unless someone said so.
        if let Some(key) = unset.first() {
            return Err(Error::config(format!(
                "`{key}` must be set outside dev/test: unset, an ID token of a single-page or \
                 mobile app registered at the identity provider with this API's audience as its \
                 client id is accepted as an access token. Set it in phurax.toml to the client \
                 ids of apps whose ID tokens carry the API's audience, or to `[]` if there are \
                 none (this accepts the risk)"
            )));
        }
        container.insert(Verifier::with_network(oidc, false, &network)?);
        Ok(())
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        if let Some(dpop) = container.try_get::<Dpop>()
            && dpop.needs_replay_store()
            && !dpop.replay_store_connected()
        {
            return Err(Error::config(
                "auth.dpop.replay_store uses the session store, but no session store was \
                 connected: enable [auth.session] with store = \"redis\", or set \
                 auth.dpop.replay_store = \"memory\"",
            ));
        }
        Ok(())
    }

    fn provides_identity(&self) -> bool {
        true
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let verifier = container
            .try_get::<Verifier>()
            .ok_or_else(|| Error::Injection("OIDC verifier missing".into()))?;
        let dpop = container
            .try_get::<Dpop>()
            .ok_or_else(|| Error::Injection("DPoP settings missing".into()))?;
        Ok(router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| {
                authenticate_with(verifier.clone(), dpop.clone(), req, next)
            },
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
        let image =
            phurax_devservices::image(config, "keycloak", "quay.io/keycloak/keycloak:26.4")?;
        let spec = phurax_devservices::DevService::new("keycloak", image, 8080)
            .env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
            // `docker inspect` shows it, for the admin console.
            .secret_env("KC_BOOTSTRAP_ADMIN_PASSWORD")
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
pub(crate) mod tests {
    use super::*;
    use crate::ml_dsa::tests::Signer;

    /// The identity provider is often reachable through the egress proxy
    /// only: `.invalid` never resolves, so keys prove the proxy was asked.
    #[tokio::test]
    async fn keys_are_fetched_through_the_egress_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const JWKS: &str = include_str!("../tests/fixtures/test-only-jwks.json");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen_tx, seen) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut read = 0;
                while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                    read += tcp.read(&mut buf[read..]).await.unwrap();
                }
                let head = String::from_utf8_lossy(&buf[..read]).to_string();
                seen_tx
                    .send(head.lines().next().unwrap().to_string())
                    .unwrap();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{JWKS}",
                    JWKS.len()
                );
                tcp.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let oidc = OidcConfig {
            issuer: "http://login.corp.invalid/realms/main".into(),
            audience: None,
            roles_claim: default_roles_claim(),
            tenant_claim: None,
            permissions_claim: None,
            permissions_claim_wildcards: false,
            jwks_url: Some("http://login.corp.invalid/realms/main/certs".into()),
            leeway: 30,
            role_mapping: BTreeMap::new(),
            issuers: BTreeMap::new(),
            shared_subjects: false,
            trust_roles: false,
            id_token_clients: None,
            post_quantum: PostQuantumSignatures::Allow,
        };
        let network = phurax_core::NetworkConfig {
            proxy: Some(format!("http://127.0.0.1:{port}")),
            ..Default::default()
        };
        let direct = Verifier::new_allowing_http(oidc.clone());
        assert!(direct.fetch_keys().await.is_err());

        let proxied = Verifier::with_network(oidc, true, &network).unwrap();
        proxied.fetch_keys().await.map_err(|e| e.0).unwrap();
        assert!(proxied.keys.read().await.is_some());
        assert_eq!(
            seen.try_recv().unwrap(),
            "GET http://login.corp.invalid/realms/main/certs HTTP/1.1"
        );
    }

    /// A local identity provider that answers every request with `head`
    /// and then `body`, sent in 64 KiB pieces (chunked when `head` says so).
    pub(crate) async fn idp_answering(head: String, body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = Arc::new(body);
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let (head, body) = (head.clone(), Arc::clone(&body));
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut read = 0;
                    while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        match tcp.read(&mut buf[read..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read += n,
                        }
                    }
                    let chunked = head.contains("transfer-encoding: chunked");
                    let _ = tcp.write_all(head.as_bytes()).await;
                    for piece in body.chunks(64 << 10) {
                        let sent = if chunked {
                            let mut c = format!("{:x}\r\n", piece.len()).into_bytes();
                            c.extend_from_slice(piece);
                            c.extend_from_slice(b"\r\n");
                            tcp.write_all(&c).await
                        } else {
                            tcp.write_all(piece).await
                        };
                        if sent.is_err() {
                            return;
                        }
                    }
                    if chunked {
                        let _ = tcp.write_all(b"0\r\n\r\n").await;
                    }
                    let _ = tcp.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    /// A valid JSON document `json` padded with whitespace to `len` bytes.
    pub(crate) fn padded(json: &str, len: usize) -> Vec<u8> {
        let mut body = json.as_bytes().to_vec();
        body.resize(len.max(json.len()), b' ');
        body
    }

    fn json_head(len: Option<usize>) -> String {
        match len {
            Some(n) => format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {n}\r\nconnection: close\r\n\r\n"
            ),
            None => "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".into(),
        }
    }

    fn local_oidc(issuer: String, jwks_url: Option<String>) -> OidcConfig {
        OidcConfig {
            issuer,
            audience: None,
            roles_claim: default_roles_claim(),
            tenant_claim: None,
            permissions_claim: None,
            permissions_claim_wildcards: false,
            jwks_url,
            leeway: 30,
            role_mapping: BTreeMap::new(),
            issuers: BTreeMap::new(),
            shared_subjects: false,
            trust_roles: false,
            id_token_clients: None,
            post_quantum: PostQuantumSignatures::Allow,
        }
    }

    /// F-015: a JWKS larger than `MAX_IDP_DOCUMENT` is refused, whether its
    /// size is declared or it is streamed without one; it is not buffered.
    #[tokio::test]
    async fn an_oversized_jwks_is_refused() {
        let ok = padded(r#"{"keys":[]}"#, 1024);
        let big = padded(r#"{"keys":[]}"#, MAX_IDP_DOCUMENT + 1);
        for (len, body, accepted) in [
            (Some(ok.len()), ok.clone(), true),
            (None, ok, true),
            (Some(big.len()), big.clone(), false),
            (None, big, false),
        ] {
            let base = idp_answering(json_head(len), body).await;
            let v = Verifier::new_allowing_http(local_oidc(
                base.clone(),
                Some(format!("{base}/certs")),
            ));
            let result = v.fetch_keys().await;
            assert_eq!(result.is_ok(), accepted, "{len:?}");
            if let Err(e) = result {
                assert!(e.0.contains("larger than"), "{}", e.0);
                assert!(v.keys.read().await.is_none());
            }
        }
    }

    /// F-015: so is a discovery document larger than `MAX_IDP_DOCUMENT`.
    #[tokio::test]
    async fn an_oversized_discovery_document_is_refused() {
        for (extra, accepted) in [(0, true), (MAX_IDP_DOCUMENT, false)] {
            // The document names another issuer: a document that is read
            // ends in the issuer mismatch, an oversized one before it.
            let doc =
                r#"{"issuer":"http://other.invalid","jwks_uri":"http://other.invalid/certs"}"#;
            let body = padded(doc, doc.len() + extra);
            let base = idp_answering(json_head(Some(body.len())), body).await;
            let v = Verifier::new_allowing_http(local_oidc(base, None));
            let err = v.jwks_url().await.unwrap_err().0;
            if accepted {
                assert!(err.contains("names issuer"), "{err}");
            } else {
                assert!(err.contains("larger than"), "{err}");
            }
        }
    }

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
            permissions_claim_wildcards: false,
            jwks_url: None,
            leeway: 0,
            role_mapping: BTreeMap::new(),
            issuers: BTreeMap::new(),
            shared_subjects: false,
            trust_roles: false,
            id_token_clients: None,
            post_quantum: PostQuantumSignatures::Allow,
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

    #[test]
    fn token_permission_wildcards_need_an_opt_in() {
        let verifier = |wildcards: bool| {
            Verifier::new(
                toml::from_str(&format!(
                    "issuer = \"x\"\npermissions_claim = \"scope\"\n\
                     permissions_claim_wildcards = {wildcards}\n"
                ))
                .unwrap(),
            )
        };
        let claims = serde_json::json!({ "sub": "1", "scope": "documents:* reports:read *" });
        // Default: a scope the client asked the IdP for is not a wildcard grant.
        let p = verifier(false).principal(claims.clone());
        assert!(!p.has_permission("documents:delete"));
        assert!(!p.has_permission("admin:all"));
        assert!(p.has_permission("reports:read"));
        assert!(!p.permissions.iter().any(|g| g.ends_with('*')));
        // Opted in by the operator: the old behaviour.
        let p = verifier(true).principal(claims);
        assert!(p.has_permission("documents:delete"));
        assert!(p.has_permission("admin:all"));
    }

    /// F-006: a string in a roles (or groups, or permissions) claim is one
    /// value; only scope-like claims (`scope`, `scp`) are space-separated
    /// lists (RFC 6749 3.3, RFC 9068 2.2.3).
    #[test]
    fn only_scope_claims_are_split_on_spaces() {
        let verifier = |extra: &str| {
            Verifier::new(
                toml::from_str(&format!("issuer = \"x\"\nroles_claim = \"roles\"\n{extra}"))
                    .unwrap(),
            )
        };
        let p = verifier("permissions_claim = \"permissions\"\n").principal(serde_json::json!({
            "sub": "1",
            "roles": "Billing admin",
            "permissions": "reports:read admin:all",
        }));
        assert!(!p.has_role("admin"), "{:?}", p.roles);
        assert!(!p.has_role("Billing"), "{:?}", p.roles);
        assert!(p.has_role("Billing admin"), "{:?}", p.roles);
        assert!(!p.has_permission("admin:all"));
        assert!(!p.has_permission("reports:read"));
        // role_mapping matches the whole value.
        let p =
            verifier("[role_mapping]\n\"admin\" = \"admin\"\n\"Billing admin\" = \"billing\"\n")
                .principal(serde_json::json!({ "sub": "1", "roles": "Billing admin" }));
        assert!(!p.has_role("admin"), "{:?}", p.roles);
        assert!(p.has_role("billing"), "{:?}", p.roles);
        // Scope claims stay lists, also nested and as `scp` (Entra).
        for (claim, claims) in [
            (
                "scope",
                serde_json::json!({ "sub": "1", "scope": "openid reports:read" }),
            ),
            (
                "scp",
                serde_json::json!({ "sub": "1", "scp": "reports:read openid" }),
            ),
            (
                "ext.scope",
                serde_json::json!({ "sub": "1", "ext": { "scope": "reports:read" } }),
            ),
        ] {
            let p = verifier(&format!("permissions_claim = \"{claim}\"\n")).principal(claims);
            assert!(
                p.has_permission("reports:read"),
                "{claim}: {:?}",
                p.permissions
            );
        }
        // Arrays are unchanged.
        let p =
            verifier("").principal(serde_json::json!({ "sub": "1", "roles": ["admin", "user"] }));
        assert!(p.has_role("admin") && p.has_role("user"));
    }

    // ------------------------------------------- enterprise identity providers

    pub(crate) const STAFF: &str = "https://login.corp.example/realms/staff";
    const DIRECTORY: &str = "https://login.directory.example/tenant-1/v2.0";
    const ADMINS: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";

    /// Two providers with different signing keys; the directory names its
    /// groups by id and maps them to roles.
    pub(crate) async fn two_providers() -> Verifier {
        let config: OidcConfig = toml::from_str(&format!(
            r#"
            issuer = "{STAFF}"
            audience = "orders"

            [issuers.directory]
            issuer = "{DIRECTORY}"
            audience = "api://orders"
            roles_claim = "groups"

            [issuers.directory.role_mapping]
            "{ADMINS}" = "admin"
            "11111111-2222-3333-4444-555555555555" = ["reader", "auditor"]
            "#
        ))
        .unwrap();
        let v = Verifier::with_network(config, false, &Default::default()).unwrap();
        for (provider, jwks) in [
            (&v, include_str!("../tests/fixtures/test-only-jwks.json")),
            (
                &v.additional[0],
                include_str!("../tests/fixtures/test-only-jwks-2.json"),
            ),
        ] {
            *provider.jwks_url.write().await = Some("https://unused.invalid/certs".into());
            *provider.keys.write().await = Some(Keys::parse(jwks.as_bytes()).unwrap());
        }
        v
    }

    /// While the IdP cannot be reached, a key of the last good JWKS stays
    /// usable for MAX_STALE after that fetch, no longer; a key that is not
    /// in the last good set (withdrawn by the IdP) is never used.
    #[tokio::test]
    async fn stale_keys_are_bounded_to_the_last_good_set() {
        let Some(old) = Instant::now().checked_sub(JWKS_TTL + Duration::from_secs(60)) else {
            return;
        };
        let Some(too_old) = Instant::now().checked_sub(MAX_STALE + Duration::from_secs(60)) else {
            return;
        };
        assert!(MAX_STALE <= Duration::from_secs(60 * 60));
        let staff = include_str!("../tests/fixtures/test-only-jwks.json");
        let other = include_str!("../tests/fixtures/test-only-jwks-2.json");
        let verifier = |jwks: &'static str, fetched: Instant| async move {
            let v = Verifier::with_network(
                toml::from_str("issuer = \"https://login.unreachable.invalid\"").unwrap(),
                false,
                &Default::default(),
            )
            .unwrap();
            // The JWKS URL does not resolve: every refresh fails.
            *v.jwks_url.write().await = Some("https://jwks.unreachable.invalid/certs".into());
            *v.keys.write().await = Some(Keys {
                fetched,
                ..Keys::parse(jwks.as_bytes()).unwrap()
            });
            v
        };
        const RS256: TokenAlg = TokenAlg::Classical(Algorithm::RS256);
        // Positive: past the TTL, within MAX_STALE, the cached key is used.
        let v = verifier(staff, old).await;
        assert!(v.key_for(Some("test-key"), RS256).await.is_ok());
        // Past MAX_STALE: refused.
        let v = verifier(staff, too_old).await;
        assert!(v.key_for(Some("test-key"), RS256).await.is_err());
        // The last good set no longer has the key (the IdP withdrew it):
        // refused, however recent that fetch.
        let v = verifier(other, old).await;
        assert!(v.key_for(Some("test-key"), RS256).await.is_err());
    }

    const PQ: &str = "https://pq.example.com";

    /// A provider with an ML-DSA key and, still published, an RSA key.
    async fn pq_provider(extra: &str) -> Verifier {
        let config = format!("issuer = \"{PQ}\"\naudience = \"orders\"\n{extra}");
        let config = toml::from_str(&config).unwrap();
        let v = Verifier::with_network(config, false, &Default::default()).unwrap();
        let mut jwks: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/test-only-jwks.json")).unwrap();
        let keys = jwks["keys"].as_array_mut().unwrap();
        keys.push(Signer::new("ML-DSA-65", 1).jwk("pq"));
        keys.push(Signer::new("ML-DSA-87", 1).jwk("pq-87"));
        *v.jwks_url.write().await = Some("https://unused.invalid/certs".into());
        *v.keys.write().await = Some(Keys::parse(jwks.to_string().as_bytes()).unwrap());
        v
    }

    fn pq_claims() -> serde_json::Value {
        let exp = jsonwebtoken::get_current_timestamp() + 300;
        serde_json::json!({ "iss": PQ, "sub": "alice", "aud": "orders", "exp": exp })
    }

    #[tokio::test]
    async fn ml_dsa_tokens_are_accepted() {
        use serde_json::json;
        let v = pq_provider("").await;
        let idp = Signer::new("ML-DSA-65", 1);
        let named = json!({ "kid": "pq", "typ": "at+jwt" });
        let token = idp.token(named, &pq_claims());
        assert_eq!(v.verify(&token).await.unwrap().subject, "alice");
        // Without a kid, the only key of that algorithm.
        let token = idp.token(json!({}), &pq_claims());
        assert!(v.verify(&token).await.is_ok());
        let token = Signer::new("ML-DSA-87", 1).token(json!({ "kid": "pq-87" }), &pq_claims());
        assert!(v.verify(&token).await.is_ok());
        // Next to them, classical tokens still work, and logins read ID tokens.
        assert!(v.verify(&sign(Key::Staff, pq_claims())).await.is_ok());
        let id_token = idp.token(json!({ "kid": "pq" }), &pq_claims());
        assert!(v.verify_id_token(&id_token, "orders").await.is_ok());
        assert!(v.verify_id_token(&id_token, "other").await.is_err());
    }

    #[tokio::test]
    async fn forged_ml_dsa_tokens_are_refused() {
        use base64::Engine;
        use serde_json::json;
        let v = pq_provider("").await;
        let idp = Signer::new("ML-DSA-65", 1);
        let kid = || json!({ "kid": "pq" });
        let good = idp.token(kid(), &pq_claims());
        assert!(v.verify(&good).await.is_ok());

        let encode = |v: serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
        };
        let parts: Vec<&str> = good.split('.').collect();
        let mut admin = pq_claims();
        admin["sub"] = "admin".into();
        let with = |name: &str, value: serde_json::Value| {
            let mut claims = pq_claims();
            claims[name] = value;
            idp.token(kid(), &claims)
        };
        let rs256 = encode(json!({ "alg": "RS256", "kid": "pq" }));
        for (what, token) in [
            (
                "another key",
                Signer::new("ML-DSA-65", 2).token(kid(), &pq_claims()),
            ),
            (
                "altered claims",
                format!("{}.{}.{}", parts[0], encode(admin), parts[2]),
            ),
            ("no signature", format!("{}.{}.", parts[0], parts[1])),
            ("a fourth part", format!("{good}.x")),
            (
                "another algorithm's key",
                Signer::new("ML-DSA-87", 1).token(kid(), &pq_claims()),
            ),
            (
                "the kid of an RSA key",
                idp.token(json!({ "kid": "test-key" }), &pq_claims()),
            ),
            (
                "an ML-DSA key as RSA",
                format!("{rs256}.{}.{}", parts[1], parts[2]),
            ),
            (
                "a critical extension",
                idp.token(json!({ "kid": "pq", "crit": ["x"] }), &pq_claims()),
            ),
            (
                "an ID token type",
                idp.token(json!({ "kid": "pq", "typ": "id+jwt" }), &pq_claims()),
            ),
            ("an ID token", with("nonce", "n".into())),
            ("expired", with("exp", 1.into())),
            ("another audience", with("aud", "billing".into())),
            ("another issuer", with("iss", STAFF.into())),
            ("an issuer list", with("iss", json!([PQ]))),
            ("an empty subject", with("sub", " ".into())),
        ] {
            assert!(v.verify(&token).await.is_err(), "{what} was accepted");
        }
    }

    /// `require` refuses classical signatures although the provider still
    /// publishes the RSA key that made them: no downgrade.
    #[tokio::test]
    async fn requiring_post_quantum_signatures_refuses_classical_ones() {
        let v = pq_provider("post_quantum = \"require\"").await;
        let classical = sign(Key::Staff, pq_claims());
        let err = v.verify(&classical).await.unwrap_err();
        assert!(err.0.contains("post_quantum"), "{}", err.0);
        assert!(v.verify_id_token(&classical, "orders").await.is_err());
        let kid = serde_json::json!({ "kid": "pq" });
        let token = Signer::new("ML-DSA-65", 1).token(kid, &pq_claims());
        assert!(v.verify(&token).await.is_ok());
        assert!(toml::from_str::<OidcConfig>("issuer = \"x\"\npost_quantum = \"on\"").is_err());
    }

    pub(crate) enum Key {
        Staff,
        Directory,
    }

    pub(crate) fn sign(key: Key, claims: serde_json::Value) -> String {
        let (pem, kid): (&[u8], _) = match key {
            Key::Staff => (
                include_bytes!("../tests/fixtures/test-only-private.pem"),
                "test-key",
            ),
            Key::Directory => (
                include_bytes!("../tests/fixtures/test-only-private-2.pem"),
                "test-only-2",
            ),
        };
        let mut header = jsonwebtoken::Header::new(Algorithm::RS256);
        header.kid = Some(kid.into());
        let mut claims = claims;
        claims["exp"] = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300)
            .into();
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem).unwrap();
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    #[tokio::test]
    async fn every_provider_is_verified_by_its_own_rules() {
        let v = two_providers().await;
        let staff = sign(
            Key::Staff,
            serde_json::json!({
                "iss": STAFF, "sub": "alice", "aud": "orders",
                "realm_access": { "roles": ["admin"] }
            }),
        );
        assert!(v.verify(&staff).await.unwrap().has_role("admin"));

        let directory = sign(
            Key::Directory,
            serde_json::json!({
                "iss": DIRECTORY, "sub": "bob", "aud": "api://orders",
                "groups": [ADMINS, "99999999-0000-0000-0000-000000000000", "admin"],
                // Not this provider's roles claim.
                "realm_access": { "roles": ["superuser"] }
            }),
        );
        let bob = v.verify(&directory).await.unwrap();
        // Kept for token exchange, from whichever provider issued it.
        assert_eq!(
            bob.access_token.as_ref().map(|t| t.secret()),
            Some(directory.as_str())
        );
        // Only mapped values grant roles: neither the unknown group nor a
        // group that happens to be called like a role.
        assert_eq!(
            bob.roles.iter().map(String::as_str).collect::<Vec<_>>(),
            ["admin"]
        );
    }

    #[tokio::test]
    async fn the_same_sub_at_two_providers_is_two_users() {
        let v = two_providers().await;
        let staff = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders" }),
        );
        let directory = sign(
            Key::Directory,
            serde_json::json!({ "iss": DIRECTORY, "sub": "alice", "aud": "api://orders" }),
        );
        let a = v.verify(&staff).await.unwrap();
        let b = v.verify(&directory).await.unwrap();
        // The primary provider keeps its subjects.
        assert_eq!(a.subject, "alice");
        assert_eq!(b.subject, "oidc:directory:alice");
        assert_ne!(a.subject, b.subject);
        assert_eq!(b.claims["iss"], DIRECTORY);
        assert_eq!(b.claims["sub"], "alice");
    }

    #[tokio::test]
    async fn tenants_are_kept_apart_unless_subjects_are_shared() {
        let config = |shared: bool| -> OidcConfig {
            toml::from_str(&format!(
                "issuer = \"{STAFF}\"\ntenant_claim = \"org\"\n\
                 [issuers.directory]\nissuer = \"{DIRECTORY}\"\ntenant_claim = \"org\"\n\
                 shared_subjects = {shared}\n"
            ))
            .unwrap()
        };
        let claims = serde_json::json!({ "sub": "alice", "org": "acme" });
        let v = Verifier::with_network(config(false), false, &Default::default()).unwrap();
        let staff = v.principal(claims.clone());
        let directory = v.additional[0].principal(claims.clone());
        assert_eq!(staff.tenant.as_deref(), Some("acme"));
        assert_eq!(directory.tenant.as_deref(), Some("oidc:directory:acme"));
        assert_eq!(directory.subject, "oidc:directory:alice");
        // Opted out by the operator: the providers share their users.
        let v = Verifier::with_network(config(true), false, &Default::default()).unwrap();
        let directory = v.additional[0].principal(claims);
        assert_eq!(directory.subject, "alice");
        assert_eq!(directory.tenant.as_deref(), Some("acme"));
    }

    /// An empty tenant claim is no tenant, also at a namespaced provider:
    /// it never becomes the shared pseudo-tenant `oidc:<name>:`.
    #[tokio::test]
    async fn an_empty_tenant_claim_is_no_tenant() {
        let config: OidcConfig = toml::from_str(&format!(
            "issuer = \"{STAFF}\"\ntenant_claim = \"org\"\n\
             [issuers.directory]\nissuer = \"{DIRECTORY}\"\ntenant_claim = \"org\"\n"
        ))
        .unwrap();
        let v = Verifier::with_network(config, false, &Default::default()).unwrap();
        for empty in ["", " ", "\t"] {
            let claims = serde_json::json!({ "sub": "alice", "org": empty });
            for p in [
                v.principal(claims.clone()),
                v.additional[0].principal(claims),
            ] {
                assert_eq!(p.tenant, None, "tenant claim {empty:?}");
                assert!(phurax_core::security::Tenant::from_principal(&p).is_err());
            }
        }
        // A real tenant still counts.
        let claims = serde_json::json!({ "sub": "alice", "org": "acme" });
        assert_eq!(
            v.additional[0].principal(claims).tenant.as_deref(),
            Some("oidc:directory:acme")
        );
    }

    /// An empty `sub` is refused at a namespaced provider too: it would
    /// otherwise be the subject `oidc:<name>:` shared by every such token.
    #[tokio::test]
    async fn an_empty_sub_is_refused_at_every_provider() {
        let v = two_providers().await;
        for sub in ["", " "] {
            let token = sign(
                Key::Directory,
                serde_json::json!({ "iss": DIRECTORY, "sub": sub, "aud": "api://orders" }),
            );
            assert!(v.verify(&token).await.is_err(), "accepted sub {sub:?}");
            let token = sign(
                Key::Staff,
                serde_json::json!({ "iss": STAFF, "sub": sub, "aud": "orders" }),
            );
            assert!(v.verify(&token).await.is_err(), "accepted sub {sub:?}");
        }
    }

    #[tokio::test]
    async fn a_provider_cannot_speak_for_another() {
        let v = two_providers().await;
        let admin = |iss: &str, aud: &str| {
            serde_json::json!({
                "iss": iss, "sub": "mallory", "aud": aud,
                "groups": [ADMINS], "realm_access": { "roles": ["admin"] }
            })
        };
        for (what, token) in [
            (
                "directory key, staff issuer",
                sign(Key::Directory, admin(STAFF, "orders")),
            ),
            (
                "staff key, directory issuer",
                sign(Key::Staff, admin(DIRECTORY, "api://orders")),
            ),
            (
                "directory token for the staff audience",
                sign(Key::Directory, admin(DIRECTORY, "orders")),
            ),
            (
                "unknown issuer",
                sign(Key::Staff, admin("https://evil.example", "orders")),
            ),
            (
                "issuer that only starts like a known one",
                sign(Key::Staff, admin(&format!("{STAFF}/"), "orders")),
            ),
            (
                "issuer as a list",
                sign(
                    Key::Staff,
                    serde_json::json!({
                        "iss": [STAFF, DIRECTORY], "sub": "mallory", "aud": "orders"
                    }),
                ),
            ),
        ] {
            assert!(v.verify(&token).await.is_err(), "accepted: {what}");
        }
        assert!(v.verify("not-a-token").await.is_err());
    }

    /// A further provider's admin cannot hand out this application's roles
    /// or permissions unless they are mapped or explicitly trusted.
    #[tokio::test]
    async fn further_providers_grant_no_roles_by_default() {
        let config = |extra: &str| -> OidcConfig {
            toml::from_str(&format!(
                "issuer = \"{STAFF}\"\n[issuers.partners]\nissuer = \"{DIRECTORY}\"\n{extra}"
            ))
            .unwrap()
        };
        let claims = serde_json::json!({
            "sub": "mallory", "realm_access": { "roles": ["admin"] }, "scope": "orders:delete"
        });
        let v = Verifier::with_network(config(""), false, &Default::default()).unwrap();
        let p = v.additional[0].principal(claims.clone());
        assert!(!p.has_role("admin"));
        assert!(p.roles.is_empty());
        // The primary provider keeps its roles.
        assert!(v.principal(claims.clone()).has_role("admin"));
        // Mapped values still count.
        let v = Verifier::with_network(
            config("[issuers.partners.role_mapping]\npartner-admin = \"partner\""),
            false,
            &Default::default(),
        )
        .unwrap();
        let mapped = serde_json::json!({ "sub": "x", "realm_access": { "roles": ["admin", "partner-admin"] } });
        let p = v.additional[0].principal(mapped);
        assert_eq!(
            p.roles.iter().map(String::as_str).collect::<Vec<_>>(),
            ["partner"]
        );
        // Permissions from a further provider need the opt-in.
        let err = Verifier::with_network(
            config("permissions_claim = \"scope\""),
            false,
            &Default::default(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("trust_roles"), "{err}");
        // Trusted by the operator: taken as they are.
        let v = Verifier::with_network(
            config("trust_roles = true\npermissions_claim = \"scope\""),
            false,
            &Default::default(),
        )
        .unwrap();
        let p = v.additional[0].principal(claims);
        assert!(p.has_role("admin"));
        assert!(p.has_permission("orders:delete"));
        // Not a key of the primary provider.
        let primary: OidcConfig =
            toml::from_str("issuer = \"https://a.example\"\ntrust_roles = true").unwrap();
        assert!(Verifier::with_network(primary, false, &Default::default()).is_err());
    }

    /// The primary provider's subjects are not namespaced: one that looks
    /// like another authenticator's principal is refused.
    #[tokio::test]
    async fn primary_subjects_cannot_name_other_authenticators() {
        let v = two_providers().await;
        for (sub, tenant) in [
            ("oidc:directory:alice", None),
            ("mtls:billing", None),
            ("api-key:billing", None),
            ("alice", Some("oidc:directory:acme")),
            // Case-insensitively: subjects may be compared that way.
            ("MTLS:billing", None),
            ("Api-Key:billing", None),
            ("alice", Some("OIDC:directory:acme")),
        ] {
            let mut claims = serde_json::json!({ "iss": STAFF, "sub": sub, "aud": "orders" });
            if let Some(t) = tenant {
                claims["tenant"] = t.into();
            }
            let token = sign(Key::Staff, claims);
            // The tenant claim is only read with tenant_claim: check both ways.
            let mut with_tenant = two_providers().await;
            with_tenant.config.tenant_claim = Some("tenant".into());
            let refused = v.verify(&token).await.is_err() || tenant.is_some();
            assert!(refused, "accepted sub {sub}");
            assert!(
                with_tenant.verify(&token).await.is_err(),
                "accepted {sub} / {tenant:?}"
            );
        }
        // A namespaced provider may use any sub: it gets its own prefix.
        let token = sign(
            Key::Directory,
            serde_json::json!({ "iss": DIRECTORY, "sub": "mtls:billing", "aud": "api://orders" }),
        );
        assert_eq!(
            v.verify(&token).await.unwrap().subject,
            "oidc:directory:mtls:billing"
        );
        let ok = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders" }),
        );
        assert!(v.verify(&ok).await.is_ok());
    }

    /// ID tokens are refused as access tokens also from providers that do
    /// not type their tokens.
    #[tokio::test]
    async fn id_tokens_are_not_access_tokens() {
        let v = two_providers().await;
        for claim in ["nonce", "at_hash", "c_hash", "s_hash"] {
            let token = sign(
                Key::Staff,
                serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders", claim: "x" }),
            );
            assert!(
                v.verify(&token).await.is_err(),
                "accepted a token with {claim}"
            );
        }
        // Keycloak's access tokens may carry a nonce: their typ claim decides.
        let keycloak = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders", "typ": "Bearer", "nonce": "n" }),
        );
        assert!(v.verify(&keycloak).await.is_ok());
        // So does an RFC 9068 header type.
        let mut header = jsonwebtoken::Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        header.typ = Some("at+jwt".into());
        let claims = serde_json::json!({
            "iss": STAFF, "sub": "alice", "aud": "orders", "nonce": "n",
            "exp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 300
        });
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(include_bytes!(
            "../tests/fixtures/test-only-private.pem"
        ))
        .unwrap();
        let typed = jsonwebtoken::encode(&header, &claims, &key).unwrap();
        assert!(v.verify(&typed).await.is_ok());
    }

    /// `id_token_clients` can be set without `[auth.session]`; unset, it is
    /// the session's login client, or none without sessions.
    #[test]
    fn id_token_clients_default_and_explicit() {
        let clients = |toml: &str| {
            let config = Config::from_toml_str(toml, phurax_core::Profile::Prod).unwrap();
            let oidc: OidcConfig = config.get_section("auth.oidc").unwrap();
            id_token_clients(&oidc, &config).unwrap()
        };
        let base = "[auth.oidc]\nissuer = \"https://idp.example\"\naudience = \"orders\"\n";
        assert!(clients(base).is_empty());
        assert_eq!(
            clients(&format!("{base}id_token_clients = [\"orders\", \"spa\"]\n")),
            ["orders", "spa"]
        );
        let session = "[auth.session]\nenabled = true\nclient_id = \"web\"\n";
        assert_eq!(clients(&format!("{base}{session}")), ["web"]);
        assert!(clients(&format!("{base}id_token_clients = []\n{session}")).is_empty());
        let off = "[auth.session]\nenabled = false\nclient_id = \"web\"\n";
        assert!(clients(&format!("{base}{off}")).is_empty());
    }

    /// Providers whose ID-token check is off only because nothing was
    /// configured are found; an explicit list (also `[]`) or the session's
    /// own client clears it.
    #[test]
    fn an_unset_id_token_check_is_named() {
        let unset = |toml: &str| {
            let config = Config::from_toml_str(toml, phurax_core::Profile::Prod).unwrap();
            let oidc: OidcConfig = config.get_section("auth.oidc").unwrap();
            id_token_check_unset(&oidc, &config).unwrap()
        };
        let base = "[auth.oidc]\nissuer = \"https://idp.example\"\naudience = \"orders\"\n";
        assert_eq!(unset(base), ["auth.oidc.id_token_clients"]);
        assert!(unset(&format!("{base}id_token_clients = []\n")).is_empty());
        assert!(unset(&format!("{base}id_token_clients = [\"spa\"]\n")).is_empty());
        let session = "[auth.session]\nenabled = true\nclient_id = \"web\"\n";
        assert!(unset(&format!("{base}{session}")).is_empty());
        let partner =
            "[auth.oidc.issuers.partner]\nissuer = \"https://p.example\"\naudience = \"orders\"\n";
        assert_eq!(
            unset(&format!("{base}id_token_clients = []\n{partner}")),
            ["auth.oidc.issuers.partner.id_token_clients"]
        );
    }

    /// Outside dev/test the extension refuses to start while a provider's
    /// ID-token check is off only because `id_token_clients` is unset;
    /// an explicit list, also `[]`, or the session's login client starts.
    /// dev/test keep starting (with a warning).
    #[tokio::test]
    async fn an_unset_id_token_check_refuses_to_start_outside_dev() {
        let register = |toml: String, profile: phurax_core::Profile| async move {
            let config = Config::from_toml_str(&toml, profile).unwrap();
            let container = Arc::new(Container::new(config));
            OidcExtension.register(&container).await
        };
        let base = "[auth.oidc]\nissuer = \"https://idp.example\"\naudience = \"orders\"\n";
        let prod = phurax_core::Profile::Prod;
        let err = register(base.into(), prod).await.unwrap_err().to_string();
        assert!(err.contains("`auth.oidc.id_token_clients`"), "{err}");
        assert!(err.contains("[]"), "{err}");
        assert!(
            register(format!("{base}id_token_clients = []\n"), prod)
                .await
                .is_ok()
        );
        assert!(
            register(format!("{base}id_token_clients = [\"spa\"]\n"), prod)
                .await
                .is_ok()
        );
        let session = "[auth.session]\nenabled = true\nclient_id = \"web\"\n";
        assert!(register(format!("{base}{session}"), prod).await.is_ok());
        // A further provider never inherits the session's client.
        let partner =
            "[auth.oidc.issuers.partner]\nissuer = \"https://p.example\"\naudience = \"orders\"\n";
        let err = register(format!("{base}{session}{partner}"), prod)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("`auth.oidc.issuers.partner.id_token_clients`"),
            "{err}"
        );
        assert!(
            register(
                format!("{base}{session}{partner}id_token_clients = []\n"),
                prod
            )
            .await
            .is_ok()
        );
        // dev/test stay convenient.
        let test = phurax_core::Profile::Test;
        assert!(register(base.into(), test).await.is_ok());
    }

    /// An ID token without `nonce` for a client that receives ID tokens is
    /// not an access token, even when that client id is the API audience.
    #[tokio::test]
    async fn untyped_id_tokens_of_login_clients_are_refused() {
        let mut v = two_providers().await;
        let id_token = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders", "auth_time": 1 }),
        );
        // Without a login client configured, the token cannot be told apart.
        assert!(v.verify(&id_token).await.is_ok());
        v.config.id_token_clients = Some(vec!["orders".into()]);
        let err = v.verify(&id_token).await.unwrap_err();
        assert!(err.0.contains("ID token"), "{}", err.0);
        // Also with `aud` as an array.
        let listed = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": ["orders", "x"] }),
        );
        assert!(v.verify(&listed).await.is_err());
        // Access tokens of common providers carry a claim that says so.
        for (claim, value) in [
            ("scope", serde_json::json!("openid orders")),
            ("scp", serde_json::json!("orders.read")),
            ("client_id", serde_json::json!("web")),
            ("cid", serde_json::json!("0oa1")),
            ("azpacr", serde_json::json!("1")),
            ("appidacr", serde_json::json!("1")),
            ("token_use", serde_json::json!("access")),
        ] {
            let token = sign(
                Key::Staff,
                serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders", claim: value }),
            );
            assert!(
                v.verify(&token).await.is_ok(),
                "refused a token with {claim}"
            );
        }
        // Keycloak's typed tokens are judged by their type.
        let keycloak = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders", "typ": "Bearer" }),
        );
        assert!(v.verify(&keycloak).await.is_ok());
        // Cognito ID tokens are refused whatever the configuration.
        v.config.id_token_clients = Some(vec![]);
        assert!(v.verify(&id_token).await.is_ok());
        let cognito_id = sign(
            Key::Staff,
            serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders", "token_use": "id" }),
        );
        assert!(v.verify(&cognito_id).await.is_err());
    }

    /// A token bound to a client certificate (RFC 8705) needs that
    /// certificate on the connection.
    #[tokio::test]
    async fn certificate_bound_tokens_need_their_certificate() {
        let v = Arc::new(two_providers().await);
        let app = Router::new()
            .route(
                "/",
                phurax_http::routing::get(|p: phurax_http::Extension<Principal>| async move {
                    p.0.subject
                }),
            )
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| authenticate(v.clone(), req, next),
            ));
        let bound = sign(
            Key::Staff,
            serde_json::json!({
                "iss": STAFF, "sub": "alice", "aud": "orders",
                "cnf": { "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" }
            }),
        );
        let call = |cert: Option<&str>| {
            let mut req = phurax_http::http::Request::get("/")
                .header("authorization", format!("Bearer {bound}"))
                .body(phurax_http::body::Body::empty())
                .unwrap();
            if let Some(c) = cert {
                req.extensions_mut()
                    .insert(phurax_core::ClientCertThumbprint(c.into()));
            }
            app.clone().oneshot(req)
        };
        assert_eq!(call(None).await.unwrap().status(), 401);
        assert_eq!(
            call(Some("another-certificate-thumbprint-000000000000"))
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            call(Some("bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"))
                .await
                .unwrap()
                .status(),
            200
        );
    }

    /// A key binding (`cnf`) the middleware does not understand is refused,
    /// not ignored: the token is not used as a plain bearer token.
    #[tokio::test]
    async fn unknown_key_bindings_are_refused() {
        let v = Arc::new(two_providers().await);
        let dpop = Arc::new(
            Dpop::new(
                DpopConfig {
                    public_url: Some("https://api.example.com".into()),
                    ..DpopConfig::default()
                },
                false,
            )
            .unwrap(),
        );
        let app = Router::new()
            .route(
                "/",
                phurax_http::routing::get(|p: phurax_http::Extension<Principal>| async move {
                    p.0.subject
                }),
            )
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    authenticate_with(v.clone(), dpop.clone(), req, next)
                },
            ));
        let token = |cnf: Option<serde_json::Value>| {
            let mut claims = serde_json::json!({ "iss": STAFF, "sub": "alice", "aud": "orders" });
            if let Some(cnf) = cnf {
                claims["cnf"] = cnf;
            }
            sign(Key::Staff, claims)
        };
        let call = |scheme: &str, token: &str, proof: Option<String>| {
            let mut req = phurax_http::http::Request::get("/")
                .header("host", "api.example.com")
                .header("authorization", format!("{scheme} {token}"));
            if let Some(proof) = proof {
                req = req.header("dpop", proof);
            }
            app.clone()
                .oneshot(req.body(phurax_http::body::Body::empty()).unwrap())
        };
        let key = dpop::tests::ClientKey::new();
        for (what, cnf) in [
            ("jkt number", serde_json::json!({ "jkt": 12345 })),
            ("jkt array", serde_json::json!({ "jkt": [key.jkt()] })),
            (
                "jwk",
                serde_json::json!({ "jwk": { "kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB" } }),
            ),
            ("kid", serde_json::json!({ "kid": "TEST-key" })),
            (
                "jku",
                serde_json::json!({ "jku": "https://keys.invalid/k" }),
            ),
            (
                "jkt and kid",
                serde_json::json!({ "jkt": key.jkt(), "kid": "TEST-key" }),
            ),
            ("not an object", serde_json::json!("TEST-cnf")),
        ] {
            let t = token(Some(cnf));
            let status = call("Bearer", &t, None).await.unwrap().status();
            assert_eq!(status, 401, "{what} as a bearer token");
            let proof = key.proof("GET", "https://api.example.com/", &t);
            let status = call("DPoP", &t, Some(proof)).await.unwrap().status();
            assert_eq!(status, 401, "{what} with a DPoP proof");
        }
        // Understood bindings still work: jkt with its proof, and no cnf.
        let bound = token(Some(serde_json::json!({ "jkt": key.jkt() })));
        assert_eq!(call("Bearer", &bound, None).await.unwrap().status(), 401);
        let proof = key.proof("GET", "https://api.example.com/", &bound);
        assert_eq!(
            call("DPoP", &bound, Some(proof)).await.unwrap().status(),
            200
        );
        let plain = token(None);
        assert_eq!(call("Bearer", &plain, None).await.unwrap().status(), 200);
    }

    #[test]
    fn provider_mistakes_stop_the_start() {
        let check = |toml: &str| {
            let config: OidcConfig = toml::from_str(toml).unwrap();
            Verifier::with_network(config, false, &Default::default())
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        let twice =
            check("issuer = \"https://a.example\"\n[issuers.b]\nissuer = \"https://a.example/\"");
        assert!(twice.contains("configured twice"), "{twice}");
        let empty = check("issuer = \"https://a.example\"\n[role_mapping]\ngroup = \"\"");
        assert!(empty.contains("maps to an empty role name"), "{empty}");
        let nested = check(
            "issuer = \"https://a.example\"\n[issuers.b]\nissuer = \"https://b.example\"\n\
             [issuers.b.issuers.c]\nissuer = \"https://c.example\"",
        );
        assert!(nested.contains("is not supported"), "{nested}");
        let primary = check("issuer = \"https://a.example\"\nshared_subjects = true");
        assert!(primary.contains("only applies"), "{primary}");
        let name = check(
            "issuer = \"https://a.example\"\n[issuers.\"b:c\"]\nissuer = \"https://b.example\"",
        );
        assert!(name.contains("use only letters"), "{name}");
    }
}

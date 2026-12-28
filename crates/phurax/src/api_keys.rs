//! API keys for machine clients (feature `security`; issuing and revoking
//! at runtime needs a database feature).
//!
//! A client sends `X-API-Key: phx_<id>_<secret>`. The request then runs as
//! the key's principal: its subject, roles, permissions and tenant, so the
//! endpoints' access rules (`#[permissions_allowed("orders:read")]` …) apply
//! as for tokens.
//!
//! ```toml
//! [auth.api_keys]
//! enabled = true
//! cache_secs = 30                 # how long a verified key is trusted without a lookup
//!
//! # Keys without a database: `cargo-phurax api-key billing` prints the key
//! # (give it to the client) and this entry (it holds only a hash).
//! [auth.api_keys.keys.billing]
//! id = "3f9c0a7d5e2b4c18"
//! hash = "sha256:…"
//! permissions = ["invoices:write"]
//! ```
//!
//! With a database, [`ApiKeys::issue`] creates keys at runtime (table
//! `phurax_api_keys`), [`ApiKeys::revoke`] withdraws them and
//! [`ApiKeys::list`] shows them without secrets.
//!
//! - Only a SHA-256 hash of the secret is stored; the key is shown once.
//!   Secrets carry 256 random bits, so a fast hash is enough: there is
//!   nothing to guess.
//! - Hashes are compared in constant time; unknown, expired and revoked keys
//!   all get the same `401`, and failures are audited (`phurax::audit`)
//!   with the key id, never the secret.
//! - **Rotation without downtime:** a client may hold several valid keys.
//!   Issue a new one, deploy it, revoke the old one.
//! - A revoked key stops working on every instance within `cache_secs`.
//! - Lookups are cached for `cache_secs`, found keys and unknown ids apart:
//!   a flood of unknown ids never evicts a verified key. Each new unknown
//!   id still costs one database lookup; bound such floods with
//!   `[http.rate_limit]`.
//! - Keys are not accepted in URLs, only in the header.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use phurax_core::db::{ApiKeyRecord, ApiKeyStore};

use async_trait::async_trait;
use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Component, Container, Error, Extension, Principal, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderValue, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Prefix of every key.
pub const KEY_PREFIX: &str = "phx_";

/// Most key ids kept in the lookup cache.
const MAX_CACHED: usize = 10_000;
/// How long a WebSocket or WebTransport session opened with an API key may
/// stay open (the principal's `revalidate_at`), so a revoked key does not
/// keep one.
const CONNECTION_SECS: i64 = 15 * 60;

/// `[auth.api_keys]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ApiKeyConfig {
    enabled: bool,
    header: String,
    cache_secs: u64,
    keys: BTreeMap<String, ConfigKey>,
}

impl Default for ApiKeyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            header: "x-api-key".into(),
            cache_secs: 30,
            keys: BTreeMap::new(),
        }
    }
}

/// A key declared in the configuration (`[auth.api_keys.keys.<name>]`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigKey {
    id: String,
    hash: String,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    tenant: Option<String>,
    /// Unix seconds.
    #[serde(default)]
    expires_at: Option<i64>,
}

/// A key as stored (the secret only as a hash).
#[derive(Clone, Debug)]
struct StoredKey {
    id: String,
    name: String,
    hash: String,
    subject: String,
    roles: Vec<String>,
    permissions: Vec<String>,
    tenant: Option<String>,
    expires_at: Option<i64>,
    revoked: bool,
}

/// What to issue with [`ApiKeys::issue`].
#[derive(Clone, Debug, Default)]
pub struct NewApiKey {
    /// A label, e.g. the client's name (`billing-service`).
    pub name: String,
    /// The principal's subject; default `api-key:<name>#<id>`, unique per
    /// key (names are labels and may repeat). Set it to keep one identity
    /// across rotated keys of the same client.
    pub subject: Option<String>,
    /// Roles of the principal.
    pub roles: Vec<String>,
    /// Permissions of the principal (`orders:read`).
    pub permissions: Vec<String>,
    /// Tenant of the principal.
    pub tenant: Option<String>,
    /// Lifetime; `None` = until revoked.
    pub expires_in: Option<Duration>,
}

/// A freshly issued key: hand [`key`](Self::key) to the client, it is not
/// shown again.
#[derive(Clone, Serialize)]
pub struct IssuedApiKey {
    /// The public id (for listing and revoking).
    pub id: String,
    /// The complete key: `phx_<id>_<secret>`.
    pub key: String,
}

impl std::fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedApiKey")
            .field("id", &self.id)
            .field("key", &"phx_***")
            .finish()
    }
}

/// A key without its secret (see [`ApiKeys::list`]).
#[derive(Clone, Debug, Serialize)]
pub struct ApiKeyInfo {
    /// Public id.
    pub id: String,
    /// Label.
    pub name: String,
    /// The principal's subject.
    pub subject: String,
    /// Roles.
    pub roles: Vec<String>,
    /// Permissions.
    pub permissions: Vec<String>,
    /// Tenant.
    pub tenant: Option<String>,
    /// Unix seconds, if it expires.
    pub expires_at: Option<i64>,
    /// Withdrawn with [`ApiKeys::revoke`].
    pub revoked: bool,
    /// `config` or `database`.
    pub source: &'static str,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn hash(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    format!(
        "sha256:{}",
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_hex(uuids: usize) -> String {
    (0..uuids)
        .map(|_| uuid::Uuid::new_v4().simple().to_string())
        .collect()
}

/// Creates a key: `(id, key, hash)`. The secret has 244 random bits.
pub fn generate() -> (String, String, String) {
    let id = random_hex(1)[..16].to_string();
    let secret = random_hex(2);
    let key = format!("{KEY_PREFIX}{id}_{secret}");
    (id, key, hash(&secret))
}

/// Splits `phx_<id>_<secret>`; `None` if it does not have that form.
fn parse(key: &str) -> Option<(&str, &str)> {
    let rest = key.strip_prefix(KEY_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    let hex = |s: &str, len: std::ops::RangeInclusive<usize>| {
        len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
    };
    (hex(id, 16..=16) && hex(secret, 32..=128)).then_some((id, secret))
}

/// Issues, revokes and verifies API keys. Inject it with
/// `#[inject] api_keys: ApiKeys`.
#[derive(Clone)]
pub struct ApiKeys {
    inner: Arc<Inner>,
}

struct Inner {
    configured: HashMap<String, StoredKey>,
    store: Option<Arc<dyn ApiKeyStore>>,
    cache_ttl: Duration,
    cache: Mutex<Cache>,
    touched: Mutex<HashMap<String, Instant>>,
}

/// Looked-up keys, and ids the lookup did not find, apart: unknown ids
/// (anyone can send any number of them) fill and flush only their own
/// map, never the keys that exist.
#[derive(Default)]
struct Cache {
    found: HashMap<String, (Instant, StoredKey)>,
    misses: HashMap<String, Instant>,
}

impl Cache {
    /// The cached lookup of `id` if younger than `ttl`.
    fn get(&self, id: &str, ttl: Duration) -> Option<Option<StoredKey>> {
        if let Some((at, k)) = self.found.get(id) {
            return (at.elapsed() < ttl).then(|| Some(k.clone()));
        }
        self.misses
            .get(id)
            .filter(|at| at.elapsed() < ttl)
            .map(|_| None)
    }

    fn remove(&mut self, id: &str) {
        self.found.remove(id);
        self.misses.remove(id);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.found.len() + self.misses.len()
    }
}

/// Makes room for `id` in `map`: a full map drops its expired entries and,
/// if that frees too little, everything (at most one scan per `MAX_CACHED
/// / 2` new ids, so new ids cannot make every insert a full scan).
fn make_room<V>(map: &mut HashMap<String, V>, id: &str, ttl: Duration, at: impl Fn(&V) -> Instant) {
    if map.len() >= MAX_CACHED && !map.contains_key(id) {
        map.retain(|_, v| at(v).elapsed() < ttl);
        if map.len() >= MAX_CACHED / 2 {
            map.clear();
        }
    }
}

impl From<ApiKeyRecord> for StoredKey {
    fn from(r: ApiKeyRecord) -> Self {
        StoredKey {
            id: r.id,
            name: r.name,
            hash: r.secret_hash,
            subject: r.subject,
            roles: r.roles,
            permissions: r.permissions,
            tenant: r.tenant,
            expires_at: r.expires_at,
            revoked: r.revoked,
        }
    }
}

impl ApiKeys {
    fn database(&self) -> Result<&Arc<dyn ApiKeyStore>> {
        self.inner.store.as_ref().ok_or_else(|| {
            Error::config(
                "issuing and revoking API keys at runtime needs a database (a database feature \
                 such as `postgres`); declare keys under [auth.api_keys.keys.<name>] instead",
            )
        })
    }

    /// Issues a key (stored as a hash in `phurax_api_keys`).
    pub async fn issue(&self, new: NewApiKey) -> Result<IssuedApiKey> {
        let store = self.database()?;
        if new.name.trim().is_empty() || new.name.len() > 200 {
            return Err(Error::bad_request(
                "an API key needs a name (at most 200 characters)",
            ));
        }
        let (id, key, hash) = generate();
        let subject = new
            .subject
            .unwrap_or_else(|| format!("api-key:{}#{id}", new.name));
        let record = ApiKeyRecord {
            id: id.clone(),
            name: new.name.clone(),
            secret_hash: hash,
            subject,
            roles: new.roles,
            permissions: new.permissions,
            tenant: new.tenant,
            expires_at: None,
            revoked: false,
        };
        store
            .insert_api_key(&record, new.expires_in.map(|d| d.as_secs() as i64))
            .await?;
        tracing::info!(target: "phurax::audit", action = "api_key.issued", key_id = %id, name = %phurax_core::log::text(&new.name), "API key issued");
        Ok(IssuedApiKey { id, key })
    }

    /// Withdraws a key: it stops working on every instance within
    /// `cache_secs`. `false` if there is no such key in the database.
    pub async fn revoke(&self, id: &str) -> Result<bool> {
        // Ids are lower-case hex; `verify` looks them up in that form.
        let id = id.to_ascii_lowercase();
        let id = id.as_str();
        let done = self.database()?.revoke_api_key(id).await?;
        self.lock_cache().remove(id);
        if done {
            tracing::info!(target: "phurax::audit", action = "api_key.revoked", key_id = %id, "API key revoked");
        }
        Ok(done)
    }

    /// All keys, without secrets or hashes.
    pub async fn list(&self) -> Result<Vec<ApiKeyInfo>> {
        let info = |k: &StoredKey, source| ApiKeyInfo {
            id: k.id.clone(),
            name: k.name.clone(),
            subject: k.subject.clone(),
            roles: k.roles.clone(),
            permissions: k.permissions.clone(),
            tenant: k.tenant.clone(),
            expires_at: k.expires_at,
            revoked: k.revoked,
            source,
        };
        let mut out: Vec<ApiKeyInfo> = self
            .inner
            .configured
            .values()
            .map(|k| info(k, "config"))
            .collect();
        if let Some(store) = &self.inner.store {
            out.extend(
                store
                    .list_api_keys()
                    .await?
                    .into_iter()
                    .map(|r| info(&StoredKey::from(r), "database")),
            );
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.inner.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn lookup(&self, id: &str) -> Result<Option<StoredKey>> {
        if let Some(k) = self.inner.configured.get(id) {
            return Ok(Some(k.clone()));
        }
        if let Some(k) = self.lock_cache().get(id, self.inner.cache_ttl) {
            return Ok(k);
        }
        self.lookup_fresh(id).await
    }

    /// [`lookup`](Self::lookup) without the cache (the result is cached).
    async fn lookup_fresh(&self, id: &str) -> Result<Option<StoredKey>> {
        if let Some(k) = self.inner.configured.get(id) {
            return Ok(Some(k.clone()));
        }
        let found = match &self.inner.store {
            Some(store) => store.get_api_key(id).await?.map(StoredKey::from),
            None => None,
        };
        self.remember(id, found.clone());
        Ok(found)
    }

    /// Caches a lookup: a found key with the keys, an unknown id with the
    /// misses (see [`make_room`]); a flood of unknown ids never evicts a
    /// verified key.
    fn remember(&self, id: &str, found: Option<StoredKey>) {
        let ttl = self.inner.cache_ttl;
        let mut cache = self.lock_cache();
        cache.remove(id);
        match found {
            Some(k) => {
                make_room(&mut cache.found, id, ttl, |(at, _)| *at);
                cache.found.insert(id.to_string(), (Instant::now(), k));
            }
            None => {
                make_room(&mut cache.misses, id, ttl, |at| *at);
                cache.misses.insert(id.to_string(), Instant::now());
            }
        }
    }

    /// The principal of a key, `None` if it is unknown, expired, revoked or
    /// malformed.
    pub async fn verify(&self, key: &str) -> Result<Option<Principal>> {
        let Some((id, secret)) = parse(key) else {
            return Ok(None);
        };
        // One form per id: `ABC…` and `abc…` are the same key, cached and
        // revoked once.
        let id = id.to_ascii_lowercase();
        let Some(stored) = self.lookup(&id).await? else {
            return Ok(None);
        };
        if !constant_time_eq(hash(secret).as_bytes(), stored.hash.as_bytes())
            || stored.revoked
            || stored.expires_at.is_some_and(|t| t <= now())
        {
            return Ok(None);
        }
        self.touch(&stored.id);
        let mut p = Principal::new(stored.subject.clone(), stored.roles.clone());
        p.name = Some(stored.name.clone());
        p.permissions = stored.permissions.iter().cloned().collect();
        p.tenant = stored.tenant.clone();
        // `revalidate_at` bounds long-lived connections (WebSockets,
        // WebTransport): they close then, so a revoked key does not keep one
        // open; the client reconnects with the key if it is still valid.
        // `exp` is the key's own expiry (if it has one): a paused agent run
        // waiting for approval is bounded by it, not by the connection limit.
        let mut claims = serde_json::json!({
            "auth": "api_key",
            "api_key_id": stored.id,
            "revalidate_at": now().saturating_add(CONNECTION_SECS),
        });
        if let Some(exp) = stored.expires_at {
            claims["exp"] = serde_json::json!(exp);
        }
        p.claims = claims;
        Ok(Some(p))
    }

    /// Whether the key a principal of [`verify`](Self::verify) was made
    /// from still holds: known, not revoked, not expired, the same subject.
    /// `None` for other principals. Asks the store, not the lookup cache,
    /// so a key revoked on another instance is seen at once.
    pub async fn principal_still_valid(&self, principal: &Principal) -> Result<Option<bool>> {
        if principal.claims["auth"].as_str() != Some("api_key") {
            return Ok(None);
        }
        let Some(id) = principal.claims["api_key_id"].as_str() else {
            return Ok(Some(false));
        };
        let valid = self
            .lookup_fresh(&id.to_ascii_lowercase())
            .await?
            .is_some_and(|k| {
                !k.revoked
                    && k.expires_at.is_none_or(|t| t > now())
                    && k.subject == principal.subject
            });
        Ok(Some(valid))
    }

    /// Records the last use (at most once a minute per key and instance).
    fn touch(&self, id: &str) {
        let Some(store) = self.inner.store.clone() else {
            return;
        };
        if self.inner.configured.contains_key(id) {
            return;
        }
        let mut touched = self.inner.touched.lock().unwrap_or_else(|e| e.into_inner());
        if touched
            .get(id)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        if touched.len() > 10_000 {
            touched.clear();
        }
        touched.insert(id.to_string(), Instant::now());
        let id = id.to_string();
        tokio::spawn(async move {
            let _ = store.touch_api_key(&id).await;
        });
    }
}

impl Component for ApiKeys {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<ApiKeys>().map(|k| (*k).clone()).ok_or_else(|| {
                Error::Injection(
                    "`ApiKeys` needs `[auth.api_keys] enabled = true` (feature `security`)".into(),
                )
            })
        })
    }
}

fn unauthorized() -> Response {
    let mut r =
        Problem::new(StatusCode::UNAUTHORIZED, Some("invalid API key".into())).into_response();
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("ApiKey"));
    r
}

async fn authenticate(keys: ApiKeys, header: Arc<str>, mut req: Request, next: Next) -> Response {
    let Some(value) = req.headers().get(&*header) else {
        return next.run(req).await;
    };
    // Two credentials for one request: ambiguous, refused.
    if req.extensions().get::<Principal>().is_some()
        || req.headers().contains_key(header::AUTHORIZATION)
    {
        return Problem::new(
            StatusCode::BAD_REQUEST,
            Some("send either an API key or a bearer token, not both".into()),
        )
        .into_response();
    }
    let key = value.to_str().unwrap_or_default().trim().to_string();
    match keys.verify(&key).await {
        Ok(Some(principal)) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Ok(None) => {
            let id = parse(&key).map(|(id, _)| id).unwrap_or("malformed");
            tracing::warn!(target: "phurax::audit", action = "api_key.refused", key_id = id, path = %req.uri().path(), "API key refused");
            unauthorized()
        }
        Err(e) => e.into_response(),
    }
}

/// Registers [`ApiKeys`] and authenticates requests carrying a key.
#[derive(Default)]
pub struct ApiKeyExtension;

#[async_trait]
impl Extension for ApiKeyExtension {
    fn name(&self) -> &'static str {
        "api-keys"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let cfg: ApiKeyConfig = container.config().get_section("auth.api_keys")?;
        if !cfg.enabled {
            return Ok(());
        }
        let mut configured = HashMap::new();
        for (name, k) in &cfg.keys {
            // The name becomes the subject `api-key:<name>`: no `#` or `:`,
            // so it never equals an issued key's `api-key:<name>#<id>`.
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return Err(Error::config(format!(
                    "auth.api_keys.keys.{name}: use only letters, digits, `-`, `_` and `.` in the \
                     name (it becomes the subject `api-key:<name>`)"
                )));
            }
            let hex_ok = k
                .hash
                .strip_prefix("sha256:")
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            if k.id.len() != 16 || !k.id.bytes().all(|b| b.is_ascii_hexdigit()) || !hex_ok {
                return Err(Error::config(format!(
                    "auth.api_keys.keys.{name}: id must be 16 hex digits and hash `sha256:<64 hex>` (create both with `cargo-phurax api-key {name}`)"
                )));
            }
            let stored = StoredKey {
                id: k.id.to_ascii_lowercase(),
                name: name.clone(),
                hash: k.hash.to_ascii_lowercase(),
                subject: k
                    .subject
                    .clone()
                    .unwrap_or_else(|| format!("api-key:{name}")),
                roles: k.roles.clone(),
                permissions: k.permissions.clone(),
                tenant: k.tenant.clone(),
                expires_at: k.expires_at,
                revoked: false,
            };
            if configured.insert(stored.id.clone(), stored).is_some() {
                return Err(Error::config(format!(
                    "auth.api_keys.keys.{name}: id `{}` is used twice",
                    k.id
                )));
            }
        }
        #[cfg(phurax_has_db)]
        let store: Option<Arc<dyn ApiKeyStore>> = match container.try_get::<crate::db::Db>() {
            Some(db) => {
                let store: Arc<dyn ApiKeyStore> = Arc::new((*db).clone());
                store.create_api_keys().await?;
                Some(store)
            }
            None => None,
        };
        #[cfg(not(phurax_has_db))]
        let store: Option<Arc<dyn ApiKeyStore>> = None;
        let keys = container.insert(ApiKeys {
            inner: Arc::new(Inner {
                configured,
                store,
                cache_ttl: Duration::from_secs(cfg.cache_secs),
                cache: Mutex::new(Cache::default()),
                touched: Mutex::new(HashMap::new()),
            }),
        });
        // Work that runs as a key's principal later (an approved agent tool
        // call) asks whether the key still holds.
        phurax_core::CredentialChecks::of(container).add(keys);
        Ok(())
    }

    fn provides_identity(&self) -> bool {
        true
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let Some(keys) = container.try_get::<ApiKeys>() else {
            return Ok(router);
        };
        let cfg: ApiKeyConfig = container.config().get_section("auth.api_keys")?;
        let header: Arc<str> = cfg.header.to_ascii_lowercase().into();
        let keys = (*keys).clone();
        Ok(router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| authenticate(keys.clone(), header.clone(), req, next),
        )))
    }
}

impl phurax_core::CredentialCheck for ApiKeys {
    fn still_valid<'a>(&'a self, principal: &'a Principal) -> BoxFuture<'a, Result<Option<bool>>> {
        Box::pin(self.principal_still_valid(principal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_of(configured: &[(&str, &str)]) -> ApiKeys {
        keys(configured)
    }

    fn keys(configured: &[(&str, &str)]) -> ApiKeys {
        ApiKeys {
            inner: Arc::new(Inner {
                configured: configured
                    .iter()
                    .map(|(id, h)| {
                        let k = StoredKey {
                            id: id.to_string(),
                            name: "billing".into(),
                            hash: h.to_string(),
                            subject: "api-key:billing".into(),
                            roles: vec![],
                            permissions: vec![],
                            tenant: None,
                            expires_at: None,
                            revoked: false,
                        };
                        (id.to_string(), k)
                    })
                    .collect(),
                store: None,
                cache_ttl: Duration::from_secs(30),
                cache: Mutex::new(Cache::default()),
                touched: Mutex::new(HashMap::new()),
            }),
        }
    }

    #[tokio::test]
    async fn unknown_ids_keep_the_cache_bounded_without_a_scan_per_miss() {
        let keys = keys(&[]);
        let mut scans = 0;
        let mut last = 0;
        for i in 0..(3 * MAX_CACHED) {
            let key = format!("phx_{i:016x}_{}", "0".repeat(32));
            assert!(keys.verify(&key).await.unwrap().is_none());
            let len = keys.lock_cache().len();
            assert!(len <= MAX_CACHED, "{len}");
            if len < last {
                scans += 1;
            }
            last = len;
        }
        // All entries are fresh (nothing expires): before, every miss past
        // the limit scanned the whole map and the map grew past it.
        assert!(scans <= 6, "{scans} scans");
    }

    #[tokio::test]
    async fn key_ids_are_case_insensitive() {
        let (id, key, h) = generate();
        let keys = keys(&[(&id, &h)]);
        assert!(keys.verify(&key).await.unwrap().is_some());
        let upper = format!("{KEY_PREFIX}{}_{}", id.to_ascii_uppercase(), &key[21..]);
        assert!(parse(&upper).is_some());
        assert!(keys.verify(&upper).await.unwrap().is_some());
        // Unknown ids in any case share one cache entry.
        let other = format!("phx_ABCDEFABCDEFABCD_{}", "0".repeat(32));
        assert!(keys.verify(&other).await.unwrap().is_none());
        assert!(
            keys.verify(&other.to_ascii_lowercase())
                .await
                .unwrap()
                .is_none()
        );
        let cache = keys.lock_cache();
        assert_eq!(cache.len(), 1);
        assert!(cache.misses.contains_key("abcdefabcdefabcd"));
    }

    /// K66: a flood of unknown ids flushes only the misses: a verified
    /// key stays cached (no lookup per request for it).
    #[tokio::test]
    async fn unknown_ids_never_evict_verified_keys() {
        let keys = keys(&[]);
        let (id, _, h) = generate();
        let stored = StoredKey {
            id: id.clone(),
            name: "billing".into(),
            hash: h,
            subject: "api-key:billing".into(),
            roles: vec![],
            permissions: vec![],
            tenant: None,
            expires_at: None,
            revoked: false,
        };
        keys.remember(&id, Some(stored));
        for i in 0..(3 * MAX_CACHED) {
            let key = format!("phx_{i:016x}_{}", "0".repeat(32));
            assert!(keys.verify(&key).await.unwrap().is_none());
        }
        assert!(keys.lock_cache().found.contains_key(&id));
        assert!(keys.lookup(&id).await.unwrap().is_some());
        assert!(keys.lock_cache().misses.len() <= MAX_CACHED);
    }

    /// Long-lived connections opened with a key close within minutes, so
    /// a revoked key does not keep one open. That bound is not the key's
    /// expiry: a key without one has no `exp` (paused agent runs of its
    /// caller keep `[llm.approvals] requester_ttl_secs`).
    #[tokio::test]
    async fn key_principals_expire_for_long_lived_connections() {
        let (id, key, h) = generate();
        let keys = keys(&[(&id, &h)]);
        let p = keys.verify(&key).await.unwrap().unwrap();
        assert_eq!(p.expires_at(), None, "the key has no expiry");
        assert!(p.claims.get("exp").is_none());
        let at = p.revalidate_at().expect("a bound for connections");
        let left = at
            .duration_since(std::time::SystemTime::now())
            .unwrap_or_default();
        assert!(left <= Duration::from_secs(CONNECTION_SECS as u64));
        assert!(left >= Duration::from_secs(CONNECTION_SECS as u64 - 5));

        // A key with an expiry: that is the principal's `exp`, the
        // connection bound stays the earlier one.
        let later = now() + 7 * 86_400;
        let keys = {
            let mut inner = Arc::try_unwrap(keys.inner).ok().expect("one owner");
            *inner.cache.lock().unwrap() = Cache::default();
            inner.configured.get_mut(&id).unwrap().expires_at = Some(later);
            ApiKeys {
                inner: Arc::new(inner),
            }
        };
        let p = keys.verify(&key).await.unwrap().unwrap();
        assert_eq!(p.claims["exp"], serde_json::json!(later));
        assert!(p.revalidate_at().unwrap() < p.expires_at().unwrap());
    }

    #[tokio::test]
    async fn a_revoked_or_expired_key_no_longer_holds() {
        let (id, key, h) = generate();
        let keys = keys(&[(&id, &h)]);
        let p = keys.verify(&key).await.unwrap().unwrap();
        assert_eq!(keys.principal_still_valid(&p).await.unwrap(), Some(true));
        // Other principals are not this check's.
        let other = Principal::new("alice", ["admin"]);
        assert_eq!(keys.principal_still_valid(&other).await.unwrap(), None);
        // Another subject with this key's id does not pass.
        let mut forged = p.clone();
        forged.subject = "mallory".into();
        assert_eq!(
            keys.principal_still_valid(&forged).await.unwrap(),
            Some(false)
        );
        // Revoked, expired or gone: ended.
        let changes: [fn(&mut StoredKey); 2] =
            [|k| k.revoked = true, |k| k.expires_at = Some(now() - 1)];
        for change in changes {
            let mut stored = keys.inner.configured.get(&id).unwrap().clone();
            change(&mut stored);
            let ended = ApiKeys {
                inner: Arc::new(Inner {
                    configured: HashMap::from([(id.clone(), stored)]),
                    store: None,
                    cache_ttl: Duration::from_secs(30),
                    cache: Mutex::new(Cache::default()),
                    touched: Mutex::new(HashMap::new()),
                }),
            };
            assert_eq!(ended.principal_still_valid(&p).await.unwrap(), Some(false));
        }
        let gone = keys_of(&[]);
        assert_eq!(gone.principal_still_valid(&p).await.unwrap(), Some(false));
        // r8: the cache is not asked. A key revoked on another instance is
        // still cached here as valid; the store no longer has it valid.
        let stale = keys_of(&[]);
        let cached = keys.inner.configured.get(&id).unwrap().clone();
        stale.remember(&id, Some(cached));
        assert!(stale.lookup(&id).await.unwrap().is_some());
        assert_eq!(stale.principal_still_valid(&p).await.unwrap(), Some(false));
    }

    #[test]
    fn keys_have_a_fixed_form() {
        let (id, key, h) = generate();
        let (pid, secret) = parse(&key).unwrap();
        assert_eq!(pid, id);
        assert_eq!(hash(secret), h);
        assert!(!h.contains(secret));
        for bad in [
            "",
            "phx_",
            "phx_zz_00",
            &key.replace("phx_", "pk_"),
            &format!("{key}?"),
            "phx_0123456789abcdef_short",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        assert!(
            !format!(
                "{:?}",
                IssuedApiKey {
                    id,
                    key: key.clone()
                }
            )
            .contains(&key)
        );
    }
}

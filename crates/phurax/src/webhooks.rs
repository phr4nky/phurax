//! Webhooks after the [Standard Webhooks](https://www.standardwebhooks.com)
//! specification: signed outgoing deliveries through the transactional
//! outbox, and verified incoming ones.
//!
//! ```toml
//! [webhooks.endpoints.billing]               # outgoing
//! url = "https://billing.example.com/hooks"
//! secret = "whsec_…"                         # PHURAX_WEBHOOKS__ENDPOINTS__BILLING__SECRET
//! timeout_secs = 10
//!
//! [webhooks.incoming.payments]               # incoming
//! secrets = ["whsec_…"]                      # several while a secret is rotated
//! tolerance_secs = 300
//!
//! [webhooks]
//! replay_store = "auto"   # "auto" (Redis when configured), "redis" or "memory"
//! ```
//!
//! ```ignore
//! // Outgoing: recorded with the data, delivered after the commit.
//! let mut tx = self.db.begin().await?;
//! /* … insert the invoice … */
//! self.webhooks.send(&mut tx, "billing", "invoice.paid", &invoice).await?;
//! tx.commit().await?;
//!
//! // Incoming: verified, then handled once (across instances with Redis).
//! #[post("/hooks/payments")]
//! #[permit_all]
//! async fn payments(&self, hook: IncomingWebhook) -> Result<()> {
//!     self.webhooks
//!         .handle("payments", &hook, |hook| async move {
//!             let event: PaymentEvent = hook.json()?;
//!             …
//!         })
//!         .await
//! }
//! ```
//!
//! - Outgoing deliveries are rows in the outbox: no delivery for data that
//!   was rolled back, none lost while the receiver is down. They are retried
//!   with backoff (`[outbox] max_backoff_secs`, `max_attempts`); a failing
//!   receiver does not hold up other messages. Every attempt carries
//!   `webhook-id` (the same for all attempts, so receivers can skip
//!   duplicates), `webhook-timestamp` and `webhook-signature`.
//! - Signatures: `whsec_` secrets sign with HMAC-SHA256 (`v1`), `whsk_`
//!   keys with Ed25519 (`v1a`); receivers of `v1a` need only the public key
//!   (`whpk_`).
//! - Incoming webhooks are refused (`401`) unless one signature matches one
//!   configured secret or public key (compared in constant time), the
//!   timestamp is within `tolerance_secs`, and the `webhook-id` was not seen
//!   before. The signature (the Standard Webhooks format) does not name the
//!   receiver: two receivers with the same secret accept each other's
//!   deliveries, so give each its own (a warning at start names receivers
//!   that share one).
//! - [`Webhooks::handle`] remembers the `webhook-id` in the replay store:
//!   Redis when the `redis` extension is configured (`replay_store =
//!   "auto"`), so a delivery is accepted once by all instances and across
//!   restarts; otherwise this instance's memory, where each receiver
//!   remembers at most its share of 100,000 ids (100,000 / number of
//!   receivers; beyond, its new deliveries get `401` until older ids pass
//!   the tolerance), so a flood to one receiver never refuses another's
//!   deliveries. The id counts as seen only when the handler succeeds: if
//!   it fails (or is cancelled), the id is released and the sender's retry
//!   is accepted. While it runs, the same id
//!   is refused. With Redis unreachable, deliveries get `503` (the sender
//!   retries).
//! - [`Webhooks::verify`] is deprecated: it checks the same, but remembers
//!   the id in this instance's memory only, even with Redis configured, so
//!   a replay to another instance or after a restart (within
//!   `tolerance_secs`) is accepted again. Use `handle`.

// Sending needs a database with transactions (the outbox).
#![cfg_attr(not(phurax_db_tx), allow(dead_code))]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Result};
use phurax_http::body::Bytes;
use phurax_http::extract::{FromRequest, Request};
use phurax_http::http::HeaderMap;
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Outbox rows for webhooks use topics under this prefix.
pub(crate) const TOPIC_PREFIX: &str = "phurax.webhooks.";
/// Incoming `webhook-id` values remembered at most in memory, shared fairly
/// by the incoming receivers: each remembers at most its share
/// (`MAX_SEEN` / number of receivers), so one sender's flood of signed
/// deliveries cannot use up the others' places. Beyond its share, a
/// receiver refuses new ids rather than accepting them unchecked.
const MAX_SEEN: usize = 100_000;
/// Largest outgoing payload.
const MAX_PAYLOAD: usize = 1024 * 1024;

// ----------------------------------------------------------------- config

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WebhooksConfig {
    endpoints: BTreeMap<String, EndpointConfig>,
    incoming: BTreeMap<String, IncomingConfig>,
    replay_store: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointConfig {
    url: String,
    secret: String,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
}

impl std::fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointConfig")
            .field("url", &self.url)
            .field("secret", &"***")
            .finish()
    }
}

fn default_timeout() -> u64 {
    10
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct IncomingConfig {
    secrets: Vec<String>,
    #[serde(default = "default_tolerance")]
    tolerance_secs: u64,
}

impl std::fmt::Debug for IncomingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingConfig")
            .field("secrets", &self.secrets.len())
            .field("tolerance_secs", &self.tolerance_secs)
            .finish()
    }
}

fn default_tolerance() -> u64 {
    300
}

fn load(config: &Config) -> Result<WebhooksConfig> {
    let cfg: WebhooksConfig = config.get_section("webhooks")?;
    for name in cfg.endpoints.keys().chain(cfg.incoming.keys()) {
        if !valid_name(name) {
            return Err(Error::config(format!(
                "webhooks: `{name}` is not a valid name (1 to 64 lowercase letters, digits, `_` or `-`)"
            )));
        }
    }
    Ok(cfg)
}

/// Pairs of incoming receivers that accept the same secret or public key.
/// The Standard Webhooks signature covers the id, the timestamp and the
/// body, not the receiver: a delivery signed for one of them is valid for
/// the other too (and its id is remembered per receiver).
fn receivers_sharing_a_key(incoming: &BTreeMap<String, IncomingConfig>) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let names: Vec<_> = incoming.iter().collect();
    for (i, (a, ca)) in names.iter().enumerate() {
        for (b, cb) in &names[i + 1..] {
            if ca
                .secrets
                .iter()
                .any(|s| cb.secrets.iter().any(|t| s.trim() == t.trim()))
            {
                pairs.push(((*a).clone(), (*b).clone()));
            }
        }
    }
    pairs
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

// ---------------------------------------------------------------- signing

/// A secret or key from the configuration.
enum Key {
    /// `whsec_`: HMAC-SHA256, signs and verifies (`v1`).
    Hmac(Box<hmac::Key>),
    /// `whsk_`: Ed25519 private key, signs (`v1a`).
    Signing(Ed25519KeyPair),
    /// `whpk_`: Ed25519 public key, verifies (`v1a`).
    Public(Vec<u8>),
}

fn parse_key(value: &str, what: &str) -> Result<Key> {
    let bad = |why: &str| {
        Error::config(format!(
            "{what}: {why} (expected `whsec_<base64>` with 24 to 64 bytes, `whsk_<base64>` or \
             `whpk_<base64>`; set it with an environment variable, never in the repository)"
        ))
    };
    let (prefix, b64) = value.split_once('_').ok_or_else(|| bad("unknown format"))?;
    let bytes = STANDARD.decode(b64.trim()).map_err(|_| bad("not base64"))?;
    match prefix {
        "whsec" if (24..=64).contains(&bytes.len()) => Ok(Key::Hmac(Box::new(hmac::Key::new(
            hmac::HMAC_SHA256,
            &bytes,
        )))),
        "whsec" => Err(bad("the secret must have 24 to 64 bytes")),
        "whsk" if bytes.len() == 32 || bytes.len() == 64 => {
            Ed25519KeyPair::from_seed_unchecked(&bytes[..32])
                .map(Key::Signing)
                .map_err(|_| bad("not an Ed25519 key"))
        }
        "whpk" if bytes.len() == 32 => Ok(Key::Public(bytes)),
        "whsk" | "whpk" => Err(bad("an Ed25519 key has 32 bytes")),
        _ => Err(bad("unknown prefix")),
    }
}

fn signed_content(id: &str, timestamp: u64, body: &[u8]) -> Vec<u8> {
    let mut content = format!("{id}.{timestamp}.").into_bytes();
    content.extend_from_slice(body);
    content
}

/// The `webhook-signature` value for a delivery.
fn sign(key: &Key, id: &str, timestamp: u64, body: &[u8]) -> Option<String> {
    let content = signed_content(id, timestamp, body);
    match key {
        Key::Hmac(k) => Some(format!(
            "v1,{}",
            STANDARD.encode(hmac::sign(k, &content).as_ref())
        )),
        Key::Signing(k) => Some(format!(
            "v1a,{}",
            STANDARD.encode(k.sign(&content).as_ref())
        )),
        Key::Public(_) => None,
    }
}

/// Checks a `webhook-signature` header against `keys`.
fn verify_signature(keys: &[Key], header: &str, id: &str, timestamp: u64, body: &[u8]) -> bool {
    let content = signed_content(id, timestamp, body);
    header
        .split(' ')
        .filter(|s| !s.is_empty())
        .take(16)
        .filter_map(|s| s.split_once(','))
        .filter_map(|(version, sig)| Some((version, STANDARD.decode(sig).ok()?)))
        .any(|(version, sig)| {
            keys.iter().any(|key| match (version, key) {
                ("v1", Key::Hmac(k)) => hmac::verify(k, &content, &sig).is_ok(),
                ("v1a", Key::Public(p)) => UnparsedPublicKey::new(&ED25519, p)
                    .verify(&content, &sig)
                    .is_ok(),
                ("v1a", Key::Signing(k)) => {
                    UnparsedPublicKey::new(&ED25519, k.public_key().as_ref())
                        .verify(&content, &sig)
                        .is_ok()
                }
                _ => false,
            })
        })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

// --------------------------------------------------------------- incoming

/// An incoming webhook before verification: its body and its
/// `webhook-*` headers. Read it with [`Webhooks::handle`].
pub struct IncomingWebhook {
    id: Option<String>,
    timestamp: Option<String>,
    signature: Option<String>,
    body: Bytes,
}

impl std::fmt::Debug for IncomingWebhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingWebhook")
            .field("id", &self.id)
            .field("len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl IncomingWebhook {
    fn from_parts(headers: &HeaderMap, body: Bytes) -> Self {
        let get = |name: &str| {
            let mut values = headers.get_all(name).iter();
            match (values.next(), values.next()) {
                (Some(v), None) => v.to_str().ok().map(str::to_string),
                // Missing or repeated: refused by `verify`.
                _ => None,
            }
        };
        Self {
            id: get("webhook-id"),
            timestamp: get("webhook-timestamp"),
            signature: get("webhook-signature"),
            body,
        }
    }
}

impl<S: Send + Sync> FromRequest<S> for IncomingWebhook {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> std::result::Result<Self, Response> {
        let headers = req.headers().clone();
        let body = Bytes::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self::from_parts(&headers, body))
    }
}

/// A webhook whose signature, age and id were checked.
#[derive(Debug, Clone)]
pub struct VerifiedWebhook {
    /// `webhook-id`: the same for every attempt of one message.
    pub id: String,
    /// `webhook-timestamp` (seconds since 1970).
    pub timestamp: u64,
    /// The body as received.
    pub body: Bytes,
}

impl VerifiedWebhook {
    /// The body as JSON (`400` if it does not parse as `T`).
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body)
            .map_err(|e| Error::bad_request(format!("invalid webhook payload: {e}")))
    }
}

struct Incoming {
    keys: Vec<Key>,
    tolerance: u64,
}

// -------------------------------------------------------------- component

/// Sends and verifies webhooks. Inject it with `#[inject] webhooks: Webhooks`.
#[derive(Clone)]
pub struct Webhooks {
    inner: Arc<Inner>,
}

struct Inner {
    incoming: HashMap<String, Incoming>,
    /// Per receiver: `webhook-id` → expiry (each at most
    /// [`Webhooks::seen_cap`]).
    seen: Mutex<HashMap<String, HashMap<String, u64>>>,
    /// Where [`Webhooks::handle`] remembers ids; `None`: `seen`.
    #[cfg(feature = "redis")]
    shared: Option<SharedSeen>,
    endpoints: Vec<String>,
    #[cfg(phurax_db_tx)]
    store: Option<Arc<dyn phurax_core::db::OutboxStore>>,
}

impl Component for Webhooks {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let cfg = load(c.config())?;
            let mut incoming = HashMap::new();
            for (a, b) in receivers_sharing_a_key(&cfg.incoming) {
                tracing::warn!(
                    first = %a,
                    second = %b,
                    "webhooks.incoming.{a} and webhooks.incoming.{b} accept the same secret or key: \
                     a webhook signature does not name its receiver, so a delivery sent to one is \
                     also accepted by the other; give each receiver its own secret where the sender allows it"
                );
            }
            for (name, i) in &cfg.incoming {
                if i.secrets.is_empty() {
                    return Err(Error::config(format!(
                        "webhooks.incoming.{name}.secrets is empty: add the sender's secret \
                         (whsec_…) or public key (whpk_…)"
                    )));
                }
                if !(1..=3600).contains(&i.tolerance_secs) {
                    return Err(Error::config(format!(
                        "webhooks.incoming.{name}.tolerance_secs must be 1 to 3600"
                    )));
                }
                let keys = i
                    .secrets
                    .iter()
                    .map(|s| parse_key(s, &format!("webhooks.incoming.{name}.secrets")))
                    .collect::<Result<Vec<_>>>()?;
                incoming.insert(
                    name.clone(),
                    Incoming {
                        keys,
                        tolerance: i.tolerance_secs,
                    },
                );
            }
            #[cfg(feature = "redis")]
            let shared = shared_seen(c, cfg.replay_store.as_deref())?;
            #[cfg(not(feature = "redis"))]
            match cfg.replay_store.as_deref() {
                None | Some("auto" | "memory") => {}
                Some("redis") => {
                    return Err(Error::config(
                        "webhooks.replay_store = \"redis\" needs the `redis` feature of phurax \
                         (`cargo-phurax add redis`)",
                    ));
                }
                Some(other) => return Err(unknown_store(other)),
            }
            Ok(Self {
                inner: Arc::new(Inner {
                    incoming,
                    seen: Mutex::new(HashMap::new()),
                    #[cfg(feature = "redis")]
                    shared,
                    endpoints: cfg.endpoints.keys().cloned().collect(),
                    #[cfg(phurax_db_tx)]
                    store: match c.try_get::<crate::db::Db>() {
                        Some(db) => {
                            let store: Arc<dyn phurax_core::db::OutboxStore> =
                                Arc::new((*db).clone());
                            Some(store)
                        }
                        None => None,
                    },
                }),
            })
        })
    }
}

impl Webhooks {
    /// Checks an incoming webhook against `[webhooks.incoming.<name>]`:
    /// one valid signature, a timestamp within `tolerance_secs`, an id not
    /// seen before by this instance (remembered here at once; see
    /// [`handle`](Self::handle) for ids shared by all instances). Fails
    /// with `401` (the reason is logged, not sent).
    ///
    /// The id is remembered in this instance's memory only, even when a
    /// shared replay store (Redis) is configured: a replay sent to another
    /// instance, or after a restart, is accepted again.
    #[deprecated(
        note = "remembers webhook ids per instance only (replays to other instances are accepted); \
                use `Webhooks::handle`, which uses the shared replay store (Redis when configured)"
    )]
    pub fn verify(&self, name: &str, hook: &IncomingWebhook) -> Result<VerifiedWebhook> {
        let (verified, expires) = self.check(name, hook)?;
        #[cfg(feature = "redis")]
        if self.inner.shared.is_some() {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    webhook = name,
                    "Webhooks::verify remembers webhook ids in this instance only, although a \
                     shared replay store (Redis) is configured: replays to other instances are \
                     accepted; use Webhooks::handle"
                );
            });
        }
        self.claim_local(name, &verified.id, expires)?;
        Ok(verified)
    }

    /// Verifies an incoming webhook (one valid signature, a timestamp
    /// within `tolerance_secs`, an id not seen before; else `401`) and
    /// runs `handler` with it, once: the `webhook-id` is claimed in the
    /// replay store (Redis when configured, shared by all instances and
    /// kept across restarts; else this instance's memory) and counts as
    /// seen only if `handler` succeeds. When it fails or is cancelled, the
    /// id is released, so the sender's retry runs again. A delivery whose
    /// id is claimed (handled, or still running) is refused with `401`.
    pub async fn handle<T, F, Fut>(
        &self,
        name: &str,
        hook: &IncomingWebhook,
        handler: F,
    ) -> Result<T>
    where
        F: FnOnce(VerifiedWebhook) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let (verified, expires) = self.check(name, hook)?;
        let id = verified.id.clone();
        let mut claim = self.claim(name, &id, expires).await?;
        match handler(verified).await {
            Ok(v) => {
                claim.armed = false;
                Ok(v)
            }
            Err(e) => {
                claim.armed = false;
                self.release(name, &id).await;
                Err(e)
            }
        }
    }

    fn refuse(name: &str, why: &str) -> Error {
        tracing::warn!(target: "phurax::audit", action = "webhook.refused", webhook = name, why, "incoming webhook refused");
        Error::unauthorized("invalid webhook signature")
    }

    /// Signature and age; the verified webhook and when its id may be
    /// forgotten (past the tolerance, a replay is refused by its age).
    fn check(&self, name: &str, hook: &IncomingWebhook) -> Result<(VerifiedWebhook, u64)> {
        let Some(incoming) = self.inner.incoming.get(name) else {
            return Err(Error::config(format!(
                "no [webhooks.incoming.{name}]: add it with the sender's secrets"
            )));
        };
        let refuse = |why: &str| Self::refuse(name, why);
        let (Some(id), Some(ts), Some(sig)) = (&hook.id, &hook.timestamp, &hook.signature) else {
            return Err(refuse(
                "missing or repeated webhook-id, -timestamp or -signature",
            ));
        };
        if !valid_id(id) {
            return Err(refuse("invalid webhook-id"));
        }
        let timestamp: u64 = ts
            .parse()
            .map_err(|_| refuse("invalid webhook-timestamp"))?;
        let t = now();
        // Checked: a timestamp near u64::MAX must not overflow.
        if timestamp.saturating_add(incoming.tolerance) < t
            || timestamp > t.saturating_add(incoming.tolerance)
        {
            return Err(refuse("webhook-timestamp outside the tolerance"));
        }
        if !verify_signature(&incoming.keys, sig, id, timestamp, &hook.body) {
            return Err(refuse("no matching signature"));
        }
        Ok((
            VerifiedWebhook {
                id: id.clone(),
                timestamp,
                body: hook.body.clone(),
            },
            timestamp
                .saturating_add(incoming.tolerance)
                .saturating_add(1),
        ))
    }

    /// Most ids one receiver remembers in memory: its fair share of
    /// [`MAX_SEEN`], so a flood to one receiver never refuses another's.
    fn seen_cap(&self) -> usize {
        (MAX_SEEN / self.inner.incoming.len().max(1)).max(1)
    }

    /// Remembers `name/id` in this instance until `expires`; refused if it
    /// is known, or if `name` already remembers its share of ids.
    fn claim_local(&self, name: &str, id: &str, expires: u64) -> Result<()> {
        let t = now();
        let cap = self.seen_cap();
        // Only signed ids are remembered: forged requests cannot fill the
        // cache, and each receiver only its own share of it.
        let mut seen = self.inner.seen.lock().unwrap_or_else(|e| e.into_inner());
        let ids = seen.entry(name.to_string()).or_default();
        if ids.len() >= cap {
            ids.retain(|_, expires| *expires > t);
            if ids.len() >= cap {
                return Err(Self::refuse(name, "too many webhooks within the tolerance"));
            }
        }
        if ids.get(id).is_some_and(|expires| *expires > t) {
            return Err(Self::refuse(name, "webhook-id seen before (replay)"));
        }
        ids.insert(id.to_string(), expires);
        Ok(())
    }

    fn release_local(&self, name: &str, id: &str) {
        let mut seen = self.inner.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ids) = seen.get_mut(name) {
            ids.remove(id);
        }
    }

    /// Claims `name/id` in the replay store until `expires`.
    async fn claim(&self, name: &str, id: &str, expires: u64) -> Result<Claim> {
        #[cfg(feature = "redis")]
        if let Some(shared) = &self.inner.shared {
            let ttl = expires.saturating_sub(now()).max(1);
            if !shared.claim(name, id, ttl).await? {
                return Err(Self::refuse(name, "webhook-id seen before (replay)"));
            }
            return Ok(Claim {
                webhooks: self.clone(),
                name: name.to_string(),
                id: id.to_string(),
                armed: true,
            });
        }
        self.claim_local(name, id, expires)?;
        Ok(Claim {
            webhooks: self.clone(),
            name: name.to_string(),
            id: id.to_string(),
            armed: true,
        })
    }

    async fn release(&self, name: &str, id: &str) {
        #[cfg(feature = "redis")]
        if let Some(shared) = &self.inner.shared {
            shared.release(name, id).await;
            return;
        }
        self.release_local(name, id);
    }

    /// Records a delivery of `data` as event `event_type` to
    /// `[webhooks.endpoints.<endpoint>]`, sent after `tx` commits. The body
    /// is `{"type": …, "timestamp": …, "data": …}`; returns the `webhook-id`.
    #[cfg(phurax_db_tx)]
    pub async fn send<T: serde::Serialize + ?Sized>(
        &self,
        tx: &mut crate::db::Connection,
        endpoint: &str,
        event_type: &str,
        data: &T,
    ) -> Result<String> {
        if !self.inner.endpoints.iter().any(|e| e == endpoint) {
            return Err(Error::config(format!(
                "no [webhooks.endpoints.{endpoint}]: add it with url and secret"
            )));
        }
        if self.inner.store.is_none() {
            return Err(Error::config(
                "webhooks need a database: configure [database]",
            ));
        }
        if event_type.is_empty()
            || event_type.len() > 200
            || !event_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::bad_request(format!(
                "invalid webhook event type `{event_type}`"
            )));
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "type": event_type,
            "timestamp": phurax_core::db::format_utc_millis((now() * 1000) as i64),
            "data": data,
        }))
        .map_err(Error::internal)?;
        if body.len() > MAX_PAYLOAD {
            return Err(Error::bad_request(format!(
                "webhook payload of {} bytes exceeds {MAX_PAYLOAD}",
                body.len()
            )));
        }
        let id = format!("msg_{}", uuid::Uuid::new_v4().simple());
        #[cfg(feature = "messaging")]
        let trace = serde_json::to_string(&phurax_messaging::current_trace_context())
            .map_err(Error::internal)?;
        #[cfg(not(feature = "messaging"))]
        let trace = String::from("[]");
        crate::db::write_outbox(
            tx,
            phurax_core::db::OutboxRecord {
                topic: &format!("{TOPIC_PREFIX}{endpoint}"),
                key: None,
                trace: &trace,
                payload: &body,
                message_id: &id,
                delay_secs: 0.0,
            },
        )
        .await?;
        Ok(id)
    }
}

/// A claimed id while the handler runs: released when dropped armed (the
/// handler was cancelled or panicked), so the sender's retry runs.
struct Claim {
    webhooks: Webhooks,
    name: String,
    id: String,
    armed: bool,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(feature = "redis")]
        if self.webhooks.inner.shared.is_some() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let (w, name, id) = (
                    self.webhooks.clone(),
                    std::mem::take(&mut self.name),
                    std::mem::take(&mut self.id),
                );
                rt.spawn(async move { w.release(&name, &id).await });
            }
            return;
        }
        self.webhooks.release_local(&self.name, &self.id);
    }
}

fn unknown_store(other: &str) -> Error {
    Error::config(format!(
        "webhooks.replay_store: `{other}` is unknown (use \"auto\", \"redis\" or \"memory\")"
    ))
}

/// Incoming ids in Redis, shared by all instances of the application.
#[cfg(feature = "redis")]
struct SharedSeen {
    conn: phurax_redis::redis::aio::ConnectionManager,
    namespace: String,
}

#[cfg(feature = "redis")]
fn shared_seen(c: &Container, store: Option<&str>) -> Result<Option<SharedSeen>> {
    let redis = c.try_get::<phurax_redis::Redis>();
    let use_redis = match store {
        None | Some("auto") => redis.is_some(),
        Some("memory") => false,
        Some("redis") => {
            if redis.is_none() {
                return Err(Error::config(
                    "webhooks.replay_store = \"redis\" needs the redis extension (`[redis] url`)",
                ));
            }
            true
        }
        Some(other) => return Err(unknown_store(other)),
    };
    match redis {
        Some(redis) if use_redis => Ok(Some(SharedSeen {
            conn: redis.connection(),
            namespace: crate::namespace::app_namespace(c.config())?,
        })),
        _ => Ok(None),
    }
}

#[cfg(feature = "redis")]
impl SharedSeen {
    fn key(&self, name: &str, id: &str) -> String {
        // `name` and `id` are checked: no `:` or spaces in them.
        format!("phurax:{}:webhook-seen:{name}:{id}", self.namespace)
    }

    /// `true` if the id was free and is now claimed for `ttl_secs`.
    async fn claim(&self, name: &str, id: &str, ttl_secs: u64) -> Result<bool> {
        use phurax_redis::redis;
        let mut c = self.conn.clone();
        let set: Option<String> = redis::cmd("SET")
            .arg(self.key(name, id))
            .arg(1)
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs)
            .query_async(&mut c)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "webhook replay store (Redis) unavailable: delivery refused");
                Error::unavailable("the webhook replay store is unavailable")
            })?;
        Ok(set.is_some())
    }

    async fn release(&self, name: &str, id: &str) {
        use phurax_redis::redis;
        let mut c = self.conn.clone();
        let res: redis::RedisResult<i64> = redis::cmd("DEL")
            .arg(self.key(name, id))
            .query_async(&mut c)
            .await;
        if let Err(e) = res {
            tracing::warn!(error = %e, "webhook replay store: releasing an id failed; it expires on its own");
        }
    }
}

// --------------------------------------------------------------- delivery

/// Sends webhook rows of the outbox.
pub(crate) struct Deliverer {
    endpoints: HashMap<String, Endpoint>,
    http: reqwest::Client,
}

struct Endpoint {
    url: reqwest::Url,
    key: Key,
    timeout: Duration,
}

impl Deliverer {
    /// `None` without `[webhooks.endpoints]`.
    pub(crate) fn from_config(config: &Config) -> Result<Option<Self>> {
        let cfg = load(config)?;
        if cfg.endpoints.is_empty() {
            return Ok(None);
        }
        let dev = config.profile().is_dev_or_test();
        let mut endpoints = HashMap::new();
        for (name, e) in cfg.endpoints {
            let what = format!("webhooks.endpoints.{name}");
            let url = reqwest::Url::parse(&e.url)
                .map_err(|_| Error::config(format!("{what}.url `{}` is not a URL", e.url)))?;
            if url.scheme() != "https" && !(dev && url.scheme() == "http") {
                return Err(Error::config(format!(
                    "{what}.url must be https outside dev/test (got `{}`)",
                    e.url
                )));
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err(Error::config(format!(
                    "{what}.url must not hold credentials: the signature authenticates deliveries"
                )));
            }
            let key = parse_key(&e.secret, &format!("{what}.secret"))?;
            if matches!(key, Key::Public(_)) {
                return Err(Error::config(format!(
                    "{what}.secret is a public key (whpk_): deliveries are signed with whsec_ or whsk_"
                )));
            }
            if !(1..=60).contains(&e.timeout_secs) {
                return Err(Error::config(format!(
                    "{what}.timeout_secs must be 1 to 60"
                )));
            }
            endpoints.insert(
                name,
                Endpoint {
                    url,
                    key,
                    timeout: Duration::from_secs(e.timeout_secs),
                },
            );
        }
        let network = phurax_core::NetworkConfig::load(config)?;
        let builder = reqwest::Client::builder()
            .https_only(!dev)
            // A redirect would carry the signed delivery elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("phurax-webhooks");
        let http = network
            .apply(builder)?
            .build()
            .map_err(|e| Error::config(format!("webhooks: HTTP client: {e}")))?;
        Ok(Some(Self { endpoints, http }))
    }

    /// Delivers one outbox row whose topic starts with [`TOPIC_PREFIX`].
    pub(crate) async fn deliver(&self, topic: &str, id: &str, body: &[u8]) -> Result<()> {
        let name = topic.strip_prefix(TOPIC_PREFIX).unwrap_or(topic);
        let endpoint = self.endpoints.get(name).ok_or_else(|| {
            Error::config(format!(
                "[webhooks.endpoints.{name}] is no longer configured"
            ))
        })?;
        let timestamp = now();
        let signature = sign(&endpoint.key, id, timestamp, body)
            .ok_or_else(|| Error::config("webhook endpoint without a signing key"))?;
        let res = self
            .http
            .post(endpoint.url.clone())
            .timeout(endpoint.timeout)
            .header("content-type", "application/json")
            .header("webhook-id", id)
            .header("webhook-timestamp", timestamp.to_string())
            .header("webhook-signature", signature)
            .body(body.to_vec())
            .send()
            .await
            .map_err(|e| {
                let why = if e.is_timeout() {
                    "timed out"
                } else if e.is_connect() {
                    "connection failed"
                } else {
                    "request failed"
                };
                Error::unavailable(format!("webhook {name}: {why}"))
            })?;
        let status = res.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Error::unavailable(format!(
                "webhook {name}: the receiver answered {}",
                status.as_u16()
            )))
        }
    }
}

#[cfg(test)]
#[allow(deprecated)] // `verify` stays covered while it exists.
mod tests {
    use super::*;

    const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    /// K83: receivers that share a secret are found (and warned about at
    /// start): a delivery to one would be accepted by the other.
    #[test]
    fn receivers_sharing_a_secret_are_found() {
        let incoming = |secrets: &[&str]| IncomingConfig {
            secrets: secrets.iter().map(|s| s.to_string()).collect(),
            tolerance_secs: 300,
        };
        let cfg = BTreeMap::from([
            ("payments".to_string(), incoming(&[SECRET])),
            (
                "refunds".to_string(),
                incoming(&["whsec_other", &format!(" {SECRET}")]),
            ),
            ("crm".to_string(), incoming(&["whsec_crm"])),
        ]);
        assert_eq!(
            receivers_sharing_a_key(&cfg),
            [("payments".to_string(), "refunds".to_string())]
        );
    }

    fn hook(id: &str, ts: u64, sig: &str, body: &'static [u8]) -> IncomingWebhook {
        IncomingWebhook {
            id: Some(id.into()),
            timestamp: Some(ts.to_string()),
            signature: Some(sig.into()),
            body: Bytes::from_static(body),
        }
    }

    fn webhooks(secrets: &[&str]) -> Webhooks {
        Webhooks {
            inner: Arc::new(Inner {
                incoming: HashMap::from([(
                    "in".to_string(),
                    Incoming {
                        keys: secrets.iter().map(|s| parse_key(s, "t").unwrap()).collect(),
                        tolerance: 300,
                    },
                )]),
                seen: Mutex::new(HashMap::new()),
                #[cfg(feature = "redis")]
                shared: None,
                endpoints: vec![],
                #[cfg(phurax_db_tx)]
                store: None,
            }),
        }
    }

    /// K05: each receiver remembers at most its share of ids, so a signed
    /// flood to one never makes another refuse its deliveries.
    #[test]
    fn one_receivers_flood_leaves_the_others_room() {
        let incoming = |name: &str| {
            (
                name.to_string(),
                Incoming {
                    keys: vec![parse_key(SECRET, "t").unwrap()],
                    tolerance: 300,
                },
            )
        };
        let w = Webhooks {
            inner: Arc::new(Inner {
                incoming: HashMap::from([incoming("partner"), incoming("payments")]),
                seen: Mutex::new(HashMap::new()),
                #[cfg(feature = "redis")]
                shared: None,
                endpoints: vec![],
                #[cfg(phurax_db_tx)]
                store: None,
            }),
        };
        assert_eq!(w.seen_cap(), MAX_SEEN / 2);
        let expires = now() + 300;
        let mut accepted = 0;
        for i in 0..MAX_SEEN {
            if w.claim_local("partner", &format!("msg_MARKER{i}"), expires)
                .is_ok()
            {
                accepted += 1;
            }
        }
        assert_eq!(accepted, MAX_SEEN / 2);
        // The flooded receiver refuses more ...
        assert!(w.claim_local("partner", "msg_more", expires).is_err());
        // ... the other still accepts (and refuses its replays).
        w.claim_local("payments", "msg_1", expires).unwrap();
        assert!(w.claim_local("payments", "msg_1", expires).is_err());
        // Expired ids make room again.
        let mut seen = w.inner.seen.lock().unwrap();
        seen.get_mut("partner")
            .unwrap()
            .values_mut()
            .for_each(|e| *e = 0);
        drop(seen);
        w.claim_local("partner", "msg_more", expires).unwrap();
    }

    #[test]
    fn matches_the_standard_webhooks_test_vector() {
        // From the Standard Webhooks reference libraries.
        let key = parse_key(SECRET, "t").unwrap();
        let sig = sign(
            &key,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1614265330,
            br#"{"test": 2432232314}"#,
        )
        .unwrap();
        assert_eq!(sig, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
    }

    #[test]
    fn valid_webhooks_pass_once() {
        let w = webhooks(&[SECRET]);
        let ts = now();
        let sig = sign(&parse_key(SECRET, "t").unwrap(), "msg_1", ts, b"{}").unwrap();
        let v = w.verify("in", &hook("msg_1", ts, &sig, b"{}")).unwrap();
        assert_eq!(v.id, "msg_1");
        assert_eq!(
            v.json::<serde_json::Value>().unwrap(),
            serde_json::json!({})
        );
        // Replay.
        assert!(w.verify("in", &hook("msg_1", ts, &sig, b"{}")).is_err());
    }

    #[test]
    fn forged_webhooks_are_refused() {
        let w = webhooks(&[SECRET]);
        let key = parse_key(SECRET, "t").unwrap();
        let other = parse_key("whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "t").unwrap();
        let ts = now();
        let good = |id: &str, ts: u64| sign(&key, id, ts, b"{}").unwrap();
        let cases = [
            (
                "changed body",
                hook("m1", ts, &good("m1", ts), b"{\"x\":1}"),
            ),
            ("other id", hook("m2", ts, &good("other", ts), b"{}")),
            (
                "other secret",
                hook("m3", ts, &sign(&other, "m3", ts, b"{}").unwrap(), b"{}"),
            ),
            (
                "too old",
                hook("m4", ts - 301, &good("m4", ts - 301), b"{}"),
            ),
            (
                "from the future",
                hook("m5", ts + 301, &good("m5", ts + 301), b"{}"),
            ),
            (
                "unknown version",
                hook("m6", ts, &good("m6", ts).replace("v1,", "v2,"), b"{}"),
            ),
            ("bad id", hook("m 7", ts, &good("m 7", ts), b"{}")),
            ("empty", hook("m8", ts, "", b"{}")),
        ];
        for (what, h) in cases {
            assert_eq!(
                w.verify("in", &h).unwrap_err().status().as_u16(),
                401,
                "{what}"
            );
        }
        let mut missing = hook("m9", ts, &good("m9", ts), b"{}");
        missing.timestamp = None;
        assert!(w.verify("in", &missing).is_err());
        // Unknown configuration: a server error, never a pass.
        assert!(
            w.verify("nope", &hook("m10", ts, &good("m10", ts), b"{}"))
                .is_err()
        );
    }

    #[test]
    fn huge_timestamps_are_refused_without_overflow() {
        let w = webhooks(&[SECRET]);
        let key = parse_key(SECRET, "t").unwrap();
        for ts in [u64::MAX, u64::MAX - 1, u64::MAX - 300] {
            let sig = sign(&key, "big", ts, b"{}").unwrap();
            // Refused by its age (it used to overflow, a panic in debug builds).
            assert_eq!(
                w.verify("in", &hook("big", ts, &sig, b"{}"))
                    .unwrap_err()
                    .status()
                    .as_u16(),
                401,
                "{ts}"
            );
        }
    }

    #[tokio::test]
    async fn handled_ids_are_seen_only_after_success() {
        let w = webhooks(&[SECRET]);
        let key = parse_key(SECRET, "t").unwrap();
        let ts = now();
        let sig = sign(&key, "msg_h", ts, b"{}").unwrap();
        let h = hook("msg_h", ts, &sig, b"{}");
        // The handler fails: the id is released, the sender's retry runs.
        let r: Result<()> = w
            .handle("in", &h, |_| async { Err(Error::unavailable("db down")) })
            .await;
        assert_eq!(r.unwrap_err().status().as_u16(), 503);
        let runs = std::sync::atomic::AtomicU32::new(0);
        let ok = w
            .handle("in", &h, |v| {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move { Ok(v.id) }
            })
            .await
            .unwrap();
        assert_eq!(ok, "msg_h");
        // Succeeded: a replay is refused and the handler does not run.
        let r = w
            .handle("in", &h, |_| {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(()) }
            })
            .await;
        assert_eq!(r.unwrap_err().status().as_u16(), 401);
        assert!(w.verify("in", &h).is_err());
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A cancelled handler releases its id too.
        let sig = sign(&key, "msg_c", ts, b"{}").unwrap();
        let c = hook("msg_c", ts, &sig, b"{}");
        let pending = w.handle("in", &c, |_| std::future::pending::<Result<()>>());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), pending)
                .await
                .is_err()
        );
        assert!(w.handle("in", &c, |_| async { Ok(()) }).await.is_ok());
    }

    #[test]
    fn several_signatures_and_rotation() {
        let old = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let w = webhooks(&[SECRET, old]);
        let ts = now();
        let sig = sign(&parse_key(old, "t").unwrap(), "r1", ts, b"{}").unwrap();
        let header = format!("v1,AAAA {sig}");
        assert!(w.verify("in", &hook("r1", ts, &header, b"{}")).is_ok());
    }

    #[test]
    fn ed25519_signatures() {
        let seed = STANDARD.encode([7u8; 32]);
        let private = parse_key(&format!("whsk_{seed}"), "t").unwrap();
        let Key::Signing(pair) = &private else {
            panic!()
        };
        let public = format!("whpk_{}", STANDARD.encode(pair.public_key().as_ref()));
        let w = webhooks(&[&public]);
        let ts = now();
        let sig = sign(&private, "e1", ts, b"{}").unwrap();
        assert!(sig.starts_with("v1a,"));
        assert!(w.verify("in", &hook("e1", ts, &sig, b"{}")).is_ok());
        // A v1a signature is not checked against an HMAC secret, or the reverse.
        let hmac = sign(&parse_key(SECRET, "t").unwrap(), "e2", ts, b"{}").unwrap();
        assert!(w.verify("in", &hook("e2", ts, &hmac, b"{}")).is_err());
    }

    #[test]
    fn endpoints_are_checked() {
        use phurax_core::config::Profile;
        let config = |profile, url: &str, secret: &str| {
            Config::from_toml_str(
                &format!("[webhooks.endpoints.x]\nurl = \"{url}\"\nsecret = \"{secret}\"\n"),
                profile,
            )
            .unwrap()
        };
        let err = |c: Config| Deliverer::from_config(&c).err().unwrap().to_string();
        let plain = config(Profile::Prod, "http://hooks.example.com/x", SECRET);
        assert!(err(plain).contains("must be https"));
        assert!(
            Deliverer::from_config(&config(Profile::Test, "http://127.0.0.1/x", SECRET))
                .unwrap()
                .is_some()
        );
        let creds = config(Profile::Prod, "https://u:p@hooks.example.com/x", SECRET);
        assert!(err(creds).contains("credentials"));
        let public = config(
            Profile::Prod,
            "https://hooks.example.com/x",
            "whpk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        assert!(err(public).contains("public key"));
        let none = Config::empty(Profile::Prod);
        assert!(Deliverer::from_config(&none).unwrap().is_none());
    }

    #[test]
    fn keys_are_checked() {
        for bad in [
            "secret",
            "whsec_short",
            "whsec_!!!",
            "whsec_AAAA",
            "whpk_AAAA",
            "foo_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
        ] {
            let e = parse_key(bad, "webhooks.x").err().unwrap().to_string();
            assert!(e.contains("webhooks.x"), "{e}");
            assert!(!e.contains("MfKQ9"), "the secret leaks: {e}");
        }
        assert!(valid_name("billing-eu_2"));
        assert!(!valid_name("Billing") && !valid_name("a.b") && !valid_name(""));
    }
}

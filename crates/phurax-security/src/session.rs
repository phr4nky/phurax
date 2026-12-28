//! Cookie sessions for browser frontends (backend-for-frontend).
//!
//! The browser never sees a token: it logs in through the OpenID Connect
//! authorization code flow with PKCE, and the server keeps the tokens in a
//! session that the browser refers to with an `HttpOnly` cookie.
//!
//! ```toml
//! [auth.session]
//! enabled = true
//! client_id = "web"
//! client_secret = "…"                 # PHURAX_AUTH__SESSION__CLIENT_SECRET
//! redirect_uri = "https://app.example.com/auth/callback"
//! post_logout_redirect_uri = "https://app.example.com/"
//! scopes = "openid profile email"
//! max_age_secs = 28800                # absolute lifetime (8 h)
//! idle_timeout_secs = 1800            # ends after 30 min without requests
//! store = "memory"                    # or "redis" for several instances
//! ```
//!
//! Endpoints (under `path`, default `/auth`):
//! - `GET /auth/login?return_to=/orders` starts a login and redirects to the
//!   identity provider. `return_to` must be a local path (no open redirect).
//! - `GET /auth/callback` finishes it: state and PKCE are checked, the code
//!   is exchanged, the access token is verified like a bearer token, and a
//!   new session (new id: no session fixation) is created.
//! - `GET /auth/session` tells the frontend whether it is logged in, who it
//!   is and the CSRF token to send with changing requests.
//! - `POST /auth/logout` ends the session and returns the identity
//!   provider's logout URL (without the ID token: `id_token_hint` is sent
//!   only with `logout_id_token_hint = true`).
//! - `GET /auth/login?reauth=true` asks the identity provider to
//!   authenticate the user again (`max_age=0`, `prompt=login`), as adding or
//!   removing a passkey needs a recent authentication. How recent is told
//!   by `auth_time` in the access token or in the login's ID token
//!   (verified: this issuer, `aud` the client id, the same `sub`); a session
//!   whose tokens carry no `auth_time` never counts as recent.
//!
//! Every request with the session cookie (and without a bearer token) runs
//! as the session's principal, so the endpoints' access rules apply as for
//! bearer tokens. Expiring access tokens are renewed with the refresh token.
//!
//! Protection:
//! - The cookie is `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Lax`
//!   and holds 256 random bits; the server stores only a hash of it.
//! - Session data (tokens) is encrypted with AES-256-GCM under a key derived
//!   from the cookie value: a copy of the store (a Redis dump) contains no
//!   usable token.
//! - **CSRF:** `POST`, `PUT`, `PATCH` and `DELETE` with a session need the
//!   header `X-CSRF-Token` (from `/auth/session`); browsers that announce a
//!   cross-site request (`Sec-Fetch-Site: cross-site`) are refused as well.
//!   Bearer-token requests are not affected.
//! - The login is bound to the browser by a second cookie holding the
//!   `state`; the PKCE verifier stays on the server; a login can be finished
//!   once, within 10 minutes.
//! - The identity provider's answers never reach the browser.
//! - Pending logins are capped per client address
//!   (`max_pending_per_client`) and sessions per subject
//!   (`max_sessions_per_subject`, memory and Redis store): one client or one account
//!   cannot use up the limits everybody shares. When the memory store is
//!   full, a login ends the oldest session of the subject holding the most,
//!   so many accounts at their share cannot lock others out either.
//! - A session is written back (touched, renewed) only if it still exists:
//!   a request in flight during the logout does not store it again.
//! - A cookie name sent more than once (a cookie tossed in by a sibling
//!   subdomain next to the real one) counts as no cookie.
//!
//! With `[auth.passkeys]` (see [`crate::passkeys`]) users log in with a
//! passkey as well:
//! - `POST /auth/passkeys/register/options` and `POST /auth/passkeys/register`
//!   add a passkey for the logged-in user (only in a session from the
//!   identity provider whose authentication is at most
//!   `[auth.passkeys] register_max_auth_age_secs` old, with the CSRF token);
//! - `GET /auth/passkeys` lists them, `DELETE /auth/passkeys/{id}` removes one
//!   (with the same recent authentication as adding one);
//! - `POST /auth/passkeys/login/options` and `POST /auth/passkeys/login` log
//!   in with a passkey and start a session (new id, new CSRF token); the
//!   session ends when that passkey is removed.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Error, Principal, Result};
use phurax_http::Router;
use phurax_http::extract::{Query, Request, State};
use phurax_http::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use phurax_http::routing::{delete, get, post};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Verifier;
use crate::passkeys::{PasskeyConfig, Passkeys, Snapshot};

/// Binds a passkey login to the browser that asked for its challenge.
pub const PASSKEY_COOKIE: &str = "__Host-phurax-passkey";

/// Name of the session cookie.
pub const SESSION_COOKIE: &str = "__Host-phurax-session";
/// Name of the cookie that binds a login to the browser.
pub const LOGIN_COOKIE: &str = "__Host-phurax-login";
/// Header carrying the CSRF token on changing requests.
pub const CSRF_HEADER: &str = "x-csrf-token";

const LOGIN_TTL: Duration = Duration::from_secs(600);
/// Renew access tokens this long before they expire.
const REFRESH_MARGIN: u64 = 30;
/// `last_seen` is written at most this often (fewer store writes).
const TOUCH_INTERVAL: u64 = 60;
/// How long the principal of a session (passkey or identity-provider login)
/// is valid for long-lived connections (its `revalidate_at`): they close
/// then, as with a short access token, so a logout reaches them.
const SESSION_PRINCIPAL_SECS: u64 = 300;

/// `[auth.session]`.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionConfig {
    /// Turns cookie sessions on.
    pub enabled: bool,
    /// The OIDC client of the frontend.
    pub client_id: Option<String>,
    /// Its secret (confidential client; required outside dev/test).
    pub client_secret: Option<String>,
    /// Where the identity provider sends the browser back; a path such as
    /// `/auth/callback` is resolved against the request in dev/test only.
    pub redirect_uri: String,
    /// Where the browser goes after logging out.
    pub post_logout_redirect_uri: Option<String>,
    /// Requested scopes.
    pub scopes: String,
    /// Absolute session lifetime, in seconds.
    pub max_age_secs: u64,
    /// The session ends after this long without requests.
    pub idle_timeout_secs: u64,
    /// `memory` or `redis` (read by `phurax`).
    pub store: String,
    /// Sessions held at once by the memory store; with either store also
    /// the most pending logins and passkey challenges kept at once (when a
    /// new one would exceed it, the oldest of the client address holding
    /// the most is dropped).
    pub max_sessions: usize,
    /// Prefix of the endpoints.
    pub path: String,
    /// Pending logins and passkey challenges one client address (IPv6: its
    /// /64) may hold at once; a client over it drops its own oldest one,
    /// never another client's.
    pub max_pending_per_client: usize,
    /// Sessions one subject may hold at once (memory and Redis store); a
    /// new login over it ends that subject's oldest session.
    pub max_sessions_per_subject: usize,
    /// `true` sends the ID token as `id_token_hint` in the logout URL.
    /// Off by default: the logout URL goes through the browser, which
    /// should never see a token. Without it the identity provider may ask
    /// the user to confirm the logout.
    pub logout_id_token_hint: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: None,
            client_secret: None,
            redirect_uri: "/auth/callback".into(),
            post_logout_redirect_uri: None,
            scopes: "openid profile email".into(),
            max_age_secs: 8 * 3600,
            idle_timeout_secs: 1800,
            store: "memory".into(),
            max_sessions: 100_000,
            path: "/auth".into(),
            max_pending_per_client: 1_000,
            max_sessions_per_subject: 100,
            logout_id_token_hint: false,
        }
    }
}

impl std::fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "***"))
            .field("redirect_uri", &self.redirect_uri)
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl SessionConfig {
    /// Checks the settings; `dev_or_test` relaxes the URL rules.
    pub fn validate(&self, dev_or_test: bool) -> Result<()> {
        let err = |m: String| Err(Error::config(format!("auth.session: {m}")));
        if self.client_id.as_deref().is_none_or(str::is_empty) {
            return err("client_id is missing".into());
        }
        if self.idle_timeout_secs == 0 || self.max_age_secs < self.idle_timeout_secs {
            return err("idle_timeout_secs must be at least 1 and at most max_age_secs".into());
        }
        if !self.path.starts_with('/') || self.path.ends_with('/') || self.path.len() < 2 {
            return err(format!("path `{}` must look like /auth", self.path));
        }
        if !matches!(self.store.as_str(), "memory" | "redis") {
            return err(format!(
                "store `{}` is unknown (use \"memory\" or \"redis\")",
                self.store
            ));
        }
        if self.max_pending_per_client == 0 || self.max_sessions_per_subject == 0 {
            return err(
                "max_pending_per_client and max_sessions_per_subject must be at least 1".into(),
            );
        }
        if !dev_or_test {
            if let Some(after) = &self.post_logout_redirect_uri
                && !after.starts_with("https://")
            {
                return err(format!(
                    "post_logout_redirect_uri must be an absolute https URL outside dev/test \
                     (got `{after}`): a path would be completed from the request's Host header"
                ));
            }
            if !self.redirect_uri.starts_with("https://") {
                return err(format!(
                    "redirect_uri must be an absolute https URL outside dev/test (got `{}`)",
                    self.redirect_uri
                ));
            }
            if self.client_secret.as_deref().is_none_or(str::is_empty) {
                return err(
                    "client_secret is required outside dev/test: a backend-for-frontend is a \
                     confidential client (PHURAX_AUTH__SESSION__CLIENT_SECRET)"
                        .into(),
                );
            }
        } else if !self.redirect_uri.starts_with('/') && !self.redirect_uri.starts_with("http") {
            return err("redirect_uri must be a URL or a path".into());
        }
        Ok(())
    }
}

/// Where sessions and pending logins are kept. Values are opaque and
/// already encrypted; `take` must remove and return atomically.
pub trait SessionStore: Send + Sync + 'static {
    /// Stores `value` under `key` for `ttl`.
    fn put<'a>(&'a self, key: &'a str, value: Vec<u8>, ttl: Duration) -> BoxFuture<'a, Result<()>>;
    /// The value, `None` if unknown or expired.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;
    /// Removes and returns the value.
    fn take<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;
    /// Removes the value.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<()>>;
    /// Stores a pending ceremony (a login started but not finished, a
    /// passkey challenge) that anyone can create without logging in. A
    /// bounded store must keep these apart from sessions, so a flood of
    /// them never refuses a session; read back with `get` and `take`.
    fn put_pending<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        self.put(key, value, ttl)
    }
    /// Stores a long-lived record that is not a session (a registered
    /// passkey, its user). A bounded store keeps these apart from
    /// sessions, so records kept for months never refuse a login; read
    /// back, replaced and removed like a session.
    fn put_record<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        self.put(key, value, ttl)
    }
    /// Stores a new session of `subject` (a login). A bounded store keeps
    /// at most a few per subject, so one account cannot fill it.
    fn put_new_session<'a>(
        &'a self,
        key: &'a str,
        subject: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        let _ = subject;
        self.put(key, value, ttl)
    }
    /// Stores `value` under `key` for `ttl` only if `key` holds a value
    /// (not removed or expired meanwhile); `false` if it does not. Writes
    /// back a record read before (a touched session), so a record removed
    /// concurrently (a logout) is never stored again.
    ///
    /// The provided method reads, then writes: it is not atomic, and a
    /// removal between the two is still undone. Stores shared by
    /// concurrent requests must override it (Redis: `SET … XX`).
    fn put_if_exists<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            if self.get(key).await?.is_none() {
                return Ok(false);
            }
            self.put(key, value, ttl).await?;
            Ok(true)
        })
    }
    /// Stores `value` under `key` for `ttl` only if `key` holds no value;
    /// `false` if it does. Atomic: of concurrent calls for one key, also
    /// from other instances sharing the store, exactly one gets `true`.
    /// Remembers used DPoP proofs across instances (`[auth.dpop]
    /// replay_store`).
    ///
    /// The provided method refuses with an error: a read, then a write,
    /// would let two instances both accept the same proof. Stores shared by
    /// instances override it (Redis: `SET … NX`).
    fn put_if_absent<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool>> {
        let _ = (key, value, ttl);
        Box::pin(async {
            Err(Error::config(
                "this session store has no atomic put_if_absent: set auth.dpop.replay_store = \
                 \"memory\", or use auth.session.store = \"redis\"",
            ))
        })
    }
    /// Stores `value` under `key` for `ttl` only if `key` still holds
    /// `current` (compare-and-set); `false` if it was changed, removed or
    /// expired meanwhile. Writes back a record read and changed (a passkey
    /// and its user), so a concurrent change or removal is never lost.
    ///
    /// The provided method reads, compares, then writes: it is not atomic,
    /// and stores shared by concurrent requests must override it.
    fn replace<'a>(
        &'a self,
        key: &'a str,
        current: &'a [u8],
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            if self.get(key).await?.as_deref() != Some(current) {
                return Ok(false);
            }
            self.put(key, value, ttl).await?;
            Ok(true)
        })
    }
}

/// The client a pending login is counted for: a hash of the request's
/// client address (IPv6: its /64), `None` outside a request or without an
/// address. Stores use it to cap pending entries per client.
pub fn client_bucket() -> Option<String> {
    let ip = phurax_core::audit::client_ip()?;
    let bytes: Vec<u8> = match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets()[..8].to_vec(),
    };
    let mut h = Sha256::new();
    h.update(b"phurax-pending-client:");
    h.update(&bytes);
    Some(hex(&h.finalize()[..16]))
}

type Entries = HashMap<String, (Instant, Vec<u8>)>;

/// Sessions in the memory of this instance (one instance or sticky
/// sessions). Holds at most `max` sessions, and apart from them at most
/// `max` pending logins: when those are full the oldest pending login of
/// the client address holding the most is dropped, so anonymous login
/// requests can neither block sessions, nor stop new logins, nor (from
/// fewer than `max` addresses) drop another client's single login. One client address holds at most `per_client` pending
/// logins (over it, its own oldest is dropped) and one subject at most
/// `per_subject` sessions (a new login ends its oldest). When the sessions
/// are full, a login ends the oldest session of the subject holding the
/// most (if it holds at least two more than the one logging in), so
/// accounts filling the store at their share cannot lock others out.
/// Records that are no sessions (registered passkeys, kept 400 days) are
/// held apart, at most `max` of them, so they never refuse a login.
pub struct MemorySessionStore {
    max: usize,
    per_client: usize,
    per_subject: usize,
    entries: Mutex<Store>,
}

#[derive(Default)]
struct Store {
    sessions: Entries,
    pending: Entries,
    /// Long-lived records that are no sessions (registered passkeys and
    /// their users), bounded apart from sessions.
    records: Entries,
    /// Pending keys in the order they were stored (with their expiry, to
    /// skip ones replaced or taken since).
    order: VecDeque<(Instant, String)>,
    /// Pending keys per client bucket, oldest first (`""`: no client
    /// known). May hold keys taken or expired since.
    by_client: HashMap<String, VecDeque<(Instant, String)>>,
    /// The client buckets by the length of their `by_client` list, to find
    /// the client holding the most.
    sizes: BTreeSet<(usize, String)>,
    /// Session keys per subject, oldest first.
    by_subject: HashMap<String, VecDeque<String>>,
}

impl Store {
    /// Records that the list of `bucket` changed from `before` entries.
    fn resized(&mut self, bucket: &str, before: usize) {
        let now = self.by_client.get(bucket).map_or(0, VecDeque::len);
        self.sizes.remove(&(before, bucket.to_string()));
        if now == 0 {
            self.by_client.remove(bucket);
        } else {
            self.sizes.insert((now, bucket.to_string()));
        }
    }

    /// Drops the oldest pending entry of the client holding the most, so a
    /// flood from many addresses drops its own entries before a client's
    /// single login. One step: a key taken or expired since only leaves its
    /// list. `false` if no client holds any.
    fn drop_from_largest(&mut self) -> bool {
        let Some((before, bucket)) = self.sizes.last().cloned() else {
            return false;
        };
        if let Some((at, old)) = self
            .by_client
            .get_mut(&bucket)
            .and_then(VecDeque::pop_front)
            && self.pending.get(&old).is_some_and(|(e, _)| *e == at)
        {
            self.pending.remove(&old);
        }
        self.resized(&bucket, before);
        true
    }
}

impl Store {
    /// The store is full and a subject holding `held` sessions logs in:
    /// ends the oldest session of the subject holding the most, if that is
    /// at least two more than `held`. Accounts that together fill the store
    /// at their per-subject share thus give up their own sessions to new
    /// users (everybody converges on an equal share), while a lone session
    /// is never ended for another subject's first. `false` if no subject
    /// holds that many. One pass over the subjects (only when full).
    fn drop_from_largest_subject(&mut self, held: usize) -> bool {
        let sessions = &self.sessions;
        let mut largest: Option<(usize, &String)> = None;
        self.by_subject.retain(|_, keys| {
            keys.retain(|k| sessions.contains_key(k));
            !keys.is_empty()
        });
        for (subject, keys) in &self.by_subject {
            if largest.is_none_or(|(n, _)| keys.len() > n) {
                largest = Some((keys.len(), subject));
            }
        }
        let Some((n, subject)) = largest else {
            return false;
        };
        if n < held + 2 {
            return false;
        }
        let subject = subject.clone();
        if let Some(old) = self
            .by_subject
            .get_mut(&subject)
            .and_then(VecDeque::pop_front)
        {
            self.sessions.remove(&old);
        }
        true
    }
}

impl MemorySessionStore {
    /// A store for at most `max` sessions and `max` pending logins.
    pub fn new(max: usize) -> Self {
        let max = max.max(1);
        let defaults = SessionConfig::default();
        Self {
            max,
            per_client: defaults.max_pending_per_client,
            per_subject: defaults.max_sessions_per_subject,
            entries: Mutex::new(Store::default()),
        }
    }

    /// Caps pending logins per client address and sessions per subject.
    pub fn with_limits(mut self, per_client: usize, per_subject: usize) -> Self {
        self.per_client = per_client.max(1);
        self.per_subject = per_subject.max(1);
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl SessionStore for MemorySessionStore {
    fn put<'a>(&'a self, key: &'a str, value: Vec<u8>, ttl: Duration) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut store = self.lock();
            let entries = &mut store.sessions;
            if entries.len() >= self.max && !entries.contains_key(key) {
                entries.retain(|_, (expires, _)| *expires > now);
                if entries.len() >= self.max {
                    return Err(Error::unavailable(
                        "too many sessions: raise auth.session.max_sessions or use store = \"redis\"",
                    ));
                }
            }
            entries.insert(key.to_string(), (now + ttl, value));
            Ok(())
        })
    }

    fn put_record<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut store = self.lock();
            let records = &mut store.records;
            if records.len() >= self.max && !records.contains_key(key) {
                records.retain(|_, (expires, _)| *expires > now);
                if records.len() >= self.max {
                    return Err(Error::unavailable(
                        "too many passkeys: raise auth.session.max_sessions or use store = \"redis\"",
                    ));
                }
            }
            records.insert(key.to_string(), (now + ttl, value));
            Ok(())
        })
    }

    fn put_pending<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let expires = now + ttl;
            let mut guard = self.lock();
            let store = &mut *guard;
            store.pending.insert(key.to_string(), (expires, value));
            store.order.push_back((expires, key.to_string()));
            // One client over its share drops its own oldest entries.
            let bucket = client_bucket();
            let cap = if bucket.is_some() {
                self.per_client
            } else {
                // Not one client: only keys taken since are cleared.
                2 * self.max + 16
            };
            let bucket = bucket.unwrap_or_default();
            let pending = &mut store.pending;
            let mine = store.by_client.entry(bucket.clone()).or_default();
            let before = mine.len();
            mine.push_back((expires, key.to_string()));
            if mine.len() > cap {
                mine.retain(|(at, k)| pending.get(k).is_some_and(|(e, _)| e == at && *e > now));
            }
            while !bucket.is_empty() && mine.len() > cap {
                let Some((at, old)) = mine.pop_front() else {
                    break;
                };
                if pending.get(&old).is_some_and(|(e, _)| *e == at) {
                    pending.remove(&old);
                }
            }
            store.resized(&bucket, before);
            if store.by_client.len() > 2 * self.max + 16 {
                let pending = &store.pending;
                store.by_client.retain(|_, keys| {
                    keys.retain(|(at, k)| pending.get(k).is_some_and(|(e, _)| e == at));
                    !keys.is_empty()
                });
                store.sizes = store
                    .by_client
                    .iter()
                    .map(|(bucket, keys)| (keys.len(), bucket.clone()))
                    .collect();
            }
            // Over the limit: drop expired, then the oldest pending login of
            // the client holding the most (never a lone login of a client
            // while others hold more).
            while store.pending.len() > self.max {
                let Some((at, old)) = store.order.front() else {
                    break;
                };
                match store.pending.get(old) {
                    Some((e, _)) if e == at && *e > now => break,
                    Some((e, _)) if e == at => {
                        let old = old.clone();
                        store.pending.remove(&old);
                    }
                    _ => {}
                }
                store.order.pop_front();
            }
            while store.pending.len() > self.max {
                if store.drop_from_largest() {
                    continue;
                }
                let Some((at, old)) = store.order.pop_front() else {
                    break;
                };
                if store.pending.get(&old).is_some_and(|(e, _)| *e == at) {
                    store.pending.remove(&old);
                }
            }
            // Keys taken or replaced leave stale entries in `order`.
            if store.order.len() > 2 * self.max + 16 {
                let pending = &store.pending;
                store
                    .order
                    .retain(|(at, k)| pending.get(k).is_some_and(|(e, _)| e == at));
            }
            Ok(())
        })
    }

    fn put_new_session<'a>(
        &'a self,
        key: &'a str,
        subject: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut guard = self.lock();
            let store = &mut *guard;
            let sessions = &mut store.sessions;
            let mine = store.by_subject.entry(subject.to_string()).or_default();
            mine.retain(|k| sessions.get(k).is_some_and(|(e, _)| *e > now));
            // The subject's oldest sessions make room for the new one.
            while mine.len() >= self.per_subject {
                let Some(old) = mine.pop_front() else {
                    break;
                };
                sessions.remove(&old);
            }
            let held = mine.len();
            if sessions.len() >= self.max && !sessions.contains_key(key) {
                sessions.retain(|_, (expires, _)| *expires > now);
                if sessions.len() >= self.max && !store.drop_from_largest_subject(held) {
                    return Err(Error::unavailable(
                        "too many sessions: raise auth.session.max_sessions or use store = \"redis\"",
                    ));
                }
            }
            store
                .by_subject
                .entry(subject.to_string())
                .or_default()
                .push_back(key.to_string());
            if store.by_subject.len() > 2 * self.max + 16 {
                let sessions = &store.sessions;
                store.by_subject.retain(|_, keys| {
                    keys.retain(|k| sessions.contains_key(k));
                    !keys.is_empty()
                });
            }
            store.sessions.insert(key.to_string(), (now + ttl, value));
            Ok(())
        })
    }

    fn put_if_exists<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut guard = self.lock();
            let store = &mut *guard;
            let entry = match store.sessions.get_mut(key) {
                Some(entry) => Some(entry),
                None => store.records.get_mut(key),
            };
            match entry {
                Some(entry) if entry.0 > now => {
                    *entry = (now + ttl, value);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn replace<'a>(
        &'a self,
        key: &'a str,
        current: &'a [u8],
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut guard = self.lock();
            let store = &mut *guard;
            let entry = match store.sessions.get_mut(key) {
                Some(entry) => Some(entry),
                None => store.records.get_mut(key),
            };
            match entry {
                Some(entry) if entry.0 > now && entry.1 == current => {
                    *entry = (now + ttl, value);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let store = self.lock();
            Ok(store
                .sessions
                .get(key)
                .or_else(|| store.pending.get(key))
                .or_else(|| store.records.get(key))
                .filter(|(expires, _)| *expires > Instant::now())
                .map(|(_, v)| v.clone()))
        })
    }

    fn take<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let mut store = self.lock();
            let found = store
                .sessions
                .remove(key)
                .or_else(|| store.pending.remove(key))
                .or_else(|| store.records.remove(key));
            Ok(found
                .filter(|(expires, _)| *expires > Instant::now())
                .map(|(_, v)| v))
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut store = self.lock();
            store.sessions.remove(key);
            store.pending.remove(key);
            store.records.remove(key);
            Ok(())
        })
    }
}

// ------------------------------------------------------------------ crypto

fn random(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("the operating system's random generator failed");
    URL_SAFE_NO_PAD.encode(buf)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The store key for a secret (cookie value or login state): a hash, so the
/// store never holds the secret.
fn store_key(kind: &str, secret: &str) -> String {
    format!("{kind}:{}", session_ref(secret))
}

/// The hash of a session id the store keys it by: what a principal of the
/// session carries (claim [`SESSION_CLAIM`]) so that work running as it
/// later can ask whether the session still holds. It is not the cookie and
/// does not lead to it.
fn session_ref(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"phurax-session-id:");
    h.update(secret.as_bytes());
    hex(&h.finalize())
}

/// Claim of a session's principal: its [`session_ref`].
const SESSION_CLAIM: &str = "phurax_session";
/// Claim of a passkey session's principal: the passkey's credential id.
const PASSKEY_CLAIM: &str = "phurax_passkey";

fn cipher(secret: &str) -> LessSafeKey {
    let mut h = Sha256::new();
    h.update(b"phurax-session-key:");
    h.update(secret.as_bytes());
    let key = h.finalize();
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).expect("a 32-byte key"))
}

fn seal(secret: &str, plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("the operating system's random generator failed");
    let mut data = plain.to_vec();
    cipher(secret)
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
        .expect("sealing cannot fail for in-memory data");
    let mut out = nonce.to_vec();
    out.extend(data);
    out
}

fn open(secret: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < NONCE_LEN {
        return None;
    }
    let (nonce, data) = sealed.split_at(NONCE_LEN);
    let mut data = data.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let plain = cipher(secret)
        .open_in_place(nonce, Aad::empty(), &mut data)
        .ok()?;
    Some(plain.to_vec())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

// ------------------------------------------------------------------- state

#[derive(Serialize, Deserialize)]
struct Record {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    access_expires: u64,
    created: u64,
    last_seen: u64,
    csrf: String,
    /// A passkey session: who it runs as (no tokens then).
    #[serde(default)]
    passkey: Option<Snapshot>,
    /// The passkey a passkey session was started with: removing it ends
    /// the session.
    #[serde(default)]
    passkey_credential: Option<String>,
    /// When the user authenticated at the identity provider, as the login's
    /// tokens said (`auth_time` of the access or the verified ID token).
    #[serde(default)]
    auth_time: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct PendingLogin {
    verifier: String,
    return_to: String,
    redirect_uri: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    id_token: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Endpoints {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    end_session_endpoint: Option<String>,
}

/// Facts about the current session, next to its [`Principal`] in the
/// request extensions.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    /// The CSRF token for changing requests.
    pub csrf_token: String,
    /// Seconds until the session ends at the latest.
    pub expires_in_secs: u64,
    /// The session started with a passkey, not at the identity provider.
    pub via_passkey: bool,
    /// When the user last authenticated at the identity provider (Unix
    /// seconds): the `auth_time` of the access token or of the ID token of
    /// the login, not later than the login; 0 when no token said (never
    /// recent: a single sign-on without a password does not count).
    pub authenticated_at: u64,
}

/// Cookie sessions: the login endpoints and the middleware.
pub struct Sessions {
    cfg: SessionConfig,
    issuer: String,
    store: Arc<dyn SessionStore>,
    verifier: Arc<Verifier>,
    http: reqwest::Client,
    allow_http: bool,
    endpoints: tokio::sync::OnceCell<Endpoints>,
    /// One refresh at a time per session (in this instance).
    refreshing: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    passkeys: Option<Passkeys>,
}

impl Sessions {
    /// Whether the session a principal of this session middleware was made
    /// from still holds: not logged out, not past its idle or maximum
    /// lifetime (the store drops it then), and for a passkey session its
    /// passkey not removed and the user's roles, tenant and permissions
    /// unchanged by a newer identity-provider login. `None` for principals of
    /// other credentials.
    pub async fn principal_still_valid(&self, principal: &Principal) -> Result<Option<bool>> {
        let Some(reference) = principal.claims.get(SESSION_CLAIM) else {
            return Ok(None);
        };
        let Some(reference) = reference
            .as_str()
            .filter(|r| r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            return Ok(Some(false));
        };
        if self
            .store
            .get(&format!("session:{reference}"))
            .await?
            .is_none()
        {
            return Ok(Some(false));
        }
        if let Some(credential) = principal.claims.get(PASSKEY_CLAIM) {
            let current = match (&self.passkeys, credential.as_str()) {
                (Some(passkeys), Some(credential)) => {
                    passkeys
                        .active_snapshot(&principal.subject, credential)
                        .await?
                }
                _ => None,
            };
            // A newer identity-provider login changed the user's roles,
            // tenant or permissions: the rights this principal carries no
            // longer hold (the session itself goes on with the new ones).
            let holds = current.is_some_and(|c| c.grants_same_as(principal));
            return Ok(Some(holds));
        }
        Ok(Some(true))
    }

    /// Reaches the identity provider as `[network]` says (egress proxy,
    /// internal certificate authorities).
    pub fn with_network(mut self, network: &phurax_core::NetworkConfig) -> Result<Self> {
        self.http = crate::idp_client(self.allow_http, network)?;
        Ok(self)
    }

    /// Sessions for the identity provider `issuer`, verified by `verifier`.
    /// `allow_http` only in dev/test.
    pub fn new(
        cfg: SessionConfig,
        issuer: &str,
        verifier: Arc<Verifier>,
        store: Arc<dyn SessionStore>,
        allow_http: bool,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .https_only(!allow_http)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            cfg,
            issuer: issuer.trim_end_matches('/').to_string(),
            store,
            verifier,
            http,
            allow_http,
            endpoints: tokio::sync::OnceCell::new(),
            refreshing: Mutex::new(HashMap::new()),
            passkeys: None,
        }
    }

    /// Adds passkey logins (`[auth.passkeys]`), kept in the session store.
    pub fn with_passkeys(mut self, cfg: PasskeyConfig) -> Result<Self> {
        if cfg.enabled {
            self.passkeys = Some(Passkeys::new(cfg, self.store.clone(), self.allow_http)?);
        }
        Ok(self)
    }

    async fn endpoints(&self) -> Result<&Endpoints> {
        self.endpoints
            .get_or_try_init(|| async {
                let url = format!("{}/.well-known/openid-configuration", self.issuer);
                let fail = |why: String| {
                    tracing::warn!(%url, why, "OIDC discovery for sessions failed");
                    Error::unavailable("the identity provider is not reachable")
                };
                let res = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                    .map_err(|e| fail(e.to_string()))?;
                let d: Endpoints = crate::read_capped(res, crate::MAX_IDP_DOCUMENT)
                    .await
                    .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
                    .map_err(fail)?;
                if d.issuer.trim_end_matches('/') != self.issuer {
                    return Err(fail(format!("discovery names issuer {}", d.issuer)));
                }
                for url in [&d.authorization_endpoint, &d.token_endpoint]
                    .into_iter()
                    .chain(d.end_session_endpoint.as_ref())
                {
                    if !self.allow_http && !url.starts_with("https://") {
                        return Err(fail(format!("{url} is not https")));
                    }
                }
                Ok(d)
            })
            .await
    }

    fn redirect_uri(&self, headers: &HeaderMap) -> Result<String> {
        absolute(&self.cfg.redirect_uri, headers)
    }

    /// The routes under `path`.
    pub fn routes(self: &Arc<Self>) -> Router {
        let p = &self.cfg.path;
        let router = Router::new()
            .route(&format!("{p}/login"), get(login))
            .route(&format!("{p}/callback"), get(callback))
            .route(&format!("{p}/session"), get(session_info))
            .route(&format!("{p}/logout"), post(logout));
        let router = if self.passkeys.is_some() {
            router
                .route(&format!("{p}/passkeys"), get(passkey_list))
                .route(&format!("{p}/passkeys/{{id}}"), delete(passkey_remove))
                .route(
                    &format!("{p}/passkeys/register/options"),
                    post(passkey_register_options),
                )
                .route(&format!("{p}/passkeys/register"), post(passkey_register))
                .route(
                    &format!("{p}/passkeys/login/options"),
                    post(passkey_login_options),
                )
                .route(&format!("{p}/passkeys/login"), post(passkey_login))
        } else {
            router
        };
        router.with_state(self.clone())
    }

    async fn load(&self, id: &str) -> Result<Option<Record>> {
        let Some(sealed) = self.store.get(&store_key("session", id)).await? else {
            return Ok(None);
        };
        Ok(open(id, &sealed).and_then(|plain| serde_json::from_slice(&plain).ok()))
    }

    /// Writes back a session read before; `false` if it was ended (logged
    /// out, expired) meanwhile: it is not stored again then.
    async fn save(&self, id: &str, record: &Record) -> Result<bool> {
        let plain = serde_json::to_vec(record).map_err(Error::internal)?;
        let left = (record.created + self.cfg.max_age_secs).saturating_sub(now());
        let ttl = left.min(self.cfg.idle_timeout_secs).max(1);
        self.store
            .put_if_exists(
                &store_key("session", id),
                seal(id, &plain),
                Duration::from_secs(ttl),
            )
            .await
    }

    /// Stores a new session of `subject` (a login).
    async fn create(&self, id: &str, subject: &str, record: &Record) -> Result<()> {
        let plain = serde_json::to_vec(record).map_err(Error::internal)?;
        let ttl = self.cfg.idle_timeout_secs.min(self.cfg.max_age_secs).max(1);
        self.store
            .put_new_session(
                &store_key("session", id),
                subject,
                seal(id, &plain),
                Duration::from_secs(ttl),
            )
            .await
    }

    /// When the user authenticated at the identity provider, as the tokens
    /// of a login say: `auth_time` of the access token, or of the ID token
    /// once verified (this issuer, this client, the same subject; with
    /// `?reauth=true` the identity provider must send it, as `max_age` is
    /// asked). `None` if neither says.
    async fn login_auth_time(&self, access: &Principal, id_token: Option<&str>) -> Option<u64> {
        let from_access = access
            .claims
            .get("auth_time")
            .and_then(serde_json::Value::as_u64);
        let mut from_id = None;
        if let Some(token) = id_token {
            let client_id = self.cfg.client_id.as_deref().unwrap_or_default();
            match self.verifier.verify_id_token(token, client_id).await {
                Ok(claims) if claims.get("sub") == access.claims.get("sub") => {
                    from_id = claims.get("auth_time").and_then(serde_json::Value::as_u64);
                }
                Ok(_) => {
                    tracing::warn!(target: "phurax::audit", action = "login.id_token_refused", "ID token of another subject than the access token ignored");
                }
                Err(crate::Rejected(reason)) => {
                    tracing::warn!(target: "phurax::audit", action = "login.id_token_refused", reason = %phurax_core::log::text(&reason), "ID token not accepted: its auth_time is ignored");
                }
            }
        }
        from_access.into_iter().chain(from_id).max()
    }

    async fn token_request(&self, form: &[(&str, &str)]) -> Result<TokenResponse> {
        let endpoints = self.endpoints().await?;
        let client_id = self.cfg.client_id.as_deref().unwrap_or_default();
        let mut pairs: Vec<(&str, &str)> = form.to_vec();
        let mut req = self.http.post(&endpoints.token_endpoint);
        match self.cfg.client_secret.as_deref().filter(|s| !s.is_empty()) {
            Some(secret) => req = req.basic_auth(form_encode(client_id), Some(form_encode(secret))),
            None => pairs.push(("client_id", client_id)),
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        let res = req
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "token endpoint not reachable");
                Error::unavailable("the identity provider is not reachable")
            })?;
        let status = res.status();
        // An answer too large for a token response is no token response:
        // not buffered, and the session is kept like on an outage.
        let bytes = crate::read_capped(res, crate::MAX_TOKEN_RESPONSE)
            .await
            .map_err(|why| {
                tracing::warn!(
                    status = status.as_u16(),
                    why,
                    "token endpoint answer unreadable"
                );
                Error::unavailable("the identity provider is not reachable")
            })?;
        // An outage or rate limit of the identity provider is no refusal: a
        // refresh then keeps the session (only a refusal ends it).
        if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            tracing::warn!(status = status.as_u16(), "token endpoint unavailable");
            return Err(Error::unavailable("the identity provider is not reachable"));
        }
        if !status.is_success() {
            let code = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v["error"].as_str().map(String::from))
                .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_graphic()))
                .unwrap_or_default();
            tracing::warn!(status = status.as_u16(), error = %code, "token request refused");
            return Err(Error::unauthorized("the login could not be completed"));
        }
        // A success answer that is no token response (an error page of a
        // proxy in front of the identity provider) is no refusal either.
        let t: TokenResponse = serde_json::from_slice(&bytes).map_err(|_| {
            tracing::warn!(
                status = status.as_u16(),
                "token endpoint answered no token response"
            );
            Error::unavailable("the identity provider answered no token response")
        })?;
        if !t.token_type.eq_ignore_ascii_case("bearer") || t.access_token.is_empty() {
            return Err(Error::unauthorized("the login could not be completed"));
        }
        Ok(t)
    }

    /// The session's principal, renewing its access token if needed.
    async fn principal(&self, id: &str) -> Result<Option<(Principal, SessionInfo)>> {
        let Some(mut record) = self.load(id).await? else {
            return Ok(None);
        };
        let t = now();
        if t >= record.created + self.cfg.max_age_secs
            || t >= record.last_seen + self.cfg.idle_timeout_secs
        {
            self.store.delete(&store_key("session", id)).await?;
            return Ok(None);
        }
        if let Some(snapshot) = &record.passkey {
            // A removed passkey ends the sessions it started. The session
            // runs as the user's current snapshot, not the one of its own
            // login: a newer identity-provider login (a demotion, a tenant
            // move) reaches running passkey sessions at their next request.
            let current = match (&self.passkeys, &record.passkey_credential) {
                (Some(passkeys), Some(credential)) => {
                    passkeys
                        .active_snapshot(snapshot.subject(), credential)
                        .await?
                }
                _ => None,
            };
            // So does one whose identity-provider login is older than
            // `snapshot_max_age_secs` (`active_snapshot` checks it).
            let Some(current) = current else {
                tracing::info!(target: "phurax::audit", action = "session.passkey_ended", "session ended: its passkey was removed or its identity-provider login is too old");
                self.store.delete(&store_key("session", id)).await?;
                return Ok(None);
            };
            let mut principal = current.principal();
            if t >= record.last_seen + TOUCH_INTERVAL {
                record.last_seen = t;
                if !self.save(id, &record).await? {
                    return Ok(None);
                }
            }
            // Like an access token, the principal must be checked again
            // soon: WebSockets and WebTransport sessions opened with it close
            // then, so a logout or a removed passkey reaches them within
            // minutes (the client reconnects with the session if it still
            // holds). It is not an `exp`: the session itself lasts longer,
            // and a paused agent run of this caller is not cut to minutes.
            let snapshot_expires = self
                .passkeys
                .as_ref()
                .map_or(t, |p| p.snapshot_expires(&current));
            let check = self.revalidate_at(&record, t).min(snapshot_expires);
            principal.claims["revalidate_at"] = serde_json::json!(check);
            principal.claims[SESSION_CLAIM] = serde_json::json!(session_ref(id));
            if let Some(credential) = &record.passkey_credential {
                principal.claims[PASSKEY_CLAIM] = serde_json::json!(credential);
            }
            let info = SessionInfo {
                csrf_token: record.csrf.clone(),
                expires_in_secs: (record.created + self.cfg.max_age_secs).saturating_sub(t),
                via_passkey: true,
                authenticated_at: 0,
            };
            return Ok(Some((principal, info)));
        }
        if t + REFRESH_MARGIN >= record.access_expires {
            let Some(r) = self.refresh(id).await? else {
                return Ok(None);
            };
            record = r;
        }
        let mut principal = match self.verifier.verify_checked(&record.access_token).await {
            Ok(p) => p,
            Err(crate::Unverified::Invalid(crate::Rejected(reason))) => {
                tracing::debug!(reason = %phurax_core::log::text(&reason), "session token rejected");
                self.store.delete(&store_key("session", id)).await?;
                return Ok(None);
            }
            // An identity-provider outage says nothing about the token: the
            // request fails, the session stays for when the keys are back.
            Err(crate::Unverified::KeysUnavailable(crate::Rejected(reason))) => {
                tracing::warn!(reason = %phurax_core::log::text(&reason), "session token not checked: signing keys unavailable");
                return Err(Error::unavailable("the identity provider is not reachable"));
            }
        };
        if t >= record.last_seen + TOUCH_INTERVAL {
            record.last_seen = t;
            if !self.save(id, &record).await? {
                return Ok(None);
            }
        }
        if principal.claims.is_object() {
            principal.claims[SESSION_CLAIM] = serde_json::json!(session_ref(id));
            // As for passkey sessions: streams opened with the session close
            // within minutes (and at its idle or absolute end), not at the
            // access token's `exp`, so a logout reaches them.
            let check = principal
                .claims
                .get("revalidate_at")
                .and_then(serde_json::Value::as_u64)
                .map_or(self.revalidate_at(&record, t), |c| {
                    c.min(self.revalidate_at(&record, t))
                });
            principal.claims["revalidate_at"] = serde_json::json!(check);
        }
        let info = SessionInfo {
            csrf_token: record.csrf.clone(),
            expires_in_secs: (record.created + self.cfg.max_age_secs).saturating_sub(t),
            via_passkey: false,
            authenticated_at: principal
                .claims
                .get("auth_time")
                .and_then(serde_json::Value::as_u64)
                .into_iter()
                .chain(record.auth_time)
                .max()
                .map_or(0, |a| a.min(record.created)),
        };
        Ok(Some((principal, info)))
    }

    /// When the principal of a session must be checked again (its
    /// `revalidate_at` claim): the session's absolute or idle end, at most
    /// [`SESSION_PRINCIPAL_SECS`] from `t`.
    fn revalidate_at(&self, record: &Record, t: u64) -> u64 {
        (record.created + self.cfg.max_age_secs)
            .min(record.last_seen + self.cfg.idle_timeout_secs)
            .min(t + SESSION_PRINCIPAL_SECS)
    }

    /// Renews the access token; `None` ends the session.
    async fn refresh(&self, id: &str) -> Result<Option<Record>> {
        let lock = {
            let mut map = self.refreshing.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() > 10_000 {
                map.retain(|_, l| Arc::strong_count(l) > 1);
            }
            map.entry(store_key("session", id)).or_default().clone()
        };
        let _guard = lock.lock().await;
        // Another request may have renewed it while this one waited.
        let Some(mut record) = self.load(id).await? else {
            return Ok(None);
        };
        if now() + REFRESH_MARGIN < record.access_expires {
            return Ok(Some(record));
        }
        let Some(refresh) = record.refresh_token.clone() else {
            self.store.delete(&store_key("session", id)).await?;
            return Ok(None);
        };
        match self
            .token_request(&[("grant_type", "refresh_token"), ("refresh_token", &refresh)])
            .await
        {
            Ok(t) => {
                record.access_token = t.access_token;
                record.access_expires = now() + t.expires_in.unwrap_or(300);
                if t.refresh_token.is_some() {
                    record.refresh_token = t.refresh_token;
                }
                if t.id_token.is_some() {
                    record.id_token = t.id_token;
                }
                if !self.save(id, &record).await? {
                    return Ok(None);
                }
                Ok(Some(record))
            }
            Err(e) if e.status() == StatusCode::UNAUTHORIZED => {
                tracing::info!(target: "phurax::audit", action = "session.refresh_refused", "session ended: refresh refused");
                self.store.delete(&store_key("session", id)).await?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

fn form_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// An absolute URL for a configured URL or path (paths only in dev/test:
/// the configuration check refuses them elsewhere).
fn absolute(configured: &str, headers: &HeaderMap) -> Result<String> {
    if !configured.starts_with('/') {
        return Ok(configured.to_string());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| {
            !h.is_empty()
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        })
        .ok_or_else(|| Error::bad_request("missing or invalid Host header"))?;
    Ok(format!("http://{host}{configured}"))
}

/// The cookie `name`; `None` if absent or sent more than once. A `__Host-`
/// cookie has one place in a browser, so a second one was tossed in (by a
/// sibling subdomain, or as a nameless cookie whose value spells the name,
/// which older browsers send the same way): which is real is unknown.
///
/// A nameless pair (`=__Host-x=v`) whose value spells a `__Host-` or
/// `__Secure-` cookie is such a toss too: no browser sets one, so while it is
/// in the header no prefixed cookie is read. (A browser that sends a nameless
/// cookie as its bare value, `__Host-x=v`, is indistinguishable from the real
/// cookie; current browsers refuse to store one whose value has the prefix.)
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    let mut count = 0;
    let mut tossed = false;
    for pair in headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
    {
        let Some((k, v)) = pair.trim().split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k == name {
            count += 1;
            found = Some(v);
        } else if k.is_empty() && spells_prefixed_cookie(v) {
            tossed = true;
        }
    }
    if tossed && has_cookie_prefix(name) {
        tracing::warn!(target: "phurax::audit", action = "cookie.ambiguous", cookie = name, "nameless cookie spelling a prefixed cookie: ignored");
        return None;
    }
    if count > 1 {
        tracing::warn!(target: "phurax::audit", action = "cookie.ambiguous", cookie = name, "cookie sent more than once: ignored");
        return None;
    }
    found.filter(|v| !v.is_empty() && v.len() <= 128)
}

/// Whether `name` starts with `__Host-` or `__Secure-`, in any ASCII case
/// (RFC 6265bis compares the prefixes case-insensitively).
fn has_cookie_prefix(name: &str) -> bool {
    ["__Host-", "__Secure-"].iter().any(|p| {
        name.get(..p.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(p))
    })
}

/// Whether the value of a nameless cookie reads as `__Host-…=` or
/// `__Secure-…=`: a server that splits at the first `=` would take it for
/// that cookie.
fn spells_prefixed_cookie(value: &str) -> bool {
    value
        .split_once('=')
        .is_some_and(|(spelled, _)| has_cookie_prefix(spelled.trim()))
}

fn set_cookie(res: &mut Response, name: &str, value: &str, max_age: u64) {
    let c = format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
}

fn clear_cookie(res: &mut Response, name: &str) {
    set_cookie(res, name, "", 0);
}

fn no_store(res: &mut Response) {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// A local path to return to after the login: never another site.
fn safe_return_to(value: Option<&str>) -> Option<String> {
    let v = value.unwrap_or("/");
    let ok = v.starts_with('/')
        && !v.starts_with("//")
        && !v.starts_with("/\\")
        && v.len() <= 2048
        && v.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    ok.then(|| v.to_string())
}

fn redirect(to: &str, status: StatusCode) -> Response {
    let mut res = status.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    no_store(&mut res);
    res
}

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
    /// `true` asks the identity provider to authenticate the user again.
    #[serde(default)]
    reauth: bool,
}

async fn login(
    State(s): State<Arc<Sessions>>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Result<Response> {
    let return_to = safe_return_to(q.return_to.as_deref())
        .ok_or_else(|| Error::bad_request("return_to must be a local path"))?;
    let endpoints = s.endpoints().await?;
    let redirect_uri = s.redirect_uri(&headers)?;
    let state = random(32);
    let verifier = random(32);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let pending = serde_json::to_vec(&PendingLogin {
        verifier,
        return_to,
        redirect_uri: redirect_uri.clone(),
    })
    .map_err(Error::internal)?;
    s.store
        .put_pending(
            &store_key("login", &state),
            seal(&state, &pending),
            LOGIN_TTL,
        )
        .await?;
    let mut url = reqwest::Url::parse(&endpoints.authorization_endpoint)
        .map_err(|_| Error::unavailable("the identity provider is not reachable"))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", s.cfg.client_id.as_deref().unwrap_or_default())
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &s.cfg.scopes)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    if q.reauth {
        url.query_pairs_mut()
            .append_pair("max_age", "0")
            .append_pair("prompt", "login");
    }
    let mut res = redirect(url.as_str(), StatusCode::FOUND);
    set_cookie(&mut res, LOGIN_COOKIE, &state, LOGIN_TTL.as_secs());
    Ok(res)
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(s): State<Arc<Sessions>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response> {
    let state = q.state.as_deref().unwrap_or_default();
    let bound = cookie(&headers, LOGIN_COOKIE).unwrap_or_default();
    if state.is_empty() || !constant_time_eq(state.as_bytes(), bound.as_bytes()) {
        tracing::warn!(target: "phurax::audit", action = "login.refused", "login refused: state does not match this browser");
        return Err(Error::bad_request(
            "the login was not started in this browser: start it again",
        ));
    }
    let pending = s
        .store
        .take(&store_key("login", state))
        .await?
        .and_then(|sealed| open(state, &sealed))
        .and_then(|plain| serde_json::from_slice::<PendingLogin>(&plain).ok())
        .ok_or_else(|| Error::bad_request("the login expired: start it again"))?;
    if let Some(error) = q.error {
        let error: String = error
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(64)
            .collect();
        tracing::info!(target: "phurax::audit", action = "login.refused", %error, "login refused by the identity provider");
        return Err(Error::unauthorized(format!("login failed: {error}")));
    }
    let code = q
        .code
        .filter(|c| !c.is_empty() && c.len() <= 4096)
        .ok_or_else(|| Error::bad_request("the login answer has no code"))?;
    let t = s
        .token_request(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &pending.redirect_uri),
            ("code_verifier", &pending.verifier),
        ])
        .await?;
    let principal = s.verifier.verify_checked(&t.access_token).await.map_err(|e| match e {
        crate::Unverified::Invalid(crate::Rejected(reason)) => {
            tracing::warn!(target: "phurax::audit", action = "login.refused", reason = %phurax_core::log::text(&reason), "login refused: the access token is not accepted");
            Error::unauthorized("the login could not be completed")
        }
        crate::Unverified::KeysUnavailable(crate::Rejected(reason)) => {
            tracing::warn!(reason = %phurax_core::log::text(&reason), "login not completed: signing keys unavailable");
            Error::unavailable("the identity provider is not reachable")
        }
    })?;
    // A new id for every login: a cookie planted before cannot be upgraded.
    if let Some(old) = cookie(&headers, SESSION_COOKIE) {
        s.store.delete(&store_key("session", old)).await?;
    }
    let auth_time = s.login_auth_time(&principal, t.id_token.as_deref()).await;
    let id = random(32);
    let created = now();
    let record = Record {
        access_token: t.access_token,
        refresh_token: t.refresh_token,
        id_token: t.id_token,
        access_expires: created + t.expires_in.unwrap_or(300),
        created,
        last_seen: created,
        csrf: random(32),
        passkey: None,
        passkey_credential: None,
        auth_time,
    };
    s.create(&id, &principal.subject, &record).await?;
    if let Some(passkeys) = &s.passkeys {
        passkeys.refresh(&principal).await?;
    }
    tracing::info!(target: "phurax::audit", action = "login", subject = %phurax_core::log::text(&principal.subject), "session login");
    let mut res = redirect(&pending.return_to, StatusCode::SEE_OTHER);
    set_cookie(&mut res, SESSION_COOKIE, &id, s.cfg.max_age_secs);
    clear_cookie(&mut res, LOGIN_COOKIE);
    Ok(res)
}

async fn session_info(
    principal: Option<phurax_http::Extension<Principal>>,
    info: Option<phurax_http::Extension<SessionInfo>>,
) -> Response {
    let body = match (principal, info) {
        (Some(p), Some(i)) => serde_json::json!({
            "authenticated": true,
            "subject": p.subject,
            "name": p.name,
            "roles": p.roles,
            "tenant": p.tenant,
            "csrf_token": i.csrf_token,
            "expires_in_secs": i.expires_in_secs,
        }),
        _ => serde_json::json!({ "authenticated": false }),
    };
    let mut res = phurax_http::Json(body).into_response();
    no_store(&mut res);
    res
}

async fn logout(
    State(s): State<Arc<Sessions>>,
    principal: Option<phurax_http::Extension<Principal>>,
    info: Option<phurax_http::Extension<SessionInfo>>,
    headers: HeaderMap,
) -> Result<Response> {
    let mut hint = None;
    if let Some(id) = cookie(&headers, SESSION_COOKIE) {
        let found = s.load(id).await?;
        s.store.delete(&store_key("session", id)).await?;
        // Only a session that existed is logged: an unknown cookie is
        // anybody's, and logging it would let anonymous clients fill the
        // audit trail with logouts. The subject only from the session
        // itself (`SessionInfo` is set with it), not from a bearer token.
        if let Some(record) = found {
            hint = record.id_token;
            let subject = principal
                .filter(|_| info.is_some())
                .map(|p| p.0.subject.clone());
            tracing::info!(target: "phurax::audit", action = "logout", subject = subject.as_deref(), outcome = "success", "session logout");
        }
    }
    let after = s
        .cfg
        .post_logout_redirect_uri
        .as_deref()
        .map(|u| absolute(u, &headers))
        .transpose()?;
    let logout_url = match (
        s.endpoints()
            .await
            .ok()
            .and_then(|e| e.end_session_endpoint.clone()),
        &after,
    ) {
        (Some(end), _) => {
            let mut url = reqwest::Url::parse(&end)
                .map_err(|_| Error::unavailable("the identity provider is not reachable"))?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("client_id", s.cfg.client_id.as_deref().unwrap_or_default());
                if let Some(after) = &after {
                    q.append_pair("post_logout_redirect_uri", after);
                }
                if let Some(hint) = hint.as_ref().filter(|_| s.cfg.logout_id_token_hint) {
                    q.append_pair("id_token_hint", hint);
                }
            }
            url.to_string()
        }
        (None, Some(after)) => after.clone(),
        (None, None) => "/".to_string(),
    };
    let mut res =
        phurax_http::Json(serde_json::json!({ "logout_url": logout_url })).into_response();
    clear_cookie(&mut res, SESSION_COOKIE);
    no_store(&mut res);
    Ok(res)
}

// ---------------------------------------------------------------- passkeys

fn passkeys(s: &Sessions) -> Result<&Passkeys> {
    s.passkeys
        .as_ref()
        .ok_or_else(|| Error::not_found("passkeys are not enabled"))
}

type SessionUser = (
    Option<phurax_http::Extension<Principal>>,
    Option<phurax_http::Extension<SessionInfo>>,
);

/// The session's principal; `fresh` also requires a session from the
/// identity provider (adding passkeys).
fn session_user((p, i): SessionUser, fresh: bool) -> Result<Principal> {
    match (p, i) {
        (Some(p), Some(i)) if !fresh || !i.via_passkey => Ok(p.0),
        (Some(_), Some(_)) => Err(Error::forbidden(
            "log in at the identity provider to add a passkey",
        )),
        _ => Err(Error::unauthorized("log in first (browser session)")),
    }
}

fn json_no_store(body: serde_json::Value) -> Response {
    let mut res = phurax_http::Json(body).into_response();
    no_store(&mut res);
    res
}

/// Adding or removing a passkey needs a recent authentication at the
/// identity provider: a stolen session cookie must neither become a lasting
/// login nor remove the user's passkeys. `ceremony`: `registration` or
/// `removal`.
fn recently_authenticated(s: &Sessions, info: Option<&SessionInfo>, ceremony: &str) -> Result<()> {
    let max_age = passkeys(s)?.register_max_auth_age_secs();
    let at = info.map_or(0, |i| i.authenticated_at);
    if at == 0 || now().saturating_sub(at) > max_age {
        tracing::info!(target: "phurax::audit", action = "passkey.refused", ceremony, reason = "authentication too old", "passkey refused");
        let what = if ceremony == "removal" {
            "remove"
        } else {
            "add"
        };
        return Err(Error::forbidden(format!(
            "log in again to {what} a passkey: {}/login?reauth=true",
            s.cfg.path
        )));
    }
    Ok(())
}

async fn passkey_register_options(
    State(s): State<Arc<Sessions>>,
    principal: Option<phurax_http::Extension<Principal>>,
    info: Option<phurax_http::Extension<SessionInfo>>,
) -> Result<Response> {
    let fresh = info.as_ref().map(|i| i.0.clone());
    let p = session_user((principal, info), true)?;
    recently_authenticated(&s, fresh.as_ref(), "registration")?;
    Ok(json_no_store(passkeys(&s)?.registration_options(&p).await?))
}

async fn passkey_register(
    State(s): State<Arc<Sessions>>,
    principal: Option<phurax_http::Extension<Principal>>,
    info: Option<phurax_http::Extension<SessionInfo>>,
    unmapped: Option<phurax_http::Extension<UnmappedPrincipal>>,
    phurax_http::Json(body): phurax_http::Json<serde_json::Value>,
) -> Result<Response> {
    let fresh = info.as_ref().map(|i| i.0.clone());
    let mut p = session_user((principal, info), true)?;
    recently_authenticated(&s, fresh.as_ref(), "registration")?;
    // The snapshot keeps the session's own permissions, not those
    // `[auth.permissions]` added: the mapping applies again on every use, so
    // a reduced mapping also reduces passkey sessions (as `refresh` at each
    // login stores the unmapped principal). Only ever fewer than `p`.
    match unmapped {
        Some(phurax_http::Extension(UnmappedPrincipal(u))) if u.subject == p.subject => {
            p.permissions.retain(|perm| u.permissions.contains(perm));
        }
        _ => {}
    }
    let id = passkeys(&s)?.register(&p, &body).await?;
    Ok(json_no_store(serde_json::json!({ "id": id })))
}

async fn passkey_list(
    State(s): State<Arc<Sessions>>,
    principal: Option<phurax_http::Extension<Principal>>,
    info: Option<phurax_http::Extension<SessionInfo>>,
) -> Result<Response> {
    let p = session_user((principal, info), false)?;
    let list = passkeys(&s)?.list(&p.subject).await?;
    Ok(json_no_store(serde_json::json!({ "passkeys": list })))
}

async fn passkey_remove(
    State(s): State<Arc<Sessions>>,
    principal: Option<phurax_http::Extension<Principal>>,
    info: Option<phurax_http::Extension<SessionInfo>>,
    phurax_http::extract::Path(id): phurax_http::extract::Path<String>,
) -> Result<Response> {
    let fresh = info.as_ref().map(|i| i.0.clone());
    let p = session_user((principal, info), false)?;
    recently_authenticated(&s, fresh.as_ref(), "removal")?;
    if !passkeys(&s)?.remove(&p.subject, &id).await? {
        return Err(Error::not_found("no such passkey"));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn refuse_cross_site(headers: &HeaderMap) -> Result<()> {
    let cross_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"));
    if cross_site {
        return Err(Error::forbidden("cross-site passkey login"));
    }
    Ok(())
}

async fn passkey_login_options(
    State(s): State<Arc<Sessions>>,
    headers: HeaderMap,
) -> Result<Response> {
    refuse_cross_site(&headers)?;
    let pk = passkeys(&s)?;
    let (options, binding) = pk.login_options().await?;
    let mut res = json_no_store(options);
    set_cookie(&mut res, PASSKEY_COOKIE, &binding, LOGIN_TTL.as_secs());
    Ok(res)
}

async fn passkey_login(
    State(s): State<Arc<Sessions>>,
    headers: HeaderMap,
    phurax_http::Json(body): phurax_http::Json<serde_json::Value>,
) -> Result<Response> {
    refuse_cross_site(&headers)?;
    let binding = cookie(&headers, PASSKEY_COOKIE).unwrap_or_default();
    let (principal, credential) = passkeys(&s)?.login(&body, binding).await?;
    if let Some(old) = cookie(&headers, SESSION_COOKIE) {
        s.store.delete(&store_key("session", old)).await?;
    }
    let id = random(32);
    let created = now();
    let record = Record {
        access_token: String::new(),
        refresh_token: None,
        id_token: None,
        access_expires: u64::MAX,
        created,
        last_seen: created,
        csrf: random(32),
        passkey: Some(Snapshot::of(&principal)),
        passkey_credential: Some(credential),
        auth_time: None,
    };
    s.create(&id, &principal.subject, &record).await?;
    tracing::info!(target: "phurax::audit", action = "login", subject = %phurax_core::log::text(&principal.subject), "session login with a passkey");
    let mut res = json_no_store(serde_json::json!({
        "authenticated": true,
        "subject": principal.subject,
        "csrf_token": record.csrf,
    }));
    set_cookie(&mut res, SESSION_COOKIE, &id, s.cfg.max_age_secs);
    clear_cookie(&mut res, PASSKEY_COOKIE);
    Ok(res)
}

fn forbidden(why: &str) -> Response {
    Problem::new(StatusCode::FORBIDDEN, Some(why.to_string())).into_response()
}

impl phurax_core::CredentialCheck for Sessions {
    fn still_valid<'a>(&'a self, principal: &'a Principal) -> BoxFuture<'a, Result<Option<bool>>> {
        Box::pin(self.principal_still_valid(principal))
    }
}

/// The middleware: runs requests that carry the session cookie (and no
/// bearer token) as the session's principal, with CSRF checks.
pub async fn authenticate_session(
    sessions: Arc<Sessions>,
    mut req: Request,
    next: Next,
) -> Response {
    if req.extensions().get::<Principal>().is_some()
        || req.headers().contains_key(header::AUTHORIZATION)
    {
        return next.run(req).await;
    }
    let Some(id) = cookie(req.headers(), SESSION_COOKIE).map(str::to_string) else {
        return next.run(req).await;
    };
    let found = match sessions.principal(&id).await {
        Ok(found) => found,
        Err(e) => return e.into_response(),
    };
    let Some((principal, info)) = found else {
        // Expired or unknown: continue anonymously and drop the cookie.
        let mut res = next.run(req).await;
        clear_cookie(&mut res, SESSION_COOKIE);
        return res;
    };
    let changing = !matches!(
        *req.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    );
    if changing {
        let cross_site = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"));
        let token_ok = req
            .headers()
            .get(CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| constant_time_eq(t.as_bytes(), info.csrf_token.as_bytes()));
        if cross_site || !token_ok {
            tracing::warn!(target: "phurax::audit", action = "csrf.refused", subject = %phurax_core::log::text(&principal.subject), method = %req.method(), path = %req.uri().path(), cross_site, "request refused: missing or invalid CSRF token");
            return forbidden(
                "missing or invalid CSRF token (send the X-CSRF-Token header from /auth/session)",
            );
        }
    }
    // The session layer runs outside the `[auth.permissions]` mapping, so
    // this copy has only the session's own permissions.
    req.extensions_mut()
        .insert(UnmappedPrincipal(principal.clone()));
    req.extensions_mut().insert(principal);
    req.extensions_mut().insert(info);
    next.run(req).await
}

/// The session's principal before `[auth.permissions]` adds the mapped
/// permissions (the mapping layer changes only [`Principal`]): what a passkey
/// snapshot stores.
#[derive(Clone)]
struct UnmappedPrincipal(Principal);

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A memory store that pauses the first write of a key starting with
    /// the armed prefix until released: forces a write-back to happen after
    /// a concurrent change.
    pub(crate) struct Gated {
        pub(crate) inner: MemorySessionStore,
        gate: Mutex<Option<String>>,
        pub(crate) reached: tokio::sync::Notify,
        pub(crate) release: tokio::sync::Notify,
    }

    impl Gated {
        pub(crate) fn new() -> Self {
            Self {
                inner: MemorySessionStore::new(1000),
                gate: Mutex::new(None),
                reached: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            }
        }

        /// Pauses the next write of a key starting with `prefix`.
        pub(crate) fn arm(&self, prefix: &str) {
            *self.gate.lock().unwrap() = Some(prefix.to_string());
        }

        async fn pause(&self, key: &str) {
            let hit = {
                let mut gate = self.gate.lock().unwrap();
                let hit = gate.as_deref().is_some_and(|p| key.starts_with(p));
                if hit {
                    gate.take();
                }
                hit
            };
            if hit {
                self.reached.notify_one();
                self.release.notified().await;
            }
        }
    }

    impl SessionStore for Gated {
        fn put<'a>(&'a self, k: &'a str, v: Vec<u8>, t: Duration) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.pause(k).await;
                self.inner.put(k, v, t).await
            })
        }
        fn put_record<'a>(
            &'a self,
            k: &'a str,
            v: Vec<u8>,
            t: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.pause(k).await;
                self.inner.put_record(k, v, t).await
            })
        }
        fn put_if_exists<'a>(
            &'a self,
            k: &'a str,
            v: Vec<u8>,
            t: Duration,
        ) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                self.pause(k).await;
                self.inner.put_if_exists(k, v, t).await
            })
        }
        fn replace<'a>(
            &'a self,
            k: &'a str,
            current: &'a [u8],
            v: Vec<u8>,
            t: Duration,
        ) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                self.pause(k).await;
                self.inner.replace(k, current, v, t).await
            })
        }
        fn get<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            self.inner.get(k)
        }
        fn take<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            self.inner.take(k)
        }
        fn delete<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<()>> {
            self.inner.delete(k)
        }
        fn put_pending<'a>(
            &'a self,
            k: &'a str,
            v: Vec<u8>,
            t: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            self.inner.put_pending(k, v, t)
        }
        fn put_new_session<'a>(
            &'a self,
            k: &'a str,
            subject: &'a str,
            v: Vec<u8>,
            t: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            self.inner.put_new_session(k, subject, v, t)
        }
    }

    fn passkey_sessions(store: Arc<Gated>) -> Arc<Sessions> {
        let oidc: crate::OidcConfig = toml::from_str("issuer = \"https://idp.invalid\"").unwrap();
        Arc::new(
            Sessions::new(
                SessionConfig {
                    enabled: true,
                    ..Default::default()
                },
                "https://idp.invalid",
                Arc::new(Verifier::new(oidc)),
                store,
                true,
            )
            .with_passkeys(PasskeyConfig {
                enabled: true,
                rp_id: Some("example.com".into()),
                origins: vec![crate::passkeys::tests::ORIGIN.into()],
                ..Default::default()
            })
            .unwrap(),
        )
    }

    /// A request touching its session while the session is logged out must
    /// not store the session again.
    #[tokio::test]
    async fn a_request_in_flight_does_not_undo_a_logout() {
        for logout in [false, true] {
            let store = Arc::new(Gated::new());
            let s = passkey_sessions(store.clone());
            let a = crate::passkeys::tests::registered(s.passkeys.as_ref().unwrap()).await;
            let t = now();
            let record = Record {
                access_token: String::new(),
                refresh_token: None,
                id_token: None,
                access_expires: u64::MAX,
                created: t - 200,
                last_seen: t - 2 * TOUCH_INTERVAL,
                csrf: "TEST-csrf".into(),
                passkey: Some(Snapshot::of(&crate::passkeys::tests::alice())),
                passkey_credential: Some(crate::webauthn::b64(&a.id)),
                auth_time: None,
            };
            let id = "TEST-session-cookie-value";
            s.create(id, "alice", &record).await.unwrap();
            // The request pauses right before it stores the touched session.
            store.arm("session:");
            let request = {
                let s = s.clone();
                tokio::spawn(async move { s.principal(id).await.unwrap().is_some() })
            };
            store.reached.notified().await;
            if logout {
                store.delete(&store_key("session", id)).await.unwrap();
            }
            store.release.notify_one();
            let served = request.await.unwrap();
            let usable = s.principal(id).await.unwrap().is_some();
            if logout {
                assert!(!served, "served after the logout");
                assert!(!usable, "the logout was undone");
                assert!(
                    store
                        .get(&store_key("session", id))
                        .await
                        .unwrap()
                        .is_none()
                );
            } else {
                assert!(served && usable, "control: the session works");
            }
        }
    }

    /// A running passkey session takes the roles and tenant of the user's
    /// latest identity-provider login, not those of its own passkey login: a
    /// demotion at the identity provider reaches it at the next request.
    #[tokio::test]
    async fn a_running_passkey_session_follows_a_newer_identity_provider_login() {
        let s = passkey_sessions(Arc::new(Gated::new()));
        let pk = s.passkeys.as_ref().unwrap();
        let a = crate::passkeys::tests::registered(pk).await;
        let alice = crate::passkeys::tests::alice();
        let t = now();
        let record = Record {
            access_token: String::new(),
            refresh_token: None,
            id_token: None,
            access_expires: u64::MAX,
            created: t,
            last_seen: t,
            csrf: "TEST-csrf".into(),
            passkey: Some(Snapshot::of(&alice)),
            passkey_credential: Some(crate::webauthn::b64(&a.id)),
            auth_time: None,
        };
        let id = "TEST-passkey-session";
        s.create(id, "alice", &record).await.unwrap();
        let (before, _) = s.principal(id).await.unwrap().unwrap();
        assert!(before.roles.contains("admin"), "control: admin at first");
        let check = before.claims["revalidate_at"].as_u64().unwrap();
        assert!(check <= now() + SESSION_PRINCIPAL_SECS, "{check}");
        assert_eq!(before.tenant.as_deref(), Some("t1"));

        // An IdP login of alice after the demotion refreshes her snapshot.
        let mut demoted = alice.clone();
        demoted.roles.clear();
        demoted.roles.insert("viewer".into());
        demoted.tenant = Some("t2".into());
        pk.refresh(&demoted).await.unwrap();

        let (after, info) = s.principal(id).await.unwrap().unwrap();
        assert!(!after.roles.contains("admin"), "{:?}", after.roles);
        assert!(after.roles.contains("viewer"));
        assert_eq!(after.tenant.as_deref(), Some("t2"));
        assert_eq!(after.subject, "alice");
        assert!(info.via_passkey);
        // Work that runs later as the earlier principal (a paused agent run)
        // sees that its rights no longer hold; the new principal's do.
        assert_eq!(s.principal_still_valid(&before).await.unwrap(), Some(false));
        assert_eq!(s.principal_still_valid(&after).await.unwrap(), Some(true));
    }

    /// A running passkey session ends once the user's identity-provider
    /// login behind it is older than `snapshot_max_age_secs`, even while
    /// the session itself is within `max_age_secs`: a user disabled or
    /// demoted at the identity provider does not keep the old roles.
    #[tokio::test]
    async fn a_passkey_session_ends_when_its_identity_provider_login_is_too_old() {
        let s = passkey_sessions(Arc::new(Gated::new()));
        let pk = s.passkeys.as_ref().unwrap();
        let a = crate::passkeys::tests::registered(pk).await;
        let max = pk.snapshot_max_age_secs();
        let t = now();
        let record = Record {
            access_token: String::new(),
            refresh_token: None,
            id_token: None,
            access_expires: u64::MAX,
            created: t,
            last_seen: t,
            csrf: "TEST-csrf".into(),
            passkey: Some(Snapshot::of(&crate::passkeys::tests::alice())),
            passkey_credential: Some(crate::webauthn::b64(&a.id)),
            auth_time: None,
        };
        let id = "TEST-old-snapshot-session";
        s.create(id, "alice", &record).await.unwrap();
        // Almost too old: still served, but checked again by the time the
        // snapshot runs out.
        let taken = t - max + 30;
        crate::passkeys::tests::age_snapshot(pk, taken).await;
        let (before, _) = s.principal(id).await.unwrap().expect("control: served");
        let check = before.claims["revalidate_at"].as_u64().unwrap();
        assert!(check <= taken + max, "{check} > {}", taken + max);
        assert_eq!(s.principal_still_valid(&before).await.unwrap(), Some(true));
        // Too old: the session ends like an expired one.
        crate::passkeys::tests::age_snapshot(pk, t - max - 1).await;
        assert!(s.principal(id).await.unwrap().is_none(), "old roles served");
        assert_eq!(s.principal_still_valid(&before).await.unwrap(), Some(false));
        assert!(
            s.store
                .get(&store_key("session", id))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn sealed_data_needs_the_cookie_value() {
        let sealed = seal("cookie-a", b"refresh-token");
        assert!(!sealed.windows(13).any(|w| w == b"refresh-token"));
        assert_eq!(open("cookie-a", &sealed).unwrap(), b"refresh-token");
        assert!(open("cookie-b", &sealed).is_none());
        assert_ne!(
            store_key("session", "cookie-a"),
            store_key("session", "cookie-b")
        );
        assert!(!store_key("session", "cookie-a").contains("cookie-a"));
    }

    #[tokio::test]
    async fn a_flood_of_pending_logins_blocks_no_login_and_no_session() {
        let store = MemorySessionStore::new(3);
        let ttl = Duration::from_secs(600);
        store.put("session:a", b"a".to_vec(), ttl).await.unwrap();
        // A victim starts a login, then an attacker floods anonymous ones.
        store
            .put_pending("login:victim", b"v".to_vec(), ttl)
            .await
            .unwrap();
        for i in 0..1000 {
            store
                .put_pending(&format!("login:TEST-{i}"), b"x".to_vec(), ttl)
                .await
                .unwrap();
        }
        // New logins still start, and the session store is untouched: the
        // flood only dropped the oldest pending logins.
        store
            .put_pending("login:new", b"n".to_vec(), ttl)
            .await
            .unwrap();
        assert_eq!(store.take("login:new").await.unwrap().unwrap(), b"n");
        assert!(store.get("login:victim").await.unwrap().is_none());
        assert_eq!(store.get("session:a").await.unwrap().unwrap(), b"a");
        store.put("session:b", b"b".to_vec(), ttl).await.unwrap();
        store.put("session:c", b"c".to_vec(), ttl).await.unwrap();
        assert!(store.lock().pending.len() <= 3);
        assert!(store.lock().order.len() <= 2 * 3 + 16);
        // Sessions keep their own limit.
        assert!(store.put("session:d", b"d".to_vec(), ttl).await.is_err());
        store.delete("login:TEST-999").await.unwrap();
        assert!(store.get("login:TEST-999").await.unwrap().is_none());
    }

    /// One client flooding pending logins only drops its own: a victim's
    /// login from another address survives.
    #[tokio::test]
    async fn one_client_cannot_evict_other_clients_pending_logins() {
        let store = MemorySessionStore::new(100).with_limits(10, 100);
        let ttl = Duration::from_secs(600);
        let scope = |ip: &str| Some(ip.parse::<std::net::IpAddr>().unwrap());
        phurax_core::audit::request_scope(scope("192.0.2.1"), async {
            store
                .put_pending("login:victim", b"v".to_vec(), ttl)
                .await
                .unwrap();
        })
        .await;
        phurax_core::audit::request_scope(scope("198.51.100.7"), async {
            for i in 0..10_000 {
                store
                    .put_pending(&format!("login:TEST-{i}"), b"x".to_vec(), ttl)
                    .await
                    .unwrap();
            }
        })
        .await;
        assert_eq!(store.take("login:victim").await.unwrap().unwrap(), b"v");
        // The flooder keeps only its newest ones.
        assert!(store.lock().pending.len() <= 10);
        assert!(store.get("login:TEST-9999").await.unwrap().is_some());
        // An IPv6 client is one client per /64.
        phurax_core::audit::request_scope(scope("2001:db8::1"), async {
            assert_eq!(client_bucket(), {
                phurax_core::audit::request_scope(scope("2001:db8::ffff"), async {
                    client_bucket()
                })
                .await
                .0
            });
        })
        .await;
    }

    /// A flood from many client addresses, together over the global cap,
    /// drops pending logins of the clients holding the most: a victim's
    /// single login from another address survives, and memory stays bounded.
    #[tokio::test]
    async fn many_clients_cannot_evict_another_clients_pending_login() {
        let store = MemorySessionStore::new(100).with_limits(10, 100);
        let ttl = Duration::from_secs(600);
        let scope = |ip: String| Some(ip.parse::<std::net::IpAddr>().unwrap());
        phurax_core::audit::request_scope(scope("192.0.2.1".into()), async {
            store
                .put_pending("login:victim", b"v".to_vec(), ttl)
                .await
                .unwrap();
        })
        .await;
        // 50 addresses with 10 pending logins each: 500, five times the cap,
        // over and over.
        for round in 0..20 {
            for client in 0..50 {
                phurax_core::audit::request_scope(scope(format!("198.51.100.{client}")), async {
                    for i in 0..10 {
                        store
                            .put_pending(
                                &format!("login:TEST-{round}-{client}-{i}"),
                                b"x".to_vec(),
                                ttl,
                            )
                            .await
                            .unwrap();
                    }
                })
                .await;
            }
        }
        assert_eq!(store.take("login:victim").await.unwrap().unwrap(), b"v");
        // New logins still start, from a new client too.
        phurax_core::audit::request_scope(scope("203.0.113.9".into()), async {
            store
                .put_pending("login:new", b"n".to_vec(), ttl)
                .await
                .unwrap();
        })
        .await;
        assert_eq!(store.take("login:new").await.unwrap().unwrap(), b"n");
        assert!(store.get("login:TEST-19-49-9").await.unwrap().is_some());
        let s = store.lock();
        assert!(s.pending.len() <= 100);
        assert!(s.order.len() <= 2 * 100 + 16);
        assert!(s.by_client.len() <= 2 * 100 + 16);
        assert!(s.by_client.values().all(|keys| keys.len() <= 2 * 100 + 16));
        assert_eq!(s.sizes.len(), s.by_client.len());
    }

    /// One account logging in again and again ends its own oldest sessions
    /// instead of filling the store for everybody.
    #[tokio::test]
    async fn one_subject_cannot_fill_the_session_store() {
        let store = MemorySessionStore::new(10).with_limits(10, 3);
        let ttl = Duration::from_secs(600);
        store
            .put_new_session("session:bob", "bob", b"b".to_vec(), ttl)
            .await
            .unwrap();
        for i in 0..1000 {
            store
                .put_new_session(&format!("session:TEST-{i}"), "mallory", b"m".to_vec(), ttl)
                .await
                .unwrap();
        }
        assert_eq!(store.get("session:bob").await.unwrap().unwrap(), b"b");
        assert!(store.get("session:TEST-999").await.unwrap().is_some());
        assert!(store.get("session:TEST-0").await.unwrap().is_none());
        assert_eq!(store.lock().sessions.len(), 4);
        // Others still log in.
        store
            .put_new_session("session:carol", "carol", b"c".to_vec(), ttl)
            .await
            .unwrap();
    }

    /// Many accounts each at their per-subject share fill the store; a new
    /// user's login then ends the oldest session of the account holding
    /// the most instead of failing for everybody.
    #[tokio::test]
    async fn many_subjects_at_their_share_cannot_lock_out_others() {
        let store = MemorySessionStore::new(6).with_limits(10, 3);
        let ttl = Duration::from_secs(600);
        for who in ["mallory", "trudy"] {
            for i in 0..3 {
                store
                    .put_new_session(&format!("session:TEST-{who}-{i}"), who, b"m".to_vec(), ttl)
                    .await
                    .unwrap();
            }
        }
        assert_eq!(store.lock().sessions.len(), 6);
        for who in ["alice", "bob"] {
            store
                .put_new_session(&format!("session:{who}"), who, b"v".to_vec(), ttl)
                .await
                .unwrap();
        }
        assert!(store.get("session:alice").await.unwrap().is_some());
        assert!(store.get("session:bob").await.unwrap().is_some());
        assert_eq!(store.lock().sessions.len(), 6);
        // Each flooding account lost its own oldest session.
        assert!(store.get("session:TEST-mallory-0").await.unwrap().is_none());
        assert!(store.get("session:TEST-trudy-0").await.unwrap().is_none());
        // The floods cannot take the places back: an account holding as
        // many as the largest gets none from another.
        let again = store
            .put_new_session("session:TEST-mallory-3", "mallory", b"m".to_vec(), ttl)
            .await;
        assert!(again.is_err());
        assert!(store.get("session:alice").await.unwrap().is_some());
        assert!(store.get("session:bob").await.unwrap().is_some());
        // Every subject holds one or two: a lone session is never ended
        // for another subject's first.
        let full = MemorySessionStore::new(2).with_limits(10, 3);
        for who in ["a", "b"] {
            full.put_new_session(&format!("session:{who}"), who, b"x".to_vec(), ttl)
                .await
                .unwrap();
        }
        assert!(
            full.put_new_session("session:c", "c", b"x".to_vec(), ttl)
                .await
                .is_err()
        );
        assert!(full.get("session:a").await.unwrap().is_some());
    }

    /// Registered passkeys (400 days) count apart from sessions: accounts
    /// with many passkeys cannot refuse other users' logins.
    #[tokio::test]
    async fn passkey_records_do_not_take_session_places() {
        let store = MemorySessionStore::new(3).with_limits(10, 3);
        let ttl = Duration::from_secs(600);
        let keep = Duration::from_secs(400 * 24 * 3600);
        for i in 0..3 {
            store
                .put_record(&format!("passkey-cred:TEST-{i}"), b"c".to_vec(), keep)
                .await
                .unwrap();
        }
        for who in ["alice", "bob", "carol"] {
            store
                .put_new_session(&format!("session:{who}"), who, b"s".to_vec(), ttl)
                .await
                .unwrap();
        }
        // Records are read, replaced and removed like sessions.
        assert_eq!(
            store.get("passkey-cred:TEST-0").await.unwrap().unwrap(),
            b"c"
        );
        assert!(
            store
                .replace("passkey-cred:TEST-0", b"c", b"d".to_vec(), keep)
                .await
                .unwrap()
        );
        assert_eq!(
            store.get("passkey-cred:TEST-0").await.unwrap().unwrap(),
            b"d"
        );
        store.delete("passkey-cred:TEST-1").await.unwrap();
        assert!(store.get("passkey-cred:TEST-1").await.unwrap().is_none());
        // They have their own bound.
        store
            .put_record("passkey-cred:TEST-4", b"c".to_vec(), keep)
            .await
            .unwrap();
        assert!(
            store
                .put_record("passkey-cred:TEST-5", b"c".to_vec(), keep)
                .await
                .is_err()
        );
        assert_eq!(store.get("session:carol").await.unwrap().unwrap(), b"s");
    }

    async fn oidc_sessions() -> Sessions {
        let verifier = crate::tests::two_providers().await;
        Sessions::new(
            SessionConfig {
                enabled: true,
                client_id: Some("web".into()),
                ..Default::default()
            },
            crate::tests::STAFF,
            Arc::new(verifier),
            Arc::new(MemorySessionStore::new(100)),
            true,
        )
    }

    fn access_token(claims: serde_json::Value) -> String {
        let mut base = serde_json::json!({
            "iss": crate::tests::STAFF, "sub": "alice", "aud": "orders", "scope": "openid"
        });
        base.as_object_mut()
            .unwrap()
            .extend(claims.as_object().unwrap().clone());
        crate::tests::sign(crate::tests::Key::Staff, base)
    }

    fn oidc_record(access_token: String) -> Record {
        let t = now();
        Record {
            access_token,
            refresh_token: None,
            id_token: None,
            access_expires: t + 3600,
            created: t - 10,
            last_seen: t - 10,
            csrf: "TEST-csrf".into(),
            passkey: None,
            passkey_credential: None,
            auth_time: None,
        }
    }

    /// F-013: the principal of an identity-provider session (no passkey)
    /// gets a `revalidate_at` like a passkey session's: streams opened with
    /// it close within `SESSION_PRINCIPAL_SECS` and by the session's idle and
    /// absolute end, not at the access token's (here one hour) `exp`, so a
    /// logout reaches them.
    #[tokio::test]
    async fn an_identity_provider_session_principal_is_checked_again_within_minutes() {
        let t = now();
        // An access token valid for an hour.
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("test-key".into());
        let long = jsonwebtoken::encode(
            &header,
            &serde_json::json!({
                "iss": crate::tests::STAFF, "sub": "alice", "aud": "orders",
                "scope": "openid", "exp": t + 3600,
                // A claim of that name in the token does not lift the cap.
                "revalidate_at": t + 7200
            }),
            &jsonwebtoken::EncodingKey::from_rsa_pem(include_bytes!(
                "../tests/fixtures/test-only-private.pem"
            ))
            .unwrap(),
        )
        .unwrap();
        let s = oidc_sessions().await;
        let id = "TEST-oidc-revalidate";
        s.create(id, "alice", &oidc_record(long.clone()))
            .await
            .unwrap();
        let (p, info) = s.principal(id).await.unwrap().expect("control: served");
        assert!(!info.via_passkey);
        assert_eq!(
            p.expires_at(),
            Some(std::time::UNIX_EPOCH + Duration::from_secs(t + 3600))
        );
        let check = p.claims["revalidate_at"].as_u64().expect("revalidate_at");
        let after = now();
        assert!(check <= after + SESSION_PRINCIPAL_SECS, "{check}");
        assert!(check >= t + SESSION_PRINCIPAL_SECS - 1, "{check}");
        let bound = p.revalidate_at().unwrap();
        assert!(
            bound <= std::time::UNIX_EPOCH + Duration::from_secs(after + SESSION_PRINCIPAL_SECS),
            "streams outlive the session check"
        );

        // A session near its absolute or idle end: capped there.
        let mut cfg = s.cfg.clone();
        cfg.idle_timeout_secs = 120;
        let short = Sessions::new(
            cfg,
            crate::tests::STAFF,
            s.verifier.clone(),
            Arc::new(MemorySessionStore::new(100)),
            true,
        );
        let id = "TEST-oidc-idle";
        short
            .create(id, "alice", &oidc_record(long.clone()))
            .await
            .unwrap();
        let (p, _) = short.principal(id).await.unwrap().unwrap();
        let check = p.claims["revalidate_at"].as_u64().unwrap();
        // `last_seen` is 10 s old (not touched yet): idle end = last_seen + 120.
        assert!(check <= now() + 120, "{check} past the idle end");
        let mut record = oidc_record(long);
        record.created = t - short.cfg.max_age_secs + 50;
        let id = "TEST-oidc-max-age";
        short.create(id, "alice", &record).await.unwrap();
        let (p, _) = short.principal(id).await.unwrap().unwrap();
        let check = p.claims["revalidate_at"].as_u64().unwrap();
        assert!(check <= t + 50, "{check} past the absolute end");
    }

    /// The identity provider's keys cannot be fetched (an outage, or a
    /// network attacker in between): requests with the session fail with 503
    /// and the session stays. A token the current keys refuse still ends it.
    #[tokio::test]
    async fn a_key_outage_keeps_the_session_and_an_invalid_token_ends_it() {
        let Some(too_old) = Instant::now().checked_sub(crate::MAX_STALE + Duration::from_secs(60))
        else {
            return;
        };
        let Some(old) = Instant::now().checked_sub(crate::JWKS_TTL + Duration::from_secs(60))
        else {
            return;
        };
        let s = oidc_sessions().await;
        let jwks = include_bytes!("../tests/fixtures/test-only-jwks.json");
        let keys = |fetched| crate::Keys {
            fetched,
            ..crate::Keys::parse(jwks).unwrap()
        };
        // The JWKS URL does not resolve: every fetch fails.
        *s.verifier.jwks_url.write().await = Some("https://jwks.unreachable.invalid/certs".into());
        let id = "TEST-outage";
        let stored = || async { s.store.get(&store_key("session", id)).await.unwrap() };
        s.create(
            id,
            "alice",
            &oidc_record(access_token(serde_json::json!({}))),
        )
        .await
        .unwrap();
        // The fetch fails and the cached keys are past MAX_STALE.
        *s.verifier.keys.write().await = Some(keys(too_old));
        let err = s.principal(id).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(stored().await.is_some(), "an outage ended the session");
        // Another request's fetch failed just now, so this one does not
        // fetch: no keys at all is an outage too ...
        *s.verifier.keys.write().await = None;
        *s.verifier.last_fetch.lock().await = Some(Instant::now());
        let err = s.principal(id).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(stored().await.is_some(), "an outage ended the session");
        // ... and a key of the last good set within MAX_STALE is used.
        *s.verifier.keys.write().await = Some(keys(old));
        *s.verifier.last_fetch.lock().await = Some(Instant::now());
        assert!(s.principal(id).await.unwrap().is_some());
        // Control: with current keys, a token they refuse ends the session.
        *s.verifier.keys.write().await = Some(keys(Instant::now()));
        assert!(s.principal(id).await.unwrap().is_some());
        for (what, token) in [
            (
                "another audience",
                access_token(serde_json::json!({ "aud": "other" })),
            ),
            (
                "an unknown key",
                crate::tests::sign(
                    crate::tests::Key::Directory,
                    serde_json::json!({
                        "iss": crate::tests::STAFF, "sub": "alice", "aud": "orders", "scope": "openid"
                    }),
                ),
            ),
        ] {
            s.create(id, "alice", &oidc_record(token)).await.unwrap();
            assert!(s.principal(id).await.unwrap().is_none(), "{what}");
            assert!(stored().await.is_none(), "{what}: the session stayed");
        }
    }

    /// A token endpoint that answers every connection with `answer`.
    async fn token_endpoint(answer: &'static str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut read = 0;
                    // Up to the end of the headers and the short form body.
                    while let Ok(n) = conn.read(&mut buf[read..]).await {
                        read += n;
                        let text = String::from_utf8_lossy(&buf[..read]);
                        if n == 0 || text.contains("refresh_token=") || read == buf.len() {
                            break;
                        }
                    }
                    let _ = conn.write_all(answer.as_bytes()).await;
                    let _ = conn.shutdown().await;
                });
            }
        });
        format!("http://{addr}/token")
    }

    /// A refresh the identity provider cannot answer (5xx, 429, a success
    /// page that is no token response) keeps the session; a refusal of the
    /// refresh token ends it.
    #[tokio::test]
    async fn a_refresh_ends_the_session_only_when_refused() {
        for (answer, ends) in [
            (
                "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                false,
            ),
            (
                "HTTP/1.1 502 Bad Gateway\r\ncontent-length: 5\r\nconnection: close\r\n\r\nTEST!",
                false,
            ),
            (
                "HTTP/1.1 429 Too Many Requests\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                false,
            ),
            (
                "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 11\r\nconnection: close\r\n\r\n<p>TEST</p>",
                false,
            ),
            (
                "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 25\r\nconnection: close\r\n\r\n{\"error\":\"invalid_grant\"}",
                true,
            ),
        ] {
            let s = oidc_sessions().await;
            let _ = s.endpoints.set(Endpoints {
                issuer: crate::tests::STAFF.into(),
                authorization_endpoint: "https://login.corp.example/auth".into(),
                token_endpoint: token_endpoint(answer).await,
                end_session_endpoint: None,
            });
            let mut record = oidc_record(access_token(serde_json::json!({})));
            record.access_expires = now();
            record.refresh_token = Some("TEST-refresh-token".into());
            let id = "TEST-refresh";
            s.create(id, "alice", &record).await.unwrap();
            let result = s.principal(id).await;
            let stored = s.store.get(&store_key("session", id)).await.unwrap();
            let status = answer.lines().next().unwrap();
            if ends {
                assert!(result.unwrap().is_none(), "{status}");
                assert!(stored.is_none(), "{status}: the session stayed");
            } else {
                let err = result.err().unwrap_or_else(|| panic!("{status}: served"));
                assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE, "{status}");
                assert!(stored.is_some(), "{status}: the session ended");
            }
        }
    }

    /// F-015: a token endpoint answer larger than `MAX_TOKEN_RESPONSE` is
    /// not buffered: the refresh fails like on an outage and the session
    /// stays. Control: the same answer within the limit refreshes it.
    #[tokio::test]
    async fn an_oversized_token_response_is_refused() {
        for (len, served) in [(4096, true), (crate::MAX_TOKEN_RESPONSE + 1, false)] {
            let token = access_token(serde_json::json!({}));
            let json =
                format!(r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":300}}"#);
            let body = crate::tests::padded(&json, len);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let base = crate::tests::idp_answering(head, body).await;
            let s = oidc_sessions().await;
            let _ = s.endpoints.set(Endpoints {
                issuer: crate::tests::STAFF.into(),
                authorization_endpoint: "https://login.corp.example/auth".into(),
                token_endpoint: format!("{base}/token"),
                end_session_endpoint: None,
            });
            let mut record = oidc_record(access_token(serde_json::json!({})));
            record.access_expires = now();
            record.refresh_token = Some("TEST-refresh-token".into());
            let id = "TEST-refresh-big";
            s.create(id, "alice", &record).await.unwrap();
            let result = s.principal(id).await;
            assert!(
                s.store
                    .get(&store_key("session", id))
                    .await
                    .unwrap()
                    .is_some()
            );
            if served {
                assert!(result.unwrap().is_some(), "{len}");
            } else {
                let err = result.err().unwrap_or_else(|| panic!("{len}: served"));
                assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE, "{len}");
            }
        }
    }

    /// A session counts as recently authenticated only when a token says
    /// when the user authenticated (before: a session without `auth_time`
    /// counted from its login, so a silent single sign-on was "recent").
    #[tokio::test]
    async fn recent_authentication_needs_auth_time() {
        let s = oidc_sessions().await;
        let t = now();
        // Neither token says when: not recent.
        s.create(
            "TEST-a",
            "alice",
            &oidc_record(access_token(serde_json::json!({}))),
        )
        .await
        .unwrap();
        let (_, info) = s.principal("TEST-a").await.unwrap().unwrap();
        assert_eq!(info.authenticated_at, 0);
        // The access token's auth_time, old and recent.
        for (auth_time, expected) in [(t - 3600, t - 3600), (t - 20, t - 20)] {
            let token = access_token(serde_json::json!({ "auth_time": auth_time }));
            s.create("TEST-b", "alice", &oidc_record(token))
                .await
                .unwrap();
            let (_, info) = s.principal("TEST-b").await.unwrap().unwrap();
            assert_eq!(info.authenticated_at, expected);
        }
        // The auth_time of the login's ID token (what `?reauth=true` gets).
        let mut record = oidc_record(access_token(serde_json::json!({})));
        record.auth_time = Some(t - 15);
        s.create("TEST-c", "alice", &record).await.unwrap();
        let (_, info) = s.principal("TEST-c").await.unwrap().unwrap();
        assert_eq!(info.authenticated_at, t - 15);
    }

    /// The ID token of a login counts only when it is verified: signed by
    /// the issuer, for this client, about the same user.
    #[tokio::test]
    async fn auth_time_of_the_id_token_is_verified() {
        use crate::tests::{Key, STAFF, sign};
        let s = oidc_sessions().await;
        let t = now();
        let access = s
            .verifier
            .verify(&access_token(serde_json::json!({})))
            .await
            .unwrap();
        let id_token = |key, claims: serde_json::Value| {
            let mut base = serde_json::json!({
                "iss": STAFF, "sub": "alice", "aud": "web", "auth_time": t - 5
            });
            base.as_object_mut()
                .unwrap()
                .extend(claims.as_object().unwrap().clone());
            sign(key, base)
        };
        assert_eq!(s.login_auth_time(&access, None).await, None);
        let good = id_token(Key::Staff, serde_json::json!({}));
        assert_eq!(s.login_auth_time(&access, Some(&good)).await, Some(t - 5));
        for (what, token) in [
            (
                "another client",
                id_token(Key::Staff, serde_json::json!({ "aud": "other" })),
            ),
            (
                "another user",
                id_token(Key::Staff, serde_json::json!({ "sub": "bob" })),
            ),
            (
                "another key",
                id_token(Key::Directory, serde_json::json!({})),
            ),
            (
                "another issuer",
                id_token(
                    Key::Staff,
                    serde_json::json!({ "iss": "https://idp.invalid" }),
                ),
            ),
            (
                "azp of another client",
                id_token(
                    Key::Staff,
                    serde_json::json!({ "aud": ["web", "x"], "azp": "x" }),
                ),
            ),
            ("not a token", "TEST.not.atoken".to_string()),
        ] {
            assert_eq!(
                s.login_auth_time(&access, Some(&token)).await,
                None,
                "{what}"
            );
        }
        // The access token's own auth_time still counts.
        let with = s
            .verifier
            .verify(&access_token(serde_json::json!({ "auth_time": t - 50 })))
            .await
            .unwrap();
        assert_eq!(s.login_auth_time(&with, None).await, Some(t - 50));
        assert_eq!(s.login_auth_time(&with, Some(&good)).await, Some(t - 5));
    }

    #[test]
    fn return_to_stays_local() {
        assert_eq!(safe_return_to(None).unwrap(), "/");
        assert_eq!(safe_return_to(Some("/orders?x=1")).unwrap(), "/orders?x=1");
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "orders",
            "/a b",
            "/a\\b",
        ] {
            assert!(safe_return_to(Some(bad)).is_none(), "{bad}");
        }
    }

    #[test]
    fn cookies_are_parsed_strictly() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-phurax-session=abc ; b=2"),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie(&h, "missing"), None);
        // A second cookie of the name (tossed in by a sibling subdomain, or
        // a nameless one spelling the name): ambiguous, so none.
        for tossed in [
            "__Host-phurax-session=TEST-tossed; __Host-phurax-session=abc",
            "__Host-phurax-session=abc; a=1; __Host-phurax-session=TEST-tossed",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::COOKIE, HeaderValue::from_str(tossed).unwrap());
            assert_eq!(cookie(&h, SESSION_COOKIE), None, "{tossed}");
        }
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-phurax-session=abc"),
        );
        h.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-phurax-session=TEST-x"),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE), None);
    }

    /// A nameless cookie whose value spells a `__Host-` cookie (planted by a
    /// sibling subdomain) is no login state and no session, alone or next
    /// to the real cookie, in any spelling of the prefix.
    #[test]
    fn a_nameless_cookie_spelling_a_prefixed_name_is_refused() {
        let header = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::COOKIE, HeaderValue::from_str(v).unwrap());
            h
        };
        for tossed in [
            "=__Host-phurax-login=TEST-state",
            "= __Host-phurax-login=TEST-state",
            "=__Host-phurax-login=TEST-state; __Host-phurax-login=TEST-real",
            "__Host-phurax-login=TEST-real; =__Host-phurax-login=TEST-state",
            "__Host-phurax-login=TEST-real; =__host-phurax-login=TEST-state",
            "__Host-phurax-login=TEST-real; =__Secure-phurax-login=TEST-state",
            "__Host-phurax-login=TEST-real; =__Host-other=TEST-state",
        ] {
            assert_eq!(cookie(&header(tossed), LOGIN_COOKIE), None, "{tossed}");
        }
        let h = header("=__Host-phurax-session=TEST-id; __Host-phurax-session=TEST-real");
        assert_eq!(cookie(&h, SESSION_COOKIE), None);
        // Control: the real cookie, also next to harmless nameless values.
        for ok in [
            "__Host-phurax-login=TEST-real",
            "a=1; __Host-phurax-login=TEST-real; =MARKER",
            "=x=1; __Host-phurax-login=TEST-real",
        ] {
            assert_eq!(cookie(&header(ok), LOGIN_COOKIE), Some("TEST-real"), "{ok}");
        }
    }

    /// Removing a passkey needs a recent authentication at the identity
    /// provider, like adding one: a stolen session cannot remove them.
    #[tokio::test]
    async fn removing_a_passkey_needs_a_recent_authentication() {
        let s = passkey_sessions(Arc::new(Gated::new()));
        let pk = s.passkeys.as_ref().unwrap();
        let a = crate::passkeys::tests::registered(pk).await;
        let id = crate::webauthn::b64(&a.id);
        let info = |authenticated_at, via_passkey| SessionInfo {
            csrf_token: "TEST-csrf".into(),
            expires_in_secs: 600,
            via_passkey,
            authenticated_at,
        };
        let remove = |info: SessionInfo| {
            passkey_remove(
                State(s.clone()),
                Some(phurax_http::Extension(crate::passkeys::tests::alice())),
                Some(phurax_http::Extension(info)),
                phurax_http::extract::Path(id.clone()),
            )
        };
        for (what, i) in [
            ("an old authentication", info(now() - 3600, false)),
            ("no auth_time", info(0, false)),
            ("a passkey session", info(0, true)),
        ] {
            let err = remove(i).await.unwrap_err();
            assert_eq!(err.status(), StatusCode::FORBIDDEN, "{what}");
            assert!(pk.is_active("alice", &id).await.unwrap(), "{what}");
        }
        let done = remove(info(now() - 10, false)).await.unwrap();
        assert_eq!(done.status(), StatusCode::NO_CONTENT);
        assert!(!pk.is_active("alice", &id).await.unwrap());
    }

    #[test]
    fn configuration_rules() {
        let ok = SessionConfig {
            enabled: true,
            client_id: Some("web".into()),
            client_secret: Some("s".into()),
            redirect_uri: "https://app.example.com/auth/callback".into(),
            ..Default::default()
        };
        assert!(ok.validate(false).is_ok());
        let relative = SessionConfig {
            redirect_uri: "/auth/callback".into(),
            ..ok.clone()
        };
        assert!(relative.validate(true).is_ok());
        assert!(relative.validate(false).is_err());
        let public = SessionConfig {
            client_secret: None,
            ..ok.clone()
        };
        assert!(public.validate(true).is_ok());
        assert!(public.validate(false).is_err());
        // A logout target given as a path would be completed from the Host
        // header: only an absolute https URL in prod.
        let path_after_logout = SessionConfig {
            post_logout_redirect_uri: Some("/".into()),
            ..ok.clone()
        };
        assert!(path_after_logout.validate(true).is_ok());
        let e = path_after_logout.validate(false).unwrap_err().to_string();
        assert!(e.contains("post_logout_redirect_uri"), "{e}");
        let http_after_logout = SessionConfig {
            post_logout_redirect_uri: Some("http://app.example.com/".into()),
            ..ok.clone()
        };
        assert!(http_after_logout.validate(false).is_err());
        let https_after_logout = SessionConfig {
            post_logout_redirect_uri: Some("https://app.example.com/".into()),
            ..ok.clone()
        };
        assert!(https_after_logout.validate(false).is_ok());
        assert!(!format!("{ok:?}").contains("\"s\""));
    }

    /// Collects the `phurax::audit` events (their fields as text) raised
    /// while a future runs.
    #[derive(Default, Clone)]
    struct AuditEvents(Arc<Mutex<Vec<HashMap<String, String>>>>);

    impl tracing::Subscriber for AuditEvents {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Fields<'a>(&'a mut HashMap<String, String>);
            impl tracing::field::Visit for Fields<'_> {
                fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
                    self.0.insert(f.name().into(), v.into());
                }
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    self.0.insert(f.name().into(), format!("{v:?}"));
                }
            }
            if event.metadata().target() == "phurax::audit" {
                let mut fields = HashMap::new();
                event.record(&mut Fields(&mut fields));
                self.0.lock().unwrap().push(fields);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// A logout with a session cookie nobody holds is not an audit event
    /// (anonymous clients could fill the audit trail with them); the logout
    /// of a real session is, with its subject.
    #[tokio::test]
    async fn only_real_sessions_log_a_logout() {
        use tracing::instrument::WithSubscriber;
        let store = Arc::new(Gated::new());
        let s = passkey_sessions(store.clone());
        let events = AuditEvents::default();
        let logout_with = |cookie: &str, principal: Option<Principal>| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                format!("{SESSION_COOKIE}={cookie}").parse().unwrap(),
            );
            let info = principal.as_ref().map(|_| {
                phurax_http::Extension(SessionInfo {
                    csrf_token: "TEST-csrf".into(),
                    expires_in_secs: 60,
                    via_passkey: true,
                    authenticated_at: 0,
                })
            });
            logout(
                State(s.clone()),
                principal.map(phurax_http::Extension),
                info,
                headers,
            )
            .with_subscriber(events.clone())
        };
        for i in 0..50 {
            let res = logout_with(&format!("TEST-unknown-{i}"), None)
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }
        let logged = |events: &AuditEvents| {
            events
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.get("action").map(String::as_str) == Some("logout"))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(logged(&events).is_empty(), "{:?}", logged(&events));

        // Control: a session that exists is ended and logged with its subject.
        let t = now();
        let record = Record {
            access_token: String::new(),
            refresh_token: None,
            id_token: None,
            access_expires: u64::MAX,
            created: t,
            last_seen: t,
            csrf: "TEST-csrf".into(),
            passkey: Some(Snapshot::of(&crate::passkeys::tests::alice())),
            passkey_credential: None,
            auth_time: None,
        };
        let id = "TEST-real-session";
        s.create(id, "alice", &record).await.unwrap();
        let alice = crate::passkeys::tests::alice();
        let res = logout_with(id, Some(alice.clone())).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(s.load(id).await.unwrap().is_none(), "the session is ended");
        let logged = logged(&events);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert_eq!(logged[0]["subject"], alice.subject);
        assert_eq!(logged[0]["outcome"], "success");
    }
}

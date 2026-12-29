//! DPoP (RFC 9449): access tokens bound to the client's key.
//!
//! A token with a `cnf.jkt` claim was issued to the holder of one key: it
//! is accepted only as `Authorization: DPoP <token>` with a `DPoP` header,
//! a proof signed by that key for this request. A stolen token is useless
//! without the key.
//!
//! ```toml
//! [auth.dpop]
//! mode = "allow"                          # default: bound tokens need proofs; "require": every token
//! public_url = "https://api.example.com"  # how clients reach this API (required outside dev/test)
//! max_age_secs = 60                       # how old a proof may be
//! replay_store = "auto"                   # "memory" | "session": where seen proofs are shared
//! post_quantum = "allow"                  # default; "require": only proofs signed with ML-DSA
//! ```
//!
//! The proof is checked as RFC 9449 §4.3 says: one `DPoP` header, a JWT of
//! type `dpop+jwt`, signed with an asymmetric algorithm by the public key
//! in its header (never a private or symmetric key), for this method and
//! URL (`htm`, `htu`), recent (`iat`), not seen before (`jti`), for this
//! token (`ath`), by the key the token is bound to (`cnf.jkt`, the key's
//! RFC 7638 thumbprint). Proofs signed with ML-DSA (RFC 9964, an `AKP` key
//! in the header) are accepted like the others; `post_quantum = "require"`
//! accepts only those.
//!
//! Seen `jti` values are kept in memory per instance. With
//! `replay_store = "session"` they are also stored in the session store
//! (`[auth.session] store = "redis"`, shared by all instances) with an
//! atomic set-if-absent, so a proof replayed to another instance is refused
//! there too; when that store cannot be reached, proofs are refused (fail
//! closed). `"auto"` (the default) does this whenever the session store is
//! Redis and keeps proofs in memory only otherwise; `"memory"` never uses
//! the session store. In memory only, a proof replayed to another instance
//! within `max_age_secs` is not detected there: keep `max_age_secs` short,
//! or use sticky routing. In memory they are kept per subject (the token's `sub`, over
//! all its keys) with a quota per subject and a bound overall. Over either,
//! the oldest proofs of that subject (or of the subject with the most) are
//! forgotten early and that subject's proofs older than them are refused:
//! a client that floods proofs only delays its own requests, it never locks
//! out other subjects and never opens a replay window.
//!
//! The request path must be in normal form: a path with dot segments
//! (`/a/../b`, also percent-encoded) is refused, because the router does not
//! resolve them while `htu` comparison would.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use jsonwebtoken::{DecodingKey, Validation};
use phurax_core::{Error, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::session::SessionStore;
use crate::{ALLOWED, PostQuantumSignatures, Rejected, ml_dsa};

/// Whether tokens must be bound to a key.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DpopMode {
    /// Bound tokens need a proof; tokens without binding are accepted as
    /// bearer tokens.
    #[default]
    Allow,
    /// Every token must be bound and come with a proof.
    Require,
}

/// Where seen proofs (`jti`) are remembered against replays.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReplayStore {
    /// `session` when the session store is shared by the instances
    /// (`[auth.session] enabled = true, store = "redis"`), `memory`
    /// otherwise.
    #[default]
    Auto,
    /// In this instance's memory only: a proof replayed to another
    /// instance within `max_age_secs` is not detected there.
    Memory,
    /// Also in the session store, which must be Redis: a replay to any
    /// instance is refused; without the store, every proof is refused.
    Session,
}

impl ReplayStore {
    /// Whether seen proofs go to the session store, given whether that store
    /// is shared by the instances (Redis). `session` without one is a
    /// configuration error, not a silent fallback to memory.
    pub fn uses_session_store(self, shared_session_store: bool) -> Result<bool> {
        match self {
            Self::Memory => Ok(false),
            Self::Auto => Ok(shared_session_store),
            Self::Session if shared_session_store => Ok(true),
            Self::Session => Err(Error::config(
                "auth.dpop.replay_store = \"session\" needs a session store shared by all \
                 instances: set [auth.session] enabled = true and store = \"redis\" (with \
                 [redis] url), or use replay_store = \"memory\" for a single instance",
            )),
        }
    }
}

/// `[auth.dpop]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DpopConfig {
    /// `allow` (default) or `require`.
    pub mode: DpopMode,
    /// The origin (and path prefix) clients call, e.g.
    /// `https://api.example.com`: proofs name it in `htu`.
    pub public_url: Option<String>,
    /// How old a proof may be, in seconds (default 60, at most 300).
    pub max_age_secs: u64,
    /// Where seen proofs are remembered: `auto` (default), `memory` or
    /// `session`.
    pub replay_store: ReplayStore,
    /// `allow` (default) or `require`: only proofs signed with ML-DSA, so a
    /// quantum computer that computes a client's classical key from a proof
    /// cannot use the tokens bound to it.
    pub post_quantum: PostQuantumSignatures,
}

impl Default for DpopConfig {
    fn default() -> Self {
        Self {
            mode: DpopMode::Allow,
            public_url: None,
            max_age_secs: 60,
            replay_store: ReplayStore::Auto,
            post_quantum: PostQuantumSignatures::Allow,
        }
    }
}

/// The most proofs remembered against replays, over all subjects (bounds
/// the memory). When it is reached, the oldest proofs of the subject with
/// the most entries are forgotten early (see [`SubjectSeen::floor`]): nobody
/// else is refused.
const MAX_SEEN: usize = 500_000;
/// The most proofs remembered for one subject (the token's `sub`) over all
/// its keys. A subject over it has its own oldest proofs forgotten early;
/// other subjects are not affected.
const MAX_SEEN_PER_SUBJECT: usize = 20_000;
/// A proof's most bytes.
///
/// One signed with ML-DSA-87 has about 11.5 KB: the public key, encoded
/// twice, and the signature.
const MAX_PROOF: usize = 16 * 1024;
/// How far in the future `iat` may be (clock skew).
const FUTURE_SKEW: u64 = 5;
/// How much longer than on this instance's clock a proof is kept in the
/// shared replay store: covers instances whose clocks are behind.
const SHARED_CLOCK_MARGIN: u64 = 60;

/// Checks DPoP proofs.
pub struct Dpop {
    config: DpopConfig,
    /// The public URL, normalised; in dev/test the request's `Host` is used
    /// without one.
    base: Option<url::Url>,
    dev: bool,
    /// Proofs seen, per subject.
    seen: Mutex<Seen>,
    /// Proofs must also be recorded in the shared store (`replay_store`
    /// resolved to `session`); refused while it is not connected.
    shared_required: bool,
    /// The session store shared by the instances, once connected.
    shared: OnceLock<Arc<dyn SessionStore>>,
}

/// A proof that passed every check of this instance, to be recorded in the
/// shared store ([`Dpop::first_use_shared`]).
#[derive(Debug)]
pub(crate) struct Fresh {
    id: ProofId,
    until: u64,
}

/// A remembered proof: SHA-256 over its key's thumbprint and its `jti`
/// (fixed size, whatever the `jti`).
type ProofId = [u8; 32];

fn proof_id(jkt: &str, jti: &str) -> ProofId {
    let mut hash = Sha256::new();
    hash.update(jkt.as_bytes());
    hash.update([0]);
    hash.update(jti.as_bytes());
    hash.finalize().into()
}

/// One subject's seen proofs. A replay carries the same access token
/// (`ath`), so it is always checked against the same subject.
#[derive(Default)]
struct SubjectSeen {
    /// Proof → when it may be forgotten.
    ids: HashMap<ProofId, u64>,
    /// The same, oldest first.
    order: BTreeSet<(u64, ProofId)>,
    /// Proofs were forgotten early up to this expiry: a proof that expires
    /// at or before it is refused, so an evicted proof cannot be replayed.
    floor: u64,
}

/// Seen proofs, with indexes that keep every operation logarithmic (no
/// full scan per request).
#[derive(Default)]
struct Seen {
    subjects: HashMap<Arc<str>, SubjectSeen>,
    /// Every proof, by expiry: expired ones are dropped from the front.
    expiry: BTreeSet<(u64, Arc<str>, ProofId)>,
    /// Subjects by their number of proofs (the heaviest is evicted from).
    sizes: BTreeSet<(usize, Arc<str>)>,
    /// Subjects without proofs kept only for their floor, by floor.
    floors: BTreeSet<(u64, Arc<str>)>,
    /// Proofs over all subjects.
    total: usize,
}

impl Seen {
    fn count(&self, subject: &str) -> usize {
        self.subjects.get(subject).map_or(0, |s| s.ids.len())
    }

    fn resize(&mut self, subject: &Arc<str>, before: usize, after: usize) {
        if before > 0 {
            self.sizes.remove(&(before, subject.clone()));
        }
        if after > 0 {
            self.sizes.insert((after, subject.clone()));
        }
    }

    fn insert(&mut self, subject: &str, id: ProofId, until: u64) {
        let key = match self.subjects.get_key_value(subject) {
            Some((k, _)) => k.clone(),
            None => Arc::from(subject),
        };
        let entry = self.subjects.entry(key.clone()).or_default();
        let before = entry.ids.len();
        entry.ids.insert(id, until);
        entry.order.insert((until, id));
        let after = entry.ids.len();
        self.expiry.insert((until, key.clone(), id));
        self.total += 1;
        self.resize(&key, before, after);
    }

    /// Forgets one proof; `evicted` (forgotten before its expiry) raises
    /// the subject's floor.
    fn remove(&mut self, subject: &Arc<str>, until: u64, id: ProofId, now: u64, evicted: bool) {
        let Some(entry) = self.subjects.get_mut(subject) else {
            return;
        };
        if entry.ids.remove(&id).is_none() {
            return;
        }
        entry.order.remove(&(until, id));
        if evicted {
            entry.floor = entry.floor.max(until);
        }
        let after = entry.ids.len();
        let floor = entry.floor;
        self.expiry.remove(&(until, subject.clone(), id));
        self.total -= 1;
        self.resize(subject, after + 1, after);
        if after == 0 {
            if floor >= now {
                self.floors.insert((floor, subject.clone()));
            } else {
                self.subjects.remove(subject);
            }
        }
    }

    /// Forgets expired proofs and floors; each entry is dropped once, so
    /// the cost is amortised over the requests that added them.
    fn expire(&mut self, now: u64) {
        while self
            .expiry
            .first()
            .is_some_and(|(until, _, _)| *until < now)
        {
            if let Some((until, subject, id)) = self.expiry.pop_first() {
                self.remove(&subject, until, id, now, false);
            }
        }
        while self.floors.first().is_some_and(|(floor, _)| *floor < now) {
            if let Some((_, subject)) = self.floors.pop_first()
                && self
                    .subjects
                    .get(&subject)
                    .is_some_and(|s| s.ids.is_empty() && s.floor < now)
            {
                self.subjects.remove(&subject);
            }
        }
    }

    /// Forgets the oldest proof of `subject` early (raising its floor).
    fn evict_oldest(&mut self, subject: &Arc<str>, now: u64) {
        let oldest = self
            .subjects
            .get(subject)
            .and_then(|s| s.order.first().copied());
        if let Some((until, id)) = oldest {
            self.remove(subject, until, id, now, true);
        }
    }
}

/// One request's proof, method and URL.
pub(crate) struct Proof<'a> {
    pub(crate) proof: &'a str,
    pub(crate) method: &'a str,
    /// Path of the request (no query).
    pub(crate) path: &'a str,
    /// The `Host` header (dev/test without `public_url`).
    pub(crate) host: Option<&'a str>,
    pub(crate) token: &'a str,
    pub(crate) jkt: &'a str,
    /// The token's subject (quota over all its keys).
    pub(crate) subject: &'a str,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The RFC 7638 thumbprint (SHA-256, base64url) of a public JWK; `None`
/// for a key type that cannot sign here or a key with missing members.
pub fn thumbprint(jwk: &Value) -> Option<String> {
    let s = |k: &str| jwk.get(k).and_then(Value::as_str);
    // Members in lexicographic order, no whitespace (serde_json's map is
    // ordered).
    let canonical = match s("kty")? {
        "EC" => json!({"crv": s("crv")?, "kty": "EC", "x": s("x")?, "y": s("y")?}),
        "RSA" => json!({"e": s("e")?, "kty": "RSA", "n": s("n")?}),
        "OKP" => json!({"crv": s("crv")?, "kty": "OKP", "x": s("x")?}),
        // ML-DSA (RFC 9964): the algorithm belongs to the key.
        "AKP" => json!({"alg": s("alg")?, "kty": "AKP", "pub": s("pub")?}),
        _ => return None,
    };
    Some(b64(&Sha256::digest(canonical.to_string().as_bytes())))
}

/// Members only private or symmetric keys have.
const PRIVATE: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

fn reject(why: impl Into<String>) -> Rejected {
    Rejected(format!("DPoP proof: {}", why.into()))
}

impl Dpop {
    /// From `[auth.dpop]`; `dev` for dev/test (no `public_url` needed).
    pub fn new(config: DpopConfig, dev: bool) -> Result<Self> {
        if !(1..=300).contains(&config.max_age_secs) {
            return Err(Error::config("auth.dpop.max_age_secs: use 1 to 300"));
        }
        let base = match &config.public_url {
            Some(u) => {
                let url = url::Url::parse(u).map_err(|e| {
                    Error::config(format!("auth.dpop.public_url `{u}` is not a URL: {e}"))
                })?;
                if !dev && url.scheme() != "https" {
                    return Err(Error::config(format!(
                        "auth.dpop.public_url must be https outside dev/test (got {u})"
                    )));
                }
                if url.query().is_some() || url.fragment().is_some() {
                    return Err(Error::config(
                        "auth.dpop.public_url: no query or fragment, only scheme, host and path",
                    ));
                }
                Some(url)
            }
            None if !dev && config.mode == DpopMode::Require => {
                return Err(Error::config(
                    "auth.dpop.mode = \"require\" needs auth.dpop.public_url outside dev/test \
                     (how clients reach this API, e.g. \"https://api.example.com\"): proofs \
                     are checked against it",
                ));
            }
            None => None,
        };
        Ok(Self {
            config,
            base,
            dev,
            seen: Mutex::new(Seen::default()),
            shared_required: false,
            shared: OnceLock::new(),
        })
    }

    /// Records seen proofs also in the session store shared by the
    /// instances (`replay_store` resolved to `session`): until it is
    /// connected ([`connect_replay_store`](Self::connect_replay_store)) and
    /// while it fails, every proof is refused.
    pub fn with_shared_replay_store(mut self) -> Self {
        self.shared_required = true;
        self
    }

    /// Whether seen proofs must go to the shared store.
    pub fn needs_replay_store(&self) -> bool {
        self.shared_required
    }

    /// Whether the shared store is connected.
    pub fn replay_store_connected(&self) -> bool {
        self.shared.get().is_some()
    }

    /// Connects the session store shared by the instances (the Redis
    /// session store); the first one connected stays. Its
    /// [`put_if_absent`](SessionStore::put_if_absent) must be atomic.
    pub fn connect_replay_store(&self, store: Arc<dyn SessionStore>) {
        let _ = self.shared.set(store);
    }

    /// The mode.
    pub fn mode(&self) -> DpopMode {
        self.config.mode
    }

    /// The challenge for a missing or invalid proof (RFC 9449 §7.1), with the
    /// algorithms this API accepts.
    pub(crate) fn challenge(&self) -> &'static str {
        match self.config.post_quantum {
            PostQuantumSignatures::Allow => {
                "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 ES384 RS256 RS384 RS512 PS256 \
                 PS384 PS512 EdDSA ML-DSA-44 ML-DSA-65 ML-DSA-87\""
            }
            PostQuantumSignatures::Require => {
                "DPoP error=\"invalid_dpop_proof\", algs=\"ML-DSA-44 ML-DSA-65 ML-DSA-87\""
            }
        }
    }

    /// The claims of a proof whose signature the key in its own header made.
    fn signed_claims(&self, proof: &str, jwk: &Value) -> std::result::Result<Value, Rejected> {
        // The claims are checked by `check`, not by the JWT rules.
        let lenient = |alg| {
            let mut validation = Validation::new(alg);
            validation.set_required_spec_claims::<&str>(&[]);
            validation.validate_exp = false;
            validation.validate_nbf = false;
            validation.validate_aud = false;
            validation
        };
        if let Some(header) = ml_dsa::header(proof) {
            let (alg, _) = header.map_err(reject)?;
            let key = ml_dsa::Key::from_jwk(jwk)
                .filter(|key| key.alg == alg)
                .ok_or_else(|| reject("the jwk is no usable key for the proof's algorithm"))?;
            // `Validation` needs an algorithm; ML-DSA keys carry their own.
            return key
                .decode(proof, &lenient(jsonwebtoken::Algorithm::EdDSA))
                .map_err(|e| reject(format!("signature: {e}")));
        }
        let header =
            jsonwebtoken::decode_header(proof).map_err(|e| reject(format!("malformed: {e}")))?;
        if self.config.post_quantum == PostQuantumSignatures::Require {
            return Err(reject(format!(
                "algorithm {:?} is not accepted: auth.dpop.post_quantum = \"require\" takes only \
                 ML-DSA signatures",
                header.alg
            )));
        }
        if !ALLOWED.contains(&header.alg) {
            return Err(reject(format!(
                "algorithm {:?} is not accepted",
                header.alg
            )));
        }
        let jwk = header
            .jwk
            .as_ref()
            .ok_or_else(|| reject("no jwk in the header"))?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| reject(format!("unusable jwk: {e}")))?;
        jsonwebtoken::decode::<Value>(proof, &key, &lenient(header.alg))
            .map(|token| token.claims)
            .map_err(|e| reject(format!("signature: {e}")))
    }

    /// The URL a proof for this request must name.
    fn expected_url(
        &self,
        path: &str,
        host: Option<&str>,
    ) -> std::result::Result<String, Rejected> {
        let base = match (&self.base, host) {
            (Some(b), _) => b.clone(),
            (None, Some(h)) if self.dev => url::Url::parse(&format!("http://{h}"))
                .map_err(|_| reject("the Host header is not a host"))?,
            _ => {
                return Err(reject(
                    "auth.dpop.public_url is not set, so no proof can be checked",
                ));
            }
        };
        let prefix = base.path().trim_end_matches('/');
        let raw = format!("{prefix}{path}");
        let mut url = base.clone();
        url.set_path(&raw);
        // `set_path` resolves dot segments (also `%2e%2e`) and turns a
        // backslash into `/`, the router does not: the proof would be checked for
        // another path than the one routed. Only a path that is already in
        // normal form is accepted; percent-encoding characters such as `{`
        // or `"` (which `url` does and clients do in `htu`) is no change.
        if url.path() != url_path_encoding(&raw) || has_dot_segment(path) {
            return Err(reject("the request path is not in normal form"));
        }
        Ok(url.to_string())
    }

    /// Checks a proof (RFC 9449 §4.3) against this instance's memory; with a
    /// shared replay store, [`first_use_shared`](Self::first_use_shared)
    /// must accept the result too.
    pub(crate) fn check(&self, p: Proof<'_>) -> std::result::Result<Fresh, Rejected> {
        if p.proof.len() > MAX_PROOF {
            return Err(reject("too large"));
        }
        // The header, also its raw JSON: jsonwebtoken drops private members.
        let raw_header: Value = p
            .proof
            .split('.')
            .next()
            .and_then(|h| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(h)
                    .ok()
            })
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| reject("malformed"))?;
        if raw_header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
            return Err(reject("typ is not dpop+jwt"));
        }
        let jwk_raw = raw_header
            .get("jwk")
            .filter(|j| j.is_object())
            .ok_or_else(|| reject("no jwk in the header"))?;
        if PRIVATE.iter().any(|m| jwk_raw.get(m).is_some()) {
            return Err(reject("the jwk is a private or symmetric key"));
        }
        let claims = self.signed_claims(p.proof, jwk_raw)?;
        // The key the token is bound to.
        let thumb = thumbprint(jwk_raw).ok_or_else(|| reject("unusable jwk"))?;
        if thumb != p.jkt {
            return Err(reject("signed by another key than the token is bound to"));
        }
        let text = |k: &str| claims.get(k).and_then(Value::as_str);
        if text("htm") != Some(p.method) {
            return Err(reject("htm is not this request's method"));
        }
        let htu = text("htu").ok_or_else(|| reject("no htu"))?;
        let htu = url::Url::parse(htu).map_err(|_| reject("htu is not a URL"))?;
        let mut htu_plain = htu.clone();
        htu_plain.set_query(None);
        htu_plain.set_fragment(None);
        if htu_plain.to_string() != self.expected_url(p.path, p.host)? {
            return Err(reject("htu is not this request's URL"));
        }
        let ath = b64(&Sha256::digest(p.token.as_bytes()));
        if text("ath") != Some(ath.as_str()) {
            return Err(reject("ath does not match the access token"));
        }
        let iat = claims
            .get("iat")
            .and_then(Value::as_u64)
            .ok_or_else(|| reject("no iat"))?;
        let now = now();
        if iat > now + FUTURE_SKEW || iat + self.config.max_age_secs < now {
            return Err(reject("iat is not recent"));
        }
        let jti = text("jti")
            .filter(|j| !j.is_empty() && j.len() <= 256)
            .ok_or_else(|| reject("no jti"))?;
        let until = iat + self.config.max_age_secs + FUTURE_SKEW;
        self.first_use(p.subject, &thumb, jti, until)?;
        Ok(Fresh {
            id: proof_id(&thumb, jti),
            until,
        })
    }

    /// Records a proof [`check`](Self::check) accepted in the shared store
    /// (set if absent, until it is too old anyway), so a replay to another
    /// instance is refused. Without a shared store (`replay_store` resolved
    /// to `memory`) it accepts. Fails closed: a store not connected or not
    /// reachable refuses the proof.
    pub(crate) async fn first_use_shared(&self, fresh: Fresh) -> std::result::Result<(), Rejected> {
        if !self.shared_required {
            return Ok(());
        }
        let Some(store) = self.shared.get() else {
            tracing::warn!(
                "DPoP: auth.dpop.replay_store needs the session store, which is not connected; \
                 proof refused"
            );
            return Err(reject("the shared replay store is not connected"));
        };
        let key = format!("dpop-jti:{}", b64(&fresh.id));
        // Kept a while past the proof's end on this clock: an instance whose
        // clock is behind still finds it while it would accept the proof.
        let ttl = Duration::from_secs(fresh.until.saturating_sub(now()) + SHARED_CLOCK_MARGIN);
        match store.put_if_absent(&key, vec![1], ttl).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(reject("replayed (jti seen before by another instance)")),
            Err(e) => {
                tracing::warn!(error = %phurax_core::log::text(&e), "DPoP: replay store unavailable; proof refused");
                Err(reject("the shared replay store is unavailable"))
            }
        }
    }

    /// Remembers a proof of key `jkt` until it is too old anyway; refuses
    /// one seen before. Memory is bounded per subject and overall: when a
    /// bound is reached, the oldest proofs of that subject (or of the
    /// heaviest subject) are forgotten early and that subject's older
    /// proofs are refused from then on. A flood only costs the flooding
    /// subject; no other subject is refused and no replay window opens.
    fn first_use(
        &self,
        subject: &str,
        jkt: &str,
        jti: &str,
        until: u64,
    ) -> std::result::Result<(), Rejected> {
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let seen = &mut *guard;
        let now = now();
        seen.expire(now);
        let id = proof_id(jkt, jti);
        if let Some(entry) = seen.subjects.get(subject) {
            if entry.ids.contains_key(&id) {
                return Err(reject("replayed (jti seen before)"));
            }
            if until <= entry.floor {
                return Err(too_old(subject));
            }
        }
        if seen.count(subject) >= MAX_SEEN_PER_SUBJECT {
            let key = seen.subjects.get_key_value(subject).map(|(k, _)| k.clone());
            if let Some(key) = key {
                tracing::debug!(
                    subject,
                    "DPoP: subject over its proof quota; its oldest proof is forgotten early"
                );
                seen.evict_oldest(&key, now);
            }
        }
        if seen.total >= MAX_SEEN {
            let heaviest = seen.sizes.last().map(|(_, s)| s.clone());
            if let Some(heaviest) = heaviest {
                tracing::debug!(
                    subject = &*heaviest,
                    "DPoP: proof store full; the oldest proof of the heaviest subject is \
                     forgotten early"
                );
                seen.evict_oldest(&heaviest, now);
            }
        }
        // The eviction may have passed this proof's expiry.
        if seen.subjects.get(subject).is_some_and(|s| until <= s.floor) {
            return Err(too_old(subject));
        }
        seen.insert(subject, id, until);
        Ok(())
    }
}

/// The refusal of a proof older than the ones a flooding subject still has
/// remembered.
fn too_old(subject: &str) -> Rejected {
    tracing::warn!(
        subject,
        "DPoP: too many recent proofs for one subject; an older proof was refused"
    );
    reject(
        "too many recent proofs for this subject, this one is older than those \
         remembered (send fewer requests or lower auth.dpop.max_age_secs)",
    )
}

/// `raw` with the bytes percent-encoded that `url` encodes in a path (`"`,
/// `{`, `}`, non-ASCII, …), and nothing else changed. The set is asked from
/// `url` itself, so it follows the crate's version.
fn url_path_encoding(raw: &str) -> String {
    static ENCODED: LazyLock<[bool; 128]> = LazyLock::new(|| {
        let mut table = [false; 128];
        if let Ok(mut url) = url::Url::parse("https://host.invalid/") {
            for b in 0u8..128 {
                url.set_path(&format!("/{}", b as char));
                table[usize::from(b)] = url.path() == format!("/%{b:02X}");
            }
        }
        table
    });
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b >= 128 || ENCODED[usize::from(b)] {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Whether a raw request path has a `.` or `..` segment, also
/// percent-encoded (`%2e`) or split by a backslash.
fn has_dot_segment(path: &str) -> bool {
    path.split(['/', '\\']).any(|segment| {
        let lower = segment.to_ascii_lowercase().replace("%2e", ".");
        lower == "." || lower == ".."
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ml_dsa::tests::Signer;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    /// A client key: its signing key and public JWK.
    pub(crate) struct ClientKey {
        pub(crate) encoding: EncodingKey,
        pub(crate) jwk: Value,
    }

    impl ClientKey {
        pub(crate) fn new() -> Self {
            let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
            let pkcs8 = pair.to_pkcs8v1().unwrap();
            let public = pair.public_key().as_ref();
            Self {
                encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
                jwk: json!({"kty": "EC", "crv": "P-256", "x": b64(&public[1..33]), "y": b64(&public[33..65])}),
            }
        }

        pub(crate) fn jkt(&self) -> String {
            thumbprint(&self.jwk).unwrap()
        }

        /// A proof with these claims and header changes.
        pub(crate) fn proof_with(&self, claims: Value, header: impl FnOnce(&mut Value)) -> String {
            let mut h = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
            header(&mut h);
            let header: Header = serde_json::from_value(h.clone()).unwrap();
            let mut token = jsonwebtoken::encode(&header, &claims, &self.encoding).unwrap();
            // jsonwebtoken drops unknown header members: put the raw header in
            // and sign again by hand where a test needs it.
            if h["jwk"].get("d").is_some() {
                let raw = b64(h.to_string().as_bytes());
                let rest = token.split_once('.').unwrap().1.to_string();
                token = format!("{raw}.{rest}");
            }
            token
        }

        pub(crate) fn proof(&self, method: &str, url: &str, token: &str) -> String {
            self.proof_with(
                json!({
                    "htm": method,
                    "htu": url,
                    "iat": now(),
                    "jti": uuid(),
                    "ath": b64(&Sha256::digest(token.as_bytes())),
                }),
                |_| {},
            )
        }
    }

    fn uuid() -> String {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).unwrap();
        b64(&b)
    }

    fn dpop() -> Dpop {
        Dpop::new(
            DpopConfig {
                public_url: Some("https://api.example.com/v1".into()),
                ..DpopConfig::default()
            },
            false,
        )
        .unwrap()
    }

    fn check(d: &Dpop, proof: &str, jkt: &str) -> std::result::Result<(), Rejected> {
        d.check(request(proof, jkt)).map(|_| ())
    }

    fn request<'a>(proof: &'a str, jkt: &'a str) -> Proof<'a> {
        Proof {
            proof,
            method: "POST",
            path: "/orders",
            host: Some("evil.example"),
            token: "the-token",
            jkt,
            subject: "alice",
        }
    }

    /// Both checks, as the middleware runs them.
    async fn check_all(d: &Dpop, proof: &str, jkt: &str) -> std::result::Result<(), Rejected> {
        let fresh = d.check(request(proof, jkt))?;
        d.first_use_shared(fresh).await
    }

    /// A store shared by instances, as Redis is: atomic set-if-absent;
    /// `fail` makes it unreachable.
    #[derive(Default)]
    struct SharedStore {
        keys: Mutex<HashMap<String, Vec<u8>>>,
        fail: std::sync::atomic::AtomicBool,
    }

    impl SessionStore for SharedStore {
        fn put<'a>(
            &'a self,
            k: &'a str,
            v: Vec<u8>,
            _: Duration,
        ) -> phurax_core::BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.keys.lock().unwrap().insert(k.into(), v);
                Ok(())
            })
        }
        fn get<'a>(&'a self, k: &'a str) -> phurax_core::BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move { Ok(self.keys.lock().unwrap().get(k).cloned()) })
        }
        fn take<'a>(&'a self, k: &'a str) -> phurax_core::BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move { Ok(self.keys.lock().unwrap().remove(k)) })
        }
        fn delete<'a>(&'a self, k: &'a str) -> phurax_core::BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.keys.lock().unwrap().remove(k);
                Ok(())
            })
        }
        fn put_if_absent<'a>(
            &'a self,
            k: &'a str,
            v: Vec<u8>,
            _: Duration,
        ) -> phurax_core::BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(Error::unavailable("TEST: store down"));
                }
                let mut keys = self.keys.lock().unwrap();
                if keys.contains_key(k) {
                    return Ok(false);
                }
                keys.insert(k.into(), v);
                Ok(true)
            })
        }
    }

    /// F-010: two instances sharing the session store: a proof used on one
    /// is refused on the other. Fails closed when the store is unreachable
    /// or not connected. Control: in memory only (the default without a
    /// shared session store) the second instance does not know the proof.
    #[tokio::test]
    async fn a_proof_replayed_to_another_instance_is_refused_with_a_shared_store() {
        let key = ClientKey::new();
        let store = Arc::new(SharedStore::default());
        let instance = || {
            let d = dpop().with_shared_replay_store();
            d.connect_replay_store(store.clone());
            d
        };
        let (a, b) = (instance(), instance());
        let proof = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        assert!(check_all(&a, &proof, &key.jkt()).await.is_ok());
        let err = check_all(&b, &proof, &key.jkt()).await.unwrap_err();
        assert!(err.0.contains("replayed"), "{}", err.0);
        // Still refused on the first instance.
        assert!(check_all(&a, &proof, &key.jkt()).await.is_err());
        // A fresh proof passes on the other instance.
        let other = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        assert!(check_all(&b, &other, &key.jkt()).await.is_ok());
        // Store unreachable: refused, not accepted from memory alone.
        store.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let third = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        let err = check_all(&a, &third, &key.jkt()).await.unwrap_err();
        assert!(err.0.contains("unavailable"), "{}", err.0);
        // Required but never connected: refused.
        let lone = dpop().with_shared_replay_store();
        let fourth = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        assert!(check_all(&lone, &fourth, &key.jkt()).await.is_err());

        // Control: memory only (default), the replay is not seen elsewhere.
        let (m1, m2) = (dpop(), dpop());
        assert!(!m1.needs_replay_store());
        let proof = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        assert!(check_all(&m1, &proof, &key.jkt()).await.is_ok());
        assert!(check_all(&m1, &proof, &key.jkt()).await.is_err());
        assert!(check_all(&m2, &proof, &key.jkt()).await.is_ok());
    }

    #[test]
    fn the_replay_store_follows_the_session_store() {
        assert!(!ReplayStore::Auto.uses_session_store(false).unwrap());
        assert!(ReplayStore::Auto.uses_session_store(true).unwrap());
        assert!(!ReplayStore::Memory.uses_session_store(true).unwrap());
        assert!(ReplayStore::Session.uses_session_store(true).unwrap());
        let err = ReplayStore::Session
            .uses_session_store(false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("store = \"redis\""), "{err}");
        let cfg: DpopConfig = toml::from_str("replay_store = \"session\"").unwrap();
        assert_eq!(cfg.replay_store, ReplayStore::Session);
        assert_eq!(DpopConfig::default().replay_store, ReplayStore::Auto);
        assert!(toml::from_str::<DpopConfig>("replay_store = \"redis\"").is_err());
    }

    #[test]
    fn thumbprints_follow_rfc_7638() {
        // RFC 7638 §3.1.
        let jwk = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(
            thumbprint(&jwk).unwrap(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
        assert!(thumbprint(&json!({"kty": "oct", "k": "c2VjcmV0"})).is_none());
    }

    #[test]
    fn a_valid_proof_passes_once() {
        let key = ClientKey::new();
        let d = dpop();
        let proof = key.proof("POST", "https://api.example.com/v1/orders?x=1", "the-token");
        assert!(check(&d, &proof, &key.jkt()).is_ok());
        // Replayed: refused.
        let err = check(&d, &proof, &key.jkt()).unwrap_err();
        assert!(err.0.contains("replayed"), "{}", err.0);
    }

    #[test]
    fn a_flooding_subject_only_delays_itself() {
        let d = dpop();
        let until = now() + 60;
        // One subject floods with several keys, past its quota: its oldest
        // proofs are forgotten early, newer ones still pass.
        for i in 0..MAX_SEEN_PER_SUBJECT + 100 {
            let key = format!("key-{}", i % 4);
            d.first_use("mallory", &key, &format!("TEST-{i}"), until + i as u64)
                .unwrap();
        }
        assert_eq!(
            d.seen.lock().unwrap().count("mallory"),
            MAX_SEEN_PER_SUBJECT
        );
        // An evicted proof is not replayable: it is older than the floor.
        let err = d
            .first_use("mallory", "key-0", "TEST-0", until)
            .unwrap_err();
        assert!(err.0.contains("too many recent proofs"), "{}", err.0);
        // A remembered one is refused as a replay.
        let last = MAX_SEEN_PER_SUBJECT + 99;
        let err = d
            .first_use(
                "mallory",
                &format!("key-{}", last % 4),
                &format!("TEST-{last}"),
                until + last as u64,
            )
            .unwrap_err();
        assert!(err.0.contains("replayed"), "{}", err.0);
        // Everybody else passes, once.
        let key = ClientKey::new();
        let proof = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        assert!(check(&d, &proof, &key.jkt()).is_ok());
        assert!(
            check(&d, &proof, &key.jkt())
                .unwrap_err()
                .0
                .contains("replayed")
        );
        // The same jti under another key is a different proof.
        assert!(d.first_use("bob", "other-jkt", "TEST-0", until).is_ok());
    }

    #[test]
    fn expired_proofs_are_forgotten_without_a_full_scan() {
        let d = dpop();
        for i in 0..1000 {
            d.first_use("alice", "k", &format!("TEST-{i}"), 0).unwrap();
        }
        // Expired entries (and the empty subject) are dropped from the
        // expiry index on the next request.
        let until = now() + 60;
        assert!(d.first_use("bob", "k2", "TEST-new", until).is_ok());
        let seen = d.seen.lock().unwrap();
        assert_eq!(seen.total, 1);
        assert_eq!(seen.expiry.len(), 1);
        assert_eq!(seen.sizes.len(), 1);
        assert!(!seen.subjects.contains_key("alice"));
    }

    #[test]
    fn a_full_store_evicts_from_the_heaviest_subject_and_refuses_nobody() {
        let d = dpop();
        let until = now() + 60;
        // Fill the whole store: many subjects at their quota (the attack
        // needed 25 accounts), one of them heavier.
        {
            let mut seen = d.seen.lock().unwrap();
            let mut n = 0usize;
            let mut s = 0usize;
            while n < MAX_SEEN {
                let subject = format!("mallory-{s}");
                let quota = if s == 0 {
                    MAX_SEEN_PER_SUBJECT
                } else {
                    MAX_SEEN_PER_SUBJECT - 1
                };
                for i in 0..quota.min(MAX_SEEN - n) {
                    seen.insert(&subject, proof_id("k", &format!("{i}")), until + i as u64);
                    n += 1;
                }
                s += 1;
            }
            assert_eq!(seen.total, MAX_SEEN);
        }
        // New subjects still pass; the heaviest one pays.
        for i in 0..10 {
            assert!(
                d.first_use(&format!("honest-{i}"), "hk", "TEST-1", until)
                    .is_ok()
            );
        }
        let seen = d.seen.lock().unwrap();
        assert_eq!(seen.total, MAX_SEEN);
        assert!(seen.count("mallory-0") < MAX_SEEN_PER_SUBJECT);
        assert!(seen.subjects["mallory-0"].floor >= until);
        drop(seen);
        // The evicted proofs of the heaviest subject cannot be replayed.
        assert!(d.first_use("mallory-0", "k", "0", until).is_err());
    }

    #[test]
    fn attacks_on_proofs_fail() {
        let key = ClientKey::new();
        let other = ClientKey::new();
        let d = dpop();
        let url = "https://api.example.com/v1/orders";
        let claims = |m: &str, u: &str, ath: &str, iat: u64| json!({"htm": m, "htu": u, "iat": iat, "jti": uuid(), "ath": ath});
        let ath = b64(&Sha256::digest(b"the-token"));
        let cases: Vec<(&str, String, String)> = vec![
            // A proof of another key than the token is bound to.
            (
                "another key",
                other.proof("POST", url, "the-token"),
                key.jkt(),
            ),
            (
                "another method",
                key.proof("GET", url, "the-token"),
                key.jkt(),
            ),
            (
                "another URL",
                key.proof("POST", "https://api.example.com/v1/admin", "the-token"),
                key.jkt(),
            ),
            (
                "another host",
                key.proof("POST", "https://evil.example/v1/orders", "the-token"),
                key.jkt(),
            ),
            (
                "another token",
                key.proof("POST", url, "stolen-elsewhere"),
                key.jkt(),
            ),
            (
                "old",
                key.proof_with(claims("POST", url, &ath, now() - 600), |_| {}),
                key.jkt(),
            ),
            (
                "future",
                key.proof_with(claims("POST", url, &ath, now() + 600), |_| {}),
                key.jkt(),
            ),
            (
                "no jti",
                key.proof_with(
                    json!({"htm": "POST", "htu": url, "iat": now(), "ath": ath}),
                    |_| {},
                ),
                key.jkt(),
            ),
            (
                "wrong typ",
                key.proof_with(claims("POST", url, &ath, now()), |h| {
                    h["typ"] = json!("JWT")
                }),
                key.jkt(),
            ),
            (
                "no jwk",
                key.proof_with(claims("POST", url, &ath, now()), |h| {
                    h.as_object_mut().unwrap().remove("jwk");
                }),
                key.jkt(),
            ),
            // The header's key replaced by another one: the signature fails.
            (
                "swapped jwk",
                key.proof_with(claims("POST", url, &ath, now()), |h| {
                    h["jwk"] = other.jwk.clone()
                }),
                other.jkt(),
            ),
            (
                "private jwk",
                key.proof_with(claims("POST", url, &ath, now()), |h| {
                    h["jwk"]["d"] = json!("AAAA")
                }),
                key.jkt(),
            ),
            ("not a jwt", "x.y.z".into(), key.jkt()),
            ("too large", "a".repeat(MAX_PROOF + 1), key.jkt()),
        ];
        for (what, proof, jkt) in cases {
            assert!(check(&d, &proof, &jkt).is_err(), "{what} was accepted");
        }
        // A symmetric (HS256) proof is refused whatever its key.
        let hs = jsonwebtoken::encode(
            &serde_json::from_value::<Header>(
                json!({"typ": "dpop+jwt", "alg": "HS256", "jwk": {"kty": "oct", "k": "c2VjcmV0"}}),
            )
            .unwrap(),
            &claims("POST", url, &ath, now()),
            &EncodingKey::from_secret(b"secret").unwrap(),
        )
        .unwrap();
        assert!(check(&d, &hs, &key.jkt()).is_err());
        let _ = Algorithm::ES256;
    }

    fn require_ml_dsa() -> Dpop {
        let config = DpopConfig {
            public_url: Some("https://api.example.com/v1".into()),
            post_quantum: PostQuantumSignatures::Require,
            ..DpopConfig::default()
        };
        Dpop::new(config, false).unwrap()
    }

    /// A client's ML-DSA key as it stands in a proof, without the members
    /// only a JWKS has.
    fn proof_jwk(signer: &Signer) -> Value {
        let full = signer.jwk("");
        json!({"kty": "AKP", "alg": full["alg"], "pub": full["pub"]})
    }

    fn ml_dsa_claims() -> Value {
        json!({
            "htm": "POST", "htu": "https://api.example.com/v1/orders", "iat": now(),
            "jti": uuid(), "ath": b64(&Sha256::digest(b"the-token")),
        })
    }

    fn ml_dsa_proof(signer: &Signer, jwk: Value) -> String {
        signer.token(json!({"typ": "dpop+jwt", "jwk": jwk}), &ml_dsa_claims())
    }

    /// RFC 9964, appendix A.1: the key ids are the keys' thumbprints.
    #[test]
    fn ml_dsa_thumbprints_follow_rfc_9964() {
        let examples: Vec<Value> =
            serde_json::from_str(include_str!("../tests/fixtures/rfc9964-jose.json")).unwrap();
        assert_eq!(examples.len(), 3);
        for example in &examples {
            let jwk = &example["jwk"];
            assert_eq!(thumbprint(jwk).as_deref(), jwk["kid"].as_str());
        }
    }

    #[test]
    fn ml_dsa_proofs_pass_once() {
        for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            let signer = Signer::new(alg, 7);
            let jwk = proof_jwk(&signer);
            let jkt = thumbprint(&jwk).unwrap();
            for d in [dpop(), require_ml_dsa()] {
                let proof = ml_dsa_proof(&signer, jwk.clone());
                check(&d, &proof, &jkt).unwrap_or_else(|e| panic!("{alg}: {}", e.0));
                let err = check(&d, &proof, &jkt).unwrap_err();
                assert!(err.0.contains("replayed"), "{alg}: {}", err.0);
            }
        }
    }

    #[test]
    fn forged_ml_dsa_proofs_are_refused() {
        let (victim, thief) = (Signer::new("ML-DSA-65", 7), Signer::new("ML-DSA-65", 8));
        let jwk = proof_jwk(&victim);
        let jkt = thumbprint(&jwk).unwrap();
        let with = |name: &str, value: Value| {
            let mut jwk = jwk.clone();
            jwk[name] = value;
            jwk
        };
        let good = ml_dsa_proof(&victim, jwk.clone());
        let (signed, signature) = good.rsplit_once('.').unwrap();
        let other_claims = {
            let mut parts = good.split('.');
            let head = parts.next().unwrap();
            let mut claims = ml_dsa_claims();
            claims["htm"] = json!("DELETE");
            format!("{head}.{}.{signature}", b64(claims.to_string().as_bytes()))
        };
        let smaller = Signer::new("ML-DSA-44", 7);
        let ec = ClientKey::new();
        let cases = [
            // The victim's public key is no secret: naming it is not enough.
            ("signed by a thief", ml_dsa_proof(&thief, jwk.clone())),
            (
                "the thief's own key",
                ml_dsa_proof(&thief, proof_jwk(&thief)),
            ),
            ("changed claims", other_claims),
            ("no signature", format!("{signed}.")),
            ("cut signature", good[..good.len() - 8].to_string()),
            (
                "a private key",
                ml_dsa_proof(&victim, with("priv", json!("AAAA"))),
            ),
            (
                "a cut key",
                ml_dsa_proof(&victim, with("pub", json!("AAAA"))),
            ),
            ("a key of another set", ml_dsa_proof(&smaller, jwk.clone())),
            (
                "an elliptic curve key",
                ml_dsa_proof(&victim, ec.jwk.clone()),
            ),
            (
                "critical extensions",
                victim.token(
                    json!({"typ": "dpop+jwt", "jwk": jwk, "crit": ["x"]}),
                    &ml_dsa_claims(),
                ),
            ),
            (
                "another type",
                victim.token(json!({"typ": "JWT", "jwk": jwk}), &ml_dsa_claims()),
            ),
        ];
        for (what, proof) in cases {
            assert!(check(&dpop(), &proof, &jkt).is_err(), "{what} was accepted");
        }
        assert!(check(&dpop(), &good, &jkt).is_ok());
    }

    #[test]
    fn requiring_ml_dsa_refuses_classical_proofs() {
        let key = ClientKey::new();
        let proof = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        let err = check(&require_ml_dsa(), &proof, &key.jkt()).unwrap_err();
        assert!(err.0.contains("auth.dpop.post_quantum"), "{}", err.0);
        assert!(check(&dpop(), &proof, &key.jkt()).is_ok());
        assert!(!require_ml_dsa().challenge().contains("ES256"));
        let cfg: DpopConfig = toml::from_str("post_quantum = \"require\"").unwrap();
        assert_eq!(cfg.post_quantum, PostQuantumSignatures::Require);
        assert!(toml::from_str::<DpopConfig>("post_quantum = \"on\"").is_err());
    }

    #[test]
    fn paths_with_dot_segments_are_refused() {
        let key = ClientKey::new();
        let d = dpop();
        // The proof names /v1/orders; the request goes to a raw path that
        // normalises to it but is routed elsewhere.
        for raw in [
            "/x/../orders",
            "/x/%2e%2e/orders",
            "/x/%2E%2E/orders",
            "/./orders",
            "/x/.%2e/orders",
        ] {
            let proof = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
            let r = d.check(Proof {
                proof: &proof,
                method: "POST",
                path: raw,
                host: None,
                token: "the-token",
                jkt: &key.jkt(),
                subject: "alice",
            });
            assert!(r.is_err(), "{raw} was accepted");
        }
        // Characters that `url` percent-encodes are no change of the path:
        // the proof names them encoded (or raw, which `url` encodes).
        for (raw, htu) in [
            ("/search/a|b", "https://api.example.com/v1/search/a|b"),
            ("/q/{id}", "https://api.example.com/v1/q/{id}"),
            ("/q/%7Bid%7D", "https://api.example.com/v1/q/%7Bid%7D"),
            ("/q/\"x\"", "https://api.example.com/v1/q/%22x%22"),
            ("/q/a^b", "https://api.example.com/v1/q/a^b"),
            ("/q/caf\u{e9}", "https://api.example.com/v1/q/caf%C3%A9"),
        ] {
            let proof = key.proof("POST", htu, "the-token");
            let r = d.check(Proof {
                proof: &proof,
                method: "POST",
                path: raw,
                host: None,
                token: "the-token",
                jkt: &key.jkt(),
                subject: "alice",
            });
            assert!(r.is_ok(), "{raw}: {r:?}");
        }
        // A backslash is still refused: `url` turns it into `/`.
        let proof = key.proof("POST", "https://api.example.com/v1/a/b", "the-token");
        let r = d.check(Proof {
            proof: &proof,
            method: "POST",
            path: "/a\\b",
            host: None,
            token: "the-token",
            jkt: &key.jkt(),
            subject: "alice",
        });
        assert!(r.is_err(), "a backslash path was accepted");
        // A dot inside a segment is just a name.
        assert!(!has_dot_segment("/files/a..b/.well-known"));
        assert!(has_dot_segment("/a\\..\\b"));
    }

    #[test]
    fn settings_are_checked() {
        let require = DpopConfig {
            mode: DpopMode::Require,
            ..DpopConfig::default()
        };
        assert!(
            Dpop::new(require.clone(), false)
                .err()
                .unwrap()
                .to_string()
                .contains("public_url")
        );
        assert!(Dpop::new(require, true).is_ok());
        let http = DpopConfig {
            public_url: Some("http://api.example.com".into()),
            ..DpopConfig::default()
        };
        assert!(Dpop::new(http, false).is_err());
        let old = DpopConfig {
            max_age_secs: 3600,
            ..DpopConfig::default()
        };
        assert!(Dpop::new(old, true).is_err());
        // Without public_url outside dev, no bound token gets through.
        let d = Dpop::new(DpopConfig::default(), false).unwrap();
        let key = ClientKey::new();
        let proof = key.proof("POST", "https://evil.example/orders", "the-token");
        assert!(check(&d, &proof, &key.jkt()).is_err());
    }
}

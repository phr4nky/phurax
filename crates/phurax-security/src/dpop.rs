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
//! ```
//!
//! The proof is checked as RFC 9449 §4.3 says: one `DPoP` header, a JWT of
//! type `dpop+jwt`, signed with an asymmetric algorithm by the public key
//! in its header (never a private or symmetric key), for this method and
//! URL (`htm`, `htu`), recent (`iat`), not seen before (`jti`), for this
//! token (`ath`), by the key the token is bound to (`cnf.jkt`, the key's
//! RFC 7638 thumbprint).
//!
//! Seen `jti` values are kept in memory per instance: a proof replayed to
//! another instance within `max_age_secs` is not detected there. Keep
//! `max_age_secs` short. They are kept per key, with a quota per key and
//! one per subject (the token's `sub`, over all its keys): a client that
//! floods proofs signed by its own keys only locks out its own tokens.
//!
//! The request path must be in normal form: a path with dot segments
//! (`/a/../b`, also percent-encoded) is refused, because the router does not
//! resolve them while `htu` comparison would.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use jsonwebtoken::{DecodingKey, Validation};
use phurax_core::{Error, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ALLOWED, Rejected};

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
}

impl Default for DpopConfig {
    fn default() -> Self {
        Self {
            mode: DpopMode::Allow,
            public_url: None,
            max_age_secs: 60,
        }
    }
}

/// The most proofs remembered against replays, over all keys (bounds the
/// memory; reaching it needs many keys, each over its quota).
const MAX_SEEN: usize = 500_000;
/// The most proofs remembered for one key (`cnf.jkt`): a key that sends
/// more within `max_age_secs` is refused, other keys are not affected.
const MAX_SEEN_PER_KEY: usize = 10_000;
/// The most proofs remembered for one subject over all its keys: one user
/// with many bound keys cannot fill [`MAX_SEEN`] alone.
const MAX_SEEN_PER_SUBJECT: usize = 20_000;
/// A proof's most bytes.
const MAX_PROOF: usize = 8 * 1024;
/// How far in the future `iat` may be (clock skew).
const FUTURE_SKEW: u64 = 5;

/// Checks DPoP proofs.
pub struct Dpop {
    config: DpopConfig,
    /// The public URL, normalised; in dev/test the request's `Host` is used
    /// without one.
    base: Option<url::Url>,
    dev: bool,
    /// Proofs seen, per key.
    seen: Mutex<Seen>,
}

/// Seen proofs: `jkt` → `jti` → when it may be forgotten.
#[derive(Default)]
struct Seen {
    by_key: HashMap<String, HashMap<String, u64>>,
    /// The subject each key's proofs were counted for.
    subject_of: HashMap<String, String>,
    /// Entries per subject, over its keys.
    by_subject: HashMap<String, usize>,
    /// Entries over all keys.
    total: usize,
}

impl Seen {
    /// Forgets expired entries and recounts.
    fn prune(&mut self, now: u64) {
        self.by_key.retain(|_, jtis| {
            jtis.retain(|_, t| *t >= now);
            !jtis.is_empty()
        });
        let by_key = &self.by_key;
        self.subject_of.retain(|k, _| by_key.contains_key(k));
        self.by_subject.clear();
        for (k, jtis) in &self.by_key {
            if let Some(subject) = self.subject_of.get(k) {
                *self.by_subject.entry(subject.clone()).or_default() += jtis.len();
            }
        }
        self.total = self.by_key.values().map(HashMap::len).sum();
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
        _ => return None,
    };
    Some(b64(&Sha256::digest(canonical.to_string().as_bytes())))
}

/// Members only private or symmetric keys have.
const PRIVATE: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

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
        })
    }

    /// The mode.
    pub fn mode(&self) -> DpopMode {
        self.config.mode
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
        // `set_path` resolves dot segments (also `%2e%2e`), the router does
        // not: the proof would be checked for another path than the one
        // routed. Only a path that is already in normal form is accepted.
        if url.path() != raw || has_dot_segment(path) {
            return Err(reject("the request path is not in normal form"));
        }
        Ok(url.to_string())
    }

    /// Checks a proof (RFC 9449 §4.3).
    pub(crate) fn check(&self, p: Proof<'_>) -> std::result::Result<(), Rejected> {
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
        let header =
            jsonwebtoken::decode_header(p.proof).map_err(|e| reject(format!("malformed: {e}")))?;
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
        let mut validation = Validation::new(header.alg);
        validation.set_required_spec_claims::<&str>(&[]);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        let claims = jsonwebtoken::decode::<Value>(p.proof, &key, &validation)
            .map_err(|e| reject(format!("signature: {e}")))?
            .claims;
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
        self.first_use(
            p.subject,
            &thumb,
            jti,
            iat + self.config.max_age_secs + FUTURE_SKEW,
        )
    }

    /// Remembers a proof of key `jkt` until it is too old anyway; refuses
    /// one seen before. Fails closed when the key's quota (or the global
    /// bound) is full: a flood of proofs must not open a replay window, and
    /// one key's flood must not lock out the others.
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
        if seen.total >= MAX_SEEN
            || seen.by_subject.get(subject).copied().unwrap_or(0) >= MAX_SEEN_PER_SUBJECT
        {
            seen.prune(now);
            if seen.by_subject.get(subject).copied().unwrap_or(0) >= MAX_SEEN_PER_SUBJECT {
                tracing::warn!(
                    subject,
                    "DPoP: too many recent proofs for one subject; proof refused"
                );
                return Err(reject(
                    "too many recent proofs for this subject (send fewer requests \
                     or lower auth.dpop.max_age_secs)",
                ));
            }
            if seen.total >= MAX_SEEN {
                tracing::warn!("DPoP: too many recent proofs to remember; proof refused");
                return Err(reject("too many recent proofs"));
            }
        }
        // A key counts for the subject that first used it (a key bound to
        // tokens of several subjects is charged to the first).
        let owner = seen
            .subject_of
            .entry(jkt.to_string())
            .or_insert_with(|| subject.to_string())
            .clone();
        let jtis = seen.by_key.entry(jkt.to_string()).or_default();
        if jtis.contains_key(jti) {
            return Err(reject("replayed (jti seen before)"));
        }
        if jtis.len() >= MAX_SEEN_PER_KEY {
            let before = jtis.len();
            jtis.retain(|_, t| *t >= now);
            let freed = before - jtis.len();
            seen.total -= freed;
            if let Some(n) = seen.by_subject.get_mut(&owner) {
                *n = n.saturating_sub(freed);
            }
            if jtis.len() >= MAX_SEEN_PER_KEY {
                tracing::warn!(
                    jkt,
                    "DPoP: too many recent proofs for one key; proof refused"
                );
                return Err(reject(
                    "too many recent proofs for this key (send fewer requests per key \
                     or lower auth.dpop.max_age_secs)",
                ));
            }
        }
        jtis.insert(jti.to_string(), until);
        seen.total += 1;
        *seen.by_subject.entry(owner).or_default() += 1;
        Ok(())
    }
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
        d.check(Proof {
            proof,
            method: "POST",
            path: "/orders",
            host: Some("evil.example"),
            token: "the-token",
            jkt,
            subject: "alice",
        })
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
    fn one_key_flooding_proofs_does_not_lock_out_other_keys() {
        let d = dpop();
        let until = now() + 60;
        for i in 0..MAX_SEEN_PER_KEY {
            d.first_use("mallory", "attacker-jkt", &format!("TEST-{i}"), until)
                .unwrap();
        }
        // The flooding key is refused (fail closed, no replay window) ...
        let err = d
            .first_use("mallory", "attacker-jkt", "TEST-more", until)
            .unwrap_err();
        assert!(err.0.contains("too many recent proofs"), "{}", err.0);
        // ... every other key still passes, once.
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
        // Expired entries free the key's quota again.
        let d = dpop();
        for i in 0..MAX_SEEN_PER_KEY {
            d.first_use("alice", "k", &format!("TEST-{i}"), 0).unwrap();
        }
        assert!(d.first_use("alice", "k", "TEST-new", until).is_ok());
        assert_eq!(d.seen.lock().unwrap().total, 1);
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
            ("too large", "a".repeat(9000), key.jkt()),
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

    #[test]
    fn one_subject_with_many_keys_does_not_lock_out_others() {
        let d = dpop();
        let until = now() + 60;
        // One user floods with many bound keys, each under its own quota.
        let mut refused = false;
        'keys: for k in 0..10 {
            for i in 0..MAX_SEEN_PER_KEY {
                if let Err(e) =
                    d.first_use("mallory", &format!("key-{k}"), &format!("TEST-{i}"), until)
                {
                    assert!(e.0.contains("subject"), "{}", e.0);
                    refused = true;
                    break 'keys;
                }
            }
        }
        assert!(refused, "the subject quota never applied");
        assert!(d.seen.lock().unwrap().total <= MAX_SEEN_PER_SUBJECT);
        // A fresh key of the same subject is refused too ...
        assert!(d.first_use("mallory", "key-new", "TEST-x", until).is_err());
        // ... everybody else still passes.
        let key = ClientKey::new();
        let proof = key.proof("POST", "https://api.example.com/v1/orders", "the-token");
        assert!(check(&d, &proof, &key.jkt()).is_ok());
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

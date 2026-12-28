//! Signed URLs: time-limited links that grant access to one `#[signed_url]`
//! endpoint without a token, for download links in mails, `<img>` and `<a>`
//! links in a browser, or files handed to a third party.
//!
//! ```toml
//! [signed_urls]
//! current = "k1"          # the key that signs new links
//! max_ttl_secs = 86400    # the longest lifetime of a link (default 1 day)
//!
//! [signed_urls.keys]
//! k1 = "…"                # PHURAX_SIGNED_URLS__KEYS__K1, from `cargo-phurax signed-url-key k1`
//! ```
//!
//! A link is the path and query of the endpoint plus `exp` (expiry, Unix
//! seconds), `kid` (key id), optionally `sub` (subject) and `sig`: an
//! HMAC-SHA256 over the exact path and every other query parameter, sorted.
//! Changing, adding or removing anything, or using it on another path,
//! breaks the signature.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Result, SignedUrlGrant};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::http::uri::PathAndQuery;
use phurax_http::http::{Method, Uri};
use phurax_http::middleware::Next;
use phurax_web::{__SignedUrls, SignedUrlVerifier};

/// Domain separation: a signature of something else never verifies here.
const DOMAIN: &str = "phurax-signed-url-v1";
/// Query parameters the framework adds; an application cannot use them.
const RESERVED: [&str; 4] = ["exp", "kid", "sig", "sub"];
const DEFAULT_MAX_TTL: u64 = 86_400;
/// One year: the upper bound of `max_ttl_secs`.
const MAX_MAX_TTL: u64 = 366 * 86_400;
const MIN_KEY_LEN: usize = 32;
const MAX_SUBJECT: usize = 256;
const MAX_PARAMS: usize = 64;

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SignedUrlsConfig {
    current: Option<String>,
    max_ttl_secs: Option<u64>,
    keys: BTreeMap<String, String>,
}

struct Inner {
    current: String,
    keys: HashMap<String, hmac::Key>,
    max_ttl: u64,
    ephemeral: bool,
}

/// Makes signed URLs for `#[signed_url]` endpoints. Inject it with
/// `#[inject] links: SignedUrls`; configure `[signed_urls]`.
///
/// ```ignore
/// let link = links.sign(&format!("/files/{id}"), Duration::from_secs(3600))?;
/// // "/files/42?exp=1767225600&kid=k1&sig=…": put your public base URL in front.
/// ```
#[derive(Clone)]
pub struct SignedUrls {
    inner: Arc<Inner>,
}

impl Component for SignedUrls {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            match c.try_get::<SignedUrls>() {
                Some(s) => Ok((*s).clone()),
                None => Self::from_config(c.config()),
            }
        })
    }
}

fn config_error(msg: impl std::fmt::Display) -> Error {
    Error::config(format!("signed_urls: {msg}"))
}

fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Names of query parameters: plain characters only, so that no two
/// spellings (`a`, `%61`) name the same parameter.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// The path rules of a link: absolute, no empty or dot segments (also
/// percent-encoded), no encoded slash or backslash. The signature covers the
/// path byte for byte, so these only keep ambiguous links from being made.
fn check_path(path: &str) -> std::result::Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("the path does not start with `/`");
    }
    if path.contains("//") {
        return Err("the path has an empty segment (`//`)");
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains('\\') || lower.contains("%5c") || lower.contains("%2f") {
        return Err("the path has a backslash or an encoded slash");
    }
    for segment in lower.split('/') {
        let decoded = segment.replace("%2e", ".");
        if decoded == "." || decoded == ".." {
            return Err("the path has a `.` or `..` segment");
        }
    }
    Ok(())
}

/// Splits a raw query into `(name, raw pair)`; refuses empty and duplicate
/// parameters and names that are not plain.
fn parse_query(query: &str) -> std::result::Result<Vec<(&str, &str)>, &'static str> {
    let mut out = Vec::new();
    if query.is_empty() {
        return Ok(out);
    }
    let mut seen = HashSet::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err("an empty query parameter");
        }
        let name = pair.split_once('=').map_or(pair, |(n, _)| n);
        if !valid_name(name) {
            return Err("a query parameter name that is not plain");
        }
        if !seen.insert(name) {
            return Err("a duplicate query parameter");
        }
        out.push((name, pair));
        if out.len() > MAX_PARAMS {
            return Err("too many query parameters");
        }
    }
    Ok(out)
}

/// What is signed: the format, the path and every parameter but `sig`,
/// sorted.
fn canonical(path: &str, pairs: &[&str]) -> String {
    let mut sorted = pairs.to_vec();
    sorted.sort_unstable();
    format!("{DOMAIN}\n{path}\n{}", sorted.join("&"))
}

fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl SignedUrls {
    fn from_config(config: &Config) -> Result<Self> {
        let cfg: SignedUrlsConfig = config.get_section("signed_urls")?;
        let max_ttl = cfg.max_ttl_secs.unwrap_or(DEFAULT_MAX_TTL);
        if !(1..=MAX_MAX_TTL).contains(&max_ttl) {
            return Err(config_error(format!(
                "max_ttl_secs is between 1 and {MAX_MAX_TTL} (a year); a link is a credential \
                 anyone who has it can use, keep its life short"
            )));
        }
        if cfg.keys.is_empty() {
            if !config.profile().is_dev_or_test() {
                return Err(config_error(
                    "no keys: run `cargo-phurax signed-url-key k1`, put the key in the \
                     environment (PHURAX_SIGNED_URLS__KEYS__K1) and set [signed_urls] \
                     current = \"k1\"",
                ));
            }
            // Dev and test: a key for this run only; links do not survive a
            // restart.
            let mut key = [0u8; 32];
            aws_lc_rs::rand::fill(&mut key).map_err(|_| {
                Error::internal(std::io::Error::other("signed_urls: no randomness"))
            })?;
            return Ok(Self {
                inner: Arc::new(Inner {
                    current: "dev".into(),
                    keys: HashMap::from([(
                        "dev".to_string(),
                        hmac::Key::new(hmac::HMAC_SHA256, &key),
                    )]),
                    max_ttl,
                    ephemeral: true,
                }),
            });
        }
        let mut keys = HashMap::new();
        for (id, value) in &cfg.keys {
            if !valid_id(id) {
                return Err(config_error(format!(
                    "key id `{id}`: 1–32 lowercase letters, digits or `_` (it is part of every link)"
                )));
            }
            let env = format!("PHURAX_SIGNED_URLS__KEYS__{}", id.to_ascii_uppercase());
            let bytes = B64
                .decode(value.trim())
                .ok()
                .filter(|b| b.len() >= MIN_KEY_LEN)
                .ok_or_else(|| {
                    config_error(format!(
                        "signed_urls.keys.{id} ({env}) is not at least {MIN_KEY_LEN} bytes of \
                         base64url; create a key with `cargo-phurax signed-url-key {id}`"
                    ))
                })?;
            keys.insert(id.clone(), hmac::Key::new(hmac::HMAC_SHA256, &bytes));
        }
        let current = match (&cfg.current, cfg.keys.len()) {
            (Some(c), _) => c.clone(),
            (None, 1) => cfg.keys.keys().next().cloned().unwrap_or_default(),
            (None, _) => {
                return Err(config_error(
                    "several keys: set [signed_urls] current to the one that signs new links \
                     (the others still verify links made with them)",
                ));
            }
        };
        if !keys.contains_key(&current) {
            return Err(config_error(format!(
                "current = \"{current}\" is not under [signed_urls.keys] \
                 (PHURAX_SIGNED_URLS__KEYS__{})",
                current.to_ascii_uppercase()
            )));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                current,
                keys,
                max_ttl,
                ephemeral: false,
            }),
        })
    }

    /// A link to `path_and_query` (e.g. `/files/42?download=1`) that works
    /// for `ttl`, for anyone who has it. The result is the path and query
    /// with `exp`, `kid` and `sig` added: put the public base URL of the
    /// application in front. Encode path segments and query values yourself
    /// (spaces as `%20`).
    ///
    /// Fails for a `ttl` of zero or longer than `[signed_urls]
    /// max_ttl_secs`, and for paths that are not plain: not absolute, with
    /// `//`, `.` or `..` segments, an encoded slash or backslash, query
    /// parameters named `exp`, `kid`, `sig` or `sub`, or a name twice.
    pub fn sign(&self, path_and_query: &str, ttl: Duration) -> Result<String> {
        self.sign_at(now(), None, path_and_query, ttl)
    }

    /// Like [`sign`](Self::sign), for one subject: the link carries it
    /// (`sub`), and the endpoint sees it as the [`Principal`](crate::Principal)
    /// of the request (no roles). Use it to know whom a link was made for,
    /// e.g. to check that the file still belongs to them.
    pub fn sign_for(&self, subject: &str, path_and_query: &str, ttl: Duration) -> Result<String> {
        self.sign_at(now(), Some(subject), path_and_query, ttl)
    }

    /// The longest lifetime of a link (`[signed_urls] max_ttl_secs`).
    pub fn max_ttl(&self) -> Duration {
        Duration::from_secs(self.inner.max_ttl)
    }

    /// `true` with the random key of a dev or test run (no `[signed_urls.keys]`).
    pub fn is_ephemeral(&self) -> bool {
        self.inner.ephemeral
    }

    fn sign_at(
        &self,
        now: u64,
        subject: Option<&str>,
        target: &str,
        ttl: Duration,
    ) -> Result<String> {
        let secs = ttl.as_secs();
        if secs == 0 || secs > self.inner.max_ttl {
            return Err(Error::internal(std::io::Error::other(format!(
                "signed_urls: a link lives 1 to {} seconds ([signed_urls] max_ttl_secs), not {secs}",
                self.inner.max_ttl
            ))));
        }
        let refuse = |reason: &str| Error::bad_request(format!("signed URL: {reason}"));
        if !target.starts_with('/') || target.contains('#') {
            return Err(refuse(
                "give an absolute path with an optional query, no fragment",
            ));
        }
        let pq: PathAndQuery = target
            .parse()
            .map_err(|_| refuse("not a valid path and query (encode spaces as %20)"))?;
        let path = pq.path();
        check_path(path).map_err(refuse)?;
        let query = pq.query().unwrap_or("");
        let params = parse_query(query).map_err(refuse)?;
        if let Some((name, _)) = params.iter().find(|(n, _)| RESERVED.contains(n)) {
            return Err(refuse(&format!(
                "`{name}` is a parameter of the link itself; name yours differently"
            )));
        }
        let mut ours = vec![
            format!("exp={}", now + secs),
            format!("kid={}", self.inner.current),
        ];
        if let Some(subject) = subject {
            if subject.is_empty() || subject.len() > MAX_SUBJECT {
                return Err(refuse(&format!("a subject has 1 to {MAX_SUBJECT} bytes")));
            }
            ours.push(format!("sub={}", encode(subject)));
        }
        let mut pairs: Vec<&str> = params.iter().map(|(_, p)| *p).collect();
        pairs.extend(ours.iter().map(String::as_str));
        let key = &self.inner.keys[&self.inner.current];
        let tag = hmac::sign(key, canonical(path, &pairs).as_bytes());
        let mut url = String::from(path);
        url.push('?');
        if !query.is_empty() {
            url.push_str(query);
            url.push('&');
        }
        url.push_str(&ours.join("&"));
        url.push_str("&sig=");
        url.push_str(&B64.encode(tag.as_ref()));
        Ok(url)
    }

    /// Checks a request for a `#[signed_url]` endpoint; the error is the
    /// reason, for the log only.
    fn verify_at(
        &self,
        now: u64,
        method: &Method,
        uri: &Uri,
    ) -> std::result::Result<SignedUrlGrant, &'static str> {
        if method != Method::GET && method != Method::HEAD {
            return Err("method is not GET or HEAD");
        }
        let path = uri.path();
        check_path(path)?;
        let query = uri.query().ok_or("no signature")?;
        let params = parse_query(query)?;
        let value = |name: &str| {
            params
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, pair)| pair.split_once('=').map_or("", |(_, v)| v))
        };
        let sig = value("sig").ok_or("no signature")?;
        let exp = value("exp").ok_or("no expiry")?;
        let kid = value("kid").ok_or("no key id")?;
        let key = self.inner.keys.get(kid).ok_or("unknown key id")?;
        let tag = B64
            .decode(sig)
            .ok()
            .filter(|t| t.len() == 32)
            .ok_or("malformed signature")?;
        let pairs: Vec<&str> = params
            .iter()
            .filter(|(n, _)| *n != "sig")
            .map(|(_, p)| *p)
            .collect();
        // Constant time.
        hmac::verify(key, canonical(path, &pairs).as_bytes(), &tag)
            .map_err(|_| "signature does not match")?;
        if exp.is_empty() || exp.len() > 12 || !exp.bytes().all(|b| b.is_ascii_digit()) {
            return Err("malformed expiry");
        }
        let expires_at: u64 = exp.parse().map_err(|_| "malformed expiry")?;
        if expires_at <= now {
            return Err("expired");
        }
        if expires_at - now > self.inner.max_ttl {
            return Err("expiry beyond max_ttl_secs");
        }
        let subject = match value("sub") {
            None => None,
            Some(raw) => Some(
                decode(raw)
                    .filter(|s| !s.is_empty() && s.len() <= MAX_SUBJECT)
                    .ok_or("malformed subject")?,
            ),
        };
        Ok(SignedUrlGrant::__verified(
            subject,
            kid.to_string(),
            expires_at,
        ))
    }
}

impl SignedUrlVerifier for SignedUrls {
    fn verify(
        &self,
        method: &Method,
        uri: &Uri,
    ) -> std::result::Result<SignedUrlGrant, &'static str> {
        self.verify_at(now(), method, uri)
    }
}

/// Registers [`SignedUrls`] (a key mistake stops the application at start)
/// and hands it to the access guard of `#[signed_url]` endpoints.
#[derive(Default)]
pub struct SignedUrlsExtension;

#[async_trait]
impl phurax_core::Extension for SignedUrlsExtension {
    fn name(&self) -> &'static str {
        "signed-urls"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        container.insert(SignedUrls::from_config(container.config())?);
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let signed = container
            .try_get::<SignedUrls>()
            .ok_or_else(|| Error::Injection("SignedUrls missing".into()))?;
        let verifier = __SignedUrls(Arc::new((*signed).clone()));
        Ok(router.layer(phurax_http::middleware::from_fn(
            move |mut req: Request, next: Next| {
                req.extensions_mut().insert(verifier.clone());
                next.run(req)
            },
        )))
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        if container
            .try_get::<SignedUrls>()
            .is_some_and(|s| s.is_ephemeral())
        {
            tracing::warn!(
                "signed_urls: no [signed_urls.keys], using a key for this run only (dev/test)"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    const NOW: u64 = 1_800_000_000;

    fn key() -> String {
        B64.encode([7u8; 32])
    }

    fn with(toml: &str, profile: Profile) -> Result<SignedUrls> {
        SignedUrls::from_config(&Config::from_toml_str(toml, profile).unwrap())
    }

    fn links() -> SignedUrls {
        with(
            &format!("[signed_urls.keys]\nk1 = \"{}\"\n", key()),
            Profile::Prod,
        )
        .unwrap()
    }

    fn check(s: &SignedUrls, url: &str) -> std::result::Result<SignedUrlGrant, &'static str> {
        s.verify_at(NOW + 10, &Method::GET, &url.parse::<Uri>().unwrap())
    }

    #[test]
    fn a_link_verifies_and_carries_its_subject() {
        let s = links();
        let url = s
            .sign_at(NOW, None, "/files/42?download=1", Duration::from_secs(60))
            .unwrap();
        assert!(url.starts_with("/files/42?download=1&exp="), "{url}");
        let grant = check(&s, &url).unwrap();
        assert_eq!(grant.subject, None);
        assert_eq!(grant.key_id, "k1");
        assert_eq!(grant.expires_at, NOW + 60);
        let url = s
            .sign_at(NOW, Some("bob@example.com"), "/f", Duration::from_secs(60))
            .unwrap();
        assert!(url.contains("sub=bob%40example.com"), "{url}");
        assert_eq!(
            check(&s, &url).unwrap().subject.as_deref(),
            Some("bob@example.com")
        );
        // HEAD as well, other methods not.
        let uri: Uri = url.parse().unwrap();
        assert!(s.verify_at(NOW, &Method::HEAD, &uri).is_ok());
        assert_eq!(
            s.verify_at(NOW, &Method::POST, &uri).unwrap_err(),
            "method is not GET or HEAD"
        );
    }

    #[test]
    fn the_signature_format_is_stable() {
        // Another implementation (or a test) can make the same link.
        let s = links();
        let url = s
            .sign_at(NOW, None, "/a?z=1&b=2", Duration::from_secs(5))
            .unwrap();
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[7u8; 32]);
        let msg = format!("phurax-signed-url-v1\n/a\nb=2&exp={}&kid=k1&z=1", NOW + 5);
        let sig = B64.encode(hmac::sign(&key, msg.as_bytes()).as_ref());
        assert_eq!(url, format!("/a?z=1&b=2&exp={}&kid=k1&sig={sig}", NOW + 5));
    }

    #[test]
    fn tampering_is_refused() {
        let s = links();
        let url = s
            .sign_at(NOW, Some("bob"), "/files/1?v=a", Duration::from_secs(60))
            .unwrap();
        let bad = |u: String, reason: &str| assert_eq!(check(&s, &u).unwrap_err(), reason, "{u}");
        bad(
            url.replace("/files/1", "/files/2"),
            "signature does not match",
        );
        bad(url.replace("v=a", "v=b"), "signature does not match");
        bad(
            url.replace("sub=bob", "sub=eve"),
            "signature does not match",
        );
        bad(format!("{url}&x=1"), "signature does not match");
        bad(url.replace("v=a&", ""), "signature does not match");
        bad(url.replace("kid=k1", "kid=k2"), "unknown key id");
        bad(format!("{url}&v=a"), "a duplicate query parameter");
        bad(url.replace("exp=", "exp=1"), "signature does not match");
        bad(url.replace("&sig=", "&sig=A"), "malformed signature");
        bad(
            url.replace("v=a", "%76=a"),
            "a query parameter name that is not plain",
        );
        bad(url.replace("&exp", "&&exp"), "an empty query parameter");
        bad("/files/1".into(), "no signature");
        // Encoding and path tricks.
        bad(
            url.replace("/files/1", "/files//1"),
            "the path has an empty segment (`//`)",
        );
        bad(
            url.replace("/files/1", "/x/../files/1"),
            "the path has a `.` or `..` segment",
        );
        bad(
            url.replace("/files/1", "/files/%2e%2E/1"),
            "the path has a `.` or `..` segment",
        );
        bad(
            url.replace("/files/1", "/files%2F1"),
            "the path has a backslash or an encoded slash",
        );
        bad(
            url.replace("/files/1", "/FILES/1"),
            "signature does not match",
        );
        bad(
            url.replace("/files/1", "/files/%31"),
            "signature does not match",
        );
    }

    #[test]
    fn expiry_and_lifetime() {
        let s = links();
        let url = s.sign_at(NOW, None, "/f", Duration::from_secs(60)).unwrap();
        let uri: Uri = url.parse().unwrap();
        assert!(s.verify_at(NOW + 59, &Method::GET, &uri).is_ok());
        assert_eq!(
            s.verify_at(NOW + 60, &Method::GET, &uri).unwrap_err(),
            "expired"
        );
        // Signed (with the key) for longer than allowed: refused all the same.
        let long = with(
            &format!(
                "[signed_urls]\nmax_ttl_secs = 100000\n[signed_urls.keys]\nk1 = \"{}\"\n",
                key()
            ),
            Profile::Prod,
        )
        .unwrap()
        .sign_at(NOW, None, "/f", Duration::from_secs(90_000))
        .unwrap();
        assert_eq!(check(&s, &long).unwrap_err(), "expiry beyond max_ttl_secs");
        // Lifetimes out of range are not signed.
        assert!(s.sign_at(NOW, None, "/f", Duration::from_secs(0)).is_err());
        assert!(
            s.sign_at(NOW, None, "/f", Duration::from_secs(86_401))
                .is_err()
        );
    }

    #[test]
    fn ambiguous_links_are_not_signed() {
        let s = links();
        for target in [
            "files/1",
            "//evil.example/x",
            "/a/../b",
            "/a/%2E/b",
            "/a%2fb",
            "/a\\b",
            "/a?exp=1",
            "/a?sig=1",
            "/a?sub=x",
            "/a?x=1&x=2",
            "/a?x=1&&y=2",
            "/a#top",
            "/a b",
        ] {
            assert!(
                s.sign_at(NOW, None, target, Duration::from_secs(5))
                    .is_err(),
                "{target}"
            );
        }
        assert!(
            s.sign_at(NOW, Some(""), "/a", Duration::from_secs(5))
                .is_err()
        );
    }

    #[test]
    fn rotation_keeps_old_keys_verifying() {
        let old_key = B64.encode([1u8; 32]);
        let new_key = B64.encode([2u8; 32]);
        let old = with(
            &format!("[signed_urls.keys]\nk1 = \"{old_key}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        let link = old
            .sign_at(NOW, None, "/f", Duration::from_secs(60))
            .unwrap();
        let both = with(
            &format!("[signed_urls]\ncurrent = \"k2\"\n[signed_urls.keys]\nk1 = \"{old_key}\"\nk2 = \"{new_key}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        assert_eq!(check(&both, &link).unwrap().key_id, "k1");
        let fresh = both
            .sign_at(NOW, None, "/f", Duration::from_secs(60))
            .unwrap();
        assert!(fresh.contains("kid=k2"));
        // k1 retired: its links stop working.
        let only_new = with(
            &format!("[signed_urls.keys]\nk2 = \"{new_key}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        assert_eq!(check(&only_new, &link).unwrap_err(), "unknown key id");
        // A link signed with another key under the same id.
        let other = with(
            &format!("[signed_urls.keys]\nk1 = \"{new_key}\"\n"),
            Profile::Prod,
        )
        .unwrap();
        assert_eq!(
            check(&other, &link).unwrap_err(),
            "signature does not match"
        );
    }

    #[test]
    fn configuration_errors_name_the_fix() {
        let err = with("", Profile::Prod).err().unwrap().to_string();
        assert!(err.contains("PHURAX_SIGNED_URLS__KEYS__K1"), "{err}");
        assert!(with("", Profile::Test).unwrap().is_ephemeral());
        let err = with("[signed_urls.keys]\nk1 = \"c2hvcnQ\"\n", Profile::Prod)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("cargo-phurax signed-url-key k1"), "{err}");
        let two = format!("[signed_urls.keys]\na = \"{0}\"\nb = \"{0}\"\n", key());
        assert!(with(&two, Profile::Prod).is_err());
        let missing = format!(
            "[signed_urls]\ncurrent = \"x\"\n[signed_urls.keys]\na = \"{}\"\n",
            key()
        );
        assert!(with(&missing, Profile::Prod).is_err());
        let ttl = format!(
            "[signed_urls]\nmax_ttl_secs = 0\n[signed_urls.keys]\na = \"{}\"\n",
            key()
        );
        assert!(with(&ttl, Profile::Prod).is_err());
        assert!(with("[signed_urls]\nunknown = 1\n", Profile::Test).is_err());
    }
}

//! The application's namespace in shared stores (Redis): several
//! applications on one Redis never read each other's tickets, sessions,
//! idempotency records, rate-limit counters or cache entries.
//!
//! ```toml
//! [app]
//! namespace = "orders"   # default: `app.name`, else (dev and test only) the executable's name
//! ```
//!
//! In prod, an application that uses Redis must set `app.namespace` or
//! `app.name`: the executable's name is often the same for every
//! application (`server`, `app` in container images), and two applications
//! with one namespace on one Redis would share sessions, WebSocket tickets,
//! rate limits and idempotency records.
//!
//! Every key starts with `phurax:<namespace>:`, and values that grant
//! access or are served to callers (WebSocket tickets, sessions, passkeys,
//! `#[cached(store = "redis")]` values, idempotency records) also carry the
//! namespace, so a record copied under another application's key is
//! refused.
//!
//! The namespace only keeps honest applications apart. With
//! `app.store_secret` (at least 32 bytes, e.g. `PHURAX_APP__STORE_SECRET`,
//! the same on every instance) these values also carry an HMAC-SHA256 over
//! the namespace, the key and the value: a client that can write to the
//! Redis but does not know the secret can no longer plant a WebSocket
//! ticket, session, passkey record, cached value or idempotency record.
//! Setting or changing the secret ends the stored sessions, tickets and
//! passkeys, and empties the caches and idempotency records.
//!
//! In prod the secret is required as soon as one of these stores is in
//! Redis (`auth.session.store = "redis"`, which also holds passkeys,
//! `http.websockets.ticket_store = "redis"` or
//! `http.idempotency.store = "redis"`): the start fails without it. Redis
//! caches without it stay off (every call computes its value, an error is
//! logged), since a Redis may be configured for other stores only.
//! `app.allow_store_without_secret = true` starts anyway (namespace binding
//! only, with a warning), for a Redis that only this application can write.
//!
//! The HMAC does not stop replays: a client that can read and write the
//! Redis can put back a value this application sealed earlier under the
//! same key (a passkey list from before a passkey was removed, a session
//! record from before a logout until its own `max_age_secs` and idle
//! timeout). Only state outside that Redis could tell an old value from
//! the current one; protect the Redis against writers (ACLs, TLS, network
//! policy) and treat the secret as defense in depth against writers that
//! cannot read.
#![cfg_attr(not(feature = "redis"), allow(dead_code))]

#[cfg(test)]
use phurax_core::namespace::MAX_LEN;
#[allow(unused_imports)]
pub(crate) use phurax_core::namespace::app_namespace;
use phurax_core::{Config, Error, Result};

/// Smallest `app.store_secret`, in bytes.
const MIN_SECRET: usize = 32;
/// Bytes of the HMAC appended with `app.store_secret`.
const TAG_LEN: usize = 32;

/// How access-granting values in the shared store are bound to this
/// application: its namespace, and with `app.store_secret` an HMAC.
#[derive(Clone)]
#[cfg_attr(
    not(all(feature = "redis", any(feature = "oidc", feature = "websockets"))),
    allow(dead_code)
)]
pub(crate) struct Binding {
    pub(crate) namespace: String,
    #[cfg(feature = "redis")]
    mac: Option<aws_lc_rs::hmac::Key>,
}

#[cfg_attr(
    not(all(feature = "redis", any(feature = "oidc", feature = "websockets"))),
    allow(dead_code)
)]
impl Binding {
    /// The namespace and `app.store_secret` of the configuration.
    pub(crate) fn load(config: &Config) -> Result<Self> {
        Self::load_for(config, "sessions, passkeys and WebSocket tickets")
    }

    /// [`Binding::load`] for a store whose values are `what` (named in the
    /// start error and the warning).
    pub(crate) fn load_for(config: &Config, what: &str) -> Result<Self> {
        let namespace = app_namespace(config)?;
        let secret = config.get_opt::<String>("app.store_secret")?;
        if let Some(secret) = &secret
            && secret.len() < MIN_SECRET
        {
            return Err(Error::config(format!(
                "app.store_secret must be at least {MIN_SECRET} bytes (PHURAX_APP__STORE_SECRET; \
                 e.g. `openssl rand -base64 48`)"
            )));
        }
        if secret.is_none() && !config.profile().is_dev_or_test() {
            if !config.get_or("app.allow_store_without_secret", false)? {
                return Err(Error::config(format!(
                    "app.store_secret is not set: {what} in Redis would be bound to the namespace \
                     only, so anyone who can write to that Redis could forge them; set \
                     PHURAX_APP__STORE_SECRET (32+ bytes, the same on every instance; e.g. \
                     `openssl rand -base64 48`), or set app.allow_store_without_secret = true for \
                     a Redis only this application can write"
                )));
            }
            tracing::warn!(
                "app.store_secret is not set (app.allow_store_without_secret = true): {what} in \
                 Redis are bound to the namespace only, so anyone who can write to that Redis can \
                 forge them; set PHURAX_APP__STORE_SECRET (32+ bytes, the same on every instance)"
            );
        }
        Ok(Self::new(namespace, secret.as_deref()))
    }

    /// A binding to `namespace`, with an HMAC under `secret` if given.
    pub(crate) fn new(namespace: String, secret: Option<&str>) -> Self {
        #[cfg(not(feature = "redis"))]
        let _ = secret;
        Self {
            namespace,
            #[cfg(feature = "redis")]
            mac: secret
                .map(|s| aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, s.as_bytes())),
        }
    }

    #[cfg(feature = "redis")]
    fn tag_input(&self, key: &str, value: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(32 + self.namespace.len() + key.len() + value.len());
        input.extend_from_slice(b"phurax-store-v1\0");
        for part in [self.namespace.as_bytes(), key.as_bytes()] {
            input.extend_from_slice(&(part.len() as u32).to_be_bytes());
            input.extend_from_slice(part);
        }
        input.extend_from_slice(value);
        input
    }

    /// `value`, stored under `key`, bound to this application.
    pub(crate) fn seal(&self, key: &str, value: &[u8]) -> Vec<u8> {
        #[cfg_attr(not(feature = "redis"), allow(unused_mut))]
        let mut out = seal(&self.namespace, value);
        #[cfg(feature = "redis")]
        if let Some(mac) = &self.mac {
            let tag = aws_lc_rs::hmac::sign(mac, &self.tag_input(key, value));
            out.extend_from_slice(tag.as_ref());
        }
        #[cfg(not(feature = "redis"))]
        let _ = key;
        out
    }

    /// The value of [`Binding::seal`] read from `key`, `None` if it was not
    /// sealed by this application (for this key).
    pub(crate) fn open(&self, key: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        #[cfg(feature = "redis")]
        if let Some(mac) = &self.mac {
            let split = sealed.len().checked_sub(TAG_LEN)?;
            let (body, tag) = sealed.split_at(split);
            let value = open(&self.namespace, body)?;
            aws_lc_rs::hmac::verify(mac, &self.tag_input(key, &value), tag).ok()?;
            return Some(value);
        }
        #[cfg(not(feature = "redis"))]
        let _ = (key, TAG_LEN);
        open(&self.namespace, sealed)
    }
}

/// `value` bound to `namespace`: `<len><namespace><value>`.
#[cfg_attr(
    not(all(feature = "redis", any(feature = "oidc", feature = "websockets"))),
    allow(dead_code)
)]
pub(crate) fn seal(namespace: &str, value: &[u8]) -> Vec<u8> {
    let ns = namespace.as_bytes();
    let mut out = Vec::with_capacity(1 + ns.len() + value.len());
    out.push(ns.len() as u8);
    out.extend_from_slice(ns);
    out.extend_from_slice(value);
    out
}

/// The value of [`seal`] if it was bound to `namespace`, else `None`.
#[cfg_attr(
    not(all(feature = "redis", any(feature = "oidc", feature = "websockets"))),
    allow(dead_code)
)]
pub(crate) fn open(namespace: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    let ns = namespace.as_bytes();
    let (&len, rest) = sealed.split_first()?;
    let rest = rest.strip_prefix(ns).filter(|_| len as usize == ns.len())?;
    Some(rest.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(toml: &str) -> phurax_core::Config {
        phurax_core::Config::from_toml_str(toml, phurax_core::Profile::Test).unwrap()
    }

    #[test]
    fn the_namespace_comes_from_the_configuration() {
        assert_eq!(
            app_namespace(&config("[app]\nnamespace = \"Orders API\"\nname = \"x\"")).unwrap(),
            "orders-api"
        );
        assert_eq!(
            app_namespace(&config("[app]\nname = \"Shop*[1]\"")).unwrap(),
            "shop--1"
        );
        assert!(app_namespace(&config("[app]\nnamespace = \"***\"")).is_err());
        // Without either: the executable's name, never empty (dev/test).
        let ns = app_namespace(&config("")).unwrap();
        assert!(!ns.is_empty() && ns.len() <= MAX_LEN);
        assert!(!ns.contains(['*', '?', '[', ']', '\\', ':']));
    }

    /// With `app.store_secret`, a value someone wrote to the store without
    /// the secret, or moved to another key, is refused.
    #[cfg(feature = "redis")]
    #[test]
    fn values_need_the_store_secret() {
        let secret = "0123456789abcdef0123456789abcdef";
        let app = Binding::new("shop".into(), Some(secret));
        let sealed = app.seal("ws-ticket:a", b"{\"subject\":\"alice\"}");
        assert_eq!(
            app.open("ws-ticket:a", &sealed).as_deref(),
            Some(&b"{\"subject\":\"alice\"}"[..])
        );
        // Moved to another key.
        assert_eq!(app.open("ws-ticket:b", &sealed), None);
        // Forged by a Redis writer who knows the namespace but not the secret.
        let forged =
            Binding::new("shop".into(), None).seal("ws-ticket:a", b"{\"subject\":\"admin\"}");
        assert_eq!(app.open("ws-ticket:a", &forged), None);
        let other = Binding::new("shop".into(), Some("another-secret-another-secret-xx"));
        assert_eq!(
            app.open("ws-ticket:a", &other.seal("ws-ticket:a", b"x")),
            None
        );
        // Tampered value.
        let mut tampered = sealed.clone();
        tampered[6] ^= 1;
        assert_eq!(app.open("ws-ticket:a", &tampered), None);
        assert_eq!(app.open("ws-ticket:a", b""), None);
        // Without a secret: the namespace binding as before.
        let plain = Binding::new("shop".into(), None);
        assert_eq!(
            plain.open("k", &plain.seal("k", b"v")).as_deref(),
            Some(&b"v"[..])
        );
        // Too short a secret stops the start.
        let short = Config::from_toml_str(
            "[app]\nnamespace = \"shop\"\nstore_secret = \"short\"",
            phurax_core::Profile::Test,
        )
        .unwrap();
        assert!(Binding::load(&short).is_err());
    }

    /// K06: in prod, sessions, passkeys and tickets in Redis need
    /// `app.store_secret`, or the explicit opt-out; dev and test start
    /// without one.
    #[test]
    fn prod_needs_the_store_secret_or_an_explicit_opt_out() {
        let load =
            |toml: &str, profile| Binding::load(&Config::from_toml_str(toml, profile).unwrap());
        let err = load("[app]\nnamespace = \"shop\"", phurax_core::Profile::Prod)
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("app.store_secret"), "{err}");
        assert!(err.contains("app.allow_store_without_secret"), "{err}");
        let secret =
            "[app]\nnamespace = \"shop\"\nstore_secret = \"MARKER-store-secret-0123456789abcdef\"";
        assert!(load(secret, phurax_core::Profile::Prod).is_ok());
        let opt_out = "[app]\nnamespace = \"shop\"\nallow_store_without_secret = true";
        assert!(load(opt_out, phurax_core::Profile::Prod).is_ok());
        assert!(load("[app]\nnamespace = \"shop\"", phurax_core::Profile::Dev).is_ok());
        assert!(load("[app]\nnamespace = \"shop\"", phurax_core::Profile::Test).is_ok());
    }

    #[test]
    fn prod_needs_an_explicit_namespace() {
        let prod = |toml: &str| Config::from_toml_str(toml, phurax_core::Profile::Prod).unwrap();
        // Two images that both call their binary `server` must not share
        // one namespace by accident.
        let err = app_namespace(&prod("")).unwrap_err().to_string();
        assert!(err.contains("app.name"), "{err}");
        assert_eq!(
            app_namespace(&prod("[app]\nname = \"orders\"")).unwrap(),
            "orders"
        );
        assert_eq!(
            app_namespace(&prod("[app]\nnamespace = \"billing\"")).unwrap(),
            "billing"
        );
    }

    #[test]
    fn values_of_another_namespace_are_refused() {
        let sealed = seal("shop", b"ticket");
        assert_eq!(open("shop", &sealed).as_deref(), Some(&b"ticket"[..]));
        assert_eq!(open("admin", &sealed), None);
        assert_eq!(open("sho", &sealed), None);
        assert_eq!(open("shopx", &sealed), None);
        assert_eq!(open("shop", b""), None);
        // An unbound (old) value is refused too.
        assert_eq!(open("shop", b"{\"subject\":\"a\"}"), None);
    }
}

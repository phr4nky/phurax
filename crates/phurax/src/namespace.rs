//! The application's namespace in shared stores (Redis): several
//! applications on one Redis never read each other's tickets, sessions,
//! idempotency records, rate-limit counters or cache entries.
//!
//! ```toml
//! [app]
//! namespace = "orders"   # default: `app.name`, else the executable's name
//! ```
//!
//! Every key starts with `phurax:<namespace>:`, and values that grant
//! access (WebSocket tickets, sessions, passkeys) also carry the namespace,
//! so a record copied under another application's key is refused.
#![cfg_attr(not(feature = "redis"), allow(dead_code))]

#[cfg(test)]
use phurax_core::namespace::MAX_LEN;
#[allow(unused_imports)]
pub(crate) use phurax_core::namespace::app_namespace;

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
        // Without either: the executable's name, never empty.
        let ns = app_namespace(&config("")).unwrap();
        assert!(!ns.is_empty() && ns.len() <= MAX_LEN);
        assert!(!ns.contains(['*', '?', '[', ']', '\\', ':']));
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

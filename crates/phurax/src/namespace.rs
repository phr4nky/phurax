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

use phurax_core::{Config, Error, Result};

/// Longest namespace.
const MAX_LEN: usize = 64;

/// Lower-case letters, digits, `-`, `_` and `.`; everything else becomes
/// `-`. `None` if nothing usable is left.
fn sanitize(raw: &str) -> Option<String> {
    let s: String = raw
        .trim()
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(MAX_LEN)
        .collect();
    let s = s.trim_matches('-').to_string();
    (!s.is_empty()).then_some(s)
}

/// The name of the running executable (normally the package's binary).
fn executable_name() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    sanitize(exe.file_stem()?.to_str()?)
}

/// The namespace: `app.namespace`, else `app.name`, else the executable's
/// name, else `phurax`.
pub(crate) fn app_namespace(config: &Config) -> Result<String> {
    if let Some(raw) = config.get_opt::<String>("app.namespace")? {
        return sanitize(&raw).ok_or_else(|| {
            Error::config(
                "app.namespace must contain letters or digits (it separates this application's \
                 keys in a shared Redis), e.g. app.namespace = \"orders\"",
            )
        });
    }
    if let Some(ns) = config
        .get_opt::<String>("app.name")?
        .and_then(|n| sanitize(&n))
    {
        return Ok(ns);
    }
    Ok(executable_name().unwrap_or_else(|| "phurax".to_string()))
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

    fn config(toml: &str) -> Config {
        Config::from_toml_str(toml, phurax_core::Profile::Test).unwrap()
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

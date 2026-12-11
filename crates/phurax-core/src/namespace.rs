//! The application's namespace in shared stores (Redis): several
//! applications on one Redis never read each other's keys.
//!
//! ```toml
//! [app]
//! namespace = "orders"   # default: `app.name`, else the executable's name
//! ```

use crate::{Config, Error, Result};

/// Longest namespace.
pub const MAX_LEN: usize = 64;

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
/// name, else `phurax`. Keys of shared stores start with
/// `phurax:<namespace>:`.
pub fn app_namespace(config: &Config) -> Result<String> {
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

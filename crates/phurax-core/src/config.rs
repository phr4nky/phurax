//! Type-safe configuration.
//!
//! Sources, from lowest to highest priority:
//!
//! 1. `phurax.toml` (or the file named by `PHURAX_CONFIG`), top-level keys
//! 2. the profile table of that file: `[dev]`, `[test]` or `[prod]`
//! 3. environment variables: `PHURAX_DB__URL` sets `db.url`
//! 4. overrides set at runtime, e.g. by Dev Services
//!
//! ```toml
//! server.port = 8080
//!
//! [app]
//! greeting = "Hello"
//!
//! [dev]
//! app.greeting = "Hello from dev mode"
//! ```

use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use toml::Table;
pub use toml::Value;

use crate::{Error, Result};

/// The active profile. Selected with `PHURAX_PROFILE` (`dev`, `test`, `prod`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Local development: Dev Services, Dev UI and pretty logs are on.
    Dev,
    /// Automated tests: Dev Services on, random port.
    Test,
    /// Production: the safe defaults.
    Prod,
}

impl Profile {
    /// Reads `PHURAX_PROFILE`; defaults to `prod` so nothing dev-only is ever
    /// switched on by accident.
    pub fn from_env() -> Result<Self> {
        match std::env::var("PHURAX_PROFILE") {
            Ok(v) => v.parse(),
            Err(_) => Ok(Self::Prod),
        }
    }

    /// The profile name as used in `phurax.toml`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Test => "test",
            Self::Prod => "prod",
        }
    }

    /// `true` for `dev` and `test`.
    pub fn is_dev_or_test(self) -> bool {
        matches!(self, Self::Dev | Self::Test)
    }
}

impl std::str::FromStr for Profile {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dev" | "development" => Ok(Self::Dev),
            "test" => Ok(Self::Test),
            "prod" | "production" => Ok(Self::Prod),
            other => Err(Error::config(format!(
                "unknown profile `{other}` (expected dev, test or prod)"
            ))),
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

const PROFILES: [&str; 3] = ["dev", "test", "prod"];

/// The merged configuration of an application.
#[derive(Clone, Debug)]
pub struct Config {
    root: Table,
    profile: Profile,
    source: Option<PathBuf>,
    /// Keys whose values came from a secret source.
    secret_keys: std::collections::BTreeSet<String>,
}

impl Config {
    /// Loads `phurax.toml` from the working directory (or `PHURAX_CONFIG`),
    /// applies the profile table and the `PHURAX_*` environment variables.
    pub fn load(profile: Profile) -> Result<Self> {
        let path = std::env::var_os("PHURAX_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("phurax.toml"));
        let text = if path.exists() {
            Some(
                std::fs::read_to_string(&path)
                    .map_err(|e| Error::config(format!("cannot read {}: {e}", path.display())))?,
            )
        } else {
            None
        };
        let mut config = Self::from_toml_str(text.as_deref().unwrap_or(""), profile)?;
        config.source = text.map(|_| path);
        config.apply_env(std::env::vars());
        Ok(config)
    }

    /// Builds a configuration from TOML text (no environment variables).
    /// Handy in tests.
    pub fn from_toml_str(text: &str, profile: Profile) -> Result<Self> {
        let mut base: Table = text
            .parse()
            .map_err(|e| Error::config(format!("invalid phurax.toml: {e}")))?;
        let mut profile_table = None;
        for name in PROFILES {
            if let Some(v) = base.remove(name)
                && name == profile.name()
            {
                match v {
                    Value::Table(t) => profile_table = Some(t),
                    _ => return Err(Error::config(format!("[{name}] must be a table"))),
                }
            }
        }
        if let Some(t) = profile_table {
            merge(&mut base, t);
        }
        Ok(Self {
            root: base,
            profile,
            source: None,
            secret_keys: Default::default(),
        })
    }

    /// An empty configuration.
    pub fn empty(profile: Profile) -> Self {
        Self {
            root: Table::new(),
            profile,
            source: None,
            secret_keys: Default::default(),
        }
    }

    /// Marks `key` as secret: its value is never shown (Dev UI).
    pub fn mark_secret(&mut self, key: &str) {
        self.secret_keys.insert(key.to_string());
    }

    /// `true` if the value of `key` is secret: by its name
    /// ([`is_secret_key`]) or because it came from a secret source.
    pub fn is_secret(&self, key: &str) -> bool {
        is_secret_key(key) || self.secret_keys.contains(key)
    }

    /// The active profile.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The file the configuration was read from, if any.
    pub fn source(&self) -> Option<&Path> {
        self.source.as_deref()
    }

    fn apply_env(&mut self, vars: impl Iterator<Item = (String, String)>) {
        for (name, raw) in vars {
            let Some(rest) = name.strip_prefix("PHURAX_") else {
                continue;
            };
            if matches!(rest, "PROFILE" | "CONFIG") || rest.is_empty() {
                continue;
            }
            let key = rest
                .split("__")
                .map(|s| s.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(".");
            self.set(&key, parse_env_value(&raw));
        }
    }

    fn lookup(&self, key: &str) -> Option<&Value> {
        let mut table = &self.root;
        let mut parts = key.split('.').peekable();
        while let Some(part) = parts.next() {
            let v = table.get(part)?;
            if parts.peek().is_none() {
                return Some(v);
            }
            table = v.as_table()?;
        }
        None
    }

    /// `true` if the key is set.
    pub fn contains(&self, key: &str) -> bool {
        self.lookup(key).is_some()
    }

    /// Reads a required property. A missing property is a startup error that
    /// says how to set it.
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<T> {
        self.get_opt(key)?.ok_or_else(|| {
            Error::config(format!(
                "missing required property `{key}`: set it in phurax.toml or via the \
                 environment variable {}",
                env_name(key)
            ))
        })
    }

    /// Reads an optional property.
    pub fn get_opt<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let value = if key.is_empty() {
            Some(Value::Table(self.root.clone()))
        } else {
            self.lookup(key).cloned()
        };
        value
            .map(|v| {
                v.try_into::<T>().map_err(|e| {
                    Error::config(format!(
                        "invalid value for `{key}`: {}",
                        redact(&e.to_string())
                    ))
                })
            })
            .transpose()
    }

    /// Reads a section into a struct. A missing section counts as empty, so
    /// fields with `#[serde(default)]` work without any configuration.
    pub fn get_section<T: DeserializeOwned>(&self, key: &str) -> Result<T> {
        let value = if key.is_empty() {
            Value::Table(self.root.clone())
        } else {
            self.lookup(key)
                .cloned()
                .unwrap_or_else(|| Value::Table(Table::new()))
        };
        value.try_into::<T>().map_err(|e| {
            Error::config(format!(
                "invalid configuration section `{key}`: {} (set it in phurax.toml under [{key}] \
                 or via {}__<FIELD>)",
                redact(&e.to_string()),
                env_name(key)
            ))
        })
    }

    /// Reads a property or returns `default`.
    pub fn get_or<T: DeserializeOwned>(&self, key: &str, default: T) -> Result<T> {
        Ok(self.get_opt(key)?.unwrap_or(default))
    }

    /// All leaf properties as `(dotted.key, value)`, sorted by key.
    pub fn entries(&self) -> Vec<(String, Value)> {
        fn walk(prefix: &str, table: &Table, out: &mut Vec<(String, Value)>) {
            for (k, v) in table {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    Value::Table(t) => walk(&key, t, out),
                    other => out.push((key, other.clone())),
                }
            }
        }
        let mut out = Vec::new();
        walk("", &self.root, &mut out);
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Sets a property (highest priority). Used by Dev Services to inject
    /// the URLs of the containers they started.
    pub fn set(&mut self, key: &str, value: impl Into<Value>) {
        let mut table = &mut self.root;
        let parts: Vec<&str> = key.split('.').collect();
        let (last, path) = parts.split_last().expect("split always yields one item");
        for part in path {
            let entry = table
                .entry((*part).to_string())
                .or_insert_with(|| Value::Table(Table::new()));
            if !entry.is_table() {
                *entry = Value::Table(Table::new());
            }
            table = entry.as_table_mut().expect("just ensured a table");
        }
        table.insert((*last).to_string(), value.into());
    }
}

/// `true` for keys whose values are secrets (`password`, `secret`, `token`,
/// `key`, `credential`, …) and for every entry of a key ring such as
/// `[signed_urls.keys]`, `[pagination.keys]` or `[encryption.keys]` (the entry
/// name is only the key id). Such values are never shown in the Dev UI.
pub fn is_secret_key(key: &str) -> bool {
    const MARKERS: [&str; 8] = [
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "private",
        "apikey",
        "api_key",
    ];
    let k = key.to_ascii_lowercase();
    let last = k.rsplit('.').next().unwrap_or(&k);
    MARKERS.iter().any(|m| k.contains(m))
        || last == "key"
        || last.ends_with("_key")
        || is_key_ring_entry(&k)
}

/// `true` for an entry below a `keys` / `…_keys` table (`signed_urls.keys.k1`):
/// its name is a key id, its value the key material.
pub fn is_key_ring_entry(key: &str) -> bool {
    let mut parents = key.split('.').rev().skip(1);
    parents.any(|p| p.eq_ignore_ascii_case("keys") || p.to_ascii_lowercase().ends_with("_keys"))
}

/// Masks the password of a URL such as `postgres://user:pw@host/db`.
pub fn mask_url_password(value: &str) -> String {
    let Some(scheme_end) = value.find("://") else {
        return value.to_string();
    };
    let rest = &value[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..authority_end].rfind('@') else {
        return value.to_string();
    };
    match rest[..at].find(':') {
        Some(colon) => format!(
            "{}://{}:***{}",
            &value[..scheme_end],
            &rest[..colon],
            &rest[at..]
        ),
        None => value.to_string(),
    }
}

/// The environment variable name for a config key: `db.url` → `PHURAX_DB__URL`.
pub fn env_name(key: &str) -> String {
    format!("PHURAX_{}", key.replace('.', "__").to_ascii_uppercase())
}

/// Removes the offending value from a deserialization error. Serde quotes
/// it (`invalid type: integer `123`, expected a string`), and configuration
/// values are often secrets that must not end up in startup logs.
fn redact(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(pos) = ["invalid type: ", "invalid value: ", "invalid length "]
        .iter()
        .filter_map(|m| rest.find(m).map(|i| (i, m.len())))
        .min()
    {
        let (i, len) = pos;
        out.push_str(&rest[..i + len]);
        rest = &rest[i + len..];
        // Copy the kind ("integer", "string" …) up to the opening backtick.
        let Some(open) = rest.find('`') else { break };
        if rest[..open].contains(',') {
            continue;
        }
        let Some(close) = rest[open + 1..].find('`') else {
            break;
        };
        out.push_str(&rest[..open]);
        out.push_str("`<redacted>`");
        rest = &rest[open + 1 + close + 1..];
    }
    out.push_str(rest);
    out
}

fn parse_env_value(raw: &str) -> Value {
    let doc = format!("v = {raw}");
    match doc.parse::<Table>() {
        Ok(mut t) => t
            .remove("v")
            .unwrap_or_else(|| Value::String(raw.to_string())),
        Err(_) => Value::String(raw.to_string()),
    }
}

fn merge(base: &mut Table, other: Table) {
    for (k, v) in other {
        match (base.get_mut(&k), v) {
            (Some(Value::Table(b)), Value::Table(o)) => merge(b, o),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn secrets_are_recognised_and_masked() {
        assert!(is_secret_key("auth.oidc.client_secret"));
        assert!(is_secret_key("db.password"));
        assert!(is_secret_key("payment.api_key"));
        assert!(is_secret_key("signing.key"));
        assert!(!is_secret_key("server.port"));
        assert!(!is_secret_key("app.keyboard_layout"));
        // Key rings: the entry name is only the key id.
        assert!(is_secret_key("signed_urls.keys.k1"));
        assert!(is_secret_key("pagination.keys.p1"));
        assert!(is_secret_key("encryption.keys.2026"));
        assert!(!is_secret_key("pagination.current"));
        assert!(!is_secret_key("app.keys"));
        assert_eq!(
            mask_url_password("postgres://app:s3cr3t@localhost:5432/app"),
            "postgres://app:***@localhost:5432/app"
        );
        assert_eq!(
            mask_url_password("redis://localhost:6379"),
            "redis://localhost:6379"
        );
        assert_eq!(mask_url_password("http://h/p@x"), "http://h/p@x");
    }

    #[test]
    fn entries_are_flattened() {
        let c =
            Config::from_toml_str("a = 1\n[b]\nc = \"x\"\n[b.d]\ne = true", Profile::Dev).unwrap();
        let keys: Vec<String> = c.entries().into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["a", "b.c", "b.d.e"]);
    }

    use super::*;

    const TOML: &str = r#"
        server.port = 8080
        [app]
        greeting = "hello"
        [dev]
        app.greeting = "hello dev"
        server.port = 9000
    "#;

    #[test]
    fn errors_do_not_echo_values() {
        let msg = "invalid type: integer `987654321`, expected a string in `password`";
        assert_eq!(
            redact(msg),
            "invalid type: integer `<redacted>`, expected a string in `password`"
        );
        assert!(!redact("invalid value: string `hunter2`, expected u16").contains("hunter2"));
    }

    #[test]
    fn profile_table_overrides_base() {
        let dev = Config::from_toml_str(TOML, Profile::Dev).unwrap();
        assert_eq!(dev.get::<String>("app.greeting").unwrap(), "hello dev");
        assert_eq!(dev.get::<u16>("server.port").unwrap(), 9000);
        let prod = Config::from_toml_str(TOML, Profile::Prod).unwrap();
        assert_eq!(prod.get::<String>("app.greeting").unwrap(), "hello");
        assert!(!prod.contains("dev"));
    }

    #[test]
    fn env_overrides_file() {
        let mut c = Config::from_toml_str(TOML, Profile::Prod).unwrap();
        c.apply_env(
            [
                ("PHURAX_SERVER__PORT".to_string(), "7000".to_string()),
                ("PHURAX_APP__NAME".to_string(), "demo app".to_string()),
                ("OTHER".to_string(), "x".to_string()),
            ]
            .into_iter(),
        );
        assert_eq!(c.get::<u16>("server.port").unwrap(), 7000);
        assert_eq!(c.get::<String>("app.name").unwrap(), "demo app");
    }

    #[test]
    fn missing_property_explains_how_to_set_it() {
        let c = Config::empty(Profile::Prod);
        let err = c.get::<String>("db.url").unwrap_err().to_string();
        assert!(err.contains("PHURAX_DB__URL"), "{err}");
    }

    #[test]
    fn deserializes_sections() {
        #[derive(serde::Deserialize)]
        struct App {
            greeting: String,
        }
        let c = Config::from_toml_str(TOML, Profile::Prod).unwrap();
        assert_eq!(c.get::<App>("app").unwrap().greeting, "hello");
    }

    #[test]
    fn set_creates_nested_tables() {
        let mut c = Config::empty(Profile::Dev);
        c.set("db.url", "postgres://x");
        assert_eq!(c.get::<String>("db.url").unwrap(), "postgres://x");
    }
}

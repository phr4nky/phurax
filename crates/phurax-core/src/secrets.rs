//! Secrets from mounted files and secret stores, reloaded while the
//! application runs.
//!
//! ```toml
//! [secrets]
//! dir = "/run/secrets/orders"     # every file is one key: `db.password` or `db__password`
//! refresh_secs = 30               # how often sources are read again (0 = never)
//!
//! [secrets.files]                 # single files, e.g. Kubernetes secret volumes
//! "db.password" = "/run/secrets/db/password"
//! ```
//!
//! At startup the values are merged into the configuration (they win over
//! `phurax.toml` and environment variables), so every extension sees them.
//! While running, the sources are read again every `refresh_secs`; changed
//! values are published through [`Secrets`]: [`Secrets::get`] always gives
//! the current value and [`Secrets::subscribe`] wakes up on every change.
//! The database pool, for example, picks up a rotated `db.password` for new
//! connections without a restart.
//!
//! Values never appear in logs, `Debug` output or the Dev UI; a change is
//! logged (`phurax::audit`) with the key name only. A source that cannot be
//! read at startup stops the startup; later, the last good values are kept
//! and the failure is logged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::watch;

use crate::{BoxFuture, Config, Error, Result};

/// The largest secret file read (64 KiB): secrets are small, and a wrongly
/// mounted volume must not be read into memory.
const MAX_FILE: u64 = 64 * 1024;

/// A secret value. `Debug` and `Display` never show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Arc<str>);

impl Secret {
    /// Wraps a value.
    pub fn new(value: impl Into<Arc<str>>) -> Self {
        Self(value.into())
    }

    /// The value. Do not log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// Where secrets come from: files, Vault, …
pub trait SecretSource: Send + Sync + 'static {
    /// A short name for logs (`files`, `vault`).
    fn name(&self) -> &str;

    /// Reads all values of this source: config key → value.
    fn load(&self) -> BoxFuture<'_, Result<BTreeMap<String, String>>>;
}

/// `[secrets]`
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SecretsConfig {
    dir: Option<PathBuf>,
    files: BTreeMap<String, PathBuf>,
    refresh_secs: Option<u64>,
    // `[secrets.vault]` belongs to the Vault source.
    #[allow(dead_code)]
    vault: Option<toml::Value>,
}

/// Secrets from `[secrets] dir` and `[secrets.files]`.
pub struct FileSecrets {
    dir: Option<PathBuf>,
    files: BTreeMap<String, PathBuf>,
    /// File names already reported as skipped (once, not on every refresh).
    skipped: Mutex<BTreeSet<String>>,
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 200
        && key.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
}

fn read_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let io = |e: std::io::Error| Error::config(format!("secret file {}: {e}", path.display()));
    // Bounded while reading: the file may grow after a size check.
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(io)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(Error::config(format!(
            "secret file {} is larger than {MAX_FILE} bytes",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::config(format!("secret file {} is not UTF-8 text", path.display())))?;
    // Files written by `echo` or editors end with a newline that is not part
    // of the secret.
    Ok(text.trim_end_matches(['\n', '\r']).to_string())
}

impl FileSecrets {
    fn from_config(cfg: &SecretsConfig) -> Result<Option<Self>> {
        if cfg.dir.is_none() && cfg.files.is_empty() {
            return Ok(None);
        }
        for key in cfg.files.keys() {
            if !valid_key(key) {
                return Err(Error::config(format!(
                    "secrets.files: `{key}` is not a configuration key (like `db.password`)"
                )));
            }
        }
        Ok(Some(Self {
            dir: cfg.dir.clone(),
            files: cfg.files.clone(),
            skipped: Mutex::default(),
        }))
    }

    fn load_now(&self) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        if let Some(dir) = &self.dir {
            let entries = std::fs::read_dir(dir)
                .map_err(|e| Error::config(format!("secrets.dir {}: {e}", dir.display())))?;
            for entry in entries {
                let entry = entry.map_err(Error::internal)?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                // Kubernetes secret volumes hold `..data` links and hidden
                // files next to the keys.
                if name.starts_with('.') {
                    continue;
                }
                let path = entry.path();
                // Follow the links of secret volumes, skip directories.
                if !std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let key = name.replace("__", ".").to_ascii_lowercase();
                if !valid_key(&key) {
                    let first = self
                        .skipped
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(name.to_string());
                    if first {
                        tracing::warn!(
                            file = name,
                            "secrets.dir: file name is not a configuration key (like `db__password`), skipped"
                        );
                    }
                    continue;
                }
                out.insert(key, read_file(&path)?);
            }
        }
        for (key, path) in &self.files {
            out.insert(key.clone(), read_file(path)?);
        }
        Ok(out)
    }
}

impl SecretSource for FileSecrets {
    fn name(&self) -> &str {
        "files"
    }

    fn load(&self) -> BoxFuture<'_, Result<BTreeMap<String, String>>> {
        Box::pin(async move { self.load_now() })
    }
}

struct Inner {
    sources: Vec<Arc<dyn SecretSource>>,
    values: RwLock<BTreeMap<String, Secret>>,
    changes: watch::Sender<u64>,
    refresh: Duration,
}

/// The current secrets. Inject it with `#[inject] secrets: Secrets`.
#[derive(Clone)]
pub struct Secrets {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("keys", &self.keys())
            .finish()
    }
}

impl Secrets {
    /// Reads `[secrets]` and every source, merges the values into `config`
    /// and returns the store. `extra` are further sources (e.g. Vault).
    pub async fn load(config: &mut Config, extra: Vec<Arc<dyn SecretSource>>) -> Result<Self> {
        let cfg: SecretsConfig = config.get_section("secrets")?;
        let mut sources: Vec<Arc<dyn SecretSource>> = Vec::new();
        if let Some(files) = FileSecrets::from_config(&cfg)? {
            sources.push(Arc::new(files));
        }
        sources.extend(extra);
        let refresh = Duration::from_secs(cfg.refresh_secs.unwrap_or(30));
        let (changes, _) = watch::channel(0);
        let secrets = Self {
            inner: Arc::new(Inner {
                sources,
                values: RwLock::new(BTreeMap::new()),
                changes,
                refresh,
            }),
        };
        let values = secrets.read_sources().await?;
        for (key, value) in &values {
            config.set(key, value.expose().to_string());
            config.mark_secret(key);
        }
        if !values.is_empty() {
            tracing::info!(
                keys = values.len(),
                sources = secrets.inner.sources.len(),
                "secrets loaded"
            );
        }
        *secrets.write() = values;
        Ok(secrets)
    }

    /// A store with fixed values and no sources (tests).
    pub fn fixed(values: impl IntoIterator<Item = (String, String)>) -> Self {
        let (changes, _) = watch::channel(0);
        Self {
            inner: Arc::new(Inner {
                sources: Vec::new(),
                values: RwLock::new(
                    values
                        .into_iter()
                        .map(|(k, v)| (k, Secret::new(v)))
                        .collect(),
                ),
                changes,
                refresh: Duration::ZERO,
            }),
        }
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, Secret>> {
        self.inner.values.write().unwrap_or_else(|e| e.into_inner())
    }

    async fn read_sources(&self) -> Result<BTreeMap<String, Secret>> {
        let mut out = BTreeMap::new();
        for source in &self.inner.sources {
            let values = source
                .load()
                .await
                .map_err(|e| Error::config(format!("secrets from {}: {e}", source.name())))?;
            for (key, value) in values {
                if !valid_key(&key) {
                    return Err(Error::config(format!(
                        "secrets from {}: `{key}` is not a configuration key",
                        source.name()
                    )));
                }
                out.insert(key, Secret::new(value));
            }
        }
        Ok(out)
    }

    /// The current value of `key`.
    pub fn get(&self, key: &str) -> Option<Secret> {
        self.inner
            .values
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }

    /// The keys held (never the values).
    pub fn keys(&self) -> Vec<String> {
        self.inner
            .values
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Wakes up whenever a value changed; then read it with [`get`](Self::get).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }

    /// Reads all sources again and publishes changes. Returns the changed
    /// keys. On a failing source the old values are kept.
    pub async fn refresh(&self) -> Result<Vec<String>> {
        let fresh = self.read_sources().await?;
        let changed: Vec<String> = {
            let mut values = self.write();
            let keys: BTreeSet<&String> = values.keys().chain(fresh.keys()).collect();
            let changed: Vec<String> = keys
                .into_iter()
                .filter(|k| values.get(*k) != fresh.get(*k))
                .cloned()
                .collect();
            if !changed.is_empty() {
                *values = fresh;
            }
            changed
        };
        if !changed.is_empty() {
            for key in &changed {
                tracing::info!(target: "phurax::audit", action = "secret.changed", key = %key, "secret changed");
            }
            self.inner
                .changes
                .send_modify(|generation| *generation += 1);
        }
        Ok(changed)
    }

    /// Refreshes every `refresh_secs` until the store is dropped by
    /// everyone else. Does nothing without sources or with `refresh_secs = 0`.
    pub fn spawn_refresh(&self) {
        if self.inner.sources.is_empty() || self.inner.refresh.is_zero() {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let every = self.inner.refresh;
        tokio::spawn(async move {
            let mut failing = false;
            loop {
                tokio::time::sleep(every).await;
                let Some(inner) = weak.upgrade() else { return };
                let secrets = Secrets { inner };
                match secrets.refresh().await {
                    Ok(_) => {
                        if failing {
                            tracing::info!("secret sources readable again");
                        }
                        failing = false;
                    }
                    Err(e) => {
                        if !failing {
                            tracing::warn!(error = %e, "secrets could not be refreshed; keeping the last values");
                        }
                        failing = true;
                    }
                }
            }
        });
    }
}

impl crate::Component for Secrets {
    fn build(c: &crate::Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            Ok(c.try_get::<Secrets>()
                .map(|s| (*s).clone())
                .unwrap_or_else(|| Secrets::fixed([])))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "phurax-secrets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn files_are_merged_and_reloaded() {
        let d = dir();
        std::fs::write(d.join("db__password"), "first\n").unwrap();
        std::fs::write(d.join(".hidden"), "x").unwrap();
        std::fs::write(d.join("Bad Name"), "x").unwrap();
        let single = d.join("single");
        std::fs::write(&single, "token-1").unwrap();
        let toml = format!(
            "db.password = \"from-toml\"\n[secrets]\ndir = {:?}\nrefresh_secs = 0\n[secrets.files]\n\"app.api_token\" = {:?}\n",
            d.join("").display().to_string(),
            single.display().to_string()
        );
        // The directory also holds `single`, which becomes key `single`.
        let mut config = Config::from_toml_str(&toml, Profile::Test).unwrap();
        let secrets = Secrets::load(&mut config, Vec::new()).await.unwrap();
        assert_eq!(config.get::<String>("db.password").unwrap(), "first");
        assert_eq!(config.get::<String>("app.api_token").unwrap(), "token-1");
        assert!(config.is_secret("single"));
        assert_eq!(secrets.get("db.password").unwrap().expose(), "first");
        assert!(!format!("{secrets:?} {:?}", secrets.get("db.password")).contains("first"));
        assert!(secrets.get("bad name").is_none());

        let mut changes = secrets.subscribe();
        assert!(secrets.refresh().await.unwrap().is_empty());
        std::fs::write(d.join("db__password"), "second").unwrap();
        assert_eq!(secrets.refresh().await.unwrap(), vec!["db.password"]);
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        assert_eq!(secrets.get("db.password").unwrap().expose(), "second");

        // A broken source keeps the last values.
        std::fs::remove_file(&single).unwrap();
        assert!(secrets.refresh().await.is_err());
        assert_eq!(secrets.get("app.api_token").unwrap().expose(), "token-1");
        assert!(!changes.has_changed().unwrap());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn startup_errors() {
        let mut config = Config::from_toml_str(
            "[secrets.files]\n\"db.password\" = \"/nonexistent/phurax/secret\"\n",
            Profile::Test,
        )
        .unwrap();
        let err = Secrets::load(&mut config, Vec::new()).await.unwrap_err();
        assert!(
            err.to_string().contains("/nonexistent/phurax/secret"),
            "{err}"
        );

        let mut config =
            Config::from_toml_str("[secrets.files]\n\"DB PASSWORD\" = \"/x\"\n", Profile::Test)
                .unwrap();
        assert!(Secrets::load(&mut config, Vec::new()).await.is_err());

        let d = dir();
        let big = d.join("big");
        std::fs::write(&big, vec![b'x'; (MAX_FILE + 1) as usize]).unwrap();
        let mut config = Config::from_toml_str(
            &format!(
                "[secrets.files]\n\"a.b\" = {:?}\n",
                big.display().to_string()
            ),
            Profile::Test,
        )
        .unwrap();
        assert!(Secrets::load(&mut config, Vec::new()).await.is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}

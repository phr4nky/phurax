//! Feature flags from configuration: on or off, per tenant, role or
//! permission, and for a stable share of users; changed without a restart.
//!
//! ```toml
//! [flags.new-checkout]
//! enabled = true            # default false
//! tenants = ["acme"]        # only these tenants (default: every tenant)
//! roles = ["beta"]          # only callers with one of these roles …
//! permissions = ["beta:*"]  # … or one of these permissions (default: everyone)
//! percent = 20              # only this share of users, the same users every time
//!
//! [flags]
//! file = "/etc/app/flags.toml"   # optional: reloaded when it changes
//! refresh_secs = 10
//! ```
//!
//! ```ignore
//! #[inject] flags: Flags,
//!
//! if self.flags.on("new-checkout", Some(&principal)) { … }
//! self.flags.require("new-checkout", Some(&principal))?;   // 404 when off
//! ```
//!
//! - **Off unless said otherwise.** A flag that is not configured is off
//!   (a warning is logged once), and so is a flag with `enabled = false`.
//! - **Stable shares.** `percent` puts a user into the share by a hash of
//!   the flag's name and the user's subject: the same answer on every
//!   instance and after every restart, and raising the percentage only
//!   adds users. Callers without login are outside any share below 100.
//! - **Without a restart.** `[flags] file` (a ConfigMap, a mounted secret
//!   …) holds tables like `[new-checkout]` with the same keys; it is read at
//!   startup and again when it changes, and its flags replace those of the
//!   configuration. A file that does not parse keeps the flags as they were
//!   (an error is logged; at startup it stops the application).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use phurax_core::{BoxFuture, Component, Container, Error, Extension, Principal, Result};
use serde::{Deserialize, Serialize};

/// One flag.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Flag {
    /// On at all (default false).
    pub enabled: bool,
    /// Only callers of these tenants (empty: every tenant).
    pub tenants: Vec<String>,
    /// Only callers with one of these roles or `permissions` (both empty:
    /// everyone).
    pub roles: Vec<String>,
    /// Only callers with one of these permissions or `roles`.
    pub permissions: Vec<String>,
    /// Only this share of users, 0 to 100 (default: all).
    pub percent: Option<u8>,
}

impl Flag {
    /// On for everyone.
    pub fn on() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Off for everyone.
    pub fn off() -> Self {
        Self::default()
    }

    /// Whether the flag is on for `principal`.
    pub fn allows(&self, name: &str, principal: Option<&Principal>) -> bool {
        if !self.enabled {
            return false;
        }
        if !self.tenants.is_empty() {
            let tenant = principal.and_then(|p| p.tenant.as_deref());
            if !tenant.is_some_and(|t| self.tenants.iter().any(|x| x == t)) {
                return false;
            }
        }
        if !self.roles.is_empty() || !self.permissions.is_empty() {
            let Some(p) = principal else { return false };
            if !self.roles.iter().any(|r| p.has_role(r))
                && !self.permissions.iter().any(|perm| p.has_permission(perm))
            {
                return false;
            }
        }
        match self.percent {
            None | Some(100..) => true,
            Some(0) => false,
            Some(percent) => {
                principal.is_some_and(|p| bucket(name, &p.subject) < u64::from(percent))
            }
        }
    }

    fn check(&self, name: &str) -> Result<()> {
        if !valid_name(name) {
            return Err(Error::config(format!(
                "flags: `{name}` is not a flag name (1 to 64 of a-z, 0-9, `-`, `_`, `.`)"
            )));
        }
        if self.percent.is_some_and(|p| p > 100) {
            return Err(Error::config(format!("flags.{name}.percent: use 0 to 100")));
        }
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
}

/// 0 to 99, from a hash of the flag and the subject that never changes
/// between versions or machines (FNV-1a).
fn bucket(flag: &str, subject: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in flag.bytes().chain([0]).chain(subject.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h % 100
}

/// `[flags]`: the file and the flags of the configuration.
#[derive(Debug, Default, Deserialize)]
struct FlagsConfig {
    file: Option<PathBuf>,
    refresh_secs: Option<u64>,
    #[serde(flatten)]
    flags: BTreeMap<String, Flag>,
}

/// The flags: inject it with `#[inject] flags: Flags`; cheap to clone.
#[derive(Clone, Default)]
pub struct Flags {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    configured: BTreeMap<String, Flag>,
    /// From the file, and set at runtime: they win.
    overrides: RwLock<BTreeMap<String, Flag>>,
    from_file: RwLock<BTreeSet<String>>,
    warned: RwLock<BTreeSet<String>>,
}

impl Flags {
    /// Flags from a list (normally built from `[flags]` by the extension).
    pub fn new(flags: impl IntoIterator<Item = (String, Flag)>) -> Result<Self> {
        let configured: BTreeMap<String, Flag> = flags.into_iter().collect();
        for (name, flag) in &configured {
            flag.check(name)?;
        }
        Ok(Self {
            inner: Arc::new(Inner {
                configured,
                ..Inner::default()
            }),
        })
    }

    /// The flag as it is now, if it is configured.
    pub fn get(&self, name: &str) -> Option<Flag> {
        let overrides = self
            .inner
            .overrides
            .read()
            .unwrap_or_else(|e| e.into_inner());
        overrides
            .get(name)
            .or_else(|| self.inner.configured.get(name))
            .cloned()
    }

    /// Whether `name` is on for `principal` (`None`: a caller without
    /// login). Unknown flags are off.
    pub fn on(&self, name: &str, principal: Option<&Principal>) -> bool {
        let on = match self.get(name) {
            Some(flag) => flag.allows(name, principal),
            None => {
                self.warn_unknown(name);
                false
            }
        };
        metrics::counter!("flags_evaluations_total", "flag" => self.label(name),
            "on" => if on { "true" } else { "false" })
        .increment(1);
        on
    }

    /// `Ok` when `name` is on for `principal`, else `404` (an endpoint
    /// behind a flag that is off does not exist for the caller).
    pub fn require(&self, name: &str, principal: Option<&Principal>) -> Result<()> {
        if self.on(name, principal) {
            Ok(())
        } else {
            Err(Error::not_found("not found"))
        }
    }

    /// Sets a flag until the next restart (or until the flags file sets it):
    /// for tests, and for an admin endpoint you protect yourself.
    pub fn set(&self, name: &str, flag: Flag) -> Result<()> {
        flag.check(name)?;
        tracing::info!(target: "phurax::audit", action = "flags.set", flag = %name,
            enabled = flag.enabled, "audit");
        self.inner
            .overrides
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), flag);
        Ok(())
    }

    /// Every flag and how it is set now.
    pub fn list(&self) -> BTreeMap<String, Flag> {
        let mut all = self.inner.configured.clone();
        all.extend(
            self.inner
                .overrides
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        );
        all
    }

    /// Replaces the flags that came from the file.
    fn load_file(&self, text: &str) -> Result<usize> {
        let flags: BTreeMap<String, Flag> =
            toml::from_str(text).map_err(|e| Error::config(format!("flags file: {e}")))?;
        for (name, flag) in &flags {
            flag.check(name)?;
        }
        let mut overrides = self
            .inner
            .overrides
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut from_file = self
            .inner
            .from_file
            .write()
            .unwrap_or_else(|e| e.into_inner());
        // Flags the file no longer has fall back to the configuration.
        for gone in from_file.iter().filter(|n| !flags.contains_key(*n)) {
            overrides.remove(gone);
        }
        *from_file = flags.keys().cloned().collect();
        let n = flags.len();
        overrides.extend(flags);
        Ok(n)
    }

    /// Unknown names are not used as metric labels (callers could invent
    /// them without end).
    fn label(&self, name: &str) -> String {
        if self.get(name).is_some() {
            name.to_string()
        } else {
            "unknown".into()
        }
    }

    fn warn_unknown(&self, name: &str) {
        let mut warned = self.inner.warned.write().unwrap_or_else(|e| e.into_inner());
        if warned.len() < 1000 && warned.insert(name.to_string()) {
            tracing::warn!(flag = %name.chars().take(64).collect::<String>(),
                "feature flag is not configured: it is off (add [flags.<name>])");
        }
    }
}

impl Component for Flags {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Flags>().map(|f| (*f).clone()).ok_or_else(|| {
                Error::Injection("`Flags` is provided by the flags extension".into())
            })
        })
    }
}

/// The modification time and size of a file, to see that it changed.
async fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(path).ok()?;
        Some((meta.modified().ok()?, meta.len()))
    })
    .await
    .ok()
    .flatten()
}

async fn read(path: &Path) -> std::io::Result<String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::read_to_string(path))
        .await
        .map_err(std::io::Error::other)?
}

/// Reads the file when it changed, until the flags are dropped.
fn watch(flags: Weak<Inner>, path: PathBuf, every: Duration, mut seen: Option<(SystemTime, u64)>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(inner) = flags.upgrade() else { return };
            let now = stamp(&path).await;
            if now == seen {
                continue;
            }
            seen = now;
            let flags = Flags { inner };
            match read(&path).await {
                Ok(text) => match flags.load_file(&text) {
                    Ok(n) => {
                        tracing::info!(file = %path.display(), flags = n, "feature flags reloaded")
                    }
                    Err(e) => {
                        metrics::counter!("flags_reload_errors_total").increment(1);
                        tracing::error!(file = %path.display(), error = %e,
                            "feature flags file not loaded; the flags stay as they were");
                    }
                },
                Err(e) => {
                    metrics::counter!("flags_reload_errors_total").increment(1);
                    tracing::error!(file = %path.display(), error = %e,
                        "feature flags file not readable; the flags stay as they were");
                }
            }
        }
    });
}

/// Builds [`Flags`] from `[flags]` and watches `[flags] file`.
#[derive(Default)]
pub struct FlagsExtension;

#[async_trait]
impl Extension for FlagsExtension {
    fn name(&self) -> &'static str {
        "flags"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config: FlagsConfig = container.config().get_section("flags")?;
        let flags = Flags::new(config.flags)?;
        if let Some(path) = config.file {
            let seen = stamp(&path).await;
            let text = read(&path).await.map_err(|e| {
                Error::config(format!(
                    "flags.file: `{}` cannot be read ({e}): create it or remove flags.file",
                    path.display()
                ))
            })?;
            flags.load_file(&text)?;
            let every = Duration::from_secs(config.refresh_secs.unwrap_or(10).max(1));
            watch(Arc::downgrade(&flags.inner), path, every, seen);
        }
        container.insert(flags);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(subject: &str, tenant: Option<&str>, roles: &[&str]) -> Principal {
        let mut p = Principal::new(subject, roles.iter().copied());
        p.tenant = tenant.map(String::from);
        p
    }

    #[test]
    fn rules() {
        let beta = Flag {
            enabled: true,
            tenants: vec!["acme".into()],
            roles: vec!["beta".into()],
            ..Flag::default()
        };
        assert!(beta.allows("x", Some(&user("a", Some("acme"), &["beta"]))));
        assert!(!beta.allows("x", Some(&user("a", Some("globex"), &["beta"]))));
        assert!(!beta.allows("x", Some(&user("a", Some("acme"), &["user"]))));
        assert!(!beta.allows("x", None));
        assert!(Flag::on().allows("x", None));
        assert!(!Flag::off().allows("x", Some(&user("a", None, &["admin"]))));

        let mut p = user("a", None, &["user"]);
        let perm = Flag {
            enabled: true,
            permissions: vec!["beta:read".into()],
            ..Flag::default()
        };
        assert!(!perm.allows("x", Some(&p)));
        p.permissions.insert("beta:*".into());
        assert!(perm.allows("x", Some(&p)));
    }

    #[test]
    fn shares_are_stable_and_grow() {
        let at = |percent| Flag {
            enabled: true,
            percent: Some(percent),
            ..Flag::default()
        };
        let users: Vec<Principal> = (0..1000)
            .map(|i| user(&format!("u{i}"), None, &[]))
            .collect();
        let on = |percent| {
            users
                .iter()
                .filter(|u| at(percent).allows("checkout", Some(u)))
                .map(|u| u.subject.clone())
                .collect::<BTreeSet<_>>()
        };
        let (ten, fifty) = (on(10), on(50));
        assert!((60..140).contains(&ten.len()), "{}", ten.len());
        assert!((420..580).contains(&fifty.len()), "{}", fifty.len());
        assert!(ten.is_subset(&fifty), "raising the share only adds users");
        assert_eq!(on(0).len(), 0);
        assert_eq!(on(100).len(), 1000);
        // Fixed across versions and machines.
        assert_eq!(bucket("checkout", "u1"), bucket("checkout", "u1"));
        assert_eq!(bucket("checkout", "alice"), 53);
        // Another flag, another share.
        assert_ne!(on(10), {
            users
                .iter()
                .filter(|u| at(10).allows("search", Some(u)))
                .map(|u| u.subject.clone())
                .collect::<BTreeSet<_>>()
        });
        // Without login: outside any share below 100.
        assert!(!at(99).allows("checkout", None));
    }

    #[test]
    fn unknown_flags_are_off_and_names_are_checked() {
        let flags = Flags::new([("known".to_string(), Flag::on())]).unwrap();
        assert!(flags.on("known", None));
        assert!(!flags.on("unknown", None));
        assert_eq!(flags.require("unknown", None).unwrap_err().status(), 404);
        assert!(Flags::new([("Bad Name".to_string(), Flag::on())]).is_err());
        assert!(
            Flags::new([(
                "x".to_string(),
                Flag {
                    percent: Some(101),
                    ..Flag::on()
                }
            )])
            .is_err()
        );
    }

    #[test]
    fn the_file_wins_and_a_bad_file_changes_nothing() {
        let flags = Flags::new([
            ("a".to_string(), Flag::off()),
            ("b".to_string(), Flag::on()),
        ])
        .unwrap();
        flags.load_file("[a]\nenabled = true\n").unwrap();
        assert!(flags.on("a", None));
        assert!(flags.on("b", None));
        assert!(flags.load_file("[a]\nenabled = maybe\n").is_err());
        assert!(flags.load_file("[a]\nenabeld = true\n").is_err());
        assert!(flags.on("a", None), "unchanged");
        // Gone from the file: back to the configuration.
        flags.load_file("").unwrap();
        assert!(!flags.on("a", None));
    }
}

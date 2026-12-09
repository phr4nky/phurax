//! Erasure by deleting a key (crypto-shredding): personal data sealed under a
//! key of its own per data subject (a customer, a patient). [`Erasure::erase`]
//! deletes that key, and every value sealed for the subject becomes
//! unreadable at once: in every table, in replicas, caches, exports and in
//! backups taken before, without finding and rewriting each copy (the right
//! to erasure or deletion of privacy laws).
//!
//! ```ignore
//! #[inject] erasure: Erasure,
//!
//! let email = self.erasure.seal(&customer.id, "customers.email", &input.email).await?;
//! let email: Option<String> = self.erasure.open(&customer.id, "customers.email", &row.email).await?;
//! self.erasure.erase(&customer.id).await?;   // from now on `open` returns None
//! ```
//!
//! - The subject keys live in `phurax_subject_keys`, each wrapped by the
//!   `[encryption]` primary key (AES-256 or hybrid ML-KEM-768 + X25519), so
//!   the table alone opens nothing.
//! - Opened keys are cached for `[erasure] cache_secs` (60): an erasure takes
//!   effect at once on the instance that runs it and within that time on the
//!   others. Do not reuse the id of an erased subject.
//! - Backups of `phurax_subject_keys` itself still hold erased keys: keep
//!   them shorter than your erasure deadline or
//!   exclude the table.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use phurax_core::db::SubjectKeyStore;
use phurax_core::{BoxFuture, Component, Container, Error, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::encryption::Encryption;

/// The longest subject id, in bytes.
pub const MAX_SUBJECT: usize = 200;
const MAX_CACHED: usize = 10_000;
/// Values sealed with a subject key start with this.
const SUBJECT_PREFIX: &str = "pxe1.s.";

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ErasureConfig {
    cache_secs: u64,
}

impl Default for ErasureConfig {
    fn default() -> Self {
        Self { cache_secs: 60 }
    }
}

/// Seals personal data per data subject and erases it by deleting the
/// subject's key. Inject it with `#[inject] erasure: Erasure` (feature
/// `encryption`, with a database).
#[derive(Clone)]
pub struct Erasure {
    inner: Arc<Inner>,
}

struct Inner {
    encryption: Encryption,
    store: Arc<dyn SubjectKeyStore>,
    table: tokio::sync::OnceCell<()>,
    cache_ttl: Duration,
    cache: Mutex<HashMap<String, (Encryption, Instant)>>,
}

fn check_subject(subject: &str) -> Result<()> {
    if subject.is_empty() || subject.len() > MAX_SUBJECT || subject.chars().any(char::is_control) {
        return Err(Error::bad_request(format!(
            "erasure: the subject id has 1 to {MAX_SUBJECT} bytes without control characters \
             (use an opaque id, not an e-mail address)"
        )));
    }
    Ok(())
}

/// The context a subject key is wrapped under.
fn wrap_context(subject: &str) -> String {
    format!("phurax.subject_keys:{subject}")
}

impl Erasure {
    /// An `Erasure` over `store`, wrapping keys with `encryption`.
    pub fn new(
        encryption: Encryption,
        store: Arc<dyn SubjectKeyStore>,
        cache: Duration,
    ) -> Result<Self> {
        if !encryption.can_open() {
            return Err(Error::config(
                "erasure: the [encryption] primary key cannot open values on this instance (a \
                 public key without private_key); subject keys must be opened to seal",
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                encryption,
                store,
                table: tokio::sync::OnceCell::new(),
                cache_ttl: cache,
                cache: Mutex::new(HashMap::new()),
            }),
        })
    }

    async fn table(&self) -> Result<()> {
        self.inner
            .table
            .get_or_try_init(|| self.inner.store.create_subject_keys())
            .await
            .map(|_| ())
    }

    fn cached(&self, subject: &str) -> Option<Encryption> {
        let cache = self.inner.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(subject)
            .filter(|(_, at)| at.elapsed() < self.inner.cache_ttl)
            .map(|(k, _)| k.clone())
    }

    fn remember(&self, subject: &str, key: &Encryption) {
        if self.inner.cache_ttl.is_zero() {
            return;
        }
        let mut cache = self.inner.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHED {
            cache.retain(|_, (_, at)| at.elapsed() < self.inner.cache_ttl);
            if cache.len() >= MAX_CACHED {
                cache.clear();
            }
        }
        cache.insert(subject.to_string(), (key.clone(), Instant::now()));
    }

    fn unwrap_key(&self, subject: &str, wrapped: &str) -> Result<Encryption> {
        let bytes = self
            .inner
            .encryption
            .open_bytes(&wrap_context(subject), wrapped)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| {
            Error::internal(std::io::Error::other(
                "erasure: a subject key is not 32 bytes",
            ))
        })?;
        Ok(Encryption::from_data_key(&key))
    }

    /// The subject's key, if it has one.
    async fn existing(&self, subject: &str) -> Result<Option<Encryption>> {
        if let Some(k) = self.cached(subject) {
            return Ok(Some(k));
        }
        self.table().await?;
        let Some(wrapped) = self.inner.store.get_subject_key(subject).await? else {
            return Ok(None);
        };
        let key = self.unwrap_key(subject, &wrapped)?;
        self.remember(subject, &key);
        Ok(Some(key))
    }

    /// The subject's key, created on first use.
    async fn key(&self, subject: &str) -> Result<Encryption> {
        if let Some(k) = self.existing(subject).await? {
            return Ok(k);
        }
        let raw = Encryption::random_data_key()?;
        let wrapped = self
            .inner
            .encryption
            .seal_bytes(&wrap_context(subject), &raw)?;
        if self
            .inner
            .store
            .insert_subject_key(subject, &wrapped)
            .await?
        {
            let key = Encryption::from_data_key(&raw);
            self.remember(subject, &key);
            return Ok(key);
        }
        // Another instance created it first: use theirs.
        self.existing(subject).await?.ok_or_else(|| {
            Error::conflict("erasure: the subject was erased while its key was created; retry")
        })
    }

    /// Seals a value (serialized as JSON) for `subject` under `context`
    /// (`"table.column"`, maybe with the row id). The subject gets a key on
    /// first use.
    pub async fn seal<T: Serialize + ?Sized>(
        &self,
        subject: &str,
        context: &str,
        value: &T,
    ) -> Result<String> {
        check_subject(subject)?;
        self.key(subject).await?.seal(context, value)
    }

    /// Opens a value sealed for `subject`: `None` once the subject is
    /// erased. Fails for another subject or context, or an altered value.
    pub async fn open<T: DeserializeOwned>(
        &self,
        subject: &str,
        context: &str,
        sealed: &str,
    ) -> Result<Option<T>> {
        check_subject(subject)?;
        if !sealed.starts_with(SUBJECT_PREFIX) {
            return Err(Error::bad_request(
                "erasure: not a value sealed by Erasure::seal",
            ));
        }
        match self.existing(subject).await? {
            Some(key) => key.open(context, sealed).map(Some),
            None => Ok(None),
        }
    }

    /// Erases a subject: deletes its key, so nothing sealed for it opens
    /// again (here at once, on other instances within `cache_secs`).
    /// `false` if it had no key. Logged on `phurax::audit`.
    pub async fn erase(&self, subject: &str) -> Result<bool> {
        check_subject(subject)?;
        self.table().await?;
        let erased = self.inner.store.delete_subject_key(subject).await?;
        self.inner
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(subject);
        tracing::info!(
            target: "phurax::audit",
            action = "erasure",
            subject,
            had_key = erased,
            "data subject erased (key deleted)"
        );
        Ok(erased)
    }
}

impl Component for Erasure {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let cfg: ErasureConfig = c.config().get_section("erasure")?;
            if cfg.cache_secs > 3600 {
                return Err(Error::config(
                    "erasure.cache_secs: at most 3600 (an erasure must take effect everywhere)",
                ));
            }
            let encryption = c.get::<Encryption>().await?;
            let store = store(c)?;
            Erasure::new(
                (*encryption).clone(),
                store,
                Duration::from_secs(cfg.cache_secs),
            )
        })
    }
}

#[cfg(phurax_has_db)]
fn store(c: &Container) -> Result<Arc<dyn SubjectKeyStore>> {
    match c.try_get::<crate::db::Db>() {
        Some(db) => Ok(Arc::new((*db).clone())),
        None => memory_store(c),
    }
}

#[cfg(not(phurax_has_db))]
fn store(c: &Container) -> Result<Arc<dyn SubjectKeyStore>> {
    memory_store(c)
}

fn memory_store(c: &Container) -> Result<Arc<dyn SubjectKeyStore>> {
    if c.config().profile().is_dev_or_test() {
        return Ok(Arc::new(MemoryStore::default()));
    }
    Err(Error::config(
        "Erasure keeps subject keys in the database: enable a database feature (postgres, \
         mysql, …) and configure db.url",
    ))
}

/// Subject keys in memory: dev and test without a database.
#[derive(Default)]
pub struct MemoryStore(Mutex<HashMap<String, String>>);

#[async_trait::async_trait]
impl SubjectKeyStore for MemoryStore {
    async fn create_subject_keys(&self) -> Result<()> {
        Ok(())
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(subject)
            .cloned())
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let mut keys = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if keys.contains_key(subject) {
            return Ok(false);
        }
        keys.insert(subject.to_string(), wrapped.to_string());
        Ok(true)
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(subject)
            .is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn erasure(store: Arc<dyn SubjectKeyStore>, cache: u64) -> Erasure {
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap();
        let encryption = Encryption::from_config_for_tests(&config);
        Erasure::new(encryption, store, Duration::from_secs(cache)).unwrap()
    }

    #[tokio::test]
    async fn erasing_the_key_makes_every_value_unreadable() {
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let a = erasure(store.clone(), 60);
        let email = a
            .seal("c-1", "customers.email", "ada@example.com")
            .await
            .unwrap();
        let other = a
            .seal("c-2", "customers.email", "bob@example.com")
            .await
            .unwrap();
        assert!(!email.contains("ada"));
        assert_eq!(
            a.open::<String>("c-1", "customers.email", &email)
                .await
                .unwrap()
                .as_deref(),
            Some("ada@example.com")
        );
        // Bound to the subject and the context.
        assert!(
            a.open::<String>("c-2", "customers.email", &email)
                .await
                .is_err()
        );
        assert!(
            a.open::<String>("c-1", "customers.phone", &email)
                .await
                .is_err()
        );
        // The table holds only wrapped keys.
        let wrapped = store.get_subject_key("c-1").await.unwrap().unwrap();
        assert!(wrapped.starts_with("pxe1.dev."), "{wrapped}");

        assert!(a.erase("c-1").await.unwrap());
        assert!(!a.erase("c-1").await.unwrap());
        assert_eq!(
            a.open::<String>("c-1", "customers.email", &email)
                .await
                .unwrap(),
            None
        );
        // Other subjects keep their data.
        assert_eq!(
            a.open::<String>("c-2", "customers.email", &other)
                .await
                .unwrap()
                .as_deref(),
            Some("bob@example.com")
        );
    }

    #[tokio::test]
    async fn instances_share_one_key_per_subject() {
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap();
        let encryption = Encryption::from_config_for_tests(&config);
        let a = Erasure::new(encryption.clone(), store.clone(), Duration::ZERO).unwrap();
        let b = Erasure::new(encryption, store, Duration::ZERO).unwrap();
        let sealed = a.seal("p-7", "patients.diagnosis", &42).await.unwrap();
        assert_eq!(
            b.open::<i32>("p-7", "patients.diagnosis", &sealed)
                .await
                .unwrap(),
            Some(42)
        );
        b.erase("p-7").await.unwrap();
        // Without a cache the other instance sees the erasure at once.
        assert_eq!(
            a.open::<i32>("p-7", "patients.diagnosis", &sealed)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn refuses_bad_subjects_and_foreign_values() {
        let a = erasure(Arc::new(MemoryStore::default()), 60);
        assert!(a.seal("", "t.c", &1).await.is_err());
        assert!(a.seal("a\nb", "t.c", &1).await.is_err());
        assert!(
            a.seal(&"x".repeat(MAX_SUBJECT + 1), "t.c", &1)
                .await
                .is_err()
        );
        assert!(a.open::<i32>("s", "t.c", "pxe1.dev.AAAA").await.is_err());
    }
}

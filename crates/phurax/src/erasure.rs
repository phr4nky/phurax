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
//!   the table alone opens nothing. A wrapped key must prove who sealed it:
//!   a hybrid primary key needs a sender key pair (`verify_key`, and
//!   `signing_key` where keys are created), and a stored key of a hybrid key
//!   without `verify_key` is refused, so a database writer with the public
//!   key cannot plant a subject key it knows. Stored keys unwrap only under
//!   keys this instance wraps with: the primary key, AES keys, and hybrid
//!   keys with `signing_key` here (a hybrid primary rotated out keeps its
//!   `signing_key`). A key of an intake service (only `verify_key` here) is
//!   refused: it seals values for you, but never subject keys.
//! - Opened keys are cached for `[erasure] cache_secs` (60): an erasure takes
//!   effect at once on the instance that runs it and within that time on the
//!   others.
//! - An erasure first writes a tombstone row (`phurax:erased:<subject>`),
//!   then deletes the key: a later `seal` for the subject (a retry, an
//!   in-flight request, another instance) fails with `409` instead of quietly
//!   creating a new key and storing the data again. If the delete does not
//!   happen (a crash), the tombstone already blocks the key and calling
//!   `erase` again finishes. [`Erasure::forget_erasure`] removes the
//!   tombstone when the id may really be used again.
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
/// The value of a tombstone row; never a wrapped key (those start with
/// `pxe1.`).
const TOMBSTONE: &str = "erased";
/// Tombstones are rows of their own, under this prefix and the subject id
/// (subject ids with this prefix are refused). 14 + `MAX_SUBJECT` bytes fit
/// the 255 characters of the `subject` column.
const TOMBSTONE_PREFIX: &str = "phurax:erased:";

/// What the store holds for a subject.
enum Stored {
    Key(Encryption),
    Erased,
    Nothing,
}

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
    /// Counts erasures on this instance (changed under the `cache` lock):
    /// a key read from the store before an erasure is not cached after it.
    erasures: std::sync::atomic::AtomicU64,
}

fn check_subject(subject: &str) -> Result<()> {
    if subject.is_empty() || subject.len() > MAX_SUBJECT || subject.chars().any(char::is_control) {
        return Err(Error::bad_request(format!(
            "erasure: the subject id has 1 to {MAX_SUBJECT} bytes without control characters \
             (use an opaque id, not an e-mail address)"
        )));
    }
    // MySQL's PAD SPACE collations and SQL Server's `=` ignore trailing
    // spaces: `victim ` would match the key of `victim`, and erasing it
    // would shred the other subject's data.
    if subject.trim() != subject {
        return Err(Error::bad_request(
            "erasure: the subject id starts or ends with whitespace; trim it (use an opaque id)",
        ));
    }
    if subject.starts_with(TOMBSTONE_PREFIX) {
        return Err(Error::bad_request(format!(
            "erasure: subject ids starting with `{TOMBSTONE_PREFIX}` are reserved for erasure \
             tombstones: use another id"
        )));
    }
    Ok(())
}

/// The row that marks `subject` as erased.
fn tombstone(subject: &str) -> String {
    format!("{TOMBSTONE_PREFIX}{subject}")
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
        // Anyone with a hybrid public key can seal a value that opens: a
        // database writer could plant a subject key it knows and read what
        // is sealed for the subject from then on.
        if !encryption.primary_authenticates() {
            return Err(Error::config(
                "erasure: the [encryption] primary key is a hybrid key without verify_key; \
                 anyone with its public key could plant subject keys. Use an AES key, or give \
                 the hybrid key a sender key pair (signing_key and verify_key)",
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                encryption,
                store,
                table: tokio::sync::OnceCell::new(),
                cache_ttl: cache,
                cache: Mutex::new(HashMap::new()),
                erasures: std::sync::atomic::AtomicU64::new(0),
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

    /// The erasure count, taken before a key is read from the store.
    fn generation(&self) -> u64 {
        self.inner
            .erasures
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Caches `key`, unless an erasure ran on this instance since
    /// `generation` was taken (the key may be the erased one).
    fn remember(&self, subject: &str, key: &Encryption, generation: u64) {
        if self.inner.cache_ttl.is_zero() {
            return;
        }
        let mut cache = self.inner.cache.lock().unwrap_or_else(|e| e.into_inner());
        if self.generation() != generation {
            return;
        }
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
            .open_bytes_wrapped(&wrap_context(subject), wrapped)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| {
            Error::internal(std::io::Error::other(
                "erasure: a subject key is not 32 bytes",
            ))
        })?;
        Ok(Encryption::from_data_key(&key))
    }

    /// The subject's key, or its tombstone. A tombstone wins over a key
    /// left by an erasure that did not finish.
    async fn existing(&self, subject: &str) -> Result<Stored> {
        if let Some(k) = self.cached(subject) {
            return Ok(Stored::Key(k));
        }
        let generation = self.generation();
        self.table().await?;
        if self.tombstoned(subject).await? {
            return Ok(Stored::Erased);
        }
        let Some(wrapped) = self.inner.store.get_subject_key(subject).await? else {
            return Ok(Stored::Nothing);
        };
        let key = self.unwrap_key(subject, &wrapped)?;
        self.remember(subject, &key, generation);
        Ok(Stored::Key(key))
    }

    async fn tombstoned(&self, subject: &str) -> Result<bool> {
        Ok(self
            .inner
            .store
            .get_subject_key(&tombstone(subject))
            .await?
            .is_some())
    }

    /// The subject's key, created on first use; refused once it is erased.
    async fn key(&self, subject: &str) -> Result<Encryption> {
        let erased = || {
            Error::conflict(
                "erasure: this subject was erased, nothing is sealed for it again; call \
                 Erasure::forget_erasure first if the id may really be used again",
            )
        };
        match self.existing(subject).await? {
            Stored::Key(k) => return Ok(k),
            Stored::Erased => return Err(erased()),
            Stored::Nothing => {}
        }
        let generation = self.generation();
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
            // An erasure may have written its tombstone (and deleted the
            // key it saw) between the check above and the insert.
            if self.tombstoned(subject).await? {
                self.inner.store.delete_subject_key(subject).await?;
                return Err(erased());
            }
            let key = Encryption::from_data_key(&raw);
            self.remember(subject, &key, generation);
            return Ok(key);
        }
        // Another instance created it first: use theirs.
        match self.existing(subject).await? {
            Stored::Key(k) => Ok(k),
            Stored::Erased => Err(erased()),
            Stored::Nothing => Err(Error::conflict(
                "erasure: the subject was erased while its key was created; retry",
            )),
        }
    }

    /// Seals a value (serialized as JSON) for `subject` under `context`
    /// (`"table.column"`, maybe with the row id). The subject gets a key on
    /// first use. Fails with `409` once the subject is erased.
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
            Stored::Key(key) => key.open(context, sealed).map(Some),
            Stored::Erased | Stored::Nothing => Ok(None),
        }
    }

    fn forget_cached(&self, subject: &str) {
        let mut cache = self.inner.cache.lock().unwrap_or_else(|e| e.into_inner());
        // Under the lock: a load that read the key before this erasure
        // sees the new count in `remember` and does not cache it.
        self.inner
            .erasures
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        cache.remove(subject);
    }

    /// Erases a subject: writes a tombstone, so `seal` for it fails from
    /// now on, then deletes its key, so nothing sealed for it opens again
    /// (here at once, on other instances within `cache_secs`). Idempotent:
    /// after an erasure that stopped half-way (tombstone written, key still
    /// there) calling it again deletes the key. `false` if it had no key.
    /// Logged on `phurax::audit`.
    pub async fn erase(&self, subject: &str) -> Result<bool> {
        check_subject(subject)?;
        self.table().await?;
        let store = &self.inner.store;
        // Tombstone first: a crash before the delete leaves a key that no
        // `seal` or `open` uses any more. `false` if it is there already.
        store
            .insert_subject_key(&tombstone(subject), TOMBSTONE)
            .await?;
        let erased = store.delete_subject_key(subject).await?;
        self.forget_cached(subject);
        tracing::info!(
            target: "phurax::audit",
            action = "erasure",
            subject,
            had_key = erased,
            "data subject erased (key deleted)"
        );
        Ok(erased)
    }

    /// Removes the tombstone of an erased subject, so `seal` may create a new
    /// key for the id again. Only for ids that are really reused on purpose;
    /// data sealed before the erasure stays unreadable (a key left by an
    /// erasure that stopped half-way is deleted first). `false` if the
    /// subject was not erased. Logged on `phurax::audit`.
    pub async fn forget_erasure(&self, subject: &str) -> Result<bool> {
        check_subject(subject)?;
        self.table().await?;
        if !self.tombstoned(subject).await? {
            return Ok(false);
        }
        let store = &self.inner.store;
        store.delete_subject_key(subject).await?;
        self.forget_cached(subject);
        let removed = store.delete_subject_key(&tombstone(subject)).await?;
        tracing::info!(
            target: "phurax::audit",
            action = "erasure.forgotten",
            subject,
            "erasure tombstone removed: the subject id may get a new key"
        );
        Ok(removed)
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

    /// Reads `subject`'s key, then waits for `gate` before returning it
    /// (once): a load that is still running when the erasure happens.
    struct SlowRead {
        inner: MemoryStore,
        subject: &'static str,
        armed: std::sync::atomic::AtomicBool,
        reading: tokio::sync::Notify,
        gate: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl SubjectKeyStore for SlowRead {
        async fn create_subject_keys(&self) -> Result<()> {
            Ok(())
        }
        async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
            let value = self.inner.get_subject_key(subject).await?;
            if subject == self.subject
                && value.is_some()
                && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                self.reading.notify_one();
                self.gate.notified().await;
            }
            Ok(value)
        }
        async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
            self.inner.insert_subject_key(subject, wrapped).await
        }
        async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
            self.inner.delete_subject_key(subject).await
        }
    }

    #[tokio::test]
    async fn a_key_loaded_during_an_erasure_is_not_cached_after_it() {
        let store = Arc::new(SlowRead {
            inner: MemoryStore::default(),
            subject: "c-9",
            armed: std::sync::atomic::AtomicBool::new(false),
            reading: tokio::sync::Notify::new(),
            gate: tokio::sync::Notify::new(),
        });
        let a = erasure(store.clone(), 60);
        let sealed = a.seal("c-9", "customers.email", "MARKER").await.unwrap();
        a.forget_cached("c-9");
        store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
        // A load reads the key from the store and stalls ...
        let loading = {
            let a = a.clone();
            let sealed = sealed.clone();
            tokio::spawn(async move { a.open::<String>("c-9", "customers.email", &sealed).await })
        };
        store.reading.notified().await;
        // ... the subject is erased meanwhile ...
        assert!(a.erase("c-9").await.unwrap());
        store.gate.notify_one();
        // ... the stalled load may still answer with what it read, but it
        // does not put the erased key back into the cache.
        let _ = loading.await.unwrap();
        assert_eq!(
            a.open::<String>("c-9", "customers.email", &sealed)
                .await
                .unwrap(),
            None
        );
        assert!(a.seal("c-9", "customers.email", "again").await.is_err());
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
    async fn sealing_for_an_erased_subject_fails_until_the_erasure_is_forgotten() {
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let a = erasure(store.clone(), 60);
        // Another instance with a cached key, and one without a cache.
        let b = erasure(store.clone(), 0);
        let old = a
            .seal("c-9", "customers.email", "ada@example.com")
            .await
            .unwrap();
        assert!(a.erase("c-9").await.unwrap());
        assert_eq!(store.get_subject_key("c-9").await.unwrap(), None);
        assert_eq!(
            store
                .get_subject_key("phurax:erased:c-9")
                .await
                .unwrap()
                .as_deref(),
            Some(TOMBSTONE)
        );
        // A late write (a retry, an in-flight request) does not store the data again.
        let err = a
            .seal("c-9", "customers.email", "ada@example.com")
            .await
            .unwrap_err();
        assert_eq!(err.status(), phurax_http::http::StatusCode::CONFLICT);
        assert!(b.seal("c-9", "customers.email", "x").await.is_err());
        assert_eq!(
            a.open::<String>("c-9", "customers.email", &old)
                .await
                .unwrap(),
            None
        );
        // Erasing again keeps the tombstone and reports no key.
        assert!(!a.erase("c-9").await.unwrap());
        assert_eq!(
            store
                .get_subject_key("phurax:erased:c-9")
                .await
                .unwrap()
                .as_deref(),
            Some(TOMBSTONE)
        );
        // The tombstone namespace is not a subject id.
        assert!(a.seal("phurax:erased:c-9", "t.c", &1).await.is_err());
        assert!(a.erase("phurax:erased:c-9").await.is_err());
        // Subjects that were never erased are unaffected.
        assert!(!a.forget_erasure("c-10").await.unwrap());
        // Erasing a subject that never had a key still leaves a tombstone.
        assert!(!a.erase("c-11").await.unwrap());
        assert!(a.seal("c-11", "t.c", &1).await.is_err());
        // Explicit opt-in: the id gets a new key; old data stays unreadable.
        assert!(a.forget_erasure("c-9").await.unwrap());
        let new = a
            .seal("c-9", "customers.email", "new@example.com")
            .await
            .unwrap();
        assert_eq!(
            a.open::<String>("c-9", "customers.email", &old)
                .await
                .ok()
                .flatten(),
            None
        );
        assert_eq!(
            a.open::<String>("c-9", "customers.email", &new)
                .await
                .unwrap()
                .as_deref(),
            Some("new@example.com")
        );
        // A live key is never removed by forget_erasure.
        assert!(!a.forget_erasure("c-9").await.unwrap());
    }

    /// An erasure that stopped after the tombstone (a crash before the key
    /// was deleted) blocks the key at once, and erasing again finishes it.
    #[tokio::test]
    async fn an_erasure_interrupted_after_the_tombstone_is_safe_and_finished_by_a_retry() {
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let a = erasure(store.clone(), 0);
        let old = a
            .seal("c-5", "customers.email", "ada@example.com")
            .await
            .unwrap();
        // The first step of `erase` only: the tombstone, the key still there.
        assert!(
            store
                .insert_subject_key(&tombstone("c-5"), TOMBSTONE)
                .await
                .unwrap()
        );
        assert!(store.get_subject_key("c-5").await.unwrap().is_some());
        let err = a.seal("c-5", "customers.email", "x").await.unwrap_err();
        assert_eq!(err.status(), phurax_http::http::StatusCode::CONFLICT);
        assert_eq!(
            a.open::<String>("c-5", "customers.email", &old)
                .await
                .unwrap(),
            None
        );
        // The retry deletes the key that was left and reports it.
        assert!(a.erase("c-5").await.unwrap());
        assert_eq!(store.get_subject_key("c-5").await.unwrap(), None);
        assert!(
            store
                .get_subject_key(&tombstone("c-5"))
                .await
                .unwrap()
                .is_some()
        );
        assert!(!a.erase("c-5").await.unwrap());
        // forget_erasure never brings back a key left by an interrupted erasure.
        let b = erasure(store.clone(), 0);
        let old2 = b.seal("c-6", "t.c", &7).await.unwrap();
        store
            .insert_subject_key(&tombstone("c-6"), TOMBSTONE)
            .await
            .unwrap();
        assert!(b.forget_erasure("c-6").await.unwrap());
        assert_eq!(store.get_subject_key("c-6").await.unwrap(), None);
        assert_eq!(b.open::<i32>("c-6", "t.c", &old2).await.unwrap(), None);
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

    /// Some databases compare `victim ` and `victim` as equal: a subject
    /// with leading or trailing whitespace is refused before any store call,
    /// so erasing it cannot shred another subject's key.
    #[tokio::test]
    async fn refuses_subjects_with_surrounding_whitespace() {
        let store = Arc::new(MemoryStore::default());
        let a = erasure(store.clone(), 60);
        let sealed = a.seal("victim", "t.c", &7).await.unwrap();
        for padded in [
            "victim ",
            " victim",
            "victim\u{a0}",
            "victim\u{3000}",
            "victim\t",
        ] {
            assert!(
                matches!(a.erase(padded).await, Err(Error::BadRequest(_))),
                "{padded:?}"
            );
            assert!(a.seal(padded, "t.c", &1).await.is_err(), "{padded:?}");
            assert!(
                a.open::<i32>(padded, "t.c", &sealed).await.is_err(),
                "{padded:?}"
            );
            assert!(a.forget_erasure(padded).await.is_err(), "{padded:?}");
        }
        assert_eq!(
            a.open::<i32>("victim", "t.c", &sealed).await.unwrap(),
            Some(7)
        );
        assert!(store.get_subject_key("victim").await.unwrap().is_some());
        // Inner spaces stay allowed.
        assert!(a.seal("first last", "t.c", &1).await.is_ok());
    }

    fn encryption(toml: &str) -> Result<Encryption> {
        let config = phurax_core::Config::from_toml_str(toml, phurax_core::Profile::Prod)?;
        Ok(Encryption::from_config_for_tests(&config))
    }

    /// A hybrid value without the sender's signature can be sealed by
    /// anyone with the public key (a database writer): it must never become
    /// a subject key, or the writer reads what is sealed for the subject.
    #[test]
    fn a_hybrid_primary_key_without_verify_key_is_refused() {
        let (public, private) = crate::encryption::generate_key_pair().unwrap();
        let unsigned = encryption(&format!(
            "[encryption.keys.pq1]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n"
        ))
        .unwrap();
        let err = match Erasure::new(unsigned, Arc::new(MemoryStore::default()), Duration::ZERO) {
            Ok(_) => panic!("accepted a hybrid key without verify_key"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("verify_key"), "{err}");
    }

    #[tokio::test]
    async fn a_planted_unsigned_subject_key_is_refused() {
        let (public, private) = crate::encryption::generate_key_pair().unwrap();
        let aes = crate::encryption::generate_key().unwrap();
        // AES primary, plus an old hybrid key kept for reading, without
        // verify_key: values of the old key still open elsewhere, but a
        // subject key must be authenticated (`allow_unsigned`: the explicit
        // migration window such a key needs next to an AES primary).
        let app = encryption(&format!(
            "[encryption]\nprimary = \"k1\"\n[encryption.keys.k1]\nkey = \"{aes}\"\n\
             [encryption.keys.old]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n\
             allow_unsigned = true\n"
        ))
        .unwrap();
        let writer = encryption(&format!(
            "[encryption.keys.old]\npublic_key = \"{public}\"\n"
        ))
        .unwrap();
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let known = [7u8; 32];
        let planted = writer.seal_bytes(&wrap_context("c-1"), &known).unwrap();
        assert!(store.insert_subject_key("c-1", &planted).await.unwrap());
        let a = Erasure::new(app, store.clone(), Duration::ZERO).unwrap();
        let sealed = a.seal("c-1", "customers.email", "MARKER").await;
        if let Ok(sealed) = &sealed {
            let leaked: String = Encryption::from_data_key(&known)
                .open("customers.email", sealed)
                .unwrap();
            panic!("sealed under the planted key: {leaked}");
        }
        assert!(
            a.open::<String>("c-1", "customers.email", "pxe1.s.AAAA")
                .await
                .is_err()
        );
        // Subjects without a planted key work as before.
        let ok = a.seal("c-2", "customers.email", "ada").await.unwrap();
        assert_eq!(
            a.open::<String>("c-2", "customers.email", &ok)
                .await
                .unwrap()
                .as_deref(),
            Some("ada")
        );
    }

    /// A hybrid primary key with a sender key pair works: subject keys
    /// are signed, and an unsigned one planted by a writer is refused.
    #[tokio::test]
    async fn a_hybrid_primary_key_with_a_sender_key_pair_works() {
        let (public, private) = crate::encryption::generate_key_pair().unwrap();
        let (signing, verify) = crate::encryption::generate_signing_key().unwrap();
        let app = encryption(&format!(
            "[encryption.keys.pq1]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n\
             signing_key = \"{signing}\"\nverify_key = \"{verify}\"\n"
        ))
        .unwrap();
        let writer = encryption(&format!(
            "[encryption.keys.pq1]\npublic_key = \"{public}\"\n"
        ))
        .unwrap();
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let a = Erasure::new(app, store.clone(), Duration::ZERO).unwrap();
        let sealed = a.seal("c-1", "t.c", &42).await.unwrap();
        assert_eq!(
            a.open::<i32>("c-1", "t.c", &sealed).await.unwrap(),
            Some(42)
        );
        let planted = writer.seal_bytes(&wrap_context("c-2"), &[7u8; 32]).unwrap();
        assert!(store.insert_subject_key("c-2", &planted).await.unwrap());
        assert!(a.seal("c-2", "t.c", &1).await.is_err());
    }

    /// An intake service holds a hybrid key's `signing_key` (it seals,
    /// the back office opens): its values authenticate, but it never wraps
    /// subject keys. A subject key it planted must not be used, or it reads
    /// what the back office seals for the subject.
    #[tokio::test]
    async fn a_subject_key_planted_under_an_intake_key_is_refused() {
        let (public, private) = crate::encryption::generate_key_pair().unwrap();
        let (signing, verify) = crate::encryption::generate_signing_key().unwrap();
        let aes = crate::encryption::generate_key().unwrap();
        let back_office = encryption(&format!(
            "[encryption]\nprimary = \"k1\"\n[encryption.keys.k1]\nkey = \"{aes}\"\n\
             [encryption.keys.pq]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n\
             verify_key = \"{verify}\"\n"
        ))
        .unwrap();
        let intake = encryption(&format!(
            "[encryption.keys.pq]\npublic_key = \"{public}\"\nsigning_key = \"{signing}\"\n"
        ))
        .unwrap();
        // The intake's ordinary values still open in the back office.
        let card = intake.seal("cards.number", "MARKER").unwrap();
        assert_eq!(
            back_office.open::<String>("cards.number", &card).unwrap(),
            "MARKER"
        );
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let known = [0x41u8; 32];
        let planted = intake.seal_bytes(&wrap_context("c-1"), &known).unwrap();
        assert!(store.insert_subject_key("c-1", &planted).await.unwrap());
        let a = Erasure::new(back_office, store.clone(), Duration::ZERO).unwrap();
        match a.seal("c-1", "customers.email", "MARKER").await {
            Ok(sealed) => {
                let leaked: String = Encryption::from_data_key(&known)
                    .open("customers.email", &sealed)
                    .unwrap();
                panic!("sealed under the planted key: {leaked}");
            }
            Err(e) => assert!(e.to_string().contains("subject key"), "{e}"),
        }
        // Other subjects get keys wrapped by the AES primary.
        let ok = a.seal("c-2", "customers.email", "ada").await.unwrap();
        assert_eq!(
            a.open::<String>("c-2", "customers.email", &ok)
                .await
                .unwrap()
                .as_deref(),
            Some("ada")
        );
    }

    /// Rotation: keys wrapped under an AES key that was primary before
    /// still unwrap, and so do keys of the current primary.
    #[tokio::test]
    async fn subject_keys_wrapped_by_a_rotated_out_primary_still_unwrap() {
        let old = crate::encryption::generate_key().unwrap();
        let new = crate::encryption::generate_key().unwrap();
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let before = encryption(&format!(
            "[encryption]\nprimary = \"k1\"\n[encryption.keys.k1]\nkey = \"{old}\"\n"
        ))
        .unwrap();
        let a = Erasure::new(before, store.clone(), Duration::ZERO).unwrap();
        let sealed = a.seal("c-1", "t.c", &42).await.unwrap();
        let after = encryption(&format!(
            "[encryption]\nprimary = \"k2\"\n[encryption.keys.k1]\nkey = \"{old}\"\n\
             [encryption.keys.k2]\nkey = \"{new}\"\n"
        ))
        .unwrap();
        let b = Erasure::new(after, store.clone(), Duration::ZERO).unwrap();
        assert_eq!(
            b.open::<i32>("c-1", "t.c", &sealed).await.unwrap(),
            Some(42)
        );
        let fresh = b.seal("c-2", "t.c", &7).await.unwrap();
        assert!(
            store
                .get_subject_key("c-2")
                .await
                .unwrap()
                .unwrap()
                .starts_with("pxe1.k2.")
        );
        assert_eq!(b.open::<i32>("c-2", "t.c", &fresh).await.unwrap(), Some(7));
    }

    /// A hybrid primary rotated out keeps unwrapping where its
    /// `signing_key` stays configured (this instance wrapped with it).
    #[tokio::test]
    async fn subject_keys_of_a_rotated_out_hybrid_primary_still_unwrap() {
        let (public, private) = crate::encryption::generate_key_pair().unwrap();
        let (signing, verify) = crate::encryption::generate_signing_key().unwrap();
        let aes = crate::encryption::generate_key().unwrap();
        let pq = format!(
            "[encryption.keys.pq1]\npublic_key = \"{public}\"\nprivate_key = \"{private}\"\n\
             signing_key = \"{signing}\"\nverify_key = \"{verify}\"\n"
        );
        let store: Arc<dyn SubjectKeyStore> = Arc::new(MemoryStore::default());
        let a = Erasure::new(encryption(&pq).unwrap(), store.clone(), Duration::ZERO).unwrap();
        let sealed = a.seal("c-1", "t.c", &42).await.unwrap();
        let after = encryption(&format!(
            "[encryption]\nprimary = \"k2\"\n[encryption.keys.k2]\nkey = \"{aes}\"\n{pq}"
        ))
        .unwrap();
        let b = Erasure::new(after, store, Duration::ZERO).unwrap();
        assert_eq!(
            b.open::<i32>("c-1", "t.c", &sealed).await.unwrap(),
            Some(42)
        );
    }
}

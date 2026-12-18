//! Caching behind `#[cached]`: in memory, or in Redis with
//! `store = "redis"` (feature `redis`).
//!
//! ```ignore
//! impl Catalog {
//!     #[cached(ttl = "5m", max = 10_000)]
//!     pub async fn product(&self, id: Uuid, tenant: Tenant) -> Result<Product> { … }
//! }
//! ```
//!
//! - Every parameter is part of the key – a `Tenant` parameter keeps tenants
//!   apart, and nothing is shared between different arguments. `Principal`
//!   parameters are refused at compile time (pass the subject or tenant).
//! - The receiver (`&self`) is **not** part of the key: there is one cache
//!   per method, shared by every instance of the type (in a generic
//!   `impl<T>`, one per `Self` type: `Repo<A>` and `Repo<B>` have their own
//!   caches, named after each type). That fits
//!   components (one instance per container); a type you build several
//!   times with different state (a client per tenant) must pass what tells
//!   the instances apart as a parameter, or not use `#[cached]`.
//! - Only successful results are cached; errors are returned and the next
//!   call tries again.
//! - Concurrent calls with the same key wait for one computation (no
//!   stampede on an expired entry).
//! - Entries expire after `ttl`; at most `max` entries are kept (expired and
//!   then the oldest entries make room).
//! - [`invalidate`] / [`invalidate_all`] empty caches, e.g. after a write.
//!
//! # Redis
//!
//! `#[cached(ttl = "5m", store = "redis")]` shares the cache between all
//! instances ([`RedisCache`]). Parameters must be `Serialize`, the value
//! `Serialize + DeserializeOwned`.
//!
//! - The key is the parameters' JSON (`serde_json`), not their `Hash`/`Eq`
//!   as in memory: two values with the same JSON share an entry. Key types
//!   must serialize everything that tells them apart (no
//!   `#[serde(skip)]` on such fields, no lossy custom `Serialize`, no
//!   untagged enum variants with the same JSON). `Option<Option<_>>`
//!   anywhere in a parameter type (`None` and `Some(None)` are both
//!   `null`) is refused at compile time.
//! - Keys are `<prefix>:<length of the cache name>:<cache name>:<SHA-256 of
//!   the parameters>`: parameter values (e-mail addresses, tenant ids) never
//!   appear in Redis key names, and tenants stay apart exactly as in memory.
//!   The length keeps caches apart whose names start the same (`Cards` and
//!   `Cards::card`): invalidating one never touches the other's keys.
//! - Values are JSON, sealed like sessions (see [`crate::namespace`]): bound
//!   to the application's namespace and the entry's key, and with
//!   `app.store_secret` an HMAC-SHA256 over both and the value. An entry
//!   someone else wrote to the Redis (the key names follow from public
//!   inputs), one moved to another key, one from before the seal and one
//!   that no longer decodes (the type changed in a new release) count as a
//!   miss and are replaced. In prod, Redis caches need `app.store_secret`
//!   (or `app.allow_store_without_secret = true`), as sessions do: without
//!   it they store and serve nothing (every call computes its value) and
//!   an error naming the setting is logged at most every 30 s per cache. A
//!   too-short secret stops the start. Setting or changing the secret
//!   empties the caches in effect.
//! - Values larger than `max_value_bytes` are returned but not stored.
//! - If Redis cannot be reached, the value is computed (a cache never turns
//!   an outage of Redis into an outage of the application); a warning is
//!   logged at most every 30 s per cache.
//! - Concurrent calls with the same key on one instance wait for one
//!   computation; Redis evicts by its own `maxmemory` policy (no `max`).
//! - [`invalidate`] first bumps the cache's generation
//!   (`<prefix>:<length>:<cache name>#generation`), then deletes the entries. A value
//!   computed by a load that began before (on any instance) is returned to
//!   its caller but not stored, so an old value never outlives the
//!   invalidation. It reaches Redis also on an instance that has not used
//!   the cache yet (one that only writes, e.g. revokes a role), and
//!   [`invalidate_all`] also invalidates every cache found under the prefix.
//!   If Redis fails meanwhile, [`invalidate`] returns `false`.
//!
//! ```toml
//! [cache.redis]
//! prefix = "phurax:orders:cache"  # default "phurax:<app.namespace>:cache": one per application
//! max_value_bytes = 1048576
//! ```

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use phurax_core::{BoxFuture, Result};
use serde::Serialize;
use tokio::sync::OnceCell;

trait Clear: Send + Sync {
    /// Empties the cache; `false` if that failed (Redis unreachable).
    fn clear(&self) -> BoxFuture<'_, bool>;
    fn stats(&self) -> CacheStats;
}

static REGISTRY: Mutex<Vec<&'static dyn Clear>> = Mutex::new(Vec::new());

/// `<owner type>::<method>`, the default name of a `#[cached]` method:
/// same-named methods of two types in one module get two caches (in Redis
/// they would otherwise share entries).
fn owned_name(owned: &OnceLock<&'static str>, owner: &str, method: &str) {
    owned.get_or_init(|| Box::leak(format!("{owner}::{method}").into_boxed_str()));
}

/// The instance of a generated static for one `Self` type (F-006, F-014):
/// a static in a method of a generic `impl<T>` is one for every `T`, and
/// an attribute cannot see the impl it is in. The first type uses the
/// static itself (a non-generic impl never gets further); every other type
/// gets its own instance, made once and kept for the process.
pub(crate) struct PerOwner {
    first: OnceLock<&'static str>,
    others: Mutex<Vec<(&'static str, &'static (dyn Any + Send + Sync))>>,
}

impl PerOwner {
    pub(crate) const fn new() -> Self {
        Self {
            first: OnceLock::new(),
            others: Mutex::new(Vec::new()),
        }
    }

    /// `None` for the first owner (the static itself serves it), else the
    /// instance of `owner` (`type_name::<Self>()`), made by `make`.
    pub(crate) fn get<T: Any + Send + Sync>(
        &self,
        owner: &'static str,
        make: impl FnOnce() -> T,
    ) -> Option<&'static T> {
        let first = *self.first.get_or_init(|| owner);
        if std::ptr::eq(first, owner) || first == owner {
            return None;
        }
        let mut others = self.others.lock().unwrap_or_else(|e| e.into_inner());
        let found = others.iter().find(|(o, _)| *o == owner).map(|(_, t)| *t);
        let any = found.unwrap_or_else(|| {
            let made: &'static (dyn Any + Send + Sync) = Box::leak(Box::new(make()));
            others.push((owner, made));
            made
        });
        any.downcast_ref::<T>()
    }
}

fn registry() -> std::sync::MutexGuard<'static, Vec<&'static dyn Clear>> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

/// Numbers of one cache.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CacheStats {
    /// `module::Type::method` (`module::function`) or the `name = "…"` of
    /// the attribute.
    pub name: &'static str,
    /// `memory` or `redis`.
    pub store: &'static str,
    /// Entries held in memory (some may be expired); `0` for Redis caches.
    pub entries: usize,
    /// Calls answered from the cache.
    pub hits: u64,
    /// Calls that computed the value.
    pub misses: u64,
}

/// Empties the cache with this name. With a Redis for caches, its Redis
/// entries are invalidated for every instance even if this instance has
/// not used the cache yet. `false` if it was not invalidated: no cache of
/// that name used on this instance and no Redis for caches, or the Redis
/// invalidation failed (Redis unreachable; logged): then the old entries
/// may be served until their ttl ends, so call it again.
pub async fn invalidate(name: &str) -> bool {
    let caches: Vec<&'static dyn Clear> = registry()
        .iter()
        .copied()
        .filter(|c| c.stats().name == name)
        .collect();
    let mut cleared = true;
    for c in &caches {
        cleared &= c.clear().await;
    }
    // Not used here yet: it may be a Redis cache other instances fill.
    #[cfg(feature = "redis")]
    if caches.is_empty() {
        return redis_store::clear_name(name).await.unwrap_or(false);
    }
    !caches.is_empty() && cleared
}

/// Empties every cache used on this instance, and with a Redis for caches
/// every cache in it (also those this instance has not used). A Redis
/// invalidation that fails is logged; use [`invalidate`] per cache to know.
pub async fn invalidate_all() {
    let caches: Vec<&'static dyn Clear> = registry().clone();
    #[cfg(feature = "redis")]
    let cleared: std::collections::HashSet<&'static str> = caches
        .iter()
        .map(|c| c.stats())
        .filter(|s| s.store == "redis")
        .map(|s| s.name)
        .collect();
    for c in caches {
        c.clear().await;
    }
    #[cfg(feature = "redis")]
    for name in redis_store::names_in_redis().await {
        if !cleared.contains(name.as_str()) {
            let _ = redis_store::clear_name(&name).await;
        }
    }
}

/// Statistics of every cache used so far.
pub fn stats() -> Vec<CacheStats> {
    let mut s: Vec<CacheStats> = registry().iter().map(|c| c.stats()).collect();
    s.sort_by_key(|c| c.name);
    s
}

struct Entry<V> {
    cell: Arc<OnceCell<V>>,
    created: Instant,
}

/// One cache (one per `#[cached]` function).
pub struct Cache<K, V> {
    name: &'static str,
    owned: OnceLock<&'static str>,
    owners: PerOwner,
    ttl: Duration,
    max: usize,
    map: Mutex<Option<HashMap<K, Entry<V>>>>,
    registered: Once,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl<K, V> Cache<K, V> {
    /// An empty cache.
    pub const fn new(name: &'static str, ttl: Duration, max: usize) -> Self {
        Self {
            name,
            owned: OnceLock::new(),
            owners: PerOwner::new(),
            ttl,
            max,
            map: Mutex::new(None),
            registered: Once::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    fn name(&self) -> &'static str {
        self.owned.get().copied().unwrap_or(self.name)
    }

    fn map(&self) -> std::sync::MutexGuard<'_, Option<HashMap<K, Entry<V>>>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl<K, V> Clear for Cache<K, V>
where
    K: Send,
    V: Send + Sync,
{
    fn clear(&self) -> BoxFuture<'_, bool> {
        *self.map() = None;
        Box::pin(async { true })
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            name: self.name(),
            store: "memory",
            entries: self.map().as_ref().map_or(0, HashMap::len),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }
}

impl<K, V> Cache<K, V>
where
    K: Hash + Eq + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// The cache of a method for its `Self` type `owner` (generated code):
    /// one per type also in a generic impl (F-006). Without a `name = "…"`
    /// (`method` given) it is named after the type.
    #[doc(hidden)]
    pub fn __owned_by(&'static self, owner: &'static str, method: Option<&str>) -> &'static Self {
        let this = self
            .owners
            .get(owner, || Self::new(self.name, self.ttl, self.max))
            .unwrap_or(self);
        if let Some(method) = method {
            owned_name(&this.owned, owner, method);
        }
        this
    }

    /// The cached value for `key`, or the result of `compute` (cached when
    /// it is `Ok`).
    pub async fn get_or_try_insert<F>(&'static self, key: K, compute: F) -> Result<V>
    where
        F: Future<Output = Result<V>>,
    {
        self.registered.call_once(|| registry().push(self));
        let cell = {
            let mut guard = self.map();
            let map = guard.get_or_insert_with(HashMap::new);
            let fresh = map
                .get(&key)
                .filter(|e| e.created.elapsed() < self.ttl)
                .map(|e| e.cell.clone());
            match fresh {
                Some(cell) => cell,
                None => {
                    if map.len() >= self.max {
                        self.make_room(map);
                    }
                    let cell = Arc::new(OnceCell::new());
                    map.insert(
                        key.clone(),
                        Entry {
                            cell: cell.clone(),
                            created: Instant::now(),
                        },
                    );
                    cell
                }
            }
        };
        if let Some(v) = cell.get() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(v.clone());
        }
        let mut computed = false;
        let result = cell
            .get_or_try_init(|| {
                computed = true;
                compute
            })
            .await
            .cloned();
        if computed {
            self.misses.fetch_add(1, Ordering::Relaxed);
        } else {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        if result.is_err() {
            // Do not keep a failed computation; the next call tries again.
            let mut guard = self.map();
            if let Some(map) = guard.as_mut()
                && map.get(&key).is_some_and(|e| Arc::ptr_eq(&e.cell, &cell))
            {
                map.remove(&key);
            }
        }
        result
    }

    fn make_room(&self, map: &mut HashMap<K, Entry<V>>) {
        map.retain(|_, e| e.created.elapsed() < self.ttl);
        if map.len() < self.max {
            return;
        }
        // Still full: drop the oldest tenth.
        let mut ages: Vec<(Instant, K)> = map.iter().map(|(k, e)| (e.created, k.clone())).collect();
        ages.sort_by_key(|(t, _)| *t);
        for (_, k) in ages.into_iter().take((self.max / 10).max(1)) {
            map.remove(&k);
        }
    }
}

#[cfg(feature = "redis")]
pub use self::redis_store::RedisCache;
#[cfg(feature = "redis")]
pub(crate) use self::redis_store::connect;

#[cfg(feature = "redis")]
mod redis_store {
    use std::collections::HashMap;
    use std::future::Future;
    use std::hash::Hash;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, Once, OnceLock, RwLock};
    use std::time::{Duration, Instant};

    use phurax_core::{BoxFuture, Config, Container, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use sha2::{Digest, Sha256};
    use tokio::sync::OnceCell;

    use super::{CacheStats, Clear, registry};
    use crate::namespace::Binding;

    struct Shared {
        conn: ConnectionManager,
        prefix: String,
        max_value_bytes: usize,
        /// Seals the values: namespace, key and `app.store_secret`. `Err`
        /// (why) in prod without the secret: the caches are off.
        binding: std::result::Result<Binding, String>,
    }

    /// `value` as stored under `key`: its JSON, sealed by `binding`.
    pub(super) fn seal_value<V: Serialize>(
        binding: &Binding,
        key: &str,
        value: &V,
    ) -> serde_json::Result<Vec<u8>> {
        Ok(binding.seal(key, &serde_json::to_vec(value)?))
    }

    /// The value stored under `key`, `None` if this application did not
    /// seal it for this key (written by someone else, moved, from before
    /// the seal) or it no longer decodes.
    pub(super) fn open_value<V: DeserializeOwned>(
        binding: &Binding,
        key: &str,
        stored: &[u8],
    ) -> Option<V> {
        let json = binding.open(key, stored)?;
        serde_json::from_slice(&json).ok()
    }

    static SHARED: RwLock<Option<Arc<Shared>>> = RwLock::new(None);

    fn shared() -> Option<Arc<Shared>> {
        SHARED.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Points `store = "redis"` caches at the application's Redis.
    pub(crate) fn connect(container: &Container) -> Result<()> {
        let Some(redis) = container.try_get::<phurax_redis::Redis>() else {
            return Ok(());
        };
        let config: &Config = container.config();
        // Default `phurax:<app namespace>:cache`: applications on one Redis
        // never read each other's entries.
        let prefix: String = match config.get_opt::<String>("cache.redis.prefix")? {
            Some(prefix) => prefix,
            None => default_prefix(&crate::namespace::app_namespace(config)?),
        };
        let max: i64 = config.get_or("cache.redis.max_value_bytes", 1_048_576i64)?;
        let binding = binding(config)?;
        if prefix.is_empty() || prefix.contains(['*', '?', '[', ']', '\\']) {
            return Err(phurax_core::Error::config(
                "cache.redis.prefix must not be empty or contain glob characters (* ? [ ] \\)",
            ));
        }
        if max < 1 {
            return Err(phurax_core::Error::config(
                "cache.redis.max_value_bytes must be at least 1",
            ));
        }
        *SHARED.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(Shared {
            conn: redis.connection(),
            prefix,
            max_value_bytes: max as usize,
            binding,
        }));
        Ok(())
    }

    /// How cached values are sealed. As for sessions, in prod a value a
    /// Redis writer could plant needs the HMAC of `app.store_secret` (or
    /// the explicit opt-out). Without it the start goes on (this Redis may
    /// serve other stores only) and Redis caches stay off (`Ok(Err(why))`);
    /// a secret that is set but invalid stops the start.
    pub(super) fn binding(config: &Config) -> Result<std::result::Result<Binding, String>> {
        let secret_set = config.get_opt::<String>("app.store_secret")?.is_some();
        match Binding::load_for(config, "cached values (#[cached(store = \"redis\")])") {
            Ok(b) => Ok(Ok(b)),
            Err(e) if !secret_set => Ok(Err(e.to_string())),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn default_prefix(namespace: &str) -> String {
        format!("phurax:{namespace}:cache")
    }

    fn escape_glob(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
        out
    }

    /// The keys of one cache start with `<prefix>:<len>:<name>`: with the
    /// length, no other cache's keys start with the same `<…>:<name>:`
    /// (a name that is a `:`-prefix of another, such as `Cards` of
    /// `Cards::card`, has another length).
    fn scope(prefix: &str, name: &str) -> String {
        format!("{prefix}:{}:{name}", name.len())
    }

    /// The key of one entry (`hex`: the hash of the parameters).
    pub(super) fn entry_key(prefix: &str, name: &str, hex: &str) -> String {
        format!("{}:{hex}", scope(prefix, name))
    }

    /// The glob of a cache's entries (what an invalidation deletes): no
    /// other cache's entries and no generation key match it.
    pub(super) fn entries_pattern(prefix: &str, name: &str) -> String {
        format!("{}:*", escape_glob(&scope(prefix, name)))
    }

    /// The generation of a cache: never matched by any [`entries_pattern`].
    pub(super) fn generation_key(prefix: &str, name: &str) -> String {
        format!("{}#generation", scope(prefix, name))
    }

    /// Stores the value only while the cache's generation is the one read
    /// before the value was computed (no invalidation in between).
    const SET_IF_GENERATION: &str = "if (redis.call('GET', KEYS[2]) or '') == ARGV[2] then \
         redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[3]) return 1 end return 0";

    /// Invalidates the Redis cache `name` for every instance, whether or
    /// not this instance has used it: bumps its generation, then deletes
    /// its entries. `Ok(false)` without a Redis for caches, `Err` when
    /// Redis failed (logged): the invalidation did not happen.
    pub(super) async fn clear_name(name: &str) -> Result<bool> {
        let Some(shared) = shared() else {
            return Ok(false);
        };
        let failed = |e: redis::RedisError| {
            tracing::warn!(cache = name, error = %e, "Redis cache could not be invalidated");
            phurax_core::Error::unavailable("the Redis cache could not be invalidated")
        };
        let pattern = entries_pattern(&shared.prefix, name);
        let mut conn = shared.conn.clone();
        // Generation first: a load that read the old one does not store
        // its value after the entries are gone.
        redis::cmd("INCR")
            .arg(generation_key(&shared.prefix, name))
            .query_async::<i64>(&mut conn)
            .await
            .map_err(failed)?;
        let mut cursor = 0u64;
        loop {
            let res: redis::RedisResult<(u64, Vec<String>)> = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(1000)
                .query_async(&mut conn)
                .await;
            let (next, keys) = res.map_err(failed)?;
            if !keys.is_empty() {
                redis::cmd("UNLINK")
                    .arg(&keys)
                    .query_async::<()>(&mut conn)
                    .await
                    .map_err(failed)?;
            }
            if next == 0 {
                return Ok(true);
            }
            cursor = next;
        }
    }

    /// The names of the caches with entries or a generation in Redis
    /// (also ones this instance has not used).
    pub(super) async fn names_in_redis() -> Vec<String> {
        let Some(shared) = shared() else {
            return Vec::new();
        };
        let mut conn = shared.conn.clone();
        let pattern = format!("{}:*", escape_glob(&shared.prefix));
        let mut names = std::collections::BTreeSet::new();
        let mut cursor = 0u64;
        loop {
            let res: redis::RedisResult<(u64, Vec<String>)> = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(1000)
                .query_async(&mut conn)
                .await;
            let (next, keys) = match res {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "Redis caches could not be listed for invalidation");
                    break;
                }
            };
            names.extend(keys.iter().filter_map(|k| name_of(&shared.prefix, k)));
            if next == 0 {
                break;
            }
            cursor = next;
        }
        names.into_iter().collect()
    }

    /// The cache name in an entry or generation key
    /// (`<prefix>:<len>:<name>:<hex>`, `<prefix>:<len>:<name>#generation`).
    pub(super) fn name_of(prefix: &str, key: &str) -> Option<String> {
        let rest = key.strip_prefix(prefix)?.strip_prefix(':')?;
        let (len, rest) = rest.split_once(':')?;
        let len: usize = len.parse().ok()?;
        let name = rest.get(..len)?;
        let tail = &rest[len..];
        (tail.starts_with(':') || tail == "#generation").then(|| name.to_string())
    }

    /// Runs its closure when dropped.
    struct OnDrop<F: FnMut()>(F);

    impl<F: FnMut()> Drop for OnDrop<F> {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// A cache in Redis, shared by all instances (one per
    /// `#[cached(store = "redis")]` function).
    pub struct RedisCache<K, V> {
        name: &'static str,
        owned: OnceLock<&'static str>,
        owners: super::PerOwner,
        ttl: Duration,
        inflight: Mutex<Option<HashMap<K, Arc<OnceCell<V>>>>>,
        registered: Once,
        hits: AtomicU64,
        misses: AtomicU64,
        last_warning: Mutex<Option<Instant>>,
    }

    impl<K, V> RedisCache<K, V> {
        /// An empty cache.
        pub const fn new(name: &'static str, ttl: Duration) -> Self {
            Self {
                name,
                owned: OnceLock::new(),
                owners: super::PerOwner::new(),
                ttl,
                inflight: Mutex::new(None),
                registered: Once::new(),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
                last_warning: Mutex::new(None),
            }
        }

        fn name(&self) -> &'static str {
            self.owned.get().copied().unwrap_or(self.name)
        }

        /// Bumped by every invalidation. Outside the entries' pattern
        /// (`<prefix>:<name>:*`), so deleting the entries keeps it.
        fn generation_key(&self, shared: &Shared) -> String {
            generation_key(&shared.prefix, self.name())
        }

        /// The cache is off (prod without `app.store_secret`): logged as an
        /// error at most every 30 s.
        fn refuse(&self, why: &str) {
            let mut last = self.last_warning.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                *last = Some(Instant::now());
                tracing::error!(
                    cache = self.name(),
                    "Redis cache is off, computing every value: {why}"
                );
            }
        }

        fn warn(&self, what: &str, error: &dyn std::fmt::Display) {
            let mut last = self.last_warning.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                *last = Some(Instant::now());
                tracing::warn!(cache = self.name(), %error, "Redis cache: {what}; computing without the cache");
            }
        }
    }

    impl<K: Send, V: Send + Sync> Clear for RedisCache<K, V> {
        fn clear(&self) -> BoxFuture<'_, bool> {
            Box::pin(async move {
                // Loads on this instance that are still running are not
                // joined by later calls.
                *self.inflight.lock().unwrap_or_else(|e| e.into_inner()) = None;
                clear_name(self.name()).await.is_ok()
            })
        }

        fn stats(&self) -> CacheStats {
            CacheStats {
                name: self.name(),
                store: "redis",
                entries: 0,
                hits: self.hits.load(Ordering::Relaxed),
                misses: self.misses.load(Ordering::Relaxed),
            }
        }
    }

    impl<K, V> RedisCache<K, V>
    where
        K: Hash + Eq + Clone + Serialize + Send + 'static,
        V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    {
        /// The cache of a method for its `Self` type `owner` (generated
        /// code): one per type also in a generic impl, and so its own keys
        /// in Redis (F-006). Without a `name = "…"` (`method` given) it is
        /// named after the type.
        #[doc(hidden)]
        pub fn __owned_by(
            &'static self,
            owner: &'static str,
            method: Option<&str>,
        ) -> &'static Self {
            let this = self
                .owners
                .get(owner, || Self::new(self.name, self.ttl))
                .unwrap_or(self);
            if let Some(method) = method {
                super::owned_name(&this.owned, owner, method);
            }
            this
        }

        fn redis_key(&self, shared: &Shared, key: &K) -> Option<String> {
            let bytes = serde_json::to_vec(key).ok()?;
            let hash = Sha256::digest(&bytes);
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            Some(entry_key(&shared.prefix, self.name(), &hex))
        }

        /// The cached value for `key`, or the result of `compute` (stored
        /// when it is `Ok`).
        pub async fn get_or_try_insert<F>(&'static self, key: K, compute: F) -> Result<V>
        where
            F: Future<Output = Result<V>>,
        {
            self.registered.call_once(|| registry().push(self));
            let (cell, leader) = {
                let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                let map = guard.get_or_insert_with(HashMap::new);
                match map.get(&key) {
                    Some(c) => (c.clone(), false),
                    None => {
                        let c = Arc::new(OnceCell::new());
                        map.insert(key.clone(), c.clone());
                        (c, true)
                    }
                }
            };
            if !leader {
                // Another call on this instance is loading the same key.
                let mut computed = false;
                let r = cell
                    .get_or_try_init(|| {
                        computed = true;
                        self.load(&key, compute)
                    })
                    .await
                    .cloned();
                if !computed {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                }
                return r;
            }
            // Removes the entry when the load ends, also when this call is
            // dropped in the middle (a request that timed out, a caller
            // that went away): an entry left behind would pin the key to
            // the next loaded value for the life of the process.
            let _done = OnDrop(|| {
                let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(map) = guard.as_mut()
                    && map.get(&key).is_some_and(|c| Arc::ptr_eq(c, &cell))
                {
                    map.remove(&key);
                }
            });
            cell.get_or_try_init(|| self.load(&key, compute))
                .await
                .cloned()
        }

        async fn load<F>(&self, key: &K, compute: F) -> Result<V>
        where
            F: Future<Output = Result<V>>,
        {
            let target = shared().and_then(|s| self.redis_key(&s, key).map(|k| (s, k)));
            let Some((shared, rkey)) = target else {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return compute.await;
            };
            let binding = match &shared.binding {
                Ok(b) => b,
                Err(why) => {
                    // Fail closed: nothing unauthenticated is stored or served.
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    self.refuse(why);
                    return compute.await;
                }
            };
            let mut conn = shared.conn.clone();
            let gkey = self.generation_key(&shared);
            // The entry and the generation it belongs to, read together.
            let mut generation = None;
            match redis::cmd("MGET")
                .arg(&rkey)
                .arg(&gkey)
                .query_async::<(Option<Vec<u8>>, Option<String>)>(&mut conn)
                .await
                .map(|(value, g)| {
                    generation = Some(g.unwrap_or_default());
                    value
                }) {
                Ok(Some(bytes)) => match open_value::<V>(binding, &rkey, &bytes) {
                    Some(v) => {
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(v);
                    }
                    None => tracing::debug!(
                        cache = self.name(),
                        "cache entry not sealed by this application for its key, or stale: replaced"
                    ),
                },
                Ok(None) => {}
                Err(e) => self.warn("Redis is unavailable", &e),
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            let value = compute.await?;
            // Without the generation (Redis failed) nothing is stored.
            let Some(generation) = generation else {
                return Ok(value);
            };
            match seal_value(binding, &rkey, &value) {
                Ok(bytes) if bytes.len() <= shared.max_value_bytes => {
                    let ttl_ms = self.ttl.as_millis().max(1) as u64;
                    if let Err(e) = redis::Script::new(SET_IF_GENERATION)
                        .key(&rkey)
                        .key(&gkey)
                        .arg(bytes)
                        .arg(generation)
                        .arg(ttl_ms)
                        .invoke_async::<i64>(&mut conn)
                        .await
                    {
                        self.warn("the value could not be stored", &e);
                    }
                }
                Ok(_) => self.warn("value larger than max_value_bytes", &"not stored"),
                Err(e) => self.warn("the value cannot be encoded", &e),
            }
            Ok(value)
        }
    }
}

#[cfg(feature = "redis")]
#[doc(hidden)]
#[macro_export]
macro_rules! __redis_cache_required {
    () => {};
}

#[cfg(not(feature = "redis"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __redis_cache_required {
    () => {
        ::core::compile_error!(
            "#[cached(store = \"redis\")] needs the `redis` feature of phurax (`cargo-phurax add redis`)"
        );
    };
}

/// Placeholder without the `redis` feature: `#[cached(store = "redis")]`
/// then fails to compile with `__redis_cache_required!`, and this type only
/// keeps further errors out of the message.
#[cfg(not(feature = "redis"))]
#[doc(hidden)]
pub struct RedisCache<K, V>(std::marker::PhantomData<fn() -> (K, V)>);

#[cfg(not(feature = "redis"))]
impl<K, V> RedisCache<K, V> {
    #[doc(hidden)]
    pub const fn new(_: &'static str, _: Duration) -> Self {
        Self(std::marker::PhantomData)
    }

    #[doc(hidden)]
    pub fn __owned_by(&'static self, _: &'static str, _: Option<&str>) -> &'static Self {
        self
    }

    #[doc(hidden)]
    pub async fn get_or_try_insert<F>(&'static self, _: K, compute: F) -> Result<V>
    where
        F: Future<Output = Result<V>>,
    {
        compute.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Error;
    use std::sync::atomic::AtomicU32;

    #[tokio::test]
    async fn caches_ok_values_only() {
        static C: Cache<u32, String> = Cache::new("test::a", Duration::from_secs(60), 100);
        static CALLS: AtomicU32 = AtomicU32::new(0);
        let get = |k: u32| {
            C.get_or_try_insert(k, async move {
                CALLS.fetch_add(1, Ordering::SeqCst);
                if k == 0 {
                    Err(Error::not_found("zero"))
                } else {
                    Ok(format!("v{k}"))
                }
            })
        };
        assert_eq!(get(1).await.unwrap(), "v1");
        assert_eq!(get(1).await.unwrap(), "v1");
        assert_eq!(get(2).await.unwrap(), "v2");
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        assert!(get(0).await.is_err());
        assert!(get(0).await.is_err());
        assert_eq!(CALLS.load(Ordering::SeqCst), 4);
        let s = stats().into_iter().find(|s| s.name == "test::a").unwrap();
        assert_eq!((s.entries, s.hits, s.misses), (2, 1, 4));
        assert!(invalidate("test::a").await);
        assert_eq!(get(1).await.unwrap(), "v1");
        assert_eq!(CALLS.load(Ordering::SeqCst), 5);
    }

    /// K29: an invalidation that did not reach Redis is not reported as
    /// done: the caller learns that old values may still be served.
    #[tokio::test]
    async fn a_failed_invalidation_is_reported() {
        struct Unreachable;
        impl Clear for Unreachable {
            fn clear(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { false })
            }
            fn stats(&self) -> CacheStats {
                CacheStats {
                    name: "test::unreachable",
                    store: "redis",
                    entries: 0,
                    hits: 0,
                    misses: 0,
                }
            }
        }
        static U: Unreachable = Unreachable;
        registry().push(&U);
        assert!(!invalidate("test::unreachable").await);
    }

    #[tokio::test]
    async fn expiry_bound_and_single_flight() {
        static C: Cache<u32, u32> = Cache::new("test::b", Duration::from_millis(50), 10);
        static CALLS: AtomicU32 = AtomicU32::new(0);
        let slow = |k: u32| {
            C.get_or_try_insert(k, async move {
                CALLS.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(k)
            })
        };
        // Ten concurrent calls, one computation.
        let all = futures_join(10, || slow(7)).await;
        assert!(all.iter().all(|r| *r.as_ref().unwrap() == 7));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        slow(7).await.unwrap();
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        for k in 100..130 {
            slow(k).await.unwrap();
        }
        let s = stats().into_iter().find(|s| s.name == "test::b").unwrap();
        assert!(s.entries <= 10, "{s:?}");
    }

    /// A load whose caller goes away must not pin the key to the next
    /// loaded value: this cache keeps nothing in the process.
    #[cfg(feature = "redis")]
    #[tokio::test]
    async fn an_abandoned_load_does_not_pin_the_value() {
        static C: RedisCache<u32, u32> = RedisCache::new("test::r", Duration::from_secs(60));
        let abandoned = C.get_or_try_insert(1, async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(0)
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), abandoned)
                .await
                .is_err()
        );
        // Without Redis every call computes.
        assert_eq!(C.get_or_try_insert(1, async { Ok(1) }).await.unwrap(), 1);
        assert_eq!(C.get_or_try_insert(1, async { Ok(2) }).await.unwrap(), 2);
    }

    async fn futures_join<F, Fut>(n: usize, f: F) -> Vec<Fut::Output>
    where
        F: Fn() -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        let handles: Vec<_> = (0..n).map(|_| tokio::spawn(f())).collect();
        let mut out = Vec::new();
        for h in handles {
            out.push(h.await.unwrap());
        }
        out
    }

    /// F-008: a value in Redis is served only if this application sealed
    /// it for this key: a planted or moved entry is a miss, as is an entry
    /// from before the seal (plain JSON) or one that no longer decodes.
    #[cfg(feature = "redis")]
    #[test]
    fn redis_values_are_sealed_for_their_key() {
        use crate::namespace::Binding;
        use redis_store::{open_value, seal_value};
        let secret = "0123456789abcdef0123456789abcdef";
        let app = Binding::new("shop".into(), Some(secret));
        let key = "phurax:shop:cache:4:card:ab12";
        let sealed = seal_value(&app, key, &vec!["admin".to_string()]).unwrap();
        assert_eq!(
            open_value::<Vec<String>>(&app, key, &sealed),
            Some(vec!["admin".to_string()])
        );
        // Plain JSON written by a Redis client (or by an older release).
        assert_eq!(open_value::<Vec<String>>(&app, key, b"[\"admin\"]"), None);
        // Sealed without the secret (a writer who knows the namespace).
        let forged = seal_value(&Binding::new("shop".into(), None), key, &vec!["admin"]).unwrap();
        assert_eq!(open_value::<Vec<String>>(&app, key, &forged), None);
        // Moved to another entry, or another application's.
        assert_eq!(
            open_value::<Vec<String>>(&app, "phurax:shop:cache:4:card:cd34", &sealed),
            None
        );
        let admin = Binding::new("admin".into(), Some(secret));
        assert_eq!(open_value::<Vec<String>>(&admin, key, &sealed), None);
        // Sealed, but of another type: a miss as before.
        assert_eq!(open_value::<u32>(&app, key, &sealed), None);
        // Without a secret (dev, test, or the explicit opt-out): bound to
        // the namespace.
        let plain = Binding::new("shop".into(), None);
        let v = seal_value(&plain, key, &7u32).unwrap();
        assert_eq!(open_value::<u32>(&plain, key, &v), Some(7));
        assert_eq!(open_value::<u32>(&plain, key, b"7"), None);

        // In prod without app.store_secret the caches are off (the start
        // goes on); with it, or the explicit opt-out, or in dev, they work;
        // a short secret stops the start.
        let load = |toml: &str, profile| {
            redis_store::binding(&phurax_core::Config::from_toml_str(toml, profile).unwrap())
        };
        let ns = "[app]\nnamespace = \"shop\"\n";
        let off = load(ns, phurax_core::Profile::Prod)
            .unwrap()
            .err()
            .expect("off");
        assert!(off.contains("app.store_secret"), "{off}");
        assert!(off.contains("cached values"), "{off}");
        let with = format!("{ns}store_secret = \"{secret}\"");
        assert!(load(&with, phurax_core::Profile::Prod).unwrap().is_ok());
        let opt_out = format!("{ns}allow_store_without_secret = true");
        assert!(load(&opt_out, phurax_core::Profile::Prod).unwrap().is_ok());
        assert!(load(ns, phurax_core::Profile::Dev).unwrap().is_ok());
        let short = format!("{ns}store_secret = \"short\"");
        assert!(load(&short, phurax_core::Profile::Prod).is_err());
    }

    #[cfg(feature = "redis")]
    #[test]
    fn redis_prefixes_are_per_application() {
        let shop = redis_store::default_prefix("shop");
        assert_eq!(shop, "phurax:shop:cache");
        assert_ne!(shop, redis_store::default_prefix("admin"));
    }

    /// `invalidate_all` finds the caches in Redis by their keys: the name
    /// read back is exactly the cache's, never a prefix of another one.
    #[cfg(feature = "redis")]
    #[test]
    fn cache_names_are_read_back_from_redis_keys() {
        use redis_store::{entry_key, generation_key, name_of};
        let p = "phurax:shop:cache";
        for name in ["Cards", "Cards::card", "a:b:c", "x#generation"] {
            assert_eq!(
                name_of(p, &entry_key(p, name, "ab12")).as_deref(),
                Some(name)
            );
            assert_eq!(name_of(p, &generation_key(p, name)).as_deref(), Some(name));
        }
        // Keys of another prefix or of another shape name no cache.
        assert_eq!(
            name_of(p, &entry_key("phurax:other:cache", "Cards", "ab")),
            None
        );
        assert_eq!(name_of(p, "phurax:shop:cache:9:Cards:ab"), None);
        assert_eq!(name_of(p, "phurax:shop:cache:x:Cards:ab"), None);
        assert_eq!(name_of(p, "phurax:shop:cache:5:Cardsab"), None);
        assert_eq!(name_of(p, "phurax:shop:cacheX:5:Cards:ab"), None);
    }

    /// An invalidation deletes the entries but must keep the generation it
    /// bumped: a deleted generation would read like an older one again.
    #[cfg(feature = "redis")]
    #[test]
    fn the_generation_survives_an_invalidation() {
        // Redis glob with `*` and `\` escapes only (what the patterns use).
        fn glob(pattern: &str, s: &str) -> bool {
            fn go(p: &[char], s: &[char]) -> bool {
                match p.split_first() {
                    None => s.is_empty(),
                    Some(('*', rest)) => (0..=s.len()).any(|i| go(rest, &s[i..])),
                    Some(('\\', rest)) => match (rest.split_first(), s.split_first()) {
                        (Some((c, rest)), Some((d, s))) => c == d && go(rest, s),
                        _ => false,
                    },
                    Some((c, rest)) => s.split_first().is_some_and(|(d, s)| c == d && go(rest, s)),
                }
            }
            let p: Vec<char> = pattern.chars().collect();
            let s: Vec<char> = s.chars().collect();
            go(&p, &s)
        }
        let prefix = "phurax:shop:cache";
        let names = [
            "Cards",
            "Cards::card",
            "Cards::card#generation",
            "C*",
            "Cards:",
        ];
        for name in names {
            let pattern = redis_store::entries_pattern(prefix, name);
            assert!(glob(
                &pattern,
                &redis_store::entry_key(prefix, name, "ab12")
            ));
            for other in names {
                // Never the generation of any cache: deleting it would make
                // the generation read like an older one again.
                let generation = redis_store::generation_key(prefix, other);
                assert!(!glob(&pattern, &generation), "{pattern} {generation}");
                // Nor the entries of another cache whose name starts the
                // same (`Cards` and `Cards::card`).
                if other != name {
                    let entry = redis_store::entry_key(prefix, other, "ab12");
                    assert!(!glob(&pattern, &entry), "{pattern} {entry}");
                }
            }
        }
    }
}

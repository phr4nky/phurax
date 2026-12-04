//! In-memory caching behind `#[cached]`.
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
//! - Only successful results are cached; errors are returned and the next
//!   call tries again.
//! - Concurrent calls with the same key wait for one computation (no
//!   stampede on an expired entry).
//! - Entries expire after `ttl`; at most `max` entries are kept (expired and
//!   then the oldest entries make room).
//! - [`invalidate`] / [`invalidate_all`] empty caches, e.g. after a write.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use phurax_core::Result;
use serde::Serialize;
use tokio::sync::OnceCell;

trait Clear: Send + Sync {
    fn clear(&self);
    fn stats(&self) -> CacheStats;
}

static REGISTRY: Mutex<Vec<&'static dyn Clear>> = Mutex::new(Vec::new());

fn registry() -> std::sync::MutexGuard<'static, Vec<&'static dyn Clear>> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

/// Numbers of one cache.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CacheStats {
    /// `module::method` or the `name = "…"` of the attribute.
    pub name: &'static str,
    /// Entries currently held (some may be expired).
    pub entries: usize,
    /// Calls answered from the cache.
    pub hits: u64,
    /// Calls that computed the value.
    pub misses: u64,
}

/// Empties the cache with this name; `false` if there is none (yet).
pub fn invalidate(name: &str) -> bool {
    let caches = registry();
    let mut found = false;
    for c in caches.iter().filter(|c| c.stats().name == name) {
        c.clear();
        found = true;
    }
    found
}

/// Empties every cache.
pub fn invalidate_all() {
    for c in registry().iter() {
        c.clear();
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
            ttl,
            max,
            map: Mutex::new(None),
            registered: Once::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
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
    fn clear(&self) {
        *self.map() = None;
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            name: self.name,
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
        assert!(invalidate("test::a"));
        assert_eq!(get(1).await.unwrap(), "v1");
        assert_eq!(CALLS.load(Ordering::SeqCst), 5);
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
}

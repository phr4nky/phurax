//! Token budgets per tenant and UTC day.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use phurax_core::{BoxFuture, Result};

/// Where token counts are kept: in memory (per instance) or in Redis
/// (shared by all instances, feature `redis`).
pub trait BudgetStore: Send + Sync {
    /// Tokens used by `key` on `day` (days since 1970-01-01, UTC).
    fn used<'a>(&'a self, key: &'a str, day: u64) -> BoxFuture<'a, Result<u64>>;
    /// Adds `tokens` and returns the new total, in one atomic step: a call
    /// reserves its estimate this way before it is sent.
    fn add<'a>(&'a self, key: &'a str, day: u64, tokens: u64) -> BoxFuture<'a, Result<u64>>;
    /// Takes back `tokens` of a reservation the call did not use (never
    /// below zero). The default keeps them counted, which errs on the side
    /// of the budget: implement it in stores of your own.
    fn release<'a>(&'a self, key: &'a str, day: u64, tokens: u64) -> BoxFuture<'a, Result<()>> {
        let _ = (key, day, tokens);
        Box::pin(async { Ok(()) })
    }
}

/// The budget key of a tenant: `t<len>:<tenant>`, and `n:` for requests
/// without one. With the length in front, no tenant id can be read as
/// another tenant's key, a key of a use ([`purpose_key`]) or the key of
/// requests without a tenant (not even the id `-`).
pub(crate) fn tenant_key(tenant: Option<&str>) -> String {
    match tenant {
        Some(tenant) => format!("t{}:{tenant}", tenant.len()),
        None => "n:".to_string(),
    }
}

/// The budget key of a tenant for one declared use:
/// `p<len>:<tenant><purpose>`, and `q:<purpose>` without a tenant.
pub(crate) fn purpose_key(tenant: Option<&str>, purpose: &str) -> String {
    match tenant {
        Some(tenant) => format!("p{}:{tenant}{purpose}", tenant.len()),
        None => format!("q:{purpose}"),
    }
}

/// The current UTC day.
pub(crate) fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

/// Counts per instance; old days are dropped.
#[derive(Default)]
pub struct MemoryBudgetStore {
    counts: Mutex<HashMap<(String, u64), u64>>,
}

impl BudgetStore for MemoryBudgetStore {
    fn used<'a>(&'a self, key: &'a str, day: u64) -> BoxFuture<'a, Result<u64>> {
        let n = self
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(key.to_string(), day))
            .copied()
            .unwrap_or(0);
        Box::pin(async move { Ok(n) })
    }

    fn add<'a>(&'a self, key: &'a str, day: u64, tokens: u64) -> BoxFuture<'a, Result<u64>> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.retain(|(_, d), _| *d + 1 >= day);
        let n = counts.entry((key.to_string(), day)).or_default();
        *n = n.saturating_add(tokens);
        let n = *n;
        Box::pin(async move { Ok(n) })
    }

    fn release<'a>(&'a self, key: &'a str, day: u64, tokens: u64) -> BoxFuture<'a, Result<()>> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.get_mut(&(key.to_string(), day)) {
            *n = n.saturating_sub(tokens);
        }
        Box::pin(async { Ok(()) })
    }
}

#[cfg(feature = "redis")]
pub(crate) mod redis_store {
    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, AsyncCommands, aio::ConnectionManager};
    use sha2::{Digest, Sha256};

    use super::BudgetStore;

    /// Counts in Redis, shared by all instances; a key lives two days.
    pub(crate) struct RedisBudgetStore {
        pub(crate) connection: ConnectionManager,
        pub(crate) namespace: String,
    }

    /// `phurax:<app namespace>:llm:budget:<sha256(key)>:<day>`: no tenant
    /// ids in Redis, and applications sharing it never count together.
    pub(crate) fn key(namespace: &str, tenant: &str, day: u64) -> String {
        let hash = Sha256::digest(tenant.as_bytes());
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        format!("phurax:{namespace}:llm:budget:{hex}:{day}")
    }

    impl RedisBudgetStore {
        fn key(&self, tenant: &str, day: u64) -> String {
            key(&self.namespace, tenant, day)
        }
    }

    impl BudgetStore for RedisBudgetStore {
        fn used<'a>(&'a self, tenant: &'a str, day: u64) -> BoxFuture<'a, Result<u64>> {
            Box::pin(async move {
                let mut c = self.connection.clone();
                let n: Option<u64> = c
                    .get(self.key(tenant, day))
                    .await
                    .map_err(Error::internal)?;
                Ok(n.unwrap_or(0))
            })
        }

        fn add<'a>(&'a self, tenant: &'a str, day: u64, tokens: u64) -> BoxFuture<'a, Result<u64>> {
            Box::pin(async move {
                let mut c = self.connection.clone();
                let k = self.key(tenant, day);
                let (n,): (u64,) = redis::pipe()
                    .atomic()
                    .incr(&k, tokens)
                    .expire(&k, 2 * 86_400)
                    .ignore()
                    .query_async(&mut c)
                    .await
                    .map_err(Error::internal)?;
                Ok(n)
            })
        }

        fn release<'a>(
            &'a self,
            tenant: &'a str,
            day: u64,
            tokens: u64,
        ) -> BoxFuture<'a, Result<()>> {
            // Never below zero, and never a key without its expiry.
            const RELEASE: &str = "if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end \
                local n = redis.call('DECRBY', KEYS[1], ARGV[1]) \
                if n < 0 then redis.call('SET', KEYS[1], 0, 'KEEPTTL') end \
                return 0";
            Box::pin(async move {
                let mut c = self.connection.clone();
                let _: i64 = redis::Script::new(RELEASE)
                    .key(self.key(tenant, day))
                    .arg(tokens)
                    .invoke_async(&mut c)
                    .await
                    .map_err(Error::internal)?;
                Ok(())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counts_per_key_and_day() {
        let s = MemoryBudgetStore::default();
        assert_eq!(s.add("acme", 10, 5).await.unwrap(), 5);
        assert_eq!(s.add("acme", 10, 7).await.unwrap(), 12);
        assert_eq!(s.used("globex", 10).await.unwrap(), 0);
        // A new day starts at zero; days before yesterday are dropped.
        assert_eq!(s.add("acme", 12, 1).await.unwrap(), 1);
        assert_eq!(s.used("acme", 10).await.unwrap(), 0);
        // A reservation given back, never below zero.
        s.release("acme", 12, 5).await.unwrap();
        assert_eq!(s.used("acme", 12).await.unwrap(), 0);
        assert_eq!(s.add("acme", 12, 9).await.unwrap(), 9);
        s.release("acme", 12, 4).await.unwrap();
        assert_eq!(s.used("acme", 12).await.unwrap(), 5);
    }

    /// R2-K16: keys of tenants and of their uses never collide, whatever
    /// characters a tenant id holds.
    #[test]
    fn budget_keys_are_unambiguous() {
        let keys = [
            tenant_key(Some("acme")),
            tenant_key(Some("acme\u{1f}support")),
            purpose_key(Some("acme"), "support"),
            purpose_key(Some("acme\u{1f}"), "support"),
            purpose_key(Some("acme\u{1f}sup"), "port"),
            tenant_key(Some("p4:acmesupport")),
            tenant_key(Some("-")),
            purpose_key(Some("-"), "x"),
            // Requests without a tenant: never the tenant `-` (R2-K16,
            // fourth audit), nor any other.
            tenant_key(None),
            purpose_key(None, "x"),
            tenant_key(Some("n:")),
            tenant_key(Some("")),
            purpose_key(Some(""), "x"),
            purpose_key(None, "-x"),
        ];
        let unique: std::collections::BTreeSet<_> = keys.iter().collect();
        assert_eq!(unique.len(), keys.len(), "{keys:?}");
    }

    /// K19: budget keys in Redis are bound to the application's namespace.
    #[cfg(feature = "redis")]
    #[test]
    fn redis_budget_keys_are_bound_to_the_namespace() {
        let k = redis_store::key("shop", &tenant_key(Some("acme")), 20_000);
        assert!(k.starts_with("phurax:shop:llm:budget:"), "{k}");
        assert!(!k.contains("acme"));
        assert_ne!(
            k,
            redis_store::key("admin", &tenant_key(Some("acme")), 20_000)
        );
    }
}

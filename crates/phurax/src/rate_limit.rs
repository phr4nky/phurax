//! Rate limits per principal and per tenant.
//!
//! ```toml
//! [http.rate_limit]
//! requests_per_minute = 600   # per client IP (before authentication)
//! per_principal = 300         # per authenticated subject, per minute
//! per_tenant = 3000           # per tenant, all its users together
//! store = "redis"             # "memory" (per instance, default) or "redis" (shared)
//! ```
//!
//! The limits run after authentication, so they count verified identities,
//! not addresses: one user cannot exhaust a shared NAT's budget, and many
//! addresses do not multiply a user's. Anonymous requests are left to the
//! per-IP limit. Both counters advance on every request, and the first one
//! exceeded answers `429` with `Retry-After`. With `store = "redis"` all
//! instances share the counters (keys hold SHA-256 hashes of the ids, never
//! the ids); while Redis is unreachable each instance counts on its own
//! instead of letting everything through.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Container, Error, Extension, Principal, Result};

const WINDOW_SECS: u64 = 60;

/// Counts requests per key and fixed one-minute window.
pub trait RateStore: Send + Sync + 'static {
    /// Adds one request for `key` in `window` and returns the new count.
    fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>>;
}

/// Counters in this process (bounded: old windows are dropped).
#[derive(Default)]
pub struct MemoryRateStore {
    counts: Mutex<HashMap<String, (u64, u64)>>,
}

impl MemoryRateStore {
    fn hit_now(&self, key: &str, window: u64) -> u64 {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if counts.len() > 100_000 {
            counts.retain(|_, (w, _)| *w >= window);
        }
        let entry = counts.entry(key.to_string()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 += 1;
        entry.1
    }
}

impl RateStore for MemoryRateStore {
    fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_now(key, window)) })
    }
}

/// The configured limits and where they are counted.
#[derive(Clone)]
pub struct RateLimits {
    per_principal: u64,
    per_tenant: u64,
    store: Arc<dyn RateStore>,
    fallback: Arc<MemoryRateStore>,
    last_warning: Arc<Mutex<Option<std::time::Instant>>>,
}

impl RateLimits {
    /// Limits per minute (`0` = off) counted in `store`.
    pub fn new(per_principal: u64, per_tenant: u64, store: Arc<dyn RateStore>) -> Self {
        Self {
            per_principal,
            per_tenant,
            store,
            fallback: Arc::new(MemoryRateStore::default()),
            last_warning: Arc::new(Mutex::new(None)),
        }
    }

    fn enabled(&self) -> bool {
        self.per_principal > 0 || self.per_tenant > 0
    }

    async fn hit(&self, key: &str, window: u64) -> u64 {
        match self.store.hit(key, window).await {
            Ok(n) => n,
            Err(e) => {
                let mut last = self.last_warning.lock().unwrap_or_else(|p| p.into_inner());
                if last.is_none_or(|t| t.elapsed().as_secs() >= 30) {
                    *last = Some(std::time::Instant::now());
                    tracing::warn!(error = %e, "rate limit store unavailable: counting per instance");
                }
                drop(last);
                self.fallback.hit_now(key, window)
            }
        }
    }

    /// `Some(scope)` if the principal is over one of its limits.
    async fn exceeded(&self, principal: &Principal, window: u64) -> Option<&'static str> {
        let mut over = None;
        if self.per_principal > 0 {
            let n = self
                .hit(&format!("principal:{}", principal.subject), window)
                .await;
            if n > self.per_principal {
                over = Some("principal");
            }
        }
        if self.per_tenant > 0
            && let Some(tenant) = principal.tenant.as_deref().filter(|t| !t.is_empty())
        {
            let n = self.hit(&format!("tenant:{tenant}"), window).await;
            if n > self.per_tenant && over.is_none() {
                over = Some("tenant");
            }
        }
        over
    }
}

async fn limit(limits: RateLimits, req: Request, next: Next) -> Response {
    if req.uri().path().starts_with("/q/health") {
        return next.run(req).await;
    }
    let Some(principal) = req.extensions().get::<Principal>().cloned() else {
        return next.run(req).await;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let window = now / WINDOW_SECS;
    let Some(scope) = limits.exceeded(&principal, window).await else {
        return next.run(req).await;
    };
    let retry_after = ((window + 1) * WINDOW_SECS).saturating_sub(now).max(1);
    tracing::warn!(target: "phurax::audit", scope, subject = %principal.subject, tenant = principal.tenant.as_deref().unwrap_or(""), path = %req.uri().path(), "rate limit exceeded");
    metrics::counter!("http_server_rate_limited_total", "scope" => scope).increment(1);
    let mut res = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        Some(format!(
            "too many requests for this {scope}: try again later"
        )),
    )
    .into_response();
    if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, v);
    }
    res
}

/// Registers [`RateLimits`] and applies them after authentication.
#[derive(Default)]
pub(crate) struct RateLimitExtension;

#[async_trait]
impl Extension for RateLimitExtension {
    fn name(&self) -> &'static str {
        "rate-limit"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let per_principal: u64 = config.get_or("http.rate_limit.per_principal", 0u64)?;
        let per_tenant: u64 = config.get_or("http.rate_limit.per_tenant", 0u64)?;
        let store: String = config.get_or("http.rate_limit.store", "memory".to_string())?;
        let store: Arc<dyn RateStore> = match store.as_str() {
            "memory" => Arc::new(MemoryRateStore::default()),
            "redis" => redis_store(container)?,
            other => {
                return Err(Error::config(format!(
                    "http.rate_limit.store: `{other}` is unknown (use \"memory\" or \"redis\")"
                )));
            }
        };
        container.insert(RateLimits::new(per_principal, per_tenant, store));
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let limits = container
            .try_get::<RateLimits>()
            .ok_or_else(|| Error::Injection("rate limits missing".into()))?;
        if !limits.enabled() {
            return Ok(router);
        }
        let limits = (*limits).clone();
        Ok(router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| limit(limits.clone(), req, next),
        )))
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn RateStore>> {
    Err(Error::config(
        "http.rate_limit.store = \"redis\" needs the `redis` feature of phurax (`cargo phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container) -> Result<Arc<dyn RateStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config("http.rate_limit.store = \"redis\" needs the redis extension (`[redis] url`)")
    })?;
    Ok(Arc::new(redis_store::RedisRateStore(redis.connection())))
}

#[cfg(feature = "redis")]
mod redis_store {
    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use sha2::{Digest, Sha256};

    use super::{RateStore, WINDOW_SECS};

    /// Counters in Redis, shared by all instances.
    pub(super) struct RedisRateStore(pub(super) ConnectionManager);

    /// `phurax:rl:<sha256(key)>:<window>`: no subject or tenant ids in Redis.
    pub(super) fn redis_key(key: &str, window: u64) -> String {
        let hash = Sha256::digest(key.as_bytes());
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        format!("phurax:rl:{hex}:{window}")
    }

    impl RateStore for RedisRateStore {
        fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>> {
            Box::pin(async move {
                let mut c = self.0.clone();
                let k = redis_key(key, window);
                // INCR and EXPIRE in one transaction: a counter never stays
                // without expiry.
                let (n,): (u64,) = redis::pipe()
                    .atomic()
                    .incr(&k, 1u64)
                    .expire(&k, (WINDOW_SECS * 2) as i64)
                    .ignore()
                    .query_async(&mut c)
                    .await
                    .map_err(Error::internal)?;
                Ok(n)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Broken;
    impl RateStore for Broken {
        fn hit<'a>(&'a self, _: &'a str, _: u64) -> BoxFuture<'a, Result<u64>> {
            Box::pin(async { Err(Error::unavailable("down")) })
        }
    }

    fn principal(sub: &str, tenant: Option<&str>) -> Principal {
        let mut p = Principal::new(sub, Vec::<String>::new());
        p.tenant = tenant.map(String::from);
        p
    }

    #[tokio::test]
    async fn principals_and_tenants_are_counted_separately() {
        let limits = RateLimits::new(2, 3, Arc::new(MemoryRateStore::default()));
        let alice = principal("alice", Some("acme"));
        let bob = principal("bob", Some("acme"));
        assert_eq!(limits.exceeded(&alice, 1).await, None);
        assert_eq!(limits.exceeded(&alice, 1).await, None);
        assert_eq!(limits.exceeded(&alice, 1).await, Some("principal"));
        // Bob is within his own limit, but acme's budget (3) is used up.
        assert_eq!(limits.exceeded(&bob, 1).await, Some("tenant"));
        // A new window starts from zero.
        assert_eq!(limits.exceeded(&alice, 2).await, None);
        // Without a tenant only the principal limit applies.
        let solo = principal("carol", None);
        for _ in 0..2 {
            assert_eq!(limits.exceeded(&solo, 1).await, None);
        }
    }

    #[tokio::test]
    async fn an_unreachable_store_still_limits() {
        let limits = RateLimits::new(1, 0, Arc::new(Broken));
        let alice = principal("alice", None);
        assert_eq!(limits.exceeded(&alice, 1).await, None);
        assert_eq!(limits.exceeded(&alice, 1).await, Some("principal"));
    }

    #[cfg(feature = "redis")]
    #[test]
    fn redis_keys_hide_ids() {
        let k = redis_store::redis_key("principal:alice@example.com", 7);
        assert!(k.starts_with("phurax:rl:") && k.ends_with(":7"));
        assert!(!k.contains("alice"));
    }
}

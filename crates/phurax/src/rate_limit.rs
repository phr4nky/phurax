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
//!
//! Single endpoints get their own, tighter limit with `#[rate_limit]`:
//!
//! ```ignore
//! #[post("/login")]
//! #[permit_all]
//! #[rate_limit(per_minute = 5)]
//! async fn login(&self, …) -> Result<…> { … }
//! ```
//!
//! It is counted per endpoint and per principal, for anonymous requests per
//! client address (`X-Forwarded-For` only behind `trusted_proxies`), in the
//! same store, on top of the global limits. `per_second`, `per_minute` and
//! `per_hour` are available. IPv6 clients are counted per network
//! (`ipv6_prefix`, default `/64`: one subscriber or cloud host gets a whole
//! /64), IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) as the IPv4 address.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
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

/// Default network size of an IPv6 client.
const IPV6_PREFIX: u8 = 64;

/// The counter key of a client address: IPv4 (also IPv4-mapped IPv6) as
/// is, IPv6 as its `/prefix` network, so the addresses of one network
/// share one budget.
fn address_key(ip: IpAddr, ipv6_prefix: u8) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => format!("ip:{v4}"),
        IpAddr::V6(v6) => {
            let bits = u32::from(ipv6_prefix.min(128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            format!("ip:{net}/{bits}")
        }
    }
}

/// Counts requests per key and fixed window.
pub trait RateStore: Send + Sync + 'static {
    /// Adds one request for `key` in the one-minute `window` and returns the
    /// new count.
    fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>>;

    /// Adds one request for `key` in `window` (`unix seconds / period_secs`)
    /// and returns the new count. A counter must live at least
    /// `period_secs`. The default implementation calls [`hit`](Self::hit),
    /// which suits periods up to a minute.
    fn hit_period<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        let _ = period_secs;
        self.hit(key, window)
    }
}

/// Counters in this process (bounded: expired windows are dropped).
#[derive(Default)]
pub struct MemoryRateStore {
    counts: Mutex<HashMap<String, (u64, u64, u64)>>,
}

impl MemoryRateStore {
    fn hit_now(&self, key: &str, window: u64, period: u64) -> u64 {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if counts.len() > 100_000 {
            let now = unix_now();
            counts.retain(|_, (w, _, p)| *w >= now / (*p).max(1));
        }
        let entry = counts
            .entry(format!("{period}:{key}"))
            .or_insert((window, 0, period));
        if entry.0 != window {
            *entry = (window, 0, period);
        }
        entry.1 += 1;
        entry.1
    }
}

impl RateStore for MemoryRateStore {
    fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_now(key, window, WINDOW_SECS)) })
    }

    fn hit_period<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_now(key, window, period_secs)) })
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The configured limits and where they are counted.
#[derive(Clone)]
pub struct RateLimits {
    per_principal: u64,
    per_tenant: u64,
    store: Arc<dyn RateStore>,
    fallback: Arc<MemoryRateStore>,
    last_warning: Arc<Mutex<Option<std::time::Instant>>>,
    ipv6_prefix: u8,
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
            ipv6_prefix: IPV6_PREFIX,
        }
    }

    /// Counts anonymous IPv6 clients per `/bits` network (1 to 128,
    /// default 64).
    pub fn ipv6_prefix(mut self, bits: u8) -> Self {
        self.ipv6_prefix = bits.clamp(1, 128);
        self
    }

    fn enabled(&self) -> bool {
        self.per_principal > 0 || self.per_tenant > 0
    }

    async fn hit(&self, key: &str, window: u64) -> u64 {
        self.hit_period(key, window, WINDOW_SECS).await
    }

    async fn hit_period(&self, key: &str, window: u64, period: u64) -> u64 {
        match self.store.hit_period(key, window, period).await {
            Ok(n) => n,
            Err(e) => {
                let mut last = self.last_warning.lock().unwrap_or_else(|p| p.into_inner());
                if last.is_none_or(|t| t.elapsed().as_secs() >= 30) {
                    *last = Some(std::time::Instant::now());
                    tracing::warn!(error = %e, "rate limit store unavailable: counting per instance");
                }
                drop(last);
                self.fallback.hit_now(key, window, period)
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
    let now = unix_now();
    let window = now / WINDOW_SECS;
    let Some(scope) = limits.exceeded(&principal, window).await else {
        return next.run(req).await;
    };
    let retry_after = ((window + 1) * WINDOW_SECS).saturating_sub(now).max(1);
    tracing::warn!(target: "phurax::audit", action = "rate_limit", scope, subject = %principal.subject, tenant = principal.tenant.as_deref().unwrap_or(""), path = %req.uri().path(), "rate limit exceeded");
    too_many(scope, retry_after)
}

fn too_many(scope: &'static str, retry_after: u64) -> Response {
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

/// Counters for applications built without the rate-limit extension.
fn fallback_limits() -> RateLimits {
    static LIMITS: std::sync::OnceLock<RateLimits> = std::sync::OnceLock::new();
    LIMITS
        .get_or_init(|| RateLimits::new(0, 0, Arc::new(MemoryRateStore::default())))
        .clone()
}

/// The `#[rate_limit]` of one endpoint (generated code).
#[doc(hidden)]
pub async fn __endpoint(
    action: &'static str,
    limit: phurax_web::EndpointLimit,
    req: Request,
    next: Next,
) -> Response {
    let limits = req
        .extensions()
        .get::<RateLimits>()
        .cloned()
        .unwrap_or_else(fallback_limits);
    let who = match (
        req.extensions().get::<Principal>(),
        req.extensions().get::<phurax_web::hardening::ClientIp>(),
    ) {
        (Some(p), _) => format!("principal:{}", p.subject),
        (None, Some(ip)) => address_key(ip.0, limits.ipv6_prefix),
        // No address known (e.g. in-process tests): one shared counter.
        (None, None) => "anonymous".to_string(),
    };
    let period = limit.period_secs.max(1);
    let now = unix_now();
    let window = now / period;
    let n = limits
        .hit_period(&format!("endpoint:{action}:{who}"), window, period)
        .await;
    if n <= limit.max {
        return next.run(req).await;
    }
    let retry_after = ((window + 1) * period).saturating_sub(now).max(1);
    let subject = req
        .extensions()
        .get::<Principal>()
        .map(|p| p.subject.as_str())
        .unwrap_or("");
    tracing::warn!(target: "phurax::audit", action = "rate_limit", scope = "endpoint", endpoint = action, subject, limit = %limit, path = %req.uri().path(), "rate limit exceeded");
    too_many("endpoint", retry_after)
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
        let ipv6_prefix: u8 = config.get_or("http.rate_limit.ipv6_prefix", IPV6_PREFIX)?;
        if !(1..=128).contains(&ipv6_prefix) {
            return Err(Error::config(format!(
                "http.rate_limit.ipv6_prefix: `{ipv6_prefix}` is not a prefix length (use 1 to 128; default 64)"
            )));
        }
        let store: Arc<dyn RateStore> = match store.as_str() {
            "memory" => Arc::new(MemoryRateStore::default()),
            "redis" => redis_store(container)?,
            other => {
                return Err(Error::config(format!(
                    "http.rate_limit.store: `{other}` is unknown (use \"memory\" or \"redis\")"
                )));
            }
        };
        container
            .insert(RateLimits::new(per_principal, per_tenant, store).ipv6_prefix(ipv6_prefix));
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let limits = container
            .try_get::<RateLimits>()
            .ok_or_else(|| Error::Injection("rate limits missing".into()))?;
        let limits = (*limits).clone();
        // `#[rate_limit]` endpoints count in the same store.
        let with_store = |router: Router| router.layer(axum::Extension(limits.clone()));
        if !limits.enabled() {
            return Ok(with_store(router));
        }
        let global = limits.clone();
        Ok(with_store(router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| limit(global.clone(), req, next),
        ))))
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
    Ok(Arc::new(redis_store::RedisRateStore {
        conn: redis.connection(),
        namespace: crate::namespace::app_namespace(container.config())?,
    }))
}

#[cfg(feature = "redis")]
mod redis_store {
    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use sha2::{Digest, Sha256};

    use super::{RateStore, WINDOW_SECS};

    /// Counters in Redis, shared by all instances of this application
    /// (another application on the same Redis counts in its own namespace).
    pub(super) struct RedisRateStore {
        pub(super) conn: ConnectionManager,
        pub(super) namespace: String,
    }

    /// `phurax:<namespace>:rl:<sha256(key)>:<window>`: no subject or tenant
    /// ids in Redis.
    pub(super) fn redis_key(namespace: &str, key: &str, window: u64) -> String {
        let hash = Sha256::digest(key.as_bytes());
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        format!("phurax:{namespace}:rl:{hex}:{window}")
    }

    impl RateStore for RedisRateStore {
        fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>> {
            self.hit_period(key, window, WINDOW_SECS)
        }

        fn hit_period<'a>(
            &'a self,
            key: &'a str,
            window: u64,
            period_secs: u64,
        ) -> BoxFuture<'a, Result<u64>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = if period_secs == WINDOW_SECS {
                    redis_key(&self.namespace, key, window)
                } else {
                    redis_key(&self.namespace, &format!("{period_secs}:{key}"), window)
                };
                // INCR and EXPIRE in one transaction: a counter never stays
                // without expiry.
                let (n,): (u64,) = redis::pipe()
                    .atomic()
                    .incr(&k, 1u64)
                    .expire(&k, (period_secs.max(1) * 2) as i64)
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
        let k = redis_store::redis_key("shop", "principal:alice@example.com", 7);
        assert!(k.starts_with("phurax:shop:rl:") && k.ends_with(":7"));
        assert!(!k.contains("alice"));
        // Another application on the same Redis counts on its own.
        assert_ne!(
            k,
            redis_store::redis_key("admin", "principal:alice@example.com", 7)
        );
    }

    #[test]
    fn ipv6_clients_are_counted_per_network() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Two addresses of one /64 share a counter; another /64 does not.
        let a = address_key(ip("2001:db8:1:2:aaaa::1"), 64);
        assert_eq!(a, address_key(ip("2001:db8:1:2:ffff:1:2:3"), 64));
        assert_eq!(a, "ip:2001:db8:1:2::/64");
        assert_ne!(a, address_key(ip("2001:db8:1:3::1"), 64));
        // A configured /56 groups more.
        assert_eq!(
            address_key(ip("2001:db8:1:2::1"), 56),
            address_key(ip("2001:db8:1:ff::1"), 56)
        );
        assert_eq!(address_key(ip("2001:db8::1"), 128), "ip:2001:db8::1/128");
        // IPv4-mapped IPv6 is the IPv4 address (one counter, not a /64 of
        // all mapped addresses).
        assert_eq!(address_key(ip("::ffff:192.0.2.1"), 64), "ip:192.0.2.1");
        assert_eq!(address_key(ip("192.0.2.1"), 64), "ip:192.0.2.1");
        assert_ne!(
            address_key(ip("::ffff:192.0.2.1"), 64),
            address_key(ip("::ffff:192.0.2.2"), 64)
        );
    }
}

//! Rate limits per principal and per tenant.
//!
//! ```toml
//! [http.rate_limit]
//! requests_per_minute = 600   # per client IP (before authentication)
//! per_principal = 300         # per authenticated subject, per minute
//! per_tenant = 3000           # per tenant, all its users together
//! store = "redis"             # "memory" (per instance, default) or "redis" (shared)
//! max_entries = 100000        # memory store: most counters (see `MemoryRateStore`)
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

use std::collections::{HashMap, VecDeque};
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

    /// [`hit_period`](Self::hit_period) for a counter whose limit is
    /// `limit`, so a bounded store knows which counters it must not drop
    /// (those at or near their limit). The default ignores the limit.
    fn hit_limited<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
        limit: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        let _ = limit;
        self.hit_period(key, window, period_secs)
    }
}

/// Counters in this process, at most `max_entries` (default
/// [`DEFAULT_MAX_ENTRIES`], `http.rate_limit.max_entries`).
///
/// Ended windows go first. When every counter is in its current window, a
/// new key takes the place of the oldest counter that has used the least
/// of its limit, but only of one that has used less than half of it: a
/// client at or near its limit is never reset by a flood of new keys. When
/// no such counter is left (a flood of keys that each use half their limit
/// or more), new keys are counted together until there is room again: an
/// IPv6 client with its `/48`, an IPv4 client with its `/24`, principals
/// and tenants all together (per endpoint), so the flood limits itself
/// and those networks, not the clients already counted. Every step is
/// amortised O(1): no scan of the counters per request.
pub struct MemoryRateStore {
    counts: Mutex<Counters>,
    max_entries: usize,
}

/// Default of `http.rate_limit.max_entries`: most counters of the memory
/// store.
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Fill tiers of a counter: `hits * 8 / limit`, 8 at or over the limit.
const TIERS: usize = 9;
/// Counters in a tier below this (less than half the limit used) may make
/// room for new keys.
const EVICTABLE: usize = 4;

/// One counter: its window, hits, period and limit (`0`: unknown).
#[derive(Clone, Copy)]
struct Counter {
    window: u64,
    hits: u64,
    limit: u64,
}

/// The tier of `hits` against `limit`; for an unknown limit `log2(hits)`
/// (so 16 hits or more are never evicted).
fn fill_tier(hits: u64, limit: u64) -> usize {
    let t = hits
        .saturating_mul(8)
        .checked_div(limit)
        .unwrap_or_else(|| u64::from(hits.max(1).ilog2()));
    (t as usize).min(TIERS - 1)
}

#[derive(Default)]
struct Counters {
    map: HashMap<String, Counter>,
    /// Per period: the latest window seen, and the counters by when their
    /// window began (oldest first), to drop ended ones.
    order: HashMap<u64, (u64, VecDeque<(String, u64)>)>,
    /// Per fill tier: counters in the order they reached it. Entries of
    /// replaced windows or of counters that moved up are skipped when they
    /// come up, and swept out once the queues outgrow the map.
    tiers: [VecDeque<(String, u64)>; TIERS],
    /// Counters of keys counted together (see [`aggregate_key`]).
    aggregates: HashMap<String, Counter>,
    /// When ended aggregates were last dropped.
    aggregates_purged: Option<std::time::Instant>,
    /// When aggregation was last logged.
    warned: Option<std::time::Instant>,
}

/// Most aggregate counters; past that, new ones count per endpoint and
/// period.
const MAX_AGGREGATES: usize = 4096;

/// The key `key` is counted under when there is no room for it: the client
/// address part by network (IPv6 `/48`, IPv4 `/24`), principals and
/// tenants all together, keeping the endpoint part.
fn aggregate_key(key: &str) -> String {
    let at = |marker: &str| {
        if key.starts_with(marker) {
            Some(0)
        } else {
            key.find(&format!(":{marker}")).map(|i| i + 1)
        }
    };
    if let Some(i) = key.rfind(":ip:").map(|i| i + 1).or_else(|| at("ip:")) {
        let (prefix, addr) = key.split_at(i);
        let addr = &addr[3..];
        let addr = addr.split_once('/').map_or(addr, |(a, _)| a);
        return match addr.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => {
                let net = Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80));
                format!("{prefix}ip:{net}/48*")
            }
            Ok(IpAddr::V4(v4)) => {
                let net = std::net::Ipv4Addr::from(u32::from(v4) & 0xffff_ff00);
                format!("{prefix}ip:{net}/24*")
            }
            Err(_) => format!("{prefix}ip:*"),
        };
    }
    for marker in ["principal:", "tenant:"] {
        if let Some(i) = at(marker) {
            return format!("{}{marker}*", &key[..i]);
        }
    }
    "*".to_string()
}

impl Counters {
    /// Whether `(key, window)` is the current counter of `key` in tier `t`.
    fn current(&self, key: &str, window: u64, t: usize) -> bool {
        self.map
            .get(key)
            .is_some_and(|c| c.window == window && fill_tier(c.hits, c.limit) == t)
    }

    /// Drops counters of ended windows of `period` (before `latest`).
    fn expire(&mut self, period: u64, latest: u64) {
        let Some((seen, queue)) = self.order.get_mut(&period) else {
            return;
        };
        *seen = (*seen).max(latest);
        let latest = *seen;
        while let Some((key, window)) = queue.front() {
            if *window >= latest {
                break;
            }
            if self.map.get(key).is_some_and(|c| c.window == *window) {
                self.map.remove(key);
            }
            queue.pop_front();
        }
    }

    /// Drops the ended counters of every period (by the clock too).
    fn expire_all(&mut self, now: u64) {
        let periods: Vec<u64> = self.order.keys().copied().collect();
        for period in periods {
            self.expire(period, now / period.max(1));
        }
    }

    /// Drops the oldest counter of the lowest tier below [`EVICTABLE`]:
    /// `false` when there is none. Each stale entry is popped once.
    fn evict_lightest(&mut self) -> bool {
        for t in 0..EVICTABLE {
            while let Some((key, window)) = self.tiers[t].pop_front() {
                if self.current(&key, window, t) {
                    self.map.remove(&key);
                    return true;
                }
            }
        }
        false
    }

    /// Removes stale queue entries once the queues outnumber the map:
    /// O(n) after at least n pushes.
    fn sweep(&mut self, max: usize) {
        let queued = self.order.values().map(|(_, q)| q.len()).sum::<usize>()
            + self.tiers.iter().map(VecDeque::len).sum::<usize>();
        if queued <= 4 * max.max(self.map.len()) + 64 {
            return;
        }
        let map = &self.map;
        for (_, queue) in self.order.values_mut() {
            queue.retain(|(key, window)| map.get(key).is_some_and(|c| c.window == *window));
        }
        self.order.retain(|_, (_, q)| !q.is_empty());
        for (t, queue) in self.tiers.iter_mut().enumerate() {
            queue.retain(|(key, window)| {
                map.get(key)
                    .is_some_and(|c| c.window == *window && fill_tier(c.hits, c.limit) == t)
            });
        }
    }

    /// Counts a hit of `key` (`<period>:<key>`) together with others of its
    /// network or kind: there was no room for a counter of its own.
    fn aggregate(&mut self, period: u64, key: &str, window: u64, limit: u64, wall: u64) -> u64 {
        let now = std::time::Instant::now();
        let mut name = format!("{period}:{}", aggregate_key(key));
        if !self.aggregates.contains_key(&name) && self.aggregates.len() >= MAX_AGGREGATES {
            // Ended aggregates go, at most once a second.
            if self
                .aggregates_purged
                .is_none_or(|t| now.duration_since(t).as_secs() >= 1)
            {
                self.aggregates_purged = Some(now);
                let latest: HashMap<u64, u64> =
                    self.order.iter().map(|(p, (w, _))| (*p, *w)).collect();
                self.aggregates.retain(|name, c| {
                    let p = name
                        .split_once(':')
                        .and_then(|(p, _)| p.parse::<u64>().ok())
                        .unwrap_or(1);
                    let current = latest.get(&p).copied().unwrap_or(0).max(wall / p.max(1));
                    c.window >= current
                });
            }
            if self.aggregates.len() >= MAX_AGGREGATES {
                let endpoint = key.rsplit_once(':').map_or("", |(e, _)| e);
                name = format!("{period}:{endpoint}:*");
            }
        }
        metrics::counter!("http_server_rate_limit_aggregated_total").increment(1);
        if self
            .warned
            .is_none_or(|t| now.duration_since(t).as_secs() >= 60)
        {
            self.warned = Some(now);
            tracing::warn!(
                counters = self.map.len(),
                "rate limit: the memory store is full of counters in use; new clients are counted \
                 together per network until there is room (raise http.rate_limit.max_entries, or use \
                 store = \"redis\")"
            );
        }
        let c = self.aggregates.entry(name).or_insert(Counter {
            window,
            hits: 0,
            limit,
        });
        if c.window != window {
            *c = Counter {
                window,
                hits: 0,
                limit,
            };
        }
        c.hits += 1;
        c.hits
    }
}

impl Default for MemoryRateStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ENTRIES)
    }
}

impl MemoryRateStore {
    /// At most `max_entries` counters (at least 1).
    pub fn new(max_entries: usize) -> Self {
        Self {
            counts: Mutex::new(Counters::default()),
            max_entries: max_entries.max(1),
        }
    }

    fn hit_now(&self, key: &str, window: u64, period: u64, limit: u64) -> u64 {
        self.hit_at(key, window, period, limit, unix_now())
    }

    /// [`hit_now`](Self::hit_now) at the wall-clock time `wall` (Unix
    /// seconds), which tells ended windows of other periods.
    fn hit_at(&self, key: &str, window: u64, period: u64, limit: u64, wall: u64) -> u64 {
        let period = period.max(1);
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let full_key = format!("{period}:{key}");
        c.expire(period, window);
        if !c.map.contains_key(&full_key) {
            // Full: ended windows first, then the lightest counters; never
            // one at or near its limit.
            if c.map.len() >= self.max_entries {
                c.expire_all(wall);
            }
            while c.map.len() >= self.max_entries {
                if !c.evict_lightest() {
                    return c.aggregate(period, key, window, limit, wall);
                }
            }
            c.map.insert(
                full_key.clone(),
                Counter {
                    window,
                    hits: 0,
                    limit,
                },
            );
            c.order
                .entry(period)
                .or_insert((window, VecDeque::new()))
                .1
                .push_back((full_key.clone(), window));
        }
        let counters = &mut *c;
        let entry = counters.map.get_mut(&full_key).expect("just inserted");
        if entry.window != window {
            *entry = Counter {
                window,
                hits: 0,
                limit,
            };
            counters
                .order
                .entry(period)
                .or_insert((window, VecDeque::new()))
                .1
                .push_back((full_key.clone(), window));
        }
        let before = (entry.hits > 0).then(|| fill_tier(entry.hits, entry.limit));
        entry.hits += 1;
        entry.limit = limit;
        let (hits, after) = (entry.hits, fill_tier(entry.hits, limit));
        if before != Some(after) {
            counters.tiers[after].push_back((full_key, window));
        }
        counters.sweep(self.max_entries);
        hits
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.counts.lock().unwrap().map.len()
    }
}

impl RateStore for MemoryRateStore {
    fn hit<'a>(&'a self, key: &'a str, window: u64) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_now(key, window, WINDOW_SECS, 0)) })
    }

    fn hit_period<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_now(key, window, period_secs, 0)) })
    }

    fn hit_limited<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
        limit: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_now(key, window, period_secs, limit)) })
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

    /// The memory store's counters when the store is unreachable: at most
    /// `max` (default [`DEFAULT_MAX_ENTRIES`]).
    pub fn fallback_max_entries(mut self, max: usize) -> Self {
        self.fallback = Arc::new(MemoryRateStore::new(max));
        self
    }

    async fn hit(&self, key: &str, window: u64, limit: u64) -> u64 {
        self.hit_period(key, window, WINDOW_SECS, limit).await
    }

    async fn hit_period(&self, key: &str, window: u64, period: u64, limit: u64) -> u64 {
        match self.store.hit_limited(key, window, period, limit).await {
            Ok(n) => n,
            Err(e) => {
                let mut last = self.last_warning.lock().unwrap_or_else(|p| p.into_inner());
                if last.is_none_or(|t| t.elapsed().as_secs() >= 30) {
                    *last = Some(std::time::Instant::now());
                    tracing::warn!(error = %e, "rate limit store unavailable: counting per instance");
                }
                drop(last);
                self.fallback.hit_now(key, window, period, limit)
            }
        }
    }

    /// `Some(scope)` if the principal is over one of its limits.
    async fn exceeded(&self, principal: &Principal, window: u64) -> Option<&'static str> {
        let mut over = None;
        if self.per_principal > 0 {
            let n = self
                .hit(
                    &format!("principal:{}", principal.subject),
                    window,
                    self.per_principal,
                )
                .await;
            if n > self.per_principal {
                over = Some("principal");
            }
        }
        if self.per_tenant > 0
            && let Some(tenant) = principal.tenant.as_deref().filter(|t| !t.is_empty())
        {
            let n = self
                .hit(&format!("tenant:{tenant}"), window, self.per_tenant)
                .await;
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
        .hit_period(
            &format!("endpoint:{action}:{who}"),
            window,
            period,
            limit.max,
        )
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
        let max_entries: usize =
            config.get_or("http.rate_limit.max_entries", DEFAULT_MAX_ENTRIES)?;
        if max_entries == 0 {
            return Err(Error::config(
                "http.rate_limit.max_entries must be at least 1 (default 100000)",
            ));
        }
        let store: Arc<dyn RateStore> = match store.as_str() {
            "memory" => Arc::new(MemoryRateStore::new(max_entries)),
            "redis" => redis_store(container)?,
            other => {
                return Err(Error::config(format!(
                    "http.rate_limit.store: `{other}` is unknown (use \"memory\" or \"redis\")"
                )));
            }
        };
        container.insert(
            RateLimits::new(per_principal, per_tenant, store)
                .ipv6_prefix(ipv6_prefix)
                .fallback_max_entries(max_entries),
        );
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

    fn queued(store: &MemoryRateStore) -> usize {
        let c = store.counts.lock().unwrap();
        c.order.values().map(|(_, q)| q.len()).sum::<usize>()
            + c.tiers.iter().map(VecDeque::len).sum::<usize>()
    }

    #[test]
    fn a_flood_of_new_keys_never_resets_a_limited_client() {
        let store = MemoryRateStore::new(1000);
        let w = 10;
        // The victim's attacker is at its limit (5 a minute).
        for i in 1..=5 {
            assert_eq!(
                store.hit_at("endpoint:login:ip:198.51.100.7", w, 60, 5, 0),
                i
            );
        }
        // 200000 one-request keys (IPv6 /64s), more than the store holds.
        for i in 0..200_000u32 {
            let key = format!(
                "endpoint:login:ip:2001:db8:{:x}:{:x}::/64",
                i >> 16,
                i & 0xffff
            );
            assert_eq!(store.hit_at(&key, w, 60, 5, 0), 1);
        }
        // Bounded, and the limited client keeps its count.
        assert!(store.len() <= 1000);
        assert!(queued(&store) <= 4 * 1000 + 64 + 1000);
        assert_eq!(
            store.hit_at("endpoint:login:ip:198.51.100.7", w, 60, 5, 0),
            6
        );
        // A client that used half its limit is not reset either.
        let half = MemoryRateStore::new(10);
        assert_eq!(half.hit_at("principal:alice", w, 60, 4, 0), 1);
        assert_eq!(half.hit_at("principal:alice", w, 60, 4, 0), 2);
        for i in 0..1000 {
            half.hit_at(&format!("principal:u{i}"), w, 60, 4, 0);
        }
        assert_eq!(half.hit_at("principal:alice", w, 60, 4, 0), 3);
    }

    #[test]
    fn a_flood_of_heavy_keys_is_counted_per_network() {
        let store = MemoryRateStore::new(100);
        let w = 10;
        // 100 /64s of one /48 use half their limit each: no counter may
        // make room for a new key.
        for i in 0..100 {
            let key = format!("endpoint:login:ip:2001:db8:1:{i:x}::/64");
            store.hit_at(&key, w, 60, 4, 0);
            store.hit_at(&key, w, 60, 4, 0);
        }
        // New /64s of that /48 are counted together: over the limit after
        // four requests of all of them.
        let counts: Vec<u64> = (0..6)
            .map(|i| {
                store.hit_at(
                    &format!("endpoint:login:ip:2001:db8:1:{:x}::/64", 1000 + i),
                    w,
                    60,
                    4,
                    0,
                )
            })
            .collect();
        assert_eq!(counts, [1, 2, 3, 4, 5, 6]);
        // Another network and another endpoint count on their own.
        assert_eq!(
            store.hit_at("endpoint:login:ip:2001:db8:2:1::/64", w, 60, 4, 0),
            1
        );
        assert_eq!(
            store.hit_at("endpoint:other:ip:2001:db8:1:ffff::/64", w, 60, 4, 0),
            1
        );
        assert_eq!(store.hit_at("endpoint:login:ip:192.0.2.1", w, 60, 4, 0), 1);
        assert_eq!(store.hit_at("endpoint:login:ip:192.0.2.2", w, 60, 4, 0), 2);
        // Counted clients go on as before.
        assert_eq!(
            store.hit_at("endpoint:login:ip:2001:db8:1:0::/64", w, 60, 4, 0),
            3
        );
        assert_eq!(store.len(), 100);
        // Once their window ends, new keys get counters of their own again.
        assert_eq!(
            store.hit_at("endpoint:login:ip:2001:db8:1:3e8::/64", w + 1, 60, 4, 0),
            1
        );
        assert_eq!(
            store.hit_at("endpoint:login:ip:2001:db8:1:3e8::/64", w + 1, 60, 4, 0),
            2
        );
        assert!(store.len() <= 100);
    }

    #[test]
    fn ended_windows_make_room_first() {
        let store = MemoryRateStore::new(10);
        for i in 0..10 {
            for _ in 0..4 {
                store.hit_at(&format!("principal:u{i}"), 1, 60, 4, 0);
            }
        }
        // Every counter is at its limit, but in an ended window.
        assert_eq!(store.hit_at("principal:new", 2, 60, 4, 0), 1);
        assert_eq!(store.hit_at("principal:new", 2, 60, 4, 0), 2);
        assert_eq!(store.hit_at("principal:u1", 2, 60, 4, 0), 1);
        assert!(store.len() <= 10);
    }

    #[test]
    fn aggregate_keys() {
        assert_eq!(
            aggregate_key("endpoint:a::b:ip:2001:db8:1:2::/64"),
            "endpoint:a::b:ip:2001:db8:1::/48*"
        );
        assert_eq!(
            aggregate_key("endpoint:x:ip:192.0.2.77"),
            "endpoint:x:ip:192.0.2.0/24*"
        );
        assert_eq!(
            aggregate_key("endpoint:x:principal:alice:1"),
            "endpoint:x:principal:*"
        );
        assert_eq!(aggregate_key("principal:alice"), "principal:*");
        assert_eq!(aggregate_key("tenant:acme"), "tenant:*");
        assert_eq!(aggregate_key("endpoint:x:anonymous"), "*");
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

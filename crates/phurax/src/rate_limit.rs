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
//! per-IP limit. The principal's counter advances on every request, the
//! tenant's on every request the principal's limit lets through (one member
//! over its own limit does not spend the others' budget), and the first one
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
//! client address (`X-Forwarded-For` / `Forwarded: for=` only behind
//! `trusted_proxies`), in the
//! same store, on top of the global limits. `per_second`, `per_minute` and
//! `per_hour` are available. IPv6 clients are counted per network
//! (`ipv6_prefix`, default `/64`: one subscriber or cloud host gets a whole
//! /64), IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) as the IPv4 address.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Container, Error, Extension, Principal, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderValue, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};

const WINDOW_SECS: u64 = 60;

/// Default network size of an IPv6 client.
const IPV6_PREFIX: u8 = 64;

/// How many times its `#[rate_limit]` the requests of all principals from
/// one client address (network) may make of an endpoint: each principal
/// has the limit, and own accounts cannot multiply it without end.
const ACCOUNTS_PER_ADDRESS: u64 = 10;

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

/// Bits of an IPv6 client network that owns counters in the memory store
/// (see [`MemoryRateStore`]): one site or customer.
const OWNER_V6_BITS: u8 = 48;
/// Bits of an IPv4 client network that owns counters in the memory store.
const OWNER_V4_BITS: u32 = 24;

/// The owner of an anonymous client's counters in the memory store: its
/// IPv4 `/24`, or its IPv6 `/48` (the configured `ipv6_prefix` when that
/// is shorter).
fn network_owner(ip: IpAddr, ipv6_prefix: u8) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let mask = u32::MAX << (32 - OWNER_V4_BITS);
            format!(
                "net:{}/{OWNER_V4_BITS}",
                Ipv4Addr::from(u32::from(v4) & mask)
            )
        }
        IpAddr::V6(v6) => {
            let bits = u32::from(ipv6_prefix.clamp(1, 128).min(OWNER_V6_BITS));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            format!("net:{}/{bits}", Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// The counter name and owner of a signed link's holder (F-003): the
/// link (signing key and subject) and the client network, never the bare
/// subject. A link is a credential anyone holding it may use, so its
/// holders must not spend the budget of the subject it was made for (who
/// could then be locked out of the whole API by someone holding a link
/// to one file), nor that of other holders of links for that subject.
/// Only the grant the access guard verified selects this namespace: a
/// token's own `"auth": "signed_url"` claim leaves its subject's counter
/// as it is. Parts are quoted so that no subject or key id can name
/// another link's counter.
fn link_key(
    grant: &phurax_core::SignedUrlGrant,
    client: Option<IpAddr>,
    ipv6_prefix: u8,
) -> (String, String) {
    let subject = grant.subject.as_deref().unwrap_or("");
    let at = client.map_or_else(|| "-".to_string(), |ip| address_key(ip, ipv6_prefix));
    let key = format!("signed_url:{at}:{:?}:{subject:?}", grant.key_id);
    let owner = client.map_or_else(|| key.clone(), |ip| network_owner(ip, ipv6_prefix));
    (key, owner)
}

/// One counter with who and what it limits, for a bounded store such as
/// [`MemoryRateStore`].
#[derive(Clone, Copy, Debug)]
pub struct RateKey<'a> {
    /// The counter's name, as in [`RateStore::hit`].
    pub key: &'a str,
    /// The client the counter belongs to: `net:<IPv6 /48 or IPv4 /24>`
    /// (also a signed link's holder), `principal:<subject>`, `tenant:<id>`,
    /// or a signed link's own key when no address is known. A bounded store makes room
    /// by taking counters from the owners that hold the most.
    pub owner: &'a str,
    /// What is limited, from a fixed set: `endpoint:<action>`,
    /// `principal`, `tenant`.
    pub scope: &'a str,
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
    /// `limit`. The default ignores the limit.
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

    /// [`hit_limited`](Self::hit_limited) with the counter's owner and
    /// scope, so a bounded store can share its room fairly between
    /// clients. The default counts `key.key`.
    fn hit_owned<'a>(
        &'a self,
        key: RateKey<'a>,
        window: u64,
        period_secs: u64,
        limit: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        self.hit_limited(key.key, window, period_secs, limit)
    }
}

/// Counters in this process, at most `max_entries` (default
/// [`DEFAULT_MAX_ENTRIES`], `http.rate_limit.max_entries`).
///
/// Every counter has an owner: an anonymous client's IPv6 `/48` or IPv4
/// `/24`, a principal, a tenant. When the store is full, ended windows go
/// first. Then a new key takes the place of a counter of the owner that
/// holds the most counters, if that owner holds at least two more than
/// the new key's owner, so the room is shared fairly between owners: a
/// flood from a few networks takes room only from itself, and filling the
/// store so that an owner holding `c` counters must give way takes
/// `max_entries / (c + 1)` owners (100000 for a new client by default,
/// 1000 for an owner holding 99 counters). The owner gives up its oldest
/// counter that used less than half its limit, else its oldest; that
/// counter's hits stay in the
/// owner's shared counter for that scope (keeping the highest), and its
/// keys count there for the rest of the window, so making room never
/// resets a limit. When no owner holds two more, the new key is counted in
/// its own owner's shared counter of that scope: only clients of the same
/// network (or the same principal or tenant) share a budget. When the new
/// key's owner holds no counter at all to give (the store is full of as
/// many owners as it has counters), one counter is dropped outright: among
/// the oldest few, one that used less than half its limit, else the oldest
/// of them. Its key starts afresh, which gives it less than half its limit
/// again; clients of different networks never share a counter, so filling
/// the store does not lock new clients out. Every step is amortised O(1):
/// no scan of the counters per request.
pub struct MemoryRateStore {
    counts: Mutex<Counters>,
    max_entries: usize,
}

/// Default of `http.rate_limit.max_entries`: most counters of the memory
/// store.
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Most last-resort counters of the memory store. No longer used: a full
/// store drops a counter instead of counting new clients together.
#[deprecated(note = "a full memory store no longer counts new clients together")]
pub const MAX_OVERFLOW: usize = 1024;

/// Live counters a full store looks at, oldest first, for one to drop.
const EVICT_SCAN: usize = 32;

/// Where a counter lives.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Slot {
    /// The counter of one key, per period.
    Key(u64, Box<str>),
    /// The keys of one owner and scope that had no counter of their own,
    /// and the counters the owner gave up, per period.
    Shared(u64, Arc<str>, Arc<str>),
}

impl Slot {
    fn period(&self) -> u64 {
        match self {
            Self::Key(p, _) | Self::Shared(p, _, _) => *p,
        }
    }
}

/// One counter: its window, hits, limit (`0`: unknown), owner and scope.
struct Counter {
    window: u64,
    hits: u64,
    limit: u64,
    owner: Arc<str>,
    scope: Arc<str>,
}

/// Whether `hits` used half of `limit` or more (for an unknown limit: 16
/// hits or more).
fn heavy(hits: u64, limit: u64) -> bool {
    if limit > 0 {
        hits.saturating_mul(2) >= limit
    } else {
        hits >= 16
    }
}

/// The counters of one owner.
#[derive(Default)]
struct Owner {
    held: usize,
    /// Its key counters below half their limit and at half or more, in
    /// the order they got there. Entries of replaced windows or of
    /// counters that moved up are skipped when they come up, and swept out
    /// once the queues outgrow the map.
    queues: [VecDeque<(Slot, u64)>; 2],
}

#[derive(Default)]
struct Counters {
    map: HashMap<Slot, Counter>,
    /// Per period: the latest window seen, and the counters by when their
    /// window began (oldest first), to drop ended ones.
    order: HashMap<u64, (u64, VecDeque<(Slot, u64)>)>,
    owners: HashMap<Arc<str>, Owner>,
    /// Owners by how many counters they hold (index; `0` stays empty), so
    /// the last set holds the owners that hold the most.
    by_held: Vec<HashSet<Arc<str>>>,
    /// Entries in `order` and in the owners' queues.
    queued: usize,
    /// When shared counting was last logged.
    warned: Option<std::time::Instant>,
}

impl Counters {
    fn held(&self, owner: &str) -> usize {
        self.owners.get(owner).map_or(0, |o| o.held)
    }

    /// Moves `owner` from the set of owners holding `from` to `to`.
    fn regroup(&mut self, owner: &Arc<str>, from: usize, to: usize) {
        if let Some(set) = self.by_held.get_mut(from) {
            set.remove(owner);
        }
        if to > 0 {
            if self.by_held.len() <= to {
                self.by_held.resize_with(to + 1, HashSet::new);
            }
            self.by_held[to].insert(owner.clone());
        }
        while self.by_held.last().is_some_and(HashSet::is_empty) {
            self.by_held.pop();
        }
    }

    /// Adds a counter at `slot` (which holds none).
    fn insert(&mut self, slot: Slot, counter: Counter) {
        let (owner, window) = (counter.owner.clone(), counter.window);
        let queue = matches!(slot, Slot::Key(..)).then(|| heavy(counter.hits, counter.limit));
        let o = self.owners.entry(owner.clone()).or_default();
        o.held += 1;
        let held = o.held;
        if let Some(heavy) = queue {
            o.queues[usize::from(heavy)].push_back((slot.clone(), window));
            self.queued += 1;
        }
        self.regroup(&owner, held - 1, held);
        self.order
            .entry(slot.period())
            .or_insert((window, VecDeque::new()))
            .1
            .push_back((slot.clone(), window));
        self.queued += 1;
        self.map.insert(slot, counter);
    }

    /// Removes the counter at `slot`.
    fn remove(&mut self, slot: &Slot) -> Option<Counter> {
        let counter = self.map.remove(slot)?;
        let mut held = 0;
        if let Some(o) = self.owners.get_mut(&counter.owner) {
            o.held = o.held.saturating_sub(1);
            held = o.held;
            if held == 0
                && let Some(o) = self.owners.remove(&counter.owner)
            {
                self.queued -= o.queues.iter().map(VecDeque::len).sum::<usize>();
            }
        }
        self.regroup(&counter.owner, held + 1, held);
        Some(counter)
    }

    /// Drops counters of ended windows of `period` (before `latest`).
    fn expire(&mut self, period: u64, latest: u64) {
        loop {
            let Some((seen, queue)) = self.order.get_mut(&period) else {
                return;
            };
            *seen = (*seen).max(latest);
            let latest = *seen;
            if queue.front().is_none_or(|(_, window)| *window >= latest) {
                return;
            }
            let Some((slot, window)) = queue.pop_front() else {
                return;
            };
            self.queued -= 1;
            if self.map.get(&slot).is_some_and(|c| c.window == window) {
                self.remove(&slot);
            }
        }
    }

    /// Drops the ended counters of every period (by the clock too).
    fn expire_all(&mut self, now: u64) {
        let periods: Vec<u64> = self.order.keys().copied().collect();
        for period in periods {
            self.expire(period, now / period.max(1));
        }
    }

    /// Takes one key counter from `owner`: the oldest below half its limit,
    /// else the oldest. Its hits stay in the owner's shared counter of its
    /// scope. `false` when the owner holds no key counter.
    fn give_up(&mut self, owner: &Arc<str>) -> bool {
        for t in 0..2 {
            while let Some((slot, window)) = self
                .owners
                .get_mut(owner)
                .and_then(|o| o.queues[t].pop_front())
            {
                self.queued -= 1;
                let current = self.map.get(&slot).is_some_and(|c| {
                    c.window == window && usize::from(heavy(c.hits, c.limit)) == t
                });
                if current && let Some(counter) = self.remove(&slot) {
                    self.keep(slot.period(), counter);
                    return true;
                }
            }
        }
        false
    }

    /// Keeps the hits of a removed key counter in its owner's shared
    /// counter of its scope, so its key goes on from there.
    fn keep(&mut self, period: u64, counter: Counter) {
        let slot = Slot::Shared(period, counter.owner.clone(), counter.scope.clone());
        match self.map.get_mut(&slot) {
            Some(s) if s.window == counter.window => s.hits = s.hits.max(counter.hits),
            Some(s) if s.window > counter.window => {}
            Some(_) => {
                self.remove(&slot);
                self.insert(slot, counter);
            }
            None => self.insert(slot, counter),
        }
    }

    /// Makes room for a new counter of `owner`, taking counters only from
    /// an owner that holds at least two more. `false` when there is none.
    fn make_room(&mut self, owner: &str, max: usize, wall: u64) -> bool {
        if self.map.len() >= max {
            self.expire_all(wall);
        }
        while self.map.len() >= max {
            let most = self.by_held.len().saturating_sub(1);
            if most < self.held(owner) + 2 {
                return false;
            }
            let Some(victim) = self.by_held[most].iter().next().cloned() else {
                return false;
            };
            if !self.give_up(&victim) {
                return false;
            }
        }
        true
    }

    /// Counts a hit in `slot`, a shared counter in `window`.
    fn count_shared(&mut self, slot: &Slot, window: u64) -> u64 {
        self.warn_shared();
        match self.map.get_mut(slot) {
            Some(c) if c.window == window => {
                c.hits += 1;
                c.hits
            }
            _ => 1,
        }
    }

    /// Counts a new key of `owner` in its shared counter of `scope`: the
    /// owner holds the most (or close to it) and the store is full.
    fn share(
        &mut self,
        (period, owner, scope): (u64, Arc<str>, Arc<str>),
        window: u64,
        limit: u64,
        max: usize,
    ) -> u64 {
        let slot = Slot::Shared(period, owner.clone(), scope.clone());
        if self.map.get(&slot).is_some_and(|c| c.window != window) {
            self.remove(&slot);
        }
        loop {
            if self.map.contains_key(&slot) {
                return self.count_shared(&slot, window);
            }
            if self.map.len() < max {
                self.insert(
                    slot.clone(),
                    Counter {
                        window,
                        hits: 0,
                        limit,
                        owner: owner.clone(),
                        scope: scope.clone(),
                    },
                );
                return self.count_shared(&slot, window);
            }
            if !self.give_up(&owner) && !self.evict(period) {
                break;
            }
        }
        // The owner holds nothing it could give: as many owners as
        // counters. Never shared with strangers: this request is counted
        // alone (it is not reached while the store holds any counter).
        1
    }

    /// Last resort for a full store whose owners each hold as few counters
    /// as the new key's: drops one counter outright, of `period` if it has
    /// any, else of another. Among the oldest [`EVICT_SCAN`] live counters,
    /// the first below half its limit, else the first key counter, else the
    /// first. Those looked at go to the back of the
    /// queue, so the next search starts further on (all are of the current
    /// window: ended ones were dropped first). `false` when there is none.
    fn evict(&mut self, period: u64) -> bool {
        let mut periods = vec![period];
        periods.extend(self.order.keys().copied().filter(|p| *p != period));
        for p in periods {
            if let Some(slot) = self.victim(p) {
                self.warn_shared();
                self.remove(&slot);
                return true;
            }
        }
        false
    }

    /// The counter [`evict`](Self::evict) drops from `period`'s queue.
    fn victim(&mut self, period: u64) -> Option<Slot> {
        let Counters {
            order, map, queued, ..
        } = self;
        let (_, queue) = order.get_mut(&period)?;
        let mut seen: Vec<(Slot, u64, u8)> = Vec::new();
        while seen.len() < EVICT_SCAN {
            let Some((slot, window)) = queue.pop_front() else {
                break;
            };
            *queued -= 1;
            let Some(c) = map.get(&slot).filter(|c| c.window == window) else {
                // A stale entry: dropped for good.
                continue;
            };
            let rank = match slot {
                _ if !heavy(c.hits, c.limit) => 0,
                Slot::Key(..) => 1,
                Slot::Shared(..) => 2,
            };
            seen.push((slot, window, rank));
            if rank == 0 {
                break;
            }
        }
        let pick = (0..3).find_map(|r| seen.iter().position(|(_, _, rank)| *rank == r))?;
        let (slot, _, _) = seen.remove(pick);
        for (slot, window, _) in seen {
            queue.push_back((slot, window));
            *queued += 1;
        }
        Some(slot)
    }

    fn warn_shared(&mut self) {
        metrics::counter!("http_server_rate_limit_aggregated_total").increment(1);
        let now = std::time::Instant::now();
        if self
            .warned
            .is_none_or(|t| now.duration_since(t).as_secs() >= 60)
        {
            self.warned = Some(now);
            tracing::warn!(
                counters = self.map.len(),
                owners = self.owners.len(),
                "rate limit: the memory store is full; new clients of the networks (principals, \
                 tenants) holding the most counters are counted together until there is room, \
                 and when every network holds one, counters that used less than half their limit \
                 are dropped (raise http.rate_limit.max_entries, or use store = \"redis\")"
            );
        }
    }

    /// Removes stale queue entries once the queues outnumber the map:
    /// O(n) after at least n pushes.
    fn sweep(&mut self, max: usize) {
        if self.queued <= 4 * max.max(self.map.len()) + 64 {
            return;
        }
        let map = &self.map;
        let mut queued = 0;
        for (_, queue) in self.order.values_mut() {
            queue.retain(|(slot, window)| map.get(slot).is_some_and(|c| c.window == *window));
            queued += queue.len();
        }
        self.order.retain(|_, (_, q)| !q.is_empty());
        for owner in self.owners.values_mut() {
            for (t, queue) in owner.queues.iter_mut().enumerate() {
                queue.retain(|(slot, window)| {
                    map.get(slot).is_some_and(|c| {
                        c.window == *window && usize::from(heavy(c.hits, c.limit)) == t
                    })
                });
                queued += queue.len();
            }
        }
        self.queued = queued;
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

    fn hit_now(&self, key: RateKey<'_>, window: u64, period: u64, limit: u64) -> u64 {
        self.hit_at(key, window, period, limit, unix_now())
    }

    /// A key without owner: its own owner.
    fn hit_key(&self, key: &str, window: u64, period: u64, limit: u64) -> u64 {
        let owner = format!("key:{key}");
        let key = RateKey {
            key,
            owner: &owner,
            scope: "",
        };
        self.hit_now(key, window, period, limit)
    }

    /// [`hit_now`](Self::hit_now) at the wall-clock time `wall` (Unix
    /// seconds), which tells ended windows of other periods.
    fn hit_at(&self, key: RateKey<'_>, window: u64, period: u64, limit: u64, wall: u64) -> u64 {
        let period = period.max(1);
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let slot = Slot::Key(period, key.key.into());
        c.expire(period, window);
        if !c.map.contains_key(&slot) {
            let owner: Arc<str> = key.owner.into();
            let scope: Arc<str> = key.scope.into();
            // Keys of an owner that gave up counters of this scope go on in
            // its shared counter for the rest of the window.
            let shared = Slot::Shared(period, owner.clone(), scope.clone());
            if c.map.get(&shared).is_some_and(|s| s.window == window) {
                return c.count_shared(&shared, window);
            }
            if !c.make_room(&owner, self.max_entries, wall) {
                let hits = c.share((period, owner, scope), window, limit, self.max_entries);
                c.sweep(self.max_entries);
                return hits;
            }
            c.insert(
                slot.clone(),
                Counter {
                    window,
                    hits: 0,
                    limit,
                    owner,
                    scope,
                },
            );
        }
        let counters = &mut *c;
        let Some(entry) = counters.map.get_mut(&slot) else {
            return 1;
        };
        let mut queue = None;
        if entry.window != window {
            entry.window = window;
            entry.hits = 0;
            queue = Some(0);
            counters
                .order
                .entry(period)
                .or_insert((window, VecDeque::new()))
                .1
                .push_back((slot.clone(), window));
            counters.queued += 1;
        }
        let was = entry.hits > 0 && heavy(entry.hits, entry.limit);
        entry.hits += 1;
        entry.limit = limit;
        let hits = entry.hits;
        if heavy(hits, limit) && !was {
            queue = Some(1);
        }
        if let Some(t) = queue
            && let Some(o) = counters.owners.get_mut(&entry.owner)
        {
            o.queues[t].push_back((slot.clone(), window));
            counters.queued += 1;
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
        Box::pin(async move { Ok(self.hit_key(key, window, WINDOW_SECS, 0)) })
    }

    fn hit_period<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_key(key, window, period_secs, 0)) })
    }

    fn hit_limited<'a>(
        &'a self,
        key: &'a str,
        window: u64,
        period_secs: u64,
        limit: u64,
    ) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move { Ok(self.hit_key(key, window, period_secs, limit)) })
    }

    fn hit_owned<'a>(
        &'a self,
        key: RateKey<'a>,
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

    async fn hit(&self, key: RateKey<'_>, window: u64, limit: u64) -> u64 {
        self.hit_period(key, window, WINDOW_SECS, limit).await
    }

    async fn hit_period(&self, key: RateKey<'_>, window: u64, period: u64, limit: u64) -> u64 {
        match self.store.hit_owned(key, window, period, limit).await {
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

    /// `Some(scope)` if the principal is over one of its limits. `link`:
    /// the verified grant (and client address) when the principal is a
    /// signed link's subject, counted in the link's own namespace.
    async fn exceeded(
        &self,
        principal: &Principal,
        link: Option<(&phurax_core::SignedUrlGrant, Option<IpAddr>)>,
        window: u64,
    ) -> Option<&'static str> {
        let mut over = None;
        if self.per_principal > 0 {
            let (key, owner) = match link {
                Some((grant, client)) => link_key(grant, client, self.ipv6_prefix),
                None => {
                    let key = format!("principal:{}", principal.subject);
                    (key.clone(), key)
                }
            };
            let key = RateKey {
                key: &key,
                owner: &owner,
                scope: "principal",
            };
            let n = self.hit(key, window, self.per_principal).await;
            if n > self.per_principal {
                over = Some("principal");
            }
        }
        // A request the principal's own limit refuses does not spend its
        // tenant's budget: one member over its limit cannot lock the other
        // members of the tenant out.
        if self.per_tenant > 0
            && over.is_none()
            && let Some(tenant) = principal.tenant.as_deref().filter(|t| !t.is_empty())
        {
            let key = format!("tenant:{tenant}");
            let key = RateKey {
                key: &key,
                owner: &key,
                scope: "tenant",
            };
            let n = self.hit(key, window, self.per_tenant).await;
            if n > self.per_tenant {
                over = Some("tenant");
            }
        }
        over
    }
}

impl RateLimits {
    /// Counts a request of `principal` to `path`: the `429` if it is over a
    /// limit.
    async fn refusal(
        &self,
        principal: &Principal,
        link: Option<(&phurax_core::SignedUrlGrant, Option<IpAddr>)>,
        path: &str,
    ) -> Option<Response> {
        let now = unix_now();
        let window = now / WINDOW_SECS;
        let scope = self.exceeded(principal, link, window).await?;
        let retry_after = ((window + 1) * WINDOW_SECS).saturating_sub(now).max(1);
        tracing::warn!(target: "phurax::audit", action = "rate_limit", scope, subject = %phurax_core::log::text(&principal.subject), tenant = principal.tenant.as_deref().unwrap_or(""), path = %path, "rate limit exceeded");
        Some(too_many(scope, retry_after))
    }
}

/// Principals that routes attach after this layer ran (WebSocket tickets,
/// signed links) are counted there, through this.
impl phurax_web::RouteLimiter for RateLimits {
    fn refuse<'a>(
        &'a self,
        principal: &'a Principal,
        link: Option<&'a phurax_core::SignedUrlGrant>,
        client: Option<IpAddr>,
        path: &'a str,
    ) -> BoxFuture<'a, Option<Response>> {
        Box::pin(self.refusal(principal, link.map(|g| (g, client)), path))
    }
}

async fn limit(limits: RateLimits, req: Request, next: Next) -> Response {
    if phurax_web::hardening::is_health_route(&req) {
        return next.run(req).await;
    }
    let Some(principal) = req.extensions().get::<Principal>().cloned() else {
        return next.run(req).await;
    };
    // Principals of the authentication layers: their subject's counter,
    // whatever their claims say (signed links are counted on their route).
    match limits.refusal(&principal, None, req.uri().path()).await {
        Some(refused) => refused,
        None => next.run(req).await,
    }
}

/// The global limits on `router`: counted per request here, and for
/// principals that a route attaches later (WebSocket tickets, signed links)
/// on that route.
fn limit_router(router: Router, limits: RateLimits) -> Router {
    let route = phurax_web::__RouteLimits(Arc::new(limits.clone()));
    router
        .layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| limit(limits.clone(), req, next),
        ))
        .layer(phurax_http::Extension(route))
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

/// The `#[rate_limit]` of one endpoint (generated code). `access` is the
/// endpoint's rule: on a `#[permit_all]` endpoint a request is counted
/// against its client address even when it carries a principal.
#[doc(hidden)]
pub async fn __endpoint(
    action: &'static str,
    limit: phurax_web::EndpointLimit,
    access: phurax_core::Access,
    req: Request,
    next: Next,
) -> Response {
    let limits = req
        .extensions()
        .get::<RateLimits>()
        .cloned()
        .unwrap_or_else(fallback_limits);
    // The counter's owner, kept apart from its name: a subject that
    // contains `:ip:` is still that principal's.
    let ip = req.extensions().get::<phurax_web::hardening::ClientIp>();
    let address = ip.map(|ip| {
        (
            address_key(ip.0, limits.ipv6_prefix),
            network_owner(ip.0, limits.ipv6_prefix),
        )
    });
    let mut counters = Vec::with_capacity(2);
    match (req.extensions().get::<Principal>(), &address) {
        // K32: an endpoint anyone may call (a login, an OTP check) has one
        // budget per client address. A principal is no reason to grant
        // more: tokens of own accounts would each add the whole limit.
        (Some(p), address) if access == phurax_core::Access::Public => {
            let who = format!("principal:{}", p.subject);
            counters.push((who.clone(), who, limit.max));
            let (key, owner) = address
                .clone()
                .unwrap_or_else(|| ("anonymous".into(), "anonymous".into()));
            counters.push((key, owner, limit.max));
        }
        (Some(p), address) => {
            let who = format!("principal:{}", p.subject);
            counters.push((who.clone(), who, limit.max));
            // F-014: accounts of one client share a budget of their own
            // too, or each further account would add the whole limit.
            // A request the access guard (inside this layer) will refuse
            // does no work and counts only against its principal: an
            // account without the role cannot spend the budget of the
            // address's other accounts. Signed links are verified only by
            // the guard, so they always count.
            let refused =
                access != phurax_core::Access::SignedUrl && access.check(Some(p)).is_err();
            if let Some((key, owner)) = address.as_ref().filter(|_| !refused) {
                counters.push((
                    format!("principals:{key}"),
                    owner.clone(),
                    limit.max.saturating_mul(ACCOUNTS_PER_ADDRESS),
                ));
            }
        }
        (None, Some((key, owner))) => counters.push((key.clone(), owner.clone(), limit.max)),
        // No address known (e.g. in-process tests): one shared counter.
        (None, None) => counters.push(("anonymous".into(), "anonymous".into(), limit.max)),
    }
    let period = limit.period_secs.max(1);
    let now = unix_now();
    let window = now / period;
    let scope = format!("endpoint:{action}");
    // The counters in order, the principal's own first: once one refuses,
    // the request is not charged to the next. A principal over its own
    // limit would otherwise keep filling the budget it shares with others
    // (`principals:<addr>`, or the address of a public endpoint) and lock
    // every other account at its address out (as `exceeded` does for
    // tenants).
    let mut over = false;
    for (who, owner, max) in &counters {
        let key = format!("{scope}:{who}");
        let n = limits
            .hit_period(
                RateKey {
                    key: &key,
                    owner,
                    scope: &scope,
                },
                window,
                period,
                *max,
            )
            .await;
        if n > *max {
            over = true;
            break;
        }
    }
    if !over {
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
        let with_store = |router: Router| router.layer(phurax_http::Extension(limits.clone()));
        if !limits.enabled() {
            return Ok(with_store(router));
        }
        Ok(with_store(limit_router(router, limits.clone())))
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn RateStore>> {
    Err(Error::config(
        "http.rate_limit.store = \"redis\" needs the `redis` feature of phurax (`cargo-phurax add redis`)",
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
        assert_eq!(limits.exceeded(&alice, None, 1).await, None);
        assert_eq!(limits.exceeded(&alice, None, 1).await, None);
        assert_eq!(limits.exceeded(&alice, None, 1).await, Some("principal"));
        // Alice's refused requests did not spend acme's budget (3): Bob gets
        // its last request, then acme's budget is used up.
        for _ in 0..100 {
            assert_eq!(limits.exceeded(&alice, None, 1).await, Some("principal"));
        }
        assert_eq!(limits.exceeded(&bob, None, 1).await, None);
        assert_eq!(limits.exceeded(&bob, None, 1).await, Some("tenant"));
        // A new window starts from zero.
        assert_eq!(limits.exceeded(&alice, None, 2).await, None);
        // Without a tenant only the principal limit applies.
        let solo = principal("carol", None);
        for _ in 0..2 {
            assert_eq!(limits.exceeded(&solo, None, 1).await, None);
        }
    }

    /// Only the health routes skip the per-principal limit: not every path
    /// that starts with those letters, and not an application route that a
    /// path below `/q/health` reaches.
    #[tokio::test]
    async fn only_health_probes_skip_the_principal_limit() {
        let limits = RateLimits::new(1, 0, Arc::new(MemoryRateStore::default()));
        let marker = || async { "marker" };
        let router = phurax_http::Router::new()
            .route("/q/health", phurax_http::routing::get(marker))
            .route("/q/health/ready", phurax_http::routing::get(marker))
            // Application routes a `/q/health/…` path can reach.
            .route("/{a}/{b}/{c}", phurax_http::routing::get(marker))
            .fallback(marker)
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| limit(limits.clone(), req, next),
            ));
        let call = |path: &str| {
            let mut req = Request::builder()
                .uri(path)
                .body(phurax_http::body::Body::empty())
                .unwrap();
            req.extensions_mut().insert(principal("alice", None));
            let router = router.clone();
            async move {
                phurax_http::Router::oneshot(router, req)
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(call("/q/healthz").await, StatusCode::OK);
        for path in [
            "/q/healthz",
            "/q/health-details",
            "/other",
            "/q/health/marker",
            "/q/health/x/y/z",
        ] {
            assert_eq!(call(path).await, StatusCode::TOO_MANY_REQUESTS, "{path}");
        }
        for path in ["/q/health", "/q/health/ready"] {
            assert_eq!(call(path).await, StatusCode::OK, "{path}");
        }
    }

    /// A principal a route attaches after the global layer (a signed
    /// link's subject; a WebSocket ticket's the same way) is counted
    /// against the global per-principal limit too.
    #[tokio::test]
    async fn principals_attached_by_a_route_are_counted() {
        struct Links;
        impl phurax_web::SignedUrlVerifier for Links {
            fn verify(
                &self,
                _: &phurax_http::http::Method,
                _: &phurax_http::http::Uri,
            ) -> std::result::Result<phurax_core::SignedUrlGrant, &'static str> {
                Ok(phurax_core::SignedUrlGrant::__verified(
                    Some("alice".into()),
                    "k1".into(),
                    u64::MAX / 2,
                ))
            }
        }
        let limits = RateLimits::new(2, 0, Arc::new(MemoryRateStore::default()));
        let router = phurax_http::Router::new()
            .route(
                "/file",
                phurax_http::routing::get(|p: Principal| async move {
                    assert!(phurax_web::via_signed_url(&p));
                    p.subject
                }),
            )
            .route_layer(phurax_http::middleware::from_fn(
                |req: Request, next: Next| {
                    phurax_web::__guard(phurax_core::Access::SignedUrl, None, req, next)
                },
            ))
            .layer(phurax_http::Extension(phurax_web::__SignedUrls(Arc::new(
                Links,
            ))));
        let router = limit_router(router, limits);
        let call = || {
            let req = Request::builder()
                .uri("/file?sig=x")
                .body(phurax_http::body::Body::empty())
                .unwrap();
            let router = router.clone();
            async move {
                phurax_http::Router::oneshot(router, req)
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(call().await, StatusCode::OK);
        assert_eq!(call().await, StatusCode::OK);
        assert_eq!(call().await, StatusCode::TOO_MANY_REQUESTS);
    }

    /// Signed links made for `alice` by key `k1`.
    struct AliceLinks;
    impl phurax_web::SignedUrlVerifier for AliceLinks {
        fn verify(
            &self,
            _: &phurax_http::http::Method,
            uri: &phurax_http::http::Uri,
        ) -> std::result::Result<phurax_core::SignedUrlGrant, &'static str> {
            if uri.query() != Some("sig=x") {
                return Err("no signature");
            }
            Ok(phurax_core::SignedUrlGrant::__verified(
                Some("alice".into()),
                "k1".into(),
                u64::MAX / 2,
            ))
        }
    }

    /// A request to `path` from `ip`, logged in as `login` (with `claims`)
    /// if given.
    fn request(path: &str, ip: &str, login: Option<(&str, serde_json::Value)>) -> Request {
        let mut req = Request::builder()
            .uri(path)
            .body(phurax_http::body::Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(phurax_web::hardening::ClientIp(ip.parse().unwrap()));
        if let Some((sub, claims)) = login {
            let mut p = principal(sub, None);
            p.claims = claims;
            req.extensions_mut().insert(p);
        }
        req
    }

    async fn status(router: &phurax_http::Router, req: Request) -> StatusCode {
        phurax_http::Router::oneshot(router.clone(), req)
            .await
            .unwrap()
            .status()
    }

    /// F-003: an anonymous holder of a signed link made for `alice` is
    /// counted in the link's own namespace: however often it uses the
    /// link, alice's own (logged-in) requests keep their budget. A token
    /// that carries `"auth": "signed_url"` itself is still counted as its
    /// subject: only the framework's verified grant moves a request into
    /// the link namespace.
    #[tokio::test]
    async fn a_signed_link_does_not_spend_its_subjects_budget() {
        let limits = RateLimits::new(2, 0, Arc::new(MemoryRateStore::default()));
        let router = phurax_http::Router::new()
            .route(
                "/file",
                phurax_http::routing::get(|p: Principal| async move { p.subject }),
            )
            .route_layer(phurax_http::middleware::from_fn(
                |req: Request, next: Next| {
                    phurax_web::__guard(phurax_core::Access::SignedUrl, None, req, next)
                },
            ))
            .route("/api", phurax_http::routing::get(|| async { "marker" }))
            .layer(phurax_http::Extension(phurax_web::__SignedUrls(Arc::new(
                AliceLinks,
            ))));
        let router = limit_router(router, limits);
        let link = || request("/file?sig=x", "203.0.113.9", None);
        let alice = || {
            request(
                "/api",
                "198.51.100.7",
                Some(("alice", serde_json::json!({}))),
            )
        };
        // The link holder is limited (2 a minute) ...
        assert_eq!(status(&router, link()).await, StatusCode::OK);
        assert_eq!(status(&router, link()).await, StatusCode::OK);
        for _ in 0..10 {
            assert_eq!(status(&router, link()).await, StatusCode::TOO_MANY_REQUESTS);
        }
        // ... and alice still has her whole budget.
        assert_eq!(status(&router, alice()).await, StatusCode::OK);
        assert_eq!(status(&router, alice()).await, StatusCode::OK);
        assert_eq!(
            status(&router, alice()).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // A token's own `auth` claim escapes nothing: bob is counted as bob.
        let forged = serde_json::json!({
            "sub": "bob",
            "auth": "signed_url",
            "signed_url": { "kid": "k1", "exp": u64::MAX / 2 },
        });
        let bob = || request("/api", "198.51.100.8", Some(("bob", forged.clone())));
        assert_eq!(status(&router, bob()).await, StatusCode::OK);
        assert_eq!(status(&router, bob()).await, StatusCode::OK);
        assert_eq!(status(&router, bob()).await, StatusCode::TOO_MANY_REQUESTS);
    }

    /// F-003 (sibling): a route that attaches a principal itself (a
    /// redeemed WebSocket ticket) is counted as that principal, whatever
    /// its claims say; only a verified grant counts as a link.
    #[tokio::test]
    async fn route_principals_count_as_links_only_with_a_grant() {
        let limits = RateLimits::new(1, 0, Arc::new(MemoryRateStore::default()));
        let mut ticket = principal("alice", None);
        ticket.claims = serde_json::json!({ "auth": "signed_url" });
        let limiter: &dyn phurax_web::RouteLimiter = &limits;
        assert!(limiter.refuse(&ticket, None, None, "/ws").await.is_none());
        // Alice's own counter is spent: a ticket's claim did not move it.
        let own = principal("alice", None);
        assert_eq!(
            limits.exceeded(&own, None, unix_now() / WINDOW_SECS).await,
            Some("principal")
        );
        // A verified link for alice is counted apart from her.
        let grant = phurax_core::SignedUrlGrant::__verified(Some("alice".into()), "k1".into(), 1);
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(
            limiter
                .refuse(&own, Some(&grant), Some(ip), "/file")
                .await
                .is_none()
        );
        assert!(
            limiter
                .refuse(&own, Some(&grant), Some(ip), "/file")
                .await
                .is_some()
        );
    }

    /// K32: on a `#[permit_all]` `#[rate_limit]` endpoint (a login) one
    /// client address gets the endpoint's limit, however many own accounts'
    /// tokens it sends along: they do not add a budget each.
    #[tokio::test]
    async fn own_tokens_do_not_multiply_a_public_endpoints_limit() {
        let limits = RateLimits::new(0, 0, Arc::new(MemoryRateStore::default()));
        let endpoint = phurax_web::EndpointLimit {
            max: 5,
            period_secs: 60,
        };
        let router = phurax_http::Router::new()
            .route("/login", phurax_http::routing::post(|| async { "marker" }))
            .route_layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    __endpoint("login", endpoint, phurax_core::Access::Public, req, next)
                },
            ))
            .layer(phurax_http::Extension(limits));
        let mut admitted = 0;
        let post = |login: Option<(&str, serde_json::Value)>| {
            let mut req = request("/login", "203.0.113.9", login);
            *req.method_mut() = phurax_http::http::Method::POST;
            req
        };
        for _ in 0..5 {
            admitted += u32::from(status(&router, post(None)).await == StatusCode::OK);
        }
        for account in 0..10 {
            let sub = format!("mallory-{account}");
            for _ in 0..5 {
                let req = post(Some((&sub, serde_json::json!({}))));
                admitted += u32::from(status(&router, req).await == StatusCode::OK);
            }
        }
        assert_eq!(admitted, 5, "one address, one login budget");
    }

    #[tokio::test]
    async fn an_unreachable_store_still_limits() {
        let limits = RateLimits::new(1, 0, Arc::new(Broken));
        let alice = principal("alice", None);
        assert_eq!(limits.exceeded(&alice, None, 1).await, None);
        assert_eq!(limits.exceeded(&alice, None, 1).await, Some("principal"));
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

    /// `action`'s counter of the client at `ip` (IPv6 per /64) at Unix
    /// time `t`.
    fn ip(store: &MemoryRateStore, action: &str, ip: &str, t: u64, period: u64, max: u64) -> u64 {
        let addr: IpAddr = ip.parse().unwrap();
        let scope = format!("endpoint:{action}");
        let key = format!("{scope}:{}", address_key(addr, 64));
        let owner = network_owner(addr, 64);
        let key = RateKey {
            key: &key,
            owner: &owner,
            scope: &scope,
        };
        store.hit_at(key, t / period, period, max, t)
    }

    /// `action`'s counter of principal `sub` (`action` empty: the global
    /// per-principal counter), per minute, at Unix time `t`.
    fn user(store: &MemoryRateStore, action: &str, sub: &str, t: u64, max: u64) -> u64 {
        let who = format!("principal:{sub}");
        let (scope, key) = if action.is_empty() {
            ("principal".to_string(), who.clone())
        } else {
            let scope = format!("endpoint:{action}");
            let key = format!("{scope}:{who}");
            (scope, key)
        };
        let key = RateKey {
            key: &key,
            owner: &who,
            scope: &scope,
        };
        store.hit_at(key, t / 60, 60, max, t)
    }

    /// An address in /64 number `i` of /48 number `net`.
    fn v6(net: u32, i: u32) -> String {
        format!("2001:{:x}:{:x}:{i:x}::1", 0xdb8 + (net >> 16), net & 0xffff)
    }

    fn queued(store: &MemoryRateStore) -> usize {
        let c = store.counts.lock().unwrap();
        let order = c.order.values().map(|(_, q)| q.len()).sum::<usize>();
        let owners = c
            .owners
            .values()
            .flat_map(|o| o.queues.iter())
            .map(VecDeque::len)
            .sum::<usize>();
        assert_eq!(c.queued, order + owners);
        assert_eq!(
            c.owners.values().map(|o| o.held).sum::<usize>(),
            c.map.len()
        );
        for (held, set) in c.by_held.iter().enumerate() {
            for owner in set {
                assert_eq!(c.owners[owner].held, held);
            }
        }
        c.queued
    }

    #[test]
    fn a_flood_of_new_keys_never_resets_a_limited_client() {
        let store = MemoryRateStore::new(1000);
        let t = 600;
        // The victim's attacker is at its limit (5 a minute).
        for i in 1..=5 {
            assert_eq!(ip(&store, "login", "198.51.100.7", t, 60, 5), i);
        }
        // 200000 one-request keys (IPv6 /64s of four /48s), more than the
        // store holds.
        for i in 0..200_000u32 {
            ip(&store, "login", &v6(i >> 16, i & 0xffff), t, 60, 5);
        }
        // Bounded, and the limited client keeps its count.
        assert!(store.len() <= 1000);
        assert!(queued(&store) <= 4 * 1000 + 64 + 1000);
        assert_eq!(ip(&store, "login", "198.51.100.7", t, 60, 5), 6);
        // A client that used half its limit is not reset either, not even
        // by as many principals as the store has counters.
        let half = MemoryRateStore::new(10);
        assert_eq!(user(&half, "", "alice", t, 4), 1);
        assert_eq!(user(&half, "", "alice", t, 4), 2);
        for i in 0..1000 {
            user(&half, "", &format!("u{i}"), t, 4);
        }
        assert_eq!(user(&half, "", "alice", t, 4), 3);
        assert!(half.len() <= 10);
    }

    #[test]
    fn two_networks_cannot_make_honest_clients_share_a_budget() {
        // The attack: a per-hour endpoint with a limit of 1, one request
        // from each of many /64s of two /48s, more than the store holds.
        let store = MemoryRateStore::new(1000);
        let (hour, t) = (3600, 3_600_000);
        let now = |s: &MemoryRateStore, a: &str, addr: &str| ip(s, a, addr, t, hour, 1);
        for i in 0..3000 {
            now(&store, "reset", &v6(i % 2, i));
        }
        assert_eq!(store.len(), 1000);
        // Honest principals and clients of other networks each keep a
        // budget of their own, per endpoint and globally.
        for u in 0..50 {
            let sub = format!("user{u}");
            assert_eq!(user(&store, "orders", &sub, t, 5), 1);
            assert_eq!(user(&store, "", &sub, t, 300), 1);
            assert_eq!(user(&store, "orders", &sub, t, 5), 2);
        }
        for n in 0..50 {
            let addr = format!("192.0.{n}.7");
            assert_eq!(ip(&store, "login", &addr, t, 60, 5), 1);
            assert_eq!(ip(&store, "login", &addr, t, 60, 5), 2);
            assert_eq!(now(&store, "reset", &v6(100 + n, 1)), 1);
        }
        assert!(store.len() <= 1000);
        // The flood's new /64s share one budget per /48, and making room
        // reset none of its clients: every one is still over its limit.
        assert!(now(&store, "reset", &v6(0, 0xfff0)) > 1000);
        for i in 0..3000 {
            assert!(
                now(&store, "reset", &v6(i % 2, i)) > 1,
                "client {i} was reset"
            );
        }
        // As many networks as half the store's counters (500 /48s here,
        // 50000 by default) still leave every new network its own counter.
        let wide = MemoryRateStore::new(1000);
        for i in 0..20_000 {
            ip(&wide, "reset", &v6(i % 500, i), t, hour, 1);
        }
        for n in 0..20 {
            assert_eq!(ip(&wide, "reset", &v6(1000 + n, 1), t, hour, 1), 1);
        }
        assert!(wide.len() <= 1000);
    }

    #[test]
    fn churn_keeps_the_store_bounded() {
        let store = MemoryRateStore::new(1000);
        // 200000 networks, several endpoints and periods, across windows.
        for i in 0..200_000u32 {
            let t = u64::from(i / 50_000) * 3600;
            let action = ["a", "b", "c"][(i % 3) as usize];
            ip(
                &store,
                action,
                &v6(i, 1),
                t,
                [60, 3600][(i % 2) as usize],
                1,
            );
            if i % 7 == 0 {
                ip(
                    &store,
                    action,
                    &format!("10.{}.{}.1", i >> 16, (i >> 8) & 0xff),
                    t,
                    60,
                    1,
                );
            }
        }
        assert!(store.len() <= 1000);
        let q = queued(&store);
        assert!(q <= 4 * 1000 + 64 + 1000, "{q} queued");
        let c = store.counts.lock().unwrap();
        assert!(c.owners.len() <= 1000);
        assert!(c.by_held.len() <= 1001);
    }

    /// A store full of as many networks as counters (one request from each
    /// of `max_entries` /24s) does not make new clients share one counter:
    /// each gets its own, and a client that used half its limit or more is
    /// not the one dropped.
    #[test]
    fn a_store_full_of_networks_does_not_lock_new_clients_out() {
        let store = MemoryRateStore::new(1000);
        let (hour, t) = (3600, 3_600_000);
        let login = |addr: &str| ip(&store, "login", addr, t, hour, 5);
        // A client at its limit, then the flood.
        for i in 1..=5 {
            assert_eq!(login("192.0.2.7"), i);
        }
        for i in 0..1000u32 {
            login(&format!("10.{}.{}.1", i >> 8, i & 0xff));
        }
        assert_eq!(store.len(), 1000);
        // New clients each count on their own, many of them.
        for n in 0..200u32 {
            let addr = format!("172.16.{n}.9");
            for i in 1..=5 {
                assert_eq!(login(&addr), i, "{addr}");
            }
            assert_eq!(login(&addr), 6, "{addr} is limited");
        }
        assert!(store.len() <= 1000);
        assert!(queued(&store) <= 4 * 1000 + 64 + 1000);
        // The limited client was never dropped.
        assert_eq!(login("192.0.2.7"), 6);
    }

    #[test]
    fn a_subject_naming_an_address_counts_as_that_principal() {
        let store = MemoryRateStore::new(10);
        // The /24 fills the store and its new clients share a counter.
        for i in 0..10 {
            ip(&store, "a", &format!("198.51.100.{i}"), 60, 60, 1);
        }
        assert_eq!(ip(&store, "a", "198.51.100.200", 60, 60, 1), 2);
        // A principal whose subject names an address of that /24 has its
        // own counter and does not spend the network's.
        let sub = "evil:ip:198.51.100.1";
        assert_eq!(user(&store, "a", sub, 60, 1), 1);
        assert_eq!(user(&store, "a", sub, 60, 1), 2);
        assert_eq!(ip(&store, "a", "198.51.100.201", 60, 60, 1), 3);
    }

    #[test]
    fn ended_windows_make_room_first() {
        let store = MemoryRateStore::new(10);
        for i in 0..10 {
            for _ in 0..4 {
                user(&store, "", &format!("u{i}"), 60, 4);
            }
        }
        // Every counter is at its limit, but in an ended window.
        assert_eq!(user(&store, "", "new", 120, 4), 1);
        assert_eq!(user(&store, "", "new", 120, 4), 2);
        assert_eq!(user(&store, "", "u1", 120, 4), 1);
        assert!(store.len() <= 10);
    }

    #[test]
    fn keys_without_owner_are_their_own() {
        let store = MemoryRateStore::new(10);
        let hit = |k: &str| {
            let owner = format!("key:{k}");
            let key = RateKey {
                key: k,
                owner: &owner,
                scope: "",
            };
            store.hit_at(key, 1, 60, 0, 60)
        };
        // k0 is busy (16 hits: half or more of an unknown limit).
        for _ in 0..16 {
            hit("k0");
        }
        for i in 1..100 {
            hit(&format!("k{i}"));
        }
        assert!(store.len() <= 10);
        // Each key counts on its own: the busy one keeps its count, and
        // the latest ones have counters of their own.
        assert_eq!(hit("k0"), 17);
        assert_eq!(hit("k99"), 2);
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
        // Owners in the memory store: /48, /24, or a shorter prefix.
        assert_eq!(
            network_owner(ip("2001:db8:1:2::1"), 64),
            "net:2001:db8:1::/48"
        );
        assert_eq!(
            network_owner(ip("2001:db8:1:2::1"), 32),
            "net:2001:db8::/32"
        );
        assert_eq!(
            network_owner(ip("::ffff:192.0.2.77"), 64),
            "net:192.0.2.0/24"
        );
    }
}

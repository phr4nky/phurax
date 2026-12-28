//! Idempotent HTTP requests with the `Idempotency-Key` header
//! (draft-ietf-httpapi-idempotency-key-header): a client retries a payment
//! or an order safely, the endpoint runs once.
//!
//! ```ignore
//! #[post("/payments")]
//! #[authenticated]
//! #[idempotent(required)]
//! async fn pay(&self, payment: Json<Payment>) -> Result<Created<Receipt>> { … }
//! ```
//!
//! ```toml
//! [http.idempotency]
//! store = "redis"                 # "memory" (per instance, default) or "redis" (shared)
//! max_response_bytes = 1048576    # larger responses are not kept
//! max_entries = 100000            # memory store: most keys held
//! max_entries_per_caller = 1000   # both stores: most keys of one caller (default max_entries / 100, at least 100)
//! max_memory_bytes = 67108864     # memory store: most bytes held (keys, responses, 256 per key)
//! max_memory_bytes_per_caller = 671088 # memory store: most bytes of one caller (default max_memory_bytes / 100,
//!                                 # at least 64 KiB; larger responses are sent, not kept)
//! max_request_bytes = 1048576     # most request body bytes read to fingerprint a request (default http.max_body_bytes)
//! max_redis_bytes = 1073741824    # Redis store: most bytes held (keys, responses, 256 per key); 0: no bound
//! ```
//!
//! - The first request with a key runs; its status, body and the headers
//!   `Content-Type`, `Content-Language`, `Content-Location`, `Location`,
//!   `ETag`, `Last-Modified`, `Content-Disposition`,
//!   `Content-Security-Policy` and `Cache-Control` (never `Set-Cookie`)
//!   are kept for `ttl_secs`
//!   (default 24 hours). A retry with the same key and the same request gets
//!   them back with `Idempotent-Replayed: true`; the handler does not run.
//! - Keys are scoped to the caller: the principal's identity source (the
//!   authenticator, the token issuer or a client certificate), subject and
//!   tenant, for
//!   anonymous requests the client address (`http.rate_limit.trusted_proxies`
//!   decides when `X-Forwarded-For` / `Forwarded: for=` is believed). A key of
//!   another caller is a
//!   new key, never someone else's response. Also part of the scope: the
//!   endpoint, the method and the route template. Anonymous clients behind
//!   one address (a NAT, a proxy that is not trusted) share that scope: on
//!   endpoints where that matters, require authentication. The quotas of
//!   anonymous IPv6 clients count per network (`http.rate_limit.ipv6_prefix`,
//!   default `/64`), as the rate limiter does, so the addresses of one
//!   network share one quota. An anonymous request with a key on a server
//!   that does not know the client address (a custom server without
//!   `ConnectInfo`) gets `503`: it is never run without idempotency.
//! - The request body is read (to fingerprint it) up to `max_request_bytes`,
//!   by default `http.max_body_bytes`, also for a request that declares
//!   `multipart/form-data` (whose own limit is the larger upload limit):
//!   larger bodies get `413`. Raise it for an idempotent upload endpoint.
//! - The same key with a different request (SHA-256 of the path, query and
//!   body) is refused with `422`; while the first request still runs, a
//!   second one gets `409`.
//! - Server errors (`5xx`) and the "try again" statuses `408`, `409`, `425`
//!   and `429` are not kept: the key is released and a retry runs again (make
//!   such handlers transactional). So is a request that was cancelled or
//!   panicked. Other client errors (`4xx`) of anonymous callers are kept for
//!   5 minutes at most (`ANONYMOUS_CLIENT_ERROR_TTL`), not `ttl_secs`: any
//!   request gets one, so they would let anonymous clients fill the store
//!   for free; a later retry runs again.
//! - A response larger than `max_response_bytes`, or than what is left of
//!   the caller's share of the memory store (`max_memory_bytes_per_caller`,
//!   a hundredth of `max_memory_bytes`: 655 KiB by default), is sent, not
//!   kept: the key stays used, and a retry gets `409` instead of a second
//!   run.
//! - Keys have 1 to 255 visible ASCII characters (a quoted structured-field
//!   string is accepted); others get `400`. `#[idempotent(required)]` refuses
//!   requests without the header with `400`.
//! - The store is fail-closed: while it is unreachable, idempotent requests
//!   with a key get `503`. A kept key is never evicted before its ttl ends
//!   (an evicted key would let a retry run the request again). So the
//!   memory store refuses new keys when there is no room, as narrowly as
//!   possible: one caller holds at most `max_entries_per_caller` keys and
//!   `max_memory_bytes_per_caller` bytes (a hundredth of the store), and the
//!   anonymous callers of one network (an IPv6 `/48`, an IPv4 `/24`) a
//!   tenth together, and all anonymous callers half of the store together
//!   (the other half stays for authenticated callers); past that their new
//!   keys get `429` with `Retry-After`; when the whole store is full, new
//!   keys get `503` with `Retry-After`. Retries of kept keys are still
//!   answered, and requests without an `Idempotency-Key` are never
//!   affected. Past half of the store, the shares of callers that hold
//!   keys shrink with the room left (those of networks likewise past half
//!   of the anonymous half), so callers that together would fill it at
//!   their share are refused (`429`) first and a caller holding nothing
//!   still gets a key: filling it takes hundreds of accounts, not a
//!   hundred. Refusals are counted
//!   (`http_server_idempotency_store_full_total`, by `reason`:
//!   `caller_share`, `network_share`, `anonymous_share`, `store_full`) and
//!   logged. What remains: anonymous clients from a few dozen networks
//!   fill the anonymous half (then only anonymous new keys get `429`) for
//!   `ttl_secs` with successful answers, or with client errors for as long
//!   as they keep sending (each is kept 5 minutes), and a few hundred
//!   accounts fill the memory store for `ttl_secs`. Use the Redis store for endpoints with side effects, with
//!   many clients or more than one instance (in prod the memory store logs
//!   a warning at startup), or size `max_entries` and `max_memory_bytes`
//!   for the keys of one `ttl_secs`.
//! - The Redis store bounds the keys and bytes of one caller the same way
//!   (`max_entries_per_caller`, `max_memory_bytes_per_caller`; the
//!   anonymous callers of one network a tenth of `max_entries` and
//!   `max_memory_bytes`): past that their new keys get `429` (without
//!   `Retry-After`), and a response over what is left of the caller's
//!   bytes is sent, not kept. In total it holds at most `max_redis_bytes`
//!   (default 1 GiB, anonymous callers at most half; `0` for no bound but
//!   Redis' own memory): past that new keys get `503`. It needs Redis 5 or
//!   later (scripts that read the clock).
//! - The Redis store seals its records like sessions (see
//!   [`crate::namespace`]): bound to the namespace and the key, and with
//!   `app.store_secret` an HMAC-SHA256. A record a Redis writer without the
//!   secret planted, one from before the seal and one under another secret
//!   is never replayed: the key counts as free and the request runs. In
//!   prod the Redis store needs `app.store_secret` (or
//!   `app.allow_store_without_secret = true`): the start fails without it.
//!   Setting or changing the secret frees the kept keys.
//! - A replay sends only the kept headers above, whatever a stored record
//!   holds.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Container, Error, Extension, Principal, Result};
use phurax_http::Router;
use phurax_http::body::{Body, Bytes, HttpBody};
use phurax_http::extract::Request;
use phurax_http::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use phurax_web::EndpointIdempotency;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The request header with the client's key.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// The response header that marks a replayed response.
pub const IDEMPOTENT_REPLAYED: &str = "idempotent-replayed";
/// Longest key accepted.
pub const MAX_KEY_LEN: usize = 255;

/// Response headers kept with a response; everything else (`Set-Cookie` in
/// particular) is not replayed.
/// `Content-Disposition`, `Content-Security-Policy` and `Cache-Control` are
/// kept so a replay is served as safely as the first response (a download
/// stays a download, a sandbox stays a sandbox, `private` stays private).
const KEPT_HEADERS: [HeaderName; 9] = [
    header::CONTENT_TYPE,
    header::CONTENT_LANGUAGE,
    header::CONTENT_LOCATION,
    header::LOCATION,
    header::ETAG,
    header::LAST_MODIFIED,
    header::CONTENT_DISPOSITION,
    header::CONTENT_SECURITY_POLICY,
    header::CACHE_CONTROL,
];

/// Where keys and their responses are kept. Values are opaque bytes; a
/// store only compares and expires them.
pub trait IdempotencyStore: Send + Sync + 'static {
    /// Stores `value` under `key` for `ttl` if the key is free and returns
    /// `None`; otherwise returns what the key holds and changes nothing.
    /// Must be atomic: of two concurrent calls, one gets `None`.
    fn put_new<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;

    /// [`put_new`](Self::put_new) for a key of `caller` (the scope of the
    /// key's owner), so a bounded store can limit the keys per caller. The
    /// default ignores the caller.
    fn put_new_for<'a>(
        &'a self,
        caller: &'a str,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        let _ = caller;
        self.put_new(key, value, ttl)
    }

    /// Replaces `current` under `key` with `value` for `ttl` (the request
    /// completed); does nothing
    /// if the key holds anything else (or nothing).
    fn replace<'a>(
        &'a self,
        key: &'a str,
        current: &'a [u8],
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>>;

    /// Removes `key` if it still holds `current`.
    fn remove<'a>(&'a self, key: &'a str, current: &'a [u8]) -> BoxFuture<'a, Result<()>>;

    /// [`replace`](Self::replace) for a key stored with
    /// [`put_new_for`](Self::put_new_for) by `caller`, so a store that
    /// counts the keys per caller outside the key (Redis) keeps the count
    /// for the new ttl. The default ignores the caller.
    fn replace_for<'a>(
        &'a self,
        caller: &'a str,
        key: &'a str,
        current: &'a [u8],
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        let _ = caller;
        self.replace(key, current, value, ttl)
    }

    /// [`remove`](Self::remove) for a key stored with
    /// [`put_new_for`](Self::put_new_for) by `caller`. The default ignores
    /// the caller.
    fn remove_for<'a>(
        &'a self,
        caller: &'a str,
        key: &'a str,
        current: &'a [u8],
    ) -> BoxFuture<'a, Result<()>> {
        let _ = caller;
        self.remove(key, current)
    }

    /// After [`put_new_for`](Self::put_new_for) refused a new key
    /// (`Error::TooManyRequests`: `caller` holds its share;
    /// `Error::Unavailable`: the store is full), how long until a key of
    /// `caller` (of the whole store, for `""`) expires. Sent as
    /// `Retry-After`. The default does not know (`None`).
    fn retry_after(&self, caller: &str) -> Option<Duration> {
        let _ = caller;
        None
    }
}

/// Keys in this process, bounded by entries and bytes, and per caller.
///
/// A key is kept until its ttl ends, never evicted earlier: a completed key
/// that went early would let the caller's retry run the request a second
/// time (a second payment). So when there is no room, new keys are refused
/// instead, as narrowly as possible:
///
/// - One caller holds at most `max_per_caller` keys and
///   `max_bytes_per_caller` bytes. Past that, its new keys are refused with
///   `429` (`Error::TooManyRequests`) until its own keys expire; other
///   callers are not affected.
/// - When the whole store is full, new keys are refused with `503`
///   (`Error::Unavailable`) until keys expire. Retries of keys already held
///   are still answered (replayed, or `409` while running), and requests
///   without an `Idempotency-Key` are not affected.
///
/// [`retry_after`](IdempotencyStore::retry_after) tells how long until a key
/// expires (`Retry-After`). Refusals are counted
/// (`http_server_idempotency_store_full_total`, by `reason`) and logged at
/// most once a minute, pointing to the shared store (`store = "redis"`),
/// which is the store for many clients or more than one instance.
///
/// Bytes are the keys and values plus [`ENTRY_OVERHEAD`] per key (the
/// indexes), so `max_bytes` bounds the memory the store uses.
pub struct MemoryIdempotencyStore {
    entries: Mutex<MemoryEntries>,
    max_entries: usize,
    max_bytes: usize,
    max_per_caller: usize,
    max_bytes_per_caller: usize,
    /// Most keys and bytes of the anonymous callers of one network (an IPv6
    /// `/48`, an IPv4 `/24`).
    max_per_network: usize,
    max_bytes_per_network: usize,
    /// Most keys and bytes of all anonymous callers together: half the
    /// store, so the other half stays for principals.
    max_anonymous: usize,
    max_bytes_anonymous: usize,
    /// When a "caller over its share" / "network over its share" /
    /// "anonymous share" / "store full" warning was last logged.
    warned: Mutex<[Option<Instant>; 4]>,
}

/// The fewest keys a caller's default share holds, whatever `max_entries`.
pub const MIN_ENTRIES_PER_CALLER: usize = 100;
/// The fewest bytes a caller's default share holds, whatever
/// `max_memory_bytes`.
pub const MIN_BYTES_PER_CALLER: usize = 64 * 1024;

/// A caller's default share: a hundredth, at least `min`, at most `max`.
fn default_share(max: usize, min: usize) -> usize {
    (max / 100).max(min).min(max)
}

/// A share of `max` while `used` of it is taken: the whole `share` up to
/// half, then shrinking with the room left (rounded up, at least 1). Callers that together fill
/// the store at their share are refused first, and others still get keys.
fn under_pressure(share: usize, used: usize, max: usize) -> usize {
    let half = max / 2;
    if used <= half {
        return share;
    }
    let free = max.saturating_sub(used) as u128;
    let shrunk = (share as u128 * free).div_ceil((max - half) as u128);
    usize::try_from(shrunk)
        .unwrap_or(usize::MAX)
        .clamp(1, share.max(1))
}

/// Bytes counted per key besides the key and value (map entry, expiry
/// index, caller bookkeeping).
pub const ENTRY_OVERHEAD: usize = 256;

/// The bytes a key costs in the memory store.
fn cost(key: &str, value: &[u8]) -> usize {
    key.len() + value.len() + ENTRY_OVERHEAD
}

struct Entry {
    until: Instant,
    value: Vec<u8>,
    caller: String,
    /// The caller's network (see [`network_of`]), if it has one.
    network: Option<String>,
    /// Whether the caller is anonymous (see [`is_anonymous`]).
    anonymous: bool,
    /// Unique per write; tells keys with the same expiry apart.
    id: u64,
}

/// Whether `caller` is an anonymous client (its client address or
/// network), not a principal.
fn is_anonymous(caller: &str) -> bool {
    caller.starts_with("address:") || caller.starts_with("network:")
}

/// The network an anonymous caller's quota belongs to: an IPv6 network
/// (`network:<net>/<bits>`, longer than `/48`) by its `/48`, an IPv4
/// address by its `/24`. Principals have none.
fn network_of(caller: &str) -> Option<String> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if let Some((net, bits)) = caller
        .strip_prefix("network:")
        .and_then(|n| n.rsplit_once('/'))
    {
        let net: Ipv6Addr = net.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        if bits <= 48 {
            return None;
        }
        let net = Ipv6Addr::from(u128::from(net) & (u128::MAX << 80));
        return Some(format!("{net}/48"));
    }
    let v4: Ipv4Addr = caller.strip_prefix("address:")?.parse().ok()?;
    let net = Ipv4Addr::from(u32::from(v4) & 0xffff_ff00);
    Some(format!("{net}/24"))
}

#[derive(Default)]
struct CallerEntries {
    count: usize,
    bytes: usize,
    /// The caller's keys by expiry.
    expiry: BTreeSet<(Instant, u64)>,
}

#[derive(Default)]
struct MemoryEntries {
    map: HashMap<String, Entry>,
    bytes: usize,
    /// All keys by expiry.
    expiry: BTreeMap<(Instant, u64), String>,
    callers: HashMap<String, CallerEntries>,
    /// The same per network of anonymous callers.
    networks: HashMap<String, CallerEntries>,
    /// The same for all anonymous callers together.
    anonymous: CallerEntries,
    next_id: u64,
}

/// Why a key does not fit.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Full {
    /// The caller is at its share.
    Caller,
    /// The caller's network is at its share.
    Network,
    /// The anonymous callers together are at their share.
    Anonymous,
    /// The store is full.
    Store,
}

impl MemoryEntries {
    /// Drops expired keys (only those: no scan of the live ones).
    fn purge(&mut self, now: Instant) {
        while let Some(((until, _), key)) = self.expiry.first_key_value() {
            if *until > now {
                break;
            }
            let key = key.clone();
            self.remove_key(&key);
        }
    }

    fn live(&self, key: &str, now: Instant) -> Option<&Vec<u8>> {
        self.map
            .get(key)
            .filter(|e| e.until > now)
            .map(|e| &e.value)
    }

    fn remove_key(&mut self, key: &str) {
        let Some(e) = self.map.remove(key) else {
            return;
        };
        let size = cost(key, &e.value);
        self.bytes -= size;
        self.expiry.remove(&(e.until, e.id));
        for (map, who) in [
            (&mut self.callers, Some(&e.caller)),
            (&mut self.networks, e.network.as_ref()),
        ] {
            let Some(who) = who else { continue };
            if let Some(c) = map.get_mut(who) {
                c.count -= 1;
                c.bytes -= size;
                c.expiry.remove(&(e.until, e.id));
                if c.count == 0 {
                    map.remove(who);
                }
            }
        }
        if e.anonymous {
            self.anonymous.count -= 1;
            self.anonymous.bytes -= size;
            self.anonymous.expiry.remove(&(e.until, e.id));
        }
    }

    fn insert(&mut self, key: &str, caller: &str, value: &[u8], until: Instant) {
        self.remove_key(key);
        self.next_id += 1;
        let id = self.next_id;
        let size = cost(key, value);
        self.bytes += size;
        self.expiry.insert((until, id), key.to_string());
        let network = network_of(caller);
        let c = self.callers.entry(caller.to_string()).or_default();
        c.count += 1;
        c.bytes += size;
        c.expiry.insert((until, id));
        if let Some(net) = &network {
            let n = self.networks.entry(net.clone()).or_default();
            n.count += 1;
            n.bytes += size;
            n.expiry.insert((until, id));
        }
        let anonymous = is_anonymous(caller);
        if anonymous {
            self.anonymous.count += 1;
            self.anonymous.bytes += size;
            self.anonymous.expiry.insert((until, id));
        }
        self.map.insert(
            key.to_string(),
            Entry {
                until,
                value: value.to_vec(),
                caller: caller.to_string(),
                network,
                anonymous,
                id,
            },
        );
    }

    fn count_of(&self, caller: &str) -> usize {
        self.callers.get(caller).map_or(0, |c| c.count)
    }

    fn bytes_of(&self, caller: &str) -> usize {
        self.callers.get(caller).map_or(0, |c| c.bytes)
    }

    /// Keys and bytes held by the network `network`.
    fn network_held(&self, network: &str) -> (usize, usize) {
        self.networks
            .get(network)
            .map_or((0, 0), |c| (c.count, c.bytes))
    }

    /// When the next key of `caller` (of the store, for `None`) expires.
    fn next_expiry(&self, caller: Option<&str>) -> Option<Instant> {
        match caller {
            Some(c) => self
                .callers
                .get(c)
                .and_then(|c| c.expiry.first())
                .map(|(until, _)| *until),
            None => self.expiry.first_key_value().map(|((until, _), _)| *until),
        }
    }
}

impl MemoryIdempotencyStore {
    /// At most `max_entries` keys and `max_bytes` bytes. One caller holds
    /// at most a hundredth of the keys (at least
    /// [`MIN_ENTRIES_PER_CALLER`]) and of the bytes (at least
    /// [`MIN_BYTES_PER_CALLER`]), less once the store is more than half
    /// full (shrinking with the room left), so it takes hundreds of callers
    /// to fill the store (see [`max_per_caller`](Self::max_per_caller) and
    /// [`max_bytes_per_caller`](Self::max_bytes_per_caller)). The anonymous
    /// callers of one network (an IPv6 `/48`, an IPv4 `/24`) hold at most a
    /// tenth together, and all anonymous callers at most half: however many
    /// networks anonymous clients come from, the other half stays for
    /// principals.
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        let max_entries = max_entries.max(1);
        let max_bytes = max_bytes.max(1);
        let max_per_caller = default_share(max_entries, MIN_ENTRIES_PER_CALLER);
        let max_bytes_per_caller = default_share(max_bytes, MIN_BYTES_PER_CALLER);
        Self {
            entries: Mutex::new(MemoryEntries::default()),
            max_entries,
            max_bytes,
            max_per_caller,
            max_bytes_per_caller,
            max_per_network: (max_entries / 10).max(max_per_caller),
            max_bytes_per_network: (max_bytes / 10).max(max_bytes_per_caller),
            max_anonymous: (max_entries / 2).max(1),
            max_bytes_anonymous: (max_bytes / 2).max(1),
            warned: Mutex::new([None, None, None, None]),
        }
    }

    /// At most `max` keys per caller (at least 1, at most `max_entries`).
    /// The share of a network is at least as large.
    pub fn max_per_caller(mut self, max: usize) -> Self {
        self.max_per_caller = max.clamp(1, self.max_entries);
        self.max_per_network = self.max_per_network.max(self.max_per_caller);
        self
    }

    /// At most `max` bytes (keys, kept responses and
    /// [`ENTRY_OVERHEAD`] per key) per caller (at least 1, at most
    /// `max_bytes`). The share of a network is at least as large.
    pub fn max_bytes_per_caller(mut self, max: usize) -> Self {
        self.max_bytes_per_caller = max.clamp(1, self.max_bytes);
        self.max_bytes_per_network = self.max_bytes_per_network.max(self.max_bytes_per_caller);
        self
    }

    /// The keys and bytes one caller may hold.
    pub fn caller_share(&self) -> (usize, usize) {
        (self.max_per_caller, self.max_bytes_per_caller)
    }

    /// The keys and bytes one caller may hold now: its share, smaller
    /// once the store is more than half full (see [`under_pressure`]).
    fn caller_limits(&self, e: &MemoryEntries) -> (usize, usize) {
        (
            under_pressure(self.max_per_caller, e.map.len(), self.max_entries),
            under_pressure(self.max_bytes_per_caller, e.bytes, self.max_bytes),
        )
    }

    /// The same for the anonymous callers of one network, against the
    /// anonymous half.
    fn network_limits(&self, e: &MemoryEntries) -> (usize, usize) {
        let max = self.max_anonymous.max(self.max_per_network);
        let max_bytes = self.max_bytes_anonymous.max(self.max_bytes_per_network);
        (
            under_pressure(self.max_per_network, e.anonymous.count, max),
            under_pressure(self.max_bytes_per_network, e.anonymous.bytes, max_bytes),
        )
    }

    /// Whether `size` more bytes (and one more key when `new_key`) fit for
    /// `caller`. Nothing is evicted. An empty caller is unscoped
    /// (`put_new`): no per-caller share. Past half of the store, the shares
    /// shrink with the room left.
    fn room(
        &self,
        e: &MemoryEntries,
        caller: &str,
        size: usize,
        new_key: bool,
    ) -> std::result::Result<(), Full> {
        let extra = usize::from(new_key);
        // A caller holding nothing has its whole share: when there is no
        // room, the store's limit answers (503), not a shrunk share.
        let (keys, bytes) = if e.count_of(caller) == 0 {
            (self.max_per_caller, self.max_bytes_per_caller)
        } else {
            self.caller_limits(e)
        };
        if !caller.is_empty()
            && ((new_key && e.count_of(caller) + 1 > keys) || e.bytes_of(caller) + size > bytes)
        {
            return Err(Full::Caller);
        }
        if let Some(net) = network_of(caller) {
            let (count, held) = e.network_held(&net);
            let (keys, bytes) = if count == 0 {
                (self.max_per_network, self.max_bytes_per_network)
            } else {
                self.network_limits(e)
            };
            if (new_key && count + 1 > keys) || held + size > bytes {
                return Err(Full::Network);
            }
        }
        if is_anonymous(caller)
            && (e.anonymous.count + extra > self.max_anonymous.max(self.max_per_network)
                || e.anonymous.bytes + size
                    > self.max_bytes_anonymous.max(self.max_bytes_per_network))
        {
            return Err(Full::Anonymous);
        }
        if e.map.len() + extra > self.max_entries || e.bytes + size > self.max_bytes {
            return Err(Full::Store);
        }
        Ok(())
    }

    /// The error for a refused new key: counted, and logged at most once a
    /// minute per kind.
    fn refuse(&self, full: Full, e: &MemoryEntries, caller: &str) -> Error {
        let reason = match full {
            Full::Caller => "caller_share",
            Full::Network => "network_share",
            Full::Anonymous => "anonymous_share",
            Full::Store => "store_full",
        };
        metrics::counter!("http_server_idempotency_store_full_total", "reason" => reason)
            .increment(1);
        let now = Instant::now();
        let log = {
            let mut warned = self.warned.lock().unwrap_or_else(|p| p.into_inner());
            let slot = &mut warned[full as usize];
            let due = slot.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60));
            if due {
                *slot = Some(now);
            }
            due
        };
        match full {
            Full::Caller => {
                if log {
                    tracing::warn!(
                        caller,
                        keys = e.count_of(caller),
                        bytes = e.bytes_of(caller),
                        max_entries_per_caller = self.max_per_caller,
                        max_memory_bytes_per_caller = self.max_bytes_per_caller,
                        "idempotency: a caller holds its whole share of the memory store; its new keys get 429 until its keys expire \
                         (kept keys are never evicted early). Raise http.idempotency.max_entries_per_caller / \
                         max_memory_bytes_per_caller, or use the shared store (http.idempotency.store = \"redis\")"
                    );
                }
                Error::too_many_requests(
                    "this caller holds too many Idempotency-Keys at the moment: retry later with the same key",
                )
            }
            Full::Network => {
                if log {
                    let net = network_of(caller).unwrap_or_default();
                    let (keys, bytes) = e.network_held(&net);
                    tracing::warn!(
                        network = %net,
                        keys,
                        bytes,
                        max_entries = self.max_per_network,
                        max_memory_bytes = self.max_bytes_per_network,
                        "idempotency: the anonymous callers of one network hold a tenth of the memory store; \
                         their new keys get 429 until their keys expire (kept keys are never evicted early). \
                         Require authentication on such endpoints, or use the shared store (http.idempotency.store = \"redis\")"
                    );
                }
                Error::too_many_requests(
                    "the clients of this network hold too many Idempotency-Keys at the moment: retry later with the same key",
                )
            }
            Full::Anonymous => {
                if log {
                    tracing::warn!(
                        keys = e.anonymous.count,
                        bytes = e.anonymous.bytes,
                        max_entries = self.max_anonymous,
                        max_memory_bytes = self.max_bytes_anonymous,
                        "idempotency: anonymous callers hold half of the memory store; their new keys get 429 \
                         until their keys expire (the other half stays for authenticated callers). \
                         Require authentication on such endpoints, or use the shared store (http.idempotency.store = \"redis\")"
                    );
                }
                Error::too_many_requests(
                    "anonymous clients hold too many Idempotency-Keys at the moment: retry later with the same key, or authenticate",
                )
            }
            Full::Store => {
                if log {
                    tracing::warn!(
                        keys = e.map.len(),
                        bytes = e.bytes,
                        max_entries = self.max_entries,
                        max_memory_bytes = self.max_bytes,
                        "idempotency: the memory store is full; new Idempotency-Keys get 503 until keys expire \
                         (kept keys are never evicted early, requests without a key are not affected). \
                         Use the shared store (http.idempotency.store = \"redis\"), or raise \
                         http.idempotency.max_entries / max_memory_bytes"
                    );
                }
                Error::unavailable("the idempotency store is full")
            }
        }
    }
}

impl Default for MemoryIdempotencyStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_MEMORY_BYTES)
    }
}

/// Default of `max_entries` of the memory store.
const DEFAULT_MAX_ENTRIES: usize = 100_000;
/// Default of `max_memory_bytes` of the memory store.
const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

impl IdempotencyStore for MemoryIdempotencyStore {
    fn put_new<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        self.put_new_for("", key, value, ttl)
    }

    fn put_new_for<'a>(
        &'a self,
        caller: &'a str,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(v) = e.live(key, now) {
                return Ok(Some(v.clone()));
            }
            e.purge(now);
            if let Err(full) = self.room(&e, caller, cost(key, value), true) {
                return Err(self.refuse(full, &e, caller));
            }
            e.insert(key, caller, value, now + ttl);
            Ok(None)
        })
    }

    fn replace<'a>(
        &'a self,
        key: &'a str,
        current: &'a [u8],
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            if e.live(key, now).is_none_or(|v| v.as_slice() != current) {
                return Ok(());
            }
            let grows = value.len().saturating_sub(current.len());
            let caller = e
                .map
                .get(key)
                .map(|en| en.caller.clone())
                .unwrap_or_default();
            if grows > 0 {
                e.purge(now);
                // Nothing is evicted for a larger value either: the caller
                // keeps the key without the response (`Unkept`).
                if self.room(&e, &caller, grows, false).is_err() {
                    return Err(Error::too_large(
                        "no room to keep this response in the idempotency store",
                    ));
                }
            }
            e.insert(key, &caller, value, now + ttl);
            Ok(())
        })
    }

    fn remove<'a>(&'a self, key: &'a str, current: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            if e.map
                .get(key)
                .is_some_and(|en| en.value.as_slice() == current)
            {
                e.remove_key(key);
            }
            Ok(())
        })
    }

    fn retry_after(&self, caller: &str) -> Option<Duration> {
        let now = Instant::now();
        let e = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        // A caller below its share waits for its network's next key, a
        // network below its share for the next anonymous key.
        let below = e.count_of(caller) < self.caller_limits(&e).0;
        let network = network_of(caller).filter(|_| below);
        let network_full = network
            .as_ref()
            .is_some_and(|net| e.network_held(net).0 >= self.network_limits(&e).0);
        let until = match network {
            Some(net) if network_full => e
                .networks
                .get(&net)
                .and_then(|n| n.expiry.first())
                .map(|(until, _)| *until),
            _ if below && is_anonymous(caller) => {
                e.anonymous.expiry.first().map(|(until, _)| *until)
            }
            _ => e.next_expiry((!caller.is_empty()).then_some(caller)),
        }?;
        Some(until.saturating_duration_since(now))
    }
}

/// The store and limits of `[http.idempotency]`, used by every
/// `#[idempotent]` endpoint.
#[derive(Clone)]
pub struct IdempotencyKeys {
    store: Arc<dyn IdempotencyStore>,
    max_response_bytes: usize,
    /// How long a running request holds its key: past the request timeout,
    /// so a crashed instance does not block the key for good.
    lock_ttl: Duration,
    /// Most request body bytes read to fingerprint a request.
    max_request_bytes: usize,
    /// Network size of an anonymous IPv6 caller for the per-caller quotas.
    ipv6_prefix: u8,
}

impl IdempotencyKeys {
    /// Keys in `store`; responses up to `max_response_bytes` are kept, a
    /// running request holds its key at most `lock_ttl`.
    pub fn new(
        store: Arc<dyn IdempotencyStore>,
        max_response_bytes: usize,
        lock_ttl: Duration,
    ) -> Self {
        Self {
            store,
            max_response_bytes,
            lock_ttl,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            ipv6_prefix: IPV6_PREFIX,
        }
    }

    /// Reads at most `max` request body bytes to fingerprint a request
    /// (default 1 MiB, `http.max_body_bytes` when configured), whatever
    /// larger limit the request has (an upload's): larger bodies get `413`.
    pub fn max_request_bytes(mut self, max: usize) -> Self {
        self.max_request_bytes = max.max(1);
        self
    }

    /// Counts the keys of anonymous IPv6 callers per `/bits` network for
    /// the per-caller quotas (default 64, as `http.rate_limit.ipv6_prefix`).
    pub fn ipv6_prefix(mut self, bits: u8) -> Self {
        self.ipv6_prefix = bits.clamp(1, 128);
        self
    }
}

/// Default of `max_request_bytes` (and of `http.max_body_bytes`).
const DEFAULT_MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Default network size of an anonymous IPv6 caller (as the rate limiter).
const IPV6_PREFIX: u8 = 64;

/// What a key holds (encoded as bytes for the store).
#[derive(Debug, PartialEq)]
enum Record {
    /// A request runs; `nonce` tells this claim from an older one.
    Running { fingerprint: [u8; 32], nonce: u64 },
    /// The request ran; its response was kept.
    Done {
        fingerprint: [u8; 32],
        status: u16,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    },
    /// The request ran; its response was too large to keep.
    Unkept { fingerprint: [u8; 32] },
}

const VERSION: u8 = 1;

impl Record {
    fn fingerprint(&self) -> &[u8; 32] {
        match self {
            Record::Running { fingerprint, .. }
            | Record::Done { fingerprint, .. }
            | Record::Unkept { fingerprint } => fingerprint,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        match self {
            Record::Running { fingerprint, nonce } => {
                out.push(0);
                out.extend_from_slice(fingerprint);
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            Record::Done {
                fingerprint,
                status,
                headers,
                body,
            } => {
                out.push(1);
                out.extend_from_slice(fingerprint);
                out.extend_from_slice(&status.to_be_bytes());
                out.push(headers.len() as u8);
                for (name, value) in headers {
                    out.push(name.len() as u8);
                    out.extend_from_slice(name.as_bytes());
                    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                    out.extend_from_slice(value);
                }
                out.extend_from_slice(body);
            }
            Record::Unkept { fingerprint } => {
                out.push(2);
                out.extend_from_slice(fingerprint);
            }
        }
        out
    }

    fn decode(bytes: &[u8]) -> Option<Record> {
        let mut r = Reader(bytes);
        if r.take(1)?[0] != VERSION {
            return None;
        }
        let kind = r.take(1)?[0];
        let fingerprint: [u8; 32] = r.take(32)?.try_into().ok()?;
        let record = match kind {
            0 => Record::Running {
                fingerprint,
                nonce: u64::from_be_bytes(r.take(8)?.try_into().ok()?),
            },
            1 => {
                let status = u16::from_be_bytes(r.take(2)?.try_into().ok()?);
                let count = r.take(1)?[0];
                let mut headers = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let n = r.take(1)?[0] as usize;
                    let name = String::from_utf8(r.take(n)?.to_vec()).ok()?;
                    let len = u16::from_be_bytes(r.take(2)?.try_into().ok()?) as usize;
                    headers.push((name, r.take(len)?.to_vec()));
                }
                Record::Done {
                    fingerprint,
                    status,
                    headers,
                    body: r.0.to_vec(),
                }
            }
            2 => Record::Unkept { fingerprint },
            _ => return None,
        };
        Some(record)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
}

/// The key of the header: `Ok(None)` without one, `Err` with the reason it
/// is refused.
fn header_key(headers: &HeaderMap) -> std::result::Result<Option<String>, &'static str> {
    let mut values = headers.get_all(IDEMPOTENCY_KEY).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("send one Idempotency-Key header, not several");
    }
    let mut bytes = value.as_bytes();
    // A structured-field string (`"…"`), as in the draft, or the bare value.
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        bytes = &bytes[1..bytes.len() - 1];
    }
    if bytes.is_empty() || bytes.len() > MAX_KEY_LEN {
        return Err(
            "the Idempotency-Key must have 1 to 255 characters: use a fresh UUID per operation",
        );
    }
    if bytes
        .iter()
        .any(|b| !(0x20..=0x7e).contains(b) || *b == b'"' || *b == b'\\')
    {
        return Err(
            "the Idempotency-Key may only contain visible ASCII characters: use a fresh UUID per operation",
        );
    }
    Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
}

/// Who the key belongs to: `(scope, quota)`. The scope is the principal
/// (where its identity comes from, see [`identity_source`], its tenant and
/// subject) or, for anonymous requests, the client address; the
/// quota is counted per scope too, except for an anonymous IPv6 client: per
/// `/ipv6_prefix` network, so a client cannot get a fresh quota from each
/// address of its network. `None` when neither is known.
fn caller(req: &Request, ipv6_prefix: u8) -> Option<(String, String)> {
    if let Some(p) = req.extensions().get::<Principal>() {
        let tenant = p.tenant.as_deref().unwrap_or("");
        let source = identity_source(p);
        let scope = format!(
            "principal:{}:{source}:{}:{tenant}:{}",
            source.len(),
            tenant.len(),
            p.subject
        );
        return Some((scope.clone(), scope));
    }
    req.extensions()
        .get::<phurax_web::hardening::ClientIp>()
        .map(|ip| address_caller(ip.0, ipv6_prefix))
}

/// Where a principal's identity comes from: the verified token issuer
/// (`iss`), else the authenticator (`auth` claim: an API key, ...), else a
/// client certificate (`mtls`). The issuer comes first, so a token's own
/// `auth` claim cannot pass for another source. The same subject from two sources (two identity
/// providers, an API key with an operator-chosen subject) is two callers,
/// whose keys never meet.
fn identity_source(p: &Principal) -> String {
    let claim = |name: &str| p.claims.get(name).and_then(serde_json::Value::as_str);
    if let Some(iss) = claim("iss") {
        format!("iss={iss}")
    } else if let Some(auth) = claim("auth") {
        format!("auth={auth}")
    } else if p.claims.get("mtls").is_some() {
        "mtls".to_string()
    } else {
        String::new()
    }
}

/// The scope and quota key of an anonymous client address.
fn address_caller(ip: std::net::IpAddr, ipv6_prefix: u8) -> (String, String) {
    use std::net::IpAddr;
    let ip = ip.to_canonical();
    let quota = match ip {
        IpAddr::V4(v4) => format!("address:{v4}"),
        IpAddr::V6(v6) => {
            let bits = u32::from(ipv6_prefix.clamp(1, 128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            let net = std::net::Ipv6Addr::from(u128::from(v6) & mask);
            format!("network:{net}/{bits}")
        }
    };
    (format!("address:{ip}"), quota)
}

fn hash_fields(fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for f in fields {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn nonce() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default();
    nanos ^ COUNTER.fetch_add(1, Ordering::Relaxed).rotate_left(48) ^ u64::from(std::process::id())
}

/// How long a client error (`4xx`) of an anonymous caller is kept, at most
/// (the endpoint's `ttl_secs` when shorter). Any request gets a `4xx` (an
/// empty body, a missing field), so keeping them for `ttl_secs` (24 hours)
/// let anonymous clients from a few dozen networks fill the anonymous half
/// of the store with answers that cost them nothing. A retry within these
/// minutes still gets the answer back; a later one runs again and gets the
/// same refusal. Successful answers and every answer to a principal keep
/// `ttl_secs`.
pub const ANONYMOUS_CLIENT_ERROR_TTL: Duration = Duration::from_secs(300);

/// How long a response with `status` to `quota` is kept: `ttl`, shorter
/// for a client error of an anonymous caller (see
/// [`ANONYMOUS_CLIENT_ERROR_TTL`]). Both stores get the shorter ttl, so
/// their anonymous shares are freed as early.
fn kept_for(status: StatusCode, quota: &str, ttl: Duration) -> Duration {
    if status.is_client_error() && is_anonymous(quota) {
        ttl.min(ANONYMOUS_CLIENT_ERROR_TTL)
    } else {
        ttl
    }
}

/// Statuses that ask the client to try again: never kept.
fn kept(status: StatusCode) -> bool {
    !(status.is_server_error()
        || matches!(status.as_u16(), 408 | 409 | 425 | 429)
        || status.is_informational())
}

fn problem(status: StatusCode, detail: &str) -> Response {
    Problem::new(status, Some(detail.to_string())).into_response()
}

fn count(outcome: &'static str) {
    metrics::counter!("http_server_idempotency_total", "outcome" => outcome).increment(1);
}

fn unavailable(e: &Error) -> Response {
    tracing::warn!(error = %e, "idempotency store unavailable: request refused");
    count("unavailable");
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "idempotent requests are unavailable at the moment: retry later with the same Idempotency-Key",
    )
}

/// Sets `Retry-After` (whole seconds, at least 1) when the store knows it.
fn retry_after(res: &mut Response, after: Option<Duration>) {
    if let Some(after) = after {
        let secs = after.as_secs() + u64::from(after.subsec_nanos() > 0);
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
    }
}

/// A key held by a running request; released when dropped unless the
/// response was stored (cancelled or panicked requests free their key).
struct Held {
    store: Arc<dyn IdempotencyStore>,
    /// The quota the key was stored for (`put_new_for`).
    caller: String,
    key: String,
    value: Vec<u8>,
    armed: bool,
}

impl Held {
    async fn release(mut self) {
        self.armed = false;
        if let Err(e) = self
            .store
            .remove_for(&self.caller, &self.key, &self.value)
            .await
        {
            tracing::warn!(error = %e, "idempotency: releasing a key failed; it expires on its own");
        }
    }

    /// Records the outcome for `ttl`. Runs in its own task, so a request
    /// cancelled now does not leave only the short running claim behind
    /// (whose expiry would let a retry run the request again), and tries
    /// again on a store error while the claim still holds.
    async fn complete(mut self, record: &Record, ttl: Duration) {
        self.armed = false;
        let value = record.encode();
        let unkept = Record::Unkept {
            fingerprint: *record.fingerprint(),
        }
        .encode();
        let (store, caller, key, current) = (
            self.store.clone(),
            std::mem::take(&mut self.caller),
            std::mem::take(&mut self.key),
            std::mem::take(&mut self.value),
        );
        let task = tokio::spawn(async move {
            let mut last = None;
            for wait in [0, 50, 250, 1000] {
                if wait > 0 {
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
                match record_outcome(&*store, &caller, &key, &current, &value, &unkept, ttl).await {
                    Ok(()) => return,
                    Err(e) => last = Some(e),
                }
            }
            count("complete_failed");
            if let Some(e) = last {
                tracing::error!(error = %e, "idempotency: recording a response failed; the running claim expires on its own and a retry then runs the request again");
            }
        });
        let _ = task.await;
    }
}

/// Replaces the claim `current` with `value` (with `unkept` when the store
/// refuses `value`), then checks that the key holds it: a store's replace
/// does nothing when the claim is gone (it expired while the request ran),
/// and then the outcome is stored as a new key, if the key is still free.
async fn record_outcome(
    store: &dyn IdempotencyStore,
    caller: &str,
    key: &str,
    current: &[u8],
    value: &[u8],
    unkept: &[u8],
    ttl: Duration,
) -> Result<()> {
    let stored = match store.replace_for(caller, key, current, value, ttl).await {
        Ok(()) => value,
        Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            // Too large for the store: keep the key used, without response.
            store.replace_for(caller, key, current, unkept, ttl).await?;
            unkept
        }
        Err(e) => return Err(e),
    };
    match store.put_new_for(caller, key, stored, ttl).await? {
        Some(held) if held == stored => Ok(()),
        // The replace did not happen although the claim holds: try again.
        Some(held) if held == current => Err(Error::unavailable(
            "the idempotency store did not record the response",
        )),
        None => {
            tracing::warn!(
                "idempotency: the running claim expired before the request completed; its response is kept now \
                 (raise http.request_timeout_secs' margin or make the handler faster)"
            );
            Ok(())
        }
        Some(_) => {
            count("claim_lost");
            tracing::warn!(
                "idempotency: the running claim expired before the request completed, and a retry took the key: \
                 the request may have run twice"
            );
            Ok(())
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let (store, caller, key, value) = (
                self.store.clone(),
                std::mem::take(&mut self.caller),
                std::mem::take(&mut self.key),
                std::mem::take(&mut self.value),
            );
            rt.spawn(async move {
                let _ = store.remove_for(&caller, &key, &value).await;
            });
        }
    }
}

/// A body that sends `head` first, then `rest`.
struct Prefixed {
    head: Option<Bytes>,
    rest: Body,
}

impl HttpBody for Prefixed {
    type Data = Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Bytes>, phurax_http::Error>>> {
        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(head))));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }
}

enum Buffered {
    /// The whole body, within the limit.
    Complete(Bytes),
    /// Over the limit: the body as it is sent.
    TooLarge(Body),
}

async fn buffer(mut body: Body, max: usize) -> std::result::Result<Buffered, phurax_http::Error> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        if let Ok(data) = frame?.into_data() {
            buf.extend_from_slice(&data);
            if buf.len() > max {
                return Ok(Buffered::TooLarge(Body::new(Prefixed {
                    head: Some(Bytes::from(buf)),
                    rest: body,
                })));
            }
        }
    }
    Ok(Buffered::Complete(Bytes::from(buf)))
}

/// The stored response. Only the [`KEPT_HEADERS`] are sent: a record
/// written to a shared store by someone else never sets a cookie or any
/// other header. (The Redis store seals its records for their key: bound
/// to the namespace and, with `app.store_secret`, an HMAC, so a Redis
/// writer without the secret cannot plant one; a custom
/// [`IdempotencyStore`] must protect its values itself.)
fn replay(status: u16, headers: Vec<(String, Vec<u8>)>, body: Vec<u8>) -> Response {
    let mut res = Response::new(Body::from(body));
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    for (name, value) in headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&value),
        ) && KEPT_HEADERS.contains(&n)
        {
            res.headers_mut().append(n, v);
        }
    }
    res.headers_mut().insert(
        HeaderName::from_static(IDEMPOTENT_REPLAYED),
        HeaderValue::from_static("true"),
    );
    res
}

fn fallback_keys() -> IdempotencyKeys {
    static KEYS: std::sync::OnceLock<IdempotencyKeys> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        IdempotencyKeys::new(
            Arc::new(MemoryIdempotencyStore::default()),
            1024 * 1024,
            Duration::from_secs(60),
        )
    })
    .clone()
}

/// The `#[idempotent]` of one endpoint (generated code).
#[doc(hidden)]
pub async fn __endpoint(
    action: &'static str,
    route: &'static str,
    rule: EndpointIdempotency,
    req: Request,
    next: Next,
) -> Response {
    let key = match header_key(req.headers()) {
        Ok(Some(k)) => k,
        Ok(None) if rule.required => {
            return problem(
                StatusCode::BAD_REQUEST,
                "this endpoint needs an Idempotency-Key header: a fresh UUID per operation, sent again unchanged on retries",
            );
        }
        Ok(None) => return next.run(req).await,
        Err(reason) => return problem(StatusCode::BAD_REQUEST, reason),
    };
    let keys = req
        .extensions()
        .get::<IdempotencyKeys>()
        .cloned()
        .unwrap_or_else(fallback_keys);
    let Some((caller, quota)) = caller(&req, keys.ipv6_prefix) else {
        // Anonymous, and no client address (a server without one): no scope
        // to keep a response in that only this caller could read. Running
        // the request anyway would run every retry again, which is what the
        // client's key asks to prevent: refused instead.
        tracing::warn!(
            endpoint = action,
            "idempotency: an anonymous request with an Idempotency-Key has no client address, refused with 503 \
             (serve the app with phurax's server, or with `phurax::http::serve(..).connect_info()`, so the \
             client address is known; or require authentication on this endpoint)"
        );
        count("no_scope");
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "idempotent requests without authentication are unavailable on this server: authenticate, or retry later",
        );
    };
    // The endpoint's own body limit, never the larger upload limit a
    // request gets by declaring `multipart/form-data`: this layer buffers
    // the body before any extractor could refuse it.
    let max_body =
        phurax_web::hardening::MaxBodyBytes::limit(req.extensions(), keys.max_request_bytes);
    let (parts, body) = req.into_parts();
    let Ok(bytes) = phurax_http::body::to_bytes(body, max_body).await else {
        return problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("the request body is larger than {max_body} bytes"),
        );
    };
    let target = parts
        .uri
        .path_and_query()
        .map_or(parts.uri.path(), |pq| pq.as_str());
    let fingerprint = hash_fields(&[target.as_bytes(), &bytes]);
    let store_key = hex(&hash_fields(&[
        action.as_bytes(),
        route.as_bytes(),
        parts.method.as_str().as_bytes(),
        caller.as_bytes(),
        key.as_bytes(),
    ]));

    let running = Record::Running {
        fingerprint,
        nonce: nonce(),
    }
    .encode();
    let held = match keys
        .store
        .put_new_for(&quota, &store_key, &running, keys.lock_ttl)
        .await
    {
        Err(e) if e.status() == StatusCode::TOO_MANY_REQUESTS => {
            // This caller holds its share of keys: only its new keys wait.
            count("caller_full");
            tracing::debug!(endpoint = action, error = %e, "idempotency: caller over its share");
            let mut res = problem(
                StatusCode::TOO_MANY_REQUESTS,
                "too many Idempotency-Keys of this caller are kept at the moment: retry later with the same key",
            );
            retry_after(&mut res, keys.store.retry_after(&quota));
            return res;
        }
        Err(e) => {
            let mut res = unavailable(&e);
            retry_after(&mut res, keys.store.retry_after(""));
            return res;
        }
        Ok(Some(existing)) => {
            let Some(record) = Record::decode(&existing) else {
                return unavailable(&Error::unavailable("unreadable idempotency record"));
            };
            if record.fingerprint() != &fingerprint {
                count("mismatch");
                tracing::debug!(
                    endpoint = action,
                    "idempotency: key reused for another request"
                );
                return problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "this Idempotency-Key was used for a different request: send a new key for a new request",
                );
            }
            return match record {
                Record::Running { .. } => {
                    count("conflict");
                    let mut res = problem(
                        StatusCode::CONFLICT,
                        "a request with this Idempotency-Key is still being processed: retry later",
                    );
                    res.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                    res
                }
                Record::Done {
                    status,
                    headers,
                    body,
                    ..
                } => {
                    count("replayed");
                    tracing::debug!(endpoint = action, "idempotency: response replayed");
                    replay(status, headers, body)
                }
                Record::Unkept { .. } => {
                    count("unkept");
                    problem(
                        StatusCode::CONFLICT,
                        "the request with this Idempotency-Key was processed, but its response could not be kept (too large, or no room in the store): it is not sent again",
                    )
                }
            };
        }
        Ok(None) => Held {
            store: keys.store.clone(),
            caller: quota,
            key: store_key,
            value: running,
            armed: true,
        },
    };

    let res = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    if !kept(res.status()) {
        held.release().await;
        return res;
    }
    let ttl = kept_for(
        res.status(),
        &held.caller,
        Duration::from_secs(rule.ttl_secs.max(1)),
    );
    let (res_parts, body) = res.into_parts();
    match buffer(body, keys.max_response_bytes).await {
        Ok(Buffered::Complete(body)) => {
            let headers = KEPT_HEADERS
                .iter()
                .flat_map(|name| {
                    res_parts
                        .headers
                        .get_all(name)
                        .iter()
                        .map(|v| (name.as_str().to_string(), v.as_bytes().to_vec()))
                })
                .filter(|(_, v)| v.len() <= u16::MAX as usize)
                .take(u8::MAX as usize)
                .collect();
            let record = Record::Done {
                fingerprint,
                status: res_parts.status.as_u16(),
                headers,
                body: body.to_vec(),
            };
            held.complete(&record, ttl).await;
            Response::from_parts(res_parts, Body::from(body))
        }
        Ok(Buffered::TooLarge(body)) => {
            tracing::warn!(
                endpoint = action,
                max_response_bytes = keys.max_response_bytes,
                "idempotency: response too large to keep; a retry gets 409 (raise http.idempotency.max_response_bytes or return less)"
            );
            held.complete(&Record::Unkept { fingerprint }, ttl).await;
            Response::from_parts(res_parts, body)
        }
        Err(e) => {
            // The body failed while it was read: nothing reliable to keep.
            tracing::warn!(endpoint = action, error = %e, "idempotency: response body failed");
            held.release().await;
            problem(StatusCode::INTERNAL_SERVER_ERROR, "the response failed")
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct IdempotencyConfig {
    store: String,
    max_response_bytes: usize,
    max_entries: usize,
    max_entries_per_caller: Option<usize>,
    max_memory_bytes: usize,
    max_memory_bytes_per_caller: Option<usize>,
    max_request_bytes: Option<usize>,
    /// Redis store: most bytes held in total (`0`: no bound).
    #[cfg_attr(not(feature = "redis"), allow(dead_code))]
    max_redis_bytes: Option<usize>,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            store: "memory".into(),
            max_response_bytes: 1024 * 1024,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entries_per_caller: None,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_memory_bytes_per_caller: None,
            max_request_bytes: None,
            max_redis_bytes: None,
        }
    }
}

/// Registers [`IdempotencyKeys`] from `[http.idempotency]`.
#[derive(Default)]
pub(crate) struct IdempotencyKeyExtension;

#[async_trait]
impl Extension for IdempotencyKeyExtension {
    fn name(&self) -> &'static str {
        "idempotency-key"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let cfg: IdempotencyConfig = config.get_section("http.idempotency")?;
        if cfg.max_response_bytes == 0 {
            return Err(Error::config(
                "http.idempotency.max_response_bytes must be at least 1 (default 1048576)",
            ));
        }
        if cfg.max_entries == 0 || cfg.max_memory_bytes == 0 {
            return Err(Error::config(
                "http.idempotency.max_entries and max_memory_bytes must be at least 1 (defaults 100000 and 67108864)",
            ));
        }
        let store: Arc<dyn IdempotencyStore> = match cfg.store.as_str() {
            "memory" => {
                let mut store = MemoryIdempotencyStore::new(cfg.max_entries, cfg.max_memory_bytes);
                if let Some(max) = cfg.max_entries_per_caller {
                    if max == 0 {
                        return Err(Error::config(
                            "http.idempotency.max_entries_per_caller must be at least 1 (default: a hundredth of max_entries, at least 100)",
                        ));
                    }
                    store = store.max_per_caller(max);
                }
                if let Some(max) = cfg.max_memory_bytes_per_caller {
                    if max == 0 {
                        return Err(Error::config(
                            "http.idempotency.max_memory_bytes_per_caller must be at least 1 (default: a hundredth of max_memory_bytes, at least 64 KiB)",
                        ));
                    }
                    store = store.max_bytes_per_caller(max);
                }
                // The share stays a fraction of the store, so filling it
                // takes hundreds of callers whatever the response size:
                // a response larger than what is left of its caller's share
                // is sent but not kept (a retry gets 409, never a second
                // run).
                let (_, bytes) = store.caller_share();
                if cfg.max_response_bytes.saturating_add(ENTRY_OVERHEAD + 1024) > bytes {
                    tracing::info!(
                        max_response_bytes = cfg.max_response_bytes,
                        max_memory_bytes_per_caller = bytes,
                        "idempotency: responses larger than a caller's share of the memory store are sent \
                         but not kept: a retry with the same key gets 409 instead of the response. Raise \
                         http.idempotency.max_memory_bytes_per_caller (and max_memory_bytes) to keep them"
                    );
                }
                if !config.profile().is_dev_or_test() {
                    let (keys, bytes) = store.caller_share();
                    tracing::warn!(
                        max_entries = cfg.max_entries,
                        max_memory_bytes = cfg.max_memory_bytes,
                        max_entries_per_caller = keys,
                        max_memory_bytes_per_caller = bytes,
                        "idempotency: http.idempotency.store = \"memory\" keeps keys in this instance only, \
                         and a kept key is never evicted early: a few hundred authenticated callers \
                         fill it (anonymous callers at most half), and then new Idempotency-Keys get 503 until keys expire. For endpoints with side \
                         effects (payments, orders) use the shared store (http.idempotency.store = \"redis\")"
                    );
                }
                Arc::new(store)
            }
            "redis" => redis_store(container)?,
            other => {
                return Err(Error::config(format!(
                    "http.idempotency.store: `{other}` is unknown (use \"memory\" or \"redis\")"
                )));
            }
        };
        // A running request holds its key past the request timeout (which
        // cancels it and so releases the key); without a timeout, 10 minutes.
        let timeout: u64 = config.get_or("http.request_timeout_secs", 30u64)?;
        let lock_ttl = if timeout > 0 {
            Duration::from_secs(timeout + 30)
        } else {
            Duration::from_secs(600)
        };
        let max_request_bytes = match cfg.max_request_bytes {
            Some(0) => {
                return Err(Error::config(
                    "http.idempotency.max_request_bytes must be at least 1 (default: http.max_body_bytes)",
                ));
            }
            Some(max) => max,
            None => config.get_or("http.max_body_bytes", DEFAULT_MAX_REQUEST_BYTES)?,
        };
        let ipv6_prefix: u8 = config.get_or("http.rate_limit.ipv6_prefix", IPV6_PREFIX)?;
        container.insert(
            IdempotencyKeys::new(store, cfg.max_response_bytes, lock_ttl)
                .max_request_bytes(max_request_bytes)
                .ipv6_prefix(ipv6_prefix),
        );
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let keys = container
            .try_get::<IdempotencyKeys>()
            .ok_or_else(|| Error::Injection("idempotency keys missing".into()))?;
        Ok(router.layer(phurax_http::Extension((*keys).clone())))
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn IdempotencyStore>> {
    Err(Error::config(
        "http.idempotency.store = \"redis\" needs the `redis` feature of phurax (`cargo-phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container) -> Result<Arc<dyn IdempotencyStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config(
            "http.idempotency.store = \"redis\" needs the redis extension (`[redis] url`)",
        )
    })?;
    Ok(Arc::new(redis_store::RedisIdempotencyStore {
        conn: redis.connection(),
        namespace: crate::namespace::app_namespace(container.config())?,
        shares: redis_shares(container.config())?,
        // As for sessions: in prod a record a Redis writer could plant (a
        // response replayed to a caller) needs the HMAC of app.store_secret.
        binding: crate::namespace::Binding::load_for(
            container.config(),
            "idempotency records (http.idempotency.store = \"redis\")",
        )?,
    }))
}

/// Default of `max_redis_bytes`: 1 GiB.
#[cfg(feature = "redis")]
const DEFAULT_MAX_REDIS_BYTES: usize = 1024 * 1024 * 1024;

/// The keys and bytes one caller, the anonymous callers of one network,
/// all anonymous callers and the whole store may hold in Redis.
#[cfg(feature = "redis")]
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RedisShares {
    max_per_caller: usize,
    max_bytes_per_caller: usize,
    max_per_network: usize,
    max_bytes_per_network: usize,
    /// All bytes (`max_redis_bytes`, 0: no bound but Redis' own memory).
    max_bytes: usize,
}

/// The shares of the Redis store: those of the memory store for a caller
/// (`max_entries_per_caller`, `max_memory_bytes_per_caller`: a hundredth
/// of `max_entries` / `max_memory_bytes`) and a network (a tenth), and
/// `max_redis_bytes` in total (default 1 GiB, `0` for no bound but Redis'
/// own memory), of which anonymous callers hold at most half.
#[cfg(feature = "redis")]
fn redis_shares(config: &phurax_core::Config) -> Result<RedisShares> {
    let cfg: IdempotencyConfig = config.get_section("http.idempotency")?;
    let max_entries = cfg.max_entries.max(1);
    let max_memory = cfg.max_memory_bytes.max(1);
    let per_caller = match cfg.max_entries_per_caller {
        Some(0) => {
            return Err(Error::config(
                "http.idempotency.max_entries_per_caller must be at least 1 (default: a hundredth of max_entries, at least 100)",
            ));
        }
        Some(max) => max.min(max_entries),
        None => default_share(max_entries, MIN_ENTRIES_PER_CALLER),
    };
    let bytes_per_caller = match cfg.max_memory_bytes_per_caller {
        Some(0) => {
            return Err(Error::config(
                "http.idempotency.max_memory_bytes_per_caller must be at least 1 (default: a hundredth of max_memory_bytes, at least 64 KiB)",
            ));
        }
        Some(max) => max.min(max_memory),
        None => default_share(max_memory, MIN_BYTES_PER_CALLER),
    };
    Ok(RedisShares {
        max_per_caller: per_caller,
        max_bytes_per_caller: bytes_per_caller,
        max_per_network: (max_entries / 10).max(per_caller),
        max_bytes_per_network: (max_memory / 10).max(bytes_per_caller),
        max_bytes: cfg.max_redis_bytes.unwrap_or(DEFAULT_MAX_REDIS_BYTES),
    })
}

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};

    use super::{IdempotencyStore, RedisShares};
    use crate::namespace::Binding;

    /// Keys in Redis, shared by all instances of this application. The key
    /// names are SHA-256 hashes (of caller, endpoint and client key), never
    /// the ids, in the application's namespace: another application on the
    /// same Redis never replays this one's responses.
    ///
    /// As in the memory store, one caller holds at most its share of keys
    /// and bytes, the anonymous callers of one network (see
    /// [`network_of`](super::network_of)) theirs, all anonymous callers at
    /// most half of `max_redis_bytes`, and the store `max_redis_bytes`:
    /// past a share new keys get `429`, past the total `503`, until keys
    /// expire; a response that does not fit is sent but not kept. Each
    /// quota is a sorted set (key name by expiry) and a hash (key name to
    /// bytes, `#` the sum), updated in the same script as the key.
    ///
    /// Records are sealed for their key ([`seal_record`]): bound to the
    /// namespace and, with `app.store_secret`, an HMAC. A record this
    /// application did not seal for the key (written by someone else with
    /// access to the Redis, moved from another key, from before the seal,
    /// or under another secret) is never replayed: it is deleted and the
    /// key counts as free, so the request runs.
    pub(super) struct RedisIdempotencyStore {
        pub(super) conn: ConnectionManager,
        pub(super) namespace: String,
        pub(super) shares: RedisShares,
        pub(super) binding: Binding,
    }

    /// `value` as stored under the Redis key `key`: sealed by `binding`.
    /// Deterministic, so the compare-and-set scripts can compare it.
    pub(super) fn seal_record(binding: &Binding, key: &str, value: &[u8]) -> Vec<u8> {
        binding.seal(key, value)
    }

    /// The record stored under the Redis key `key`, `None` if this
    /// application did not seal it for that key.
    pub(super) fn open_record(binding: &Binding, key: &str, stored: &[u8]) -> Option<Vec<u8>> {
        binding.open(key, stored)
    }

    pub(super) fn redis_key(namespace: &str, key: &str) -> String {
        format!("phurax:{namespace}:idem:{key}")
    }

    /// What a quota counts.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub(super) enum Kind {
        Caller,
        Network,
        Anonymous,
        Store,
    }

    /// One quota: its sorted set and hash, its shares (0: no bound).
    #[derive(Debug, Clone, PartialEq)]
    pub(super) struct Quota {
        pub(super) set: String,
        pub(super) sizes: String,
        pub(super) max_keys: usize,
        pub(super) max_bytes: usize,
        pub(super) kind: Kind,
    }

    fn quota(
        namespace: &str,
        name: &str,
        who: &str,
        keys: usize,
        bytes: usize,
        kind: Kind,
    ) -> Quota {
        let id = super::hex(&super::hash_fields(&[who.as_bytes()]));
        Quota {
            set: format!("phurax:{namespace}:idem-{name}:{id}"),
            sizes: format!("phurax:{namespace}:idem-{name}-bytes:{id}"),
            max_keys: keys,
            max_bytes: bytes,
            kind,
        }
    }

    /// The quotas a key of `caller` counts in (none for `""`): the
    /// caller's (a hash, never the caller), its network's and all
    /// anonymous callers' for an anonymous caller, and the store's.
    pub(super) fn quota_keys(namespace: &str, caller: &str, shares: &RedisShares) -> Vec<Quota> {
        if caller.is_empty() {
            return Vec::new();
        }
        let mut quotas = vec![quota(
            namespace,
            "caller",
            caller,
            shares.max_per_caller,
            shares.max_bytes_per_caller,
            Kind::Caller,
        )];
        if let Some(net) = super::network_of(caller) {
            quotas.push(quota(
                namespace,
                "network",
                &net,
                shares.max_per_network,
                shares.max_bytes_per_network,
                Kind::Network,
            ));
        }
        if super::is_anonymous(caller) && shares.max_bytes > 0 {
            quotas.push(quota(
                namespace,
                "all",
                "anonymous",
                0,
                (shares.max_bytes / 2).max(shares.max_bytes_per_network),
                Kind::Anonymous,
            ));
        }
        if shares.max_bytes > 0 {
            quotas.push(quota(
                namespace,
                "all",
                "store",
                0,
                shares.max_bytes,
                Kind::Store,
            ));
        }
        quotas
    }

    /// What the [`put_new_for_script`] answered.
    #[derive(Debug, PartialEq)]
    pub(super) enum PutNew {
        Stored,
        Exists(Vec<u8>),
        /// Over the share of the quota at this index.
        Refused(i64),
    }

    pub(super) fn put_new_reply(v: redis::Value) -> Result<PutNew> {
        match v {
            redis::Value::Nil => Ok(PutNew::Stored),
            redis::Value::BulkString(b) => Ok(PutNew::Exists(b)),
            redis::Value::Int(i) => Ok(PutNew::Refused(i)),
            other => Err(Error::unavailable(format!(
                "unexpected reply of the idempotency store: {other:?}"
            ))),
        }
    }

    const PUT_NEW: &str = "local v = redis.call('GET', KEYS[1]) if v then return v end \
         redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2]) return false";
    const REPLACE: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
         redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3]) return 1 end return 0";
    const REMOVE: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
         return redis.call('DEL', KEYS[1]) end return 0";

    /// The Redis clock in milliseconds (the same for every instance), and
    /// the helpers of the quota scripts: KEYS[2i] is the sorted set and
    /// KEYS[2i+1] the hash of quota i.
    const COMMON: &str = "local t = redis.call('TIME') \
         local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) \
         local n = (#KEYS - 1) / 2 \
         local function purge(z, h) \
           local gone = redis.call('ZRANGEBYSCORE', z, '-inf', now) \
           for _, m in ipairs(gone) do \
             local s = redis.call('HGET', h, m) \
             if s then redis.call('HDEL', h, m) redis.call('HINCRBY', h, '#', -tonumber(s)) end end \
           redis.call('ZREMRANGEBYSCORE', z, '-inf', now) end \
         local function held(h) return tonumber(redis.call('HGET', h, '#') or '0') end \
         local function sizeof(h) return tonumber(redis.call('HGET', h, KEYS[1]) or '0') end \
         local function count(z, h, size, ttl) \
           local old = sizeof(h) \
           redis.call('ZADD', z, now + ttl, KEYS[1]) \
           redis.call('HSET', h, KEYS[1], size) \
           redis.call('HINCRBY', h, '#', size - old) \
           if redis.call('PTTL', z) < ttl then redis.call('PEXPIRE', z, ttl) end \
           if redis.call('PTTL', h) < ttl then redis.call('PEXPIRE', h, ttl) end end ";

    /// KEYS[1]: the key; KEYS[2..]: its quotas (set, hash). ARGV[1]: the
    /// value, ARGV[2]: the ttl in ms, ARGV[3]: the bytes the key counts,
    /// ARGV[2 + 2i], ARGV[3 + 2i]: the keys and bytes share of quota i (0:
    /// none). Returns the value held, nil when stored, or the index
    /// (0-based) of the quota that is full.
    pub(super) fn put_new_for_script() -> String {
        format!(
            "local v = redis.call('GET', KEYS[1]) if v then return v end \
             {COMMON} local ttl = tonumber(ARGV[2]) local size = tonumber(ARGV[3]) \
             for i = 1, n do \
               local z, h = KEYS[2 * i], KEYS[2 * i + 1] purge(z, h) \
               local keys, bytes = tonumber(ARGV[2 + 2 * i]), tonumber(ARGV[3 + 2 * i]) \
               if keys > 0 and redis.call('ZCARD', z) >= keys then return i - 1 end \
               if bytes > 0 and held(h) + size > bytes then return i - 1 end end \
             redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl) \
             for i = 1, n do count(KEYS[2 * i], KEYS[2 * i + 1], size, ttl) end return false"
        )
    }

    /// KEYS as [`put_new_for_script`]; ARGV[1]: current, ARGV[2]: value,
    /// ARGV[3]: ttl in ms, ARGV[4]: the bytes the key counts with `value`,
    /// ARGV[3 + 2i], ARGV[4 + 2i]: the shares of quota i. Returns 1 when
    /// replaced, 0 when the key holds something else, -1 when `value`
    /// does not fit a quota's bytes.
    pub(super) fn replace_for_script() -> String {
        format!(
            "if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end \
             {COMMON} local ttl = tonumber(ARGV[3]) local size = tonumber(ARGV[4]) \
             for i = 1, n do \
               local z, h = KEYS[2 * i], KEYS[2 * i + 1] purge(z, h) \
               local bytes = tonumber(ARGV[4 + 2 * i]) local old = sizeof(h) \
               if bytes > 0 and size > old and held(h) - old + size > bytes then return -1 end end \
             redis.call('SET', KEYS[1], ARGV[2], 'PX', ttl) \
             for i = 1, n do count(KEYS[2 * i], KEYS[2 * i + 1], size, ttl) end return 1"
        )
    }

    /// KEYS as [`put_new_for_script`]; ARGV[1]: current.
    pub(super) const REMOVE_FOR: &str = "if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end \
         redis.call('DEL', KEYS[1]) \
         for i = 2, #KEYS, 2 do \
           redis.call('ZREM', KEYS[i], KEYS[1]) \
           local s = redis.call('HGET', KEYS[i + 1], KEYS[1]) \
           if s then redis.call('HDEL', KEYS[i + 1], KEYS[1]) \
             redis.call('HINCRBY', KEYS[i + 1], '#', -tonumber(s)) end end return 1";

    fn unavailable(e: redis::RedisError) -> Error {
        tracing::warn!(error = %e, "idempotency store (Redis) unavailable");
        Error::unavailable("the idempotency store is unavailable")
    }

    fn millis(ttl: Duration) -> u64 {
        (ttl.as_millis() as u64).max(1)
    }

    impl RedisIdempotencyStore {
        /// A script call on `key` with the quotas of `caller` as KEYS.
        fn call<'s>(
            &self,
            script: &'s redis::Script,
            key: &str,
            quotas: &[Quota],
        ) -> redis::ScriptInvocation<'s> {
            let mut call = script.key(redis_key(&self.namespace, key));
            for q in quotas {
                call.key(&q.set);
                call.key(&q.sizes);
            }
            call
        }

        /// The bytes `value` counts under `key` (as in the memory store).
        fn cost(&self, key: &str, value: &[u8]) -> u64 {
            super::cost(&redis_key(&self.namespace, key), value) as u64
        }

        fn seal(&self, key: &str, value: &[u8]) -> Vec<u8> {
            seal_record(&self.binding, &redis_key(&self.namespace, key), value)
        }

        /// What a `put_new` found under `key`: the record if this
        /// application sealed it for the key; otherwise (`Err(held)`) the
        /// foreign value is logged, and the caller deletes it if it still
        /// holds `held` and tries again.
        fn found(&self, key: &str, held: Vec<u8>) -> std::result::Result<Vec<u8>, Vec<u8>> {
            match open_record(&self.binding, &redis_key(&self.namespace, key), &held) {
                Some(record) => Ok(record),
                None => {
                    tracing::warn!(
                        "idempotency: a record in Redis was not sealed by this application for its key \
                         (written by someone else, from before the seal, or under another app.store_secret); \
                         it is not replayed and the key counts as free"
                    );
                    Err(held)
                }
            }
        }

        /// Deletes `held` from `key` if the key still holds it, with the
        /// quotas of `caller` (none for `""`).
        async fn drop_foreign(&self, caller: &str, key: &str, held: &[u8]) -> Result<()> {
            let quotas = quota_keys(&self.namespace, caller, &self.shares);
            let script = redis::Script::new(REMOVE_FOR);
            let mut call = self.call(&script, key, &quotas);
            call.arg(held);
            let mut c = self.conn.clone();
            call.invoke_async::<i64>(&mut c)
                .await
                .map_err(unavailable)?;
            Ok(())
        }
    }

    /// A key that holds a foreign record after it was deleted once more:
    /// someone keeps writing it.
    fn still_foreign() -> Error {
        Error::unavailable("the idempotency store holds a record this application did not write")
    }

    impl IdempotencyStore for RedisIdempotencyStore {
        fn put_new<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let sealed = self.seal(key, value);
                for _ in 0..2 {
                    let mut c = self.conn.clone();
                    let held = redis::Script::new(PUT_NEW)
                        .key(redis_key(&self.namespace, key))
                        .arg(&sealed)
                        .arg(millis(ttl))
                        .invoke_async::<Option<Vec<u8>>>(&mut c)
                        .await
                        .map_err(unavailable)?;
                    let Some(held) = held else {
                        return Ok(None);
                    };
                    match self.found(key, held) {
                        Ok(record) => return Ok(Some(record)),
                        Err(foreign) => self.drop_foreign("", key, &foreign).await?,
                    }
                }
                Err(still_foreign())
            })
        }

        fn replace<'a>(
            &'a self,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::Script::new(REPLACE)
                    .key(redis_key(&self.namespace, key))
                    .arg(self.seal(key, current))
                    .arg(self.seal(key, value))
                    .arg(millis(ttl))
                    .invoke_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(())
            })
        }

        fn remove<'a>(&'a self, key: &'a str, current: &'a [u8]) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::Script::new(REMOVE)
                    .key(redis_key(&self.namespace, key))
                    .arg(self.seal(key, current))
                    .invoke_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(())
            })
        }

        fn put_new_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let quotas = quota_keys(&self.namespace, caller, &self.shares);
                let script = redis::Script::new(&put_new_for_script());
                let sealed = self.seal(key, value);
                for _ in 0..2 {
                    let mut call = self.call(&script, key, &quotas);
                    call.arg(&sealed)
                        .arg(millis(ttl))
                        .arg(self.cost(key, &sealed));
                    for q in &quotas {
                        call.arg(q.max_keys as u64).arg(q.max_bytes as u64);
                    }
                    let mut c = self.conn.clone();
                    let reply = call
                        .invoke_async::<redis::Value>(&mut c)
                        .await
                        .map_err(unavailable)?;
                    match put_new_reply(reply)? {
                        PutNew::Stored => return Ok(None),
                        PutNew::Exists(v) => match self.found(key, v) {
                            Ok(record) => return Ok(Some(record)),
                            Err(foreign) => self.drop_foreign(caller, key, &foreign).await?,
                        },
                        PutNew::Refused(i) => return Err(refused(i, caller, &quotas)),
                    }
                }
                Err(still_foreign())
            })
        }

        fn replace_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let quotas = quota_keys(&self.namespace, caller, &self.shares);
                let script = redis::Script::new(&replace_for_script());
                let mut call = self.call(&script, key, &quotas);
                let value = self.seal(key, value);
                call.arg(self.seal(key, current))
                    .arg(&value)
                    .arg(millis(ttl))
                    .arg(self.cost(key, &value));
                for q in &quotas {
                    call.arg(q.max_keys as u64).arg(q.max_bytes as u64);
                }
                let mut c = self.conn.clone();
                let replaced = call
                    .invoke_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                if replaced < 0 {
                    // The caller keeps the key without the response.
                    return Err(Error::too_large(
                        "no room to keep this response in the idempotency store",
                    ));
                }
                Ok(())
            })
        }

        fn remove_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            current: &'a [u8],
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let quotas = quota_keys(&self.namespace, caller, &self.shares);
                let script = redis::Script::new(REMOVE_FOR);
                let mut call = self.call(&script, key, &quotas);
                call.arg(self.seal(key, current));
                let mut c = self.conn.clone();
                call.invoke_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(())
            })
        }
    }

    /// The error for a key refused because the quota at `index` is full
    /// (`429` for a share, `503` for the whole store); counted as the
    /// memory store's refusals are.
    pub(super) fn refused(index: i64, caller: &str, quotas: &[Quota]) -> Error {
        let q = usize::try_from(index).ok().and_then(|i| quotas.get(i));
        let kind = q.map_or(Kind::Caller, |q| q.kind);
        let reason = match kind {
            Kind::Caller => "caller_share",
            Kind::Network => "network_share",
            Kind::Anonymous => "anonymous_share",
            Kind::Store => "store_full",
        };
        metrics::counter!("http_server_idempotency_store_full_total", "reason" => reason)
            .increment(1);
        tracing::debug!(
            caller,
            reason,
            max_keys = q.map_or(0, |q| q.max_keys),
            max_bytes = q.map_or(0, |q| q.max_bytes),
            "idempotency: new key refused, the Redis store holds the share of keys of this caller"
        );
        match kind {
            Kind::Caller => Error::too_many_requests(
                "this caller holds too many Idempotency-Keys at the moment: retry later with the same key",
            ),
            Kind::Network => Error::too_many_requests(
                "the clients of this network hold too many Idempotency-Keys at the moment: retry later with the same key",
            ),
            Kind::Anonymous => Error::too_many_requests(
                "anonymous clients hold too many Idempotency-Keys at the moment: retry later with the same key, or authenticate",
            ),
            Kind::Store => {
                tracing::warn!(
                    "idempotency: the Redis store holds http.idempotency.max_redis_bytes; new Idempotency-Keys get 503 \
                     until keys expire. Raise http.idempotency.max_redis_bytes (0: no bound but Redis' own memory)"
                );
                Error::unavailable("the idempotency store is full")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(IDEMPOTENCY_KEY, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn keys_are_validated() {
        assert_eq!(header_key(&headers(&[])), Ok(None));
        assert_eq!(
            header_key(&headers(&["8e03978e-40d5-43e8-bc93-6894a57f9324"])),
            Ok(Some("8e03978e-40d5-43e8-bc93-6894a57f9324".into()))
        );
        // A structured-field string as in the draft.
        assert_eq!(header_key(&headers(&["\"abc\""])), Ok(Some("abc".into())));
        assert!(header_key(&headers(&[""])).is_err());
        assert!(header_key(&headers(&["\"\""])).is_err());
        assert!(header_key(&headers(&[&"a".repeat(256)])).is_err());
        assert!(header_key(&headers(&[&"a".repeat(255)])).is_ok());
        assert!(header_key(&headers(&["a\tb"])).is_err());
        assert!(header_key(&headers(&["a\"b"])).is_err());
        assert!(header_key(&headers(&["one", "two"])).is_err());
        let mut h = HeaderMap::new();
        h.insert(
            IDEMPOTENCY_KEY,
            HeaderValue::from_bytes(b"caf\xc3\xa9").unwrap(),
        );
        assert!(header_key(&h).is_err());
    }

    #[test]
    fn records_round_trip() {
        let records = [
            Record::Running {
                fingerprint: [7; 32],
                nonce: 42,
            },
            Record::Done {
                fingerprint: [1; 32],
                status: 201,
                headers: vec![
                    ("content-type".into(), b"application/json".to_vec()),
                    ("location".into(), b"/orders/1".to_vec()),
                ],
                body: b"{\"id\":1}".to_vec(),
            },
            Record::Unkept {
                fingerprint: [2; 32],
            },
        ];
        for r in records {
            assert_eq!(Record::decode(&r.encode()), Some(r));
        }
        assert_eq!(Record::decode(b""), None);
        assert_eq!(Record::decode(&[9, 0]), None);
        assert_eq!(Record::decode(&[VERSION, 1, 0]), None);
    }

    #[test]
    fn fields_are_hashed_without_ambiguity() {
        assert_ne!(hash_fields(&[b"ab", b"c"]), hash_fields(&[b"a", b"bc"]));
    }

    #[test]
    fn transient_statuses_are_not_kept() {
        for s in [200, 201, 204, 302, 400, 404, 422] {
            assert!(kept(StatusCode::from_u16(s).unwrap()), "{s}");
        }
        for s in [408, 409, 425, 429, 500, 502, 503] {
            assert!(!kept(StatusCode::from_u16(s).unwrap()), "{s}");
        }
    }

    #[tokio::test]
    async fn memory_store_claims_once_and_compares() {
        let store = MemoryIdempotencyStore::new(2, 1024);
        let ttl = Duration::from_secs(60);
        assert_eq!(store.put_new("k", b"run", ttl).await.unwrap(), None);
        assert_eq!(
            store.put_new("k", b"other", ttl).await.unwrap(),
            Some(b"run".to_vec())
        );
        // Replacing or removing someone else's value does nothing.
        store.replace("k", b"nope", b"x", ttl).await.unwrap();
        store.remove("k", b"nope").await.unwrap();
        assert_eq!(
            store.put_new("k", b"other", ttl).await.unwrap(),
            Some(b"run".to_vec())
        );
        store.replace("k", b"run", b"done", ttl).await.unwrap();
        assert_eq!(
            store.put_new("k", b"other", ttl).await.unwrap(),
            Some(b"done".to_vec())
        );
        store.remove("k", b"done").await.unwrap();
        assert_eq!(store.put_new("k", b"again", ttl).await.unwrap(), None);
    }

    fn status(r: Result<Option<Vec<u8>>>) -> StatusCode {
        r.expect_err("refused").status()
    }

    /// The indexes agree with the keys.
    fn assert_consistent(store: &MemoryIdempotencyStore) {
        let e = store.entries.lock().unwrap();
        assert_eq!(e.expiry.len(), e.map.len());
        assert_eq!(
            e.bytes,
            e.map.iter().map(|(k, v)| cost(k, &v.value)).sum::<usize>()
        );
        for (who, c) in &e.callers {
            let mine: Vec<_> = e.map.iter().filter(|(_, v)| &v.caller == who).collect();
            assert_eq!(c.count, mine.len(), "{who}");
            assert_eq!(c.expiry.len(), mine.len(), "{who}");
            assert_eq!(
                c.bytes,
                mine.iter().map(|(k, v)| cost(k, &v.value)).sum::<usize>(),
                "{who}"
            );
        }
        assert_eq!(
            e.callers.values().map(|c| c.count).sum::<usize>(),
            e.map.len()
        );
        for (net, c) in &e.networks {
            let mine: Vec<_> = e
                .map
                .iter()
                .filter(|(_, v)| v.network.as_ref() == Some(net))
                .collect();
            assert_eq!(c.count, mine.len(), "{net}");
            assert_eq!(c.expiry.len(), mine.len(), "{net}");
            assert_eq!(
                c.bytes,
                mine.iter().map(|(k, v)| cost(k, &v.value)).sum::<usize>(),
                "{net}"
            );
        }
        let anonymous: Vec<_> = e.map.iter().filter(|(_, v)| v.anonymous).collect();
        assert_eq!(e.anonymous.count, anonymous.len());
        assert_eq!(e.anonymous.expiry.len(), anonymous.len());
        assert_eq!(
            e.anonymous.bytes,
            anonymous
                .iter()
                .map(|(k, v)| cost(k, &v.value))
                .sum::<usize>()
        );
    }

    /// Anonymous clients from any number of networks fill at most half of
    /// the store: their further keys get 429, never the store's 503, and
    /// authenticated callers still get new keys.
    #[tokio::test]
    async fn anonymous_networks_cannot_fill_the_store() {
        let store = MemoryIdempotencyStore::new(10_000, 64 * 1024 * 1024);
        let ttl = Duration::from_secs(3600);
        let mut kept = 0;
        for net in 0..20 {
            for host in 0..10 {
                let who = format!("address:198.51.{net}.{host}");
                for i in 0..100 {
                    match store
                        .put_new_for(&who, &format!("{who}-{i}"), b"done", ttl)
                        .await
                    {
                        Ok(None) => kept += 1,
                        Err(e) => assert_eq!(e.status(), StatusCode::TOO_MANY_REQUESTS),
                        Ok(Some(_)) => unreachable!(),
                    }
                }
            }
        }
        // At most half; past a quarter each network's share shrinks with
        // the room left, so the first networks hold the most and a fresh
        // network still gets a key.
        assert!((2500..5000).contains(&kept), "{kept}");
        assert_eq!(
            store
                .put_new_for("network:2001:db8:9:1::/64", "n", b"run", ttl)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            status(
                store
                    .put_new_for("address:198.51.0.1", "n0", b"run", ttl)
                    .await
            ),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(store.retry_after("address:198.51.0.1").unwrap() <= ttl);
        assert!(store.retry_after("address:203.0.113.1").unwrap() <= ttl);
        for who in 0..40 {
            assert_eq!(
                store
                    .put_new_for(&format!("principal:p{who}"), "k", b"run", ttl)
                    .await
                    .map(|_| ())
                    .ok(),
                Some(()),
                "principal {who}"
            );
        }
        assert_consistent(&store);
    }

    #[tokio::test]
    async fn filling_the_store_takes_hundreds_of_identities() {
        // The default shares of a 10000-key store: 100 keys per caller.
        let store = MemoryIdempotencyStore::new(10_000, 64 * 1024 * 1024);
        assert_eq!(store.caller_share().0, 100);
        let ttl = Duration::from_secs(3600);
        let put = |who: String, k: String| {
            let store = &store;
            async move { store.put_new_for(&who, &k, b"run", ttl).await }
        };
        // Ten accounts at their share hold a tenth of the store, not all of
        // it: each further key of theirs gets 429, an honest caller's new
        // key still gets in.
        for who in 0..10 {
            for i in 0..100 {
                assert_eq!(
                    put(format!("principal:m{who}"), format!("m{who}-{i}"))
                        .await
                        .unwrap(),
                    None
                );
            }
            assert_eq!(
                status(put(format!("principal:m{who}"), format!("m{who}-x")).await),
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        assert_eq!(
            put("principal:alice".into(), "a-1".into()).await.unwrap(),
            None
        );
        // Anonymous clients from 100 /64s of one /48 hold at most a tenth
        // together (1000 keys): then their new keys get 429, not the store
        // 503, and other networks still get keys.
        let mut refused = 0;
        for net in 0..100 {
            for i in 0..100 {
                let who = format!("network:2001:db8:1:{net:x}::/64");
                match put(who, format!("n{net}-{i}")).await {
                    Ok(None) => {}
                    Err(e) if e.status() == StatusCode::TOO_MANY_REQUESTS => refused += 1,
                    other => panic!("{other:?}"),
                }
            }
        }
        assert_eq!(refused, 100 * 100 - 1000);
        assert!(store.retry_after("network:2001:db8:1:ff::/64").unwrap() <= ttl);
        assert_eq!(
            put("network:2001:db8:2:1::/64".into(), "v-1".into())
                .await
                .unwrap(),
            None
        );
        // IPv4 clients count per /24 the same way.
        assert_eq!(
            put("address:192.0.2.7".into(), "v4-1".into())
                .await
                .unwrap(),
            None
        );
        assert_consistent(&store);
        // Filling the rest would take another 78 callers at their full
        // share; past half of the store the shares shrink with the room
        // left, so it takes hundreds.
        let held = store.entries.lock().unwrap().map.len();
        assert_eq!(held, 1000 + 1 + 1000 + 2);
        let mut callers = 0;
        'fill: for who in 0..10_000 {
            callers += 1;
            for i in 0..100 {
                match put(format!("principal:f{who}"), format!("f{who}-{i}")).await {
                    Ok(None) => {}
                    Err(e) if e.status() == StatusCode::TOO_MANY_REQUESTS => break,
                    Err(e) if e.status() == StatusCode::SERVICE_UNAVAILABLE => break 'fill,
                    other => panic!("{other:?}"),
                }
            }
        }
        assert!(callers > 250, "{callers}");
        assert_consistent(&store);
    }

    /// Accounts that together would fill the store at their share get less
    /// as it fills: past half, a caller's share shrinks with the room left,
    /// so the heaviest callers are refused (429) first and a new caller
    /// still gets keys. No kept key is evicted.
    #[tokio::test]
    async fn accounts_at_their_share_cannot_fill_the_store_for_others() {
        let store = MemoryIdempotencyStore::new(1000, 64 * 1024 * 1024).max_per_caller(100);
        let ttl = Duration::from_secs(3600);
        let mut kept = Vec::new();
        for who in 0..10 {
            for i in 0..100 {
                let k = format!("m{who}-{i}");
                match store
                    .put_new_for(&format!("principal:TEST-m{who}"), &k, b"run", ttl)
                    .await
                {
                    Ok(None) => kept.push(k),
                    Err(e) => assert_eq!(e.status(), StatusCode::TOO_MANY_REQUESTS),
                    Ok(Some(_)) => unreachable!(),
                }
            }
        }
        assert!(kept.len() < 1000, "{}", kept.len());
        for who in ["alice", "bob", "carol"] {
            for i in 0..5 {
                assert_eq!(
                    store
                        .put_new_for(
                            &format!("principal:{who}"),
                            &format!("{who}-{i}"),
                            b"run",
                            ttl
                        )
                        .await
                        .unwrap(),
                    None,
                    "{who} {i}"
                );
            }
        }
        // Every kept key is still answered.
        for k in &kept {
            assert_eq!(
                store.put_new_for("x", k, b"x", ttl).await.unwrap(),
                Some(b"run".to_vec())
            );
        }
        assert_consistent(&store);
    }

    #[tokio::test]
    async fn memory_store_is_bounded_and_expires() {
        let store = MemoryIdempotencyStore::new(2, 1 << 20);
        let short = Duration::from_millis(20);
        let long = Duration::from_secs(60);
        assert_eq!(store.put_new("a", b"1", short).await.unwrap(), None);
        assert_eq!(store.put_new("b", b"2", long).await.unwrap(), None);
        // Full while both run: refused, not evicted (that would run a
        // request twice).
        assert_eq!(
            status(store.put_new("c", b"3", long).await),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(store.retry_after("").unwrap() <= short);
        tokio::time::sleep(Duration::from_millis(40)).await;
        // `a` expired: its place is free again.
        assert_eq!(store.put_new("c", b"3", long).await.unwrap(), None);
        // Completed keys are not evicted either.
        store.replace("b", b"2", b"done", long).await.unwrap();
        store.replace("c", b"3", b"done", long).await.unwrap();
        assert!(store.put_new("d", b"4", long).await.is_err());
        assert_eq!(
            store.put_new("b", b"x", long).await.unwrap(),
            Some(b"done".to_vec())
        );
        // The byte limit holds too, with the overhead of a key counted.
        let big = MemoryIdempotencyStore::new(10, ENTRY_OVERHEAD + 16);
        assert!(big.put_new("k", &[0; 32], long).await.is_err());
        assert_eq!(big.put_new("k", &[0; 4], long).await.unwrap(), None);
        assert!(big.replace("k", &[0; 4], &[1; 32], long).await.is_err());
        assert_eq!(
            big.put_new("k", b"x", long).await.unwrap(),
            Some(vec![0; 4])
        );
        assert_consistent(&store);
        assert_consistent(&big);
    }

    #[tokio::test]
    async fn a_caller_over_its_share_waits_for_its_own_keys() {
        let store = MemoryIdempotencyStore::new(20, 1 << 20).max_per_caller(3);
        let ttl = Duration::from_secs(60);
        for i in 0..3 {
            let k = format!("attacker-{i}");
            assert_eq!(
                store.put_new_for("mallory", &k, b"run", ttl).await.unwrap(),
                None
            );
            store.replace(&k, b"run", b"done", ttl).await.unwrap();
        }
        // Over its share: its new keys get 429 until its keys expire, and
        // none of its kept keys is evicted.
        for i in 3..50 {
            assert_eq!(
                status(
                    store
                        .put_new_for("mallory", &format!("attacker-{i}"), b"run", ttl)
                        .await
                ),
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        let after = store.retry_after("mallory").unwrap();
        assert!(after > Duration::from_secs(58) && after <= ttl, "{after:?}");
        for i in 0..3 {
            assert_eq!(
                store
                    .put_new_for("mallory", &format!("attacker-{i}"), b"run", ttl)
                    .await
                    .unwrap(),
                Some(b"done".to_vec())
            );
        }
        // Everyone else still gets new keys.
        for who in ["alice", "bob", "carol"] {
            assert_eq!(
                store
                    .put_new_for(who, &format!("{who}-k"), b"run", ttl)
                    .await
                    .unwrap(),
                None,
                "{who}"
            );
        }
        // Running keys count too; a retry of one still gets `run` (409).
        for i in 0..3 {
            store
                .put_new_for("slow", &format!("s{i}"), b"run", ttl)
                .await
                .unwrap();
        }
        assert_eq!(
            status(store.put_new_for("slow", "s3", b"run", ttl).await),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            store
                .put_new_for("slow", "s0", b"other", ttl)
                .await
                .unwrap(),
            Some(b"run".to_vec())
        );
        // An expired key frees the share.
        let short = MemoryIdempotencyStore::new(10, 1 << 20).max_per_caller(1);
        short
            .put_new_for("a", "1", b"run", Duration::from_millis(20))
            .await
            .unwrap();
        assert!(short.put_new_for("a", "2", b"run", ttl).await.is_err());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            short.put_new_for("a", "2", b"run", ttl).await.unwrap(),
            None
        );
        assert_consistent(&store);
        assert_consistent(&short);
    }

    #[tokio::test]
    async fn a_full_store_refuses_new_keys_and_answers_kept_ones() {
        // A hundred callers fill the store with completed keys (many
        // identities, or a day of ordinary traffic).
        let store = MemoryIdempotencyStore::new(100, 1 << 20).max_per_caller(10);
        let ttl = Duration::from_secs(60);
        for who in 0..10 {
            for i in 0..10 {
                let k = format!("c{who}-{i}");
                store
                    .put_new_for(&format!("caller{who}-{i}"), &k, b"run", ttl)
                    .await
                    .unwrap();
                store.replace(&k, b"run", b"done", ttl).await.unwrap();
            }
        }
        // A new key gets 503 with a Retry-After; nothing is evicted.
        for who in ["alice", "bob"] {
            assert_eq!(
                status(
                    store
                        .put_new_for(who, &format!("{who}-k"), b"run", ttl)
                        .await
                ),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        assert!(store.retry_after("").unwrap() <= ttl);
        for who in 0..10 {
            for i in 0..10 {
                assert_eq!(
                    store
                        .put_new_for("x", &format!("c{who}-{i}"), b"x", ttl)
                        .await
                        .unwrap(),
                    Some(b"done".to_vec())
                );
            }
        }
        assert_consistent(&store);
        // Bytes: large responses fill the store; a new key waits, the kept
        // ones stay.
        let per = cost("m0", &[7; 100]);
        let bytes = MemoryIdempotencyStore::new(1000, 3 * per).max_bytes_per_caller(3 * per);
        for i in 0..3 {
            let k = format!("m{i}");
            let who = format!("mallory{i}");
            bytes.put_new_for(&who, &k, &[7; 100], ttl).await.unwrap();
        }
        assert_eq!(
            status(bytes.put_new_for("victim", "v", b"r", ttl).await),
            StatusCode::SERVICE_UNAVAILABLE
        );
        for i in 0..3 {
            assert_eq!(
                bytes
                    .put_new_for("x", &format!("m{i}"), b"x", ttl)
                    .await
                    .unwrap(),
                Some(vec![7; 100])
            );
        }
        assert_consistent(&bytes);
    }

    #[tokio::test]
    async fn large_responses_of_one_caller_never_evict_another_callers_key() {
        let store = MemoryIdempotencyStore::new(1000, 100_000).max_bytes_per_caller(10_000);
        let ttl = Duration::from_secs(60);
        assert_eq!(
            store.put_new_for("victim", "v", b"run", ttl).await.unwrap(),
            None
        );
        store.replace("v", b"run", b"order 1", ttl).await.unwrap();
        for i in 0..100 {
            let k = format!("m{i}");
            if store
                .put_new_for("mallory", &k, b"run", ttl)
                .await
                .is_ok_and(|v| v.is_none())
            {
                // Past its byte share a response is not kept.
                let _ = store.replace(&k, b"run", &[7; 400], ttl).await;
            }
        }
        assert_eq!(
            store.put_new_for("victim", "v", b"run", ttl).await.unwrap(),
            Some(b"order 1".to_vec())
        );
        let mallory = store.entries.lock().unwrap().callers["mallory"].bytes;
        assert!(mallory <= 10_000);
        // A response larger than the caller's budget is refused (the
        // caller then keeps the key without the response).
        assert_eq!(
            store.put_new_for("bob", "b", b"run", ttl).await.unwrap(),
            None
        );
        assert!(store.replace("b", b"run", &[1; 20_000], ttl).await.is_err());
        assert_eq!(
            store.put_new_for("victim", "v", b"run", ttl).await.unwrap(),
            Some(b"order 1".to_vec())
        );
        let tight = MemoryIdempotencyStore::new(100, 10_000).max_bytes_per_caller(50);
        assert_eq!(
            status(tight.put_new_for("a", "k", &[0; 60], ttl).await),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_consistent(&store);
    }

    #[tokio::test]
    async fn many_identities_cannot_make_an_honest_retry_run_twice() {
        // The default limits; an honest integration holds its share of
        // completed keys (100 payments) within their ttl.
        let store = MemoryIdempotencyStore::new(10_000, 64 * 1024 * 1024);
        let ttl = Duration::from_secs(3600);
        for i in 0..100 {
            let k = format!("pay-{i}");
            assert_eq!(
                store
                    .put_new_for("merchant", &k, b"run", ttl)
                    .await
                    .unwrap(),
                None
            );
            store.replace(&k, b"run", b"charged", ttl).await.unwrap();
        }
        // An attacker with 1000 identities (IPv6 /64s, accounts) sends 20
        // fresh keys from each, all completed.
        for who in 0..1000 {
            for i in 0..20 {
                let k = format!("m{who}-{i}");
                if store
                    .put_new_for(&format!("mallory{who}"), &k, b"run", ttl)
                    .await
                    .is_ok_and(|v| v.is_none())
                {
                    store.replace(&k, b"run", b"done", ttl).await.unwrap();
                }
            }
        }
        // Every retry of the merchant is still replayed, never run again.
        for i in 0..100 {
            assert_eq!(
                store
                    .put_new_for("merchant", &format!("pay-{i}"), b"run", ttl)
                    .await
                    .unwrap(),
                Some(b"charged".to_vec()),
                "pay-{i}"
            );
        }
        // The store is full: new keys wait (503), of anyone (the merchant
        // also holds its whole share: 429).
        assert_eq!(
            status(store.put_new_for("merchant", "pay-new", b"run", ttl).await),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status(store.put_new_for("alice", "a-new", b"run", ttl).await),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            status(store.put_new_for("mallory9999", "m", b"run", ttl).await),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_consistent(&store);
    }

    /// An anonymous request with a key and no client address cannot be
    /// scoped: it is refused (503), never run without idempotency, also on
    /// a `required` endpoint; without a key an optional endpoint just runs.
    #[tokio::test]
    async fn an_anonymous_key_without_client_address_is_refused() {
        use std::sync::atomic::AtomicUsize;
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let router = |required: bool| {
            phurax_http::Router::new()
                .route(
                    "/pay",
                    phurax_http::routing::post(|| async {
                        RUNS.fetch_add(1, Ordering::SeqCst);
                        "paid"
                    }),
                )
                .layer(phurax_http::middleware::from_fn(move |req, next| {
                    __endpoint(
                        "pay",
                        "/pay",
                        EndpointIdempotency {
                            required,
                            ttl_secs: 60,
                        },
                        req,
                        next,
                    )
                }))
        };
        let send = |required: bool, key: Option<&str>| {
            let mut req = Request::post("/pay");
            if let Some(k) = key {
                req = req.header(IDEMPOTENCY_KEY, k);
            }
            phurax_http::Router::oneshot(router(required), req.body(Body::empty()).unwrap())
        };
        for required in [true, false] {
            for _ in 0..2 {
                let res = send(required, Some("k-1")).await.unwrap();
                assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        assert_eq!(RUNS.load(Ordering::SeqCst), 0);
        let res = send(false, None).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(RUNS.load(Ordering::SeqCst), 1);
    }

    /// The same subject and tenant from two identity sources are two
    /// callers: a key of one never replays the other's response.
    #[test]
    fn principals_are_scoped_by_their_identity_source() {
        let scope = |claims: serde_json::Value| {
            let mut p = Principal::new("alice", ["user"]);
            p.tenant = Some("acme".into());
            p.claims = claims;
            let mut req = Request::new(Body::empty());
            req.extensions_mut().insert(p);
            caller(&req, 64).unwrap().0
        };
        let staff = scope(serde_json::json!({ "iss": "https://staff.invalid" }));
        let partner = scope(serde_json::json!({ "iss": "https://partner.invalid" }));
        let api_key = scope(serde_json::json!({ "auth": "api_key", "api_key_id": "k1" }));
        let mtls = scope(serde_json::json!({ "mtls": { "client": "c" } }));
        let plain = scope(serde_json::Value::Null);
        let all = [&staff, &partner, &api_key, &mtls, &plain];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // The same source is the same caller.
        assert_eq!(
            staff,
            scope(serde_json::json!({ "iss": "https://staff.invalid", "jti": "x" }))
        );
        // A token's own `auth` claim does not move it into the API-key scope.
        assert_eq!(
            staff,
            scope(serde_json::json!({ "iss": "https://staff.invalid", "auth": "api_key" }))
        );
        // Fields cannot run into each other.
        assert_ne!(
            scope(serde_json::json!({ "iss": "a:1" })),
            scope(serde_json::json!({ "iss": "a" }))
        );
    }

    #[test]
    fn anonymous_ipv6_quotas_count_per_network() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let (scope1, quota1) = address_caller(ip("2001:db8:1:2::1"), 64);
        let (scope2, quota2) = address_caller(ip("2001:db8:1:2:ffff::9"), 64);
        // Each address keeps its own keys, but one network one quota.
        assert_ne!(scope1, scope2);
        assert_eq!(quota1, quota2);
        assert_eq!(quota1, "network:2001:db8:1:2::/64");
        let (_, other) = address_caller(ip("2001:db8:1:3::1"), 64);
        assert_ne!(quota1, other);
        // IPv4 (also mapped) is the address.
        assert_eq!(
            address_caller(ip("::ffff:192.0.2.1"), 64),
            (
                "address:192.0.2.1".to_string(),
                "address:192.0.2.1".to_string()
            )
        );
        assert_eq!(
            address_caller(ip("2001:db8::1"), 128).1,
            "network:2001:db8::1/128"
        );
    }

    /// A record from a shared store (Redis, not authenticated) may carry
    /// any header: a replay sends only the kept ones, never `Set-Cookie`.
    #[test]
    fn a_replay_sends_only_kept_headers() {
        let res = replay(
            201,
            vec![
                ("content-type".into(), b"application/json".to_vec()),
                ("location".into(), b"/orders/1".to_vec()),
                ("set-cookie".into(), b"session=marker".to_vec()),
                ("Set-Cookie".into(), b"other=marker".to_vec()),
                ("x-injected".into(), b"marker".to_vec()),
                ("strict-transport-security".into(), b"max-age=0".to_vec()),
                ("content-disposition".into(), b"attachment".to_vec()),
                ("content-security-policy".into(), b"sandbox".to_vec()),
                ("cache-control".into(), b"private, no-store".to_vec()),
            ],
            b"{}".to_vec(),
        );
        assert_eq!(res.status(), StatusCode::CREATED);
        let h = res.headers();
        assert!(h.get(header::SET_COOKIE).is_none(), "{h:?}");
        assert!(h.get("x-injected").is_none(), "{h:?}");
        assert!(h.get(header::STRICT_TRANSPORT_SECURITY).is_none(), "{h:?}");
        assert_eq!(h[header::CONTENT_TYPE], "application/json");
        assert_eq!(h[header::LOCATION], "/orders/1");
        // What makes the first response safe is replayed with it.
        assert_eq!(h[header::CONTENT_DISPOSITION], "attachment");
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], "sandbox");
        assert_eq!(h[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(h[IDEMPOTENT_REPLAYED], "true");
    }

    /// Records the caller a store is told for each write.
    #[derive(Default)]
    struct Recording {
        inner: MemoryIdempotencyStore,
        calls: Mutex<Vec<String>>,
    }

    impl IdempotencyStore for Recording {
        fn put_new<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            self.inner.put_new(key, value, ttl)
        }
        fn replace<'a>(
            &'a self,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            self.calls.lock().unwrap().push("replace".into());
            self.inner.replace(key, current, value, ttl)
        }
        fn remove<'a>(&'a self, key: &'a str, current: &'a [u8]) -> BoxFuture<'a, Result<()>> {
            self.calls.lock().unwrap().push("remove".into());
            self.inner.remove(key, current)
        }
        fn replace_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("replace_for {caller}"));
            self.inner.replace(key, current, value, ttl)
        }
        fn remove_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            current: &'a [u8],
        ) -> BoxFuture<'a, Result<()>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("remove_for {caller}"));
            self.inner.remove(key, current)
        }
    }

    /// Records the ttl each completed key is kept for, per caller.
    #[derive(Default)]
    struct Ttls {
        inner: MemoryIdempotencyStore,
        kept: Mutex<Vec<(String, Duration)>>,
    }

    impl IdempotencyStore for Ttls {
        fn put_new<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            self.inner.put_new(key, value, ttl)
        }
        fn put_new_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            self.inner.put_new_for(caller, key, value, ttl)
        }
        fn replace<'a>(
            &'a self,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            self.inner.replace(key, current, value, ttl)
        }
        fn remove<'a>(&'a self, key: &'a str, current: &'a [u8]) -> BoxFuture<'a, Result<()>> {
            self.inner.remove(key, current)
        }
        fn replace_for<'a>(
            &'a self,
            caller: &'a str,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            self.kept.lock().unwrap().push((caller.to_string(), ttl));
            self.inner.replace(key, current, value, ttl)
        }
    }

    /// K30: anonymous clients from about 31 networks could fill the
    /// anonymous half for `ttl_secs` (24 h) with kept 4xx answers, which
    /// any request gets. Client errors of anonymous callers are kept only
    /// for [`ANONYMOUS_CLIENT_ERROR_TTL`]; their successful answers and
    /// every answer of a principal keep the endpoint's ttl.
    #[tokio::test]
    async fn anonymous_client_errors_are_kept_briefly() {
        let store = Arc::new(Ttls::default());
        let keys = IdempotencyKeys::new(store.clone(), 1024 * 1024, Duration::from_secs(60));
        let router = phurax_http::Router::new()
            .route(
                "/order",
                phurax_http::routing::post(|body: Bytes| async move {
                    if body.is_empty() {
                        (StatusCode::UNPROCESSABLE_ENTITY, "invalid order")
                    } else {
                        (StatusCode::CREATED, "ordered")
                    }
                }),
            )
            .layer(phurax_http::middleware::from_fn(|req, next| {
                __endpoint(
                    "order",
                    "/order",
                    EndpointIdempotency {
                        required: true,
                        ttl_secs: 86_400,
                    },
                    req,
                    next,
                )
            }));
        let send = |key: &str, body: &'static str, principal: bool| {
            let mut req = Request::post("/order")
                .header(IDEMPOTENCY_KEY, key)
                .body(Body::from(body))
                .unwrap();
            req.extensions_mut().insert(keys.clone());
            req.extensions_mut().insert(phurax_web::hardening::ClientIp(
                "198.51.100.7".parse().unwrap(),
            ));
            if principal {
                req.extensions_mut()
                    .insert(Principal::new("alice", ["user"]));
            }
            phurax_http::Router::oneshot(router.clone(), req)
        };
        let day = Duration::from_secs(86_400);
        let status = |s: StatusCode| s.as_u16();
        assert_eq!(
            status(send("a-422", "", false).await.unwrap().status()),
            422
        );
        assert_eq!(
            status(send("a-201", "x", false).await.unwrap().status()),
            201
        );
        assert_eq!(status(send("p-422", "", true).await.unwrap().status()), 422);
        // A retry within the short ttl is still replayed.
        let retry = send("a-422", "", false).await.unwrap();
        assert_eq!(retry.headers()[IDEMPOTENT_REPLAYED], "true");
        let kept = store.kept.lock().unwrap().clone();
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert!(kept[0].0.starts_with("address:"));
        assert_eq!(kept[0].1, ANONYMOUS_CLIENT_ERROR_TTL, "anonymous 4xx");
        assert_eq!(kept[1].1, day, "anonymous 2xx");
        assert!(kept[2].0.starts_with("principal:"));
        assert_eq!(kept[2].1, day, "principal 4xx");
        assert!(ANONYMOUS_CLIENT_ERROR_TTL < day);
    }

    /// A store that fails its first `n` replaces (a Redis blip).
    struct Flaky {
        inner: MemoryIdempotencyStore,
        fail: std::sync::atomic::AtomicUsize,
    }

    impl IdempotencyStore for Flaky {
        fn put_new<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            self.inner.put_new(key, value, ttl)
        }
        fn replace<'a>(
            &'a self,
            key: &'a str,
            current: &'a [u8],
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            if self
                .fail
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Box::pin(async { Err(Error::unavailable("blip")) });
            }
            self.inner.replace(key, current, value, ttl)
        }
        fn remove<'a>(&'a self, key: &'a str, current: &'a [u8]) -> BoxFuture<'a, Result<()>> {
            self.inner.remove(key, current)
        }
    }

    /// A completion that fails for a moment, or comes after the running
    /// claim expired, is still recorded: a retry gets the response, the
    /// request does not run a second time.
    #[tokio::test]
    async fn a_completion_is_recorded_after_a_blip_or_a_lost_claim() {
        let done = Record::Done {
            fingerprint: [1; 32],
            status: 201,
            headers: Vec::new(),
            body: b"paid".to_vec(),
        };
        let ttl = Duration::from_secs(60);
        // Two failed replaces, then the store answers again.
        let store = Arc::new(Flaky {
            inner: MemoryIdempotencyStore::default(),
            fail: 2.into(),
        });
        assert_eq!(
            store.put_new_for("p", "k", b"run", ttl).await.unwrap(),
            None
        );
        let held = Held {
            store: store.clone(),
            caller: "p".into(),
            key: "k".into(),
            value: b"run".to_vec(),
            armed: true,
        };
        held.complete(&done, ttl).await;
        assert_eq!(
            store.put_new_for("p", "k", b"retry", ttl).await.unwrap(),
            Some(done.encode())
        );
        // The claim expired while the request ran: kept as a new key.
        let store = Arc::new(MemoryIdempotencyStore::default());
        store
            .put_new_for("p", "k", b"run", Duration::from_millis(10))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let held = Held {
            store: store.clone(),
            caller: "p".into(),
            key: "k".into(),
            value: b"run".to_vec(),
            armed: true,
        };
        held.complete(&done, ttl).await;
        assert_eq!(
            store.put_new_for("p", "k", b"retry", ttl).await.unwrap(),
            Some(done.encode())
        );
        assert_consistent(&store);
    }

    /// Completing, releasing and dropping a held key tell the store
    /// whose key it is, so a store counting keys per caller outside the
    /// key (Redis) keeps the count right.
    #[tokio::test]
    async fn held_keys_are_completed_and_released_for_their_caller() {
        let store = Arc::new(Recording::default());
        let held = |key: &str| Held {
            store: store.clone(),
            caller: "principal:alice".into(),
            key: key.into(),
            value: b"run".to_vec(),
            armed: true,
        };
        let done = Record::Unkept {
            fingerprint: [0; 32],
        };
        held("a").complete(&done, Duration::from_secs(60)).await;
        held("b").release().await;
        drop(held("c"));
        tokio::task::yield_now().await;
        for _ in 0..100 {
            if store.calls.lock().unwrap().len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            *store.calls.lock().unwrap(),
            [
                "replace_for principal:alice",
                "remove_for principal:alice",
                "remove_for principal:alice"
            ]
        );
    }

    #[cfg(feature = "redis")]
    fn shares(toml: &str) -> Result<RedisShares> {
        redis_shares(&phurax_core::Config::from_toml_str(toml, phurax_core::Profile::Test).unwrap())
    }

    #[cfg(feature = "redis")]
    #[test]
    fn redis_quotas_count_per_caller_network_and_store() {
        use redis_store::{Kind, PutNew, put_new_reply, quota_keys};
        let s = shares("").unwrap();
        // Unscoped keys (`put_new`) count nowhere.
        assert!(quota_keys("shop", "", &s).is_empty());
        // A principal: its own quota (a hash, never the caller), and the
        // store's, which bounds the bytes of all callers.
        let p = quota_keys("shop", "principal:alice", &s);
        assert_eq!(
            p.iter().map(|q| q.kind).collect::<Vec<_>>(),
            [Kind::Caller, Kind::Store]
        );
        assert!(p[0].set.starts_with("phurax:shop:idem-caller:"));
        assert!(p[0].sizes.starts_with("phurax:shop:idem-caller-bytes:"));
        assert!(!p[0].set.contains("alice"));
        assert_eq!((p[0].max_keys, p[0].max_bytes), (1000, 671_088));
        assert_eq!((p[1].max_keys, p[1].max_bytes), (0, 1 << 30));
        let bob = quota_keys("shop", "principal:bob", &s);
        assert_ne!(p[0], bob[0]);
        assert_eq!(p[1], bob[1]);
        assert_ne!(p[0], quota_keys("admin", "principal:alice", &s)[0]);
        // Anonymous IPv6 callers of one /48 share the network quota, all
        // anonymous callers half of the store.
        let a = quota_keys("shop", "network:2001:db8:1:2::/64", &s);
        let b = quota_keys("shop", "network:2001:db8:1:3::/64", &s);
        assert_eq!(
            a.iter().map(|q| q.kind).collect::<Vec<_>>(),
            [Kind::Caller, Kind::Network, Kind::Anonymous, Kind::Store]
        );
        assert_ne!(a[0], b[0]);
        assert_eq!(a[1..], b[1..]);
        assert!(a[1].set.starts_with("phurax:shop:idem-network:"));
        assert_eq!((a[1].max_keys, a[1].max_bytes), (10_000, 6_710_886));
        assert_eq!(a[2].max_bytes, 1 << 29);
        let v4 = quota_keys("shop", "address:192.0.2.7", &s);
        assert_eq!(v4[1], quota_keys("shop", "address:192.0.2.200", &s)[1]);
        // Without a total bound there is no store or anonymous quota.
        let open = shares("[http.idempotency]\nmax_redis_bytes = 0\n").unwrap();
        assert_eq!(quota_keys("shop", "address:192.0.2.7", &open).len(), 2);
        // Replies of the script.
        use phurax_redis::redis::Value;
        assert_eq!(put_new_reply(Value::Nil).unwrap(), PutNew::Stored);
        assert_eq!(
            put_new_reply(Value::BulkString(b"held".to_vec())).unwrap(),
            PutNew::Exists(b"held".to_vec())
        );
        assert_eq!(put_new_reply(Value::Int(1)).unwrap(), PutNew::Refused(1));
        assert!(put_new_reply(Value::Okay).is_err());
        // A share refuses with 429, the full store with 503.
        assert_eq!(
            redis_store::refused(0, "principal:alice", &p).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            redis_store::refused(1, "network:2001:db8:1:2::/64", &a).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            redis_store::refused(2, "network:2001:db8:1:2::/64", &a).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            redis_store::refused(1, "principal:alice", &p).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        // Every key the scripts touch is declared (KEYS), none built.
        for script in [
            redis_store::put_new_for_script(),
            redis_store::replace_for_script(),
            redis_store::REMOVE_FOR.to_string(),
        ] {
            assert!(!script.contains(".."), "{script}");
        }
    }

    #[cfg(feature = "redis")]
    #[test]
    fn redis_shares_follow_the_memory_store() {
        let d = shares("").unwrap();
        assert_eq!(
            (d.max_per_caller, d.max_per_network, d.max_bytes_per_caller),
            (1000, 10_000, 671_088)
        );
        assert_eq!(d.max_bytes, 1 << 30);
        let s = shares(
            "[http.idempotency]\nmax_entries_per_caller = 2\nmax_memory_bytes_per_caller = 5000\n",
        )
        .unwrap();
        assert_eq!((s.max_per_caller, s.max_bytes_per_caller), (2, 5000));
        let s = shares("[http.idempotency]\nmax_entries = 1000\n").unwrap();
        assert_eq!((s.max_per_caller, s.max_per_network), (100, 100));
        assert_eq!(
            shares("[http.idempotency]\nmax_redis_bytes = 0\n")
                .unwrap()
                .max_bytes,
            0
        );
        assert!(shares("[http.idempotency]\nmax_entries_per_caller = 0\n").is_err());
        assert!(shares("[http.idempotency]\nmax_memory_bytes_per_caller = 0\n").is_err());
    }

    /// F-008: records in Redis are sealed for their key (namespace, and
    /// with `app.store_secret` an HMAC). One someone else wrote, one moved
    /// from another key and one from before the seal are not this
    /// application's: the store treats the key as free.
    #[cfg(feature = "redis")]
    #[test]
    fn redis_records_are_sealed_for_their_key() {
        use crate::namespace::Binding;
        use redis_store::{open_record, seal_record};
        let secret = "0123456789abcdef0123456789abcdef";
        let app = Binding::new("shop".into(), Some(secret));
        let done = Record::Done {
            fingerprint: [7; 32],
            status: 201,
            headers: vec![("location".into(), b"/payments/1".to_vec())],
            body: b"{\"run\":1}".to_vec(),
        }
        .encode();
        let sealed = seal_record(&app, "k1", &done);
        assert_ne!(sealed, done);
        assert_eq!(open_record(&app, "k1", &sealed).as_deref(), Some(&done[..]));
        // Deterministic: the store's compare-and-set scripts compare bytes.
        assert_eq!(seal_record(&app, "k1", &done), sealed);
        // Planted as plain bytes (or written by an older release).
        assert_eq!(open_record(&app, "k1", &done), None);
        // Built by a Redis writer who knows the namespace, not the secret.
        let forged = seal_record(&Binding::new("shop".into(), None), "k1", &done);
        assert_eq!(open_record(&app, "k1", &forged), None);
        // Moved from another key.
        assert_eq!(open_record(&app, "k2", &sealed), None);
        // Without a secret (dev, test, the explicit opt-out): the namespace.
        let plain = Binding::new("shop".into(), None);
        let v = seal_record(&plain, "k1", &done);
        assert_eq!(open_record(&plain, "k1", &v).as_deref(), Some(&done[..]));
        assert_eq!(
            open_record(&Binding::new("admin".into(), None), "k1", &v),
            None
        );
    }

    #[cfg(feature = "redis")]
    #[test]
    fn redis_keys_are_prefixed_hashes() {
        let h = hex(&hash_fields(&[b"alice", b"key"]));
        let k = redis_store::redis_key("shop", &h);
        assert!(k.starts_with("phurax:shop:idem:"));
        assert!(!k.contains("alice"));
        // Another application on the same Redis has its own keys.
        assert_ne!(k, redis_store::redis_key("admin", &h));
    }
}

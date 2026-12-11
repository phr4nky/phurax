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
//! max_entries = 10000             # memory store: most keys held
//! max_entries_per_caller = 1000   # memory store: most keys of one caller (default max_entries / 10)
//! max_memory_bytes = 67108864     # memory store: most bytes held
//! max_memory_bytes_per_caller = 6710886 # memory store: most bytes of one caller (default max_memory_bytes / 10)
//! max_request_bytes = 1048576     # most request body bytes read to fingerprint a request (default http.max_body_bytes)
//! ```
//!
//! - The first request with a key runs; its status, body and the headers
//!   `Content-Type`, `Content-Language`, `Content-Location`, `Location`,
//!   `ETag` and `Last-Modified` (never `Set-Cookie`) are kept for `ttl_secs`
//!   (default 24 hours). A retry with the same key and the same request gets
//!   them back with `Idempotent-Replayed: true`; the handler does not run.
//! - Keys are scoped to the caller: the principal's subject and tenant, for
//!   anonymous requests the client address (`http.rate_limit.trusted_proxies`
//!   decides when `X-Forwarded-For` is believed). A key of another caller is a
//!   new key, never someone else's response. Also part of the scope: the
//!   endpoint, the method and the route template. Anonymous clients behind
//!   one address (a NAT, a proxy that is not trusted) share that scope: on
//!   endpoints where that matters, require authentication. The quotas of
//!   anonymous IPv6 clients count per network (`http.rate_limit.ipv6_prefix`,
//!   default `/64`), as the rate limiter does, so the addresses of one
//!   network share one quota.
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
//!   panicked.
//! - A response larger than `max_response_bytes` is sent, not kept: the key
//!   stays used, and a retry gets `409` instead of a second run.
//! - Keys have 1 to 255 visible ASCII characters (a quoted structured-field
//!   string is accepted); others get `400`. `#[idempotent(required)]` refuses
//!   requests without the header with `400`.
//! - The store is fail-closed: while it is unreachable, idempotent requests
//!   with a key get `503`. One caller holds at most `max_entries_per_caller`
//!   keys and `max_memory_bytes_per_caller` bytes; past that its own oldest
//!   completed keys make room. When the whole memory store is full, expired
//!   keys go first, then the oldest completed keys of the caller that holds
//!   the most (keys, or bytes when bytes are short), as long as it holds
//!   more than the caller asking: a new caller always gets a key, and only
//!   the heaviest callers lose their oldest replays (their retry of such a
//!   key would run again). Keys of running requests are never evicted;
//!   only a store full of running requests answers `503`. Size
//!   `max_entries` and `max_memory_bytes` for the keys of one `ttl_secs`,
//!   or use the Redis store, so that no completed key is evicted early.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Container, Error, Extension, Principal, Result};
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
const KEPT_HEADERS: [HeaderName; 6] = [
    header::CONTENT_TYPE,
    header::CONTENT_LANGUAGE,
    header::CONTENT_LOCATION,
    header::LOCATION,
    header::ETAG,
    header::LAST_MODIFIED,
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
}

/// Keys in this process, bounded by entries and bytes, and per caller.
///
/// One caller holds at most `max_per_caller` keys and
/// `max_bytes_per_caller` bytes; past that its own oldest completed key
/// makes room. When the store is full, expired keys go first, then the
/// oldest completed key of the heaviest caller (most keys, or most bytes
/// when bytes are short) if it holds more than the caller asking, else the
/// asking caller's own oldest completed key. So a new caller is never
/// refused because others filled the store; the callers that hold the most
/// lose their oldest replays first. Keys of running requests are never
/// evicted (that would run a request twice): only when nothing completed
/// is left to evict do new keys get `503`.
pub struct MemoryIdempotencyStore {
    entries: Mutex<MemoryEntries>,
    max_entries: usize,
    max_bytes: usize,
    max_per_caller: usize,
    max_bytes_per_caller: usize,
}

struct Entry {
    until: Instant,
    value: Vec<u8>,
    caller: String,
    /// Unique per write; orders completed keys oldest first.
    id: u64,
    /// Completed (`replace`d), so it may be evicted.
    done: bool,
}

#[derive(Default)]
struct CallerEntries {
    count: usize,
    bytes: usize,
    done: BTreeMap<u64, String>,
}

impl CallerEntries {
    /// Its entries in the "heaviest" indexes (only callers with a completed
    /// key, the only kind that can be evicted).
    fn indexed(&self, caller: &str) -> Option<((usize, String), (usize, String))> {
        (!self.done.is_empty()).then(|| {
            (
                (self.count, caller.to_string()),
                (self.bytes, caller.to_string()),
            )
        })
    }
}

#[derive(Default)]
struct MemoryEntries {
    map: HashMap<String, Entry>,
    bytes: usize,
    /// All keys by expiry.
    expiry: BTreeMap<(Instant, u64), String>,
    /// Completed keys, oldest first.
    done: BTreeMap<u64, String>,
    callers: HashMap<String, CallerEntries>,
    /// Callers with a completed key by number of keys, and by bytes:
    /// the last is the heaviest.
    by_count: BTreeSet<(usize, String)>,
    by_bytes: BTreeSet<(usize, String)>,
    next_id: u64,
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
        self.bytes -= key.len() + e.value.len();
        self.expiry.remove(&(e.until, e.id));
        if e.done {
            self.done.remove(&e.id);
        }
        self.unindex(&e.caller);
        if let Some(c) = self.callers.get_mut(&e.caller) {
            c.count -= 1;
            c.bytes -= key.len() + e.value.len();
            if e.done {
                c.done.remove(&e.id);
            }
            if c.count == 0 {
                self.callers.remove(&e.caller);
            }
        }
        self.index(&e.caller);
    }

    fn unindex(&mut self, caller: &str) {
        if let Some((count, bytes)) = self.callers.get(caller).and_then(|c| c.indexed(caller)) {
            self.by_count.remove(&count);
            self.by_bytes.remove(&bytes);
        }
    }

    fn index(&mut self, caller: &str) {
        if let Some((count, bytes)) = self.callers.get(caller).and_then(|c| c.indexed(caller)) {
            self.by_count.insert(count);
            self.by_bytes.insert(bytes);
        }
    }

    fn insert(&mut self, key: &str, caller: &str, value: &[u8], until: Instant, done: bool) {
        self.remove_key(key);
        self.next_id += 1;
        let id = self.next_id;
        self.bytes += key.len() + value.len();
        self.expiry.insert((until, id), key.to_string());
        self.unindex(caller);
        let c = self.callers.entry(caller.to_string()).or_default();
        c.count += 1;
        c.bytes += key.len() + value.len();
        if done {
            c.done.insert(id, key.to_string());
            self.done.insert(id, key.to_string());
        }
        self.index(caller);
        self.map.insert(
            key.to_string(),
            Entry {
                until,
                value: value.to_vec(),
                caller: caller.to_string(),
                id,
                done,
            },
        );
    }

    /// Evicts the oldest completed key of `caller`; `false` if it has none.
    fn evict_oldest_done_of(&mut self, caller: &str) -> bool {
        let Some(key) = self
            .callers
            .get(caller)
            .and_then(|c| c.done.first_key_value())
            .map(|(_, k)| k.clone())
        else {
            return false;
        };
        self.remove_key(&key);
        true
    }

    /// Evicts the oldest completed key of the heaviest caller (by keys, or
    /// by bytes when `by_bytes`) if it holds more than `caller`, else of
    /// `caller` itself; `false` if neither has a completed key.
    fn evict_for(&mut self, caller: &str, by_bytes: bool) -> bool {
        let (heaviest, own) = if by_bytes {
            (self.by_bytes.last(), self.bytes_of(caller))
        } else {
            (self.by_count.last(), self.count_of(caller))
        };
        match heaviest {
            Some((held, other)) if other != caller && *held > own => {
                let other = other.clone();
                self.evict_oldest_done_of(&other)
            }
            _ => self.evict_oldest_done_of(caller),
        }
    }

    fn count_of(&self, caller: &str) -> usize {
        self.callers.get(caller).map_or(0, |c| c.count)
    }

    fn bytes_of(&self, caller: &str) -> usize {
        self.callers.get(caller).map_or(0, |c| c.bytes)
    }
}

impl MemoryIdempotencyStore {
    /// At most `max_entries` keys and `max_bytes` bytes; one caller holds
    /// at most a tenth of the keys and a tenth of the bytes (see
    /// [`max_per_caller`](Self::max_per_caller) and
    /// [`max_bytes_per_caller`](Self::max_bytes_per_caller)).
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        let max_entries = max_entries.max(1);
        let max_bytes = max_bytes.max(1);
        Self {
            entries: Mutex::new(MemoryEntries::default()),
            max_entries,
            max_bytes,
            max_per_caller: (max_entries / 10).max(1),
            max_bytes_per_caller: (max_bytes / 10).max(1),
        }
    }

    /// At most `max` keys per caller (at least 1, at most `max_entries`).
    pub fn max_per_caller(mut self, max: usize) -> Self {
        self.max_per_caller = max.clamp(1, self.max_entries);
        self
    }

    /// At most `max` bytes (keys and kept responses) per caller (at least 1,
    /// at most `max_bytes`).
    pub fn max_bytes_per_caller(mut self, max: usize) -> Self {
        self.max_bytes_per_caller = max.clamp(1, self.max_bytes);
        self
    }

    fn full() -> Error {
        tracing::warn!(
            "idempotency store full of running requests: new keys are refused until one \
             completes (raise http.idempotency.max_entries / max_memory_bytes, or use store = \"redis\")"
        );
        Error::unavailable("the idempotency store is full")
    }

    /// Makes room for `size` more bytes (and one more key when `new_key`):
    /// past the caller's budget, by evicting its own oldest completed keys;
    /// past the store's, by evicting the oldest completed keys of the
    /// heaviest caller (or of `caller`, when it is the heaviest). Running
    /// keys are never evicted. An empty caller is unscoped (`put_new`): no
    /// per-caller budget, but it is a caller like any other in the store.
    fn make_room(
        &self,
        e: &mut MemoryEntries,
        caller: &str,
        size: usize,
        new_key: bool,
    ) -> Result<()> {
        let extra = usize::from(new_key);
        if !caller.is_empty() {
            while e.count_of(caller) + extra > self.max_per_caller
                || e.bytes_of(caller) + size > self.max_bytes_per_caller
            {
                if !e.evict_oldest_done_of(caller) {
                    return Err(Self::caller_full());
                }
            }
        }
        loop {
            let by_bytes = if e.map.len() + extra > self.max_entries {
                false
            } else if e.bytes + size > self.max_bytes {
                true
            } else {
                return Ok(());
            };
            if !e.evict_for(caller, by_bytes) {
                return Err(Self::full());
            }
        }
    }

    fn caller_full() -> Error {
        Error::unavailable(
            "this caller's idempotency keys are at their limit (running requests or a response too large to keep)",
        )
    }
}

impl Default for MemoryIdempotencyStore {
    fn default() -> Self {
        Self::new(10_000, 64 * 1024 * 1024)
    }
}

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
            // Completed keys of the heaviest caller (or its own) make room.
            self.make_room(&mut e, caller, key.len() + value.len(), true)?;
            e.insert(key, caller, value, now + ttl, false);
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
                // Older completed keys of the heaviest caller (or of this
                // one) make room; never this running one (it is not
                // completed).
                self.make_room(&mut e, &caller, grows, false)?;
            }
            e.insert(key, &caller, value, now + ttl, true);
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
/// (subject and tenant) or, for anonymous requests, the client address; the
/// quota is counted per scope too, except for an anonymous IPv6 client: per
/// `/ipv6_prefix` network, so a client cannot get a fresh quota from each
/// address of its network. `None` when neither is known.
fn caller(req: &Request, ipv6_prefix: u8) -> Option<(String, String)> {
    if let Some(p) = req.extensions().get::<Principal>() {
        let tenant = p.tenant.as_deref().unwrap_or("");
        let scope = format!("principal:{}:{tenant}:{}", tenant.len(), p.subject);
        return Some((scope.clone(), scope));
    }
    req.extensions()
        .get::<phurax_web::hardening::ClientIp>()
        .map(|ip| address_caller(ip.0, ipv6_prefix))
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

/// A key held by a running request; released when dropped unless the
/// response was stored (cancelled or panicked requests free their key).
struct Held {
    store: Arc<dyn IdempotencyStore>,
    key: String,
    value: Vec<u8>,
    armed: bool,
}

impl Held {
    async fn release(mut self) {
        self.armed = false;
        if let Err(e) = self.store.remove(&self.key, &self.value).await {
            tracing::warn!(error = %e, "idempotency: releasing a key failed; it expires on its own");
        }
    }

    async fn complete(mut self, record: &Record, ttl: Duration) {
        self.armed = false;
        let value = record.encode();
        if let Err(e) = self
            .store
            .replace(&self.key, &self.value, &value, ttl)
            .await
        {
            // Too large for the store: keep the key used, without response.
            let unkept = Record::Unkept {
                fingerprint: *record.fingerprint(),
            }
            .encode();
            if let Err(e2) = self
                .store
                .replace(&self.key, &self.value, &unkept, ttl)
                .await
            {
                tracing::warn!(error = %e, error2 = %e2, "idempotency: storing a response failed; the key is released when it expires");
            }
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let (store, key, value) = (
                self.store.clone(),
                std::mem::take(&mut self.key),
                std::mem::take(&mut self.value),
            );
            rt.spawn(async move {
                let _ = store.remove(&key, &value).await;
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
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Bytes>, axum::Error>>> {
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

async fn buffer(mut body: Body, max: usize) -> std::result::Result<Buffered, axum::Error> {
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

fn replay(status: u16, headers: Vec<(String, Vec<u8>)>, body: Vec<u8>) -> Response {
    let mut res = Response::new(Body::from(body));
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    for (name, value) in headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(&value),
        ) {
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
        // to keep a response in that only this caller could read.
        tracing::debug!(
            endpoint = action,
            "idempotency: anonymous caller without address, not kept"
        );
        return next.run(req).await;
    };
    // The endpoint's own body limit, never the larger upload limit a
    // request gets by declaring `multipart/form-data`: this layer buffers
    // the body before any extractor could refuse it.
    let max_body =
        phurax_web::hardening::MaxBodyBytes::limit(req.extensions(), keys.max_request_bytes);
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, max_body).await else {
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
        Err(e) => return unavailable(&e),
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
                        "the request with this Idempotency-Key was processed, but its response was too large to keep: it is not sent again",
                    )
                }
            };
        }
        Ok(None) => Held {
            store: keys.store.clone(),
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
    let ttl = Duration::from_secs(rule.ttl_secs.max(1));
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
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            store: "memory".into(),
            max_response_bytes: 1024 * 1024,
            max_entries: 10_000,
            max_entries_per_caller: None,
            max_memory_bytes: 64 * 1024 * 1024,
            max_memory_bytes_per_caller: None,
            max_request_bytes: None,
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
                "http.idempotency.max_entries and max_memory_bytes must be at least 1 (defaults 10000 and 67108864)",
            ));
        }
        let store: Arc<dyn IdempotencyStore> = match cfg.store.as_str() {
            "memory" => {
                let mut store = MemoryIdempotencyStore::new(cfg.max_entries, cfg.max_memory_bytes);
                if let Some(max) = cfg.max_entries_per_caller {
                    if max == 0 {
                        return Err(Error::config(
                            "http.idempotency.max_entries_per_caller must be at least 1 (default: a tenth of max_entries)",
                        ));
                    }
                    store = store.max_per_caller(max);
                }
                if let Some(max) = cfg.max_memory_bytes_per_caller {
                    if max == 0 {
                        return Err(Error::config(
                            "http.idempotency.max_memory_bytes_per_caller must be at least 1 (default: a tenth of max_memory_bytes)",
                        ));
                    }
                    store = store.max_bytes_per_caller(max);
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
        Ok(router.layer(axum::Extension((*keys).clone())))
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn IdempotencyStore>> {
    Err(Error::config(
        "http.idempotency.store = \"redis\" needs the `redis` feature of phurax (`cargo phurax add redis`)",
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
    }))
}

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};

    use super::IdempotencyStore;

    /// Keys in Redis, shared by all instances of this application. The key
    /// names are SHA-256 hashes (of caller, endpoint and client key), never
    /// the ids, in the application's namespace: another application on the
    /// same Redis never replays this one's responses.
    pub(super) struct RedisIdempotencyStore {
        pub(super) conn: ConnectionManager,
        pub(super) namespace: String,
    }

    pub(super) fn redis_key(namespace: &str, key: &str) -> String {
        format!("phurax:{namespace}:idem:{key}")
    }

    const PUT_NEW: &str = "local v = redis.call('GET', KEYS[1]) if v then return v end \
         redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2]) return false";
    const REPLACE: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
         redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3]) return 1 end return 0";
    const REMOVE: &str = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
         return redis.call('DEL', KEYS[1]) end return 0";

    fn unavailable(e: redis::RedisError) -> Error {
        tracing::warn!(error = %e, "idempotency store (Redis) unavailable");
        Error::unavailable("the idempotency store is unavailable")
    }

    fn millis(ttl: Duration) -> u64 {
        (ttl.as_millis() as u64).max(1)
    }

    impl IdempotencyStore for RedisIdempotencyStore {
        fn put_new<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
            ttl: Duration,
        ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::Script::new(PUT_NEW)
                    .key(redis_key(&self.namespace, key))
                    .arg(value)
                    .arg(millis(ttl))
                    .invoke_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)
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
                    .arg(current)
                    .arg(value)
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
                    .arg(current)
                    .invoke_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(())
            })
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

    #[tokio::test]
    async fn memory_store_is_bounded_and_expires() {
        let store = MemoryIdempotencyStore::new(2, 64);
        let short = Duration::from_millis(20);
        let long = Duration::from_secs(60);
        assert_eq!(store.put_new("a", b"1", short).await.unwrap(), None);
        assert_eq!(store.put_new("b", b"2", long).await.unwrap(), None);
        // Full while both run: refused, not evicted (that would run a
        // request twice).
        assert!(store.put_new("c", b"3", long).await.is_err());
        tokio::time::sleep(Duration::from_millis(40)).await;
        // `a` expired: its place is free again.
        assert_eq!(store.put_new("c", b"3", long).await.unwrap(), None);
        // The byte limit holds too.
        let big = MemoryIdempotencyStore::new(10, 16);
        assert!(big.put_new("k", &[0; 32], long).await.is_err());
        assert_eq!(big.put_new("k", &[0; 4], long).await.unwrap(), None);
        assert!(big.replace("k", &[0; 4], &[1; 32], long).await.is_err());
    }

    #[tokio::test]
    async fn one_caller_cannot_fill_the_store() {
        let store = MemoryIdempotencyStore::new(10, 1 << 20).max_per_caller(3);
        let ttl = Duration::from_secs(60);
        // The attacker's keys complete (e.g. 404): it keeps at most 3, its
        // own oldest completed keys make room.
        for i in 0..50 {
            let k = format!("attacker-{i}");
            assert_eq!(
                store.put_new_for("mallory", &k, b"run", ttl).await.unwrap(),
                None,
                "{k}"
            );
            store.replace(&k, b"run", b"done", ttl).await.unwrap();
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
        // The newest completed keys of the attacker are still replayed.
        assert_eq!(
            store
                .put_new_for("mallory", "attacker-49", b"run", ttl)
                .await
                .unwrap(),
            Some(b"done".to_vec())
        );
        // Running keys are never evicted: a caller with only running keys
        // at its quota is refused, others are not.
        for i in 0..3 {
            store
                .put_new_for("slow", &format!("s{i}"), b"run", ttl)
                .await
                .unwrap();
        }
        assert!(store.put_new_for("slow", "s3", b"run", ttl).await.is_err());
        assert_eq!(
            store
                .put_new_for("slow", "s0", b"other", ttl)
                .await
                .unwrap(),
            Some(b"run".to_vec())
        );
    }

    #[tokio::test]
    async fn a_full_store_never_refuses_a_new_caller() {
        // Ten callers at their quota fill the store with completed keys
        // (the re-check's attack, or a day of ordinary traffic).
        let store = MemoryIdempotencyStore::new(100, 1 << 20).max_per_caller(10);
        let ttl = Duration::from_secs(60);
        for who in 0..10 {
            for i in 0..10 {
                let k = format!("c{who}-{i}");
                store
                    .put_new_for(&format!("caller{who}"), &k, b"run", ttl)
                    .await
                    .unwrap();
                store.replace(&k, b"run", b"done", ttl).await.unwrap();
            }
        }
        assert_eq!(store.entries.lock().unwrap().map.len(), 100);
        // Every new caller still gets a key: the heaviest callers' oldest
        // completed keys make room.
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
        // Only oldest keys went; the newest of every caller are replayed.
        for who in 0..10 {
            assert_eq!(
                store
                    .put_new_for("x", &format!("c{who}-9"), b"x", ttl)
                    .await
                    .unwrap(),
                Some(b"done".to_vec())
            );
        }
        // Bytes: a heavy caller's large responses make room for a new
        // caller's too.
        let bytes = MemoryIdempotencyStore::new(1000, 1000).max_bytes_per_caller(1000);
        for i in 0..9 {
            let k = format!("m{i}");
            bytes.put_new_for("mallory", &k, b"r", ttl).await.unwrap();
            bytes.replace(&k, b"r", &[7; 100], ttl).await.unwrap();
        }
        assert_eq!(
            bytes.put_new_for("victim", "v", b"r", ttl).await.unwrap(),
            None
        );
        bytes.replace("v", b"r", &[1; 100], ttl).await.unwrap();
        assert!(bytes.entries.lock().unwrap().bytes <= 1000);
        assert_eq!(
            bytes.put_new_for("x", "v", b"x", ttl).await.unwrap(),
            Some(vec![1; 100])
        );
    }

    #[tokio::test]
    async fn a_full_store_evicts_the_heaviest_callers_oldest_completed_key() {
        let store = MemoryIdempotencyStore::new(6, 1 << 20).max_per_caller(6);
        let ttl = Duration::from_secs(60);
        for i in 0..4 {
            let k = format!("h{i}");
            store.put_new_for("heavy", &k, b"run", ttl).await.unwrap();
            store.replace(&k, b"run", b"done", ttl).await.unwrap();
        }
        store.put_new_for("light", "l0", b"run", ttl).await.unwrap();
        store.replace("l0", b"run", b"done", ttl).await.unwrap();
        store
            .put_new_for("running", "r0", b"run", ttl)
            .await
            .unwrap();
        let keys = |store: &MemoryIdempotencyStore| {
            let mut k: Vec<String> = store.entries.lock().unwrap().map.keys().cloned().collect();
            k.sort();
            k
        };
        // Full: the new caller's keys push out `heavy`'s oldest.
        for i in 0..2 {
            let k = format!("n{i}");
            assert_eq!(
                store.put_new_for("new", &k, b"run", ttl).await.unwrap(),
                None
            );
            store.replace(&k, b"run", b"done", ttl).await.unwrap();
        }
        assert_eq!(keys(&store), ["h2", "h3", "l0", "n0", "n1", "r0"]);
        // `new` holds as many as `heavy` now: its own oldest makes room.
        assert_eq!(
            store.put_new_for("new", "n2", b"run", ttl).await.unwrap(),
            None
        );
        assert_eq!(keys(&store), ["h2", "h3", "l0", "n1", "n2", "r0"]);
        // The light caller's key and the running key were never touched.
        assert_eq!(
            store.put_new_for("x", "l0", b"x", ttl).await.unwrap(),
            Some(b"done".to_vec())
        );
        assert_eq!(
            store.put_new_for("x", "r0", b"x", ttl).await.unwrap(),
            Some(b"run".to_vec())
        );
        // A store full of running keys refuses (nothing may be evicted).
        let busy = MemoryIdempotencyStore::new(2, 1 << 20);
        busy.put_new_for("a", "1", b"run", ttl).await.unwrap();
        busy.put_new_for("b", "2", b"run", ttl).await.unwrap();
        assert!(busy.put_new_for("c", "3", b"run", ttl).await.is_err());
        let e = store.entries.lock().unwrap();
        assert_eq!(e.map.len(), 6);
        assert_eq!(e.expiry.len(), 6);
        let indexed: usize = e.callers.values().filter(|c| !c.done.is_empty()).count();
        assert_eq!(e.by_count.len(), indexed);
        assert_eq!(e.by_bytes.len(), indexed);
        for (who, c) in &e.callers {
            assert_eq!(
                e.by_count.contains(&(c.count, who.clone())),
                !c.done.is_empty()
            );
        }
        assert_eq!(
            e.bytes,
            e.map
                .iter()
                .map(|(k, v)| k.len() + v.value.len())
                .sum::<usize>()
        );
        for (who, c) in &e.callers {
            let bytes: usize = e
                .map
                .iter()
                .filter(|(_, v)| &v.caller == who)
                .map(|(k, v)| k.len() + v.value.len())
                .sum();
            assert_eq!(c.bytes, bytes, "{who}");
        }
    }

    #[tokio::test]
    async fn large_responses_of_one_caller_never_evict_another_callers_key() {
        // 10 callers' worth of bytes; the attacker's large kept responses
        // only ever push out its own older ones.
        let store = MemoryIdempotencyStore::new(1000, 10_000);
        let ttl = Duration::from_secs(60);
        assert_eq!(
            store.put_new_for("victim", "v", b"run", ttl).await.unwrap(),
            None
        );
        store.replace("v", b"run", b"order 1", ttl).await.unwrap();
        for i in 0..100 {
            let k = format!("m{i}");
            assert_eq!(
                store.put_new_for("mallory", &k, b"run", ttl).await.unwrap(),
                None,
                "{k}"
            );
            store.replace(&k, b"run", &[7; 400], ttl).await.unwrap();
        }
        assert_eq!(
            store.put_new_for("victim", "v", b"run", ttl).await.unwrap(),
            Some(b"order 1".to_vec())
        );
        let mallory = store.entries.lock().unwrap().callers["mallory"].bytes;
        assert!(mallory <= 1000);
        // A response larger than the caller's budget is refused (the
        // caller then keeps the key without the response).
        assert_eq!(
            store.put_new_for("bob", "b", b"run", ttl).await.unwrap(),
            None
        );
        assert!(store.replace("b", b"run", &[1; 2000], ttl).await.is_err());
        assert_eq!(
            store.put_new_for("victim", "v", b"run", ttl).await.unwrap(),
            Some(b"order 1".to_vec())
        );
        let tight = MemoryIdempotencyStore::new(100, 10_000).max_bytes_per_caller(50);
        assert!(tight.put_new_for("a", "k", &[0; 60], ttl).await.is_err());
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

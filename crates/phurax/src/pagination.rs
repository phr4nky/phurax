//! Keyset pagination with sealed cursors and RFC 8288 `Link` headers.
//!
//! ```ignore
//! #[get("/orders")]
//! #[authenticated]
//! async fn list(&self, req: PageRequest<i64>) -> Result<Page<Order>> {
//!     // `req.after()`: the id the last page ended with (`None` on the first page).
//!     let rows = self.orders.after(req.after().copied(), req.fetch_limit()).await?;
//!     req.page(rows, |o| o.id)
//! }
//! ```
//!
//! The response is `{"items": [...], "next": "<cursor>"}` (`next` is `null`
//! on the last page) with `Link: </orders?cursor=…&limit=20>; rel="next"`.
//!
//! A cursor is the keyset position (`K`, chosen by the application: an id,
//! or `(created_at, id)`) sealed with AES-256-GCM: clients cannot read it,
//! change it or make one. It is bound to the endpoint (method and route
//! template, and the concrete path with its parameters), the query
//! parameters it was listed with (the filters, in any order), the caller
//! (subject and tenant) and an expiry; any other use is a `400` that says
//! nothing about why.
//!
//! ```toml
//! [pagination]
//! default_limit = 20   # without `limit`
//! max_limit = 100      # a larger `limit` is lowered to this
//! ttl_secs = 3600      # how long a cursor works
//! current = "p1"       # the key that seals new cursors
//!
//! [pagination.keys]
//! p1 = "…"             # PHURAX_PAGINATION__KEYS__P1: 32 random bytes, base64 (`openssl rand -base64 32`)
//! ```
//!
//! Without keys, dev and test use a random key per run. In prod an
//! application with a `PageRequest` endpoint does not start without one.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::{aead, hkdf};
use axum::Router;
use axum::extract::{FromRequestParts, MatchedPath, OriginalUri};
use axum::http::request::Parts;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use phurax_core::{Config, Container, Error, Extension, Principal, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The longest cursor accepted (characters); longer ones are refused before
/// they are decoded.
pub const MAX_CURSOR_LEN: usize = 1024;
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const INFO: &[u8] = b"phurax/pagination/v1";
/// The one message for every cursor that does not open: no oracle.
const INVALID: &str = "invalid or expired cursor: request the first page again without `cursor`";

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PaginationConfig {
    default_limit: u64,
    max_limit: u64,
    ttl_secs: u64,
    current: Option<String>,
    keys: BTreeMap<String, String>,
}

impl Default for PaginationConfig {
    fn default() -> Self {
        Self {
            default_limit: 20,
            max_limit: 100,
            ttl_secs: 3600,
            current: None,
            keys: BTreeMap::new(),
        }
    }
}

fn config_error(msg: impl std::fmt::Display) -> Error {
    Error::config(format!("pagination: {msg}"))
}

fn env_name(id: &str) -> String {
    format!("PHURAX_PAGINATION__KEYS__{}", id.to_ascii_uppercase())
}

fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// 32 bytes in base64 or base64url, with or without padding.
fn decode_key(value: &str) -> Option<Vec<u8>> {
    let normalized: String = value
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    B64.decode(normalized).ok().filter(|k| k.len() == 32)
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    aws_lc_rs::rand::fill(&mut out)
        .map_err(|_| Error::internal(std::io::Error::other("pagination: no randomness")))?;
    Ok(out)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// The AES-256-GCM key of one cursor: every cursor has its own salt and so
/// its own key, and the fixed nonce never repeats under a key.
fn cursor_key(prk: &hkdf::Prk, salt: &[u8]) -> Option<aead::LessSafeKey> {
    let mut key = [0u8; 32];
    prk.expand(&[INFO, salt], Len(32))
        .and_then(|okm| okm.fill(&mut key))
        .ok()?;
    aead::UnboundKey::new(&aead::AES_256_GCM, &key)
        .ok()
        .map(aead::LessSafeKey::new)
}

fn push_field(out: &mut Vec<u8>, field: Option<&str>) {
    match field {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v.as_bytes());
        }
    }
}

/// What a cursor is bound to besides its key: endpoint and caller. Fields
/// are length-prefixed, so no two bindings encode alike.
fn binding(method: &str, route: &str, principal: Option<&Principal>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + route.len());
    push_field(&mut out, Some(method));
    push_field(&mut out, Some(route));
    push_field(&mut out, principal.map(|p| p.subject.as_str()));
    push_field(&mut out, principal.and_then(|p| p.tenant.as_deref()));
    out
}

/// The binding of a cursor in a request: the endpoint and caller of
/// [`binding`], and the concrete path (its path parameters: the project
/// of `/projects/{id}/items`) and the other query parameters (the filters,
/// in any order) the page was listed with. A cursor of one project or one
/// filter never continues another's list.
fn request_binding(
    method: &str,
    route: &str,
    path: &str,
    kept_query: &str,
    principal: Option<&Principal>,
) -> Vec<u8> {
    let mut out = binding(method, route, principal);
    push_field(&mut out, Some(path));
    let mut filters: Vec<String> = kept_query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            format!("{}={}", decode_component(name), decode_component(value))
        })
        .collect();
    filters.sort();
    out.extend_from_slice(&(filters.len() as u32).to_be_bytes());
    for f in &filters {
        push_field(&mut out, Some(f));
    }
    out
}

fn associated_data(id: &str, binding: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(INFO.len() + id.len() + binding.len() + 5);
    aad.extend_from_slice(INFO);
    push_field(&mut aad, Some(id));
    aad.extend_from_slice(binding);
    aad
}

#[derive(Serialize, serde::Deserialize)]
struct Sealed<K> {
    /// The keyset position.
    p: K,
    /// Expiry, seconds since 1970.
    x: u64,
}

struct Inner {
    current: String,
    keys: HashMap<String, hkdf::Prk>,
    default_limit: u64,
    max_limit: u64,
    ttl_secs: u64,
    ephemeral: bool,
}

/// The cursor keys and limits, put into every request by the extension.
#[derive(Clone)]
struct Pagination {
    inner: Arc<Inner>,
}

impl Pagination {
    fn from_config(config: &Config, paginated_routes: bool) -> Result<Self> {
        let cfg: PaginationConfig = config.get_section("pagination")?;
        if cfg.default_limit == 0 || cfg.max_limit == 0 || cfg.default_limit > cfg.max_limit {
            return Err(config_error(
                "default_limit and max_limit are at least 1, and default_limit is at most \
                 max_limit ([pagination] default_limit = 20, max_limit = 100)",
            ));
        }
        if cfg.ttl_secs == 0 {
            return Err(config_error(
                "ttl_secs is at least 1 ([pagination] ttl_secs = 3600)",
            ));
        }
        let mut keys = HashMap::new();
        for (id, value) in &cfg.keys {
            if !valid_id(id) {
                return Err(config_error(format!(
                    "key id `{id}`: 1–32 lowercase letters, digits or `_` (it is part of every \
                     cursor)"
                )));
            }
            let bytes = decode_key(value).ok_or_else(|| {
                config_error(format!(
                    "pagination.keys.{id} ({}) is not 32 bytes of base64; create one with \
                     `openssl rand -base64 32`",
                    env_name(id)
                ))
            })?;
            keys.insert(
                id.clone(),
                hkdf::Salt::new(hkdf::HKDF_SHA256, INFO).extract(&bytes),
            );
        }
        let ephemeral = keys.is_empty();
        let current = if ephemeral {
            if !config.profile().is_dev_or_test() && paginated_routes {
                return Err(config_error(format!(
                    "endpoints take a `PageRequest`, but no key seals their cursors: set {} to \
                     32 random bytes in base64 (`openssl rand -base64 32`), the same on every \
                     instance",
                    env_name("p1")
                )));
            }
            // Dev, test, or no paginated endpoint: a key for this run only.
            let id = "dev".to_string();
            keys.insert(
                id.clone(),
                hkdf::Salt::new(hkdf::HKDF_SHA256, INFO).extract(&random::<32>()?),
            );
            id
        } else {
            match (&cfg.current, cfg.keys.len()) {
                (Some(c), _) => c.clone(),
                (None, 1) => cfg.keys.keys().next().cloned().unwrap_or_default(),
                (None, _) => {
                    return Err(config_error(
                        "several keys: set [pagination] current to the one that seals new \
                         cursors (keep the others until their cursors expired)",
                    ));
                }
            }
        };
        if !keys.contains_key(&current) {
            return Err(config_error(format!(
                "current = \"{current}\" has no key: set {}",
                env_name(&current)
            )));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                current,
                keys,
                default_limit: cfg.default_limit,
                max_limit: cfg.max_limit,
                ttl_secs: cfg.ttl_secs,
                ephemeral,
            }),
        })
    }

    fn seal<K: Serialize>(&self, binding: &[u8], position: &K) -> Result<String> {
        let expiry = now_secs().saturating_add(self.inner.ttl_secs);
        self.seal_until(binding, position, expiry)
    }

    fn seal_until<K: Serialize>(
        &self,
        binding: &[u8],
        position: &K,
        expiry: u64,
    ) -> Result<String> {
        let failed =
            |what: &str| Error::internal(std::io::Error::other(format!("pagination: {what}")));
        let id = &self.inner.current;
        let plaintext = serde_json::to_vec(&Sealed {
            p: position,
            x: expiry,
        })
        .map_err(Error::internal)?;
        let salt = random::<SALT_LEN>()?;
        let key = cursor_key(&self.inner.keys[id], &salt).ok_or_else(|| failed("HKDF failed"))?;
        let mut body = plaintext;
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::from(&associated_data(id, binding)[..]),
            &mut body,
        )
        .map_err(|_| failed("AES-GCM sealing failed"))?;
        let mut out = Vec::with_capacity(2 + id.len() + SALT_LEN + body.len());
        out.push(VERSION);
        out.push(id.len() as u8);
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&body);
        let cursor = B64.encode(out);
        if cursor.len() > MAX_CURSOR_LEN {
            return Err(failed(
                "the keyset position is too large for a cursor: use a few columns (an id, a \
                 timestamp)",
            ));
        }
        Ok(cursor)
    }

    /// The position in a cursor; `None` for anything that is not a cursor
    /// this application sealed for this binding and that has not expired.
    fn open<K: DeserializeOwned>(&self, binding: &[u8], cursor: &str) -> Option<K> {
        if cursor.is_empty() || cursor.len() > MAX_CURSOR_LEN {
            return None;
        }
        let bytes = B64.decode(cursor).ok()?;
        let (&version, rest) = bytes.split_first()?;
        let (&id_len, rest) = rest.split_first()?;
        if version != VERSION || rest.len() < id_len as usize + SALT_LEN + TAG_LEN {
            return None;
        }
        let (id, rest) = rest.split_at(id_len as usize);
        let id = std::str::from_utf8(id).ok()?;
        let prk = self.inner.keys.get(id)?;
        let (salt, sealed) = rest.split_at(SALT_LEN);
        let mut body = sealed.to_vec();
        let plaintext = cursor_key(prk, salt)?
            .open_in_place(
                aead::Nonce::assume_unique_for_key([0u8; 12]),
                aead::Aad::from(&associated_data(id, binding)[..]),
                &mut body,
            )
            .ok()?;
        let sealed: Sealed<K> = serde_json::from_slice(plaintext).ok()?;
        (sealed.x > now_secs()).then_some(sealed.p)
    }
}

// ------------------------------------------------------------- request

/// The page a client asks for: the position after which it continues
/// (from the sealed `cursor` query parameter) and how many items it wants
/// (`limit`). Take it as a parameter of an endpoint; `K` is the keyset
/// position, e.g. `i64` or `(Timestamp, i64)`.
///
/// - No `cursor`: the first page ([`after`](Self::after) is `None`).
/// - A cursor that was altered, made up, issued for another endpoint or
///   another caller (subject or tenant), or expired: `400`, the same
///   message for every case.
/// - `limit`: `[pagination] default_limit` without it; a larger value than
///   `max_limit` is lowered to `max_limit`; `0`, negative or not a number is
///   a `400`.
pub struct PageRequest<K> {
    after: Option<K>,
    limit: usize,
    pagination: Pagination,
    binding: Vec<u8>,
    /// `/path?other=params&` for the `next` link.
    link_base: String,
}

impl<K> std::fmt::Debug for PageRequest<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageRequest")
            .field("first", &self.after.is_none())
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl<K> PageRequest<K> {
    /// The position the previous page ended with; `None` on the first page.
    /// Continue strictly after it (`WHERE id > $1 ORDER BY id`).
    pub fn after(&self) -> Option<&K> {
        self.after.as_ref()
    }

    /// The number of items on this page.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// `limit() + 1`: load one item more than the page holds, so
    /// [`page`](Self::page) knows whether another page follows (no empty
    /// last page).
    pub fn fetch_limit(&self) -> usize {
        self.limit + 1
    }
}

impl<K: Serialize> PageRequest<K> {
    /// The response: the first `limit()` of `items` (loaded in keyset order
    /// with [`fetch_limit`](Self::fetch_limit)) and, if there were more, a
    /// sealed cursor after the last one, whose position `key` returns.
    pub fn page<T>(self, mut items: Vec<T>, key: impl Fn(&T) -> K) -> Result<Page<T>> {
        let more = items.len() > self.limit;
        items.truncate(self.limit);
        let next = match items.last() {
            Some(last) if more => Some(self.pagination.seal(&self.binding, &key(last))?),
            _ => None,
        };
        let link = next.as_ref().map(|c| {
            format!(
                "<{}cursor={c}&limit={}>; rel=\"next\"",
                self.link_base, self.limit
            )
        });
        Ok(Page { items, next, link })
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `application/x-www-form-urlencoded` decoding of one name or value.
fn decode_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A query parameter copied into the link, percent-encoded where it is not
/// a valid query character (so `<`, `>`, `"` or spaces cannot end the link
/// or the header); valid escapes stay as they are.
fn encode_query_part(raw: &str, out: &mut String) {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
            );
        let escape = b == b'%'
            && i + 2 < bytes.len()
            && hex(bytes[i + 1]).is_some()
            && hex(bytes[i + 2]).is_some();
        if keep || escape {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        i += 1;
    }
}

/// The path the client called, as an absolute-path reference: never a host
/// (`//evil.example/…` would be one), never characters that end the link.
fn link_path(path: &str) -> String {
    let mut out = String::from("/");
    encode_query_part(path.trim_start_matches('/'), &mut out);
    // `?` is a query character, not a path one.
    out.replace('?', "%3F")
}

/// Reads `cursor` and `limit`; keeps the other parameters for the link.
fn parse_query(query: &str) -> Result<(Option<String>, Option<String>, String)> {
    let (mut cursor, mut limit) = (None, None);
    let mut kept = String::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let slot = match decode_component(name).as_str() {
            "cursor" => &mut cursor,
            "limit" => &mut limit,
            _ => {
                encode_query_part(pair, &mut kept);
                kept.push('&');
                continue;
            }
        };
        if slot.replace(decode_component(value)).is_some() {
            return Err(Error::bad_request("give `cursor` and `limit` at most once"));
        }
    }
    Ok((cursor, limit, kept))
}

fn parse_limit(value: Option<&str>, default: u64, max: u64) -> Result<usize> {
    let Some(v) = value else {
        return Ok(default as usize);
    };
    let invalid = || Error::bad_request(format!("`limit` is a whole number from 1 to {max}"));
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    // Too many digits for a u64 is above the maximum too.
    let n = v.parse::<u64>().unwrap_or(u64::MAX);
    if n == 0 {
        return Err(invalid());
    }
    Ok(n.min(max) as usize)
}

impl<K, S> FromRequestParts<S> for PageRequest<K>
where
    K: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self> {
        let pagination = parts.extensions.get::<Pagination>().cloned().ok_or_else(|| {
            Error::internal(std::io::Error::other(
                "pagination: the extension is not running (`PageRequest` needs the `pagination` \
                 extension, which Phurax::builder() adds)",
            ))
        })?;
        let route = parts
            .extensions
            .get::<MatchedPath>()
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| {
                Error::internal(std::io::Error::other(
                    "pagination: `PageRequest` works in endpoints only (no matched route)",
                ))
            })?;
        let uri = parts
            .extensions
            .get::<OriginalUri>()
            .map(|u| u.0.clone())
            .unwrap_or_else(|| parts.uri.clone());
        let (cursor, limit, kept) = parse_query(uri.query().unwrap_or(""))?;
        let limit = parse_limit(
            limit.as_deref(),
            pagination.inner.default_limit,
            pagination.inner.max_limit,
        )?;
        let binding = request_binding(
            parts.method.as_str(),
            &route,
            uri.path(),
            &kept,
            parts.extensions.get::<Principal>(),
        );
        let after = match cursor {
            None => None,
            Some(c) => match pagination.open::<K>(&binding, &c) {
                Some(p) => Some(p),
                None => {
                    tracing::debug!(route = %route, "pagination: a cursor was refused");
                    return Err(Error::bad_request(INVALID));
                }
            },
        };
        let link_base = format!("{}?{kept}", link_path(uri.path()));
        Ok(Self {
            after,
            limit,
            pagination,
            binding,
            link_base,
        })
    }
}

// ------------------------------------------------------------ response

/// One page of a list: `{"items": [...], "next": "<cursor>"}`, with
/// `next: null` on the last page, and a `Link: <…>; rel="next"` header
/// (RFC 8288) with the relative URL of the next page. Made by
/// [`PageRequest::page`].
#[derive(Debug)]
pub struct Page<T> {
    items: Vec<T>,
    next: Option<String>,
    link: Option<String>,
}

impl<T> Page<T> {
    /// The items of this page.
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// The sealed cursor of the next page; `None` on the last page.
    pub fn next(&self) -> Option<&str> {
        self.next.as_deref()
    }

    /// The same page with every item converted, e.g. from entities to
    /// response types.
    pub fn map<U>(self, f: impl FnMut(T) -> U) -> Page<U> {
        Page {
            items: self.items.into_iter().map(f).collect(),
            next: self.next,
            link: self.link,
        }
    }
}

#[derive(Serialize)]
struct Body<'a, T> {
    items: &'a [T],
    next: Option<&'a str>,
}

impl<T: Serialize> IntoResponse for Page<T> {
    fn into_response(self) -> Response {
        let mut response = phurax_web::json(&Body {
            items: &self.items,
            next: self.next.as_deref(),
        });
        if response.status().is_success()
            && let Some(link) = self.link.and_then(|l| HeaderValue::from_str(&l).ok())
        {
            response.headers_mut().insert(header::LINK, link);
        }
        response
    }
}

// ----------------------------------------------------------- extension

/// Builds the cursor keys and puts them into every request. Part of
/// `Phurax::builder()`; add it yourself only to a `PhuraxBuilder::bare()`.
#[derive(Default)]
pub struct PaginationExtension;

#[async_trait]
impl Extension for PaginationExtension {
    fn name(&self) -> &'static str {
        "pagination"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let paginated = phurax_web::routes().iter().any(|r| r.paginated);
        let pagination = Pagination::from_config(container.config(), paginated)?;
        if pagination.inner.ephemeral && paginated {
            tracing::warn!(
                "pagination: no [pagination.keys], cursors use a key for this run only (dev/test)"
            );
        }
        container.insert(pagination);
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let pagination = container
            .try_get::<Pagination>()
            .ok_or_else(|| Error::Injection("pagination keys missing".into()))?;
        Ok(router.layer(axum::Extension((*pagination).clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    fn pagination(toml: &str, profile: Profile, routes: bool) -> Result<Pagination> {
        Pagination::from_config(&Config::from_toml_str(toml, profile).unwrap(), routes)
    }

    fn key() -> String {
        B64.encode(random::<32>().unwrap())
    }

    fn alice() -> Principal {
        let mut p = Principal::new("alice", ["user"]);
        p.tenant = Some("acme".into());
        p
    }

    fn bind(p: Option<&Principal>) -> Vec<u8> {
        binding("GET", "/orders", p)
    }

    #[test]
    fn round_trip_and_bindings() {
        let pg = pagination("", Profile::Test, true).unwrap();
        let a = alice();
        let cursor = pg
            .seal(&bind(Some(&a)), &(917_364_028_551i64, "x".to_string()))
            .unwrap();
        assert!(cursor.len() < 200, "{cursor}");
        assert!(
            !cursor.contains("917364028551"),
            "the position is not readable"
        );
        let p: Option<(i64, String)> = pg.open(&bind(Some(&a)), &cursor);
        assert_eq!(p, Some((917_364_028_551, "x".into())));

        // Another endpoint, method, user, tenant, or anonymous: refused.
        let other = [
            binding("GET", "/invoices", Some(&a)),
            binding("POST", "/orders", Some(&a)),
            bind(Some(&Principal::new("bob", ["user"]))),
            bind(Some(&{
                let mut p = alice();
                p.tenant = Some("globex".into());
                p
            })),
            bind(Some(&{
                let mut p = alice();
                p.tenant = None;
                p
            })),
            bind(None),
        ];
        for b in &other {
            assert!(pg.open::<(i64, String)>(b, &cursor).is_none());
        }
        // Another key (another application, or a restart in dev): refused.
        let other_app = pagination("", Profile::Test, true).unwrap();
        assert!(
            other_app
                .open::<(i64, String)>(&bind(Some(&a)), &cursor)
                .is_none()
        );
    }

    /// K80: a cursor is bound to the concrete path (path parameters) and
    /// the filters, not only to the route template: a cursor of project A
    /// does not continue project B's list, nor another filter's.
    #[test]
    fn cursors_are_bound_to_path_parameters_and_filters() {
        let pg = pagination("", Profile::Test, true).unwrap();
        let a = alice();
        let route = "/projects/{id}/items";
        let at = |path: &str, query: &str| request_binding("GET", route, path, query, Some(&a));
        let cursor = pg
            .seal(&at("/projects/a/items", "status=open&q=x%20y&"), &7i64)
            .unwrap();
        assert_eq!(
            pg.open::<i64>(&at("/projects/a/items", "status=open&q=x%20y&"), &cursor),
            Some(7)
        );
        // The same filters in another order or encoding: the same list.
        assert_eq!(
            pg.open::<i64>(&at("/projects/a/items", "q=x+y&status=open&"), &cursor),
            Some(7)
        );
        for (path, query) in [
            ("/projects/b/items", "status=open&q=x%20y&"),
            ("/projects/a/items", "status=closed&q=x%20y&"),
            ("/projects/a/items", "status=open&"),
            ("/projects/a/items", "status=open&q=x%20y&tenant=b&"),
        ] {
            assert!(
                pg.open::<i64>(&at(path, query), &cursor).is_none(),
                "{path}?{query}"
            );
        }
    }

    #[test]
    fn fields_are_not_ambiguous() {
        // A subject that contains the tenant does not collide with it.
        let mut p1 = Principal::new("alice", ["user"]);
        p1.tenant = Some("acme".into());
        let p2 = Principal::new("aliceacme", ["user"]);
        assert_ne!(bind(Some(&p1)), bind(Some(&p2)));
        assert_ne!(binding("GET", "/a", None), binding("GE", "T/a", None));
    }

    #[test]
    fn tampering_fails() {
        let pg = pagination("", Profile::Test, true).unwrap();
        let b = bind(None);
        let cursor = pg.seal(&b, &42i64).unwrap();
        let bytes = B64.decode(&cursor).unwrap();
        // Every single bit flip is refused.
        for i in 0..bytes.len() {
            for bit in 0..8 {
                let mut t = bytes.clone();
                t[i] ^= 1 << bit;
                assert!(
                    pg.open::<i64>(&b, &B64.encode(&t)).is_none(),
                    "byte {i} bit {bit}"
                );
            }
        }
        // Truncated, extended, empty, not base64, oversized.
        for len in 0..bytes.len() {
            assert!(pg.open::<i64>(&b, &B64.encode(&bytes[..len])).is_none());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(pg.open::<i64>(&b, &B64.encode(&longer)).is_none());
        assert!(pg.open::<i64>(&b, "").is_none());
        assert!(pg.open::<i64>(&b, "not a cursor!").is_none());
        assert!(
            pg.open::<i64>(&b, &"A".repeat(MAX_CURSOR_LEN + 1))
                .is_none()
        );
        // Another type than the endpoint's position.
        assert!(pg.open::<String>(&b, &cursor).is_none());
        assert_eq!(pg.open::<i64>(&b, &cursor), Some(42));
    }

    #[test]
    fn expired_cursors_fail() {
        let pg = pagination("[pagination]\nttl_secs = 1\n", Profile::Test, true).unwrap();
        let b = bind(None);
        // Sealed by the right key for the right caller, but expired.
        let expired = pg.seal_until(&b, &1i64, now_secs() - 1).unwrap();
        assert!(pg.open::<i64>(&b, &expired).is_none());
        let now = pg.seal_until(&b, &1i64, now_secs()).unwrap();
        assert!(pg.open::<i64>(&b, &now).is_none());
        assert_eq!(pg.open::<i64>(&b, &pg.seal(&b, &1i64).unwrap()), Some(1));
    }

    #[test]
    fn rotation() {
        let (old, new) = (key(), key());
        let before = pagination(
            &format!("[pagination.keys]\np1 = \"{old}\"\n"),
            Profile::Prod,
            true,
        )
        .unwrap();
        let after = pagination(
            &format!("[pagination]\ncurrent = \"p2\"\n[pagination.keys]\np1 = \"{old}\"\np2 = \"{new}\"\n"),
            Profile::Prod,
            true,
        )
        .unwrap();
        let b = bind(None);
        let old_cursor = before.seal(&b, &7i64).unwrap();
        assert_eq!(after.open::<i64>(&b, &old_cursor), Some(7));
        let new_cursor = after.seal(&b, &8i64).unwrap();
        assert!(before.open::<i64>(&b, &new_cursor).is_none());
        // Standard base64 with padding works too (`openssl rand -base64 32`).
        let std = base64::engine::general_purpose::STANDARD.encode(random::<32>().unwrap());
        assert!(
            pagination(
                &format!("[pagination.keys]\np1 = \"{std}\"\n"),
                Profile::Prod,
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn configuration_errors_name_the_fix() {
        let err = pagination("", Profile::Prod, true)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("PHURAX_PAGINATION__KEYS__P1"), "{err}");
        // No paginated endpoint: no key needed.
        assert!(pagination("", Profile::Prod, false).is_ok());
        let err = pagination("[pagination.keys]\np1 = \"short\"\n", Profile::Prod, true)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("PHURAX_PAGINATION__KEYS__P1"), "{err}");
        let two = format!(
            "[pagination.keys]\np1 = \"{}\"\np2 = \"{}\"\n",
            key(),
            key()
        );
        let err = pagination(&two, Profile::Prod, true)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("current"), "{err}");
        let missing = format!(
            "[pagination]\ncurrent = \"p9\"\n[pagination.keys]\np1 = \"{}\"\n",
            key()
        );
        let err = pagination(&missing, Profile::Prod, true)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("PHURAX_PAGINATION__KEYS__P9"), "{err}");
        for bad in [
            "[pagination]\nmax_limit = 0\n",
            "[pagination]\ndefault_limit = 200\n",
            "[pagination]\nttl_secs = 0\n",
            "[pagination]\nunknown = 1\n",
        ] {
            assert!(pagination(bad, Profile::Test, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn limits() {
        assert_eq!(parse_limit(None, 20, 100).unwrap(), 20);
        assert_eq!(parse_limit(Some("5"), 20, 100).unwrap(), 5);
        assert_eq!(parse_limit(Some("1000"), 20, 100).unwrap(), 100);
        assert_eq!(
            parse_limit(Some("99999999999999999999999"), 20, 100).unwrap(),
            100
        );
        for bad in ["0", "-1", "+5", "", "1.5", "ten", "0x10", " 5"] {
            assert!(parse_limit(Some(bad), 20, 100).is_err(), "{bad}");
        }
    }

    #[test]
    fn query_and_link() {
        let (c, l, kept) = parse_query("status=open&cursor=abc&limit=5&q=a%20b+c").unwrap();
        assert_eq!(c.as_deref(), Some("abc"));
        assert_eq!(l.as_deref(), Some("5"));
        assert_eq!(kept, "status=open&q=a%20b+c&");
        // Encoded names are still recognised.
        let (c, _, kept) = parse_query("%63ursor=abc").unwrap();
        assert_eq!(c.as_deref(), Some("abc"));
        assert_eq!(kept, "");
        assert!(parse_query("cursor=a&cursor=b").is_err());
        assert!(parse_query("limit=1&limit=2").is_err());
        // Characters that could end the link or the header are encoded.
        let (_, _, kept) = parse_query("x=<a>\"b\"&y=%zz&z=%41").unwrap();
        assert_eq!(kept, "x=%3Ca%3E%22b%22&y=%25zz&z=%41&");
        assert_eq!(link_path("/api/orders"), "/api/orders");
        assert_eq!(link_path("//evil.example/x"), "/evil.example/x");
        assert_eq!(link_path("/a b/<c>"), "/a%20b/%3Cc%3E");
    }

    #[test]
    fn decode() {
        assert_eq!(decode_component("a%20b+c%"), "a b c%");
        assert_eq!(decode_component("%4"), "%4");
        assert_eq!(decode_component("%41"), "A");
    }
}

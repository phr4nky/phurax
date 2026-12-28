//! Conditional requests (RFC 9110 §8.8.3, §13): entity tags, `304 Not
//! Modified` for `If-None-Match`, and `If-Match` against lost updates.
//!
//! ```toml
//! [http.etags]
//! enabled = true                  # default
//! max_body_bytes = 1048576        # larger bodies get no automatic ETag
//! ```
//!
//! Read side, without user code: a `200 OK` answer to `GET`/`HEAD` with a
//! complete body up to `max_body_bytes` and no `ETag` of its own gets a
//! strong ETag (SHA-256 of the body). A request whose `If-None-Match`
//! matches the response's ETag gets `304 Not Modified` without a body.
//!
//! Write side: the [`IfMatch`] extractor, checked against the resource's
//! current [`ETag`]: `412 Precondition Failed` when it changed, `428
//! Precondition Required` when the client sent no `If-Match`.

use std::convert::Infallible;
use std::fmt;

use base64::Engine as _;
use phurax_core::{Error, Result};
use phurax_http::body::{Body, HttpBody};
use phurax_http::extract::{FromRequestParts, Request};
use phurax_http::http::header::{self, HeaderMap, HeaderValue};
use phurax_http::http::request::Parts;
use phurax_http::http::{Method, StatusCode};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, IntoResponseParts, Response, ResponseParts};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `[http.etags]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct EtagsConfig {
    pub(crate) enabled: bool,
    pub(crate) max_body_bytes: usize,
}

impl Default for EtagsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_body_bytes: 1024 * 1024,
        }
    }
}

/// Bytes of the SHA-256 kept in a computed ETag (128 bits, 22 characters).
const HASH_BYTES: usize = 16;

/// An entity tag: the validator of one representation of a resource
/// (`ETag: "…"`).
///
/// Build it from what changes when the resource changes:
///
/// ```
/// use phurax_web::ETag;
/// let tag = ETag::from_version(7u64);          // a version column
/// assert_eq!(tag.to_string(), "\"7\"");
/// let tag = ETag::of(&serde_json::json!({ "name": "Ada" })).unwrap();
/// assert!(!tag.is_weak());                     // same as the automatic ETag of that JSON body
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ETag {
    opaque: String,
    weak: bool,
}

impl ETag {
    /// A strong ETag from an opaque value. Allowed are visible ASCII
    /// characters except `"` (RFC 9110 `etagc`), at most 256 of them;
    /// anything else is a `400` (`Error::BadRequest`), so the value can never
    /// break the header.
    pub fn new(opaque: impl Into<String>) -> Result<Self> {
        let opaque = opaque.into();
        if opaque.len() > 256 || !opaque.bytes().all(is_etagc_ascii) {
            return Err(Error::bad_request(
                "an ETag allows at most 256 visible ASCII characters, no `\"`",
            ));
        }
        Ok(Self {
            opaque,
            weak: false,
        })
    }

    /// A strong ETag from a version number (a version column, a counter,
    /// an `updated_at` in milliseconds): `"7"`.
    pub fn from_version(version: impl Into<i128>) -> Self {
        Self {
            opaque: version.into().to_string(),
            weak: false,
        }
    }

    /// A strong ETag from bytes: SHA-256, the first 128 bits in base64url.
    /// The automatic ETag of a response body is `ETag::from_bytes(body)`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        Self {
            opaque: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..HASH_BYTES]),
            weak: false,
        }
    }

    /// A strong ETag of a value's JSON: the same ETag Phurax computes for a
    /// `GET` that returns this value, so an update endpoint can check
    /// `If-Match` without a version column.
    pub fn of<T: Serialize + ?Sized>(value: &T) -> Result<Self> {
        Ok(Self::from_bytes(&serde_json::to_vec(value)?))
    }

    /// This ETag as a weak one (`W/"…"`): equal content, maybe not equal
    /// bytes. Weak ETags never satisfy `If-Match`.
    pub fn into_weak(mut self) -> Self {
        self.weak = true;
        self
    }

    /// Whether this is a weak ETag.
    pub fn is_weak(&self) -> bool {
        self.weak
    }

    /// The opaque value, without quotes and `W/`.
    pub fn opaque(&self) -> &str {
        &self.opaque
    }

    /// The value of the `ETag` header.
    pub fn to_header_value(&self) -> HeaderValue {
        // Only `etagc` characters: always a valid header value.
        HeaderValue::from_str(&self.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("\"\""))
    }

    fn strong_eq(&self, tag: &Tag) -> bool {
        !self.weak && !tag.weak && self.opaque.as_bytes() == &*tag.opaque
    }

    fn weak_eq(&self, tag: &Tag) -> bool {
        self.opaque.as_bytes() == &*tag.opaque
    }
}

impl fmt::Display for ETag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.weak {
            f.write_str("W/")?;
        }
        write!(f, "\"{}\"", self.opaque)
    }
}

impl IntoResponseParts for ETag {
    type Error = Infallible;

    fn into_response_parts(
        self,
        mut res: ResponseParts,
    ) -> std::result::Result<ResponseParts, Infallible> {
        res.headers_mut()
            .insert(header::ETAG, self.to_header_value());
        Ok(res)
    }
}

/// `%x21 / %x23-7E` (RFC 9110 `etagc` without `obs-text`).
fn is_etagc_ascii(b: u8) -> bool {
    b == 0x21 || (0x23..=0x7e).contains(&b)
}

/// An entity tag as a client sent it (may hold `obs-text`).
#[derive(Debug, PartialEq, Eq)]
struct Tag {
    weak: bool,
    opaque: Box<[u8]>,
}

/// An `If-Match` / `If-None-Match` condition.
#[derive(Debug, PartialEq, Eq)]
enum Condition {
    /// `*`
    Any,
    /// A list of entity tags.
    Tags(Vec<Tag>),
    /// Not `*` and not a list of entity tags.
    Invalid,
}

/// Parses all fields of a header into one condition; `None` when the header
/// is absent (or holds only empty list elements).
fn parse_condition<'a>(values: impl IntoIterator<Item = &'a HeaderValue>) -> Option<Condition> {
    let mut any = false;
    let mut tags = Vec::new();
    let mut seen = false;
    for value in values {
        match parse_field(value.as_bytes(), &mut tags) {
            Ok(star) => {
                any |= star;
                seen |= star;
            }
            Err(()) => return Some(Condition::Invalid),
        }
    }
    seen |= !tags.is_empty();
    if !seen {
        return None;
    }
    match (any, tags.is_empty()) {
        (true, true) => Some(Condition::Any),
        // `*` is only valid on its own.
        (true, false) => Some(Condition::Invalid),
        (false, _) => Some(Condition::Tags(tags)),
    }
}

/// One field value: `*` (returns `true`) or `#entity-tag` (appended).
fn parse_field(s: &[u8], tags: &mut Vec<Tag>) -> std::result::Result<bool, ()> {
    let trimmed = s.trim_ascii();
    if trimmed == b"*" {
        return Ok(true);
    }
    let mut i = 0;
    let n = s.len();
    let ows = |i: &mut usize| {
        while *i < n && matches!(s[*i], b' ' | b'\t') {
            *i += 1;
        }
    };
    loop {
        ows(&mut i);
        if i == n {
            return Ok(false);
        }
        if s[i] == b',' {
            // Empty list element: allowed and ignored.
            i += 1;
            continue;
        }
        let weak = s[i..].starts_with(b"W/");
        if weak {
            i += 2;
        }
        if i >= n || s[i] != b'"' {
            return Err(());
        }
        i += 1;
        let start = i;
        while i < n && (is_etagc_ascii(s[i]) || s[i] >= 0x80) {
            i += 1;
        }
        if i >= n || s[i] != b'"' {
            return Err(());
        }
        tags.push(Tag {
            weak,
            opaque: s[start..i].into(),
        });
        i += 1;
        ows(&mut i);
        if i < n {
            if s[i] != b',' {
                return Err(());
            }
            i += 1;
        }
    }
}

/// The `If-Match` header of a request, as an endpoint parameter: guards an
/// update against lost updates (RFC 9110 §13.1.1).
///
/// ```ignore
/// #[put("/{id}")]
/// #[roles_allowed("editor")]
/// async fn update(&self, id: i64, if_match: IfMatch, body: Json<Doc>) -> Result<Tagged<Doc>> {
///     let current = self.repo.find(id).await?.ok_or_else(|| Error::not_found("document"))?;
///     if_match.check(&ETag::from_version(current.version))?;   // 428 / 412
///     let saved = self.repo.update(id, body.0).await?;
///     Ok(Tagged(ETag::from_version(saved.version), saved))
/// }
/// ```
///
/// Checks use the strong comparison: a weak ETag never matches. A malformed
/// header matches nothing (`412`), so a broken client cannot slip past the
/// check.
#[derive(Debug)]
pub struct IfMatch(Option<Condition>);

impl IfMatch {
    /// Whether the request carries `If-Match`.
    pub fn is_present(&self) -> bool {
        self.0.is_some()
    }

    /// Requires `If-Match` and checks it against the resource's current
    /// ETag: `Error::PreconditionRequired` (`428`) when it is missing,
    /// `Error::PreconditionFailed` (`412`) when it does not match.
    pub fn check(&self, current: &ETag) -> Result<()> {
        if self.0.is_none() {
            return Err(Error::precondition_required(
                "this request must be conditional: send `If-Match` with the ETag of the \
                 resource (from the `ETag` header of a GET)",
            ));
        }
        self.check_if_present(current)
    }

    /// Like [`IfMatch::check`], but a request without `If-Match` passes
    /// (for endpoints whose clients may update unconditionally).
    pub fn check_if_present(&self, current: &ETag) -> Result<()> {
        let ok = match &self.0 {
            None | Some(Condition::Any) => true,
            Some(Condition::Tags(tags)) => tags.iter().any(|t| current.strong_eq(t)),
            Some(Condition::Invalid) => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::precondition_failed(
                "the resource has changed since it was read (`If-Match` does not match its \
                 current ETag): GET it again and retry with the new ETag",
            ))
        }
    }

    /// The `If-Match` of a header map.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        Self(parse_condition(headers.get_all(header::IF_MATCH)))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for IfMatch {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> std::result::Result<Self, Infallible> {
        Ok(Self::from_headers(&parts.headers))
    }
}

/// A JSON response with an `ETag` header: `Tagged(etag, value)`. Return it
/// from a `GET` to choose the ETag (e.g. a version) instead of the automatic
/// hash of the body, and from an update to hand the client the new ETag.
#[derive(Debug)]
pub struct Tagged<T>(pub ETag, pub T);

impl<T: Serialize> IntoResponse for Tagged<T> {
    fn into_response(self) -> Response {
        let mut res = crate::json(&self.1);
        if res.status().is_success() {
            res.headers_mut()
                .insert(header::ETAG, self.0.to_header_value());
        }
        res
    }
}

/// Whether `If-None-Match` is satisfied, i.e. the client has the current
/// representation (weak comparison, RFC 9110 §13.1.2).
fn none_match_hit(condition: &Condition, etag: Option<&ETag>) -> bool {
    match condition {
        Condition::Any => true,
        Condition::Tags(tags) => etag.is_some_and(|e| tags.iter().any(|t| e.weak_eq(t))),
        // A malformed header is ignored: the full response is always safe.
        Condition::Invalid => false,
    }
}

/// The response's own `ETag` header, if it holds exactly one entity tag.
fn response_etag(headers: &HeaderMap) -> Option<ETag> {
    let mut tags = Vec::new();
    let value = headers.get(header::ETAG)?;
    match parse_field(value.as_bytes(), &mut tags) {
        Ok(false) if tags.len() == 1 => {
            let t = tags.pop()?;
            let opaque = String::from_utf8(t.opaque.into_vec()).ok()?;
            Some(ETag {
                opaque,
                weak: t.weak,
            })
        }
        _ => None,
    }
}

/// Headers a `304` must not carry: they describe the body it does not have.
const BODY_HEADERS: [header::HeaderName; 6] = [
    header::CONTENT_TYPE,
    header::CONTENT_LENGTH,
    header::CONTENT_ENCODING,
    header::CONTENT_LANGUAGE,
    header::CONTENT_RANGE,
    header::TRANSFER_ENCODING,
];

/// The `[http.etags]` layer: automatic ETags and `If-None-Match` for `GET`
/// and `HEAD`.
pub(crate) async fn conditional_get(max: usize, mut req: Request, next: Next) -> Response {
    let head = req.method() == Method::HEAD;
    if !head && req.method() != Method::GET {
        return next.run(req).await;
    }
    // A HEAD is answered by the GET handler; the router drops the body
    // before this layer could hash it, so run it as the GET it stands for
    // and drop the body here.
    if head {
        *req.method_mut() = Method::GET;
    }
    let condition = parse_condition(req.headers().get_all(header::IF_NONE_MATCH));
    let res = next.run(req).await;
    if res.status() != StatusCode::OK {
        return finish(res, head);
    }
    let res = add_etag(res, max).await;
    if let Some(condition) = condition {
        let etag = response_etag(res.headers());
        // A response that sets cookies is always sent in full: a 304 must
        // not lose them, nor repeat them without the body they belong to.
        if none_match_hit(&condition, etag.as_ref())
            && !res.headers().contains_key(header::SET_COOKIE)
        {
            return not_modified(res);
        }
    }
    finish(res, head)
}

/// Adds the hash of a complete body up to `max` bytes as ETag, unless the
/// response has one or streams (Server-Sent Events, unknown length).
async fn add_etag(res: Response, max: usize) -> Response {
    if res.headers().contains_key(header::ETAG) {
        return res;
    }
    let event_stream = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    let len = res.body().size_hint().exact();
    if event_stream || len.is_none_or(|n| n > max as u64) {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let bytes = match phurax_http::body::to_bytes(body, max).await {
        Ok(b) => b,
        Err(e) => return Error::internal(e).into_response(),
    };
    parts.headers.insert(header::ETAG, hashed(&bytes));
    Response::from_parts(parts, Body::from(bytes))
}

/// `ETag::from_bytes(bytes)` as a header, without the strings in between.
fn hashed(bytes: &[u8]) -> HeaderValue {
    use base64::Engine as _;
    // 22 characters for 128 bits, in quotes.
    let mut tag = [b'"'; 24];
    let digest = Sha256::digest(bytes);
    let written = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode_slice(&digest[..HASH_BYTES], &mut tag[1..23]);
    match (written, HeaderValue::from_bytes(&tag)) {
        (Ok(22), Ok(value)) => value,
        _ => ETag::from_bytes(bytes).to_header_value(),
    }
}

fn not_modified(res: Response) -> Response {
    let (mut parts, _) = res.into_parts();
    parts.status = StatusCode::NOT_MODIFIED;
    for name in BODY_HEADERS {
        parts.headers.remove(name);
    }
    Response::from_parts(parts, Body::empty())
}

/// For a HEAD: the headers of the GET, no body.
fn finish(res: Response, head: bool) -> Response {
    if !head {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    if let Some(n) = body.size_hint().exact()
        && !parts.headers.contains_key(header::CONTENT_LENGTH)
    {
        parts
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    }
    Response::from_parts(parts, Body::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(values: &[&[u8]]) -> Option<Condition> {
        let values: Vec<HeaderValue> = values
            .iter()
            .map(|v| HeaderValue::from_bytes(v).unwrap())
            .collect();
        parse_condition(values.iter())
    }

    fn tag(weak: bool, s: &str) -> Tag {
        Tag {
            weak,
            opaque: s.as_bytes().into(),
        }
    }

    #[test]
    fn the_automatic_etag_is_the_one_of_from_bytes() {
        for body in [&b""[..], b"a", &[0xff; 1000]] {
            assert_eq!(hashed(body), ETag::from_bytes(body).to_header_value());
        }
    }

    #[test]
    fn parses_lists() {
        assert_eq!(cond(&[]), None);
        assert_eq!(cond(&[b""]), None);
        assert_eq!(cond(&[b" , ,"]), None);
        assert_eq!(cond(&[b"*"]), Some(Condition::Any));
        assert_eq!(cond(&[b" * "]), Some(Condition::Any));
        assert_eq!(
            cond(&[b"\"a\", W/\"b\" ,\"\"", b"\"c\""]),
            Some(Condition::Tags(vec![
                tag(false, "a"),
                tag(true, "b"),
                tag(false, ""),
                tag(false, "c"),
            ]))
        );
        assert_eq!(
            cond(&[b",\"x\",,"]),
            Some(Condition::Tags(vec![tag(false, "x")]))
        );
    }

    #[test]
    fn malformed_input_is_invalid_and_never_panics() {
        for bad in [
            &b"abc"[..],
            b"\"a",
            b"\"a\" \"b\"",
            b"W/",
            b"W/a",
            b"w/\"a\"",
            b"\"a\"x",
            b"\"a\",*",
            b"**",
            b"\"a\"b\"",
            b"W/ \"a\"",
            b"\"a b\"",
        ] {
            assert_eq!(cond(&[bad]), Some(Condition::Invalid), "{bad:?}");
        }
        // `*` together with tags (also across fields).
        assert_eq!(cond(&[b"*", b"\"a\""]), Some(Condition::Invalid));
        // Every prefix of a valid list, every single byte: no panic.
        let full = b"W/\"x\", \"y\" ,\"\xff\"";
        for i in 0..=full.len() {
            let _ = cond(&[&full[..i]]);
        }
        for b in 0x20..=0xffu8 {
            if b == 0x7f {
                continue;
            }
            let _ = cond(&[&[b]]);
            let _ = cond(&[&[b'"', b]]);
            let _ = cond(&[&[b'W', b'/', b'"', b, b'"']]);
        }
        // obs-text is allowed inside a tag, but never equals a server tag.
        assert_eq!(
            cond(&[b"\"\xe2\x82\xac\""]),
            Some(Condition::Tags(vec![Tag {
                weak: false,
                opaque: (*b"\xe2\x82\xac").into(),
            }]))
        );
    }

    #[test]
    fn if_match_uses_strong_comparison() {
        let current = ETag::from_version(7u64);
        let check = |v: Option<&[u8]>| {
            let mut h = HeaderMap::new();
            if let Some(v) = v {
                h.insert(header::IF_MATCH, HeaderValue::from_bytes(v).unwrap());
            }
            IfMatch::from_headers(&h)
                .check(&current)
                .map_err(|e| e.status().as_u16())
        };
        assert_eq!(check(None), Err(428));
        assert_eq!(check(Some(b"\"7\"")), Ok(()));
        assert_eq!(check(Some(b"\"6\", \"7\"")), Ok(()));
        assert_eq!(check(Some(b"*")), Ok(()));
        assert_eq!(check(Some(b"\"6\"")), Err(412));
        // Weak tags never match If-Match.
        assert_eq!(check(Some(b"W/\"7\"")), Err(412));
        // Garbage fails closed.
        assert_eq!(check(Some(b"7")), Err(412));
        assert_eq!(check(Some(b"\"7")), Err(412));
        assert_eq!(check(Some(b"\"7\", *")), Err(412));
        // A weak current ETag matches nothing.
        let weak = current.clone().into_weak();
        let mut h = HeaderMap::new();
        h.insert(header::IF_MATCH, HeaderValue::from_static("\"7\""));
        assert!(IfMatch::from_headers(&h).check(&weak).is_err());
        // Optional check: absent passes, a mismatch still fails.
        assert!(
            IfMatch::from_headers(&HeaderMap::new())
                .check_if_present(&current)
                .is_ok()
        );
        h.insert(header::IF_MATCH, HeaderValue::from_static("\"8\""));
        assert!(
            IfMatch::from_headers(&h)
                .check_if_present(&current)
                .is_err()
        );
    }

    #[test]
    fn if_none_match_uses_weak_comparison() {
        let etag = ETag::new("abc").unwrap();
        let hit = |v: &[u8], e: Option<&ETag>| none_match_hit(&cond(&[v]).unwrap(), e);
        assert!(hit(b"\"abc\"", Some(&etag)));
        assert!(hit(b"W/\"abc\"", Some(&etag)));
        assert!(hit(b"W/\"abc\"", Some(&etag.clone().into_weak())));
        assert!(hit(b"\"x\", \"abc\"", Some(&etag)));
        assert!(!hit(b"\"abd\"", Some(&etag)));
        assert!(!hit(b"\"abc\"", None));
        assert!(hit(b"*", None));
        assert!(!hit(b"abc", Some(&etag)));
    }

    #[test]
    fn etag_values_cannot_inject_headers() {
        for bad in ["a\"b", "a\r\nSet-Cookie: x=1", "a b", "\u{20ac}", "a\0"] {
            assert!(ETag::new(bad).is_err(), "{bad:?}");
        }
        assert!(ETag::new("x".repeat(257)).is_err());
        assert_eq!(ETag::new("v1.2-x").unwrap().to_string(), "\"v1.2-x\"");
        assert_eq!(ETag::from_version(-3i64).to_string(), "\"-3\"");
        assert_eq!(ETag::from_version(7u8).into_weak().to_string(), "W/\"7\"");
        let h = ETag::from_bytes(b"hello");
        assert_eq!(h.opaque().len(), 22);
        assert!(h.opaque().bytes().all(is_etagc_ascii));
        assert_eq!(
            ETag::of(&serde_json::json!({"a": 1})).unwrap(),
            ETag::from_bytes(br#"{"a":1}"#)
        );
    }

    #[test]
    fn reads_the_response_etag() {
        let mut h = HeaderMap::new();
        assert_eq!(response_etag(&h), None);
        h.insert(header::ETAG, HeaderValue::from_static("W/\"x\""));
        assert_eq!(response_etag(&h), Some(ETag::new("x").unwrap().into_weak()));
        h.insert(header::ETAG, HeaderValue::from_static("\"x\", \"y\""));
        assert_eq!(response_etag(&h), None);
        h.insert(header::ETAG, HeaderValue::from_static("x"));
        assert_eq!(response_etag(&h), None);
    }
}

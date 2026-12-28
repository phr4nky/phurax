//! gRPC services under the same access rules, validation, audit and limits
//! as REST endpoints (feature `grpc`).
//!
//! ```ignore
//! #[grpc_message]
//! pub struct GetOrder {
//!     #[tag(1)]
//!     pub id: String,
//! }
//!
//! #[grpc("shop.v1.Orders")]
//! impl OrderService {
//!     #[rpc]
//!     #[permissions_allowed("orders:read")]
//!     async fn get_order(&self, request: GetOrder) -> Result<Order> { … }
//! }
//! ```
//!
//! An RPC is the route `POST /shop.v1.Orders/GetOrder` of the application's
//! router, so authentication, HTTP hardening and rate limits apply to it as
//! to every endpoint. This module is the wire format (unary and streaming
//! calls, protobuf messages, gzip-compressed requests, gRPC-Web), the mapping of [`Error`] to
//! gRPC status codes, and the `.proto` files of the services
//! ([`proto_files`]).
//!
//! [`Streaming`] as the request and [`ResponseStream`] as the response make
//! a method streaming.
//!
//! - The access rule runs before the request message, or the first message
//!   of a request stream, is read.
//! - Streams end with the caller's credential, as WebSockets and event
//!   streams do: at [`Principal::revalidate_at`] (a token's `exp`, browser
//!   sessions after 5 minutes, API keys after 15) a response stream ends
//!   with `UNAUTHENTICATED`, and so does a call still reading its request
//!   stream; the caller calls again with a valid credential.
//! - Every message of a request stream is limited to `http.max_body_bytes`
//!   and validated. A whole request stream carries at most 1024 times
//!   `http.max_body_bytes` (1 GiB by default, received and after
//!   decompression) and at most 1,048,576 messages; past that the call
//!   ends with `RESOURCE_EXHAUSTED`.
//! - `application/grpc` requests over HTTP/2, and gRPC-Web
//!   (`application/grpc-web`, binary) from browsers over any HTTP version:
//!   its trailers travel as the last message frame. `grpc-web-text` is
//!   refused.
//! - Requests may be compressed with gzip (`grpc-encoding: gzip`); every
//!   message is limited to `http.max_body_bytes` after decompression, so a
//!   small compressed message cannot expand without bound. Responses are not
//!   compressed: compressing secrets together with what a caller sent can
//!   reveal them through the size (as in BREACH).
//! - Internal errors reach the client as `INTERNAL` with an error id, never
//!   with their message.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::{Stream, StreamExt as _};
use http_body_util::BodyExt;
use phurax_core::error::Problem;
use phurax_core::{Access, Error, Principal};
use phurax_http::body::{Body, Bytes};
use phurax_http::extract::{FromRequest, FromRequestParts, Request};
use phurax_http::http::header::{CONTENT_TYPE, RETRY_AFTER};
use phurax_http::http::request::Parts;
use phurax_http::http::{HeaderMap, HeaderValue, StatusCode, Version};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use tracing::Instrument;

#[doc(hidden)]
pub use prost as __prost;

/// Largest message of a request stream when `[http]` sets no limit.
const DEFAULT_MAX_MESSAGE: usize = 1024 * 1024;
/// How many times the message limit a whole request stream may carry
/// (1 GiB with the default `http.max_body_bytes` of 1 MiB).
const STREAM_BYTES_FACTOR: usize = 1024;
/// Most messages of one request stream (empty messages cost a 5-byte
/// header each, so the byte limit alone does not bound them).
const MAX_STREAM_MESSAGES: usize = 1 << 20;
/// Longest deadline a caller can ask for.
const MAX_DEADLINE: Duration = Duration::from_secs(365 * 24 * 3600);
/// How many times the message limit the elements of repeated and map fields
/// of one decoded message may take in memory: an empty sub-message costs
/// two bytes on the wire but a whole struct once decoded.
const DECODE_FACTOR: usize = 32;
/// The least memory a message's elements may take, whatever the limit.
const MIN_DECODE_BUDGET: usize = 1024 * 1024;

thread_local! {
    /// Bytes the elements of the message being decoded on this thread may
    /// still take; `None` outside [`decode_bounded`].
    static DECODE_BUDGET: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Decodes a message of at most `max` bytes whose repeated and map fields
/// take at most [`DECODE_FACTOR`] times `max` in memory for their elements
/// (at least [`MIN_DECODE_BUDGET`]); past that it is refused as undecodable.
fn decode_bounded<T: prost::Message + Default>(
    bytes: &[u8],
    max: usize,
) -> Result<T, prost::DecodeError> {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DECODE_BUDGET.set(self.0);
        }
    }
    let budget = max.saturating_mul(DECODE_FACTOR).max(MIN_DECODE_BUDGET);
    let _restore = Restore(DECODE_BUDGET.replace(Some(budget)));
    T::decode(bytes)
}

/// A gRPC status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Code {
    /// The call succeeded.
    Ok = 0,
    /// The caller went away.
    Cancelled = 1,
    /// An error without a better code.
    Unknown = 2,
    /// The request is malformed or fails validation.
    InvalidArgument = 3,
    /// The deadline of the call passed.
    DeadlineExceeded = 4,
    /// The resource does not exist.
    NotFound = 5,
    /// The request conflicts with the current state.
    AlreadyExists = 6,
    /// Authenticated, but not allowed.
    PermissionDenied = 7,
    /// A limit was reached (rate limit, message size).
    ResourceExhausted = 8,
    /// The system is not in the state the call requires (a precondition).
    FailedPrecondition = 9,
    /// The method or an option of the call is not supported.
    Unimplemented = 12,
    /// A server error; its message is never sent.
    Internal = 13,
    /// A dependency is unavailable.
    Unavailable = 14,
    /// No or invalid credentials.
    Unauthenticated = 16,
}

impl Code {
    /// The code for an HTTP status (errors of the HTTP layers).
    pub fn from_http(status: StatusCode) -> Self {
        match status.as_u16() {
            200..=299 => Self::Ok,
            400 | 422 => Self::InvalidArgument,
            401 => Self::Unauthenticated,
            403 => Self::PermissionDenied,
            404 => Self::NotFound,
            409 => Self::AlreadyExists,
            413 | 429 => Self::ResourceExhausted,
            412 | 428 => Self::FailedPrecondition,
            408 | 504 => Self::DeadlineExceeded,
            499 => Self::Cancelled,
            501 => Self::Unimplemented,
            503 => Self::Unavailable,
            500..=599 => Self::Internal,
            _ => Self::Unknown,
        }
    }

    /// The code for the number in `grpc-status`.
    pub fn from_number(n: u32) -> Self {
        match n {
            0 => Self::Ok,
            1 => Self::Cancelled,
            3 => Self::InvalidArgument,
            4 => Self::DeadlineExceeded,
            5 => Self::NotFound,
            6 => Self::AlreadyExists,
            7 => Self::PermissionDenied,
            8 => Self::ResourceExhausted,
            9 => Self::FailedPrecondition,
            12 => Self::Unimplemented,
            13 => Self::Internal,
            14 => Self::Unavailable,
            16 => Self::Unauthenticated,
            _ => Self::Unknown,
        }
    }

    /// The HTTP status with the same meaning (audit events, logs).
    pub fn http_status(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::Cancelled => 499,
            Self::InvalidArgument => 400,
            Self::DeadlineExceeded => 504,
            Self::NotFound => 404,
            Self::AlreadyExists => 409,
            Self::PermissionDenied => 403,
            Self::ResourceExhausted => 429,
            Self::FailedPrecondition => 412,
            Self::Unimplemented => 501,
            Self::Unavailable => 503,
            Self::Unauthenticated => 401,
            Self::Unknown | Self::Internal => 500,
        }
    }
}

/// The outcome of a failed call: a code and a message for the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The status code.
    pub code: Code,
    /// The message the client sees.
    pub message: String,
}

impl Status {
    /// A status with a message for the client.
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn response(&self) -> Response {
        let mut res = Response::new(Body::empty());
        set_status(res.headers_mut(), self.code, &self.message);
        finish(res, self.code)
    }
}

impl From<Error> for Status {
    /// Like the REST problem response: server errors are logged with an
    /// error id and only that id is sent.
    fn from(err: Error) -> Self {
        let text = matches!(err, Error::Validation(_)).then(|| err.to_string());
        let problem: Problem = err.into_problem();
        let status =
            StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let message = match (text, problem.detail, problem.error_id) {
            (Some(validation), _, _) => validation,
            (_, Some(detail), _) => detail,
            (_, _, Some(id)) => format!("internal error (error id {id})"),
            _ => problem.title,
        };
        Self::new(Code::from_http(status), message)
    }
}

/// The code of a gRPC response, for the layers around the handler.
#[derive(Clone, Copy)]
struct Outcome(Code);

/// The HTTP status of a gRPC answer that refuses its caller (no or an
/// invalid credential, access denied), for the refusal report of the
/// hardening layer: gRPC sends it as HTTP 200. `None` for other answers.
pub(crate) fn refusal(res: &Response) -> Option<StatusCode> {
    match res.extensions().get::<Outcome>()? {
        Outcome(Code::Unauthenticated) => Some(StatusCode::UNAUTHORIZED),
        Outcome(Code::PermissionDenied) => Some(StatusCode::FORBIDDEN),
        _ => None,
    }
}

/// `grpc-message` is percent-encoded UTF-8.
fn encode_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for b in message.bytes().take(1024) {
        if (0x20..=0x7e).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Reads `grpc-status` and `grpc-message` of response headers or trailers.
#[doc(hidden)]
pub fn __status_of(headers: &HeaderMap) -> Option<Status> {
    let code = headers.get("grpc-status")?.to_str().ok()?.parse().ok()?;
    let raw = headers
        .get("grpc-message")
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let hex = (raw[i] == b'%')
            .then(|| raw.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(b) => {
                bytes.push(b);
                i += 3;
            }
            None => {
                bytes.push(raw[i]);
                i += 1;
            }
        }
    }
    Some(Status::new(
        Code::from_number(code),
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

fn set_status(headers: &mut HeaderMap, code: Code, message: &str) {
    headers.insert("grpc-status", HeaderValue::from(code as u8 as u16));
    if !message.is_empty()
        && let Ok(v) = HeaderValue::from_str(&encode_message(message))
    {
        headers.insert("grpc-message", v);
    }
}

fn finish(mut res: Response, code: Code) -> Response {
    *res.status_mut() = StatusCode::OK;
    let headers = res.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    // Requests may be compressed; responses never are.
    headers.insert(
        "grpc-accept-encoding",
        HeaderValue::from_static("gzip, identity"),
    );
    res.extensions_mut().insert(Outcome(code));
    // One complete message, or a [`StreamBody`] that ends with the
    // credential itself (with `UNAUTHENTICATED`): the generic cut of
    // streamed responses would end it without a status.
    res.extensions_mut().insert(crate::sse::CredentialBound);
    res
}

/// A successful unary response: one message, then the status as trailers.
fn message_response(frame: Bytes) -> Response {
    let mut trailers = HeaderMap::new();
    set_status(&mut trailers, Code::Ok, "");
    let body = http_body_util::Full::new(frame).with_trailers(std::future::ready(Some(Ok::<
        _,
        std::convert::Infallible,
    >(
        trailers
    ))));
    finish(Response::new(Body::new(body)), Code::Ok)
}

/// The wire protocol of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wire {
    /// `application/grpc` over HTTP/2.
    Grpc,
    /// `application/grpc-web` (binary), any HTTP version.
    Web,
    /// `application/grpc-web-text` (base64): not supported.
    WebText,
}

fn wire(headers: &HeaderMap) -> Option<Wire> {
    let value = headers
        .get(CONTENT_TYPE)?
        .to_str()
        .ok()?
        .trim()
        .to_ascii_lowercase();
    match value.as_str() {
        "application/grpc" | "application/grpc+proto" => Some(Wire::Grpc),
        "application/grpc-web" | "application/grpc-web+proto" => Some(Wire::Web),
        "application/grpc-web-text" | "application/grpc-web-text+proto" => Some(Wire::WebText),
        _ => None,
    }
}

/// gRPC-Web: the trailers become the last frame of the body (flag `0x80`).
fn to_web(mut res: Response) -> Response {
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/grpc-web+proto"),
    );
    let (parts, body) = res.into_parts();
    Response::from_parts(parts, Body::new(WebBody { inner: body }))
}

struct WebBody {
    inner: Body,
}

impl http_body::Body for WebBody {
    type Data = Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => match frame.into_trailers() {
                Ok(trailers) => {
                    let mut block = String::new();
                    for (name, value) in &trailers {
                        if let Ok(v) = value.to_str() {
                            let _ = write!(block, "{}: {v}\r\n", name.as_str());
                        }
                    }
                    let mut out = Vec::with_capacity(block.len() + 5);
                    out.push(0x80);
                    out.extend_from_slice(&(block.len() as u32).to_be_bytes());
                    out.extend_from_slice(block.as_bytes());
                    Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(out)))))
                }
                Err(frame) => Poll::Ready(Some(Ok(frame))),
            },
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

/// `grpc-encoding` of a request: `true` for gzip.
fn request_encoding(headers: &HeaderMap) -> Result<bool, Status> {
    match headers.get("grpc-encoding").map(|v| v.as_bytes()) {
        None | Some(b"identity") => Ok(false),
        Some(b"gzip") => Ok(true),
        Some(_) => Err(Status::new(
            Code::Unimplemented,
            "unsupported grpc-encoding (use gzip or identity)",
        )),
    }
}

/// The message bytes of one frame: decompressed if the flag says so, never
/// larger than `max`.
fn payload(flag: u8, data: &[u8], gzip: bool, max: usize) -> Result<Vec<u8>, Status> {
    use std::io::Read as _;
    match flag {
        0 => Ok(data.to_vec()),
        1 if gzip => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(data)
                .take(max as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| Status::new(Code::InvalidArgument, "invalid gzip message"))?;
            if out.len() > max {
                return Err(Status::new(
                    Code::ResourceExhausted,
                    format!("a decompressed message is larger than {max} bytes"),
                ));
            }
            Ok(out)
        }
        1 => Err(Status::new(
            Code::Internal,
            "a compressed message without grpc-encoding",
        )),
        _ => Err(Status::new(Code::InvalidArgument, "invalid message frame")),
    }
}

fn max_message(parts: &Parts) -> usize {
    parts
        .extensions
        .get::<crate::hardening::MaxBodyBytes>()
        .map_or(DEFAULT_MAX_MESSAGE, |m| m.0)
}

/// `grpc-timeout`: at most eight digits and a unit.
fn deadline(headers: &HeaderMap) -> Result<Option<Duration>, Status> {
    let Some(value) = headers.get("grpc-timeout") else {
        return Ok(None);
    };
    let parsed = value.to_str().ok().and_then(|v| {
        let (digits, unit) = v.split_at(v.len().checked_sub(1)?);
        if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u64 = digits.parse().ok()?;
        Some(match unit {
            "H" => Duration::from_secs(n * 3600),
            "M" => Duration::from_secs(n * 60),
            "S" => Duration::from_secs(n),
            "m" => Duration::from_millis(n),
            "u" => Duration::from_micros(n),
            "n" => Duration::from_nanos(n),
            _ => return None,
        })
    });
    parsed
        .map(Some)
        .ok_or_else(|| Status::new(Code::InvalidArgument, "invalid grpc-timeout header"))
}

/// One RPC, generated by `#[grpc]`.
#[doc(hidden)]
#[derive(Debug)]
pub struct Rpc {
    /// `shop.v1.Orders`
    pub service: &'static str,
    /// `GetOrder`
    pub method: &'static str,
    /// `/shop.v1.Orders/GetOrder`
    pub path: &'static str,
    /// `Type::method`
    pub handler: &'static str,
    /// Access rule.
    pub access: Access,
}

/// Outermost layer of an RPC route: only gRPC requests pass, and every
/// answer of the layers inside (rate limit, access rule) is a gRPC answer.
#[doc(hidden)]
pub async fn __gate(req: Request, next: Next) -> Response {
    let web = match wire(req.headers()) {
        Some(Wire::Grpc) => false,
        Some(Wire::Web) => true,
        Some(Wire::WebText) => {
            return Problem::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Some("grpc-web-text is not supported: use application/grpc-web".into()),
            )
            .into_response();
        }
        None => {
            return Problem::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Some("this is a gRPC method (Content-Type: application/grpc)".into()),
            )
            .into_response();
        }
    };
    if !web && req.version() != Version::HTTP_2 {
        return Problem::new(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            Some("gRPC needs HTTP/2 (browsers: gRPC-Web)".into()),
        )
        .into_response();
    }
    let res = next.run(req).await;
    let res = gate_answer(res);
    if web { to_web(res) } else { res }
}

fn gate_answer(res: Response) -> Response {
    if res.extensions().get::<Outcome>().is_some() {
        return res;
    }
    // An HTTP answer of a layer in between, e.g. `429` of `#[rate_limit]`.
    let http = res.status();
    let code = match Code::from_http(http) {
        Code::Ok => Code::Unknown,
        code => code,
    };
    let mut out = Status::new(code, http.canonical_reason().unwrap_or("error")).response();
    if let Some(retry) = res.headers().get(RETRY_AFTER) {
        out.headers_mut().insert(RETRY_AFTER, retry.clone());
    }
    out
}

/// The access rule and audit event of an RPC: runs before the request
/// message is read, like [`crate::__guard`] for REST endpoints. The event of
/// a streamed response is written when the stream ends, with its final
/// status.
#[doc(hidden)]
pub async fn __guard(rpc: &'static Rpc, audited: bool, req: Request, next: Next) -> Response {
    let principal = req.extensions().get::<Principal>().cloned();
    // The body of a stream is sent after the request scope has ended.
    let client_ip = phurax_core::audit::client_ip();
    let pending = audited.then(|| crate::PendingAudit {
        action: rpc.handler,
        route: rpc.path,
        method: "GRPC".to_string(),
        principal: principal.clone(),
        done: false,
    });
    let response = match rpc.access.check(principal.as_ref()) {
        Ok(()) => next.run(req).await,
        Err(err) => Status::from(err).response(),
    };
    let Some(mut p) = pending else {
        return response;
    };
    if response.extensions().get::<Streamed>().is_some() {
        // `OK` in the headers says only that the stream started.
        return response.map(|inner| {
            Body::new(AuditedBody {
                inner,
                pending: Some(p),
                client_ip,
            })
        });
    }
    let status = match response.extensions().get::<Outcome>() {
        Some(Outcome(code)) => code.http_status(),
        None => response.status().as_u16(),
    };
    p.finish(status);
    response
}

/// Marks a streamed response: its outcome is in its trailers.
#[derive(Clone, Copy)]
struct Streamed;

/// The body of an audited streamed response: writes the audit event with
/// the status of the trailers, or `499` when the caller goes away first.
struct AuditedBody {
    inner: Body,
    pending: Option<crate::PendingAudit>,
    client_ip: Option<std::net::IpAddr>,
}

impl AuditedBody {
    fn record(&mut self, code: Code) {
        let Some(mut p) = self.pending.take() else {
            return;
        };
        // Written here, with the client address the request scope had.
        p.done = true;
        let status = code.http_status();
        tracing::info!(
            target: "phurax::audit",
            action = p.action,
            method = p.method.as_str(),
            route = p.route,
            subject = p.principal.as_ref().map_or("anonymous", |p| p.subject.as_str()),
            tenant = p.principal.as_ref().and_then(|p| p.tenant.as_deref()),
            status,
            outcome = if status < 400 { "success" } else { "failure" },
            client_ip = self.client_ip.map(tracing::field::display),
            "audit"
        );
    }
}

impl http_body::Body for AuditedBody {
    type Data = Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(trailers) = frame.trailers_ref() {
                    let code = __status_of(trailers).map_or(Code::Unknown, |s| s.code);
                    self.record(code);
                }
            }
            Poll::Ready(Some(Err(_)) | None) => self.record(Code::Unknown),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for AuditedBody {
    fn drop(&mut self) {
        // The caller went away before the stream ended.
        self.record(Code::Cancelled);
    }
}

/// Runs an extractor (`Principal`, `Tenant`, …) of an RPC method.
#[doc(hidden)]
pub async fn __extract<T: FromRequestParts<()>>(parts: &mut Parts) -> Result<T, Status> {
    T::from_request_parts(parts, &())
        .await
        .map_err(|rejection| {
            let status = rejection.into_response().status();
            Status::new(
                Code::from_http(status),
                status.canonical_reason().unwrap_or("error"),
            )
        })
}

async fn read_message<Req: prost::Message + Default>(
    parts: &Parts,
    body: Body,
) -> Result<Req, Status> {
    // Through the `Bytes` extractor, so `http.max_body_bytes` applies.
    let mut carrier = Request::new(body);
    *carrier.extensions_mut() = parts.extensions.clone();
    let bytes = Bytes::from_request(carrier, &())
        .await
        .map_err(|rejection| {
            if rejection.into_response().status() == StatusCode::PAYLOAD_TOO_LARGE {
                Status::new(Code::ResourceExhausted, "the request message is too large")
            } else {
                Status::new(Code::InvalidArgument, "the request could not be read")
            }
        })?;
    if bytes.len() < 5 {
        return Err(Status::new(Code::InvalidArgument, "expected one message"));
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if bytes.len() - 5 != len {
        return Err(Status::new(
            Code::InvalidArgument,
            "expected exactly one message",
        ));
    }
    let gzip = request_encoding(&parts.headers)?;
    let max = max_message(parts);
    let message = payload(bytes[0], &bytes[5..], gzip, max)?;
    // Nothing of the message is echoed.
    decode_bounded::<Req>(message.as_slice(), max).map_err(|_| {
        Status::new(
            Code::InvalidArgument,
            "the request message could not be decoded",
        )
    })
}

/// The messages a caller sends to a client-streaming or bidirectional RPC:
///
/// ```ignore
/// #[rpc]
/// #[authenticated]
/// async fn upload(&self, mut request: Streaming<Chunk>) -> Result<Summary> {
///     let mut bytes = 0;
///     while let Some(chunk) = request.message().await? {
///         bytes += chunk.data.len() as u64;
///     }
///     Ok(Summary { bytes })
/// }
/// ```
///
/// Every message is limited to `http.max_body_bytes` and checked against its
/// `#[derive(Validate)]` rules before the method sees it. The whole stream
/// carries at most 1024 times `http.max_body_bytes` (received and after
/// decompression) and 1,048,576 messages.
pub struct Streaming<T> {
    body: Body,
    /// Received bytes; those before `start` are already read.
    buf: Vec<u8>,
    start: usize,
    max: usize,
    /// Bytes of the stream so far, and the most it may carry; both the
    /// bytes received and what its messages decompress to count.
    received: usize,
    decompressed: usize,
    max_stream: usize,
    /// Messages of the stream so far.
    messages: usize,
    gzip: bool,
    done: bool,
    validate: fn(&T) -> Result<(), Error>,
}

impl<T> std::fmt::Debug for Streaming<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<T: prost::Message + Default> Streaming<T> {
    /// The next message, or `None` when the caller has sent all of them.
    ///
    /// A message that is too large, broken or invalid is an error; the
    /// stream ends there. Return the error (`?`) to answer the caller with
    /// the matching status.
    pub async fn message(&mut self) -> Result<Option<T>, Error> {
        if self.done {
            return Ok(None);
        }
        let next = self.read().await;
        if !matches!(next, Ok(Some(_))) {
            self.done = true;
            self.buf = Vec::new();
            self.start = 0;
        }
        next
    }

    async fn read(&mut self) -> Result<Option<T>, Error> {
        loop {
            // Each message moves `start` on; the read bytes are dropped only
            // before more are appended, so a chunk of many messages is read
            // in time linear in its size.
            let rest = &self.buf[self.start..];
            if rest.len() >= 5 {
                let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
                // Refused before the message is buffered.
                if len > self.max {
                    return Err(Error::too_many_requests(format!(
                        "a message of the request stream is larger than {} bytes",
                        self.max
                    )));
                }
                if rest.len() - 5 >= len {
                    self.messages += 1;
                    if self.messages > MAX_STREAM_MESSAGES {
                        return Err(Error::too_many_requests(format!(
                            "the request stream has more than {MAX_STREAM_MESSAGES} messages"
                        )));
                    }
                    let bytes = payload(rest[0], &rest[5..5 + len], self.gzip, self.max).map_err(
                        |status| match status.code {
                            Code::ResourceExhausted => Error::too_many_requests(status.message),
                            _ => Error::bad_request(status.message),
                        },
                    )?;
                    self.decompressed = self.decompressed.saturating_add(bytes.len());
                    if self.decompressed > self.max_stream {
                        return Err(Error::too_many_requests(format!(
                            "the request stream decompresses to more than {} bytes",
                            self.max_stream
                        )));
                    }
                    // Nothing of the message is echoed.
                    let message =
                        decode_bounded::<T>(bytes.as_slice(), self.max).map_err(|_| {
                            Error::bad_request(
                                "a message of the request stream could not be decoded",
                            )
                        })?;
                    self.start += 5 + len;
                    (self.validate)(&message)?;
                    return Ok(Some(message));
                }
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.received = self.received.saturating_add(data.len());
                        if self.received > self.max_stream {
                            return Err(Error::too_many_requests(format!(
                                "the request stream is larger than {} bytes",
                                self.max_stream
                            )));
                        }
                        // Less than one message is left to move.
                        self.buf.drain(..self.start);
                        self.start = 0;
                        self.buf.extend_from_slice(&data);
                    }
                }
                Some(Err(_)) => {
                    return Err(Error::bad_request("the request stream could not be read"));
                }
                None if self.start == self.buf.len() => return Ok(None),
                None => {
                    return Err(Error::bad_request(
                        "the request stream ended inside a message",
                    ));
                }
            }
        }
    }

    /// Sets the validation of the message type (generated by `#[grpc]`).
    #[doc(hidden)]
    pub fn __validated(mut self, validate: fn(&T) -> Result<(), Error>) -> Self {
        self.validate = validate;
        self
    }
}

/// Where the method of a streaming RPC puts its response messages. See
/// [`ResponseStream::new`].
pub struct ResponseSink<T> {
    tx: tokio::sync::mpsc::Sender<T>,
}

impl<T> Clone for ResponseSink<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<T> std::fmt::Debug for ResponseSink<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseSink").finish_non_exhaustive()
    }
}

impl<T> ResponseSink<T> {
    /// Sends one message. Waits while the caller reads slower than the
    /// method writes, so a slow caller never makes the server buffer.
    ///
    /// Fails when the call is over (the caller went away or its deadline
    /// passed).
    pub async fn send(&self, message: T) -> Result<(), Error> {
        self.tx
            .send(message)
            .await
            .map_err(|_| Error::unavailable("the gRPC call is over"))
    }
}

type Messages<T> = Pin<Box<dyn Stream<Item = Result<T, Error>> + Send>>;

/// The messages a server-streaming or bidirectional RPC answers with:
///
/// ```ignore
/// #[rpc]
/// #[permissions_allowed("orders:read")]
/// async fn watch(&self, request: Watch) -> Result<ResponseStream<Order>> {
///     let orders = self.orders.clone();
///     Ok(ResponseStream::new(move |out| async move {
///         for order in orders.since(&request.cursor).await? {
///             out.send(order).await?;
///         }
///         Ok(())
///     }))
/// }
/// ```
///
/// An error ends the stream with its status (internal errors with an error
/// id only). When the caller goes away or its deadline passes, the stream
/// and everything it holds are dropped.
pub struct ResponseStream<T> {
    messages: Messages<T>,
}

impl<T> std::fmt::Debug for ResponseStream<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseStream").finish_non_exhaustive()
    }
}

impl<T: Send + 'static> ResponseStream<T> {
    /// A stream of the messages `produce` sends. `produce` runs while the
    /// caller reads: it is not a background task, and it stops at the next
    /// `.await` once the call is over.
    pub fn new<F, Fut>(produce: F) -> Self
    where
        F: FnOnce(ResponseSink<T>) -> Fut,
        Fut: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        Self {
            messages: Box::pin(Produced {
                rx,
                producer: Some(Box::pin(produce(ResponseSink { tx }))),
                failed: None,
            }),
        }
    }

    /// The messages of a stream (`futures`, `tokio-stream`, …).
    pub fn from_stream<S, E>(stream: S) -> Self
    where
        S: Stream<Item = Result<T, E>> + Send + 'static,
        E: Into<Error>,
    {
        Self {
            messages: Box::pin(stream.map(|item| item.map_err(Into::into))),
        }
    }

    /// Messages that are already there.
    pub fn from_messages<I>(messages: I) -> Self
    where
        I: IntoIterator<Item = T>,
        I::IntoIter: Send + 'static,
    {
        Self {
            messages: Box::pin(futures_util::stream::iter(messages.into_iter().map(Ok))),
        }
    }
}

type Producer = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;

/// The stream behind [`ResponseStream::new`]: yields what the producer
/// sends and polls the producer in place.
struct Produced<T> {
    rx: tokio::sync::mpsc::Receiver<T>,
    producer: Option<Producer>,
    failed: Option<Error>,
}

impl<T> Stream for Produced<T> {
    type Item = Result<T, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            let closed = match this.rx.poll_recv(cx) {
                Poll::Ready(Some(message)) => return Poll::Ready(Some(Ok(message))),
                Poll::Ready(None) => true,
                Poll::Pending => false,
            };
            match this.producer.as_mut() {
                Some(producer) => match producer.as_mut().poll(cx) {
                    Poll::Ready(result) => {
                        // Messages sent before the end are delivered first.
                        this.producer = None;
                        this.failed = result.err();
                    }
                    Poll::Pending => return Poll::Pending,
                },
                None if closed => return Poll::Ready(this.failed.take().map(Err)),
                // A clone of the sink lives on elsewhere, e.g. in a task.
                None => return Poll::Pending,
            }
        }
    }
}

/// Span and metrics of one call; finished exactly once, with its code.
struct Recorder {
    rpc: &'static Rpc,
    started: Instant,
    span: tracing::Span,
}

impl Recorder {
    fn new(rpc: &'static Rpc) -> Self {
        Self {
            rpc,
            started: Instant::now(),
            span: tracing::info_span!(
                "grpc.request",
                rpc.system = "grpc",
                rpc.service = rpc.service,
                rpc.method = rpc.method,
                rpc.grpc.status_code = tracing::field::Empty,
                otel.status_code = tracing::field::Empty,
            ),
        }
    }

    fn finish(self, code: Code) {
        self.span.record("rpc.grpc.status_code", code as u8);
        if matches!(
            code,
            Code::Internal | Code::Unknown | Code::Unavailable | Code::DeadlineExceeded
        ) {
            self.span.record("otel.status_code", "ERROR");
        }
        let labels = [
            ("rpc_service", self.rpc.service.to_string()),
            ("rpc_method", self.rpc.method.to_string()),
            ("rpc_grpc_status_code", (code as u8).to_string()),
        ];
        metrics::counter!("rpc_server_requests_total", &labels).increment(1);
        metrics::histogram!("rpc_server_duration_seconds", &labels)
            .record(self.started.elapsed().as_secs_f64());
    }
}

fn frame_of(message: &impl prost::Message) -> Result<Bytes, Status> {
    let len = message.encoded_len();
    let Ok(header) = u32::try_from(len) else {
        return Err(Status::from(Error::internal(std::io::Error::other(
            "gRPC response message larger than 4 GiB",
        ))));
    };
    let mut frame = Vec::with_capacity(len + 5);
    frame.push(0);
    frame.extend_from_slice(&header.to_be_bytes());
    frame.extend_from_slice(&message.encode_to_vec());
    Ok(Bytes::from(frame))
}

/// When a stream of the caller ends: at [`Principal::revalidate_at`] (a
/// token's `exp`, browser sessions after 5 minutes, API keys after 15), as
/// WebSockets and event streams end then. The caller calls again, and the
/// new call is authenticated again.
fn credential_end(principal: Option<&Principal>) -> Option<tokio::time::Instant> {
    let at = principal?.revalidate_at()?;
    let left = at
        .duration_since(std::time::SystemTime::now())
        .unwrap_or_default();
    Some(tokio::time::Instant::now() + left.min(MAX_DEADLINE))
}

fn credential_expired() -> Status {
    tracing::info!(target: "phurax::audit", action = "grpc.expired", "gRPC stream ended: its credential expired");
    Status::new(
        Code::Unauthenticated,
        "the credential of the call expired or must be checked again",
    )
}

/// The body of a streamed response: one frame per message, then the status
/// as trailers. It ends at the client's deadline and at the end of the
/// caller's credential.
struct StreamBody<T> {
    messages: Option<Messages<T>>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    /// When the caller's credential ends or must be checked again.
    credential: Option<Pin<Box<tokio::time::Sleep>>>,
    recorder: Option<Recorder>,
}

impl<T: prost::Message> http_body::Body for StreamBody<T> {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        let Some(messages) = this.messages.as_mut() else {
            return Poll::Ready(None);
        };
        let span = this.recorder.as_ref().map(|r| r.span.clone());
        let _entered = span.as_ref().map(tracing::Span::enter);
        let credential_ended = this
            .credential
            .as_mut()
            .is_some_and(|d| d.as_mut().poll(cx).is_ready());
        let expired = this
            .deadline
            .as_mut()
            .is_some_and(|d| d.as_mut().poll(cx).is_ready());
        let end = if credential_ended {
            credential_expired()
        } else if expired {
            Status::new(Code::DeadlineExceeded, "the deadline of the call passed")
        } else {
            match messages.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(message))) => match frame_of(&message) {
                    Ok(frame) => return Poll::Ready(Some(Ok(http_body::Frame::data(frame)))),
                    Err(status) => status,
                },
                Poll::Ready(Some(Err(err))) => Status::from(err),
                Poll::Ready(None) => Status::new(Code::Ok, ""),
            }
        };
        // Dropped here, so the method stops with the stream.
        this.messages = None;
        this.deadline = None;
        this.credential = None;
        if let Some(recorder) = this.recorder.take() {
            recorder.finish(end.code);
        }
        let mut trailers = HeaderMap::new();
        set_status(&mut trailers, end.code, &end.message);
        Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))))
    }
}

impl<T> Drop for StreamBody<T> {
    fn drop(&mut self) {
        // The caller went away before the stream ended.
        if let Some(recorder) = self.recorder.take() {
            recorder.finish(Code::Cancelled);
        }
    }
}

/// What an RPC method takes: one message or [`Streaming`].
#[doc(hidden)]
pub trait __Incoming: Sized {
    /// The caller sends a stream: the method runs only as long as the
    /// caller's credential holds.
    const STREAMS: bool = false;

    fn read(parts: &Parts, body: Body) -> impl Future<Output = Result<Self, Status>> + Send;
}

impl<T: prost::Message + Default> __Incoming for T {
    fn read(parts: &Parts, body: Body) -> impl Future<Output = Result<Self, Status>> + Send {
        read_message(parts, body)
    }
}

impl<T: prost::Message + Default> __Incoming for Streaming<T> {
    const STREAMS: bool = true;

    fn read(parts: &Parts, body: Body) -> impl Future<Output = Result<Self, Status>> + Send {
        let max = max_message(parts);
        let gzip = request_encoding(&parts.headers);
        std::future::ready(gzip.map(|gzip| Self {
            body,
            buf: Vec::new(),
            start: 0,
            max,
            received: 0,
            decompressed: 0,
            max_stream: max.saturating_mul(STREAM_BYTES_FACTOR),
            messages: 0,
            gzip,
            done: false,
            validate: |_| Ok(()),
        }))
    }
}

/// What an RPC method answers with: one message or [`ResponseStream`].
#[doc(hidden)]
pub trait __Outgoing {
    #[doc(hidden)]
    fn __respond(self, call: __Call) -> Response;
}

/// The call an answer belongs to.
#[doc(hidden)]
pub struct __Call {
    recorder: Recorder,
    deadline: Option<tokio::time::Instant>,
    credential: Option<tokio::time::Instant>,
}

impl<T: prost::Message> __Outgoing for T {
    fn __respond(self, call: __Call) -> Response {
        match frame_of(&self) {
            Ok(frame) => {
                call.recorder.finish(Code::Ok);
                message_response(frame)
            }
            Err(status) => {
                call.recorder.finish(status.code);
                status.response()
            }
        }
    }
}

impl<T: prost::Message + 'static> __Outgoing for ResponseStream<T> {
    fn __respond(self, call: __Call) -> Response {
        let body = StreamBody {
            messages: Some(self.messages),
            deadline: call
                .deadline
                .map(|at| Box::pin(tokio::time::sleep_until(at))),
            credential: call
                .credential
                .map(|at| Box::pin(tokio::time::sleep_until(at))),
            recorder: Some(call.recorder),
        };
        let mut res = finish(Response::new(Body::new(body)), Code::Ok);
        res.extensions_mut().insert(Streamed);
        res
    }
}

/// Serves one call: reads the message (or hands over the request stream),
/// calls the method, answers with its message, its stream or a status.
#[doc(hidden)]
pub async fn __call<In, Out, F, Fut>(rpc: &'static Rpc, req: Request, call: F) -> Response
where
    In: __Incoming,
    Out: __Outgoing,
    F: FnOnce(Parts, In) -> Fut,
    Fut: Future<Output = Result<Out, Status>>,
{
    let recorder = Recorder::new(rpc);
    let span = recorder.span.clone();
    let result = async {
        let (parts, body) = req.into_parts();
        // Checked again here (defense in depth); `__guard` already ran it
        // before anything was read.
        rpc.access
            .check(parts.extensions.get::<Principal>())
            .map_err(Status::from)?;
        let limit =
            deadline(&parts.headers)?.map(|d| tokio::time::Instant::now() + d.min(MAX_DEADLINE));
        let credential = credential_end(parts.extensions.get::<Principal>());
        request_encoding(&parts.headers)?;
        let message = In::read(&parts, body).await?;
        let run = async {
            match limit {
                Some(at) => tokio::time::timeout_at(at, call(parts, message))
                    .await
                    .map_err(|_| {
                        Status::new(Code::DeadlineExceeded, "the deadline of the call passed")
                    })?,
                None => call(parts, message).await,
            }
        };
        // A request stream is read only while the credential holds; the
        // method (and the stream) is dropped then.
        let reply = match credential.filter(|_| In::STREAMS) {
            Some(at) => tokio::time::timeout_at(at, run)
                .await
                .map_err(|_| credential_expired())?,
            None => run.await,
        }?;
        Ok::<_, Status>((reply, limit, credential))
    }
    .instrument(span)
    .await;
    match result {
        Ok((reply, deadline, credential)) => reply.__respond(__Call {
            recorder,
            deadline,
            credential,
        }),
        Err(status) => {
            recorder.finish(status.code);
            status.response()
        }
    }
}

/// How often a field occurs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Label {
    /// Always present (`string name = 1;`).
    Single,
    /// `Option<T>` (`optional string name = 1;`).
    Optional,
    /// `Vec<T>` (`repeated string names = 1;`).
    Repeated,
    /// `HashMap<K, V>` or `BTreeMap<K, V>` with this key scalar
    /// (`map<string, int64> counts = 1;`); the kind is the value's.
    Map(&'static str),
}

/// The type of a field.
#[derive(Clone, Copy, Debug)]
pub enum FieldKind {
    /// A protobuf scalar: `string`, `int64`, `bytes`, …
    Scalar(&'static str),
    /// Another `#[grpc_message]`.
    Message(fn() -> MessageSchema),
    /// A `#[grpc_enum]`.
    Enum(fn() -> EnumSchema),
}

/// A value of a `#[grpc_enum]`.
#[derive(Clone, Debug)]
pub struct EnumValue {
    /// The name in the `.proto` file: `ORDER_STATE_SHIPPED`.
    pub name: &'static str,
    /// Its number.
    pub number: i32,
    /// Doc comment.
    pub doc: Option<&'static str>,
}

/// A `#[grpc_enum]` as protobuf sees it.
#[derive(Clone, Debug)]
pub struct EnumSchema {
    /// Enum name.
    pub name: &'static str,
    /// Doc comment.
    pub doc: Option<&'static str>,
    /// Its values, the one numbered 0 first.
    pub values: Vec<EnumValue>,
}

/// An enum in a gRPC message. Implemented by `#[grpc_enum]`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a gRPC enum",
    note = "add #[grpc_enum] to the enum, with a variant `= 0` for \"not set\""
)]
pub trait ProtoEnum: Default + Send + Sync + Sized {
    /// The number of this value.
    fn number(&self) -> i32;
    /// The value with this number. A number the enum does not know (from a
    /// newer client) decodes as the value numbered 0.
    fn from_number(number: i32) -> Option<Self>;
    /// The enum as protobuf sees it.
    fn enum_schema() -> EnumSchema;
}

/// The wire format of the field types of `#[grpc_message]`: what the
/// generated `prost::Message` implementations call. Not public API.
#[doc(hidden)]
pub mod __wire {
    use prost::bytes::{Buf, BufMut};
    use prost::encoding::{
        self, DecodeContext, WireType, check_wire_type, encode_key, encode_varint,
        encoded_len_varint, key_len,
    };
    use prost::{DecodeError, Message};

    use super::{DECODE_BUDGET, FieldKind, FieldSchema, ProtoEnum, ProtoMessage};

    /// Takes `bytes` from the decode budget of the message being decoded:
    /// elements of repeated and map fields beyond it refuse the message.
    fn spend(bytes: usize) -> Result<(), DecodeError> {
        match DECODE_BUDGET.get() {
            None => Ok(()),
            Some(left) if bytes <= left => {
                DECODE_BUDGET.set(Some(left - bytes));
                Ok(())
            }
            Some(_) => {
                DECODE_BUDGET.set(Some(0));
                #[allow(deprecated)]
                Err(DecodeError::new(
                    "repeated and map fields take too much memory",
                ))
            }
        }
    }

    /// Spends what the elements `values` gained since it held `before`.
    fn spend_grown<T>(values: &[T], before: usize) -> Result<(), DecodeError> {
        let grown = values.len().saturating_sub(before);
        spend(grown.saturating_mul(std::mem::size_of::<T>().max(1)))
    }

    /// A `#[grpc_oneof]` enum: one of several fields. Generated.
    #[diagnostic::on_unimplemented(
        message = "`{Self}` is not a gRPC oneof",
        note = "add #[grpc_oneof] to the enum; each variant holds one value and has #[tag(N)]"
    )]
    pub trait Oneof: Sized {
        /// The field numbers of the variants.
        const TAGS: &'static [u32];
        /// Encodes the set variant (always, even with a default value).
        fn encode(&self, buf: &mut impl BufMut);
        /// Its encoded length.
        fn encoded_len(&self) -> usize;
        /// Merges field `tag` into `field`; a different variant replaces it.
        fn merge(
            field: &mut Option<Self>,
            tag: u32,
            wire_type: WireType,
            buf: &mut impl Buf,
            ctx: DecodeContext,
        ) -> Result<(), DecodeError>;
        /// The fields of the group `name`.
        fn fields(name: &'static str) -> Vec<FieldSchema>;
    }

    /// `true` if no number is in both lists (checked at compile time).
    pub const fn disjoint(a: &[u32], b: &[u32]) -> bool {
        let mut i = 0;
        while i < a.len() {
            let mut j = 0;
            while j < b.len() {
                if a[i] == b[j] {
                    return false;
                }
                j += 1;
            }
            i += 1;
        }
        true
    }

    /// A type a message field can hold.
    #[diagnostic::on_unimplemented(
        message = "`{Self}` cannot be a field of a #[grpc_message]",
        note = "fields can be String, bool, i32, i64, u32, u64, f32, f64, Vec<u8>, a #[grpc_message], a #[grpc_enum], Option<…> / Vec<…> of these, or HashMap / BTreeMap with String, bool or integer keys"
    )]
    pub trait Value: Default + Send + Sync + Sized {
        fn kind() -> FieldKind;
        /// proto3 leaves scalars and enums at their default off the wire.
        fn is_default(&self) -> bool;
        /// Left out of a map entry: defaults, and messages without content.
        fn skip_in_map(&self) -> bool {
            self.is_default()
        }
        fn encode(&self, tag: u32, buf: &mut impl BufMut);
        fn encoded_len(&self, tag: u32) -> usize;
        fn merge(
            &mut self,
            wire_type: WireType,
            buf: &mut impl Buf,
            ctx: DecodeContext,
        ) -> Result<(), DecodeError>;
        fn encode_repeated(values: &[Self], tag: u32, buf: &mut impl BufMut);
        fn encoded_len_repeated(values: &[Self], tag: u32) -> usize;
        fn merge_repeated(
            values: &mut Vec<Self>,
            wire_type: WireType,
            buf: &mut impl Buf,
            ctx: DecodeContext,
        ) -> Result<(), DecodeError>;
    }

    macro_rules! scalar {
        ($ty:ty, $m:ident, $name:literal, $enc:ident, $len:ident) => {
            impl Value for $ty {
                fn kind() -> FieldKind {
                    FieldKind::Scalar($name)
                }
                fn is_default(&self) -> bool {
                    *self == <$ty>::default()
                }
                fn encode(&self, tag: u32, buf: &mut impl BufMut) {
                    encoding::$m::encode(tag, self, buf)
                }
                fn encoded_len(&self, tag: u32) -> usize {
                    encoding::$m::encoded_len(tag, self)
                }
                fn merge(
                    &mut self,
                    wire_type: WireType,
                    buf: &mut impl Buf,
                    ctx: DecodeContext,
                ) -> Result<(), DecodeError> {
                    encoding::$m::merge(wire_type, self, buf, ctx)
                }
                fn encode_repeated(values: &[Self], tag: u32, buf: &mut impl BufMut) {
                    encoding::$m::$enc(tag, values, buf)
                }
                fn encoded_len_repeated(values: &[Self], tag: u32) -> usize {
                    encoding::$m::$len(tag, values)
                }
                fn merge_repeated(
                    values: &mut Vec<Self>,
                    wire_type: WireType,
                    buf: &mut impl Buf,
                    ctx: DecodeContext,
                ) -> Result<(), DecodeError> {
                    let before = values.len();
                    encoding::$m::merge_repeated(wire_type, values, buf, ctx)?;
                    spend_grown(values, before)
                }
            }
        };
    }

    // Numbers are packed in proto3; strings and bytes cannot be.
    scalar!(bool, bool, "bool", encode_packed, encoded_len_packed);
    scalar!(i32, int32, "int32", encode_packed, encoded_len_packed);
    scalar!(i64, int64, "int64", encode_packed, encoded_len_packed);
    scalar!(u32, uint32, "uint32", encode_packed, encoded_len_packed);
    scalar!(u64, uint64, "uint64", encode_packed, encoded_len_packed);
    scalar!(f32, float, "float", encode_packed, encoded_len_packed);
    scalar!(f64, double, "double", encode_packed, encoded_len_packed);
    scalar!(
        String,
        string,
        "string",
        encode_repeated,
        encoded_len_repeated
    );
    scalar!(
        Vec<u8>,
        bytes,
        "bytes",
        encode_repeated,
        encoded_len_repeated
    );

    /// `Value` of a `#[grpc_message]`: always on the wire, like prost's
    /// required message fields.
    pub fn message_kind<M: ProtoMessage>() -> FieldKind {
        FieldKind::Message(M::proto_schema)
    }
    pub fn message_encode<M: Message>(m: &M, tag: u32, buf: &mut impl BufMut) {
        encoding::message::encode(tag, m, buf)
    }
    pub fn message_encoded_len<M: Message>(m: &M, tag: u32) -> usize {
        encoding::message::encoded_len(tag, m)
    }
    pub fn message_merge<M: Message>(
        m: &mut M,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        encoding::message::merge(wire_type, m, buf, ctx)
    }
    pub fn message_encode_repeated<M: Message>(values: &[M], tag: u32, buf: &mut impl BufMut) {
        encoding::message::encode_repeated(tag, values, buf)
    }
    pub fn message_encoded_len_repeated<M: Message>(values: &[M], tag: u32) -> usize {
        encoding::message::encoded_len_repeated(tag, values)
    }
    pub fn message_merge_repeated<M: Message + Default>(
        values: &mut Vec<M>,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        let before = values.len();
        encoding::message::merge_repeated(wire_type, values, buf, ctx)?;
        spend_grown(values, before)
    }

    /// `Value` of a `#[grpc_enum]`: an `int32` on the wire. Unknown numbers
    /// become the value numbered 0.
    pub fn enum_kind<E: ProtoEnum>() -> FieldKind {
        FieldKind::Enum(E::enum_schema)
    }
    fn of<E: ProtoEnum>(n: i32) -> E {
        E::from_number(n).unwrap_or_default()
    }
    pub fn enum_encode<E: ProtoEnum>(e: &E, tag: u32, buf: &mut impl BufMut) {
        encoding::int32::encode(tag, &e.number(), buf)
    }
    pub fn enum_encoded_len<E: ProtoEnum>(e: &E, tag: u32) -> usize {
        encoding::int32::encoded_len(tag, &e.number())
    }
    pub fn enum_merge<E: ProtoEnum>(
        e: &mut E,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        let mut n = 0;
        encoding::int32::merge(wire_type, &mut n, buf, ctx)?;
        *e = of(n);
        Ok(())
    }
    pub fn enum_encode_repeated<E: ProtoEnum>(values: &[E], tag: u32, buf: &mut impl BufMut) {
        let numbers: Vec<i32> = values.iter().map(E::number).collect();
        encoding::int32::encode_packed(tag, &numbers, buf)
    }
    pub fn enum_encoded_len_repeated<E: ProtoEnum>(values: &[E], tag: u32) -> usize {
        let numbers: Vec<i32> = values.iter().map(E::number).collect();
        encoding::int32::encoded_len_packed(tag, &numbers)
    }
    pub fn enum_merge_repeated<E: ProtoEnum>(
        values: &mut Vec<E>,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        let mut numbers = Vec::new();
        encoding::int32::merge_repeated(wire_type, &mut numbers, buf, ctx)?;
        let before = values.len();
        values.extend(numbers.into_iter().map(of::<E>));
        spend_grown(values, before)
    }

    /// A map field: one length-delimited entry (key = 1, value = 2) per pair.
    /// Defaults are left out of an entry, as protoc does.
    pub fn map_encode<'a, K: Value + 'a, V: Value + 'a>(
        entries: impl Iterator<Item = (&'a K, &'a V)>,
        tag: u32,
        buf: &mut impl BufMut,
    ) {
        for (k, v) in entries {
            let len = entry_len(k, v);
            encode_key(tag, WireType::LengthDelimited, buf);
            encode_varint(len as u64, buf);
            if !k.skip_in_map() {
                k.encode(1, buf);
            }
            if !v.skip_in_map() {
                v.encode(2, buf);
            }
        }
    }

    fn entry_len<K: Value, V: Value>(k: &K, v: &V) -> usize {
        (if k.skip_in_map() { 0 } else { k.encoded_len(1) })
            + (if v.skip_in_map() { 0 } else { v.encoded_len(2) })
    }

    pub fn map_encoded_len<'a, K: Value + 'a, V: Value + 'a>(
        entries: impl Iterator<Item = (&'a K, &'a V)>,
        tag: u32,
    ) -> usize {
        entries
            .map(|(k, v)| {
                let len = entry_len(k, v);
                key_len(tag) + encoded_len_varint(len as u64) + len
            })
            .sum()
    }

    /// Merges one entry into a `HashMap`.
    pub fn hash_map_merge<K, V>(
        map: &mut std::collections::HashMap<K, V>,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError>
    where
        K: Value + Eq + Ord + std::hash::Hash,
        V: Value,
    {
        check_wire_type(WireType::LengthDelimited, wire_type)?;
        spend(std::mem::size_of::<(K, V)>() + std::mem::size_of::<u64>())?;
        encoding::hash_map::merge(
            |w, k: &mut K, b, c| k.merge(w, b, c),
            |w, v: &mut V, b, c| v.merge(w, b, c),
            map,
            buf,
            ctx,
        )
    }

    /// Merges one entry into a `BTreeMap`.
    pub fn btree_map_merge<K, V>(
        map: &mut std::collections::BTreeMap<K, V>,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError>
    where
        K: Value + Eq + Ord + std::hash::Hash,
        V: Value,
    {
        check_wire_type(WireType::LengthDelimited, wire_type)?;
        spend(std::mem::size_of::<(K, V)>() + std::mem::size_of::<u64>())?;
        encoding::btree_map::merge(
            |w, k: &mut K, b, c| k.merge(w, b, c),
            |w, v: &mut V, b, c| v.merge(w, b, c),
            map,
            buf,
            ctx,
        )
    }
}

/// A field of a message.
#[derive(Clone, Debug)]
pub struct FieldSchema {
    /// Field name.
    pub name: &'static str,
    /// Field number.
    pub tag: u32,
    /// Its type.
    pub kind: FieldKind,
    /// How often it occurs.
    pub label: Label,
    /// Doc comment.
    pub doc: Option<&'static str>,
    /// The `oneof` group the field belongs to (`#[grpc_oneof]`).
    pub oneof: Option<&'static str>,
}

/// A `#[grpc_message]` as protobuf sees it.
#[derive(Clone, Debug)]
pub struct MessageSchema {
    /// Message name.
    pub name: &'static str,
    /// Doc comment.
    pub doc: Option<&'static str>,
    /// Its fields.
    pub fields: Vec<FieldSchema>,
}

/// A request or response message of an RPC. Implemented by `#[grpc_message]`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a gRPC message",
    note = "add #[grpc_message] to the struct. Its fields can be String, bool, i32, i64, u32, u64, f32, f64, Vec<u8>, another #[grpc_message], a #[grpc_enum], Option<…> / Vec<…> of these, or HashMap / BTreeMap with String, bool or integer keys"
)]
pub trait ProtoMessage: prost::Message + Default {
    /// The message as protobuf sees it.
    fn proto_schema() -> MessageSchema;
}

/// Metadata of one RPC.
#[derive(Clone, Debug)]
pub struct RpcInfo {
    /// `GetOrder`
    pub name: &'static str,
    /// `Type::method`
    pub handler: &'static str,
    /// Doc comment.
    pub doc: Option<&'static str>,
    /// Access rule.
    pub access: Access,
    /// Request message.
    pub request: fn() -> MessageSchema,
    /// Response message.
    pub response: fn() -> MessageSchema,
    /// The caller sends a stream of request messages.
    pub client_streaming: bool,
    /// The method answers with a stream of response messages.
    pub server_streaming: bool,
}

/// A service, submitted by `#[grpc]`.
pub struct GrpcService {
    /// Full name: `shop.v1.Orders`.
    pub name: &'static str,
    /// Its RPCs.
    pub rpcs: fn() -> Vec<RpcInfo>,
}

inventory::collect!(GrpcService);

/// All gRPC services of the application, sorted by name.
pub fn services() -> Vec<&'static GrpcService> {
    let mut all: Vec<&GrpcService> = inventory::iter::<GrpcService>.into_iter().collect();
    all.sort_by_key(|s| s.name);
    all
}

fn comment(out: &mut String, indent: &str, text: Option<&str>) {
    for line in text.into_iter().flat_map(str::lines) {
        let _ = writeln!(out, "{indent}// {}", line.trim());
    }
}

/// The messages and enums a `.proto` file declares.
#[derive(Default)]
struct Types {
    messages: BTreeMap<&'static str, MessageSchema>,
    enums: BTreeMap<&'static str, EnumSchema>,
}

fn collect(schema: MessageSchema, seen: &mut Types) {
    if seen.messages.contains_key(schema.name) {
        return;
    }
    let mut nested = Vec::new();
    for f in &schema.fields {
        match f.kind {
            FieldKind::Message(m) => nested.push(m),
            FieldKind::Enum(e) => {
                let e = e();
                seen.enums.entry(e.name).or_insert(e);
            }
            FieldKind::Scalar(_) => {}
        }
    }
    seen.messages.insert(schema.name, schema);
    for m in nested {
        collect(m(), seen);
    }
}

/// The `.proto` files of all services, one per package: file name
/// (`shop.v1.proto`) → content. Clients in any language are generated from
/// them.
pub fn proto_files() -> BTreeMap<String, String> {
    // The standard services (health, reflection) have their own, official
    // .proto files; clients take those.
    packages()
        .into_iter()
        .filter(|p| !is_standard(p.name))
        .map(|package| {
            let mut out = String::from(
                "// Generated by Phurax from the #[grpc] services of this application. Do not edit.\nsyntax = \"proto3\";\n",
            );
            if !package.name.is_empty() {
                let _ = writeln!(out, "\npackage {};", package.name);
            }
            for (service, rpcs) in &package.services {
                write_service(&mut out, service, rpcs);
            }
            for e in package.types.enums.values() {
                write_enum(&mut out, e);
            }
            for message in package.types.messages.values() {
                write_message(&mut out, message);
            }
            (package.file, out)
        })
        .collect()
}

fn write_service(out: &mut String, service: &str, rpcs: &[RpcInfo]) {
    let name = service.rsplit('.').next().unwrap_or(service);
    let _ = writeln!(out, "\nservice {name} {{");
    let stream = |on: bool| if on { "stream " } else { "" };
    for rpc in rpcs {
        comment(out, "  ", rpc.doc);
        let _ = writeln!(out, "  // Access: {}", rpc.access.describe());
        let _ = writeln!(
            out,
            "  rpc {} ({}{}) returns ({}{});",
            rpc.name,
            stream(rpc.client_streaming),
            (rpc.request)().name,
            stream(rpc.server_streaming),
            (rpc.response)().name
        );
    }
    out.push_str("}\n");
}

fn write_enum(out: &mut String, e: &EnumSchema) {
    out.push('\n');
    comment(out, "", e.doc);
    let _ = writeln!(out, "enum {} {{", e.name);
    for v in &e.values {
        comment(out, "  ", v.doc);
        let _ = writeln!(out, "  {} = {};", v.name, v.number);
    }
    out.push_str("}\n");
}

fn write_message(out: &mut String, message: &MessageSchema) {
    out.push('\n');
    comment(out, "", message.doc);
    let _ = writeln!(out, "message {} {{", message.name);
    let mut written = std::collections::BTreeSet::new();
    for f in sorted_fields(message) {
        match f.oneof {
            None => {
                comment(out, "  ", f.doc);
                let _ = writeln!(out, "  {} {} = {};", proto_type(f), f.name, f.tag);
            }
            // The whole group where its first field would be.
            Some(group) if written.insert(group) => {
                let _ = writeln!(out, "  oneof {group} {{");
                for g in sorted_fields(message)
                    .into_iter()
                    .filter(|g| g.oneof == Some(group))
                {
                    comment(out, "    ", g.doc);
                    let _ = writeln!(out, "    {} {} = {};", proto_type(g), g.name, g.tag);
                }
                out.push_str("  }\n");
            }
            Some(_) => {}
        }
    }
    out.push_str("}\n");
}

/// `optional string`, `repeated Order`, `map<string, int32>`.
fn proto_type(f: &FieldSchema) -> String {
    let ty = match f.kind {
        FieldKind::Scalar(s) => s,
        FieldKind::Message(m) => m().name,
        FieldKind::Enum(e) => e().name,
    };
    match f.label {
        Label::Single => ty.to_string(),
        Label::Optional => format!("optional {ty}"),
        Label::Repeated => format!("repeated {ty}"),
        Label::Map(key) => format!("map<{key}, {ty}>"),
    }
}

/// `grpc.health.v1`, `grpc.reflection.v1`: services every gRPC server may
/// offer, with official .proto files.
fn is_standard(package: &str) -> bool {
    package == "grpc" || package.starts_with("grpc.")
}

/// The services of one protobuf package and the types they use.
struct Package {
    name: &'static str,
    /// `shop.v1.proto`.
    file: String,
    /// Full service name → its RPCs, sorted, without duplicates.
    services: Vec<(&'static str, Vec<RpcInfo>)>,
    types: Types,
}

fn packages() -> Vec<Package> {
    let mut by_name: BTreeMap<&'static str, Vec<&'static GrpcService>> = BTreeMap::new();
    for service in services() {
        let package = service.name.rsplit_once('.').map_or("", |(p, _)| p);
        by_name.entry(package).or_default().push(service);
    }
    by_name
        .into_iter()
        .map(|(name, list)| {
            let mut types = Types::default();
            let mut services = Vec::new();
            for service in list {
                let mut rpcs = (service.rpcs)();
                rpcs.sort_by_key(|r| r.name);
                rpcs.dedup_by_key(|r| r.name);
                for rpc in &rpcs {
                    collect((rpc.request)(), &mut types);
                    collect((rpc.response)(), &mut types);
                }
                services.push((service.name, rpcs));
            }
            let file = if name.is_empty() {
                "services.proto".to_string()
            } else {
                format!("{name}.proto")
            };
            Package {
                name,
                file,
                services,
                types,
            }
        })
        .collect()
}

fn sorted_fields(message: &MessageSchema) -> Vec<&FieldSchema> {
    let mut fields: Vec<&FieldSchema> = message.fields.iter().collect();
    fields.sort_by_key(|f| f.tag);
    fields
}

/// The application's protobuf descriptors, as server reflection serves
/// them: one `FileDescriptorProto` per package (`shop.v1.proto`), with
/// every symbol it declares (`shop.v1.Orders`, `shop.v1.Orders.GetOrder`,
/// `shop.v1.Order`, …).
pub struct Descriptors {
    /// File name → encoded `FileDescriptorProto`.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Fully qualified symbol → file name.
    pub symbols: BTreeMap<String, String>,
    /// Fully qualified service names.
    pub services: Vec<String>,
}

/// Builds the [`Descriptors`] of every `#[grpc]` service, the standard ones
/// included.
pub fn descriptors() -> Descriptors {
    use prost::Message as _;

    let mut out = Descriptors {
        files: BTreeMap::new(),
        symbols: BTreeMap::new(),
        services: Vec::new(),
    };
    for package in packages() {
        let mut builder = descriptor::FileBuilder::new(&package);
        for (service, rpcs) in &package.services {
            out.services.push(service.to_string());
            builder.service(service, rpcs);
        }
        for e in package.types.enums.values() {
            builder.enumeration(e);
        }
        for message in package.types.messages.values() {
            builder.message(message);
        }
        let (file, symbols) = builder.finish();
        for symbol in symbols {
            out.symbols.insert(symbol, package.file.clone());
        }
        out.files.insert(package.file.clone(), file.encode_to_vec());
    }
    out
}

/// `FileDescriptorProto`s as `protoc` writes them for the `.proto` files of
/// [`proto_files`].
mod descriptor {
    use prost_types::field_descriptor_proto::{Label as L, Type as T};
    use prost_types::{
        DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
        FileDescriptorProto, MessageOptions, MethodDescriptorProto, OneofDescriptorProto,
        ServiceDescriptorProto,
    };

    use super::{
        EnumSchema, FieldKind, FieldSchema, Label, MessageSchema, Package, RpcInfo, json_name,
        pascal_case, sorted_fields,
    };

    /// The descriptor of one package's file and the symbols it declares.
    pub(super) struct FileBuilder<'a> {
        package: &'a str,
        file: FileDescriptorProto,
        /// Fully qualified, without the leading dot.
        symbols: Vec<String>,
    }

    impl<'a> FileBuilder<'a> {
        pub(super) fn new(package: &'a Package) -> Self {
            Self {
                package: package.name,
                file: FileDescriptorProto {
                    name: Some(package.file.clone()),
                    package: (!package.name.is_empty()).then(|| package.name.to_string()),
                    syntax: Some("proto3".into()),
                    ..Default::default()
                },
                symbols: Vec::new(),
            }
        }

        pub(super) fn finish(self) -> (FileDescriptorProto, Vec<String>) {
            (self.file, self.symbols)
        }

        /// `.shop.v1.Order`: a type of this package as descriptors name it.
        fn qualified(&self, name: &str) -> String {
            if self.package.is_empty() {
                format!(".{name}")
            } else {
                format!(".{}.{name}", self.package)
            }
        }

        fn declare(&mut self, symbol: &str) {
            self.symbols
                .push(symbol.trim_start_matches('.').to_string());
        }

        pub(super) fn service(&mut self, service: &str, rpcs: &[RpcInfo]) {
            self.declare(service);
            let mut methods = Vec::with_capacity(rpcs.len());
            for rpc in rpcs {
                self.declare(&format!("{service}.{}", rpc.name));
                methods.push(MethodDescriptorProto {
                    name: Some(rpc.name.into()),
                    input_type: Some(self.qualified((rpc.request)().name)),
                    output_type: Some(self.qualified((rpc.response)().name)),
                    client_streaming: Some(rpc.client_streaming),
                    server_streaming: Some(rpc.server_streaming),
                    ..Default::default()
                });
            }
            self.file.service.push(ServiceDescriptorProto {
                name: Some(service.rsplit('.').next().unwrap_or(service).into()),
                method: methods,
                ..Default::default()
            });
        }

        pub(super) fn enumeration(&mut self, e: &EnumSchema) {
            self.declare(&self.qualified(e.name));
            self.file.enum_type.push(EnumDescriptorProto {
                name: Some(e.name.into()),
                value: e
                    .values
                    .iter()
                    .map(|v| EnumValueDescriptorProto {
                        name: Some(v.name.into()),
                        number: Some(v.number),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            });
        }

        pub(super) fn message(&mut self, message: &MessageSchema) {
            self.declare(&self.qualified(message.name));
            let mut msg = DescriptorProto {
                name: Some(message.name.into()),
                ..Default::default()
            };
            // Real oneofs come before the synthetic ones of `optional`.
            let mut groups: Vec<&'static str> = Vec::new();
            for f in sorted_fields(message) {
                if let Some(g) = f.oneof
                    && !groups.contains(&g)
                {
                    groups.push(g);
                    msg.oneof_decl.push(OneofDescriptorProto {
                        name: Some(g.into()),
                        ..Default::default()
                    });
                }
            }
            for f in sorted_fields(message) {
                let mut field = self.field(message, f, &mut msg);
                if let Some(g) = f.oneof {
                    field.oneof_index = groups.iter().position(|x| *x == g).map(|i| i as i32);
                }
                msg.field.push(field);
            }
            self.file.message_type.push(msg);
        }

        /// A field of `message`; optional fields and maps add their
        /// synthetic oneof or entry type to `msg`.
        fn field(
            &self,
            message: &MessageSchema,
            f: &FieldSchema,
            msg: &mut DescriptorProto,
        ) -> FieldDescriptorProto {
            let mut field = plain_field(f.name, f.tag as i32);
            match f.label {
                Label::Single => self.set_type(&mut field, f.kind),
                Label::Optional => {
                    // proto3 `optional`: a synthetic oneof of its own.
                    self.set_type(&mut field, f.kind);
                    field.proto3_optional = Some(true);
                    field.oneof_index = Some(msg.oneof_decl.len() as i32);
                    msg.oneof_decl.push(OneofDescriptorProto {
                        name: Some(format!("_{}", f.name)),
                        ..Default::default()
                    });
                }
                Label::Repeated => {
                    field.set_label(L::Repeated);
                    self.set_type(&mut field, f.kind);
                }
                Label::Map(key) => {
                    // `map<K, V> name` is `repeated NameEntry name` with a
                    // nested entry message.
                    let entry = self.map_entry(f, key);
                    field.set_label(L::Repeated);
                    field.set_type(T::Message);
                    field.type_name =
                        Some(format!("{}.{}", self.qualified(message.name), entry.name()));
                    msg.nested_type.push(entry);
                }
            }
            field
        }

        fn map_entry(&self, f: &FieldSchema, key: &str) -> DescriptorProto {
            let mut k = plain_field("key", 1);
            k.set_type(scalar(key));
            let mut v = plain_field("value", 2);
            self.set_type(&mut v, f.kind);
            DescriptorProto {
                name: Some(format!("{}Entry", pascal_case(f.name))),
                field: vec![k, v],
                options: Some(MessageOptions {
                    map_entry: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }
        }

        fn set_type(&self, field: &mut FieldDescriptorProto, kind: FieldKind) {
            match kind {
                FieldKind::Scalar(s) => field.set_type(scalar(s)),
                FieldKind::Message(m) => {
                    field.set_type(T::Message);
                    field.type_name = Some(self.qualified(m().name));
                }
                FieldKind::Enum(e) => {
                    field.set_type(T::Enum);
                    field.type_name = Some(self.qualified(e().name));
                }
            }
        }
    }

    /// A singular field without its type.
    fn plain_field(name: &str, number: i32) -> FieldDescriptorProto {
        let mut field = FieldDescriptorProto {
            name: Some(name.into()),
            number: Some(number),
            json_name: Some(json_name(name)),
            ..Default::default()
        };
        field.set_label(L::Optional);
        field
    }

    fn scalar(name: &str) -> T {
        match name {
            "string" => T::String,
            "bool" => T::Bool,
            "int32" => T::Int32,
            "int64" => T::Int64,
            "uint32" => T::Uint32,
            "uint64" => T::Uint64,
            "float" => T::Float,
            "double" => T::Double,
            _ => T::Bytes,
        }
    }
}

/// protoc's JSON name: `total_cents` → `totalCents`.
fn json_name(name: &str) -> String {
    let mut out = String::new();
    let mut upper = false;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// protoc's map entry name: `by_depot` → `ByDepot`.
fn pascal_case(name: &str) -> String {
    let mut out = String::new();
    let mut upper = true;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A large struct that is two bytes on the wire when empty.
    #[derive(Clone, Debug, Default, PartialEq)]
    struct Heavy([[u64; 32]; 2]);

    impl prost::Message for Heavy {
        fn encode_raw(&self, _: &mut impl prost::bytes::BufMut) {}
        fn merge_field(
            &mut self,
            tag: u32,
            wire_type: prost::encoding::WireType,
            buf: &mut impl prost::bytes::Buf,
            ctx: prost::encoding::DecodeContext,
        ) -> std::result::Result<(), prost::DecodeError> {
            prost::encoding::skip_field(wire_type, tag, buf, ctx)
        }
        fn encoded_len(&self) -> usize {
            0
        }
        fn clear(&mut self) {}
    }

    /// `repeated Heavy items = 1;`
    #[derive(Debug, Default)]
    struct Many(Vec<Heavy>);

    impl prost::Message for Many {
        fn encode_raw(&self, buf: &mut impl prost::bytes::BufMut) {
            __wire::message_encode_repeated(&self.0, 1, buf)
        }
        fn merge_field(
            &mut self,
            tag: u32,
            wire_type: prost::encoding::WireType,
            buf: &mut impl prost::bytes::Buf,
            ctx: prost::encoding::DecodeContext,
        ) -> std::result::Result<(), prost::DecodeError> {
            match tag {
                1 => __wire::message_merge_repeated(&mut self.0, wire_type, buf, ctx),
                _ => prost::encoding::skip_field(wire_type, tag, buf, ctx),
            }
        }
        fn encoded_len(&self) -> usize {
            __wire::message_encoded_len_repeated(&self.0, 1)
        }
        fn clear(&mut self) {
            self.0.clear()
        }
    }

    /// Empty sub-messages of a repeated field (two bytes each on the wire)
    /// cannot make a message within the size limit take many times that
    /// limit in memory; ordinary messages decode as before.
    #[test]
    fn repeated_fields_take_a_bounded_multiple_of_the_message_limit() {
        let max = 64 * 1024;
        let flood = [0x0a, 0x00].repeat(max / 2);
        // 32768 elements of 512 bytes: 16 MiB from 64 KiB.
        assert!(decode_bounded::<Many>(&flood, max).is_err());
        let fine = prost::Message::encode_to_vec(&Many(vec![Heavy::default(); 100]));
        assert_eq!(decode_bounded::<Many>(&fine, max).unwrap().0.len(), 100);
        // The budget belongs to one decode: the next starts afresh.
        assert_eq!(decode_bounded::<Many>(&fine, max).unwrap().0.len(), 100);
        // Outside a bounded decode nothing is counted.
        assert_eq!(
            <Many as prost::Message>::decode(fine.as_slice())
                .unwrap()
                .0
                .len(),
            100
        );
    }

    mod credential_end {
        use std::time::SystemTime;

        use super::*;

        static RPC: Rpc = Rpc {
            service: "test.v1.Marker",
            method: "Watch",
            path: "/test.v1.Marker/Watch",
            handler: "Marker::watch",
            access: Access::Authenticated,
        };

        fn unix(after: Duration) -> u64 {
            (SystemTime::now() + after)
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        }

        /// A call of a principal with these claims and one request message.
        fn request(claims: serde_json::Value) -> Request {
            let frame = frame_of(&"marker".to_string()).unwrap();
            with_body(claims, Body::from(frame))
        }

        /// A call whose request stream never ends (a client that keeps it
        /// open).
        fn open_request(claims: serde_json::Value) -> Request {
            let open = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
            with_body(claims, Body::from_stream(open))
        }

        fn with_body(claims: serde_json::Value, body: Body) -> Request {
            let mut p = Principal::new("marker-user", ["user"]);
            p.claims = claims;
            let mut req = Request::new(body);
            req.extensions_mut().insert(p);
            req
        }

        /// One message every second, without end.
        fn endless() -> ResponseStream<String> {
            ResponseStream::from_stream(futures_util::stream::unfold(0u64, |n| async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Some((Ok::<_, Error>(format!("marker-{n}")), n + 1))
            }))
        }

        async fn server_stream(claims: serde_json::Value) -> Response {
            __call::<String, ResponseStream<String>, _, _>(&RPC, request(claims), |_, _| async {
                Ok(endless())
            })
            .await
        }

        /// Reads the body to its end: the number of messages and the final
        /// trailers.
        async fn drain(res: Response) -> (usize, Option<HeaderMap>) {
            let mut body = res.into_body();
            let mut messages = 0;
            while let Some(frame) = body.frame().await {
                match frame.unwrap().into_trailers() {
                    Ok(trailers) => return (messages, Some(trailers)),
                    Err(_) => messages += 1,
                }
            }
            (messages, None)
        }

        #[tokio::test(start_paused = true)]
        async fn server_streams_end_when_the_credential_expires() {
            // An API key's bound for open connections.
            let res =
                server_stream(serde_json::json!({"revalidate_at": unix(Duration::from_secs(60))}))
                    .await;
            assert!(
                res.extensions()
                    .get::<crate::sse::CredentialBound>()
                    .is_some(),
                "the generic cut leaves the stream to its own trailers"
            );
            let (messages, trailers) = tokio::time::timeout(Duration::from_secs(62), drain(res))
                .await
                .expect("the stream ends at revalidate_at");
            assert!(messages > 50, "messages flowed until then: {messages}");
            let status = __status_of(&trailers.expect("a status")).unwrap();
            assert_eq!(status.code, Code::Unauthenticated);

            // A token's own `exp`, also when the client asks for a later
            // deadline.
            let mut req = request(serde_json::json!({"exp": unix(Duration::from_secs(30))}));
            req.headers_mut()
                .insert("grpc-timeout", HeaderValue::from_static("1H"));
            let res = __call::<String, ResponseStream<String>, _, _>(&RPC, req, |_, _| async {
                Ok(endless())
            })
            .await;
            let (_, trailers) = tokio::time::timeout(Duration::from_secs(32), drain(res))
                .await
                .expect("the credential ends before the client's deadline");
            assert_eq!(
                __status_of(&trailers.unwrap()).unwrap().code,
                Code::Unauthenticated
            );
        }

        #[tokio::test(start_paused = true)]
        async fn streams_without_expiry_keep_flowing() {
            // A client certificate or test identity: no expiry.
            let res = server_stream(serde_json::json!({})).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(3600), drain(res))
                    .await
                    .is_err(),
                "no bound"
            );
            // The client's deadline still applies, with its own status.
            let mut req = request(serde_json::json!({"exp": unix(Duration::from_secs(3600))}));
            req.headers_mut()
                .insert("grpc-timeout", HeaderValue::from_static("10S"));
            let res = __call::<String, ResponseStream<String>, _, _>(&RPC, req, |_, _| async {
                Ok(endless())
            })
            .await;
            let (_, trailers) = tokio::time::timeout(Duration::from_secs(12), drain(res))
                .await
                .unwrap();
            assert_eq!(
                __status_of(&trailers.unwrap()).unwrap().code,
                Code::DeadlineExceeded
            );
        }

        /// A client-streaming method that reads until the caller is done.
        async fn upload(claims: serde_json::Value) -> Response {
            __call::<Streaming<String>, String, _, _>(
                &RPC,
                open_request(claims),
                |_, mut messages| async move {
                    let mut n = 0;
                    while messages.message().await?.is_some() {
                        n += 1;
                    }
                    Ok(format!("marker-{n}"))
                },
            )
            .await
        }

        #[tokio::test(start_paused = true)]
        async fn request_streams_end_when_the_credential_expires() {
            let res = tokio::time::timeout(
                Duration::from_secs(62),
                upload(serde_json::json!({"revalidate_at": unix(Duration::from_secs(60))})),
            )
            .await
            .expect("the call ends at revalidate_at");
            assert_eq!(
                __status_of(res.headers()).unwrap().code,
                Code::Unauthenticated
            );
            // Control: without expiry, the method keeps reading.
            assert!(
                tokio::time::timeout(Duration::from_secs(3600), upload(serde_json::json!({})))
                    .await
                    .is_err()
            );
        }
    }

    mod request_streams {
        use super::*;

        static RPC: Rpc = Rpc {
            service: "test.v1.Marker",
            method: "Upload",
            path: "/test.v1.Marker/Upload",
            handler: "Marker::upload",
            access: Access::Public,
        };

        /// The frames of these messages, one after the other.
        fn frames<'a>(messages: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
            let mut out = Vec::new();
            for m in messages {
                out.extend_from_slice(&frame_of(&m.to_string()).unwrap());
            }
            out
        }

        /// A body that delivers `bytes` in chunks of `size`.
        fn chunked(bytes: &[u8], size: usize) -> Body {
            let chunks: Vec<Result<Bytes, std::io::Error>> = bytes
                .chunks(size)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            Body::from_stream(futures_util::stream::iter(chunks))
        }

        /// A request whose body limit (`http.max_body_bytes`) is `max`.
        fn parts(max: Option<usize>) -> Parts {
            let mut req = Request::new(());
            if let Some(max) = max {
                req.extensions_mut()
                    .insert(crate::hardening::MaxBodyBytes(max));
            }
            req.into_parts().0
        }

        async fn stream(max: Option<usize>, body: Body) -> Streaming<String> {
            <Streaming<String> as __Incoming>::read(&parts(max), body)
                .await
                .unwrap()
        }

        /// Reads to the end: the messages, and the error that ended the
        /// stream, if any.
        async fn read_all(mut s: Streaming<String>) -> (Vec<String>, Option<Status>) {
            let mut out = Vec::new();
            loop {
                match s.message().await {
                    Ok(Some(m)) => out.push(m),
                    Ok(None) => return (out, None),
                    Err(err) => return (out, Some(Status::from(err))),
                }
            }
        }

        #[tokio::test]
        async fn messages_split_across_chunks_arrive_whole() {
            let long = "x".repeat(1000);
            let sent = ["alpha", "", "beta", long.as_str(), ""];
            let bytes = frames(sent);
            for size in [1, 3, 5, 7, 64, bytes.len()] {
                let (got, err) = read_all(stream(None, chunked(&bytes, size)).await).await;
                assert_eq!(err, None, "chunks of {size}");
                assert_eq!(got, sent, "chunks of {size}");
            }
            // A stream that ends inside a message is an error.
            let (got, err) =
                read_all(stream(None, chunked(&bytes[..bytes.len() - 3], 7)).await).await;
            assert_eq!(got.len(), 4);
            assert_eq!(err.unwrap().code, Code::InvalidArgument);
        }

        #[tokio::test]
        async fn many_empty_messages_in_one_chunk_are_read_in_linear_time() {
            // 800,000 empty messages (5-byte headers) in one 4 MB chunk.
            // Moving the rest of the chunk for every message takes about
            // half a minute here; reading on from an offset well under a
            // second.
            let n = 800_000;
            let bytes = vec![0u8; 5 * n];
            let started = Instant::now();
            let mut s = stream(None, chunked(&bytes, bytes.len())).await;
            let mut count = 0;
            while s.message().await.unwrap().is_some() {
                count += 1;
            }
            let took = started.elapsed();
            assert_eq!(count, n);
            assert!(took < Duration::from_secs(8), "took {took:?}");
        }

        #[tokio::test]
        async fn request_streams_have_a_total_byte_limit() {
            // `http.max_body_bytes` = 64: the stream may carry 64 KiB.
            let max_stream = 64 * STREAM_BYTES_FACTOR;
            let message = "m".repeat(50);
            let bytes = frames(std::iter::repeat_n(message.as_str(), 2 * max_stream / 55));
            assert!(bytes.len() > max_stream);
            let (got, err) = read_all(stream(Some(64), chunked(&bytes, 4096)).await).await;
            let err = err.expect("the stream is refused at the limit");
            assert_eq!(err.code, Code::ResourceExhausted);
            assert!(
                !got.is_empty() && got.len() * 55 <= max_stream,
                "{}",
                got.len()
            );

            // Below the limit, all of it.
            let small = frames(std::iter::repeat_n(message.as_str(), max_stream / 2 / 55));
            let (got, err) = read_all(stream(Some(64), chunked(&small, 4096)).await).await;
            assert_eq!(err, None);
            assert_eq!(got.len(), max_stream / 2 / 55);

            // The caller sees RESOURCE_EXHAUSTED.
            let mut req = Request::new(chunked(&bytes, 4096));
            req.extensions_mut()
                .insert(crate::hardening::MaxBodyBytes(64));
            let res = __call::<Streaming<String>, String, _, _>(&RPC, req, |_, mut s| async move {
                let mut n = 0;
                while s.message().await?.is_some() {
                    n += 1;
                }
                Ok(format!("marker-{n}"))
            })
            .await;
            assert_eq!(
                __status_of(res.headers()).unwrap().code,
                Code::ResourceExhausted
            );
        }

        /// The total counts what the messages inflate to, not the gzip
        /// bytes on the wire: small compressed frames cannot carry more than
        /// the stream limit to the method.
        #[tokio::test]
        async fn request_stream_limit_counts_decompressed_bytes() {
            use std::io::Write as _;
            // `http.max_body_bytes` = 1024: the stream may carry 1 MiB.
            let max = 1024;
            let max_stream = max * STREAM_BYTES_FACTOR;
            let message = "z".repeat(max - 8);
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            gz.write_all(&prost::Message::encode_to_vec(&message))
                .unwrap();
            let gz = gz.finish().unwrap();
            let mut frame = vec![1u8];
            frame.extend_from_slice(&u32::try_from(gz.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(&gz);
            let count = 2 * STREAM_BYTES_FACTOR;
            let bytes = frame.repeat(count);
            assert!(
                bytes.len() < max_stream,
                "the wire bytes stay below the limit"
            );

            let gzip_parts = || {
                let mut req = Request::new(());
                req.extensions_mut()
                    .insert(crate::hardening::MaxBodyBytes(max));
                req.headers_mut()
                    .insert("grpc-encoding", HeaderValue::from_static("gzip"));
                req.into_parts().0
            };
            let s = <Streaming<String> as __Incoming>::read(&gzip_parts(), chunked(&bytes, 4096))
                .await
                .unwrap();
            let (got, err) = read_all(s).await;
            let err = err.expect("the stream is refused at the limit");
            assert_eq!(err.code, Code::ResourceExhausted);
            assert!(
                got.len() * message.len() <= max_stream,
                "{} messages",
                got.len()
            );

            // Below the limit, all of it.
            let small = frame.repeat(STREAM_BYTES_FACTOR / 2);
            let s = <Streaming<String> as __Incoming>::read(&gzip_parts(), chunked(&small, 4096))
                .await
                .unwrap();
            let (got, err) = read_all(s).await;
            assert_eq!(err, None);
            assert_eq!(got.len(), STREAM_BYTES_FACTOR / 2);
        }

        #[tokio::test]
        async fn request_streams_have_a_message_limit() {
            let bytes = vec![0u8; 5 * (MAX_STREAM_MESSAGES + 1)];
            let mut s = stream(None, chunked(&bytes, 64 * 1024)).await;
            let mut count = 0;
            let err = loop {
                match s.message().await {
                    Ok(Some(_)) => count += 1,
                    Ok(None) => panic!("all {count} messages were read"),
                    Err(err) => break Status::from(err),
                }
            };
            assert_eq!(count, MAX_STREAM_MESSAGES);
            assert_eq!(err.code, Code::ResourceExhausted);
            // The stream is over.
            assert!(s.message().await.unwrap().is_none());
        }
    }

    mod stream_audit {
        use std::sync::{Arc, Mutex};

        use super::*;

        static RPC: Rpc = Rpc {
            service: "test.v1.Marker",
            method: "Watch",
            path: "/test.v1.Marker/Watch",
            handler: "Marker::watch",
            access: Access::Public,
        };

        /// The `status` of every `phurax::audit` event.
        struct Capture(Arc<Mutex<Vec<u64>>>);

        struct StatusField<'a>(&'a mut Option<u64>);

        impl tracing::field::Visit for StatusField<'_> {
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                if field.name() == "status" {
                    *self.0 = Some(value);
                }
            }
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        }

        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                if event.metadata().target() == "phurax::audit" {
                    let mut status = None;
                    event.record(&mut StatusField(&mut status));
                    if let Some(status) = status {
                        self.0.lock().unwrap().push(status);
                    }
                }
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        /// The audit statuses of one audited server-streaming call whose
        /// stream yields `items`, read to its end (or dropped after the
        /// headers when `read` is false).
        async fn audited(items: fn() -> Vec<Result<String, Error>>, read: bool) -> Vec<u64> {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let _guard = tracing::subscriber::set_default(Capture(seen.clone()));
            let app = phurax_http::Router::new()
                .route(
                    RPC.path,
                    phurax_http::routing::post(move |req: Request| async move {
                        __call::<String, ResponseStream<String>, _, _>(
                            &RPC,
                            req,
                            |_, _| async move {
                                Ok(ResponseStream::from_stream(futures_util::stream::iter(
                                    items(),
                                )))
                            },
                        )
                        .await
                    }),
                )
                .route_layer(phurax_http::middleware::from_fn(|req, next| {
                    __guard(&RPC, true, req, next)
                }));
            let frame = frame_of(&"marker".to_string()).unwrap();
            let req = phurax_http::http::Request::post(RPC.path)
                .body(Body::from(frame))
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            assert!(seen.lock().unwrap().is_empty(), "not before the end");
            if read {
                let _ = res.into_body().collect().await.unwrap();
            } else {
                drop(res);
            }
            seen.lock().unwrap().clone()
        }

        #[tokio::test]
        async fn streamed_responses_are_audited_with_their_final_status() {
            let refused = || vec![Ok("marker".to_string()), Err(Error::forbidden("marker"))];
            assert_eq!(audited(refused, true).await, [403]);
            let failed = || vec![Err(Error::internal(std::io::Error::other("marker")))];
            assert_eq!(audited(failed, true).await, [500]);
            let ok = || vec![Ok("marker".to_string())];
            // The caller went away.
            assert_eq!(audited(ok, false).await, [499]);
            // Positive: a stream that ends well is a success.
            assert_eq!(audited(ok, true).await, [200]);
        }
    }

    #[test]
    fn messages_are_percent_encoded() {
        assert_eq!(encode_message("not found"), "not found");
        assert_eq!(encode_message("100%\n"), "100%25%0A");
        assert_eq!(encode_message("ä"), "%C3%A4");
        let mut h = HeaderMap::new();
        set_status(&mut h, Code::NotFound, "nö 100%");
        assert_eq!(
            __status_of(&h),
            Some(Status::new(Code::NotFound, "nö 100%"))
        );
    }

    #[test]
    fn timeouts() {
        let parse = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("grpc-timeout", HeaderValue::from_str(v).unwrap());
            deadline(&h)
        };
        assert_eq!(parse("5S").unwrap(), Some(Duration::from_secs(5)));
        assert_eq!(parse("250m").unwrap(), Some(Duration::from_millis(250)));
        assert_eq!(parse("1H").unwrap(), Some(Duration::from_secs(3600)));
        for bad in ["", "S", "5", "5x", "-5S", "123456789S", "5 S"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(deadline(&HeaderMap::new()).unwrap(), None);
    }

    #[test]
    fn errors_keep_their_meaning_and_hide_internals() {
        let s = Status::from(Error::not_found("order"));
        assert_eq!((s.code, s.message.as_str()), (Code::NotFound, "order"));
        assert_eq!(
            Status::from(Error::forbidden("x")).code,
            Code::PermissionDenied
        );
        assert_eq!(
            Status::from(Error::unauthorized("x")).code,
            Code::Unauthenticated
        );
        assert_eq!(
            Status::from(Error::too_many_requests("x")).code,
            Code::ResourceExhausted
        );
        assert_eq!(
            Status::from(Error::unavailable("x")).code,
            Code::Unavailable
        );
        let s = Status::from(Error::internal(std::io::Error::other("db password s3cr3t")));
        assert_eq!(s.code, Code::Internal);
        assert!(
            s.message.starts_with("internal error (error id "),
            "{}",
            s.message
        );
        assert!(!s.message.contains("s3cr3t"));
    }

    #[test]
    fn content_types() {
        let with = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_static(v));
            wire(&h)
        };
        assert_eq!(with("application/grpc"), Some(Wire::Grpc));
        assert_eq!(with("application/grpc+proto"), Some(Wire::Grpc));
        assert_eq!(with("application/grpc-web"), Some(Wire::Web));
        assert_eq!(with("Application/gRPC-Web+proto"), Some(Wire::Web));
        assert_eq!(with("application/grpc-web-text"), Some(Wire::WebText));
        assert_eq!(with("application/json"), None);
        assert_eq!(with("text/plain"), None);
        assert_eq!(wire(&HeaderMap::new()), None);
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn oneof_numbers_are_checked() {
        const { assert!(__wire::disjoint(&[1, 2], &[3, 4])) };
        assert!(!__wire::disjoint(&[1, 2], &[4, 2]));
        assert!(__wire::disjoint(&[], &[1]));
    }

    #[test]
    fn compressed_messages() {
        assert_eq!(payload(0, b"abc", false, 10).unwrap(), b"abc");
        assert_eq!(payload(1, &gz(b"abc"), true, 10).unwrap(), b"abc");
        // A compressed frame needs grpc-encoding: gzip.
        assert_eq!(
            payload(1, &gz(b"abc"), false, 10).unwrap_err().code,
            Code::Internal
        );
        assert_eq!(
            payload(2, b"abc", true, 10).unwrap_err().code,
            Code::InvalidArgument
        );
        assert_eq!(
            payload(1, b"not gzip", true, 10).unwrap_err().code,
            Code::InvalidArgument
        );
        // A bomb: 10 MB of zeros in a few KB stop at the limit.
        let bomb = gz(&vec![0u8; 10_000_000]);
        assert!(bomb.len() < 20_000);
        let err = payload(1, &bomb, true, 1024 * 1024).unwrap_err();
        assert_eq!(err.code, Code::ResourceExhausted);
        let mut h = HeaderMap::new();
        assert!(!request_encoding(&h).unwrap());
        h.insert("grpc-encoding", HeaderValue::from_static("gzip"));
        assert!(request_encoding(&h).unwrap());
        h.insert("grpc-encoding", HeaderValue::from_static("br"));
        assert_eq!(request_encoding(&h).unwrap_err().code, Code::Unimplemented);
    }
}

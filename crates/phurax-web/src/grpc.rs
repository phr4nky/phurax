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
//! to every endpoint. This module is the wire format (unary calls, protobuf
//! messages, no compression), the mapping of [`Error`] to gRPC status codes,
//! and the `.proto` files of the services ([`proto_files`]).
//!
//! - The access rule runs before the request message is read.
//! - Only `application/grpc` requests over HTTP/2 are accepted.
//! - Internal errors reach the client as `INTERNAL` with an error id, never
//!   with their message.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Version};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use phurax_core::error::Problem;
use phurax_core::{Access, Error, Principal};
use tracing::Instrument;

#[doc(hidden)]
pub use prost as __prost;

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
    // Messages are never compressed.
    headers.insert("grpc-accept-encoding", HeaderValue::from_static("identity"));
    res.extensions_mut().insert(Outcome(code));
    res
}

/// A successful unary response: one message, then the status as trailers.
fn message_response(message: Vec<u8>) -> Response {
    let mut frame = Vec::with_capacity(message.len() + 5);
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    let mut trailers = HeaderMap::new();
    set_status(&mut trailers, Code::Ok, "");
    let body = http_body_util::Full::new(Bytes::from(frame)).with_trailers(std::future::ready(
        Some(Ok::<_, std::convert::Infallible>(trailers)),
    ));
    finish(Response::new(Body::new(body)), Code::Ok)
}

fn is_grpc(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|v| v == "application/grpc" || v == "application/grpc+proto")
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
    if !is_grpc(req.headers()) {
        return Problem::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Some("this is a gRPC method (Content-Type: application/grpc)".into()),
        )
        .into_response();
    }
    if req.version() != Version::HTTP_2 {
        return Problem::new(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            Some("gRPC needs HTTP/2".into()),
        )
        .into_response();
    }
    let res = next.run(req).await;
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
/// message is read, like [`crate::__guard`] for REST endpoints.
#[doc(hidden)]
pub async fn __guard(rpc: &'static Rpc, audited: bool, req: Request, next: Next) -> Response {
    let principal = req.extensions().get::<Principal>().cloned();
    let mut pending = audited.then(|| crate::PendingAudit {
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
    if let Some(p) = pending.as_mut() {
        let status = match response.extensions().get::<Outcome>() {
            Some(Outcome(code)) => code.http_status(),
            None => response.status().as_u16(),
        };
        p.finish(status);
    }
    response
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
    if parts
        .headers
        .get("grpc-encoding")
        .is_some_and(|v| v.as_bytes() != b"identity")
    {
        return Err(Status::new(
            Code::Unimplemented,
            "compressed messages are not supported",
        ));
    }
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
    if bytes[0] != 0 {
        return Err(Status::new(
            Code::Unimplemented,
            "compressed messages are not supported",
        ));
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if bytes.len() - 5 != len {
        return Err(Status::new(
            Code::InvalidArgument,
            "expected exactly one message",
        ));
    }
    // Nothing of the message is echoed.
    Req::decode(bytes.slice(5..)).map_err(|_| {
        Status::new(
            Code::InvalidArgument,
            "the request message could not be decoded",
        )
    })
}

/// Serves one unary call: reads the message, calls the method, answers
/// with the message or a status.
#[doc(hidden)]
pub async fn __unary<Req, Res, F, Fut>(rpc: &'static Rpc, req: Request, call: F) -> Response
where
    Req: prost::Message + Default,
    Res: prost::Message,
    F: FnOnce(Parts, Req) -> Fut,
    Fut: Future<Output = Result<Res, Status>>,
{
    let started = Instant::now();
    let span = tracing::info_span!(
        "grpc.request",
        rpc.system = "grpc",
        rpc.service = rpc.service,
        rpc.method = rpc.method,
        rpc.grpc.status_code = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
    );
    let result = async {
        let (parts, body) = req.into_parts();
        // Checked again here (defense in depth); `__guard` already ran it
        // before anything was read.
        rpc.access
            .check(parts.extensions.get::<Principal>())
            .map_err(Status::from)?;
        let limit = deadline(&parts.headers)?;
        let message: Req = read_message(&parts, body).await?;
        let reply = match limit {
            Some(limit) => tokio::time::timeout(limit, call(parts, message))
                .await
                .map_err(|_| {
                    Status::new(Code::DeadlineExceeded, "the deadline of the call passed")
                })?,
            None => call(parts, message).await,
        }?;
        let bytes = reply.encode_to_vec();
        if u32::try_from(bytes.len()).is_err() {
            return Err(Status::from(Error::internal(std::io::Error::other(
                "gRPC response message larger than 4 GiB",
            ))));
        }
        Ok(bytes)
    }
    .instrument(span.clone())
    .await;
    let code = match &result {
        Ok(_) => Code::Ok,
        Err(status) => status.code,
    };
    span.record("rpc.grpc.status_code", code as u8);
    if matches!(
        code,
        Code::Internal | Code::Unknown | Code::Unavailable | Code::DeadlineExceeded
    ) {
        span.record("otel.status_code", "ERROR");
    }
    let labels = [
        ("rpc_service", rpc.service.to_string()),
        ("rpc_method", rpc.method.to_string()),
        ("rpc_grpc_status_code", (code as u8).to_string()),
    ];
    metrics::counter!("rpc_server_requests_total", &labels).increment(1);
    metrics::histogram!("rpc_server_duration_seconds", &labels)
        .record(started.elapsed().as_secs_f64());
    match result {
        Ok(bytes) => message_response(bytes),
        Err(status) => status.response(),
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
}

/// The type of a field.
#[derive(Clone, Copy, Debug)]
pub enum FieldKind {
    /// A protobuf scalar: `string`, `int64`, `bytes`, …
    Scalar(&'static str),
    /// Another `#[grpc_message]`.
    Message(fn() -> MessageSchema),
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
    note = "add #[grpc_message] to the struct. Its fields can be String, bool, i32, i64, u32, u64, f32, f64, Vec<u8>, another #[grpc_message], or Option<…> / Vec<…> of these"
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

fn collect(schema: MessageSchema, seen: &mut BTreeMap<&'static str, MessageSchema>) {
    if seen.contains_key(schema.name) {
        return;
    }
    let nested: Vec<fn() -> MessageSchema> = schema
        .fields
        .iter()
        .filter_map(|f| match f.kind {
            FieldKind::Message(m) => Some(m),
            FieldKind::Scalar(_) => None,
        })
        .collect();
    seen.insert(schema.name, schema);
    for m in nested {
        collect(m(), seen);
    }
}

/// The `.proto` files of all services, one per package: file name
/// (`shop.v1.proto`) → content. Clients in any language are generated from
/// them.
pub fn proto_files() -> BTreeMap<String, String> {
    let mut packages: BTreeMap<&str, Vec<&GrpcService>> = BTreeMap::new();
    for service in services() {
        let package = service.name.rsplit_once('.').map_or("", |(p, _)| p);
        packages.entry(package).or_default().push(service);
    }
    let mut files = BTreeMap::new();
    for (package, services) in packages {
        let mut out = String::from(
            "// Generated by Phurax from the #[grpc] services of this application. Do not edit.\nsyntax = \"proto3\";\n",
        );
        if !package.is_empty() {
            let _ = writeln!(out, "\npackage {package};");
        }
        let mut messages = BTreeMap::new();
        for service in services {
            let name = service.name.rsplit('.').next().unwrap_or(service.name);
            let _ = writeln!(out, "\nservice {name} {{");
            let mut rpcs = (service.rpcs)();
            rpcs.sort_by_key(|r| r.name);
            let mut names = BTreeSet::new();
            for rpc in rpcs {
                if !names.insert(rpc.name) {
                    continue;
                }
                let (request, response) = ((rpc.request)(), (rpc.response)());
                comment(&mut out, "  ", rpc.doc);
                let _ = writeln!(out, "  // Access: {}", rpc.access.describe());
                let _ = writeln!(
                    out,
                    "  rpc {} ({}) returns ({});",
                    rpc.name, request.name, response.name
                );
                collect(request, &mut messages);
                collect(response, &mut messages);
            }
            out.push_str("}\n");
        }
        for message in messages.into_values() {
            out.push('\n');
            comment(&mut out, "", message.doc);
            let _ = writeln!(out, "message {} {{", message.name);
            let mut fields = message.fields;
            fields.sort_by_key(|f| f.tag);
            for f in fields {
                comment(&mut out, "  ", f.doc);
                let ty = match f.kind {
                    FieldKind::Scalar(s) => s,
                    FieldKind::Message(m) => m().name,
                };
                let label = match f.label {
                    Label::Single => "",
                    Label::Optional => "optional ",
                    Label::Repeated => "repeated ",
                };
                let _ = writeln!(out, "  {label}{ty} {} = {};", f.name, f.tag);
            }
            out.push_str("}\n");
        }
        let file = if package.is_empty() {
            "services.proto".to_string()
        } else {
            format!("{package}.proto")
        };
        files.insert(file, out);
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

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
            is_grpc(&h)
        };
        assert!(with("application/grpc") && with("application/grpc+proto"));
        assert!(!with("application/json") && !with("application/grpc-web") && !with("text/plain"));
        assert!(!is_grpc(&HeaderMap::new()));
    }
}

//! HTTP hardening applied to every application: security headers, CORS
//! (off unless origins are configured), body size and request time limits,
//! optional per-client rate limits.
//!
//! ```toml
//! [http]
//! max_body_bytes = 1048576          # larger requests get 413
//! request_timeout_secs = 30         # slower handlers get 503 (0 = off)
//! max_connections = 10000           # open connections (see `server`)
//! max_connections_per_client = 256  # of one client address (0 = off)
//! header_read_timeout_secs = 30     # slow request headers are cut off
//! idle_timeout_secs = 300           # silent connections close (0 = off)
//!
//! [http.headers]
//! hsts = true                       # default: true in prod
//! content_security_policy = "default-src 'none'; frame-ancestors 'none'"
//!
//! [http.cors]
//! allowed_origins = ["https://app.example.com"]
//! allow_credentials = true
//!
//! [http.etags]
//! enabled = true                    # ETags and 304 for GET/HEAD (default)
//! max_body_bytes = 1048576          # larger bodies get no automatic ETag
//!
//! [http.rate_limit]
//! requests_per_minute = 600         # per client IP, 0 = off (default)
//! trusted_proxies = ["10.0.0.1", "10.0.5.0/28"]  # X-Forwarded-For / Forwarded only behind these (only the proxies, not a whole pod network)
//! forwarded_header = "x-forwarded-for"  # the one header those proxies write ("forwarded" for RFC 7239)
//! per_principal = 300               # per authenticated subject (phurax)
//! per_tenant = 3000                 # per tenant (phurax)
//! store = "redis"                   # share those counters between instances
//!
//! [http.load_shedding]
//! mode = "fixed"                    # "off" (default), "fixed" or "adaptive"
//! max_in_flight = 100               # more concurrent requests get 503
//! ```

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::cors::{Cors, Rules};
use phurax_core::error::Problem;
use phurax_core::{Config, Error, Profile, Result};
use phurax_http::Router;
use phurax_http::extract::{ConnectInfo, DefaultBodyLimit, Request};
use phurax_http::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;

/// Content Security Policy for responses that set none: nothing may load.
pub const DEFAULT_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Content Security Policy for HTML pages that set none: inline styles and
/// data: images, no scripts, no framing.
pub const HTML_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; \
     frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct HttpConfig {
    max_body_bytes: usize,
    request_timeout_secs: u64,
    headers: HeadersConfig,
    cors: CorsConfig,
    rate_limit: RateLimitConfig,
    load_shedding: crate::shedding::LoadSheddingConfig,
    // `[http.idempotency]`: read by phurax's idempotency-key extension.
    idempotency: serde::de::IgnoredAny,
    etags: crate::conditional::EtagsConfig,
    #[cfg(feature = "ws")]
    websockets: crate::ws::WsConfig,
    #[cfg(not(feature = "ws"))]
    websockets: serde::de::IgnoredAny,
    #[cfg(feature = "uploads")]
    uploads: crate::upload::UploadConfig,
    #[cfg(not(feature = "uploads"))]
    uploads: serde::de::IgnoredAny,
    /// `[http.deprecation]`, checked by the deprecation extension.
    deprecation: serde::de::IgnoredAny,
    // The listener's limits: read and checked by `ConnectionLimits::load`.
    max_connections: serde::de::IgnoredAny,
    max_connections_per_client: serde::de::IgnoredAny,
    header_read_timeout_secs: serde::de::IgnoredAny,
    idle_timeout_secs: serde::de::IgnoredAny,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 1024 * 1024,
            request_timeout_secs: 30,
            headers: HeadersConfig::default(),
            cors: CorsConfig::default(),
            rate_limit: RateLimitConfig::default(),
            load_shedding: Default::default(),
            idempotency: Default::default(),
            etags: Default::default(),
            websockets: Default::default(),
            uploads: Default::default(),
            deprecation: Default::default(),
            max_connections: Default::default(),
            max_connections_per_client: Default::default(),
            header_read_timeout_secs: Default::default(),
            idle_timeout_secs: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct HeadersConfig {
    enabled: bool,
    hsts: Option<bool>,
    hsts_max_age_secs: u64,
    content_security_policy: String,
    frame_options: String,
    referrer_policy: String,
    cross_origin_resource_policy: String,
}

impl Default for HeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hsts: None,
            hsts_max_age_secs: 31_536_000,
            content_security_policy: DEFAULT_CSP.into(),
            frame_options: "DENY".into(),
            referrer_policy: "no-referrer".into(),
            cross_origin_resource_policy: "same-origin".into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CorsConfig {
    allowed_origins: Vec<String>,
    allowed_methods: Vec<String>,
    allowed_headers: Vec<String>,
    exposed_headers: Vec<String>,
    allow_credentials: bool,
    max_age_secs: u64,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]
                .map(String::from)
                .to_vec(),
            allowed_headers: ["authorization", "content-type"].map(String::from).to_vec(),
            exposed_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: 600,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RateLimitConfig {
    requests_per_minute: u32,
    // Read and checked by `phurax_core::net::trusted_proxies`.
    trusted_proxies: serde::de::IgnoredAny,
    /// The header the trusted proxies write the client into; only that one
    /// is read. Unset: both, and the peer counts if they disagree.
    forwarded_header: Option<ForwardedHeader>,
    // Applied after authentication by phurax's rate-limit extension.
    per_principal: u64,
    per_tenant: u64,
    store: Option<String>,
    ipv6_prefix: Option<u8>,
}

/// `http.rate_limit.forwarded_header`: which header the trusted proxies
/// name the client in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
enum ForwardedHeader {
    #[serde(rename = "x-forwarded-for")]
    XForwardedFor,
    #[serde(rename = "forwarded")]
    Forwarded,
}

/// Wraps the router with the hardening layers configured under `[http]`.
/// Call it on the complete router (outermost layers).
pub fn harden(router: Router, config: &Config) -> Result<Router> {
    #[cfg(feature = "uploads")]
    let upload_routes = crate::routes()
        .into_iter()
        .filter(|r| r.inputs.contains(&"Uploads"))
        .map(|r| (r.method.to_string(), r.path.to_string()))
        .collect();
    #[cfg(not(feature = "uploads"))]
    let upload_routes = UploadRoutes::new();
    harden_with(router, config, upload_routes)
}

/// The endpoints that take `Uploads`: `(method, route template)`.
type UploadRoutes = std::collections::HashSet<(String, String)>;

fn harden_with(mut router: Router, config: &Config, upload_routes: UploadRoutes) -> Result<Router> {
    #[cfg(not(feature = "uploads"))]
    let _ = upload_routes;
    let http: HttpConfig = config.get_section("http")?;
    crate::ConnectionLimits::load(config)?;
    let profile = config.profile();

    // Innermost first: ETags, timeout, load shedding, body limit, headers,
    // CORS, rate limit.
    if http.etags.enabled {
        let max = http.etags.max_body_bytes;
        router = router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| crate::conditional::conditional_get(max, req, next),
        ));
    }
    if http.request_timeout_secs > 0 {
        let limit = Duration::from_secs(http.request_timeout_secs);
        router = router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| timeout(limit, req, next),
        ));
    }
    // Outside the timeout (time spent waiting for a slot is not the
    // handler's), inside the rate limit (refused clients take no slot) and
    // the headers (a shed 503 carries them). Authentication runs inside it.
    if let Some(shedder) = crate::shedding::Shedder::from_config(&http.load_shedding)? {
        let shedder = Arc::new(shedder);
        router = router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| {
                let shedder = shedder.clone();
                async move { shedder.handle(req, next).await }
            },
        ));
    }
    let max = http.max_body_bytes;
    #[cfg(feature = "uploads")]
    let uploads = {
        http.uploads.check()?;
        (
            crate::upload::UploadLimits(Arc::new(http.uploads.clone())),
            Arc::new(upload_routes),
        )
    };
    router = router
        .layer(DefaultBodyLimit::max(max))
        .layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| {
                #[cfg(feature = "uploads")]
                let (req, max) = with_uploads(&uploads.0, &uploads.1, max, req);
                body_limit(max, req, next)
            },
        ));
    let api_key_header: String = config.get_or("auth.api_keys.header", "x-api-key".into())?;
    let api_key_header = HeaderName::from_bytes(api_key_header.to_ascii_lowercase().as_bytes())
        .map_err(|_| {
            Error::config(format!(
                "auth.api_keys.header: `{api_key_header}` is not a header name, e.g. \"x-api-key\""
            ))
        })?;
    // Not a header an ingress can set for the application: it depends on
    // the request. So it stays when `[http.headers] enabled = false`.
    {
        let api_key_header = api_key_header.clone();
        router = router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| {
                let api_key_header = api_key_header.clone();
                async move { no_store_with_credentials(&api_key_header, req, next).await }
            },
        ));
    }
    if http.headers.enabled {
        let headers = security_headers(&http.headers, profile)?;
        let headers = Arc::new(headers);
        router = router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| {
                let headers = headers.clone();
                async move { apply_headers(&headers, req, next).await }
            },
        ));
    }
    #[cfg(feature = "ws")]
    {
        for o in &http.websockets.allowed_origins {
            if !valid_origin(o) {
                return Err(Error::config(format!(
                    "http.websockets.allowed_origins: `{o}` is not an origin (scheme://host[:port], no path, no wildcard)"
                )));
            }
        }
        http.websockets.validate()?;
        let ipv6_prefix = http
            .rate_limit
            .ipv6_prefix
            .unwrap_or(IPV6_PREFIX)
            .clamp(1, 128);
        let policy = crate::ws::WsPolicy::from_config(&http.websockets, ipv6_prefix);
        router = router.layer(phurax_http::Extension(policy));
    }
    if let Some(cors) = cors_layer(&http.cors, profile)? {
        router = router.layer(cors);
        // The Dev UI (configuration, captured mails) is for the developer's
        // own browser tab only: no other site may read it through CORS,
        // whatever `allowed_origins` says.
        router = router.layer(phurax_http::middleware::from_fn(no_cors_for_dev_ui));
    }
    let trusted: Arc<[phurax_core::IpNet]> = phurax_core::net::trusted_proxies(config)?.into();
    let forwarded_header = http.rate_limit.forwarded_header;
    if profile == Profile::Prod && !trusted.is_empty() && forwarded_header.is_none() {
        tracing::warn!(
            "http.rate_limit.trusted_proxies is set without http.rate_limit.forwarded_header: \
             a client whose X-Forwarded-For and Forwarded disagree is counted as the proxy; \
             set forwarded_header to the header your proxies write (\"x-forwarded-for\" or \"forwarded\")"
        );
    }
    if http.rate_limit.requests_per_minute > 0 {
        let ipv6_prefix = http.rate_limit.ipv6_prefix.unwrap_or(IPV6_PREFIX);
        if !(1..=128).contains(&ipv6_prefix) {
            return Err(Error::config(format!(
                "http.rate_limit.ipv6_prefix: `{ipv6_prefix}` is not a prefix length (use 1 to 128; default 64)"
            )));
        }
        let limiter = Arc::new(RateLimiter {
            limit: http.rate_limit.requests_per_minute,
            trusted: trusted.clone(),
            forwarded_header,
            ipv6_prefix,
            windows: Mutex::new(Windows::new()),
            conflicts: Mutex::new(Windows::new()),
        });
        router = router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| {
                let limiter = limiter.clone();
                async move { limiter.check(req, next).await }
            },
        ));
    }
    // Outermost: every later layer and endpoint sees the client address,
    // audit events carry it, and refusals nobody reported are reported here.
    let refusals = Arc::new(Refusals::new(
        http.rate_limit
            .ipv6_prefix
            .unwrap_or(IPV6_PREFIX)
            .clamp(1, 128),
    ));
    router = router.layer(phurax_http::middleware::from_fn(
        move |mut req: Request, next: Next| {
            let addr = client_addr(&req, &trusted, forwarded_header);
            let ip = addr.map(|a| a.ip);
            let conflict = addr.and_then(|a| a.conflict);
            if let Some(ip) = ip {
                req.extensions_mut().insert(ClientIp(ip));
            }
            if let Some(conflict) = conflict {
                req.extensions_mut().insert(conflict);
            }
            // Behind a TLS-terminating proxy: the scheme the client used,
            // believed only from a trusted proxy (WebSocket origin check).
            if forwarded_https(&req, &trusted) {
                req.extensions_mut().insert(crate::server::SecureTransport);
            }
            let refusals = refusals.clone();
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            async move {
                let scope = phurax_core::audit::Scope::with_conflict(ip, conflict);
                let (res, audited) =
                    phurax_core::audit::run_scope(scope.clone(), next.run(req)).await;
                if !audited {
                    // Inside the scope: the report carries a forwarding
                    // conflict's candidates too.
                    scope.sync(|| {
                        refusals.report(ip, &method, &path, refused_status(&res), Instant::now());
                    });
                }
                // A streamed body (SSE, gRPC streams, any body hyper polls
                // after the handler returned) is polled inside the scope:
                // audit events it raises still name the client.
                in_scope_body(res, scope)
            }
        },
    ));
    Ok(router)
}

/// The status a response refuses with, for the refusal report: a gRPC
/// answer is HTTP 200 with its code in `grpc-status`, so a missing or
/// insufficient credential counts as the 401 or 403 it stands for.
fn refused_status(res: &Response) -> StatusCode {
    #[cfg(feature = "grpc")]
    if let Some(status) = crate::grpc::refusal(res) {
        return status;
    }
    res.status()
}

/// The response with its body polled inside the request's audit scope.
fn in_scope_body(res: Response, scope: phurax_core::audit::Scope) -> Response {
    use http_body::Body as _;
    if res.body().is_end_stream() {
        return res;
    }
    res.map(|inner| phurax_http::body::Body::new(ScopedBody { inner, scope }))
}

/// A response body whose every poll runs inside a request's audit scope.
struct ScopedBody {
    inner: phurax_http::body::Body,
    scope: phurax_core::audit::Scope,
}

impl http_body::Body for ScopedBody {
    type Data = phurax_http::body::Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>>
    {
        let this = self.get_mut();
        this.scope
            .sync(|| std::pin::Pin::new(&mut this.inner).poll_frame(cx))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// How long one client's repeated refusals (same status) are reported once.
const REFUSAL_WINDOW: Duration = Duration::from_secs(60);
/// Clients tracked at most; past it, refusals of new clients share one
/// overflow entry: one event a minute for all of them, the next one counting
/// what was left out (a flood from many addresses must not flood the audit
/// log, nor hide the refusals of clients that come after it).
const REFUSAL_CLIENTS: usize = 10_000;

/// 401, 403 and 429 responses (gRPC refusals included, see
/// [`refused_status`]) no layer or endpoint reported: one
/// `phurax::audit` event (`action = "http.refused"`) per client and status a
/// minute; the next one says how many were left out. A client is an IPv4
/// address or an IPv6 network (`http.rate_limit.ipv6_prefix`, default `/64`),
/// as for the rate limiter, so one network cannot fill the table address by
/// address.
struct Refusals {
    ipv6_prefix: u8,
    seen: Mutex<RefusalTable>,
}

#[derive(Default)]
struct RefusalTable {
    clients: HashMap<RefusalKey, (Instant, u64)>,
    /// The clients by the start of their window, oldest first: a full table
    /// drops the expired entries from the front, so admitting a client never
    /// walks the whole table.
    by_since: BTreeSet<(Instant, RefusalKey)>,
    /// Entries looked at to make room (tests: purging stays amortized).
    #[cfg(test)]
    examined: usize,
    /// Refusals of clients the full table could not take: when the last
    /// of them was reported and how many were left out since.
    overflow: Option<(Instant, u64)>,
}

/// A client (when known) and the status it was refused with.
type RefusalKey = (Option<IpAddr>, u16);

/// A refusal to report now.
#[derive(Debug, PartialEq, Eq)]
struct Admitted {
    /// Refusals left out since the last report of the same entry.
    left_out: u64,
    /// The table was full: the count covers all clients it could not take.
    overflow: bool,
}

impl Refusals {
    fn new(ipv6_prefix: u8) -> Self {
        Self {
            ipv6_prefix,
            seen: Mutex::new(RefusalTable::default()),
        }
    }

    /// Whether to report this refusal now, and how many were left out since
    /// the last report. Every refusal not reported is counted in the next
    /// report of its entry (the client's, or the overflow's).
    fn admit(&self, ip: Option<IpAddr>, status: u16, now: Instant) -> Option<Admitted> {
        let key = (ip.map(|ip| rate_key(ip, self.ipv6_prefix)), status);
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let table = &mut *seen;
        let due = |entry: &mut (Instant, u64)| {
            if now.duration_since(entry.0) < REFUSAL_WINDOW {
                entry.1 += 1;
                return None;
            }
            let left_out = entry.1;
            *entry = (now, 0);
            Some(left_out)
        };
        if let Some(entry) = table.clients.get_mut(&key) {
            let since = entry.0;
            let left_out = due(entry)?;
            table.by_since.remove(&(since, key));
            table.by_since.insert((now, key));
            return Some(Admitted {
                left_out,
                overflow: false,
            });
        }
        if table.clients.len() >= REFUSAL_CLIENTS {
            // Drop the expired entries, oldest first: each entry is dropped
            // once, so this costs O(log n) per admission on average.
            while let Some(&(since, old)) = table.by_since.first() {
                #[cfg(test)]
                {
                    table.examined += 1;
                }
                if now.duration_since(since) < REFUSAL_WINDOW {
                    break;
                }
                table.by_since.pop_first();
                table.clients.remove(&old);
            }
            if table.clients.len() >= REFUSAL_CLIENTS {
                let left_out = match &mut table.overflow {
                    Some(entry) => due(entry)?,
                    None => {
                        table.overflow = Some((now, 0));
                        0
                    }
                };
                return Some(Admitted {
                    left_out,
                    overflow: true,
                });
            }
        }
        table.clients.insert(key, (now, 0));
        table.by_since.insert((now, key));
        Some(Admitted {
            left_out: 0,
            overflow: false,
        })
    }

    fn report(
        &self,
        ip: Option<IpAddr>,
        method: &Method,
        path: &str,
        status: StatusCode,
        now: Instant,
    ) {
        let reason = match status {
            StatusCode::UNAUTHORIZED => "not authenticated",
            StatusCode::FORBIDDEN => "access denied",
            StatusCode::TOO_MANY_REQUESTS => "rate limit exceeded",
            _ => return,
        };
        let Some(Admitted { left_out, overflow }) = self.admit(ip, status.as_u16(), now) else {
            return;
        };
        let client_ip = ip.map(|ip| ip.to_string());
        tracing::warn!(
            target: "phurax::audit",
            action = "http.refused",
            client_ip = client_ip.as_deref(),
            method = %method,
            path,
            status = status.as_u16(),
            outcome = "failure",
            left_out,
            overflow,
            "request refused: {reason}"
        );
    }
}

async fn timeout(limit: Duration, req: Request, next: Next) -> Response {
    let uri = req.uri().path_and_query().cloned();
    let mut answer = next.run(req);
    // Many answers are ready at once and need no timer.
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(answer.as_mut().poll(cx))).await;
    if let std::task::Poll::Ready(res) = first {
        return res;
    }
    match tokio::time::timeout(limit, answer).await {
        Ok(res) => res,
        Err(_) => {
            // Without the query, which may hold secrets.
            let path = uri.as_ref().map_or("/", |uri| uri.path());
            tracing::warn!(%path, ?limit, "request timed out");
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("the request took too long".into()),
            )
            .into_response()
        }
    }
}

/// `http.max_body_bytes` (or the upload limit for multipart requests), for
/// code that reads a body itself (gRPC request streams, `#[idempotent]`) and
/// so past the extractors that enforce the limit.
#[derive(Clone, Copy, Debug)]
pub struct MaxBodyBytes(pub usize);

impl MaxBodyBytes {
    /// How many body bytes a handler that reads the body itself may read:
    /// `http.max_body_bytes` (set on every request by the hardening layer),
    /// and never more than the handler's own `cap`. Without the layer, `cap`.
    pub fn limit(extensions: &phurax_http::http::Extensions, cap: usize) -> usize {
        extensions.get::<Self>().map_or(cap, |m| m.0.min(cap))
    }
}

/// `[http.uploads]` on every request, for the `Uploads` extractor wherever
/// it is used (also as `Result<Uploads, _>`, under a type alias or on a
/// hand-written route); and the body limit, `max`.
///
/// Uploads (`multipart/form-data`) may be as large as
/// `http.uploads.max_request_bytes`; the extractor limits them as they are
/// read. Only on endpoints the macros saw take `Uploads`: anywhere else a
/// multipart body keeps `http.max_body_bytes` like any other (the extractor
/// holds it too, also for a body without Content-Length), so code that
/// buffers a body (`#[idempotent]`, gRPC, GraphQL) never reads more because
/// a client claimed to upload.
#[cfg(feature = "uploads")]
fn with_uploads(
    limits: &crate::upload::UploadLimits,
    routes: &UploadRoutes,
    max: usize,
    mut req: Request,
) -> (Request, usize) {
    let max = if crate::upload::is_multipart(&req) && takes_uploads(routes, &req) {
        usize::try_from(limits.0.max_request_bytes).unwrap_or(usize::MAX)
    } else {
        max
    };
    req.extensions_mut().insert(limits.clone());
    (req, max)
}

/// Whether the request was routed to an endpoint that takes `Uploads`.
#[cfg(feature = "uploads")]
fn takes_uploads(routes: &UploadRoutes, req: &Request) -> bool {
    let Some(path) = req.extensions().get::<phurax_http::extract::MatchedPath>() else {
        return false;
    };
    routes.contains(&(req.method().as_str().to_string(), path.as_str().to_string()))
}

async fn body_limit(max: usize, mut req: Request, next: Next) -> Response {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|len| len > max as u64) {
        return Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            Some(format!("the request body is larger than {max} bytes")),
        )
        .into_response();
    }
    req.extensions_mut().insert(MaxBodyBytes(max));
    next.run(req).await
}

struct SecurityHeaders {
    fixed: Vec<(HeaderName, HeaderValue)>,
    csp: HeaderValue,
}

/// Whether the request carries credentials, so that its response may hold
/// personal data: `Authorization`, cookies (sessions), the API key header,
/// or a verified client certificate.
fn carries_credentials(req: &Request, api_key_header: &HeaderName) -> bool {
    let h = req.headers();
    #[cfg(feature = "tls")]
    if req
        .extensions()
        .get::<crate::tls::PeerCertificate>()
        .is_some()
    {
        return true;
    }
    h.contains_key(header::AUTHORIZATION)
        || h.contains_key(header::COOKIE)
        || h.contains_key(api_key_header)
}

fn header_value(name: &str, value: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(value)
        .map_err(|_| Error::config(format!("http.headers.{name}: not a valid header value")))
}

fn security_headers(cfg: &HeadersConfig, profile: Profile) -> Result<SecurityHeaders> {
    let mut fixed = vec![(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    )];
    if !cfg.frame_options.is_empty() {
        fixed.push((
            header::X_FRAME_OPTIONS,
            header_value("frame_options", &cfg.frame_options)?,
        ));
    }
    if !cfg.referrer_policy.is_empty() {
        fixed.push((
            header::REFERRER_POLICY,
            header_value("referrer_policy", &cfg.referrer_policy)?,
        ));
    }
    if !cfg.cross_origin_resource_policy.is_empty() {
        fixed.push((
            HeaderName::from_static("cross-origin-resource-policy"),
            header_value(
                "cross_origin_resource_policy",
                &cfg.cross_origin_resource_policy,
            )?,
        ));
    }
    fixed.push((
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    ));
    if cfg.hsts.unwrap_or(profile == Profile::Prod) {
        fixed.push((
            header::STRICT_TRANSPORT_SECURITY,
            header_value(
                "hsts_max_age_secs",
                &format!("max-age={}; includeSubDomains", cfg.hsts_max_age_secs),
            )?,
        ));
    }
    Ok(SecurityHeaders {
        fixed,
        csp: header_value("content_security_policy", &cfg.content_security_policy)?,
    })
}

async fn apply_headers(headers: &SecurityHeaders, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    // Room for all of them and a few of the outer layers at once.
    h.reserve(headers.fixed.len() + 4);
    for (name, value) in &headers.fixed {
        h.entry(name).or_insert_with(|| value.clone());
    }
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        let html = h
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/html"));
        let csp = if html && headers.csp == DEFAULT_CSP {
            HeaderValue::from_static(HTML_CSP)
        } else {
            headers.csp.clone()
        };
        h.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    res
}

/// Responses to requests with credentials (any kind, not only
/// `Authorization`) carry personal data: keep them out of shared and
/// browser caches unless the handler decided otherwise.
async fn no_store_with_credentials(
    api_key_header: &HeaderName,
    req: Request,
    next: Next,
) -> Response {
    let authenticated = carries_credentials(&req, api_key_header);
    let mut res = next.run(req).await;
    if authenticated && !res.headers().contains_key(header::CACHE_CONTROL) {
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// Removes CORS headers from Dev UI responses (and so fails preflights).
async fn no_cors_for_dev_ui(req: Request, next: Next) -> Response {
    let dev_ui = {
        let path = req.uri().path();
        path == "/q/dev" || path.starts_with("/q/dev/") || path.starts_with("/q/dev.")
    };
    let mut res = next.run(req).await;
    if dev_ui {
        let names: Vec<HeaderName> = res
            .headers()
            .keys()
            .filter(|n| n.as_str().starts_with("access-control-"))
            .cloned()
            .collect();
        for name in names {
            res.headers_mut().remove(name);
        }
    }
    res
}

/// `scheme://host[:port]`, nothing else (browsers send exactly that).
fn valid_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    matches!(scheme, "http" | "https")
        && !rest.is_empty()
        && !rest.contains(['/', '?', '#', '*', ' '])
}

fn cors_layer(cfg: &CorsConfig, profile: Profile) -> Result<Option<Cors>> {
    if cfg.allowed_origins.is_empty() {
        return Ok(None);
    }
    let any = cfg.allowed_origins.iter().any(|o| o == "*");
    if any && cfg.allow_credentials {
        return Err(Error::config(
            "http.cors: allowed_origins = [\"*\"] together with allow_credentials = true would let \
             every website act with the user's credentials; list the origins instead",
        ));
    }
    let origins = if any {
        if cfg.allowed_origins.len() > 1 {
            return Err(Error::config(
                "http.cors.allowed_origins: \"*\" cannot be combined with other origins",
            ));
        }
        if profile == Profile::Prod {
            tracing::warn!("http.cors.allowed_origins = [\"*\"]: every website may read responses");
        }
        None
    } else {
        let mut list = Vec::new();
        for o in &cfg.allowed_origins {
            if !valid_origin(o) {
                return Err(Error::config(format!(
                    "http.cors.allowed_origins: `{o}` is not an origin (scheme://host[:port], no path, no wildcard)"
                )));
            }
            list.push(header_value("cors.allowed_origins", o)?);
        }
        Some(list)
    };
    let methods = cfg
        .allowed_methods
        .iter()
        .map(|m| {
            Method::from_bytes(m.to_ascii_uppercase().as_bytes())
                .map_err(|_| Error::config(format!("http.cors.allowed_methods: `{m}`")))
        })
        .collect::<Result<Vec<_>>>()?;
    let names = |key: &str, list: &[String]| {
        list.iter()
            .map(|h| {
                HeaderName::from_bytes(h.to_ascii_lowercase().as_bytes())
                    .map_err(|_| Error::config(format!("http.cors.{key}: `{h}`")))
            })
            .collect::<Result<Vec<_>>>()
    };
    Ok(Some(Cors::new(Rules {
        origins,
        credentials: cfg.allow_credentials,
        methods,
        headers: names("allowed_headers", &cfg.allowed_headers)?,
        exposed: names("exposed_headers", &cfg.exposed_headers)?,
        max_age_secs: cfg.max_age_secs,
    })))
}

/// The client's address, as a request extension: the peer, or behind a
/// trusted proxy (`http.rate_limit.trusted_proxies`) the last entry of
/// `X-Forwarded-For`, or the `for` of the last RFC 7239 `Forwarded`
/// element, that is not itself a trusted proxy. With
/// `http.rate_limit.forwarded_header` only the header named there is read.
/// Over HTTP/3 it is always the peer: Phurax ends QUIC itself, so no proxy
/// in front of it wrote those headers.
/// Without it, a proxy that sends both must name the same client in both; if
/// they disagree (the proxy wrote one and passed the client's other one on)
/// the address is the peer's, and the request also carries a
/// [`ForwardedConflict`] extension naming both candidates (see
/// `client_addr` for why).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Request extension (and audit scope field) set when the forwarding
/// headers named different clients; see [`ClientIp`].
pub use phurax_core::audit::ForwardedConflict;

/// The client address of a request and, when the forwarding headers
/// disagreed, both candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClientAddr {
    ip: IpAddr,
    conflict: Option<ForwardedConflict>,
}

/// The client address in canonical form (an IPv4-mapped IPv6 address as
/// IPv4), so one client has one address whatever socket it came through.
#[cfg(test)]
fn client_ip(
    req: &Request,
    trusted: &[phurax_core::IpNet],
    header: Option<ForwardedHeader>,
) -> Option<IpAddr> {
    client_addr(req, trusted, header).map(|a| a.ip)
}

/// [`ClientIp`], and the candidates when the forwarding headers disagree.
///
/// A disagreement (only with `forwarded_header` unset) means one of the two
/// headers was written by the client and passed on by the proxy, and
/// nothing in the request says which one the proxy wrote: each walk already
/// stops at the first entry not from a trusted proxy, so both candidates
/// look equally "appended by the proxy". Believing either would let the
/// client pick its address, so the address stays the peer's (the proxy).
/// The disagreement is not allowed to erase attribution though: both
/// candidates go into the audit scope (`forwarded_conflict = true`,
/// `forwarded_candidates`) of every audit and refusal record of the request,
/// and the built-in rate limiter and WebSocket per-client slots count such
/// requests apart from the proxy's own address, so a client that sends a
/// conflicting header neither hides nor shares a bucket with honest
/// requests from the proxy. Setting `http.rate_limit.forwarded_header` ends
/// the ambiguity.
fn client_addr(
    req: &Request,
    trusted: &[phurax_core::IpNet],
    header: Option<ForwardedHeader>,
) -> Option<ClientAddr> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical())?;
    let is_trusted = |ip: &IpAddr| phurax_core::net::is_trusted_proxy(trusted, *ip);
    // HTTP/3: Phurax ends QUIC itself, so a hop in front of the UDP port
    // only forwards packets and never writes these headers; whatever they
    // say the client wrote.
    let only = |ip| Some(ClientAddr { ip, conflict: None });
    if !is_trusted(&peer) || req.version() == phurax_http::http::Version::HTTP_3 {
        return only(peer);
    }
    // Split the raw bytes, not the header as text: a byte that is not text
    // in an entry the client wrote (left of the ones the proxies appended)
    // must not hide the entries after it, or every such request would count
    // as the proxy itself.
    let split = |name: &'static str| {
        req.headers()
            .get_all(name)
            .iter()
            .flat_map(|value| value.as_bytes().split(|b| *b == b','))
            .collect::<Vec<_>>()
    };
    // From the right: each entry was added by the hop after it, so the
    // entries are believable only while that hop is a trusted proxy. An
    // entry that does not parse stops the walk at the last trusted hop;
    // skipping it would make an earlier, client-written entry the address.
    let walk = |entries: Vec<Option<IpAddr>>| {
        let mut last_trusted = peer;
        for entry in entries.into_iter().rev() {
            let Some(ip) = entry else {
                return last_trusted;
            };
            if !is_trusted(&ip) {
                return ip;
            }
            last_trusted = ip;
        }
        peer
    };
    let xff = if header == Some(ForwardedHeader::Forwarded) {
        Vec::new()
    } else {
        split("x-forwarded-for")
    };
    let xff = (!xff.is_empty()).then(|| {
        walk(
            xff.into_iter()
                .map(|e| std::str::from_utf8(e).ok().and_then(forwarded_ip))
                .collect(),
        )
    });
    // `Forwarded` counts once an element names a client (`for`); one that
    // names none (only `proto`, say), or a client that is not an address
    // (`unknown`, `_hidden`), ends the walk like an entry that does not
    // parse.
    let elements = if header == Some(ForwardedHeader::XForwardedFor) {
        Vec::new()
    } else {
        split("forwarded")
    };
    let elements = elements
        .into_iter()
        .map(|e| match std::str::from_utf8(e) {
            Ok(e) => e.split(';').find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("for")
                    .then(|| forwarded_ip(v.trim().trim_matches('"')))
            }),
            Err(_) => Some(None),
        })
        .collect::<Vec<_>>();
    let forwarded = elements
        .iter()
        .any(Option::is_some)
        .then(|| walk(elements.into_iter().map(Option::flatten).collect()));
    match (xff, forwarded) {
        (Some(a), Some(b)) if a != b => Some(ClientAddr {
            ip: peer,
            conflict: Some(ForwardedConflict {
                x_forwarded_for: a,
                forwarded: b,
            }),
        }),
        (Some(ip), _) | (None, Some(ip)) => only(ip),
        (None, None) => only(peer),
    }
}

/// `true` if the peer is a trusted proxy and says the client reached it
/// over https: the last (the peer's own) entry of `X-Forwarded-Proto` or
/// the `proto` of the last `Forwarded` element.
fn forwarded_https(req: &Request, trusted: &[phurax_core::IpNet]) -> bool {
    let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical())
    else {
        return false;
    };
    // HTTP/3 is always TLS, and its headers come from the client ([`client_ip`]).
    if !phurax_core::net::is_trusted_proxy(trusted, peer)
        || req.version() == phurax_http::http::Version::HTTP_3
    {
        return false;
    }
    // The last element of the raw bytes: one that is not text in a part the
    // client wrote does not hide the element the proxy added after it.
    let last = |name: &str, sep: u8| {
        req.headers()
            .get_all(name)
            .iter()
            .flat_map(|v| v.as_bytes().split(move |b| *b == sep))
            .map(<[u8]>::trim_ascii)
            .rfind(|e| !e.is_empty())
            .and_then(|e| std::str::from_utf8(e).ok())
            .map(str::to_string)
    };
    let https = |v: &str| {
        matches!(
            v.trim_matches('"').to_ascii_lowercase().as_str(),
            "https" | "wss"
        )
    };
    if last("x-forwarded-proto", b',').is_some_and(|p| https(&p)) {
        return true;
    }
    last("forwarded", b',').is_some_and(|element| {
        element.split(';').any(|pair| {
            pair.split_once('=')
                .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("proto") && https(v.trim()))
        })
    })
}

/// One `X-Forwarded-For` entry: `ip`, `ip:port`, `[v6]` or `[v6]:port`,
/// canonical (port stripped, IPv4-mapped IPv6 as IPv4).
fn forwarded_ip(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    let ip = if let Ok(ip) = entry.parse::<IpAddr>() {
        ip
    } else if let Ok(addr) = entry.parse::<SocketAddr>() {
        addr.ip()
    } else {
        entry
            .strip_prefix('[')
            .and_then(|e| e.strip_suffix(']'))
            .and_then(|e| e.parse::<std::net::Ipv6Addr>().ok())
            .map(IpAddr::V6)?
    };
    Some(ip.to_canonical())
}

/// Default network size of an IPv6 client (`http.rate_limit.ipv6_prefix`).
const IPV6_PREFIX: u8 = 64;

/// The per-IP limiter's key: IPv4 as is, IPv6 as its `/prefix` network, so
/// a client cannot get a fresh budget from each address of its network.
pub(crate) fn rate_key(ip: IpAddr, ipv6_prefix: u8) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let bits = u32::from(ipv6_prefix.min(128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Clients the per-IP limiter tracks at most. Past it, a window of the
/// clients with the fewest requests is dropped (the oldest of them; it
/// starts afresh on its next request): the map never grows past it, a flood
/// from many addresses never locks out clients the limiter does not know
/// yet, and a client over its limit is not reset by a stream of one-request
/// addresses (only by as many heavier windows, each within its own limit).
const RATE_CLIENTS: usize = 100_000;

/// How long a client's budget lasts.
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Hit tiers of the per-IP limiter: a window with `n` requests is in tier
/// `log2(n)`.
const RATE_TIERS: usize = 32;

/// Windows of the per-IP limiter. `order` holds their starts in the order
/// they began (oldest first), to drop ended ones; `tiers[t]` the windows
/// that reached `2^t` requests, in the order they did, to choose which to
/// drop when the table is full: the oldest of the lowest tier. Entries whose
/// window was replaced since (or moved to a higher tier) are skipped when
/// they come up, and swept out once the queues hold more than twice the
/// table.
struct Windows {
    map: HashMap<IpAddr, (Instant, u32)>,
    order: VecDeque<(IpAddr, Instant)>,
    tiers: [VecDeque<(IpAddr, Instant)>; RATE_TIERS],
}

fn tier(hits: u32) -> usize {
    hits.max(1).ilog2() as usize
}

impl Windows {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            tiers: std::array::from_fn(|_| VecDeque::new()),
        }
    }

    /// Whether `(key, start)` is the current window of `key` in tier `t`.
    fn current(&self, key: &IpAddr, start: Instant, t: usize) -> bool {
        self.map
            .get(key)
            .is_some_and(|(s, n)| *s == start && tier(*n) == t)
    }

    /// Drops the oldest window (`order`'s front) if it is still current.
    fn pop_oldest(&mut self) -> Option<Instant> {
        let (key, start) = self.order.pop_front()?;
        if self.map.get(&key).is_some_and(|(s, _)| *s == start) {
            self.map.remove(&key);
        }
        Some(start)
    }

    /// Drops the oldest window of the lowest tier: `false` when there is
    /// none. Each stale entry is popped once, so amortised O(1).
    fn evict_lightest(&mut self) -> bool {
        for t in 0..RATE_TIERS {
            while let Some(&(key, start)) = self.tiers[t].front() {
                self.tiers[t].pop_front();
                if self.current(&key, start, t) {
                    self.map.remove(&key);
                    return true;
                }
            }
        }
        false
    }

    /// Removes the entries of replaced windows from the queues once they
    /// outnumber the table: O(n) after at least n pushes.
    fn sweep(&mut self, max: usize) {
        let queued = self.order.len() + self.tiers.iter().map(VecDeque::len).sum::<usize>();
        if queued <= 4 * max.max(self.map.len()) + 64 {
            return;
        }
        let map = &self.map;
        self.order
            .retain(|(key, start)| map.get(key).is_some_and(|(s, _)| s == start));
        for (t, queue) in self.tiers.iter_mut().enumerate() {
            queue.retain(|(key, start)| {
                map.get(key)
                    .is_some_and(|(s, n)| s == start && tier(*n) == t)
            });
        }
    }

    /// Counts a request of `key` at `now`: `Some(secs)` to wait when over
    /// `limit`. Amortised O(1): every window is queued once in `order` and
    /// at most once per tier, and dropped once.
    fn hit(&mut self, key: IpAddr, limit: u32, max: usize, now: Instant) -> Option<u64> {
        // Ended windows go first, oldest first.
        while self
            .order
            .front()
            .is_some_and(|(_, start)| now.saturating_duration_since(*start) >= RATE_WINDOW)
        {
            self.pop_oldest();
        }
        if !self.map.contains_key(&key) {
            // Full: make room by dropping the lightest windows, never by
            // refusing the new client.
            while self.map.len() >= max.max(1) {
                if !self.evict_lightest() && self.pop_oldest().is_none() {
                    break;
                }
            }
            self.map.insert(key, (now, 0));
            self.order.push_back((key, now));
        }
        let entry = self.map.get_mut(&key)?;
        if now.saturating_duration_since(entry.0) >= RATE_WINDOW {
            *entry = (now, 0);
            self.order.push_back((key, now));
        }
        entry.1 = entry.1.saturating_add(1);
        let (start, hits) = *entry;
        if hits.is_power_of_two() {
            self.tiers[tier(hits)].push_back((key, start));
        }
        self.sweep(max);
        (hits > limit).then(|| {
            60u64
                .saturating_sub(now.saturating_duration_since(start).as_secs())
                .max(1)
        })
    }
}

/// Whether a path is a health probe (`/q/health` or a path below it, whole
/// segments: not `/q/healthz`).
#[doc(hidden)]
pub fn is_health_probe(path: &str) -> bool {
    path.strip_prefix("/q/health")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether the request was routed to a health probe, which rate limits never
/// count: the route it matched (not the raw path) is `/q/health` or a fixed
/// path below it. An application route with a parameter or a catch-all, or
/// the fallback, that a `/q/health/…` path happens to reach is limited like
/// any other request.
#[doc(hidden)]
pub fn is_health_route(req: &Request) -> bool {
    fixed_route(req).is_some_and(is_health_probe)
}

/// The template of the route the request matched, if it has no parameters:
/// the fixed path a request must name to reach it. `None` for the fallback
/// and for routes with a parameter or a catch-all.
pub(crate) fn fixed_route(req: &Request) -> Option<&str> {
    req.extensions()
        .get::<phurax_http::extract::MatchedPath>()
        .map(phurax_http::extract::MatchedPath::as_str)
        .filter(|t| !t.contains('{'))
}

struct RateLimiter {
    limit: u32,
    trusted: Arc<[phurax_core::IpNet]>,
    forwarded_header: Option<ForwardedHeader>,
    ipv6_prefix: u8,
    windows: Mutex<Windows>,
    /// Requests whose forwarding headers disagreed, by the proxy's address:
    /// apart from the proxy's own requests (`client_addr`). Not by the
    /// candidates: one of them is the client's choice, and a bucket per
    /// chosen address would be no limit at all.
    conflicts: Mutex<Windows>,
}

impl RateLimiter {
    /// The client address: the peer, or behind a trusted proxy the last
    /// `X-Forwarded-For` entry (or `Forwarded: for=`) that is not itself a
    /// trusted proxy ([`ClientIp`]).
    fn client(&self, req: &Request) -> Option<ClientAddr> {
        client_addr(req, &self.trusted, self.forwarded_header)
    }

    async fn check(&self, req: Request, next: Next) -> Response {
        // Health probes come from the platform and must never be throttled.
        if is_health_route(&req) {
            return next.run(req).await;
        }
        let Some(client) = self.client(&req) else {
            return next.run(req).await;
        };
        let windows = if client.conflict.is_some() {
            &self.conflicts
        } else {
            &self.windows
        };
        let retry_after = windows.lock().unwrap_or_else(|e| e.into_inner()).hit(
            rate_key(client.ip, self.ipv6_prefix),
            self.limit,
            RATE_CLIENTS,
            Instant::now(),
        );
        if let Some(secs) = retry_after {
            let mut res = Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                Some("too many requests: try again later".into()),
            )
            .into_response();
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return res;
        }
        next.run(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted(left_out: u64) -> Option<Admitted> {
        Some(Admitted {
            left_out,
            overflow: false,
        })
    }

    #[test]
    fn repeated_refusals_are_reported_once_a_minute() {
        let r = Refusals::new(64);
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        let t = Instant::now();
        assert_eq!(r.admit(Some(ip), 401, t), admitted(0));
        assert_eq!(r.admit(Some(ip), 401, t + Duration::from_secs(1)), None);
        assert_eq!(r.admit(Some(ip), 401, t + Duration::from_secs(2)), None);
        // Another status or client is reported on its own.
        assert_eq!(r.admit(Some(ip), 429, t), admitted(0));
        assert_eq!(r.admit(None, 401, t), admitted(0));
        // After the window: reported again, with the count left out.
        assert_eq!(r.admit(Some(ip), 401, t + REFUSAL_WINDOW), admitted(2));
    }

    #[test]
    fn a_flood_from_many_addresses_is_bounded() {
        let r = Refusals::new(64);
        let t = Instant::now();
        for i in 0..REFUSAL_CLIENTS as u32 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            assert!(r.admit(Some(ip), 401, t).is_some());
        }
        // A new client past the full table: reported through the overflow
        // entry once a minute, every other refusal counted, none lost.
        let late: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let overflow = |left_out| {
            Some(Admitted {
                left_out,
                overflow: true,
            })
        };
        assert_eq!(r.admit(Some(late), 401, t), overflow(0));
        assert_eq!(r.admit(Some(late), 401, t), None);
        assert_eq!(r.admit(Some(other), 403, t), None);
        assert_eq!(r.seen.lock().unwrap().clients.len(), REFUSAL_CLIENTS);
        assert_eq!(r.admit(Some(other), 403, t + Duration::from_secs(59)), None);
        // Once the window passed, old entries make room; the overflow's
        // count is reported with the next refusal it takes.
        assert_eq!(r.admit(Some(late), 401, t + REFUSAL_WINDOW), admitted(0));
        {
            let mut seen = r.seen.lock().unwrap();
            let left = seen.overflow.take().unwrap();
            assert_eq!(left.1, 3, "every refusal past the full table is counted");
        }
    }

    /// New clients past a full table do not walk the whole table each: every
    /// entry is looked at about once while making room (F-010).
    #[test]
    fn a_full_table_admits_new_clients_without_scanning_it() {
        let r = Refusals::new(64);
        let t = Instant::now();
        let ip = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        for i in 0..REFUSAL_CLIENTS as u32 {
            assert!(r.admit(Some(ip(i)), 401, t).is_some());
        }
        let n = REFUSAL_CLIENTS as u32;
        // Nothing expired yet: each new client looks at one entry.
        for i in n..2 * n {
            r.admit(Some(ip(i)), 401, t + Duration::from_secs(30));
        }
        assert!(r.seen.lock().unwrap().examined <= REFUSAL_CLIENTS);
        // A refreshed client moves to the back of the expiry order.
        assert_eq!(r.admit(Some(ip(0)), 401, t + REFUSAL_WINDOW), admitted(0));
        // The window passed: the old entries go once, oldest first, and
        // the refreshed client stays.
        for i in 2 * n..3 * n {
            r.admit(Some(ip(i)), 401, t + REFUSAL_WINDOW);
        }
        let seen = r.seen.lock().unwrap();
        assert!(
            seen.examined <= 2 * REFUSAL_CLIENTS + 2,
            "{}",
            seen.examined
        );
        assert_eq!(seen.clients.len(), REFUSAL_CLIENTS);
        assert_eq!(seen.by_since.len(), seen.clients.len());
        assert!(seen.clients.contains_key(&(Some(ip(0)), 401)));
        assert!(!seen.clients.contains_key(&(Some(ip(1)), 401)));
    }

    /// One IPv6 /64 is one client, as for the rate limiter: its addresses
    /// cannot fill the table and push other clients' refusals out.
    #[test]
    fn an_ipv6_network_is_one_client() {
        let r = Refusals::new(64);
        let t = Instant::now();
        for i in 0..(2 * REFUSAL_CLIENTS as u128) {
            let ip = IpAddr::from(std::net::Ipv6Addr::from(
                0x2001_0db8_0001_0002_0000_0000_0000_0000_u128 + i,
            ));
            let admitted = r.admit(Some(ip), 401, t);
            assert_eq!(admitted.is_some(), i == 0);
        }
        assert_eq!(r.seen.lock().unwrap().clients.len(), 1);
        // Another client is still reported on its own.
        let victim: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(r.admit(Some(victim), 401, t), admitted(0));
        // And the network's count is kept for its next report.
        let ip: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        assert_eq!(
            r.admit(Some(ip), 401, t + REFUSAL_WINDOW),
            admitted(2 * REFUSAL_CLIENTS as u64 - 1)
        );
    }

    #[test]
    fn a_shed_503_is_not_a_refusal() {
        let r = Refusals::new(64);
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        r.report(
            Some(ip),
            &Method::GET,
            "/",
            StatusCode::SERVICE_UNAVAILABLE,
            Instant::now(),
        );
        assert!(r.seen.lock().unwrap().clients.is_empty());
    }

    #[tokio::test]
    async fn cors_never_covers_the_dev_ui() {
        let config =
            Config::from_toml_str("[http.cors]\nallowed_origins = [\"*\"]\n", Profile::Dev)
                .unwrap();
        let router = harden(
            Router::new()
                .route(
                    "/q/dev/mail.json",
                    phurax_http::routing::get(|| async { "mail" }),
                )
                .route("/api/x", phurax_http::routing::get(|| async { "x" })),
            &config,
        )
        .unwrap();
        let get = |path: &'static str, method: &'static str| {
            let router = router.clone();
            async move {
                let mut b = Request::builder()
                    .method(method)
                    .uri(path)
                    .header("origin", "https://evil.test");
                if method == "OPTIONS" {
                    b = b.header("access-control-request-method", "GET");
                }
                phurax_http::Router::oneshot(
                    router,
                    b.body(phurax_http::body::Body::empty()).unwrap(),
                )
                .await
                .unwrap()
            }
        };
        let api = get("/api/x", "GET").await;
        assert_eq!(api.headers()["access-control-allow-origin"], "*");
        for method in ["GET", "OPTIONS"] {
            let dev = get("/q/dev/mail.json", method).await;
            assert!(
                dev.headers().get("access-control-allow-origin").is_none(),
                "{method}"
            );
        }
    }

    #[test]
    fn origins() {
        assert!(valid_origin("https://app.example.com"));
        assert!(valid_origin("http://localhost:3000"));
        assert!(!valid_origin("https://app.example.com/"));
        assert!(!valid_origin("https://*.example.com"));
        assert!(!valid_origin("app.example.com"));
        assert!(!valid_origin("ftp://x"));
    }

    #[test]
    fn cors_rules() {
        let mut cfg = CorsConfig::default();
        assert!(cors_layer(&cfg, Profile::Prod).unwrap().is_none());
        cfg.allowed_origins = vec!["*".into()];
        assert!(cors_layer(&cfg, Profile::Dev).unwrap().is_some());
        cfg.allow_credentials = true;
        assert!(cors_layer(&cfg, Profile::Dev).is_err());
        cfg.allowed_origins = vec!["https://a.example".into(), "*".into()];
        cfg.allow_credentials = false;
        assert!(cors_layer(&cfg, Profile::Dev).is_err());
        cfg.allowed_origins = vec!["https://a.example/path".into()];
        assert!(cors_layer(&cfg, Profile::Dev).is_err());
    }

    fn forwarded(peer: &str, xff: &[&str], trusted: &[&str]) -> Option<IpAddr> {
        let mut b = Request::builder();
        for v in xff {
            b = b.header("x-forwarded-for", *v);
        }
        let mut req = b.body(phurax_http::body::Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4711)));
        let trusted: Vec<phurax_core::IpNet> = trusted.iter().map(|t| t.parse().unwrap()).collect();
        client_ip(&req, &trusted, None)
    }

    /// Over HTTP/3 the forwarding headers are the client's own (Phurax ends
    /// QUIC itself): a peer listed as a trusted proxy does not make them the
    /// client address or the scheme.
    #[test]
    fn http3_requests_ignore_forwarding_headers() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
        let req = |version| {
            let mut req = Request::builder()
                .version(version)
                .header("x-forwarded-for", "198.51.100.66")
                .header("forwarded", "for=198.51.100.66;proto=https")
                .header("x-forwarded-proto", "https")
                .body(phurax_http::body::Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
                "10.0.0.1".parse().unwrap(),
                4711,
            )));
            req
        };
        let h3 = req(phurax_http::http::Version::HTTP_3);
        assert_eq!(client_ip(&h3, &trusted, None), ip("10.0.0.1"));
        for header in [ForwardedHeader::XForwardedFor, ForwardedHeader::Forwarded] {
            assert_eq!(client_ip(&h3, &trusted, Some(header)), ip("10.0.0.1"));
        }
        assert!(!forwarded_https(&h3, &trusted));
        // Over TCP the trusted proxy is still believed.
        let h2 = req(phurax_http::http::Version::HTTP_2);
        assert_eq!(client_ip(&h2, &trusted, None), ip("198.51.100.66"));
        assert!(forwarded_https(&h2, &trusted));
    }

    fn behind(peer: &str, headers: &[(&str, &str)]) -> Option<IpAddr> {
        let mut b = Request::builder();
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(phurax_http::body::Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4711)));
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
        client_ip(&req, &trusted, None)
    }

    /// With `forwarded_header` only the header the proxies write is read:
    /// the other one, passed on from the client, neither names the client
    /// nor makes it count as the proxy (F-011).
    #[test]
    fn the_configured_forwarding_header_names_the_client() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let with = |header, headers: &[(&str, &str)]| {
            let mut b = Request::builder();
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            let mut req = b.body(phurax_http::body::Body::empty()).unwrap();
            req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
                "10.0.0.1".parse().unwrap(),
                4711,
            )));
            let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
            client_ip(&req, &trusted, Some(header))
        };
        let both = [
            ("x-forwarded-for", "198.51.100.66"),
            ("forwarded", "for=203.0.113.5;proto=https"),
        ];
        // Unset: they disagree, so the proxy's address counts (the client
        // must not pick its address), but both candidates are kept for the
        // audit records and the rate limiter (F-005).
        assert_eq!(behind("10.0.0.1", &both), ip("10.0.0.1"));
        let mut req = Request::builder()
            .body(phurax_http::body::Body::empty())
            .unwrap();
        for (k, v) in both {
            req.headers_mut().insert(k, HeaderValue::from_static(v));
        }
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "10.0.0.1".parse().unwrap(),
            4711,
        )));
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
        assert_eq!(
            client_addr(&req, &trusted, None).and_then(|a| a.conflict),
            Some(ForwardedConflict {
                x_forwarded_for: "198.51.100.66".parse().unwrap(),
                forwarded: "203.0.113.5".parse().unwrap(),
            })
        );
        assert_eq!(with(ForwardedHeader::Forwarded, &both), ip("203.0.113.5"));
        assert_eq!(
            with(ForwardedHeader::XForwardedFor, &both),
            ip("198.51.100.66")
        );
        // The other header alone names nobody: the address is the peer's.
        assert_eq!(
            with(
                ForwardedHeader::XForwardedFor,
                &[("forwarded", "for=203.0.113.5")]
            ),
            ip("10.0.0.1")
        );
        assert_eq!(
            with(
                ForwardedHeader::Forwarded,
                &[("x-forwarded-for", "198.51.100.66")]
            ),
            ip("10.0.0.1")
        );
        // The configured header is still walked from the right.
        assert_eq!(
            with(
                ForwardedHeader::XForwardedFor,
                &[("x-forwarded-for", "198.51.100.66, 203.0.113.5")]
            ),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn forwarded_header_takes_only_the_two_headers() {
        let parse = |toml: &str| {
            Config::from_toml_str(toml, Profile::Prod)
                .unwrap()
                .get_section::<HttpConfig>("http")
                .map(|h| h.rate_limit.forwarded_header)
        };
        assert_eq!(parse("").unwrap(), None);
        assert_eq!(
            parse("[http.rate_limit]\nforwarded_header = \"forwarded\"\n").unwrap(),
            Some(ForwardedHeader::Forwarded)
        );
        assert_eq!(
            parse("[http.rate_limit]\nforwarded_header = \"x-forwarded-for\"\n").unwrap(),
            Some(ForwardedHeader::XForwardedFor)
        );
        assert!(parse("[http.rate_limit]\nforwarded_header = \"x-real-ip\"\n").is_err());
    }

    /// A trusted proxy that names the client only in RFC 7239 `Forwarded`
    /// and passes the client's `X-Forwarded-For` on: the client must not
    /// pick its own address with the header the proxy did not write. Nor
    /// the other way round; two chains that disagree name the proxy.
    #[test]
    fn forwarded_for_names_the_client() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        // Only `Forwarded`, the client's `X-Forwarded-For` passed on.
        assert_eq!(
            behind(
                "10.0.0.1",
                &[
                    ("x-forwarded-for", "198.51.100.66"),
                    ("forwarded", "for=203.0.113.5;proto=https")
                ]
            ),
            ip("10.0.0.1")
        );
        assert_eq!(
            behind("10.0.0.1", &[("forwarded", "for=203.0.113.5;proto=https")]),
            ip("203.0.113.5")
        );
        // The proxy's element is the last one; quoted IPv6 with a port.
        assert_eq!(
            behind(
                "10.0.0.1",
                &[(
                    "forwarded",
                    "for=198.51.100.66, For=\"[2001:db8::1]:4711\";proto=https"
                )]
            ),
            ip("2001:db8::1")
        );
        assert_eq!(
            behind(
                "10.0.0.1",
                &[
                    ("forwarded", "for=198.51.100.66"),
                    ("forwarded", "for=203.0.113.5")
                ]
            ),
            ip("203.0.113.5")
        );
        // A trusted hop in the chain is walked past, as in X-Forwarded-For.
        assert_eq!(
            behind(
                "10.0.0.1",
                &[("forwarded", "for=203.0.113.5, for=10.0.0.1")]
            ),
            ip("203.0.113.5")
        );
        // The proxy's element names no client (or `unknown`, or an
        // obfuscated one): the walk ends at the proxy, not at an element
        // the client wrote.
        for last in ["proto=https", "for=unknown", "for=_hidden"] {
            assert_eq!(
                behind(
                    "10.0.0.1",
                    &[("forwarded", &format!("for=198.51.100.66, {last}"))]
                ),
                ip("10.0.0.1"),
                "{last}"
            );
        }
        // A byte that is not text in an element the client wrote does not
        // hide the element the proxy appended.
        let mut req = Request::builder()
            .body(phurax_http::body::Body::empty())
            .unwrap();
        req.headers_mut().insert(
            "forwarded",
            phurax_http::http::HeaderValue::from_bytes(b"for=\xa0, for=203.0.113.5").unwrap(),
        );
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "10.0.0.1".parse().unwrap(),
            4711,
        )));
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
        assert_eq!(client_ip(&req, &trusted, None), ip("203.0.113.5"));
        // `Forwarded` without any `for` (only `proto`): X-Forwarded-For
        // names the client.
        assert_eq!(
            behind(
                "10.0.0.1",
                &[
                    ("x-forwarded-for", "203.0.113.5"),
                    ("forwarded", "proto=https")
                ]
            ),
            ip("203.0.113.5")
        );
        // Both, in agreement (a proxy that writes both).
        assert_eq!(
            behind(
                "10.0.0.1",
                &[
                    ("x-forwarded-for", "203.0.113.5"),
                    ("forwarded", "for=203.0.113.5;proto=https")
                ]
            ),
            ip("203.0.113.5")
        );
        // Only X-Forwarded-For from the proxy, the client's `Forwarded`
        // passed on: it cannot pick its address either.
        assert_eq!(
            behind(
                "10.0.0.1",
                &[
                    ("x-forwarded-for", "203.0.113.5"),
                    ("forwarded", "for=198.51.100.66")
                ]
            ),
            ip("10.0.0.1")
        );
        // Not behind a trusted proxy: ignored.
        assert_eq!(
            behind("203.0.113.9", &[("forwarded", "for=198.51.100.66")]),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn forwarded_entries_with_ports_are_not_skipped() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let proxy = ["10.0.0.1"];
        // The proxy appended the real client with a port: that one counts,
        // not the entry the client wrote itself.
        assert_eq!(
            forwarded("10.0.0.1", &["198.51.100.77, 203.0.113.5:4711"], &proxy),
            ip("203.0.113.5")
        );
        assert_eq!(
            forwarded("10.0.0.1", &["198.51.100.77, [2001:db8::1]:443"], &proxy),
            ip("2001:db8::1")
        );
        assert_eq!(
            forwarded("10.0.0.1", &["198.51.100.77, [2001:db8::2]"], &proxy),
            ip("2001:db8::2")
        );
        assert_eq!(
            forwarded("10.0.0.1", &["198.51.100.77", "203.0.113.6"], &proxy),
            ip("203.0.113.6")
        );
        // A byte that is not text in an entry the client wrote does not
        // hide the entry the proxy appended after it.
        let mut req = Request::builder()
            .body(phurax_http::body::Body::empty())
            .unwrap();
        req.headers_mut().insert(
            "x-forwarded-for",
            phurax_http::http::HeaderValue::from_bytes(b"marker\xa0, 198.51.100.77, 203.0.113.5")
                .unwrap(),
        );
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "10.0.0.1".parse().unwrap(),
            4711,
        )));
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
        assert_eq!(client_ip(&req, &trusted, None), ip("203.0.113.5"));
        // Such an entry right of the appended ones ends the walk like any
        // other that does not parse.
        let mut req = Request::builder()
            .body(phurax_http::body::Body::empty())
            .unwrap();
        req.headers_mut().insert(
            "x-forwarded-for",
            phurax_http::http::HeaderValue::from_bytes(b"203.0.113.5, \xa0").unwrap(),
        );
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "10.0.0.1".parse().unwrap(),
            4711,
        )));
        assert_eq!(client_ip(&req, &trusted, None), ip("10.0.0.1"));
        // An entry that does not parse ends the walk at the last trusted
        // hop: here the peer, a second proxy in the chain.
        assert_eq!(
            forwarded("10.0.0.1", &["198.51.100.77, unknown"], &proxy),
            ip("10.0.0.1")
        );
        assert_eq!(
            forwarded(
                "10.0.0.1",
                &["198.51.100.77, _hidden, 10.0.0.2"],
                &["10.0.0.1", "10.0.0.2"]
            ),
            ip("10.0.0.2")
        );
        // Canonical: IPv4-mapped IPv6 peers and entries are IPv4, also when
        // matched against the trusted proxies.
        assert_eq!(
            forwarded("::ffff:10.0.0.1", &["::ffff:203.0.113.9"], &proxy),
            ip("203.0.113.9")
        );
        assert_eq!(forwarded("::ffff:192.0.2.9", &[], &proxy), ip("192.0.2.9"));
        // Not behind a trusted proxy: the header is ignored.
        assert_eq!(
            forwarded("192.0.2.9", &["198.51.100.77"], &proxy),
            ip("192.0.2.9")
        );
        // Trusted proxies may be networks (an ingress controller's pods).
        let pods = ["10.244.0.0/16"];
        assert_eq!(
            forwarded("10.244.1.2", &["198.51.100.77, 10.244.3.4"], &pods),
            ip("198.51.100.77")
        );
        assert_eq!(
            forwarded("10.245.1.2", &["198.51.100.77"], &pods),
            ip("10.245.1.2")
        );
    }

    #[test]
    fn the_per_ip_table_is_bounded() {
        let mut w = Windows::new();
        let t = Instant::now();
        let ip = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        for i in 0..100 {
            assert_eq!(
                w.hit(ip(i), 10, 100, t + Duration::from_millis(u64::from(i))),
                None
            );
        }
        // Full: a new client is let in (never 429 for being new); the
        // oldest window makes room.
        let later = t + Duration::from_secs(2);
        assert_eq!(w.hit(ip(1000), 10, 100, later), None);
        assert_eq!(w.map.len(), 100);
        assert!(!w.map.contains_key(&ip(0)), "the oldest window was dropped");
        assert_eq!(w.hit(ip(5), 10, 100, later), None);
        // A flood of new addresses never locks anyone out, and the table
        // and its queue stay bounded.
        for i in 0..10_000 {
            assert_eq!(w.hit(ip(2000 + i), 10, 100, later), None);
        }
        assert_eq!(w.hit(ip(99_999), 10, 100, later), None);
        assert_eq!(w.map.len(), 100);
        let queued = w.order.len() + w.tiers.iter().map(VecDeque::len).sum::<usize>();
        assert!(queued <= 4 * 100 + 64 + 2, "{queued}");
        // Ended windows are dropped also below the cap.
        let mut w = Windows::new();
        w.hit(ip(1), 10, 100, t);
        w.hit(ip(2), 10, 100, t + Duration::from_secs(61));
        assert_eq!(w.map.len(), 1);
        assert_eq!(w.order.len(), 1);
        // The limit itself, and a fresh budget after the window.
        let mut w = Windows::new();
        for _ in 0..3 {
            assert_eq!(w.hit(ip(1), 3, 100, t), None);
        }
        assert_eq!(w.hit(ip(1), 3, 100, t), Some(60));
        assert_eq!(w.hit(ip(1), 3, 100, t + Duration::from_secs(30)), Some(30));
        assert_eq!(w.hit(ip(1), 3, 100, t + Duration::from_secs(60)), None);
    }

    /// A client over its limit is not reset by sending one request from
    /// each of more addresses than the table holds: those windows are
    /// lighter and go first.
    #[test]
    fn cycling_addresses_does_not_reset_a_limited_client() {
        let mut w = Windows::new();
        let t = Instant::now();
        let ip = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        let attacker = ip(0);
        for _ in 0..10 {
            assert_eq!(w.hit(attacker, 10, 100, t), None);
        }
        assert!(w.hit(attacker, 10, 100, t).is_some());
        for i in 1..=10_000 {
            let at = t + Duration::from_millis(u64::from(i));
            assert_eq!(w.hit(ip(i), 10, 100, at), None, "new clients get in");
        }
        let later = t + Duration::from_secs(20);
        assert!(
            w.hit(attacker, 10, 100, later).is_some(),
            "still limited after the table turned over a hundred times"
        );
        assert_eq!(w.map.len(), 100);
        let queued = w.order.len() + w.tiers.iter().map(VecDeque::len).sum::<usize>();
        assert!(queued <= 4 * 100 + 64 + 2, "{queued}");

        // Only windows at least as heavy push it out, and each of them was
        // a client within its own budget: once every other window holds
        // more requests, the oldest heavy one goes, never a new client.
        let mut w = Windows::new();
        for i in 0..100 {
            for _ in 0..16 {
                w.hit(ip(i), 10, 100, t);
            }
        }
        assert_eq!(w.hit(ip(500), 10, 100, t), None, "a new client gets in");
        assert!(
            !w.map.contains_key(&ip(0)),
            "the oldest of the heaviest went"
        );
        assert!(
            w.hit(ip(1), 10, 100, t).is_some(),
            "the others stay limited"
        );
    }

    /// gRPC sends its refusals as HTTP 200 with the code in `grpc-status`:
    /// the refusal report sees them as the 401 and 403 they are.
    #[cfg(feature = "grpc")]
    #[tokio::test]
    async fn grpc_refusals_are_reported_as_refusals() {
        static RPC: crate::grpc::Rpc = crate::grpc::Rpc {
            service: "test.v1.Marker",
            method: "Get",
            path: "/test.v1.Marker/Get",
            handler: "Marker::get",
            access: phurax_core::Access::Roles(&["admin"]),
        };
        let router = phurax_http::Router::new()
            .route(
                "/test.v1.Marker/Get",
                phurax_http::routing::post(|| async { "marker" }),
            )
            .route_layer(phurax_http::middleware::from_fn(
                |req: Request, next: Next| crate::grpc::__guard(&RPC, false, req, next),
            ))
            .route_layer(phurax_http::middleware::from_fn(crate::grpc::__gate));
        let call = |principal: Option<phurax_core::Principal>, web: bool| {
            let mut req = Request::builder()
                .method("POST")
                .uri("/test.v1.Marker/Get")
                .version(if web {
                    phurax_http::http::Version::HTTP_11
                } else {
                    phurax_http::http::Version::HTTP_2
                })
                .header(
                    "content-type",
                    if web {
                        "application/grpc-web"
                    } else {
                        "application/grpc"
                    },
                )
                .body(phurax_http::body::Body::empty())
                .unwrap();
            if let Some(p) = principal {
                req.extensions_mut().insert(p);
            }
            let router = router.clone();
            async move { phurax_http::Router::oneshot(router, req).await.unwrap() }
        };
        for web in [false, true] {
            let res = call(None, web).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(refused_status(&res), StatusCode::UNAUTHORIZED, "web: {web}");
            let user = phurax_core::Principal::new("marker-user", ["user"]);
            let res = call(Some(user), web).await;
            assert_eq!(refused_status(&res), StatusCode::FORBIDDEN, "web: {web}");
            let admin = phurax_core::Principal::new("marker-admin", ["admin"]);
            let res = call(Some(admin), web).await;
            assert_eq!(refused_status(&res), StatusCode::OK, "web: {web}");
        }
        // REST answers keep their status.
        let rest = (StatusCode::FORBIDDEN, "no").into_response();
        assert_eq!(refused_status(&rest), StatusCode::FORBIDDEN);
    }

    /// Only the health routes skip the per-client limit: not every path that
    /// starts with those letters, and not an application route (parameters,
    /// catch-all, fallback) that a path below `/q/health` reaches.
    #[tokio::test]
    async fn only_health_probes_skip_the_rate_limit() {
        let limiter = Arc::new(RateLimiter {
            limit: 1,
            trusted: Arc::from(Vec::new()),
            forwarded_header: None,
            ipv6_prefix: IPV6_PREFIX,
            windows: Mutex::new(Windows::new()),
            conflicts: Mutex::new(Windows::new()),
        });
        let marker = || async { "marker" };
        let router = phurax_http::Router::new()
            .route("/q/health", phurax_http::routing::get(marker))
            .route("/q/health/ready", phurax_http::routing::get(marker))
            .route("/q/health/live", phurax_http::routing::get(marker))
            // Application routes a `/q/health/…` path can reach.
            .route("/{a}/{b}/{c}", phurax_http::routing::get(marker))
            .route("/files/{*path}", phurax_http::routing::get(marker))
            .fallback(marker)
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: Next| {
                    let limiter = limiter.clone();
                    async move { limiter.check(req, next).await }
                },
            ));
        let call = |path: &str| {
            let mut req = Request::builder()
                .uri(path)
                .body(phurax_http::body::Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(phurax_http::extract::ConnectInfo(
                    std::net::SocketAddr::from(([203, 0, 113, 7], 4711)),
                ));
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
            "/q/healthy",
            "/other",
            // The raw path names the health prefix, the route is the app's.
            "/q/health/marker",
            "/q/health/x/y/z",
        ] {
            assert_eq!(call(path).await, StatusCode::TOO_MANY_REQUESTS, "{path}");
        }
        for path in ["/q/health", "/q/health/ready", "/q/health/live"] {
            assert_eq!(call(path).await, StatusCode::OK, "{path}");
        }
    }

    #[test]
    fn ipv6_clients_share_their_network_budget() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            rate_key(ip("2001:db8:1:2:aaaa::1"), 64),
            rate_key(ip("2001:db8:1:2:bbbb::2"), 64)
        );
        assert_ne!(
            rate_key(ip("2001:db8:1:2::1"), 64),
            rate_key(ip("2001:db8:1:3::1"), 64)
        );
        assert_eq!(rate_key(ip("::ffff:192.0.2.1"), 64), ip("192.0.2.1"));
        assert_eq!(rate_key(ip("2001:db8::1"), 128), ip("2001:db8::1"));
    }

    #[test]
    fn requests_with_any_credentials_are_no_store() {
        let key = HeaderName::from_static("x-api-key");
        let with = |name: &str, value: &str| {
            Request::builder()
                .header(name, value)
                .body(phurax_http::body::Body::empty())
                .unwrap()
        };
        assert!(carries_credentials(
            &with("authorization", "Bearer x"),
            &key
        ));
        assert!(carries_credentials(&with("x-api-key", "phx_a_b"), &key));
        assert!(carries_credentials(
            &with("cookie", "__Host-phurax-session=abc"),
            &key
        ));
        assert!(!carries_credentials(&with("accept", "*/*"), &key));
        #[cfg(feature = "tls")]
        {
            let mut req = with("accept", "*/*");
            req.extensions_mut()
                .insert(crate::tls::PeerCertificate::for_tests(vec![1, 2, 3]));
            assert!(carries_credentials(&req, &key));
        }
    }

    #[tokio::test]
    async fn no_store_stays_when_security_headers_are_off() {
        // An ingress sets CSP and HSTS; personal responses must still not be
        // stored by caches.
        let config =
            Config::from_toml_str("[http.headers]\nenabled = false\n", Profile::Prod).unwrap();
        let router = harden(
            Router::new().route("/me", phurax_http::routing::get(|| async { "personal" })),
            &config,
        )
        .unwrap();
        let req = Request::builder()
            .uri("/me")
            .header("authorization", "Bearer marker")
            .body(phurax_http::body::Body::empty())
            .unwrap();
        let res = phurax_http::Router::oneshot(router, req).await.unwrap();
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        assert!(res.headers().get(header::CONTENT_SECURITY_POLICY).is_none());
    }

    #[tokio::test]
    async fn no_store_reaches_the_response() {
        let config = Config::from_toml_str("", Profile::Test).unwrap();
        let router = harden(
            Router::new().route("/me", phurax_http::routing::get(|| async { "personal" })),
            &config,
        )
        .unwrap();
        for (name, value) in [
            ("x-api-key", "phx_a_b"),
            ("cookie", "__Host-phurax-session=abc"),
        ] {
            let req = Request::builder()
                .uri("/me")
                .header(name, value)
                .body(phurax_http::body::Body::empty())
                .unwrap();
            let res = phurax_http::Router::oneshot(router.clone(), req)
                .await
                .unwrap();
            assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store", "{name}");
        }
        let req = Request::builder()
            .uri("/me")
            .body(phurax_http::body::Body::empty())
            .unwrap();
        let res = phurax_http::Router::oneshot(router, req).await.unwrap();
        assert!(res.headers().get(header::CACHE_CONTROL).is_none());
    }

    #[test]
    fn only_trusted_proxies_tell_the_scheme() {
        let req = |peer: &str, headers: &[(&str, &str)]| {
            let mut b = Request::builder();
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            let mut req = b.body(phurax_http::body::Body::empty()).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4711)));
            req
        };
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.0/28".parse().unwrap()];
        let https = |peer, headers: &[(&str, &str)]| forwarded_https(&req(peer, headers), &trusted);
        assert!(https("10.0.0.1", &[("x-forwarded-proto", "https")]));
        assert!(
            https("10.0.0.1", &[("x-forwarded-proto", "http, https")]),
            "the proxy's own entry"
        );
        assert!(!https("10.0.0.1", &[("x-forwarded-proto", "https, http")]));
        assert!(https(
            "10.0.0.1",
            &[("forwarded", "for=1.2.3.4;proto=HTTPS")]
        ));
        assert!(https(
            "10.0.0.1",
            &[("forwarded", "proto=http, for=1.2.3.4;proto=\"https\"")]
        ));
        assert!(!https(
            "10.0.0.1",
            &[("forwarded", "proto=https, for=1.2.3.4")]
        ));
        assert!(!https("10.0.0.1", &[]));
        // Anyone else's word is not taken.
        assert!(!https("203.0.113.9", &[("x-forwarded-proto", "https")]));
        assert!(!https("203.0.113.9", &[("forwarded", "proto=https")]));
    }

    /// Behind a TLS-terminating proxy in `trusted_proxies`, a WebSocket
    /// handshake from the `http://` origin of the same host is refused, as
    /// when the server terminates TLS itself.
    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn http_origins_are_refused_behind_a_tls_proxy() {
        let config = Config::from_toml_str(
            "[http.rate_limit]\ntrusted_proxies = [\"10.0.0.1\"]\n",
            Profile::Test,
        )
        .unwrap();
        let router = harden(
            Router::new().route(
                "/ws",
                phurax_http::routing::get(|ws: crate::ws::WsUpgrade| async move {
                    ws.on_upgrade(|_| async {})
                }),
            ),
            &config,
        )
        .unwrap();
        let status = |peer: &str, proto: Option<&str>, origin: &str| {
            let mut b = Request::builder()
                .uri("/ws")
                .header(header::HOST, "app.example.com")
                .header(header::ORIGIN, origin)
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
            if let Some(p) = proto {
                b = b.header(
                    "x-forwarded-proto",
                    HeaderValue::from_bytes(p.as_bytes()).unwrap(),
                );
            }
            let mut req = b.body(phurax_http::body::Body::empty()).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4711)));
            let router = router.clone();
            async move {
                phurax_http::Router::oneshot(router, req)
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        };
        assert_eq!(
            status("10.0.0.1", Some("https"), "http://app.example.com").await,
            403
        );
        // A part the client wrote that is not text does not hide the
        // proxy's own entry after it.
        assert_eq!(
            status("10.0.0.1", Some("h\u{e9}, https"), "http://app.example.com").await,
            403
        );
        // Not refused by the origin check (no upgradable connection in
        // this test, hence not 101).
        assert_ne!(
            status("10.0.0.1", Some("https"), "https://app.example.com").await,
            403
        );
        assert_ne!(
            status("10.0.0.1", Some("http"), "http://app.example.com").await,
            403
        );
        assert_ne!(
            status("10.0.0.1", None, "http://app.example.com").await,
            403
        );
        // A client cannot make others' handshakes fail, nor is its word
        // needed: an untrusted peer's header is ignored.
        assert_ne!(
            status("203.0.113.9", Some("https"), "http://app.example.com").await,
            403
        );
    }

    #[test]
    fn the_body_limit_never_grows_past_a_handlers_cap() {
        let mut ext = phurax_http::http::Extensions::new();
        assert_eq!(MaxBodyBytes::limit(&ext, 4096), 4096);
        ext.insert(MaxBodyBytes(1024));
        assert_eq!(MaxBodyBytes::limit(&ext, 4096), 1024);
        ext.insert(MaxBodyBytes(1 << 20));
        assert_eq!(MaxBodyBytes::limit(&ext, 4096), 4096);
    }

    #[cfg(feature = "uploads")]
    #[tokio::test]
    async fn only_upload_endpoints_raise_the_body_limit() {
        let config = Config::from_toml_str(
            "[http]\nmax_body_bytes = 1024\n[http.uploads]\nmax_file_bytes = 4096\nmax_request_bytes = 65536\n",
            Profile::Test,
        )
        .unwrap();
        let seen = |req: Request| async move {
            let max = req.extensions().get::<MaxBodyBytes>().map(|m| m.0);
            format!("{max:?}")
        };
        let router = Router::new()
            .route("/files/{bucket}", phurax_http::routing::post(seen))
            .route("/json", phurax_http::routing::post(seen));
        let uploads: UploadRoutes = [("POST".to_string(), "/files/{bucket}".to_string())].into();
        let router = harden_with(router, &config, uploads).unwrap();
        let call = |path: &'static str, length: usize| {
            let router = router.clone();
            async move {
                let req = Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "multipart/form-data; boundary=x")
                    .header("content-length", length.to_string())
                    .body(phurax_http::body::Body::from(vec![b'a'; length]))
                    .unwrap();
                let res = phurax_http::Router::oneshot(router, req).await.unwrap();
                let status = res.status();
                let body = phurax_http::body::to_bytes(res.into_body(), 4096)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&body).to_string())
            }
        };
        // The upload endpoint gets the upload limit.
        assert_eq!(
            call("/files/a", 4096).await,
            (StatusCode::OK, "Some(65536)".into())
        );
        // Anywhere else a multipart claim changes nothing: 413 at its length,
        // and readers that buffer the body keep http.max_body_bytes.
        assert_eq!(call("/json", 4096).await.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            call("/json", 10).await,
            (StatusCode::OK, "Some(1024)".into())
        );
    }

    /// Reads every part of an upload; the bytes read, or the error.
    #[cfg(feature = "uploads")]
    async fn read_uploads(mut uploads: crate::upload::Uploads) -> Response {
        let read = async {
            let mut n = 0;
            while let Some(mut part) = uploads.next().await? {
                n += part.bytes().await?.len();
            }
            Ok::<_, Error>(n)
        };
        match read.await {
            Ok(n) => n.to_string().into_response(),
            Err(e) => e.into_response(),
        }
    }

    /// A multipart body (boundary `b`) of one file.
    #[cfg(feature = "uploads")]
    fn one_file(content_type: &str, head: &[u8], size: usize) -> Vec<u8> {
        let mut body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\
             Content-Type: {content_type}\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(head);
        body.resize(body.len() + size.saturating_sub(head.len()), b'A');
        body.extend_from_slice(b"\r\n--b--\r\n");
        body
    }

    #[cfg(feature = "uploads")]
    async fn send_upload(router: &Router, path: &str, body: Vec<u8>, chunked: bool) -> StatusCode {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "multipart/form-data; boundary=b");
        let req = if chunked {
            // No Content-Length: the size is only known while reading.
            let pieces: Vec<std::result::Result<Vec<u8>, std::io::Error>> =
                body.chunks(512).map(|c| Ok(c.to_vec())).collect();
            req.body(phurax_http::body::Body::from_stream(
                futures_util::stream::iter(pieces),
            ))
        } else {
            req.header("content-length", body.len().to_string())
                .body(phurax_http::body::Body::from(body))
        };
        let res = phurax_http::Router::oneshot(router.clone(), req.unwrap())
            .await
            .unwrap();
        res.status()
    }

    #[cfg(feature = "uploads")]
    #[tokio::test]
    async fn every_upload_gets_the_configured_limits() {
        let config = Config::from_toml_str(
            "[http]\nmax_body_bytes = 1024\n[http.uploads]\nallowed_types = [\"image/png\"]\n\
             max_file_bytes = 8192\nmax_request_bytes = 65536\n",
            Profile::Test,
        )
        .unwrap();
        let router = Router::new()
            .route("/tagged", phurax_http::routing::post(read_uploads))
            .route("/untagged", phurax_http::routing::post(read_uploads));
        let tagged: UploadRoutes = [("POST".to_string(), "/tagged".to_string())].into();
        let router = harden_with(router, &config, tagged).unwrap();
        let png = b"\x89PNG\r\n\x1a\nMARKER";
        let pdf = b"%PDF-1.7 MARKER";
        for path in ["/tagged", "/untagged"] {
            // The operator's allowlist, not the default one (which has PDF).
            assert_eq!(
                send_upload(&router, path, one_file("application/pdf", pdf, 100), false).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{path}"
            );
            assert_eq!(
                send_upload(&router, path, one_file("image/png", png, 100), true).await,
                StatusCode::OK,
                "{path}"
            );
        }
        // The endpoint the macro saw takes uploads up to their limit, also
        // without Content-Length.
        assert_eq!(
            send_upload(&router, "/tagged", one_file("image/png", png, 4096), true).await,
            StatusCode::OK
        );
        assert_eq!(
            send_upload(&router, "/tagged", one_file("image/png", png, 10_000), true).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Anywhere else http.max_body_bytes holds, also for a chunked body
        // the length check up front cannot see.
        assert_eq!(
            send_upload(&router, "/untagged", one_file("image/png", png, 4096), true).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            send_upload(
                &router,
                "/untagged",
                one_file("image/png", png, 4096),
                false
            )
            .await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Without the hardening layer the settings are unknown: refused,
        // not read with built-in defaults.
        let bare = Router::new().route("/untagged", phurax_http::routing::post(read_uploads));
        assert_eq!(
            send_upload(&bare, "/untagged", one_file("image/png", png, 100), false).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn hsts_only_in_prod_by_default() {
        let has = |p| {
            security_headers(&HeadersConfig::default(), p)
                .unwrap()
                .fixed
                .iter()
                .any(|(n, _)| n == header::STRICT_TRANSPORT_SECURITY)
        };
        assert!(has(Profile::Prod));
        assert!(!has(Profile::Dev));
    }

    /// A request through the hardened router from `peer` with `headers`.
    fn from_peer(uri: &str, peer: &str, headers: &[(&str, &str)]) -> Request {
        let mut b = Request::builder().uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(phurax_http::body::Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4711)));
        req
    }

    /// A body hyper polls after the handler returned (an event stream, a
    /// gRPC stream) still runs inside the request's audit scope, so audit
    /// events raised while it streams name the client (F-007).
    #[tokio::test]
    async fn streamed_bodies_are_polled_in_the_request_scope() {
        use http_body_util::BodyExt;
        let seen: Arc<Mutex<Vec<Option<IpAddr>>>> = Arc::default();
        let router = {
            let seen = seen.clone();
            Router::new()
                .route(
                    "/stream",
                    phurax_http::routing::get(move || {
                        let seen = seen.clone();
                        async move {
                            seen.lock().unwrap().push(phurax_core::audit::client_ip());
                            let chunks = futures_util::stream::iter(0..3).map(move |i| {
                                seen.lock().unwrap().push(phurax_core::audit::client_ip());
                                Ok::<_, std::convert::Infallible>(format!("MARKER {i}\n"))
                            });
                            phurax_http::body::Body::from_stream(chunks)
                        }
                    }),
                )
                .route("/plain", phurax_http::routing::get(|| async { "MARKER" }))
        };
        use futures_util::StreamExt as _;
        let config = Config::from_toml_str("", Profile::Test).unwrap();
        let router = harden(router, &config).unwrap();
        let res =
            phurax_http::Router::oneshot(router.clone(), from_peer("/stream", "203.0.113.5", &[]))
                .await
                .unwrap();
        // The request's future has ended; the body has not been read yet.
        assert_eq!(seen.lock().unwrap().len(), 1);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"MARKER 0\nMARKER 1\nMARKER 2\n");
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![Some(ip); 4]);
        // A buffered body passes through unchanged (size and content).
        let res = phurax_http::Router::oneshot(router, from_peer("/plain", "203.0.113.5", &[]))
            .await
            .unwrap();
        assert_eq!(
            http_body::Body::size_hint(res.body()).exact(),
            Some("MARKER".len() as u64)
        );
        assert_eq!(
            &res.into_body().collect().await.unwrap().to_bytes()[..],
            b"MARKER"
        );
    }

    /// Forwarding headers that disagree behind a trusted proxy: the client
    /// cannot pick its address (the proxy's counts), but both candidates
    /// reach the audit scope and the request extension, and such requests
    /// do not share the proxy's rate-limit bucket (F-005).
    #[tokio::test]
    async fn conflicting_forwarding_headers_keep_attribution_and_their_own_bucket() {
        /// What the handler saw: scope address, scope conflict, extension.
        type Seen = (Option<IpAddr>, Option<ForwardedConflict>, bool);
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let router = {
            let seen = seen.clone();
            Router::new().route(
                "/x",
                phurax_http::routing::get(move |req: Request| {
                    let seen = seen.clone();
                    async move {
                        let scope = phurax_core::audit::Scope::current().unwrap();
                        seen.lock().unwrap().push((
                            scope.client_ip(),
                            scope.forwarded_conflict(),
                            req.extensions().get::<ForwardedConflict>().is_some(),
                        ));
                        "MARKER"
                    }
                }),
            )
        };
        let config = Config::from_toml_str(
            "[http.rate_limit]\nrequests_per_minute = 2\ntrusted_proxies = [\"10.0.0.1\"]\n",
            Profile::Test,
        )
        .unwrap();
        let router = harden(router, &config).unwrap();
        let conflicting = [
            ("x-forwarded-for", "198.51.100.66"),
            ("forwarded", "for=192.0.2.1"),
        ];
        let call = |headers: &'static [(&'static str, &'static str)]| {
            let router = router.clone();
            async move {
                phurax_http::Router::oneshot(router, from_peer("/x", "10.0.0.1", headers))
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        };
        let conflicting: &'static [(&str, &str)] = Box::leak(Box::new(conflicting));
        // The proxy's own request (no forwarding header) counts as the proxy.
        assert_eq!(call(&[]).await, 200);
        // Conflicting requests: their own bucket.
        assert_eq!(call(conflicting).await, 200);
        assert_eq!(call(conflicting).await, 200);
        assert_eq!(call(conflicting).await, 429);
        // ... which they did not take from the proxy's own requests.
        assert_eq!(call(&[]).await, 200);
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let conflict = ForwardedConflict {
            x_forwarded_for: "198.51.100.66".parse().unwrap(),
            forwarded: "192.0.2.1".parse().unwrap(),
        };
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                (Some(proxy), None, false),
                (Some(proxy), Some(conflict), true),
                (Some(proxy), Some(conflict), true),
                (Some(proxy), None, false),
            ]
        );
        // The candidates are reported by the header that named them, and
        // the reverse disagreement is a conflict as well.
        let trusted: Vec<phurax_core::IpNet> = vec!["10.0.0.1".parse().unwrap()];
        let addr = |headers: &[(&str, &str)]| {
            client_addr(&from_peer("/", "10.0.0.1", headers), &trusted, None).unwrap()
        };
        assert_eq!(
            addr(&[
                ("forwarded", "for=198.51.100.66"),
                ("x-forwarded-for", "192.0.2.1")
            ]),
            ClientAddr {
                ip: proxy,
                conflict: Some(ForwardedConflict {
                    x_forwarded_for: "192.0.2.1".parse().unwrap(),
                    forwarded: "198.51.100.66".parse().unwrap(),
                }),
            }
        );
        // Agreement, or a single header: no conflict, the client counts.
        let client: IpAddr = "198.51.100.66".parse().unwrap();
        assert_eq!(
            addr(&[
                ("forwarded", "for=198.51.100.66"),
                ("x-forwarded-for", "198.51.100.66")
            ]),
            ClientAddr {
                ip: client,
                conflict: None
            }
        );
        assert_eq!(
            addr(&[("x-forwarded-for", "198.51.100.66")]),
            ClientAddr {
                ip: client,
                conflict: None
            }
        );
        // With forwarded_header set, the other header is ignored: no conflict.
        let only = client_addr(
            &from_peer("/", "10.0.0.1", conflicting),
            &trusted,
            Some(ForwardedHeader::XForwardedFor),
        )
        .unwrap();
        assert_eq!(
            only,
            ClientAddr {
                ip: client,
                conflict: None
            }
        );
    }
}

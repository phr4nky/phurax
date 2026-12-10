//! HTTP hardening applied to every application: security headers, CORS
//! (off unless origins are configured), body size and request time limits,
//! optional per-client rate limits.
//!
//! ```toml
//! [http]
//! max_body_bytes = 1048576          # larger requests get 413
//! request_timeout_secs = 30         # slower handlers get 503 (0 = off)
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
//! trusted_proxies = ["10.0.0.1"]    # use X-Forwarded-For only behind these
//! per_principal = 300               # per authenticated subject (phurax)
//! per_tenant = 3000                 # per tenant (phurax)
//! store = "redis"                   # share those counters between instances
//!
//! [http.load_shedding]
//! mode = "fixed"                    # "off" (default), "fixed" or "adaptive"
//! max_in_flight = 100               # more concurrent requests get 503
//! ```

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use phurax_core::error::Problem;
use phurax_core::{Config, Error, Profile, Result};
use serde::Deserialize;
use tower_http::cors::{AllowOrigin, CorsLayer};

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
    trusted_proxies: Vec<IpAddr>,
    // Applied after authentication by phurax's rate-limit extension.
    per_principal: u64,
    per_tenant: u64,
    store: Option<String>,
}

/// Wraps the router with the hardening layers configured under `[http]`.
/// Call it on the complete router (outermost layers).
pub fn harden(mut router: Router, config: &Config) -> Result<Router> {
    let http: HttpConfig = config.get_section("http")?;
    let profile = config.profile();

    // Innermost first: ETags, timeout, load shedding, body limit, headers,
    // CORS, rate limit.
    if http.etags.enabled {
        let max = http.etags.max_body_bytes;
        router = router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| crate::conditional::conditional_get(max, req, next),
        ));
    }
    if http.request_timeout_secs > 0 {
        let limit = Duration::from_secs(http.request_timeout_secs);
        router = router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| timeout(limit, req, next),
        ));
    }
    // Outside the timeout (time spent waiting for a slot is not the
    // handler's), inside the rate limit (refused clients take no slot) and
    // the headers (a shed 503 carries them). Authentication runs inside it.
    if let Some(shedder) = crate::shedding::Shedder::from_config(&http.load_shedding)? {
        let shedder = Arc::new(shedder);
        router = router.layer(axum::middleware::from_fn(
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
        crate::upload::UploadLimits(Arc::new(http.uploads.clone()))
    };
    router = router
        .layer(DefaultBodyLimit::max(max))
        .layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                #[cfg(feature = "uploads")]
                let req = with_uploads(&uploads, req);
                body_limit(max, req, next)
            },
        ));
    if http.headers.enabled {
        let headers = Arc::new(security_headers(&http.headers, profile)?);
        router = router.layer(axum::middleware::from_fn(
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
        let policy = crate::ws::WsPolicy::from_config(&http.websockets);
        router = router.layer(axum::Extension(policy));
    }
    if let Some(cors) = cors_layer(&http.cors, profile)? {
        router = router.layer(cors);
    }
    let trusted: Arc<[IpAddr]> = http.rate_limit.trusted_proxies.clone().into();
    if http.rate_limit.requests_per_minute > 0 {
        let limiter = Arc::new(RateLimiter {
            limit: http.rate_limit.requests_per_minute,
            trusted: http.rate_limit.trusted_proxies.clone(),
            windows: Mutex::new(HashMap::new()),
        });
        router = router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let limiter = limiter.clone();
                async move { limiter.check(req, next).await }
            },
        ));
    }
    // Outermost: every later layer and endpoint sees the client address,
    // audit events carry it, and refusals nobody reported are reported here.
    let refusals = Arc::new(Refusals::default());
    router = router.layer(axum::middleware::from_fn(
        move |mut req: Request, next: Next| {
            let ip = client_ip(&req, &trusted);
            if let Some(ip) = ip {
                req.extensions_mut().insert(ClientIp(ip));
            }
            let refusals = refusals.clone();
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            async move {
                let (res, audited) = phurax_core::audit::request_scope(ip, next.run(req)).await;
                if !audited {
                    refusals.report(ip, &method, &path, res.status(), Instant::now());
                }
                res
            }
        },
    ));
    Ok(router)
}

/// How long one client's repeated refusals (same status) are reported once.
const REFUSAL_WINDOW: Duration = Duration::from_secs(60);
/// Clients tracked at most; past it, refusals of new clients are counted
/// only (a flood from many addresses must not flood the audit log).
const REFUSAL_CLIENTS: usize = 10_000;

/// 401, 403 and 429 responses no layer or endpoint reported: one
/// `phurax::audit` event (`action = "http.refused"`) per client and status a
/// minute; the next one says how many were left out.
#[derive(Default)]
struct Refusals {
    seen: Mutex<HashMap<RefusalKey, (Instant, u64)>>,
}

/// A client (when known) and the status it was refused with.
type RefusalKey = (Option<IpAddr>, u16);

impl Refusals {
    /// Whether to report this refusal now, and how many were left out since
    /// the last report.
    fn admit(&self, key: RefusalKey, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((since, skipped)) = seen.get_mut(&key) {
            if now.duration_since(*since) < REFUSAL_WINDOW {
                *skipped += 1;
                return None;
            }
            let left_out = *skipped;
            *since = now;
            *skipped = 0;
            return Some(left_out);
        }
        if seen.len() >= REFUSAL_CLIENTS {
            seen.retain(|_, (since, _)| now.duration_since(*since) < REFUSAL_WINDOW);
            if seen.len() >= REFUSAL_CLIENTS {
                return None;
            }
        }
        seen.insert(key, (now, 0));
        Some(0)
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
        let Some(left_out) = self.admit((ip, status.as_u16()), now) else {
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
            "request refused: {reason}"
        );
    }
}

async fn timeout(limit: Duration, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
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

/// Uploads (`multipart/form-data`) may be as large as
/// `http.uploads.max_request_bytes`; the extractor limits them as they are
/// read. Other extractors keep `http.max_body_bytes` (`DefaultBodyLimit`).
#[cfg(feature = "uploads")]
fn with_uploads(limits: &crate::upload::UploadLimits, mut req: Request) -> Request {
    if crate::upload::is_multipart(&req) {
        req.extensions_mut().insert(limits.clone());
    }
    req
}

async fn body_limit(max: usize, mut req: Request, next: Next) -> Response {
    #[cfg(feature = "uploads")]
    let max = match req.extensions().get::<crate::upload::UploadLimits>() {
        Some(u) => usize::try_from(u.0.max_request_bytes).unwrap_or(usize::MAX),
        None => max,
    };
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
    let authenticated = req.headers().contains_key(header::AUTHORIZATION);
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (name, value) in &headers.fixed {
        if !h.contains_key(name) {
            h.insert(name.clone(), value.clone());
        }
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
    // Responses to authenticated requests carry personal data: keep them out
    // of shared and browser caches unless the handler decided otherwise.
    if authenticated && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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

fn cors_layer(cfg: &CorsConfig, profile: Profile) -> Result<Option<CorsLayer>> {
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
    let origin = if any {
        if cfg.allowed_origins.len() > 1 {
            return Err(Error::config(
                "http.cors.allowed_origins: \"*\" cannot be combined with other origins",
            ));
        }
        if profile == Profile::Prod {
            tracing::warn!("http.cors.allowed_origins = [\"*\"]: every website may read responses");
        }
        AllowOrigin::any()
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
        AllowOrigin::list(list)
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
    Ok(Some(
        CorsLayer::new()
            .allow_origin(origin)
            .allow_methods(methods)
            .allow_headers(names("allowed_headers", &cfg.allowed_headers)?)
            .expose_headers(names("exposed_headers", &cfg.exposed_headers)?)
            .allow_credentials(cfg.allow_credentials)
            .max_age(Duration::from_secs(cfg.max_age_secs)),
    ))
}

/// The client's address, as a request extension: the peer, or behind a
/// trusted proxy (`http.rate_limit.trusted_proxies`) the last
/// `X-Forwarded-For` entry that is not itself a trusted proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

fn client_ip(req: &Request, trusted: &[IpAddr]) -> Option<IpAddr> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())?;
    if !trusted.contains(&peer) {
        return Some(peer);
    }
    let forwarded = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    Some(
        forwarded
            .into_iter()
            .rev()
            .find(|ip| !trusted.contains(ip))
            .unwrap_or(peer),
    )
}

struct RateLimiter {
    limit: u32,
    trusted: Vec<IpAddr>,
    windows: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    /// The client address: the peer, or behind a trusted proxy the last
    /// X-Forwarded-For entry that is not itself a trusted proxy.
    fn client(&self, req: &Request) -> Option<IpAddr> {
        client_ip(req, &self.trusted)
    }

    async fn check(&self, req: Request, next: Next) -> Response {
        // Health probes come from the platform and must never be throttled.
        if req.uri().path().starts_with("/q/health") {
            return next.run(req).await;
        }
        let Some(client) = self.client(&req) else {
            return next.run(req).await;
        };
        let retry_after = {
            let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if windows.len() > 100_000 {
                windows
                    .retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
            }
            let entry = windows.entry(client).or_insert((now, 0));
            if now.duration_since(entry.0) >= Duration::from_secs(60) {
                *entry = (now, 0);
            }
            entry.1 = entry.1.saturating_add(1);
            (entry.1 > self.limit).then(|| {
                60u64
                    .saturating_sub(now.duration_since(entry.0).as_secs())
                    .max(1)
            })
        };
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

    #[test]
    fn repeated_refusals_are_reported_once_a_minute() {
        let r = Refusals::default();
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        let t = Instant::now();
        assert_eq!(r.admit((Some(ip), 401), t), Some(0));
        assert_eq!(r.admit((Some(ip), 401), t + Duration::from_secs(1)), None);
        assert_eq!(r.admit((Some(ip), 401), t + Duration::from_secs(2)), None);
        // Another status or client is reported on its own.
        assert_eq!(r.admit((Some(ip), 429), t), Some(0));
        assert_eq!(r.admit((None, 401), t), Some(0));
        // After the window: reported again, with the count left out.
        assert_eq!(r.admit((Some(ip), 401), t + REFUSAL_WINDOW), Some(2));
    }

    #[test]
    fn a_flood_from_many_addresses_is_bounded() {
        let r = Refusals::default();
        let t = Instant::now();
        for i in 0..REFUSAL_CLIENTS as u32 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            assert!(r.admit((Some(ip), 401), t).is_some());
        }
        let late: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(r.admit((Some(late), 401), t), None);
        assert_eq!(r.seen.lock().unwrap().len(), REFUSAL_CLIENTS);
        // Once the window passed, old entries make room.
        assert_eq!(r.admit((Some(late), 401), t + REFUSAL_WINDOW), Some(0));
    }

    #[test]
    fn a_shed_503_is_not_a_refusal() {
        let r = Refusals::default();
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        r.report(
            Some(ip),
            &Method::GET,
            "/",
            StatusCode::SERVICE_UNAVAILABLE,
            Instant::now(),
        );
        assert!(r.seen.lock().unwrap().is_empty());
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
}

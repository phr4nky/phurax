//! Deprecated endpoints: standard headers, an optional `410 Gone` after the
//! sunset date, and a record of who still calls them.
//!
//! ```ignore
//! #[get("/v1/users/{id}")]
//! #[authenticated]
//! #[api_deprecated(since = "2026-12-01", sunset = "2027-06-30", link = "https://api.example.com/migrate/v2")]
//! async fn user_v1(&self, id: u64) -> Result<UserV1> { … }
//! ```
//!
//! Every response of such an endpoint carries `Deprecation: @<unix seconds>`
//! (RFC 9745), `Sunset: <IMF-fixdate>` (RFC 8594) and
//! `Link: <…>; rel="deprecation"` (appended to links the handler set).
//!
//! ```toml
//! [http.deprecation]
//! enforce_sunset = true   # default false: 410 Gone from the sunset day on
//! ```
//!
//! Each request counts in `http_deprecated_requests_total{method, route}`;
//! the first request of each caller (subject and client, or address) per
//! endpoint and UTC day is logged at info level (target
//! `phurax::deprecation`), at most 10 000 callers a day.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use phurax_core::error::Problem;
use phurax_core::{Container, Extension, Principal, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
use phurax_web::Deprecation;
use serde::Deserialize;

/// Distinct callers logged per day before only the metric counts them.
const MAX_CALLERS_PER_DAY: usize = 10_000;

/// `[http.deprecation]`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DeprecationConfig {
    /// Answer `410 Gone` from the sunset day on.
    enforce_sunset: bool,
}

/// Which callers were logged today.
#[derive(Default)]
struct Seen {
    day: i64,
    keys: HashSet<String>,
    full: bool,
}

/// The `[http.deprecation]` policy and the callers seen today.
#[derive(Clone, Default)]
struct DeprecationPolicy {
    enforce_sunset: bool,
    seen: Arc<Mutex<Seen>>,
}

impl DeprecationPolicy {
    /// `true` the first time `key` calls today (and while there is room).
    fn first_today(&self, key: String, now: i64) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let day = now.div_euclid(86_400);
        if seen.day != day {
            *seen = Seen {
                day,
                ..Seen::default()
            };
        }
        if seen.keys.contains(&key) {
            return false;
        }
        if seen.keys.len() >= MAX_CALLERS_PER_DAY {
            if !seen.full {
                seen.full = true;
                tracing::warn!(
                    target: "phurax::deprecation",
                    limit = MAX_CALLERS_PER_DAY,
                    "more distinct callers of deprecated endpoints today than are logged; the metric http_deprecated_requests_total still counts them"
                );
            }
            return false;
        }
        seen.keys.insert(key);
        true
    }
}

/// The policy for applications built without this extension: never enforce.
fn fallback_policy() -> DeprecationPolicy {
    static POLICY: OnceLock<DeprecationPolicy> = OnceLock::new();
    POLICY.get_or_init(DeprecationPolicy::default).clone()
}

/// One deprecated endpoint with its header values, built once (generated
/// code).
#[doc(hidden)]
pub struct Prepared {
    dep: Deprecation,
    method: &'static str,
    route: &'static str,
    deprecation: HeaderValue,
    sunset: Option<HeaderValue>,
    link: Option<HeaderValue>,
}

/// Prepares the headers of a deprecated endpoint (generated code).
#[doc(hidden)]
pub fn __prepare(dep: Deprecation, method: &'static str, route: &'static str) -> Arc<Prepared> {
    let value = |s: String| HeaderValue::from_str(&s).ok();
    Arc::new(Prepared {
        dep,
        method,
        route,
        deprecation: value(dep.deprecation_header())
            .unwrap_or_else(|| HeaderValue::from_static("@0")),
        sunset: dep.sunset_header().and_then(value),
        link: dep.link_header().and_then(value),
    })
}

const DEPRECATION: HeaderName = HeaderName::from_static("deprecation");
const SUNSET: HeaderName = HeaderName::from_static("sunset");

impl Prepared {
    fn add_headers(&self, headers: &mut HeaderMap) {
        headers.insert(DEPRECATION, self.deprecation.clone());
        if let Some(s) = &self.sunset {
            headers.insert(SUNSET, s.clone());
        }
        if let Some(l) = &self.link {
            headers.append(header::LINK, l.clone());
        }
    }

    fn gone(&self) -> Response {
        let sunset = self.dep.sunset.unwrap_or_default();
        let detail = match self.dep.link {
            Some(link) => format!("this endpoint was retired on {sunset}: see {link}"),
            None => format!("this endpoint was retired on {sunset}"),
        };
        Problem::new(StatusCode::GONE, Some(detail)).into_response()
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// The `azp` or `client_id` claim: the OAuth client the caller used.
fn client_of(p: &Principal) -> &str {
    ["azp", "client_id"]
        .iter()
        .find_map(|c| p.claims.get(*c).and_then(|v| v.as_str()))
        .unwrap_or("")
}

/// The `#[api_deprecated]` of one endpoint (generated code).
#[doc(hidden)]
pub async fn __endpoint(prepared: Arc<Prepared>, req: Request, next: Next) -> Response {
    let policy = req
        .extensions()
        .get::<DeprecationPolicy>()
        .cloned()
        .unwrap_or_else(fallback_policy);
    let now = unix_now();
    metrics::counter!(
        "http_deprecated_requests_total",
        "method" => prepared.method,
        "route" => prepared.route,
    )
    .increment(1);
    let principal = req.extensions().get::<Principal>();
    let ip = req
        .extensions()
        .get::<phurax_web::hardening::ClientIp>()
        .map(|ip| ip.0.to_string())
        .unwrap_or_default();
    let (subject, client) = principal
        .map(|p| (p.subject.as_str(), client_of(p)))
        .unwrap_or(("", ""));
    let caller = if principal.is_some() {
        format!("principal:{subject}:{client}")
    } else {
        format!("ip:{ip}")
    };
    let key = format!("{} {}\n{caller}", prepared.method, prepared.route);
    if policy.first_today(key, now) {
        tracing::info!(
            target: "phurax::deprecation",
            method = prepared.method,
            route = prepared.route,
            subject,
            client,
            ip = %ip,
            sunset = prepared.dep.sunset.unwrap_or(""),
            "deprecated endpoint called (first time today for this caller)"
        );
    }
    let mut res = if policy.enforce_sunset && prepared.dep.is_past_sunset(now) {
        prepared.gone()
    } else {
        next.run(req).await
    };
    prepared.add_headers(res.headers_mut());
    res
}

/// Reads `[http.deprecation]` and hands it to the deprecated endpoints.
#[derive(Default)]
pub(crate) struct DeprecationExtension;

#[async_trait]
impl Extension for DeprecationExtension {
    fn name(&self) -> &'static str {
        "deprecation"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config: DeprecationConfig = container.config().get_section("http.deprecation")?;
        container.insert(DeprecationPolicy {
            enforce_sunset: config.enforce_sunset,
            seen: Arc::default(),
        });
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let policy = container
            .try_get::<DeprecationPolicy>()
            .map(|p| (*p).clone())
            .unwrap_or_default();
        Ok(router.layer(phurax_http::Extension(policy)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_caller_is_logged_once_a_day() {
        let policy = DeprecationPolicy::default();
        let day = 1_796_083_200;
        assert!(policy.first_today("GET /a\nalice".into(), day));
        assert!(!policy.first_today("GET /a\nalice".into(), day + 60));
        assert!(policy.first_today("GET /a\nbob".into(), day + 60));
        assert!(policy.first_today("GET /b\nalice".into(), day + 60));
        // A new day starts over.
        assert!(policy.first_today("GET /a\nalice".into(), day + 86_400));
    }

    #[test]
    fn the_record_is_bounded() {
        let policy = DeprecationPolicy::default();
        for i in 0..MAX_CALLERS_PER_DAY {
            assert!(policy.first_today(format!("c{i}"), 0));
        }
        assert!(!policy.first_today("one more".into(), 0));
        assert_eq!(policy.seen.lock().unwrap().keys.len(), MAX_CALLERS_PER_DAY);
    }

    #[test]
    fn headers_are_appended() {
        let p = __prepare(
            Deprecation {
                since: "2026-12-01",
                sunset: Some("2027-06-30"),
                link: Some("/docs/migrate"),
            },
            "GET",
            "/v1/x",
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::LINK,
            HeaderValue::from_static("</next>; rel=\"next\""),
        );
        p.add_headers(&mut headers);
        assert_eq!(headers["deprecation"], "@1796083200");
        assert_eq!(headers["sunset"], "Wed, 30 Jun 2027 00:00:00 GMT");
        let links: Vec<_> = headers.get_all(header::LINK).iter().collect();
        assert_eq!(links.len(), 2);
        assert_eq!(links[1], "</docs/migrate>; rel=\"deprecation\"");
    }
}

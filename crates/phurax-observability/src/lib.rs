//! Observability: structured logging, health checks and Prometheus metrics.
//!
//! | Path                | Content                                   |
//! |---------------------|-------------------------------------------|
//! | `/q/health/live`    | liveness, always `UP` while serving       |
//! | `/q/health/ready`   | readiness, runs all registered checks     |
//! | `/q/metrics`        | Prometheus metrics                        |
//!
//! Configuration (`phurax.toml`):
//!
//! ```toml
//! [log]
//! level = "info"      # or RUST_LOG
//! format = "json"     # "pretty" (default in dev/test) or "json" (default in prod)
//!
//! [metrics]
//! enabled = true
//! ```
//!
//! With the feature `otel`, spans are exported via OTLP (see [`otel`]).
//! Request spans carry method, route template and status – never the URL
//! with its query string, which may hold secrets.

#[cfg(feature = "otel")]
pub mod otel;

/// The `metrics` facade: `metrics::counter!("orders_placed_total").increment(1)`.
pub use metrics;
#[cfg(feature = "otel")]
mod otel_metrics;

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use phurax_core::{Config, Container, Extension, HealthStatus, Profile, RequestId, Result};
use tower_http::trace::TraceLayer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync>;

/// The span of one HTTP request: method, route template, status.
fn request_span(req: &Request) -> tracing::Span {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str())
        .unwrap_or("unmatched");
    let method = method_label(req.method());
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .map(RequestId::as_str)
        .unwrap_or_default();
    let span = tracing::info_span!(
        "http.request",
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        http.request.method = %method,
        http.route = %route,
        request.id = %request_id,
        http.response.status_code = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
    );
    span
}

/// [`request_span`], continuing the caller's W3C trace (feature `otel`) when
/// `otel.trust_incoming_context` trusts the peer.
#[cfg(feature = "otel")]
fn traced_request_span(req: &Request, incoming: &otel::IncomingContext) -> tracing::Span {
    let span = request_span(req);
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    otel::set_parent_from(&span, req.headers(), peer, incoming);
    span
}

/// Takes the caller's `X-Request-Id` if it is a plain token, or makes one;
/// puts it into the request and the response.
async fn request_id(mut req: Request, next: axum::middleware::Next) -> Response {
    let id = req
        .headers()
        .get(RequestId::HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(RequestId::from_header)
        .unwrap_or_else(RequestId::random);
    req.extensions_mut().insert(id.clone());
    let mut response = next.run(req).await;
    if let Ok(value) = axum::http::HeaderValue::from_str(id.as_str()) {
        response.headers_mut().insert(RequestId::HEADER, value);
    }
    response
}

fn record_response(res: &Response, latency: std::time::Duration, span: &tracing::Span) {
    let status = res.status();
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    tracing::debug!(
        status = status.as_u16(),
        latency_ms = latency.as_millis() as u64,
        "request finished"
    );
}

/// The observability extension (enabled by default).
#[derive(Default)]
pub struct ObservabilityExtension;

static PROMETHEUS: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

fn prometheus() -> Option<PrometheusHandle> {
    PROMETHEUS
        .get_or_init(|| PrometheusBuilder::new().install_recorder().ok())
        .clone()
}

/// Installs the global metrics recorder once per process: Prometheus, and
/// with `otel` metric export also OpenTelemetry.
fn init_metrics(config: &Config) -> Result<()> {
    if PROMETHEUS.get().is_some() {
        return Ok(());
    }
    #[cfg(feature = "otel")]
    if let Some(provider) = otel_metrics::provider(config)? {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let fanout = otel_metrics::Fanout::new(recorder, &provider, otel_metrics::names(config)?);
        let installed = metrics::set_global_recorder(fanout).is_ok();
        if installed {
            // `install_recorder` leaves upkeep to the caller as well; keep
            // histograms drained between scrapes.
            let upkeep = handle.clone();
            std::thread::Builder::new()
                .name("phurax-metrics-upkeep".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        upkeep.run_upkeep();
                    }
                })
                .map_err(phurax_core::Error::internal)?;
        }
        let _ = PROMETHEUS.set(installed.then_some(handle));
        return Ok(());
    }
    let _ = config;
    prometheus();
    Ok(())
}

/// Initialises the global tracing subscriber (only once per process).
pub fn init_logging(config: &Config) -> Result<()> {
    let level: String = config.get_or("log.level", "info".to_string())?;
    let default_format = if config.profile() == Profile::Prod {
        "json"
    } else {
        "pretty"
    };
    let format: String = config.get_or("log.format", default_format.to_string())?;
    let filter = || {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new(format!(
                "{level},phurax::audit=info,phurax::security_events=info,tower_http=info,sqlx=warn"
            ))
        })
    };
    #[cfg(feature = "otel")]
    otel::validate(config)?;
    // One subscriber per process. A later start (several applications in
    // one test binary) must not create exporters it never attaches: their
    // batch processors would run on that start's runtime and outlive it.
    if tracing::dispatcher::has_been_set() {
        return Ok(());
    }
    let fmt = tracing_subscriber::fmt::layer();
    let fmt: BoxedLayer = if format == "json" {
        fmt.json().flatten_event(true).with_filter(filter()).boxed()
    } else {
        fmt.compact().with_filter(filter()).boxed()
    };
    #[allow(unused_mut)]
    let mut layers = vec![fmt];
    // `phurax::audit` events also go to the audit trail, when one runs. Its
    // own filter keeps every other callsite as cheap as before.
    layers.push(
        AuditForward
            .with_filter(tracing_subscriber::filter::filter_fn(|m| {
                m.target() == "phurax::audit"
            }))
            .boxed(),
    );
    #[cfg(feature = "otel")]
    if let Some(otel) = otel::layer::<Registry>(config)? {
        layers.push(otel.with_filter(filter()).boxed());
    }
    #[cfg(feature = "otel")]
    if let Some((logs, logs_level)) = otel::log_layer(config)? {
        let mut log_filter = match logs_level {
            Some(l) => EnvFilter::new(format!(
                "{l},phurax::audit=info,phurax::security_events=info"
            )),
            None => filter(),
        };
        for target in otel::LOG_EXCLUDED {
            log_filter = log_filter.add_directive(
                format!("{target}=off")
                    .parse()
                    .map_err(|e| phurax_core::Error::config(format!("log filter: {e}")))?,
            );
        }
        layers.push(logs.with_filter(log_filter).boxed());
    }
    // `try_init` fails if a subscriber already exists (e.g. in tests); that is fine.
    let _ = tracing_subscriber::registry().with(layers).try_init();
    Ok(())
}

/// Hands `phurax::audit` events to [`phurax_core::audit::forward`].
struct AuditForward;

impl<S: tracing::Subscriber> Layer<S> for AuditForward {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        phurax_core::audit::note_event();
        if !phurax_core::audit::has_sink() {
            return;
        }
        let mut fields = Fields(serde_json::Map::new());
        event.record(&mut fields);
        phurax_core::audit::forward(event.metadata().level().as_str(), fields.0);
    }
}

struct Fields(serde_json::Map<String, serde_json::Value>);

impl tracing::field::Visit for Fields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.0.insert(field.name().into(), value.into());
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().into(), format!("{value:?}").into());
    }
}

#[async_trait]
impl Extension for ObservabilityExtension {
    fn name(&self) -> &'static str {
        "observability"
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        init_logging(config)?;
        if config.get_or("metrics.enabled", true)? {
            init_metrics(config)?;
        }
        Ok(())
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        let ready_container = container.clone();
        let mut router = Router::new()
            .route(
                "/q/health/live",
                axum::routing::get(|| async { axum::Json(serde_json::json!({ "status": "UP" })) }),
            )
            .route(
                "/q/health/ready",
                axum::routing::get(move || readiness(ready_container.clone())),
            );
        let health_container = container.clone();
        router = router.route(
            "/q/health",
            axum::routing::get(move || readiness(health_container.clone())),
        );
        if container.config().get_or("metrics.enabled", true)?
            && let Some(handle) = prometheus()
        {
            router = router.route(
                "/q/metrics",
                axum::routing::get(move || {
                    let handle = handle.clone();
                    async move { handle.render() }
                }),
            );
        }
        Ok(Some(router))
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let mut router = router;
        if container.config().get_or("metrics.enabled", true)? && prometheus().is_some() {
            router = router.layer(axum::middleware::from_fn(track_metrics));
        }
        #[cfg(feature = "otel")]
        let make_span = {
            let incoming = Arc::new(otel::IncomingContext::load(container.config())?);
            move |req: &Request| traced_request_span(req, &incoming)
        };
        #[cfg(not(feature = "otel"))]
        let make_span = request_span as fn(&Request) -> tracing::Span;
        Ok(router
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(make_span)
                    .on_response(
                        record_response as fn(&Response, std::time::Duration, &tracing::Span),
                    ),
            )
            // Outside the trace layer, so the span has the id.
            .layer(axum::middleware::from_fn(request_id)))
    }

    async fn on_stop(&self) {
        #[cfg(feature = "otel")]
        otel::flush();
        #[cfg(feature = "otel")]
        otel_metrics::flush();
    }
}

/// Readiness for the public probes: the checks run at most about once a
/// second however many probes arrive (`Container::readiness` shares one
/// run and reuses it briefly), since the probes skip rate limiting and load
/// shedding.
async fn readiness(container: Arc<Container>) -> Response {
    // The error text of a failing check (driver messages with user names,
    // hosts, TLS details) is logged, never returned: the endpoint is public.
    let checks: Vec<HealthStatus> = container
        .readiness()
        .await
        .iter()
        .map(|c| HealthStatus {
            name: c.name.clone(),
            status: if c.error.is_none() { "UP" } else { "DOWN" },
            error: None,
        })
        .collect();
    let up = checks.iter().all(|c| c.status == "UP");
    let status = if up {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        axum::Json(serde_json::json!({
            "status": if up { "UP" } else { "DOWN" },
            "checks": checks,
        })),
    )
        .into_response()
}

/// A bounded label for the HTTP method: clients can send any method token,
/// and every distinct label value would be a new series kept forever.
fn method_label(method: &axum::http::Method) -> String {
    use axum::http::Method;
    match *method {
        Method::GET
        | Method::HEAD
        | Method::POST
        | Method::PUT
        | Method::PATCH
        | Method::DELETE
        | Method::OPTIONS
        | Method::TRACE
        | Method::CONNECT => method.as_str().to_string(),
        _ => "other".to_string(),
    }
}

async fn track_metrics(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = method_label(req.method());
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());
    let response = next.run(req).await;
    let status = response.status().as_u16().to_string();
    let labels = [("method", method), ("route", route), ("status", status)];
    metrics::counter!("http_server_requests_total", &labels).increment(1);
    metrics::histogram!("http_server_request_duration_seconds", &labels)
        .record(start.elapsed().as_secs_f64());
    response
}

#[cfg(test)]
mod tests {
    use super::method_label;
    use axum::http::Method;

    struct Failing;

    #[async_trait::async_trait]
    impl phurax_core::HealthCheck for Failing {
        fn name(&self) -> &str {
            "db"
        }
        async fn check(&self) -> std::result::Result<(), String> {
            Err("password authentication failed for user \"MARKER_USER\"".into())
        }
    }

    #[tokio::test]
    async fn readiness_does_not_leak_check_errors() {
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Prod).unwrap();
        let container = std::sync::Arc::new(phurax_core::Container::new(config));
        container.add_health_check(std::sync::Arc::new(Failing));
        let response = super::readiness(container).await;
        assert_eq!(response.status(), 503);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("DOWN"), "{body}");
        assert!(!body.contains("MARKER_USER"), "{body}");
    }

    struct Slow(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl phurax_core::HealthCheck for Slow {
        fn name(&self) -> &str {
            "db"
        }
        async fn check(&self) -> std::result::Result<(), String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_flood_of_readiness_probes_runs_the_checks_once() {
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Prod).unwrap();
        let container = std::sync::Arc::new(phurax_core::Container::new(config));
        let check = std::sync::Arc::new(Slow(Default::default()));
        container.add_health_check(check.clone());
        let probes: Vec<_> = (0..200)
            .map(|_| tokio::spawn(super::readiness(container.clone())))
            .collect();
        for p in probes {
            assert_eq!(p.await.unwrap().status(), 200);
        }
        assert_eq!(check.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn method_label_is_bounded() {
        assert_eq!(method_label(&Method::GET), "GET");
        assert_eq!(method_label(&Method::DELETE), "DELETE");
        let custom = Method::from_bytes(b"MARKER0001").unwrap();
        assert_eq!(method_label(&custom), "other");
        let long = Method::from_bytes("X".repeat(100_000).as_bytes()).unwrap();
        assert_eq!(method_label(&long), "other");
    }
}

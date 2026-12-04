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

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use phurax_core::{Config, Container, Extension, HealthStatus, Profile, Result};
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

/// The observability extension (enabled by default).
#[derive(Default)]
pub struct ObservabilityExtension;

static PROMETHEUS: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

fn prometheus() -> Option<PrometheusHandle> {
    PROMETHEUS
        .get_or_init(|| PrometheusBuilder::new().install_recorder().ok())
        .clone()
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
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!(
            "{level},phurax::audit=info,tower_http=info,sqlx=warn"
        ))
    });
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    // `try_init` fails if a subscriber already exists (e.g. in tests); that is fine.
    let _ = if format == "json" {
        builder.json().flatten_event(true).try_init()
    } else {
        builder.compact().try_init()
    };
    Ok(())
}

#[async_trait]
impl Extension for ObservabilityExtension {
    fn name(&self) -> &'static str {
        "observability"
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        init_logging(config)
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
        Ok(router.layer(TraceLayer::new_for_http()))
    }
}

async fn readiness(container: Arc<Container>) -> Response {
    let mut checks = Vec::new();
    for check in container.health_checks() {
        let result = tokio_timeout(check.check()).await;
        // The error text of a failing check (driver messages with user names,
        // hosts, TLS details) is logged, never returned: the endpoint is public.
        if let Err(error) = &result {
            tracing::warn!(check = check.name(), %error, "health check failed");
        }
        checks.push(HealthStatus {
            name: check.name().to_string(),
            status: if result.is_ok() { "UP" } else { "DOWN" },
            error: None,
        });
    }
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

async fn tokio_timeout(
    fut: impl std::future::Future<Output = std::result::Result<(), String>>,
) -> std::result::Result<(), String> {
    // A hanging check must not hang the probe; 5 s is the Kubernetes default timeout.
    tokio::time::timeout(std::time::Duration::from_secs(5), fut)
        .await
        .unwrap_or_else(|_| Err("timed out".into()))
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

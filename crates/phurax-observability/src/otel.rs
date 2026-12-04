//! OpenTelemetry tracing: spans from `tracing`, exported via OTLP/HTTP.
//!
//! ```toml
//! [otel]
//! endpoint = "http://otel-collector:4318"   # or OTEL_EXPORTER_OTLP_ENDPOINT
//! service_name = "orders"                   # or OTEL_SERVICE_NAME; default "phurax"
//! sample_ratio = 0.25                       # of new traces; callers' decisions are kept
//! ```
//!
//! Export starts when an endpoint is configured (or `enabled = true`);
//! collector credentials go in `OTEL_EXPORTER_OTLP_HEADERS`, never in
//! `phurax.toml`. Only W3C trace context (`traceparent`, `tracestate`) is
//! read from requests – no baggage, so callers cannot inject attributes.

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::http::HeaderMap;
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use phurax_core::{Config, Error, Result};
use serde::Deserialize;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// `[otel]`
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OtelConfig {
    /// Export spans (default: when an endpoint is configured).
    pub enabled: Option<bool>,
    /// OTLP/HTTP base URL, e.g. `http://localhost:4318`.
    pub endpoint: Option<String>,
    /// `service.name` of the resource.
    pub service_name: Option<String>,
    /// Share of new traces that are recorded (0.0 – 1.0, default 1.0).
    pub sample_ratio: Option<f64>,
    /// Export timeout in seconds (default 10).
    pub timeout_secs: Option<u64>,
    /// Export metrics too (default: when export is on).
    pub metrics: Option<bool>,
    /// Seconds between metric exports (default 60).
    pub metrics_interval_secs: Option<u64>,
    /// `semantic` (default): Phurax's HTTP metrics under the OpenTelemetry
    /// semantic-convention names; `prometheus`: every metric as recorded.
    pub metric_names: Option<String>,
}

/// The resource describing this service.
pub(crate) fn resource(cfg: &OtelConfig) -> Resource {
    let service_name = cfg
        .service_name
        .clone()
        .or_else(|| std::env::var("OTEL_SERVICE_NAME").ok())
        .unwrap_or_else(|| "phurax".into());
    Resource::builder()
        .with_service_name(service_name)
        .with_attribute(opentelemetry::KeyValue::new(
            "telemetry.sdk.framework",
            concat!("phurax ", env!("CARGO_PKG_VERSION")),
        ))
        .build()
}

static PROVIDER: OnceLock<Mutex<Option<SdkTracerProvider>>> = OnceLock::new();

fn provider_slot() -> &'static Mutex<Option<SdkTracerProvider>> {
    PROVIDER.get_or_init(|| Mutex::new(None))
}

/// The `tracing` layer that turns spans into OpenTelemetry spans, or `None`
/// when export is off.
pub(crate) fn layer<S>(
    config: &Config,
) -> Result<Option<tracing_opentelemetry::OpenTelemetryLayer<S, opentelemetry_sdk::trace::SdkTracer>>>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    let cfg: OtelConfig = config.get_section("otel")?;
    let env_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
        .ok();
    let enabled = cfg
        .enabled
        .unwrap_or(cfg.endpoint.is_some() || env_endpoint.is_some());
    // The propagator is set either way: incoming trace ids are kept in logs.
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    if !enabled {
        return Ok(None);
    }
    let ratio = cfg.sample_ratio.unwrap_or(1.0);
    if !(0.0..=1.0).contains(&ratio) {
        return Err(Error::config(
            "otel.sample_ratio must be between 0.0 and 1.0",
        ));
    }
    if let Some(e) = &cfg.endpoint
        && !(e.starts_with("http://") || e.starts_with("https://"))
    {
        return Err(Error::config(format!(
            "otel.endpoint must be an http(s) URL of an OTLP/HTTP collector, e.g. http://localhost:4318 (got `{e}`)"
        )));
    }
    let mut exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_timeout(Duration::from_secs(cfg.timeout_secs.unwrap_or(10)))
        .with_headers(Default::default());
    if let Some(endpoint) = &cfg.endpoint {
        exporter = exporter.with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')));
    }
    let exporter = exporter
        .build()
        .map_err(|e| Error::config(format!("OpenTelemetry exporter: {e}")))?;
    let processor =
        opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor::builder(
            exporter,
            opentelemetry_sdk::runtime::Tokio,
        )
        .build();
    let provider = SdkTracerProvider::builder()
        .with_span_processor(processor)
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            ratio,
        ))))
        .with_resource(resource(&cfg))
        .build();
    let tracer = provider.tracer("phurax");
    opentelemetry::global::set_tracer_provider(provider.clone());
    *provider_slot().lock().unwrap_or_else(|p| p.into_inner()) = Some(provider);
    Ok(Some(tracing_opentelemetry::layer().with_tracer(tracer)))
}

/// Sends buffered spans (called on shutdown).
pub fn flush() {
    let provider = provider_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(p) = provider
        && let Err(e) = p.force_flush()
    {
        tracing::warn!(error = %e, "could not export the last spans");
    }
}

struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

/// Continues the caller's trace (W3C `traceparent`) in `span`.
pub(crate) fn set_parent_from(span: &tracing::Span, headers: &HeaderMap) {
    let parent = TraceContextPropagator::new().extract(&HeaderExtractor(headers));
    let _ = span.set_parent(parent);
}

/// The W3C trace context of the current span, for outgoing calls and
/// messages: `[("traceparent", "00-…-…-01")]` (empty outside a trace).
pub fn current_trace_headers() -> Vec<(String, String)> {
    struct Collect(Vec<(String, String)>);
    impl Injector for Collect {
        fn set(&mut self, key: &str, value: String) {
            self.0.push((key.to_string(), value));
        }
    }
    let cx = tracing::Span::current().context();
    let mut c = Collect(Vec::new());
    TraceContextPropagator::new().inject_context(&cx, &mut c);
    c.0
}

/// Makes `span` continue the trace in `headers` of an incoming message or
/// request: the counterpart of [`current_trace_headers`]. Call it right
/// after creating the span, before it is entered (a started span keeps its
/// parent).
///
/// ```ignore
/// let span = tracing::info_span!("import");
/// phurax::otel::continue_trace(&span, headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
/// async { … }.instrument(span).await;
/// ```
pub fn continue_trace<'a>(
    span: &tracing::Span,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) {
    struct Map(Vec<(String, String)>);
    impl Extractor for Map {
        fn get(&self, key: &str) -> Option<&str> {
            self.0
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.as_str())
        }
        fn keys(&self) -> Vec<&str> {
            self.0.iter().map(|(k, _)| k.as_str()).collect()
        }
    }
    let map = Map(headers
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect());
    let parent = TraceContextPropagator::new().extract(&map);
    let _ = span.set_parent(parent);
}

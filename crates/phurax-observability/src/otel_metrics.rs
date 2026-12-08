//! OpenTelemetry metrics next to Prometheus: every metric recorded with the
//! `metrics` crate (Phurax's own and the application's) goes to
//! `/q/metrics` *and* to the OTLP collector.
//!
//! ```toml
//! [otel]
//! endpoint = "http://otel-collector:4318"
//! metrics = true                 # default: on when export is on
//! metrics_interval_secs = 60
//! metric_names = "semantic"      # or "prometheus"
//! ```
//!
//! Phurax's HTTP metrics go to OpenTelemetry under the semantic-convention
//! names, so dashboards and alerts built for any OpenTelemetry service work:
//!
//! | Prometheus (`/q/metrics`)              | OpenTelemetry                                     |
//! |----------------------------------------|---------------------------------------------------|
//! | `http_server_request_duration_seconds` | `http.server.request.duration` (s)                |
//! | `http_server_requests_total`           | – (the count of `http.server.request.duration`)   |
//! | `http_client_request_duration_seconds` | `http.client.request.duration` (s)                |
//! | `messaging_client_operation_duration_seconds` | `messaging.client.operation.duration` (s)  |
//! | `messaging_client_sent_messages_total` | `messaging.client.sent.messages`                  |
//! | `messaging_process_duration_seconds`   | `messaging.process.duration` (s)                  |
//! | `messaging_client_consumed_messages_total` | `messaging.client.consumed.messages`          |
//! | `gen_ai_client_operation_duration_seconds` | `gen_ai.client.operation.duration` (s)        |
//! | `gen_ai_client_token_usage`            | `gen_ai.client.token.usage` ({token})             |
//!
//! Their labels become `http.request.method`, `http.route`,
//! `http.response.status_code`, `server.address`, `gen_ai.operation.name`,
//! `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.token.type` and
//! `error.type`; the histograms use the convention's bucket boundaries. All other metrics
//! (yours included) keep their names, and labels become attributes. With
//! `metric_names = "prometheus"` nothing is renamed. Counters, gauges and
//! histograms are supported; `absolute` counter values are not forwarded to
//! OpenTelemetry.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use metrics_exporter_prometheus::PrometheusRecorder;
use opentelemetry::KeyValue;
use opentelemetry::metrics::{Meter, MeterProvider as _};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::metrics::SdkMeterProvider;
use phurax_core::{Config, Error, Result};

use crate::otel::OtelConfig;

static PROVIDER: Mutex<Option<SdkMeterProvider>> = Mutex::new(None);

/// Names for metrics sent to OpenTelemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Names {
    /// Semantic-convention names for Phurax's HTTP metrics.
    Semantic,
    /// As recorded.
    Prometheus,
}

/// `otel.metric_names`.
pub(crate) fn names(config: &Config) -> Result<Names> {
    let cfg: OtelConfig = config.get_section("otel")?;
    match cfg.metric_names.as_deref() {
        None | Some("semantic") => Ok(Names::Semantic),
        Some("prometheus") => Ok(Names::Prometheus),
        Some(other) => Err(Error::config(format!(
            "otel.metric_names: `{other}` is neither \"semantic\" nor \"prometheus\""
        ))),
    }
}

/// Bucket boundaries of the HTTP duration histograms (semantic conventions).
const HTTP_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

/// A Prometheus metric under its semantic-convention name.
struct Convention {
    name: &'static str,
    unit: &'static str,
    description: &'static str,
    attributes: fn(&Key) -> Vec<KeyValue>,
    /// Histogram bucket boundaries.
    buckets: &'static [f64],
}

/// How a metric goes to OpenTelemetry.
enum Target {
    /// Name and labels as recorded.
    AsRecorded,
    /// Covered by another metric (not sent).
    Skip,
    /// Renamed.
    Convention(&'static Convention),
}

static HTTP_SERVER_DURATION: Convention = Convention {
    name: "http.server.request.duration",
    unit: "s",
    description: "Duration of HTTP server requests.",
    attributes: server_attributes,
    buckets: HTTP_DURATION_BUCKETS,
};

static HTTP_CLIENT_DURATION: Convention = Convention {
    name: "http.client.request.duration",
    unit: "s",
    description: "Duration of HTTP client requests.",
    attributes: client_attributes,
    buckets: HTTP_DURATION_BUCKETS,
};

static MESSAGING_OPERATION_DURATION: Convention = Convention {
    name: "messaging.client.operation.duration",
    unit: "s",
    description: "Duration of messaging operations initiated by a producer or consumer client.",
    attributes: messaging_attributes,
    buckets: HTTP_DURATION_BUCKETS,
};

static MESSAGING_SENT: Convention = Convention {
    name: "messaging.client.sent.messages",
    unit: "{message}",
    description: "Number of messages producer attempted to send to the broker.",
    attributes: messaging_attributes,
    buckets: HTTP_DURATION_BUCKETS,
};

static MESSAGING_PROCESS_DURATION: Convention = Convention {
    name: "messaging.process.duration",
    unit: "s",
    description: "Duration of processing operation.",
    attributes: messaging_attributes,
    buckets: HTTP_DURATION_BUCKETS,
};

static MESSAGING_CONSUMED: Convention = Convention {
    name: "messaging.client.consumed.messages",
    unit: "{message}",
    description: "Number of messages that were delivered to the application.",
    attributes: messaging_attributes,
    buckets: HTTP_DURATION_BUCKETS,
};

/// Bucket boundaries of `gen_ai.client.operation.duration`.
const GEN_AI_DURATION_BUCKETS: &[f64] = &[
    0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64, 1.28, 2.56, 5.12, 10.24, 20.48, 40.96, 81.92,
];

/// Bucket boundaries of `gen_ai.client.token.usage`.
const GEN_AI_TOKEN_BUCKETS: &[f64] = &[
    1.0, 4.0, 16.0, 64.0, 256.0, 1024.0, 4096.0, 16384.0, 65536.0, 262144.0, 1048576.0, 4194304.0,
    16777216.0, 67108864.0,
];

static GEN_AI_DURATION: Convention = Convention {
    name: "gen_ai.client.operation.duration",
    unit: "s",
    description: "GenAI operation duration.",
    attributes: gen_ai_attributes,
    buckets: GEN_AI_DURATION_BUCKETS,
};

static GEN_AI_TOKENS: Convention = Convention {
    name: "gen_ai.client.token.usage",
    unit: "{token}",
    description: "Number of input and output tokens used.",
    attributes: gen_ai_attributes,
    buckets: GEN_AI_TOKEN_BUCKETS,
};

/// `operation`, `provider`, `model`, `token_type`, `error_type` of
/// `gen_ai_client_*`.
fn gen_ai_attributes(key: &Key) -> Vec<KeyValue> {
    let mut out = Vec::new();
    for l in key.labels() {
        let name = match l.key() {
            "operation" => "gen_ai.operation.name",
            "provider" => "gen_ai.provider.name",
            "model" => "gen_ai.request.model",
            "token_type" => "gen_ai.token.type",
            "error_type" if l.value() == "none" => continue,
            "error_type" => "error.type",
            other => {
                out.push(KeyValue::new(other.to_string(), l.value().to_string()));
                continue;
            }
        };
        out.push(KeyValue::new(name, l.value().to_string()));
    }
    out
}

/// `system`, `operation`, `destination`, `handler`, `error_type` of
/// `messaging_*`.
fn messaging_attributes(key: &Key) -> Vec<KeyValue> {
    let mut out = Vec::new();
    for l in key.labels() {
        match l.key() {
            "system" => out.push(KeyValue::new("messaging.system", l.value().to_string())),
            "operation" => {
                out.push(KeyValue::new(
                    "messaging.operation.name",
                    l.value().to_string(),
                ));
                out.push(KeyValue::new(
                    "messaging.operation.type",
                    l.value().to_string(),
                ));
            }
            "destination" if l.value() != "other" => out.push(KeyValue::new(
                "messaging.destination.name",
                l.value().to_string(),
            )),
            "destination" => {}
            "handler" => out.push(KeyValue::new(
                "phurax.messaging.handler",
                l.value().to_string(),
            )),
            "error_type" if l.value() != "none" => {
                out.push(KeyValue::new("error.type", l.value().to_string()));
            }
            "error_type" => {}
            other => out.push(KeyValue::new(other.to_string(), l.value().to_string())),
        }
    }
    out
}

fn target(names: Names, name: &str) -> Target {
    if names == Names::Prometheus {
        return Target::AsRecorded;
    }
    match name {
        "http_server_request_duration_seconds" => Target::Convention(&HTTP_SERVER_DURATION),
        "http_client_request_duration_seconds" => Target::Convention(&HTTP_CLIENT_DURATION),
        "http_server_requests_total" => Target::Skip,
        "messaging_client_operation_duration_seconds" => {
            Target::Convention(&MESSAGING_OPERATION_DURATION)
        }
        "messaging_client_sent_messages_total" => Target::Convention(&MESSAGING_SENT),
        "messaging_process_duration_seconds" => Target::Convention(&MESSAGING_PROCESS_DURATION),
        "messaging_client_consumed_messages_total" => Target::Convention(&MESSAGING_CONSUMED),
        "gen_ai_client_operation_duration_seconds" => Target::Convention(&GEN_AI_DURATION),
        "gen_ai_client_token_usage" => Target::Convention(&GEN_AI_TOKENS),
        _ => Target::AsRecorded,
    }
}

fn status_attributes(status: &str, errors_from: u16, out: &mut Vec<KeyValue>) {
    if let Ok(code) = status.parse::<u16>() {
        out.push(KeyValue::new("http.response.status_code", i64::from(code)));
        if code >= errors_from {
            out.push(KeyValue::new("error.type", status.to_string()));
        }
    }
}

/// `method`, `route`, `status` of `http_server_*`.
fn server_attributes(key: &Key) -> Vec<KeyValue> {
    let mut out = Vec::new();
    for l in key.labels() {
        match l.key() {
            "method" => out.push(KeyValue::new("http.request.method", l.value().to_string())),
            "route" if l.value() != "unmatched" => {
                out.push(KeyValue::new("http.route", l.value().to_string()));
            }
            "route" => {}
            // Server errors are 5xx only: a 4xx is the client's mistake.
            "status" => status_attributes(l.value(), 500, &mut out),
            other => out.push(KeyValue::new(other.to_string(), l.value().to_string())),
        }
    }
    out
}

/// `client`, `method`, `server_address`, `status`, `error_type` of
/// `http_client_*`.
fn client_attributes(key: &Key) -> Vec<KeyValue> {
    let mut out = Vec::new();
    for l in key.labels() {
        match l.key() {
            "client" => out.push(KeyValue::new(
                "phurax.rest_client.name",
                l.value().to_string(),
            )),
            "method" => out.push(KeyValue::new("http.request.method", l.value().to_string())),
            "server_address" if l.value() != "other" => {
                out.push(KeyValue::new("server.address", l.value().to_string()));
            }
            "server_address" => {}
            "status" => status_attributes(l.value(), 400, &mut out),
            "error_type" if l.value() != "none" => {
                out.push(KeyValue::new("error.type", l.value().to_string()));
            }
            "error_type" => {}
            other => out.push(KeyValue::new(other.to_string(), l.value().to_string())),
        }
    }
    out
}

/// The meter provider when metric export is configured.
pub(crate) fn provider(config: &Config) -> Result<Option<SdkMeterProvider>> {
    let cfg: OtelConfig = config.get_section("otel")?;
    let env_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"))
        .ok();
    let export = cfg
        .enabled
        .unwrap_or(cfg.endpoint.is_some() || env_endpoint.is_some());
    if !(export && cfg.metrics.unwrap_or(true)) {
        return Ok(None);
    }
    let interval = cfg.metrics_interval_secs.unwrap_or(60);
    if interval == 0 {
        return Err(Error::config(
            "otel.metrics_interval_secs must be at least 1",
        ));
    }
    let mut exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_timeout(Duration::from_secs(cfg.timeout_secs.unwrap_or(10)))
        .with_headers(Default::default());
    if let Some(endpoint) = &cfg.endpoint {
        exporter = exporter.with_endpoint(format!("{}/v1/metrics", endpoint.trim_end_matches('/')));
    }
    if let Some(client) = crate::otel::http_client(config)? {
        exporter = exporter.with_http_client(client);
    }
    let exporter = exporter
        .build()
        .map_err(|e| Error::config(format!("OpenTelemetry metric exporter: {e}")))?;
    let reader =
        opentelemetry_sdk::metrics::periodic_reader_with_async_runtime::PeriodicReader::builder(
            exporter,
            opentelemetry_sdk::runtime::Tokio,
        )
        .with_interval(Duration::from_secs(interval))
        .build();
    let provider = SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(crate::otel::resource(&cfg))
        .build();
    *PROVIDER.lock().unwrap_or_else(|p| p.into_inner()) = Some(provider.clone());
    Ok(Some(provider))
}

/// Sends buffered metrics (called on shutdown).
pub(crate) fn flush() {
    let provider = PROVIDER.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if let Some(p) = provider {
        let _ = p.force_flush();
    }
}

/// A `metrics` recorder that feeds Prometheus and OpenTelemetry.
pub(crate) struct Fanout {
    prometheus: PrometheusRecorder,
    meter: Meter,
    names: Names,
    counters: Mutex<HashMap<String, opentelemetry::metrics::Counter<u64>>>,
    gauges: Mutex<HashMap<String, opentelemetry::metrics::Gauge<f64>>>,
    /// Current value per gauge and label set: `gauge!` registers a new
    /// handle on every call, so the value must outlive the handle.
    gauge_values: Mutex<HashMap<Key, Arc<AtomicU64>>>,
    histograms: Mutex<HashMap<String, opentelemetry::metrics::Histogram<f64>>>,
    descriptions: Mutex<HashMap<String, (SharedString, Option<Unit>)>>,
}

impl Fanout {
    pub(crate) fn new(
        prometheus: PrometheusRecorder,
        provider: &SdkMeterProvider,
        names: Names,
    ) -> Self {
        Self {
            prometheus,
            meter: provider.meter("phurax"),
            names,
            counters: Mutex::default(),
            gauges: Mutex::default(),
            gauge_values: Mutex::default(),
            histograms: Mutex::default(),
            descriptions: Mutex::default(),
        }
    }

    fn describe(&self, key: &KeyName, unit: Option<Unit>, description: SharedString) {
        lock(&self.descriptions).insert(key.as_str().to_string(), (description, unit));
    }

    fn description(&self, name: &str) -> (String, Option<String>) {
        match lock(&self.descriptions).get(name) {
            Some((d, u)) => (d.to_string(), u.map(|u| u.as_canonical_label().to_string())),
            None => (String::new(), None),
        }
    }

    /// The OpenTelemetry name, description, unit and attributes of a key;
    /// `None` if it is not sent.
    #[allow(clippy::type_complexity)]
    fn otel_target(
        &self,
        key: &Key,
    ) -> Option<(
        String,
        String,
        Option<String>,
        Arc<[KeyValue]>,
        Option<&'static [f64]>,
    )> {
        match target(self.names, key.name()) {
            Target::Skip => None,
            Target::AsRecorded => {
                let (description, unit) = self.description(key.name());
                Some((
                    key.name().to_string(),
                    description,
                    unit,
                    attributes(key),
                    None,
                ))
            }
            Target::Convention(c) => Some((
                c.name.to_string(),
                c.description.to_string(),
                Some(c.unit.to_string()),
                (c.attributes)(key).into(),
                Some(c.buckets),
            )),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn attributes(key: &Key) -> Arc<[KeyValue]> {
    key.labels()
        .map(|l| KeyValue::new(l.key().to_string(), l.value().to_string()))
        .collect()
}

struct FanCounter {
    prometheus: Counter,
    otel: Option<opentelemetry::metrics::Counter<u64>>,
    attrs: Arc<[KeyValue]>,
}

impl CounterFn for FanCounter {
    fn increment(&self, value: u64) {
        self.prometheus.increment(value);
        if let Some(c) = &self.otel {
            c.add(value, &self.attrs);
        }
    }

    fn absolute(&self, value: u64) {
        self.prometheus.absolute(value);
    }
}

struct FanGauge {
    prometheus: Gauge,
    otel: Option<opentelemetry::metrics::Gauge<f64>>,
    attrs: Arc<[KeyValue]>,
    value: Arc<AtomicU64>,
}

impl FanGauge {
    fn update(&self, f: impl Fn(f64) -> f64) {
        let mut current = self.value.load(Ordering::Relaxed);
        loop {
            let next = f(f64::from_bits(current));
            match self.value.compare_exchange_weak(
                current,
                next.to_bits(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if let Some(g) = &self.otel {
                        g.record(next, &self.attrs);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl GaugeFn for FanGauge {
    fn increment(&self, value: f64) {
        self.prometheus.increment(value);
        self.update(|v| v + value);
    }

    fn decrement(&self, value: f64) {
        self.prometheus.decrement(value);
        self.update(|v| v - value);
    }

    fn set(&self, value: f64) {
        self.prometheus.set(value);
        self.update(|_| value);
    }
}

struct FanHistogram {
    prometheus: Histogram,
    otel: Option<opentelemetry::metrics::Histogram<f64>>,
    attrs: Arc<[KeyValue]>,
}

impl HistogramFn for FanHistogram {
    fn record(&self, value: f64) {
        self.prometheus.record(value);
        if let Some(h) = &self.otel {
            h.record(value, &self.attrs);
        }
    }
}

impl Recorder for Fanout {
    fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(&key, unit, description.clone());
        self.prometheus.describe_counter(key, unit, description);
    }

    fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(&key, unit, description.clone());
        self.prometheus.describe_gauge(key, unit, description);
    }

    fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(&key, unit, description.clone());
        self.prometheus.describe_histogram(key, unit, description);
    }

    fn register_counter(&self, key: &Key, metadata: &Metadata<'_>) -> Counter {
        let target = self.otel_target(key);
        let otel = target.as_ref().map(|(name, description, unit, _, _)| {
            lock(&self.counters)
                .entry(name.clone())
                .or_insert_with(|| {
                    let mut b = self
                        .meter
                        .u64_counter(name.clone())
                        .with_description(description.clone());
                    if let Some(u) = unit {
                        b = b.with_unit(u.clone());
                    }
                    b.build()
                })
                .clone()
        });
        Counter::from_arc(Arc::new(FanCounter {
            prometheus: self.prometheus.register_counter(key, metadata),
            otel,
            attrs: target.map(|t| t.3).unwrap_or_else(|| Arc::new([])),
        }))
    }

    fn register_gauge(&self, key: &Key, metadata: &Metadata<'_>) -> Gauge {
        let target = self.otel_target(key);
        let otel = target.as_ref().map(|(name, description, unit, _, _)| {
            lock(&self.gauges)
                .entry(name.clone())
                .or_insert_with(|| {
                    let mut b = self
                        .meter
                        .f64_gauge(name.clone())
                        .with_description(description.clone());
                    if let Some(u) = unit {
                        b = b.with_unit(u.clone());
                    }
                    b.build()
                })
                .clone()
        });
        Gauge::from_arc(Arc::new(FanGauge {
            prometheus: self.prometheus.register_gauge(key, metadata),
            otel,
            attrs: target.map(|t| t.3).unwrap_or_else(|| Arc::new([])),
            value: lock(&self.gauge_values)
                .entry(key.clone())
                .or_insert_with(|| Arc::new(AtomicU64::new(0f64.to_bits())))
                .clone(),
        }))
    }

    fn register_histogram(&self, key: &Key, metadata: &Metadata<'_>) -> Histogram {
        let target = self.otel_target(key);
        let otel = target
            .as_ref()
            .map(|(name, description, unit, _, buckets)| {
                lock(&self.histograms)
                    .entry(name.clone())
                    .or_insert_with(|| {
                        let mut b = self
                            .meter
                            .f64_histogram(name.clone())
                            .with_description(description.clone());
                        if let Some(u) = unit {
                            b = b.with_unit(u.clone());
                        }
                        if let Some(buckets) = buckets {
                            b = b.with_boundaries(buckets.to_vec());
                        }
                        b.build()
                    })
                    .clone()
            });
        Histogram::from_arc(Arc::new(FanHistogram {
            prometheus: self.prometheus.register_histogram(key, metadata),
            otel,
            attrs: target.map(|t| t.3).unwrap_or_else(|| Arc::new([])),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader};

    #[test]
    fn gauges_keep_their_value_across_registrations() {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let prometheus = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = prometheus.handle();
        let fanout = Fanout::new(prometheus, &provider, Names::Prometheus);
        metrics::with_local_recorder(&fanout, || {
            for _ in 0..3 {
                metrics::gauge!("open_connections", "kind" => "ws").increment(1.0);
            }
            metrics::gauge!("open_connections", "kind" => "ws").decrement(1.0);
            metrics::counter!("jobs_total").increment(2);
            metrics::counter!("jobs_total").increment(3);
        });
        provider.force_flush().unwrap();
        let text = format!("{:?}", exporter.get_finished_metrics().unwrap());
        assert!(text.contains("open_connections"), "{text}");
        assert!(text.contains("value: 2.0"), "gauge is 3 - 1: {text}");
        assert!(text.contains("value: 5"), "counter sums deltas: {text}");
        let prom = handle.render();
        assert!(prom.contains("open_connections{kind=\"ws\"} 2"), "{prom}");
        assert!(prom.contains("jobs_total 5"), "{prom}");
    }

    fn export(names: Names, record: impl FnOnce()) -> (String, String) {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let prometheus = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = prometheus.handle();
        let fanout = Fanout::new(prometheus, &provider, names);
        metrics::with_local_recorder(&fanout, record);
        provider.force_flush().unwrap();
        (
            format!("{:?}", exporter.get_finished_metrics().unwrap()),
            handle.render(),
        )
    }

    fn http_metrics() {
        let server = [
            ("method", "GET".to_string()),
            ("route", "/orders/{id}".to_string()),
            ("status", "503".to_string()),
        ];
        metrics::counter!("http_server_requests_total", &server).increment(1);
        metrics::histogram!("http_server_request_duration_seconds", &server).record(0.2);
        let unmatched = [
            ("method", "GET".to_string()),
            ("route", "unmatched".to_string()),
            ("status", "404".to_string()),
        ];
        metrics::histogram!("http_server_request_duration_seconds", &unmatched).record(0.001);
        let client = [
            ("client", "payments".to_string()),
            ("method", "POST".to_string()),
            ("server_address", "payments.internal".to_string()),
            ("status", "none".to_string()),
            ("error_type", "timeout".to_string()),
        ];
        metrics::histogram!("http_client_request_duration_seconds", &client).record(1.5);
        metrics::counter!("orders_placed_total", "channel" => "web").increment(1);
    }

    #[test]
    fn http_metrics_use_semantic_conventions() {
        let (otel, prom) = export(Names::Semantic, http_metrics);
        for expected in [
            "http.server.request.duration",
            "http.request.method",
            "http.route",
            "/orders/{id}",
            "http.response.status_code",
            "error.type",
            "http.client.request.duration",
            "server.address",
            "payments.internal",
            "phurax.rest_client.name",
            "timeout",
            // Convention bucket boundaries.
            "0.075",
            // Other metrics keep their names.
            "orders_placed_total",
        ] {
            assert!(otel.contains(expected), "{expected} missing: {otel}");
        }
        for absent in [
            "http_server_requests_total",
            "http_server_request_duration_seconds",
            "http_client_request_duration_seconds",
            "unmatched",
        ] {
            assert!(!otel.contains(absent), "{absent} exported: {otel}");
        }
        // Prometheus is unchanged.
        for expected in [
            "http_server_requests_total",
            "http_server_request_duration_seconds",
            "http_client_request_duration_seconds",
        ] {
            assert!(prom.contains(expected), "{expected}: {prom}");
        }
    }

    #[test]
    fn gen_ai_metrics_use_semantic_conventions() {
        let (otel, prom) = export(Names::Semantic, || {
            let ok = [
                ("operation", "chat".to_string()),
                ("provider", "anthropic".to_string()),
                ("model", "claude-opus-5-5".to_string()),
                ("error_type", "none".to_string()),
            ];
            metrics::histogram!("gen_ai_client_operation_duration_seconds", &ok).record(3.0);
            let failed = [
                ("operation", "chat".to_string()),
                ("provider", "openai".to_string()),
                ("model", "llama3.3".to_string()),
                ("error_type", "unavailable".to_string()),
            ];
            metrics::histogram!("gen_ai_client_operation_duration_seconds", &failed).record(0.1);
            let tokens = [
                ("operation", "chat".to_string()),
                ("provider", "anthropic".to_string()),
                ("model", "claude-opus-5-5".to_string()),
                ("token_type", "input".to_string()),
            ];
            metrics::histogram!("gen_ai_client_token_usage", &tokens).record(1200.0);
        });
        for expected in [
            "gen_ai.client.operation.duration",
            "gen_ai.client.token.usage",
            "gen_ai.operation.name",
            "gen_ai.provider.name",
            "gen_ai.request.model",
            "claude-opus-5-5",
            "gen_ai.token.type",
            "error.type",
            "unavailable",
            // Convention bucket boundaries.
            "81.92",
            "67108864",
        ] {
            assert!(otel.contains(expected), "{expected} missing: {otel}");
        }
        assert!(!otel.contains("\"none\""), "{otel}");
        assert!(!otel.contains("gen_ai_client_token_usage"), "{otel}");
        assert!(prom.contains("gen_ai_client_token_usage"), "{prom}");
    }

    #[test]
    fn messaging_metrics_use_semantic_conventions() {
        let (otel, prom) = export(Names::Semantic, || {
            let send = [
                ("system", "kafka".to_string()),
                ("operation", "send".to_string()),
                ("destination", "orders.placed".to_string()),
                ("error_type", "none".to_string()),
            ];
            metrics::histogram!("messaging_client_operation_duration_seconds", &send).record(0.01);
            metrics::counter!("messaging_client_sent_messages_total", &send).increment(1);
            let process = [
                ("system", "kafka".to_string()),
                ("operation", "process".to_string()),
                ("destination", "other".to_string()),
                ("handler", "Shipping::on_order".to_string()),
                ("error_type", "decode".to_string()),
            ];
            metrics::histogram!("messaging_process_duration_seconds", &process).record(0.2);
            metrics::counter!("messaging_client_consumed_messages_total", &process).increment(1);
        });
        for expected in [
            "messaging.client.operation.duration",
            "messaging.client.sent.messages",
            "messaging.process.duration",
            "messaging.client.consumed.messages",
            "messaging.system",
            "messaging.operation.name",
            "messaging.destination.name",
            "orders.placed",
            "phurax.messaging.handler",
            "error.type",
            "decode",
        ] {
            assert!(otel.contains(expected), "{expected} missing: {otel}");
        }
        // `other` is not a destination name.
        assert!(!otel.contains("\"other\""), "{otel}");
        assert!(
            !otel.contains("messaging_process_duration_seconds"),
            "{otel}"
        );
        assert!(
            prom.contains("messaging_process_duration_seconds"),
            "{prom}"
        );
    }

    #[test]
    fn prometheus_names_on_request() {
        let (otel, _) = export(Names::Prometheus, http_metrics);
        assert!(otel.contains("http_server_requests_total"), "{otel}");
        assert!(
            otel.contains("http_server_request_duration_seconds"),
            "{otel}"
        );
        assert!(!otel.contains("http.server.request.duration"), "{otel}");
    }
}

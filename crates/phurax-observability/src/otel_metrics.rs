//! OpenTelemetry metrics next to Prometheus: every metric recorded with the
//! `metrics` crate (Phurax's own and the application's) goes to
//! `/q/metrics` *and* to the OTLP collector.
//!
//! ```toml
//! [otel]
//! endpoint = "http://otel-collector:4318"
//! metrics = true                 # default: on when export is on
//! metrics_interval_secs = 60
//! ```
//!
//! Names and labels are kept as they are (`http_server_requests_total` with
//! `method`, `route`, `status`). Counters, gauges and histograms are
//! supported; `absolute` counter values are not forwarded to OpenTelemetry.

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
    counters: Mutex<HashMap<String, opentelemetry::metrics::Counter<u64>>>,
    gauges: Mutex<HashMap<String, opentelemetry::metrics::Gauge<f64>>>,
    /// Current value per gauge and label set: `gauge!` registers a new
    /// handle on every call, so the value must outlive the handle.
    gauge_values: Mutex<HashMap<Key, Arc<AtomicU64>>>,
    histograms: Mutex<HashMap<String, opentelemetry::metrics::Histogram<f64>>>,
    descriptions: Mutex<HashMap<String, (SharedString, Option<Unit>)>>,
}

impl Fanout {
    pub(crate) fn new(prometheus: PrometheusRecorder, provider: &SdkMeterProvider) -> Self {
        Self {
            prometheus,
            meter: provider.meter("phurax"),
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
    otel: opentelemetry::metrics::Counter<u64>,
    attrs: Arc<[KeyValue]>,
}

impl CounterFn for FanCounter {
    fn increment(&self, value: u64) {
        self.prometheus.increment(value);
        self.otel.add(value, &self.attrs);
    }

    fn absolute(&self, value: u64) {
        self.prometheus.absolute(value);
    }
}

struct FanGauge {
    prometheus: Gauge,
    otel: opentelemetry::metrics::Gauge<f64>,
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
                    self.otel.record(next, &self.attrs);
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
    otel: opentelemetry::metrics::Histogram<f64>,
    attrs: Arc<[KeyValue]>,
}

impl HistogramFn for FanHistogram {
    fn record(&self, value: f64) {
        self.prometheus.record(value);
        self.otel.record(value, &self.attrs);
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
        let name = key.name().to_string();
        let otel = lock(&self.counters)
            .entry(name.clone())
            .or_insert_with(|| {
                let (description, unit) = self.description(&name);
                let mut b = self.meter.u64_counter(name).with_description(description);
                if let Some(u) = unit {
                    b = b.with_unit(u);
                }
                b.build()
            })
            .clone();
        Counter::from_arc(Arc::new(FanCounter {
            prometheus: self.prometheus.register_counter(key, metadata),
            otel,
            attrs: attributes(key),
        }))
    }

    fn register_gauge(&self, key: &Key, metadata: &Metadata<'_>) -> Gauge {
        let name = key.name().to_string();
        let otel = lock(&self.gauges)
            .entry(name.clone())
            .or_insert_with(|| {
                let (description, unit) = self.description(&name);
                let mut b = self.meter.f64_gauge(name).with_description(description);
                if let Some(u) = unit {
                    b = b.with_unit(u);
                }
                b.build()
            })
            .clone();
        Gauge::from_arc(Arc::new(FanGauge {
            prometheus: self.prometheus.register_gauge(key, metadata),
            otel,
            attrs: attributes(key),
            value: lock(&self.gauge_values)
                .entry(key.clone())
                .or_insert_with(|| Arc::new(AtomicU64::new(0f64.to_bits())))
                .clone(),
        }))
    }

    fn register_histogram(&self, key: &Key, metadata: &Metadata<'_>) -> Histogram {
        let name = key.name().to_string();
        let otel = lock(&self.histograms)
            .entry(name.clone())
            .or_insert_with(|| {
                let (description, unit) = self.description(&name);
                let mut b = self.meter.f64_histogram(name).with_description(description);
                if let Some(u) = unit {
                    b = b.with_unit(u);
                }
                b.build()
            })
            .clone();
        Histogram::from_arc(Arc::new(FanHistogram {
            prometheus: self.prometheus.register_histogram(key, metadata),
            otel,
            attrs: attributes(key),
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
        let fanout = Fanout::new(prometheus, &provider);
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
}

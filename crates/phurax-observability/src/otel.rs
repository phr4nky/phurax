//! OpenTelemetry: spans and log events from `tracing`, exported via
//! OTLP/HTTP.
//!
//! ```toml
//! [otel]
//! endpoint = "http://otel-collector:4318"   # or OTEL_EXPORTER_OTLP_ENDPOINT
//! service_name = "orders"                   # or OTEL_SERVICE_NAME; default "phurax"
//! sample_ratio = 0.25                       # of new traces; trusted callers' decisions are kept
//! trust_incoming_context = "trusted_proxies" # whose traceparent is continued (see below)
//! logs = true                               # export log events (default: with export)
//! logs_level = "info"                       # least severe level exported (default: log.level)
//! allow_plaintext = false                   # prod: allow an http:// collector off this host
//! ```
//!
//! Log records carry the trace and span id of the request they belong to,
//! so a collector links them to its trace. Audit events (`phurax::audit`)
//! are always exported at `info`. Events of the exporter's own HTTP stack
//! and of the OpenTelemetry SDK are never exported: a log about an export
//! would be exported again.
//!
//! Export starts when an endpoint is configured (or `enabled = true`);
//! collector credentials go in `OTEL_EXPORTER_OTLP_HEADERS`, never in
//! `phurax.toml`. In prod the collector must be reached over `https://`
//! (or `http://` on this host: `localhost`, `127.0.0.1`, `[::1]`, a sidecar):
//! log export carries audit events, and the headers carry the collector's
//! credentials. Set `allow_plaintext = true` for a collector in a network
//! you trust to be private. The exporter follows no redirects, which would
//! carry those credentials and the batch elsewhere. Only W3C trace context (`traceparent`, `tracestate`) is
//! read from requests – no baggage, so callers cannot inject attributes.
//!
//! A request continues the caller's trace (trace id and sampling decision)
//! only if `trust_incoming_context` allows it: `"trusted_proxies"` (default)
//! for requests whose peer is listed in `http.rate_limit.trusted_proxies`,
//! `"always"` for every caller (services that only other services of the
//! same system reach), `"never"` for none. Behind a trusted proxy, only
//! requests the proxy did not forward for an outside client continue the
//! trace: the proxy must say whom it forwards for (`X-Forwarded-For` or
//! `Forwarded: for=`), and every hop named must be a trusted proxy too.
//! When a hop is an outside client, or the request names none (a proxy
//! that does not add these headers could be forwarding anyone's
//! `traceparent`), it is not continued. Any other request starts a new
//! trace, sampled by `sample_ratio`, with a link to the trace it named – so
//! an anonymous client can neither force its requests to be recorded (or
//! not recorded) nor attach them to another trace.
//!
//! This relies on the trusted proxy writing these headers itself: it must
//! append the address it received the request from (or replace what the
//! client sent). A proxy that passes a client's `X-Forwarded-For`,
//! `Forwarded` and `traceparent` on unchanged lets that client name trusted
//! hops itself and so continue its own trace; the server cannot tell such
//! a request from one the proxy forwarded for a trusted service. Fix it at
//! the proxy (append or overwrite `X-Forwarded-For`, or drop `traceparent`
//! and `tracestate` from outside requests), or use `"never"`.

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogBatch, LogExporter, SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use phurax_core::{Config, Error, Result};
use phurax_http::http::HeaderMap;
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
    /// Export log events (default: when export is on).
    pub logs: Option<bool>,
    /// Least severe level exported as logs (default: `log.level`).
    pub logs_level: Option<String>,
    /// Whose incoming `traceparent` a request continues: `trusted_proxies`
    /// (default; peers in `http.rate_limit.trusted_proxies`), `always` or
    /// `never`.
    pub trust_incoming_context: Option<String>,
    /// In prod, allow an `http://` collector that is not on this host
    /// (default false).
    pub allow_plaintext: Option<bool>,
}

/// Whose incoming W3C trace context a request span continues
/// (`otel.trust_incoming_context`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IncomingContext {
    /// Every caller (the behaviour of plain OpenTelemetry).
    Always,
    /// Only a peer in `http.rate_limit.trusted_proxies`.
    TrustedProxies(Vec<phurax_core::IpNet>),
    /// No caller: every request starts a new trace.
    Never,
}

impl IncomingContext {
    pub(crate) fn load(config: &Config) -> Result<Self> {
        let cfg: OtelConfig = config.get_section("otel")?;
        match cfg.trust_incoming_context.as_deref() {
            None | Some("trusted_proxies") => Ok(Self::TrustedProxies(
                phurax_core::net::trusted_proxies(config)?,
            )),
            Some("always") => Ok(Self::Always),
            Some("never") => Ok(Self::Never),
            Some(other) => Err(Error::config(format!(
                "otel.trust_incoming_context: `{other}` is not one of \"trusted_proxies\" (default: \
                 continue the trace of peers in http.rate_limit.trusted_proxies), \"always\" or \"never\""
            ))),
        }
    }

    /// Whether a request from `peer` (the socket address, not a forwarded
    /// one: it is the hop that wrote the header) may continue its trace.
    /// Behind a trusted proxy only if the request did not come from an
    /// outside client: it must name its hops (`X-Forwarded-For` or
    /// `Forwarded: for=`; a proxy that adds neither could be passing on
    /// anyone's `traceparent`), and every hop must be a trusted proxy too.
    pub(crate) fn trusts(&self, peer: Option<std::net::IpAddr>, headers: &HeaderMap) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::TrustedProxies(trusted) => {
                let is_trusted =
                    |ip: std::net::IpAddr| phurax_core::net::is_trusted_proxy(trusted, ip);
                if !peer.is_some_and(is_trusted) {
                    return false;
                }
                let mut hops = 0usize;
                let mut all_trusted = true;
                let mut hop = |ip: Option<std::net::IpAddr>| {
                    hops += 1;
                    all_trusted &= ip.is_some_and(is_trusted);
                };
                for value in headers.get_all("x-forwarded-for") {
                    let Ok(v) = value.to_str() else {
                        return false;
                    };
                    v.split(',')
                        .map(str::trim)
                        .filter(|e| !e.is_empty())
                        .for_each(|e| hop(forwarded_ip(e)));
                }
                for value in headers.get_all("forwarded") {
                    let Ok(v) = value.to_str() else {
                        return false;
                    };
                    for element in v.split(',') {
                        for pair in element.split(';') {
                            let Some((k, v)) = pair.trim().split_once('=') else {
                                continue;
                            };
                            if k.trim().eq_ignore_ascii_case("for") {
                                hop(forwarded_ip(v.trim().trim_matches('"')));
                            }
                        }
                    }
                }
                hops > 0 && all_trusted
            }
        }
    }
}

/// One `X-Forwarded-For` entry: `ip`, `ip:port`, `[v6]` or `[v6]:port`.
fn forwarded_ip(entry: &str) -> Option<std::net::IpAddr> {
    if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    if let Ok(addr) = entry.parse::<std::net::SocketAddr>() {
        return Some(addr.ip());
    }
    entry
        .strip_prefix('[')
        .and_then(|e| e.strip_suffix(']'))
        .and_then(|e| e.parse::<std::net::Ipv6Addr>().ok())
        .map(std::net::IpAddr::V6)
}

/// Targets whose events are never exported as logs: the exporter's HTTP
/// stack and the SDK itself.
pub(crate) const LOG_EXCLUDED: &[&str] = &[
    "opentelemetry",
    "opentelemetry_sdk",
    "opentelemetry_otlp",
    "opentelemetry_http",
    "opentelemetry_appender_tracing",
    "hyper",
    "hyper_util",
    "reqwest",
    "h2",
    "rustls",
];

/// The HTTP client for the collector: the certificate authorities and the
/// egress proxy of `[network]`, the export timeout (`otel.timeout_secs`)
/// and no redirects. A redirect would carry the collector credentials of
/// `OTEL_EXPORTER_OTLP_HEADERS` (custom headers, which reqwest keeps across
/// hosts) and the batch to another host, possibly over plain `http`. The
/// exporter's own client follows up to ten.
pub(crate) fn http_client(config: &Config) -> Result<reqwest::Client> {
    let cfg: OtelConfig = config.get_section("otel")?;
    let network = phurax_core::NetworkConfig::load(config)?;
    network
        .apply(reqwest::Client::builder())?
        .timeout(Duration::from_secs(cfg.timeout_secs.unwrap_or(10)))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| {
            Error::config(format!(
                "the HTTP client for the OpenTelemetry collector could not be built (check [network]): {e}"
            ))
        })
}

/// Whether OTLP export is on (configured endpoint, environment or
/// `enabled`).
fn export_on(cfg: &OtelConfig) -> bool {
    let env_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
        .ok();
    cfg.enabled
        .unwrap_or(cfg.endpoint.is_some() || env_endpoint.is_some())
}

/// Whether OTLP metric export is on: `otel.metrics` (default on) and a
/// configured endpoint, `OTEL_EXPORTER_OTLP_ENDPOINT`,
/// `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` or `enabled`.
pub(crate) fn metrics_export_on(cfg: &OtelConfig, env: &dyn Fn(&str) -> Option<String>) -> bool {
    let env_endpoint =
        env("OTEL_EXPORTER_OTLP_ENDPOINT").or_else(|| env("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"));
    cfg.enabled
        .unwrap_or(cfg.endpoint.is_some() || env_endpoint.is_some())
        && cfg.metrics.unwrap_or(true)
}

/// Checks `[otel]` without creating anything.
pub(crate) fn validate(config: &Config) -> Result<()> {
    validate_env(config, &|name| std::env::var(name).ok())
}

/// [`validate`] with the environment variables `env` gives.
fn validate_env(config: &Config, env: &dyn Fn(&str) -> Option<String>) -> Result<()> {
    let cfg: OtelConfig = config.get_section("otel")?;
    IncomingContext::load(config)?;
    // Set either way: incoming trace ids are kept in logs and passed on.
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    // Traces and logs, or metrics (which their own endpoint variable can
    // turn on alone).
    if !export_on(&cfg) && !metrics_export_on(&cfg, env) {
        return Ok(());
    }
    if !(0.0..=1.0).contains(&cfg.sample_ratio.unwrap_or(1.0)) {
        return Err(Error::config(
            "otel.sample_ratio must be between 0.0 and 1.0",
        ));
    }
    if let Some(level) = &cfg.logs_level
        && level.parse::<tracing::Level>().is_err()
    {
        return Err(Error::config(format!(
            "otel.logs_level: `{level}` is not a level (trace, debug, info, warn, error)"
        )));
    }
    check_endpoint(&cfg)?;
    if !config.profile().is_dev_or_test() && !cfg.allow_plaintext.unwrap_or(false) {
        let env = |name: &str| env(name).map(|v| (name.to_string(), v));
        let endpoints = cfg
            .endpoint
            .clone()
            .map(|e| ("otel.endpoint".to_string(), e))
            .into_iter()
            .chain(env("OTEL_EXPORTER_OTLP_ENDPOINT"))
            .chain(env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
            .chain(env("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"))
            .chain(env("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"));
        for (source, endpoint) in endpoints {
            check_transport(&source, &endpoint)?;
        }
    }
    Ok(())
}

fn check_endpoint(cfg: &OtelConfig) -> Result<()> {
    if let Some(e) = &cfg.endpoint
        && !(e.starts_with("http://") || e.starts_with("https://"))
    {
        return Err(Error::config(format!(
            "otel.endpoint must be an http(s) URL of an OTLP/HTTP collector, e.g. http://localhost:4318 (got `{e}`)"
        )));
    }
    Ok(())
}

/// In prod: `https://`, or `http://` to this host only. Spans and logs
/// (audit events) and the collector credentials of
/// `OTEL_EXPORTER_OTLP_HEADERS` would otherwise cross the network in clear.
fn check_transport(source: &str, endpoint: &str) -> Result<()> {
    // Parsed exactly as reqwest parses it when it sends: a hand-made split
    // of the authority would disagree on `\`, tabs or a missing `//`.
    let Ok(url) = reqwest::Url::parse(endpoint.trim()) else {
        return Err(Error::config(format!(
            "{source} is not a URL of an OTLP/HTTP collector, e.g. https://otel-collector:4318"
        )));
    };
    if url.scheme() != "http" {
        return Ok(());
    }
    // Lowercase, IPv4 in dotted form, IPv6 in brackets.
    let host = url.host_str().unwrap_or_default();
    if matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        return Ok(());
    }
    Err(Error::config(format!(
        "{source}: `http://{host}` sends spans, log events (audit events included) and the \
         collector credentials unencrypted; use https:// for a collector off this host, or set \
         otel.allow_plaintext = true if the network to it is private"
    )))
}

/// Runs every export with telemetry suppressed: events that the exporter's
/// HTTP client logs while sending a batch are dropped instead of becoming
/// the next batch (a feedback loop at `debug` or `trace`).
#[derive(Debug)]
struct QuietExporter<E>(E);

impl<E: LogExporter> LogExporter for QuietExporter<E> {
    fn export(
        &self,
        batch: LogBatch<'_>,
    ) -> impl std::future::Future<Output = OTelSdkResult> + Send {
        use opentelemetry::context::FutureExt as _;
        self.0
            .export(batch)
            .with_context(opentelemetry::Context::current().with_telemetry_suppressed())
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn event_enabled(
        &self,
        level: opentelemetry::logs::Severity,
        target: &str,
        name: Option<&str>,
    ) -> bool {
        self.0.event_enabled(level, target, name)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.0.set_resource(resource);
    }
}

/// The `tracing` layer that turns events into log records.
pub(crate) type LogLayer = OpenTelemetryTracingBridge<SdkLoggerProvider, SdkLogger>;

static LOG_PROVIDER: OnceLock<Mutex<Option<SdkLoggerProvider>>> = OnceLock::new();

fn log_provider_slot() -> &'static Mutex<Option<SdkLoggerProvider>> {
    LOG_PROVIDER.get_or_init(|| Mutex::new(None))
}

/// The layer that exports log events, and the configured `logs_level`, or
/// `None` when log export is off.
pub(crate) fn log_layer(config: &Config) -> Result<Option<(LogLayer, Option<String>)>> {
    let cfg: OtelConfig = config.get_section("otel")?;
    // Endpoint and level are checked by `validate`.
    if !export_on(&cfg) || !cfg.logs.unwrap_or(true) {
        return Ok(None);
    }
    let mut exporter = opentelemetry_otlp::LogExporter::builder()
        .with_http()
        .with_timeout(Duration::from_secs(cfg.timeout_secs.unwrap_or(10)))
        .with_headers(Default::default());
    if let Some(endpoint) = &cfg.endpoint {
        exporter = exporter.with_endpoint(format!("{}/v1/logs", endpoint.trim_end_matches('/')));
    }
    exporter = exporter.with_http_client(http_client(config)?);
    let exporter = exporter
        .build()
        .map_err(|e| Error::config(format!("OpenTelemetry log exporter: {e}")))?;
    let processor =
        opentelemetry_sdk::logs::log_processor_with_async_runtime::BatchLogProcessor::builder(
            QuietExporter(exporter),
            opentelemetry_sdk::runtime::Tokio,
        )
        .build();
    let provider = SdkLoggerProvider::builder()
        .with_log_processor(CutLogs::new(processor))
        .with_resource(resource(&cfg))
        .build();
    let layer = OpenTelemetryTracingBridge::new(&provider);
    *log_provider_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(provider);
    Ok(Some((layer, cfg.logs_level.clone())))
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
    if !export_on(&cfg) {
        return Ok(None);
    }
    // Checked by `validate`.
    let ratio = cfg.sample_ratio.unwrap_or(1.0);
    let mut exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_timeout(Duration::from_secs(cfg.timeout_secs.unwrap_or(10)))
        .with_headers(Default::default());
    if let Some(endpoint) = &cfg.endpoint {
        exporter = exporter.with_endpoint(format!("{}/v1/traces", endpoint.trim_end_matches('/')));
    }
    exporter = exporter.with_http_client(http_client(config)?);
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
        .with_span_processor(CutSpans(processor))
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

/// Sends buffered spans and log records (called on shutdown).
pub fn flush() {
    let logs = log_provider_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(p) = logs
        && let Err(e) = p.force_flush()
    {
        eprintln!("phurax: could not export the last log records: {e}");
    }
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

/// Continues the caller's trace (W3C `traceparent`) in `span` if `incoming`
/// trusts `peer`; otherwise the span starts a new trace and only links to
/// the one the caller named.
pub(crate) fn set_parent_from(
    span: &tracing::Span,
    headers: &HeaderMap,
    peer: Option<std::net::IpAddr>,
    incoming: &IncomingContext,
) {
    use opentelemetry::trace::TraceContextExt as _;
    if !headers.contains_key("traceparent") {
        return;
    }
    let parent = TraceContextPropagator::new().extract(&HeaderExtractor(headers));
    if incoming.trusts(peer, headers) {
        let _ = span.set_parent(parent);
    } else {
        let named = parent.span().span_context().clone();
        if named.is_valid() {
            span.add_link(named);
        }
    }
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
/// request: the counterpart of [`current_trace_headers`]. Only for headers
/// of a sender you trust (its trace id and sampling decision are taken);
/// otherwise use [`continue_trace_from`]. Call it right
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
    let _ = span.set_parent(extract(headers));
}

/// For a sender whose trace context is not trusted (a message from a queue
/// anyone may publish to): `span` starts a new trace (with its own sampling
/// decision) and only links to the trace named in `headers`, so the sender
/// can neither join a trace of its choice nor force or suppress sampling.
/// Call it where [`continue_trace`] would be called.
pub fn link_trace<'a>(span: &tracing::Span, headers: impl IntoIterator<Item = (&'a str, &'a str)>) {
    use opentelemetry::trace::TraceContextExt as _;
    let named = extract(headers).span().span_context().clone();
    if named.is_valid() {
        span.add_link(named);
    }
}

fn extract<'a>(headers: impl IntoIterator<Item = (&'a str, &'a str)>) -> opentelemetry::Context {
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
    TraceContextPropagator::new().extract(&map)
}

/// [`continue_trace`] if `trusted`, else `span` starts a new trace (sampled
/// by this service) with a link to the one the headers name: a sender that
/// is not trusted can neither force its messages to be recorded (or not)
/// nor attach them to another trace. For message consumers and other
/// transports with the trust rule of HTTP (`trust_incoming_context`).
pub fn continue_trace_from<'a>(
    span: &tracing::Span,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    trusted: bool,
) {
    use opentelemetry::trace::TraceContextExt as _;
    if trusted {
        continue_trace(span, headers);
        return;
    }
    let map: Vec<(String, String)> = headers
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    let mut h = HeaderMap::new();
    for (k, v) in &map {
        if let (Ok(name), Ok(value)) = (
            phurax_http::http::HeaderName::from_bytes(k.as_bytes()),
            phurax_http::http::HeaderValue::from_str(v),
        ) {
            h.append(name, value);
        }
    }
    let parent = TraceContextPropagator::new().extract(&HeaderExtractor(&h));
    let named = parent.span().span_context().clone();
    if named.is_valid() {
        span.add_link(named);
    }
}

/// The longest string a queued log record or span keeps (bytes), as the
/// audit trail and security events cut theirs: a record waits in the
/// export queue (2048 of them) while the collector is slow or down, and
/// request-derived fields (a path of up to 64 KiB) would otherwise make
/// the queue hold that much each.
const MAX_QUEUED_STRING: usize = 2048;

/// `text` cut to [`MAX_QUEUED_STRING`] bytes at a character boundary, with
/// `…` to show it was cut.
fn cut(text: &str) -> Option<String> {
    if text.len() <= MAX_QUEUED_STRING {
        return None;
    }
    let mut end = MAX_QUEUED_STRING;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}…", &text[..end]))
}

/// Cuts every string of a log value; `true` if one was cut.
fn cut_any(value: &mut opentelemetry::logs::AnyValue) -> bool {
    use opentelemetry::logs::AnyValue;
    match value {
        AnyValue::String(s) => match cut(s.as_str()) {
            Some(c) => {
                *s = c.into();
                true
            }
            None => false,
        },
        AnyValue::Bytes(b) if b.len() > MAX_QUEUED_STRING => {
            b.truncate(MAX_QUEUED_STRING);
            true
        }
        AnyValue::ListAny(items) => items.iter_mut().fold(false, |c, v| cut_any(v) | c),
        AnyValue::Map(map) => map.values_mut().fold(false, |c, v| cut_any(v) | c),
        _ => false,
    }
}

fn any_too_long(value: &opentelemetry::logs::AnyValue) -> bool {
    use opentelemetry::logs::AnyValue;
    match value {
        AnyValue::String(s) => s.as_str().len() > MAX_QUEUED_STRING,
        AnyValue::Bytes(b) => b.len() > MAX_QUEUED_STRING,
        AnyValue::ListAny(items) => items.iter().any(any_too_long),
        AnyValue::Map(map) => map.values().any(any_too_long),
        _ => false,
    }
}

/// Cuts the strings of every log record before the batch processor queues
/// it (see [`MAX_QUEUED_STRING`]).
#[derive(Debug)]
struct CutLogs<P> {
    inner: P,
    /// An empty record, for one whose attributes must be cut: the SDK has
    /// no way to change an attribute in place.
    empty: opentelemetry_sdk::logs::SdkLogRecord,
}

impl<P> CutLogs<P> {
    fn new(inner: P) -> Self {
        use opentelemetry::logs::{Logger as _, LoggerProvider as _};
        let empty = SdkLoggerProvider::builder()
            .build()
            .logger("phurax")
            .create_log_record();
        Self { inner, empty }
    }

    fn cut_record(&self, data: &mut opentelemetry_sdk::logs::SdkLogRecord) {
        use opentelemetry::logs::LogRecord as _;
        if let Some(body) = data.body()
            && any_too_long(body)
        {
            let mut body = body.clone();
            cut_any(&mut body);
            data.set_body(body);
        }
        if !data.attributes_iter().any(|(_, v)| any_too_long(v)) {
            return;
        }
        let mut out = self.empty.clone();
        if let Some(name) = data.event_name() {
            out.set_event_name(name);
        }
        if let Some(target) = data.target() {
            out.set_target(target.clone());
        }
        if let Some(t) = data.timestamp() {
            out.set_timestamp(t);
        }
        if let Some(t) = data.observed_timestamp() {
            out.set_observed_timestamp(t);
        }
        if let Some(t) = data.severity_text() {
            out.set_severity_text(t);
        }
        if let Some(n) = data.severity_number() {
            out.set_severity_number(n);
        }
        if let Some(body) = data.body() {
            out.set_body(body.clone());
        }
        if let Some(c) = data.trace_context() {
            out.set_trace_context(c.trace_id, c.span_id, c.trace_flags);
        }
        for (key, value) in data.attributes_iter() {
            let mut value = value.clone();
            cut_any(&mut value);
            out.add_attribute(key.clone(), value);
        }
        *data = out;
    }
}

impl<P: opentelemetry_sdk::logs::LogProcessor> opentelemetry_sdk::logs::LogProcessor
    for CutLogs<P>
{
    fn emit(
        &self,
        data: &mut opentelemetry_sdk::logs::SdkLogRecord,
        scope: &opentelemetry::InstrumentationScope,
    ) {
        self.cut_record(data);
        self.inner.emit(data, scope);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn event_enabled(
        &self,
        level: opentelemetry::logs::Severity,
        target: &str,
        name: Option<&str>,
    ) -> bool {
        self.inner.event_enabled(level, target, name)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// Cuts every string of a span attribute value.
fn cut_value(value: &mut opentelemetry::Value) {
    use opentelemetry::{Array, Value};
    match value {
        Value::String(s) => {
            if let Some(c) = cut(s.as_str()) {
                *s = c.into();
            }
        }
        Value::Array(Array::String(items)) => {
            for s in items {
                if let Some(c) = cut(s.as_str()) {
                    *s = c.into();
                }
            }
        }
        _ => {}
    }
}

/// Cuts the strings of every span (attributes, event names and attributes)
/// before the batch processor queues it (see [`MAX_QUEUED_STRING`]).
#[derive(Debug)]
struct CutSpans<P>(P);

impl<P: opentelemetry_sdk::trace::SpanProcessor> opentelemetry_sdk::trace::SpanProcessor
    for CutSpans<P>
{
    fn on_start(&self, span: &mut opentelemetry_sdk::trace::Span, cx: &opentelemetry::Context) {
        self.0.on_start(span, cx);
    }

    fn on_end(&self, mut span: opentelemetry_sdk::trace::SpanData) {
        if let Some(c) = cut(&span.name) {
            span.name = c.into();
        }
        for kv in &mut span.attributes {
            cut_value(&mut kv.value);
        }
        for event in &mut span.events.events {
            if let Some(c) = cut(&event.name) {
                event.name = c.into();
            }
            for kv in &mut event.attributes {
                cut_value(&mut kv.value);
            }
        }
        for link in &mut span.links.links {
            for kv in &mut link.attributes {
                cut_value(&mut kv.value);
            }
        }
        self.0.on_end(span);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.0.set_resource(resource);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        Config::from_toml_str(text, phurax_core::Profile::Prod).unwrap()
    }

    /// Keeps what reaches it, as the batch processor's queue would.
    #[derive(Debug, Default, Clone)]
    struct Kept {
        logs: std::sync::Arc<Mutex<Vec<opentelemetry_sdk::logs::SdkLogRecord>>>,
        spans: std::sync::Arc<Mutex<Vec<opentelemetry_sdk::trace::SpanData>>>,
    }

    impl opentelemetry_sdk::logs::LogProcessor for Kept {
        fn emit(
            &self,
            data: &mut opentelemetry_sdk::logs::SdkLogRecord,
            _: &opentelemetry::InstrumentationScope,
        ) {
            self.logs.lock().unwrap().push(data.clone());
        }
        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }
        fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    impl opentelemetry_sdk::trace::SpanProcessor for Kept {
        fn on_start(&self, _: &mut opentelemetry_sdk::trace::Span, _: &opentelemetry::Context) {}
        fn on_end(&self, span: opentelemetry_sdk::trace::SpanData) {
            self.spans.lock().unwrap().push(span);
        }
        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }
        fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    /// F-027: log records and spans hold request-derived strings cut to
    /// 2048 bytes while they wait for the collector; the rest stays.
    #[test]
    fn queued_records_keep_strings_cut() {
        use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _};
        use opentelemetry::trace::{Span as _, Tracer as _};
        let long = format!("/{}", "é".repeat(40_000));
        let kept = Kept::default();
        let provider = SdkLoggerProvider::builder()
            .with_log_processor(CutLogs::new(kept.clone()))
            .build();
        let logger = provider.logger("t");
        let mut record = logger.create_log_record();
        record.set_body(AnyValue::String(long.clone().into()));
        record.set_severity_text("WARN");
        record.add_attribute("path", long.clone());
        record.add_attribute("status", 429i64);
        logger.emit(record);
        let logs = kept.logs.lock().unwrap();
        let r = &logs[0];
        let size = |v: &AnyValue| match v {
            AnyValue::String(s) => s.as_str().len(),
            _ => 0,
        };
        assert!(size(r.body().unwrap()) <= MAX_QUEUED_STRING + 3);
        assert_eq!(r.severity_text(), Some("WARN"));
        let attrs: Vec<_> = r.attributes_iter().collect();
        assert_eq!(attrs.len(), 2);
        assert!(
            size(&attrs[0].1) <= MAX_QUEUED_STRING + 3,
            "{}",
            size(&attrs[0].1)
        );
        assert!(matches!(attrs[0].1, AnyValue::String(ref s) if s.as_str().starts_with("/é")));
        assert_eq!(attrs[1].1, AnyValue::Int(429));
        drop(logs);

        let provider = SdkTracerProvider::builder()
            .with_span_processor(CutSpans(kept.clone()))
            .build();
        let tracer = provider.tracer("t");
        let mut span = tracer.start("request");
        span.set_attribute(opentelemetry::KeyValue::new("path", long.clone()));
        span.add_event(long.clone(), vec![opentelemetry::KeyValue::new("p", long)]);
        span.end();
        let spans = kept.spans.lock().unwrap();
        let s = &spans[0];
        assert!(s.attributes[0].value.as_str().len() <= MAX_QUEUED_STRING + 3);
        assert!(s.events.events[0].name.len() <= MAX_QUEUED_STRING + 3);
        assert!(s.events.events[0].attributes[0].value.as_str().len() <= MAX_QUEUED_STRING + 3);
    }

    #[test]
    fn incoming_context_is_trusted_only_from_trusted_proxies_by_default() {
        let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let client: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let default = IncomingContext::load(&config("")).unwrap();
        let none = HeaderMap::new();
        assert!(!default.trusts(Some(client), &none));
        assert!(!default.trusts(Some(proxy), &none));
        assert!(!default.trusts(None, &none));
        let behind = IncomingContext::load(&config(
            "[http.rate_limit]\ntrusted_proxies = [\"10.0.0.1\"]\n",
        ))
        .unwrap();
        let inside = {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", "10.0.0.1".parse().unwrap());
            h
        };
        assert!(behind.trusts(Some(proxy), &inside));
        // An IPv4-mapped peer is the same proxy.
        assert!(behind.trusts(Some("::ffff:10.0.0.1".parse().unwrap()), &inside));
        assert!(!behind.trusts(Some(client), &none));
        assert!(!behind.trusts(Some(client), &inside));
        let always =
            IncomingContext::load(&config("[otel]\ntrust_incoming_context = \"always\"\n"))
                .unwrap();
        assert!(always.trusts(Some(client), &none) && always.trusts(None, &none));
        let never = IncomingContext::load(&config(
            "[otel]\ntrust_incoming_context = \"never\"\n[http.rate_limit]\ntrusted_proxies = [\"10.0.0.1\"]\n",
        ))
        .unwrap();
        assert!(!never.trusts(Some(proxy), &none));
        let err = IncomingContext::load(&config("[otel]\ntrust_incoming_context = \"yes\"\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("trusted_proxies") && err.contains("always"),
            "{err}"
        );
        assert!(validate(&config("[otel]\ntrust_incoming_context = \"yes\"\n")).is_err());
    }

    #[test]
    fn a_proxy_forwarding_an_outside_client_is_not_trusted() {
        let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let behind = IncomingContext::load(&config(
            "[http.rate_limit]\ntrusted_proxies = [\"10.0.0.1\", \"10.0.0.2\"]\n",
        ))
        .unwrap();
        let xff = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", v.parse().unwrap());
            h
        };
        // A client on the Internet, its traceparent passed on by the proxy.
        assert!(!behind.trusts(Some(proxy), &xff("203.0.113.9")));
        assert!(!behind.trusts(Some(proxy), &xff("203.0.113.9, 10.0.0.2")));
        assert!(!behind.trusts(Some(proxy), &xff("garbage")));
        // Only trusted hops: the request started inside.
        assert!(behind.trusts(Some(proxy), &xff("10.0.0.2")));
        assert!(behind.trusts(Some(proxy), &xff("10.0.0.2:4711")));
        // Trusted proxies may be networks.
        let pods = IncomingContext::load(&config(
            "[http.rate_limit]\ntrusted_proxies = [\"10.244.0.0/16\"]\n",
        ))
        .unwrap();
        let pod: std::net::IpAddr = "10.244.7.1".parse().unwrap();
        assert!(pods.trusts(Some(pod), &xff("10.244.3.2")));
        assert!(!pods.trusts(Some(pod), &xff("203.0.113.9, 10.244.3.2")));
        assert!(!pods.trusts(Some("10.245.0.1".parse().unwrap()), &xff("10.244.3.2")));
    }

    #[test]
    fn a_proxy_that_names_no_hop_is_not_trusted() {
        let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let behind = IncomingContext::load(&config(
            "[http.rate_limit]\ntrusted_proxies = [\"10.0.0.1\", \"10.0.0.2\"]\n",
        ))
        .unwrap();
        let headers = |name: &'static str, v: &str| {
            let mut h = HeaderMap::new();
            h.insert(name, v.parse().unwrap());
            h
        };
        // No X-Forwarded-For: the proxy may be passing on an outside
        // client's traceparent.
        assert!(!behind.trusts(Some(proxy), &HeaderMap::new()));
        assert!(!behind.trusts(Some(proxy), &headers("x-forwarded-for", " , ")));
        // RFC 7239 `Forwarded` counts like X-Forwarded-For.
        assert!(!behind.trusts(Some(proxy), &headers("forwarded", "for=203.0.113.9")));
        assert!(!behind.trusts(
            Some(proxy),
            &headers("forwarded", "for=10.0.0.2, for=\"[2001:db8::1]:4711\"")
        ));
        assert!(!behind.trusts(Some(proxy), &headers("forwarded", "proto=https")));
        assert!(behind.trusts(
            Some(proxy),
            &headers("forwarded", "for=10.0.0.2;proto=https")
        ));
        assert!(behind.trusts(Some(proxy), &headers("forwarded", "For=\"10.0.0.2:80\"")));
        // Both headers: every hop of both must be trusted.
        let mut both = headers("x-forwarded-for", "10.0.0.2");
        both.insert("forwarded", "for=203.0.113.9".parse().unwrap());
        assert!(!behind.trusts(Some(proxy), &both));
    }

    #[test]
    fn plaintext_collectors_off_this_host_are_refused_in_prod() {
        let err = validate(&config(
            "[otel]\nendpoint = \"http://otel-collector:4318\"\n",
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("allow_plaintext") && err.contains("https"),
            "{err}"
        );
        for ok in [
            "[otel]\nendpoint = \"https://otel-collector:4318\"\n",
            "[otel]\nendpoint = \"http://localhost:4318\"\n",
            "[otel]\nendpoint = \"http://127.0.0.1:4318\"\n",
            "[otel]\nendpoint = \"http://[::1]:4318\"\n",
            "[otel]\nendpoint = \"http://otel-collector:4318\"\nallow_plaintext = true\n",
        ] {
            assert!(validate(&config(ok)).is_ok(), "{ok}");
        }
        // Dev and test keep plain http.
        let dev = Config::from_toml_str(
            "[otel]\nendpoint = \"http://otel-collector:4318\"\n",
            phurax_core::Profile::Dev,
        )
        .unwrap();
        assert!(validate(&dev).is_ok());
        assert!(check_transport("x", "http://localhost.evil.example:4318").is_err());
        assert!(check_transport("x", "http://user@127.0.0.1.evil:80").is_err());
        // R2-K23: the authority as the URL parser (and reqwest) sees it:
        // `\` ends it for http, so the host is `evil.example`.
        for off_box in [
            "http://evil.example\\@127.0.0.1:4318",
            "http://evil.example\\@localhost/v1/traces",
            "HTTP://evil.example\\@[::1]:4318",
            "http://evil.example\t\\@127.0.0.1",
            "http:evil.example",
            "http://",
        ] {
            assert!(check_transport("x", off_box).is_err(), "{off_box:?}");
        }
        for local in [
            "http://LOCALHOST:4318",
            "http://user@127.0.0.1:4318",
            " http://127.0.0.1:4318/v1/logs ",
        ] {
            assert!(check_transport("x", local).is_ok(), "{local:?}");
        }
    }

    /// V4: the exporter's client follows no redirect: collector credentials
    /// (custom headers) and the exported batch stay with the collector, and
    /// `https` cannot turn into `http`.
    #[tokio::test]
    async fn the_collector_client_follows_no_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn server(answer: String) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = hits.clone();
            tokio::spawn(async move {
                loop {
                    let (mut tcp, _) = listener.accept().await.unwrap();
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let answer = answer.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let _ = tcp.read(&mut buf).await;
                        let _ = tcp.write_all(answer.as_bytes()).await;
                    });
                }
            });
            (port, hits)
        }
        let (other, other_hits) =
            server("HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into())
                .await;
        let (collector, _) = server(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{other}/v1/traces\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n"
        ))
        .await;
        for toml in ["", "[otel]\ntimeout_secs = 3\n"] {
            let client = http_client(&config(toml)).unwrap();
            let res = client
                .post(format!("http://127.0.0.1:{collector}/v1/traces"))
                .header("x-honeycomb-team", "collector-key")
                .body("batch")
                .send()
                .await
                .unwrap();
            assert_eq!(res.status().as_u16(), 307, "{toml}");
        }
        assert_eq!(other_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Metric export started by `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` alone
    /// gets the same prod check of the transport as the other signals.
    #[test]
    fn a_metrics_endpoint_alone_is_checked_too() {
        let env = |endpoint: &'static str| {
            move |name: &str| {
                (name == "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT").then(|| endpoint.to_string())
            }
        };
        let err = validate_env(&config(""), &env("http://otel-collector:4318/v1/metrics"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"), "{err}");
        assert!(validate_env(&config(""), &env("https://otel-collector:4318/v1/metrics")).is_ok());
        assert!(validate_env(&config(""), &env("http://localhost:4318/v1/metrics")).is_ok());
        // Metric export off: nothing is sent, nothing to check.
        let off = config("[otel]\nmetrics = false\n");
        assert!(validate_env(&off, &env("http://otel-collector:4318/v1/metrics")).is_ok());
        // Without any endpoint, export stays off.
        assert!(validate_env(&config(""), &|_: &str| None).is_ok());
    }

    #[test]
    fn untrusted_message_headers_only_link() {
        use opentelemetry::trace::TraceContextExt as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("t")));
        tracing::subscriber::with_default(subscriber, || {
            let incoming = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
            let span = tracing::info_span!("consume");
            continue_trace_from(&span, [("traceparent", incoming)], false);
            let trace = span.context().span().span_context().trace_id().to_string();
            assert_ne!(trace, "0af7651916cd43dd8448eb211c80319c");
            let span = tracing::info_span!("consume");
            continue_trace_from(&span, [("TraceParent", incoming)], true);
            let trace = span.context().span().span_context().trace_id().to_string();
            assert_eq!(trace, "0af7651916cd43dd8448eb211c80319c");
        });
    }
}

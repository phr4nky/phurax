//! Messaging: typed consumers and publishers on NATS or Kafka.
//!
//! ```ignore
//! use phurax::prelude::*;
//!
//! #[derive(Serialize, Deserialize)]
//! struct OrderPlaced { id: Uuid, total_cents: u64 }
//!
//! #[service]
//! struct Billing {
//!     #[inject]
//!     messaging: Arc<Messaging>,
//! }
//!
//! #[consumer]
//! impl Billing {
//!     #[incoming("orders.placed")]
//!     async fn on_order(&self, order: OrderPlaced) -> Result<()> {
//!         self.messaging.publish("invoices.requested", &order).await
//!     }
//! }
//! ```
//!
//! ```toml
//! [messaging]
//! url = "nats://localhost:4222"    # Kafka: "localhost:9092"; omitted in dev/test: a Dev Service starts
//! broker = "nats"                  # only needed when both `nats` and `kafka` are compiled in
//! group = "billing"                # consumer group, default: app.name
//! max_payload_bytes = 1048576      # larger messages go to the dead-letter topic unread
//! dead_letter = true               # failed messages go to "<topic>.dlq"
//! enabled = true                   # default: on if the application has consumers or messaging.url is set
//! ```
//!
//! Delivery: every message is handled by one instance of a consumer group.
//! A message whose payload is too large or not valid JSON for the handler's
//! type, breaks the type's `#[derive(Validate)]` rules, or whose handler
//! returns an error, is published to `<topic>.dlq` and acknowledged, so a
//! single poisoned message never blocks a consumer. If the dead-letter
//! publish fails, the message is never acknowledged or dropped:
//! - Kafka publishes the dead letter again (not the handler) with backoff
//!   (1 s doubling to 30 s), at most `messaging.dead_letter_retries` times
//!   (default 12, about four minutes). Then the consumer stops without
//!   committing the offset and the messaging health check reports it, until
//!   the dead-letter topic is writable and the application restarts.
//! - JetStream redelivers the message after the same backoff (the handler
//!   runs again; other messages keep flowing). After
//!   `messaging.dead_letter_retries` deliveries the health check reports
//!   the consumer until the message is settled.
//! - Core NATS has no redelivery: the message is lost and logged.
//!
//! A dead letter the broker refuses as too large (a permanent error; Kafka
//! reports it as such) is published again without body and key, with a `phurax-dead-letter-dropped`
//! header; if even that is refused, the message is acknowledged with an
//! error log. Kafka's producer `message.max.bytes` is raised to fit every
//! payload `max_payload_bytes` accepts (unless `[messaging.kafka]` sets it).
//!
//! Consumers start a new trace for each message and link to the trace named
//! in its `traceparent` header, as anyone who can publish to the topic sets
//! it. `messaging.trust_incoming_context = true` continues that trace
//! instead (all producers are your own services).
//!
//! Every published message carries a `phurax-message-id` header (a UUID, or
//! the id given to [`Messaging::publish_with_id`]). A consumer method may
//! take a [`MessageId`] after the message; with `#[incoming("…",
//! idempotent)]` (a database with transactions and a broker) a message id is handled
//! at most once per consumer, so redeliveries are skipped.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tracing::Instrument;

use async_trait::async_trait;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[cfg(feature = "kafka")]
mod kafka;
#[cfg(feature = "nats")]
mod nats;

#[cfg(not(any(feature = "nats", feature = "kafka")))]
compile_error!("phurax-messaging needs a broker: enable the `nats` or `kafka` feature");

/// The longest allowed topic name (Kafka's limit).
pub const MAX_TOPIC_LEN: usize = 249;

/// `true` for a concrete topic name: ASCII letters, digits, `.`, `_`, `-`.
/// Wildcards (`*`, `>`) and spaces are rejected, so a topic built from user
/// input can never subscribe or publish to more than one subject.
pub fn valid_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= MAX_TOPIC_LEN
        && !topic.starts_with('.')
        && !topic.ends_with('.')
        && !topic.contains("..")
        && topic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn check_topic(topic: &str) -> Result<()> {
    if valid_topic(topic) {
        Ok(())
    } else {
        Err(Error::bad_request(
            "invalid topic name: use letters, digits, `.`, `_` and `-` (no wildcards)",
        ))
    }
}

/// The header that carries a message's id.
pub const MESSAGE_ID_HEADER: &str = "phurax-message-id";

/// The longest accepted message id.
pub const MAX_MESSAGE_ID_LEN: usize = 200;

/// The identity of a message, the same on every redelivery: the
/// `phurax-message-id` header, else the message's position in the broker
/// (Kafka topic/partition/offset, JetStream stream sequence). Core NATS has
/// neither and no redelivery: such messages get a random id.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MessageId {
    id: String,
    /// For an id the producer assigned to a CloudEvent: the topic and the
    /// event's `source`. CloudEvents ids are unique only per source
    /// (`source` + `id` identify an event), so idempotent consumers record
    /// them under this scope. (Without a source the handler name, bound to
    /// one topic, is the scope.)
    scope: Option<String>,
}

impl MessageId {
    fn new(id: String) -> Self {
        Self { id, scope: None }
    }

    /// The id, e.g. a UUID or `kafka:orders:0:42`.
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// Where a producer-assigned CloudEvents id is unique: the topic and
    /// the event's `source`, separated by a newline (`None` without a
    /// source, for broker positions and for ids made with
    /// `MessageId::try_from`). Used by `Processed`. The source is a header
    /// any publisher on the topic sets: it separates honest producers, not
    /// an untrusted one from the others.
    #[doc(hidden)]
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    fn scoped(mut self, topic: &str, source: Option<&str>) -> Self {
        if let Some(source) = source
            && self.is_assigned()
        {
            self.scope = Some(format!("{topic}\n{source}"));
        }
        self
    }

    /// `true` for an id the producer assigned (not a broker position).
    pub fn is_assigned(&self) -> bool {
        !self.id.contains(':')
    }

    /// `phurax-message-id`, else a CloudEvents id (`ce_id` / `ce-id`) of
    /// another producer.
    fn from_header(headers: &[(String, String)]) -> Option<Self> {
        [MESSAGE_ID_HEADER, "ce_id", "ce-id"]
            .iter()
            .find_map(|name| {
                headers
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.as_str())
                    .filter(|v| valid_message_id(v))
                    .map(|v| Self::new(v.to_string()))
            })
    }

    /// The CloudEvents `source` of a binary-mode event (`ce_source` on
    /// Kafka, `ce-source` on NATS).
    fn source_header(headers: &[(String, String)]) -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k == "ce_source" || k == "ce-source")
            .map(|(_, v)| v.as_str())
    }
}

impl TryFrom<String> for MessageId {
    type Error = Error;

    /// An application id (see [`valid_message_id`]), e.g. to look it up with
    /// `Processed::contains`.
    fn try_from(id: String) -> Result<Self> {
        if valid_message_id(&id) {
            Ok(Self::new(id))
        } else {
            Err(Error::bad_request("invalid message id"))
        }
    }
}

impl std::fmt::Display for MessageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.id)
    }
}

/// An id the application assigns: 1 to 200 ASCII letters, digits, `.`, `_`,
/// `-` (a UUID, an order number); no `:`, which marks broker positions.
pub fn valid_message_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_MESSAGE_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Why a message could not be handled.
#[derive(Debug)]
pub enum HandleError {
    /// The payload is not valid for the handler's type.
    Decode(String),
    /// The handler returned an error.
    Handler(Error),
}

type HandlerFn = dyn Fn(Vec<u8>, MessageId) -> BoxFuture<'static, std::result::Result<(), HandleError>>
    + Send
    + Sync;

/// A message handler. Built by `#[consumer]`; rarely used directly.
#[derive(Clone)]
pub struct Handler(Arc<HandlerFn>);

impl Handler {
    /// A handler that decodes the payload as JSON into `T` before calling `f`.
    pub fn json<T, F, Fut>(f: F) -> Self
    where
        T: DeserializeOwned + Send + 'static,
        F: Fn(T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        Self::json_with_id(move |value: T, _: MessageId| f(value))
    }

    /// Like [`json`](Self::json); `f` also gets the message's id.
    pub fn json_with_id<T, F, Fut>(f: F) -> Self
    where
        T: DeserializeOwned + Send + 'static,
        F: Fn(T, MessageId) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let f = Arc::new(f);
        Handler(Arc::new(move |payload: Vec<u8>, id: MessageId| {
            let f = f.clone();
            Box::pin(async move {
                // The decode error names the field and position, never the value.
                let value: T = serde_json::from_slice(&payload)
                    .map_err(|e| HandleError::Decode(redact_decode_error(&e)))?;
                f(value, id).await.map_err(HandleError::Handler)
            })
        }))
    }

    async fn call(&self, payload: Vec<u8>, id: MessageId) -> std::result::Result<(), HandleError> {
        (self.0)(payload, id).await
    }
}

fn redact_decode_error(e: &serde_json::Error) -> String {
    let kind = match e.classify() {
        serde_json::error::Category::Io => "I/O error",
        serde_json::error::Category::Syntax => "invalid JSON",
        serde_json::error::Category::Data => "JSON does not match the expected type",
        serde_json::error::Category::Eof => "truncated JSON",
    };
    format!("{kind} at line {} column {}", e.line(), e.column())
}

/// A consumer method, registered by `#[consumer]` / `#[incoming("topic")]`.
pub struct ConsumerRegistration {
    /// The topic (NATS subject) to consume.
    pub topic: &'static str,
    /// The consumer group; `None` = `messaging.group`.
    pub group: Option<&'static str>,
    /// `Type::method`, for logs and the Dev UI.
    pub handler: &'static str,
    /// The message type as written in the method, for the AsyncAPI document.
    pub payload: &'static str,
    /// Resolves the service and returns its handler.
    pub build: fn(&Arc<Container>) -> BoxFuture<'_, Result<Handler>>,
}

inventory::collect!(ConsumerRegistration);

/// All registered consumer methods.
pub fn registrations() -> Vec<&'static ConsumerRegistration> {
    inventory::iter::<ConsumerRegistration>
        .into_iter()
        .collect()
}

/// The consumer group used when `#[incoming]` names none: `messaging.group`,
/// else `app.name`, else `phurax`.
pub fn default_group(config: &Config) -> Result<String> {
    Ok(match config.get_opt::<String>("messaging.group")? {
        Some(g) => g,
        None => config.get_or("app.name", "phurax".to_string())?,
    })
}

/// `true` if the messaging extension runs with this configuration.
pub fn is_active(config: &Config) -> Result<bool> {
    active(config)
}

/// All registered consumers as `(topic, handler)`.
pub fn consumers() -> Vec<(&'static str, &'static str)> {
    inventory::iter::<ConsumerRegistration>
        .into_iter()
        .map(|r| (r.topic, r.handler))
        .collect()
}

/// Message headers carried for tracing: only W3C trace context
/// (`traceparent`, `tracestate`), never application data.
type TraceHeaders = Vec<(String, String)>;

const TRACE_HEADERS: [&str; 8] = [
    "traceparent",
    "tracestate",
    MESSAGE_ID_HEADER,
    // CloudEvents: the event id and source (Kafka `ce_`, NATS and HTTP
    // `ce-`) and the content mode.
    "ce_id",
    "ce-id",
    "ce_source",
    "ce-source",
    "content-type",
];

/// Keeps the W3C trace context headers and the message id of a message,
/// bounded in size.
fn trace_context<'a>(headers: impl IntoIterator<Item = (&'a str, &'a str)>) -> TraceHeaders {
    headers
        .into_iter()
        .filter(|(k, v)| TRACE_HEADERS.iter().any(|t| t.eq_ignore_ascii_case(k)) && v.len() <= 512)
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .take(TRACE_HEADERS.len())
        .collect()
}

/// The W3C trace context of the current span, to store with a message that
/// is published later (empty without the `otel` feature).
pub fn current_trace_context() -> Vec<(String, String)> {
    outgoing_trace_context()
}

/// The trace context of the current span (empty without the `otel` feature).
fn outgoing_trace_context() -> TraceHeaders {
    #[cfg(feature = "otel")]
    {
        let h = phurax_observability::otel::current_trace_headers();
        trace_context(h.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    }
    #[cfg(not(feature = "otel"))]
    {
        Vec::new()
    }
}

#[async_trait]
trait Broker: Send + Sync + 'static {
    async fn publish(
        &self,
        topic: &str,
        key: Option<&[u8]>,
        headers: &[(String, String)],
        payload: Vec<u8>,
    ) -> Result<()>;
    async fn consume(
        &self,
        topic: &str,
        group: &str,
        dispatch: Arc<Dispatch>,
    ) -> Result<tokio::task::JoinHandle<()>>;
    async fn health(&self) -> std::result::Result<(), String>;
}

/// Publishes messages. Inject it with `#[inject] messaging: Arc<Messaging>`.
#[derive(Clone)]
pub struct Messaging {
    broker: Arc<dyn Broker>,
    kind: &'static str,
    max_payload: usize,
    /// `[messaging.cloudevents]`: the `source` of published events.
    cloudevents: Option<Arc<str>>,
    /// `messaging.trust_incoming_context`: consumers continue the trace
    /// named in a message (else they start one and link to it).
    #[cfg_attr(not(feature = "otel"), allow(dead_code))]
    trust_trace: bool,
    /// Consumers that cannot dead-letter a failed message (health check).
    stalled: Stalled,
}

impl Messaging {
    /// Publishes `value` as JSON.
    pub async fn publish<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<()> {
        self.publish_raw(
            topic,
            None,
            serde_json::to_vec(value).map_err(Error::internal)?,
        )
        .await
    }

    /// Publishes `value` as JSON under an id of the application (e.g. an
    /// idempotency key derived from a random value): idempotent consumers
    /// handle a message id once, however often it is published. See
    /// [`valid_message_id`].
    ///
    /// Idempotent consumers key their records on (consumer, topic,
    /// CloudEvents `source`, id), all taken from the message: every producer
    /// on a topic shares one id space. Anyone who can publish to the topic
    /// can send a message with an id before its producer does (copying the
    /// `source` too), and the consumer then skips the real message as a
    /// duplicate. Use ids nobody can guess (a random UUID, as
    /// [`publish`](Self::publish) assigns), not order numbers or other
    /// predictable values, unless only trusted producers can publish to the
    /// topic (broker ACLs).
    pub async fn publish_with_id<T: Serialize + ?Sized>(
        &self,
        topic: &str,
        id: &str,
        value: &T,
    ) -> Result<()> {
        if !valid_message_id(id) {
            return Err(Error::bad_request(
                "invalid message id: 1 to 200 letters, digits, `.`, `_` or `-`",
            ));
        }
        self.publish_in_trace(
            topic,
            None,
            None,
            Some(id),
            serde_json::to_vec(value).map_err(Error::internal)?,
        )
        .await
    }

    /// Publishes `value` as JSON with a key (Kafka: same key, same partition,
    /// so per-key order is kept; NATS ignores the key).
    pub async fn publish_keyed<T: Serialize + ?Sized>(
        &self,
        topic: &str,
        key: &str,
        value: &T,
    ) -> Result<()> {
        self.publish_raw(
            topic,
            Some(key.as_bytes()),
            serde_json::to_vec(value).map_err(Error::internal)?,
        )
        .await
    }

    /// Publishes raw bytes.
    pub async fn publish_raw(
        &self,
        topic: &str,
        key: Option<&[u8]>,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.publish_in_trace(topic, key, None, None, payload).await
    }

    /// Publishes a message recorded earlier (transactional outbox) as part
    /// of the trace it was recorded in (`trace`: from
    /// [`current_trace_context`] at that time) and with the id it was
    /// recorded under, so a message published twice is still one message.
    pub async fn publish_recorded(
        &self,
        topic: &str,
        key: Option<&[u8]>,
        trace: &[(String, String)],
        id: &str,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.publish_in_trace(topic, key, Some(trace), Some(id), payload)
            .await
    }

    async fn publish_in_trace(
        &self,
        topic: &str,
        key: Option<&[u8]>,
        parent: Option<&[(String, String)]>,
        id: Option<&str>,
        payload: Vec<u8>,
    ) -> Result<()> {
        check_topic(topic)?;
        let id = match id {
            Some(id) if valid_message_id(id) => id.to_string(),
            Some(_) => return Err(Error::bad_request("invalid message id")),
            None => uuid::Uuid::new_v4().to_string(),
        };
        if payload.len() > self.max_payload {
            return Err(Error::bad_request(format!(
                "message of {} bytes exceeds messaging.max_payload_bytes ({})",
                payload.len(),
                self.max_payload
            )));
        }
        let span = tracing::info_span!(
            "messaging.publish",
            otel.name = %format_args!("{topic} publish"),
            otel.kind = "producer",
            messaging.system = self.kind,
            messaging.destination.name = %topic,
        );
        #[cfg(feature = "otel")]
        if let Some(parent) = parent {
            phurax_observability::otel::continue_trace(
                &span,
                parent.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            );
        }
        let started = Instant::now();
        let result = async {
            let mut headers = match parent {
                // Without `otel` the recorded context is passed on as is.
                Some(p) if !cfg!(feature = "otel") => {
                    trace_context(p.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                }
                _ => outgoing_trace_context(),
            };
            headers.retain(|(k, _)| k != MESSAGE_ID_HEADER);
            if let Some(source) = &self.cloudevents {
                headers.extend(cloudevent_headers(self.kind, source, topic, &id));
            }
            headers.push((MESSAGE_ID_HEADER.to_string(), id));
            self.broker.publish(topic, key, &headers, payload).await
        }
        .instrument(span)
        .await;
        record_publish(
            self.kind,
            topic,
            started,
            if result.is_ok() {
                "none"
            } else {
                "publish_failed"
            },
        );
        result
    }

    /// `"nats"` or `"kafka"`.
    pub fn broker(&self) -> &'static str {
        self.kind
    }

    /// `messaging.max_payload_bytes`: larger messages are refused.
    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload
    }
}

impl Component for Messaging {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Messaging>()
                .map(|m| (*m).clone())
                .ok_or_else(|| {
                    Error::Injection(
                        "`Messaging` is provided by the messaging extension, which is not active: \
                     the application has no #[consumer]. Set messaging.enabled = true (or \
                     messaging.url) to publish only"
                            .into(),
                    )
                })
        })
    }
}

/// Topics seen as metric labels; beyond this many, further topics are
/// recorded as `other` (topics built from data must not grow the metric
/// set without bound).
const MAX_TOPIC_LABELS: usize = 200;

fn destination_label(topic: &str) -> String {
    static SEEN: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
        std::sync::Mutex::new(None);
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = seen.get_or_insert_with(Default::default);
    if seen.contains(topic) {
        return topic.to_string();
    }
    if seen.len() < MAX_TOPIC_LABELS {
        seen.insert(topic.to_string());
        return topic.to_string();
    }
    "other".to_string()
}

/// Records one publish: `messaging_client_operation_duration_seconds` and
/// `messaging_client_sent_messages_total` (OpenTelemetry:
/// `messaging.client.operation.duration`, `messaging.client.sent.messages`).
fn record_publish(system: &'static str, topic: &str, started: Instant, error_type: &'static str) {
    let labels = [
        ("system", system.to_string()),
        ("operation", "send".to_string()),
        ("destination", destination_label(topic)),
        ("error_type", error_type.to_string()),
    ];
    metrics::histogram!("messaging_client_operation_duration_seconds", &labels)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("messaging_client_sent_messages_total", &labels).increment(1);
}

/// A name usable as an AsyncAPI id: letters, digits and `_`.
fn asyncapi_id(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// The AsyncAPI 3.0 document of this application: a channel per topic it
/// consumes (`#[incoming]`, with its handler and group) or sends to
/// (`[messaging.asyncapi] sends = ["orders.placed"]`). Message payloads are
/// named by their Rust type; no broker address or credentials appear.
pub fn asyncapi_document(config: &Config) -> Result<serde_json::Value> {
    use serde_json::{Map, Value, json};
    let sends: Vec<String> = config.get_or("messaging.asyncapi.sends", Vec::new())?;
    for topic in &sends {
        check_topic(topic)?;
    }
    let default_group = default_group(config).unwrap_or_else(|_| "default".into());
    let cloudevents = cloudevents_source(config)?;
    let headers = cloudevents.as_ref().map(|source| {
        json!({
            "type": "object",
            "description": format!("CloudEvents 1.0 binary content mode (source {source})"),
            "properties": {
                "ce_specversion": { "const": "1.0" },
                "ce_id": { "type": "string" },
                "ce_source": { "const": source.as_ref() },
                "ce_type": { "type": "string" },
                "ce_time": { "type": "string", "format": "date-time" },
            },
        })
    });
    let mut channels = Map::new();
    let mut operations = Map::new();
    let mut channel = |topic: &str, payload: &str| -> String {
        let id = asyncapi_id(topic);
        let entry = channels
            .entry(id.clone())
            .or_insert_with(|| json!({ "address": topic, "messages": {} }));
        let name = asyncapi_id(payload);
        let mut message = json!({
            "name": name,
            "contentType": "application/json",
            "payload": { "title": payload },
        });
        if let Some(h) = &headers {
            message["headers"] = h.clone();
        }
        entry["messages"][name.as_str()] = message;
        id
    };
    let mut regs: Vec<&ConsumerRegistration> = registrations();
    regs.sort_by_key(|r| (r.topic, r.handler));
    for r in regs {
        let id = channel(r.topic, r.payload);
        operations.insert(
            asyncapi_id(r.handler),
            json!({
                "action": "receive",
                "channel": { "$ref": format!("#/channels/{id}") },
                "summary": format!("Handled by {}", r.handler),
                "x-consumer-group": r.group.unwrap_or(&default_group),
            }),
        );
    }
    for topic in &sends {
        let id = channel(topic, "Message");
        operations.insert(
            format!("send_{id}"),
            json!({ "action": "send", "channel": { "$ref": format!("#/channels/{id}") } }),
        );
    }
    let title: String = config.get_or("app.name", "phurax".to_string())?;
    let version: String = config.get_or("app.version", "1.0.0".to_string())?;
    Ok(json!({
        "asyncapi": "3.0.0",
        "info": { "title": title, "version": version },
        "defaultContentType": "application/json",
        "channels": Value::Object(channels),
        "operations": Value::Object(operations),
    }))
}

/// `messaging.trust_incoming_context`: `true`/`"always"` continues the
/// trace a message names, `false`/`"never"` (default) starts a new one with
/// a link. The words are those of `otel.trust_incoming_context`; a broker
/// has no peer address, so `"trusted_proxies"` has no meaning here and is
/// refused rather than read as either.
fn trust_incoming_context(config: &Config) -> Result<bool> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Trust {
        Flag(bool),
        Word(String),
    }
    match config.get_opt::<Trust>("messaging.trust_incoming_context")? {
        None => Ok(false),
        Some(Trust::Flag(b)) => Ok(b),
        Some(Trust::Word(w)) => match w.as_str() {
            "always" | "true" => Ok(true),
            "never" | "false" => Ok(false),
            other => Err(Error::config(format!(
                "messaging.trust_incoming_context: `{other}` is not one of true, false, \
                 \"always\" or \"never\" (a broker has no peer address to check \
                 against trusted proxies)"
            ))),
        },
    }
}

/// `[messaging.cloudevents]`: `Some(source)` when enabled.
fn cloudevents_source(config: &Config) -> Result<Option<Arc<str>>> {
    if !config.get_or("messaging.cloudevents.enabled", false)? {
        return Ok(None);
    }
    let source: String = match config.get_opt("messaging.cloudevents.source")? {
        Some(s) => s,
        None => format!("/{}", config.get_or("app.name", "phurax".to_string())?),
    };
    if source.is_empty() || source.len() > 512 || source.chars().any(char::is_control) {
        return Err(Error::config(
            "messaging.cloudevents.source must be a URI reference such as /orders or \
             urn:example:orders (at most 512 characters)",
        ));
    }
    Ok(Some(source.into()))
}

/// CloudEvents 1.0 binary content mode: the attributes as headers (`ce_`
/// on Kafka, `ce-` on NATS); the payload stays as it is.
fn cloudevent_headers(kind: &str, source: &str, topic: &str, id: &str) -> Vec<(String, String)> {
    let prefix = if kind == "kafka" { "ce_" } else { "ce-" };
    let time = phurax_core::db::format_utc_millis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default(),
    );
    [
        ("specversion", "1.0"),
        ("id", id),
        ("source", source),
        ("type", topic),
        ("time", time.as_str()),
    ]
    .into_iter()
    .map(|(k, v)| (format!("{prefix}{k}"), v.to_string()))
    .chain(std::iter::once((
        "content-type".to_string(),
        "application/json".to_string(),
    )))
    .collect()
}

/// A CloudEvent in structured mode (`content-type:
/// application/cloudevents+json`) from another producer: its `data` (or
/// `data_base64`) and `id` (scoped by its `source`). `(None, None)` for
/// every other message.
#[allow(clippy::type_complexity)]
fn structured_cloudevent(
    topic: &str,
    headers: &[(String, String)],
    payload: &[u8],
) -> std::result::Result<(Option<Vec<u8>>, Option<MessageId>), String> {
    let structured = headers.iter().any(|(k, v)| {
        k == "content-type"
            && v.trim()
                .to_ascii_lowercase()
                .starts_with("application/cloudevents+json")
    });
    if !structured {
        return Ok((None, None));
    }
    let event: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| "invalid CloudEvent (not JSON)".to_string())?;
    if event.get("specversion").and_then(|v| v.as_str()) != Some("1.0") {
        return Err("invalid CloudEvent: specversion must be 1.0".into());
    }
    let source = event.get("source").and_then(|v| v.as_str());
    let id = event
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|v| valid_message_id(v))
        .map(|v| MessageId::new(v.to_string()).scoped(topic, source));
    let data = match (event.get("data"), event.get("data_base64")) {
        (Some(data), None) => serde_json::to_vec(data).map_err(|e| e.to_string())?,
        (None, Some(b64)) => {
            use base64::Engine;
            let text = b64.as_str().ok_or("invalid CloudEvent: data_base64")?;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|_| "invalid CloudEvent: data_base64".to_string())?
        }
        (None, None) => b"null".to_vec(),
        (Some(_), Some(_)) => {
            return Err("invalid CloudEvent: both data and data_base64".into());
        }
    };
    Ok((Some(data), id))
}

/// What the broker loop does with a message after [`Dispatch::handle`].
#[derive(Debug, PartialEq, Eq)]
#[must_use]
enum Delivery {
    /// Handled, or published to the dead-letter topic: acknowledge it.
    Done,
    /// Failed, and the dead-letter publish failed too: do not acknowledge.
    /// Kafka publishes the dead letter again in place
    /// ([`Dispatch::settle_in_place`]); JetStream redelivers the message.
    Retry(DeadLetter),
}

/// A dead letter whose publish failed, kept to publish it again without
/// running the handler again.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeadLetter {
    topic: String,
    key: Option<Vec<u8>>,
    headers: TraceHeaders,
    body: Vec<u8>,
}

/// Header of a dead letter whose body (and key) the dead-letter topic
/// refused as too large: the dead letter records the message without them.
pub const DEAD_LETTER_DROPPED_HEADER: &str = "phurax-dead-letter-dropped";

impl DeadLetter {
    /// The same dead letter without body and key, for a dead-letter topic
    /// that refuses the full record as too large (a permanent error that no
    /// retry fixes). `None` if there is nothing left to drop.
    fn without_body(&self) -> Option<DeadLetter> {
        if self.body.is_empty() && self.key.is_none() {
            return None;
        }
        let mut headers = self.headers.clone();
        headers.retain(|(k, _)| k != DEAD_LETTER_DROPPED_HEADER);
        headers.push((
            DEAD_LETTER_DROPPED_HEADER.to_string(),
            format!(
                "body of {} bytes and key of {} bytes refused as too large",
                self.body.len(),
                self.key.as_ref().map_or(0, Vec::len)
            ),
        ));
        Some(DeadLetter {
            topic: self.topic.clone(),
            key: None,
            headers,
            body: Vec::new(),
        })
    }
}

/// Whether a publish failed because the broker or the client refuses the
/// record's size: permanent, so retrying the same record never succeeds.
fn too_large(e: &Error) -> bool {
    matches!(e, Error::PayloadTooLarge(_))
}

/// Default of `messaging.max_payload_bytes`.
pub(crate) const DEFAULT_MAX_PAYLOAD: usize = 1024 * 1024;

/// How long a broker loop waits before handling a message again whose
/// dead-letter publish failed: doubling from one second up to 30 seconds.
fn retry_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(1u64 << attempt.min(5)).min(std::time::Duration::from_secs(30))
}

/// Default of `messaging.dead_letter_retries`: with [`retry_delay`] about
/// four minutes before a consumer gives up on a dead letter.
const DEFAULT_DEAD_LETTER_RETRIES: u32 = 12;

/// Consumers that cannot get a failed message into its dead-letter topic.
/// While one is listed, the messaging health check is down: the message is
/// neither acknowledged nor dropped, so an operator has to act (grant write
/// access to `<topic>.dlq`, create it, raise its size limit) and restart.
/// One entry per consumer, so the map is bounded by the consumer count.
#[derive(Clone, Default)]
struct Stalled(Arc<Mutex<std::collections::BTreeMap<String, (String, String)>>>);

impl Stalled {
    fn report(&self, consumer: String, position: String, problem: String) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(consumer, (position, problem));
    }

    /// The message at `position` was settled after all: clear its report.
    fn settled(&self, consumer: &str, position: &str) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(consumer).is_some_and(|(p, _)| p == position) {
            map.remove(consumer);
        }
    }

    fn problems(&self) -> Option<String> {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        (!map.is_empty()).then(|| {
            map.iter()
                .map(|(consumer, (_, problem))| format!("{consumer}: {problem}"))
                .collect::<Vec<_>>()
                .join("; ")
        })
    }
}

/// Runs one consumer's handler for a message: size limit, decoding, dead
/// letters, logging. A failed message is acknowledged only once it is in
/// the dead-letter topic (or dead letters are off).
struct Dispatch {
    topic: String,
    handler_name: &'static str,
    handler: Handler,
    max_payload: usize,
    dead_letter: bool,
    /// `messaging.dead_letter_retries`: how often a failed dead-letter
    /// publish is tried again before the consumer reports itself stalled.
    dead_letter_retries: u32,
    messaging: Messaging,
}

impl Dispatch {
    /// The name of this consumer in health reports.
    fn consumer(&self) -> String {
        format!("{} ({})", self.topic, self.handler_name)
    }

    /// Publishes a dead letter, with metrics and an error log on failure.
    async fn publish_dead_letter(&self, letter: &DeadLetter) -> Result<()> {
        let sent = self
            .messaging
            .broker
            .publish(
                &letter.topic,
                letter.key.as_deref(),
                &letter.headers,
                letter.body.clone(),
            )
            .await;
        metrics::counter!(
            "messaging_dead_letters_total",
            "system" => self.messaging.kind,
            "destination" => destination_label(&self.topic),
            "error_type" => if sent.is_ok() { "none" } else { "publish_failed" },
        )
        .increment(1);
        if let Err(e) = &sent {
            tracing::error!(topic = %letter.topic, error = %e, "dead-letter publish failed; the message is not acknowledged");
        }
        sent
    }

    /// Publishes a dead letter. A record the dead-letter topic refuses as
    /// too large is never accepted on a retry, so it is published again
    /// without body and key ([`DeadLetter::without_body`]); if even that is
    /// too large, the message is given up with an error log rather than
    /// blocking the consumer for good. `Err` carries the dead letter to
    /// publish again after a transient failure.
    async fn deliver_dead_letter(&self, letter: DeadLetter) -> std::result::Result<(), DeadLetter> {
        let mut letter = letter;
        loop {
            match self.publish_dead_letter(&letter).await {
                Ok(()) => return Ok(()),
                Err(e) if too_large(&e) => match letter.without_body() {
                    Some(smaller) => {
                        tracing::error!(
                            topic = %self.topic,
                            handler = self.handler_name,
                            dead_letter_topic = %letter.topic,
                            body_bytes = letter.body.len(),
                            "the dead-letter topic refuses the message as too large; \
                             dead-lettering it without body and key"
                        );
                        letter = smaller;
                    }
                    None => {
                        tracing::error!(
                            topic = %self.topic,
                            handler = self.handler_name,
                            dead_letter_topic = %letter.topic,
                            error = %e,
                            "the dead-letter topic refuses even the message's headers as too \
                             large; the message is acknowledged without a dead letter"
                        );
                        return Ok(());
                    }
                },
                Err(_) => return Err(letter),
            }
        }
    }

    /// Kafka: a partition is consumed in order, so a message whose dead
    /// letter cannot be published is settled in place. The dead letter (not
    /// the handler) is published again with backoff, at most
    /// `messaging.dead_letter_retries` times. Returns `true` once the offset
    /// may be committed; `false` when the consumer must stop: the message
    /// is then neither committed nor dropped, the consumer is reported in
    /// the health check and its partitions go to the group's other members
    /// (or wait for a restart), which start again at this message.
    #[cfg_attr(not(feature = "kafka"), allow(dead_code))]
    async fn settle_in_place(
        &self,
        delivery: Delivery,
        position: &str,
        delay: impl Fn(u32) -> std::time::Duration,
    ) -> bool {
        let Delivery::Retry(letter) = delivery else {
            return true;
        };
        let mut letter = letter;
        for attempt in 0..self.dead_letter_retries {
            tokio::time::sleep(delay(attempt)).await;
            match self.deliver_dead_letter(letter).await {
                Ok(()) => return true,
                Err(again) => letter = again,
            }
        }
        let problem = format!(
            "consumer stopped: the failed message at {position} could not be published to \
             `{}` after {} retries; it is not committed. Make the dead-letter topic writable \
             and restart",
            letter.topic, self.dead_letter_retries
        );
        tracing::error!(topic = %self.topic, handler = self.handler_name, %position, "{problem}");
        self.messaging
            .stalled
            .report(self.consumer(), position.to_string(), problem);
        false
    }

    /// JetStream: redelivery is per message, so the stream keeps flowing.
    /// After `messaging.dead_letter_retries` redeliveries the consumer is
    /// reported in the health check until the message is settled.
    fn note_redelivery(&self, delivery: &Delivery, position: &str, delivered: u64) {
        match delivery {
            Delivery::Done => self.messaging.stalled.settled(&self.consumer(), position),
            Delivery::Retry(letter) if delivered > u64::from(self.dead_letter_retries) => {
                self.messaging.stalled.report(
                    self.consumer(),
                    position.to_string(),
                    format!(
                        "the failed message at {position} could not be published to `{}` \
                         in {delivered} deliveries; it is redelivered until the \
                         dead-letter topic is writable",
                        letter.topic
                    ),
                );
            }
            Delivery::Retry(_) => {}
        }
    }

    /// `position`: where the broker keeps the message (the same on every
    /// redelivery), used as its id when the producer assigned none.
    async fn handle(
        &self,
        key: Option<Vec<u8>>,
        headers: TraceHeaders,
        payload: Vec<u8>,
        position: Option<String>,
    ) -> Delivery {
        let span = tracing::info_span!(
            "messaging.process",
            otel.name = %format_args!("{} process", self.topic),
            otel.kind = "consumer",
            messaging.system = self.messaging.kind,
            messaging.destination.name = %self.topic,
            messaging.consumer.handler = self.handler_name,
        );
        // Anyone who can publish to the topic sets these headers: continue
        // their trace only if configured, else start one and link to it.
        #[cfg(feature = "otel")]
        {
            phurax_observability::otel::continue_trace_from(
                &span,
                headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                self.messaging.trust_trace,
            );
        }
        let id = match MessageId::from_header(&headers) {
            Some(id) => id.scoped(&self.topic, MessageId::source_header(&headers)),
            None => MessageId::new(
                position.unwrap_or_else(|| format!("random:{}", uuid::Uuid::new_v4())),
            ),
        };
        self.handle_in_span(key, headers, payload, id)
            .instrument(span)
            .await
    }

    async fn handle_in_span(
        &self,
        key: Option<Vec<u8>>,
        headers: TraceHeaders,
        payload: Vec<u8>,
        id: MessageId,
    ) -> Delivery {
        let started = Instant::now();
        let failure = if payload.len() > self.max_payload {
            Some((
                "too_large",
                format!(
                    "payload of {} bytes exceeds messaging.max_payload_bytes ({})",
                    payload.len(),
                    self.max_payload
                ),
            ))
        } else {
            let result = match structured_cloudevent(&self.topic, &headers, &payload) {
                Err(e) => Err(HandleError::Decode(e)),
                Ok((data, event_id)) => {
                    let data = data.unwrap_or_else(|| payload.clone());
                    self.handler.call(data, event_id.unwrap_or(id)).await
                }
            };
            match result {
                Ok(()) => None,
                Err(HandleError::Decode(e)) => Some(("decode", e)),
                Err(HandleError::Handler(e)) => Some(("handler", e.to_string())),
            }
        };
        let destination = destination_label(&self.topic);
        let labels = [
            ("system", self.messaging.kind.to_string()),
            ("operation", "process".to_string()),
            ("destination", destination.clone()),
            ("handler", self.handler_name.to_string()),
            (
                "error_type",
                failure.as_ref().map_or("none", |(t, _)| *t).to_string(),
            ),
        ];
        metrics::histogram!("messaging_process_duration_seconds", &labels)
            .record(started.elapsed().as_secs_f64());
        metrics::counter!("messaging_client_consumed_messages_total", &labels).increment(1);
        let Some((_, reason)) = failure else {
            tracing::debug!(topic = %self.topic, handler = self.handler_name, "message handled");
            return Delivery::Done;
        };
        tracing::warn!(
            topic = %self.topic,
            handler = self.handler_name,
            reason = %reason,
            dead_letter = self.dead_letter,
            "message could not be handled"
        );
        if self.dead_letter {
            // Oversized payloads are not forwarded (they would be rejected
            // again); the dead letter records the reason only.
            let letter = DeadLetter {
                topic: format!("{}.dlq", self.topic),
                key,
                headers,
                body: if payload.len() > self.max_payload {
                    Vec::new()
                } else {
                    payload
                },
            };
            if let Err(letter) = self.deliver_dead_letter(letter).await {
                return Delivery::Retry(letter);
            }
        }
        Delivery::Done
    }
}

struct MessagingHealth(Messaging);

#[async_trait]
impl HealthCheck for MessagingHealth {
    fn name(&self) -> &str {
        self.0.kind
    }
    async fn check(&self) -> std::result::Result<(), String> {
        if let Some(problems) = self.0.stalled.problems() {
            return Err(problems);
        }
        self.0.broker.health().await
    }
}

/// The extension runs if `messaging.enabled` says so, or by default when the
/// application has consumers or names a broker URL. Compiling the feature in
/// alone (e.g. through `--all-features`) starts nothing.
fn active(config: &Config) -> Result<bool> {
    Ok(match config.get_opt::<bool>("messaging.enabled")? {
        Some(v) => v,
        None => config.contains("messaging.url") || !consumers().is_empty(),
    })
}

/// The brokers compiled in: `"nats"`, `"kafka"`.
pub fn available_brokers() -> Vec<&'static str> {
    [
        cfg!(feature = "nats").then_some("nats"),
        cfg!(feature = "kafka").then_some("kafka"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Which broker to use: `messaging.broker`, or the only one compiled in.
fn broker_kind(config: &Config) -> Result<&'static str> {
    let configured: Option<String> = config.get_opt("messaging.broker")?;
    let compiled = available_brokers();
    match configured.as_deref() {
        Some(name) => compiled.iter().copied().find(|c| *c == name).ok_or_else(|| {
            Error::config(format!(
                "messaging.broker is `{name}`, but only {} is compiled in (enable the phurax feature `{name}`)",
                compiled.join(" and ")
            ))
        }),
        None if compiled.len() == 1 => Ok(compiled[0]),
        None => Err(Error::config(
            "both `nats` and `kafka` are enabled: set messaging.broker = \"nats\" or \"kafka\"",
        )),
    }
}

/// Starts the broker client, registers [`Messaging`] and runs the consumers.
#[derive(Default)]
pub struct MessagingExtension {
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

#[async_trait]
impl Extension for MessagingExtension {
    fn name(&self) -> &'static str {
        "messaging"
    }

    /// `/q/asyncapi`: on by default in dev/test; in prod only with
    /// `messaging.asyncapi.enabled = true` (it shows the topology).
    fn routes(&self, container: &Arc<Container>) -> Result<Option<phurax_http::Router>> {
        let config = container.config();
        if !active(config)? {
            return Ok(None);
        }
        let default = config.profile() != phurax_core::Profile::Prod;
        if !config.get_or("messaging.asyncapi.enabled", default)? {
            return Ok(None);
        }
        let doc = Arc::new(asyncapi_document(config)?);
        Ok(Some(phurax_http::Router::new().route(
            "/q/asyncapi",
            phurax_http::routing::get(move || {
                let doc = doc.clone();
                async move { phurax_http::Json((*doc).clone()) }
            }),
        )))
    }

    #[allow(unused_variables)]
    async fn configure(&self, config: &mut Config) -> Result<()> {
        if !active(config)? {
            return Ok(());
        }
        let kind = broker_kind(config)?;
        #[cfg(feature = "devservices")]
        if !config.contains("messaging.url") && phurax_devservices::enabled(config) {
            let url = match kind {
                #[cfg(feature = "nats")]
                "nats" => nats::dev_service(config).await?,
                #[cfg(feature = "kafka")]
                "kafka" => kafka::dev_service(config).await?,
                _ => unreachable!("broker_kind returns a compiled-in broker"),
            };
            config.set("messaging.url", url);
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        if !active(config)? {
            return Ok(());
        }
        let kind = broker_kind(config)?;
        let url: String = config.get("messaging.url")?;
        let max_payload: usize =
            config.get_or("messaging.max_payload_bytes", DEFAULT_MAX_PAYLOAD)?;
        let broker: Arc<dyn Broker> = match kind {
            #[cfg(feature = "nats")]
            "nats" => Arc::new(nats::NatsBroker::connect(config, &url).await?),
            #[cfg(feature = "kafka")]
            "kafka" => Arc::new(kafka::KafkaBroker::connect(config, &url)?),
            _ => unreachable!("broker_kind returns a compiled-in broker"),
        };
        let messaging = Messaging {
            broker,
            kind,
            max_payload,
            cloudevents: cloudevents_source(config)?,
            trust_trace: trust_incoming_context(config)?,
            stalled: Stalled::default(),
        };
        container.add_health_check(Arc::new(MessagingHealth(messaging.clone())));
        container.insert(messaging);
        Ok(())
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        if !active(config)? {
            return Ok(());
        }
        let messaging = container.get::<Messaging>().await?;
        let default_group = default_group(config)?;
        let dead_letter: bool = config.get_or("messaging.dead_letter", true)?;
        let dead_letter_retries: u32 =
            config.get_or("messaging.dead_letter_retries", DEFAULT_DEAD_LETTER_RETRIES)?;
        for reg in inventory::iter::<ConsumerRegistration> {
            let handler = (reg.build)(container).await?;
            let group = reg.group.unwrap_or(&default_group);
            let dispatch = Arc::new(Dispatch {
                topic: reg.topic.to_string(),
                handler_name: reg.handler,
                handler,
                max_payload: messaging.max_payload,
                dead_letter,
                dead_letter_retries,
                messaging: (*messaging).clone(),
            });
            let task = messaging.broker.consume(reg.topic, group, dispatch).await?;
            tracing::info!(
                topic = reg.topic,
                group,
                handler = reg.handler,
                "consumer started"
            );
            self.tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(task);
        }
        Ok(())
    }

    async fn on_stop(&self) {
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_incoming_context_takes_the_words_of_otel() {
        let read = |toml: &str| {
            trust_incoming_context(
                &Config::from_toml_str(toml, phurax_core::Profile::Prod).unwrap(),
            )
        };
        assert!(!read("").unwrap());
        assert!(read("[messaging]\ntrust_incoming_context = true\n").unwrap());
        assert!(!read("[messaging]\ntrust_incoming_context = false\n").unwrap());
        assert!(read("[messaging]\ntrust_incoming_context = \"always\"\n").unwrap());
        assert!(!read("[messaging]\ntrust_incoming_context = \"never\"\n").unwrap());
        // No peer address to check: refused, never read as trusted.
        let e = read("[messaging]\ntrust_incoming_context = \"trusted_proxies\"\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("trust_incoming_context"), "{e}");
        assert!(read("[messaging]\ntrust_incoming_context = 1\n").is_err());
    }

    #[test]
    fn cloudevents_binary_mode_headers() {
        let h = cloudevent_headers("kafka", "/orders", "orders.placed", "m-1");
        let get = |k: &str| h.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("ce_specversion"), Some("1.0"));
        assert_eq!(get("ce_id"), Some("m-1"));
        assert_eq!(get("ce_source"), Some("/orders"));
        assert_eq!(get("ce_type"), Some("orders.placed"));
        assert!(get("ce_time").unwrap().ends_with('Z'));
        assert_eq!(get("content-type"), Some("application/json"));
        let nats = cloudevent_headers("nats", "/orders", "t", "m-1");
        assert!(nats.iter().any(|(k, _)| k == "ce-id"));
        // The event id of another producer is the message id.
        let id = MessageId::from_header(&[("ce_id".into(), "evt-7".into())]).unwrap();
        assert_eq!(id.as_str(), "evt-7");
        let ours = MessageId::from_header(&[
            ("ce-id".into(), "evt-7".into()),
            (MESSAGE_ID_HEADER.into(), "m-2".into()),
        ])
        .unwrap();
        assert_eq!(ours.as_str(), "m-2");
        assert!(MessageId::from_header(&[("ce_id".into(), "bad id!".into())]).is_none());
    }

    /// CloudEvents ids are unique only per source: the same id from
    /// another source or on another topic is another message for
    /// idempotent consumers. Broker positions need no scope.
    #[test]
    fn assigned_ids_are_scoped_by_topic_and_source() {
        let headers = |source: &str| -> TraceHeaders {
            trace_context([("ce_id", "order-42"), ("ce_source", source)])
        };
        let scope = |topic: &str, h: &TraceHeaders| {
            MessageId::from_header(h)
                .unwrap()
                .scoped(topic, MessageId::source_header(h))
        };
        let shop = scope("orders", &headers("/shop"));
        let other = scope("orders", &headers("/attacker"));
        let elsewhere = scope("refunds", &headers("/shop"));
        assert_eq!(shop.as_str(), "order-42");
        assert_eq!(other.as_str(), "order-42");
        assert_ne!(shop.scope(), other.scope());
        assert_ne!(shop.scope(), elsewhere.scope());
        assert_eq!(shop.scope(), Some("orders\n/shop"));
        // Without a source the handler (bound to one topic) is the scope.
        let plain = trace_context([(MESSAGE_ID_HEADER, "order-42")]);
        assert_eq!(scope("orders", &plain).scope(), None);
        let position = MessageId::new("kafka:orders:0:7".into()).scoped("orders", Some("/x"));
        assert_eq!(position.scope(), None);
        assert_eq!(
            MessageId::try_from("order-42".to_string()).unwrap().scope(),
            None
        );
    }

    #[test]
    fn structured_cloudevents_are_unwrapped() {
        let ct = |v: &str| vec![("content-type".to_string(), v.to_string())];
        let structured = ct("application/cloudevents+json; charset=utf-8");
        let (data, id) = structured_cloudevent(
            "t",
            &structured,
            br#"{"specversion":"1.0","id":"e1","source":"/x","type":"t","data":{"n":1}}"#,
        )
        .unwrap();
        assert_eq!(data.unwrap(), br#"{"n":1}"#);
        let id = id.unwrap();
        assert_eq!(id.as_str(), "e1");
        assert_eq!(id.scope(), Some("t\n/x"));
        let (data, _) = structured_cloudevent(
            "t",
            &structured,
            br#"{"specversion":"1.0","id":"e2","source":"/x","type":"t","data_base64":"aGk="}"#,
        )
        .unwrap();
        assert_eq!(data.unwrap(), b"hi");
        // Other messages pass unchanged.
        assert_eq!(
            structured_cloudevent("t", &ct("application/json"), b"{}").unwrap(),
            (None, None)
        );
        assert_eq!(structured_cloudevent("t", &[], b"x").unwrap(), (None, None));
        for bad in [
            &b"not json"[..],
            br#"{"specversion":"0.3","data":{}}"#,
            br#"{"specversion":"1.0","data":{},"data_base64":"aGk="}"#,
            br#"{"specversion":"1.0","data_base64":"!!"}"#,
        ] {
            assert!(structured_cloudevent("t", &structured, bad).is_err());
        }
    }

    #[test]
    fn topic_names() {
        for ok in ["orders", "orders.placed", "a_b-c.9"] {
            assert!(valid_topic(ok), "{ok}");
        }
        for bad in [
            "", "orders.*", "orders.>", ">", "a b", ".a", "a.", "a..b", "ä",
        ] {
            assert!(!valid_topic(bad), "{bad}");
        }
        assert!(!valid_topic(&"a".repeat(MAX_TOPIC_LEN + 1)));
    }

    #[tokio::test]
    async fn json_handler_decodes_without_echoing_values() {
        #[derive(serde::Deserialize)]
        struct Order {
            #[allow(dead_code)]
            id: u32,
        }
        let h = Handler::json(|_: Order| async { Ok(()) });
        assert!(
            h.call(br#"{"id": 7}"#.to_vec(), MessageId::new("t-1".into()))
                .await
                .is_ok()
        );
        match h
            .call(
                br#"{"id": "secret-value"}"#.to_vec(),
                MessageId::new("t-2".into()),
            )
            .await
        {
            Err(HandleError::Decode(e)) => {
                assert!(!e.contains("secret-value"), "{e}");
                assert!(e.contains("does not match"), "{e}");
            }
            _ => panic!("expected a decode error"),
        }
        let failing = Handler::json(|_: Order| async { Err(Error::bad_request("nope")) });
        assert!(matches!(
            failing
                .call(br#"{"id": 1}"#.to_vec(), MessageId::new("t-3".into()))
                .await,
            Err(HandleError::Handler(_))
        ));
    }

    #[test]
    fn broker_selection() {
        let config = Config::empty(phurax_core::Profile::Test);
        let compiled = cfg!(feature = "nats") as usize + cfg!(feature = "kafka") as usize;
        assert_eq!(broker_kind(&config).is_ok(), compiled == 1);
        let mut config = config;
        config.set("messaging.broker", "mqtt");
        assert!(broker_kind(&config).is_err());
    }
}

#[cfg(test)]
mod delivery_tests {
    use super::*;

    /// Tests that run `Dispatch::handle` one at a time: a callsite first hit
    /// on a thread without a subscriber can race with the trace test's
    /// scoped subscriber.
    pub(crate) static SERIAL: Mutex<()> = Mutex::new(());

    /// A broker that refuses dead letters.
    struct NoDeadLetters;

    #[async_trait]
    impl Broker for NoDeadLetters {
        async fn publish(
            &self,
            topic: &str,
            _key: Option<&[u8]>,
            _headers: &[(String, String)],
            _payload: Vec<u8>,
        ) -> Result<()> {
            if topic.ends_with(".dlq") {
                Err(Error::unavailable(
                    "no write access to the dead-letter topic",
                ))
            } else {
                Ok(())
            }
        }
        async fn consume(
            &self,
            _topic: &str,
            _group: &str,
            _dispatch: Arc<Dispatch>,
        ) -> Result<tokio::task::JoinHandle<()>> {
            unreachable!()
        }
        async fn health(&self) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    fn dispatch(handler: Handler, dead_letter: bool) -> Dispatch {
        Dispatch {
            topic: "orders".into(),
            handler_name: "Test::on_order",
            handler,
            max_payload: 1024,
            dead_letter,
            dead_letter_retries: 3,
            messaging: Messaging {
                broker: Arc::new(NoDeadLetters),
                kind: "memory",
                max_payload: 1024,
                cloudevents: None,
                trust_trace: false,
                stalled: Stalled::default(),
            },
        }
    }

    /// A failed message whose dead-letter publish fails is not acknowledged:
    /// the broker loop delivers it again instead of losing it.
    #[test]
    fn a_failed_dead_letter_publish_is_not_acknowledged() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(dead_letter_failures());
    }

    async fn dead_letter_failures() {
        let failing = Handler::json(|_: u32| async { Err(Error::conflict("no")) });
        let d = dispatch(failing.clone(), true);
        assert!(matches!(
            d.handle(None, Vec::new(), b"7".to_vec(), None).await,
            Delivery::Retry(_)
        ));
        // Undecodable payloads too.
        assert!(matches!(
            d.handle(None, Vec::new(), b"not json".to_vec(), None).await,
            Delivery::Retry(_)
        ));
        // Handled messages, and failures without dead letters, are done.
        let ok = dispatch(Handler::json(|_: u32| async { Ok(()) }), true);
        assert_eq!(
            ok.handle(None, Vec::new(), b"7".to_vec(), None).await,
            Delivery::Done
        );
        let dropped = dispatch(failing, false);
        assert_eq!(
            dropped.handle(None, Vec::new(), b"7".to_vec(), None).await,
            Delivery::Done
        );
        assert_eq!(retry_delay(0), std::time::Duration::from_secs(1));
        assert_eq!(retry_delay(40), std::time::Duration::from_secs(30));
    }

    /// A broker whose dead-letter topic accepts a publish only after
    /// `fail` refusals; counts handler runs and publishes.
    #[derive(Default)]
    struct FlakyDeadLetters {
        fail: std::sync::atomic::AtomicU32,
        published: std::sync::atomic::AtomicU32,
    }

    #[async_trait]
    impl Broker for FlakyDeadLetters {
        async fn publish(
            &self,
            _topic: &str,
            _key: Option<&[u8]>,
            _headers: &[(String, String)],
            _payload: Vec<u8>,
        ) -> Result<()> {
            use std::sync::atomic::Ordering::SeqCst;
            self.published.fetch_add(1, SeqCst);
            let left = self.fail.load(SeqCst);
            if left > 0 {
                self.fail.store(left - 1, SeqCst);
                Err(Error::unavailable("dead-letter topic not writable"))
            } else {
                Ok(())
            }
        }
        async fn consume(
            &self,
            _topic: &str,
            _group: &str,
            _dispatch: Arc<Dispatch>,
        ) -> Result<tokio::task::JoinHandle<()>> {
            unreachable!()
        }
        async fn health(&self) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    /// Kafka settles a message whose dead letter cannot be published in
    /// place, but only `dead_letter_retries` times: then the consumer stops
    /// without committing (never drops the message) and the health check
    /// reports it. The handler is not run again.
    #[test]
    fn dead_letter_retries_are_bounded_and_reported() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(bounded_retries());
    }

    async fn bounded_retries() {
        use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
        let runs = Arc::new(AtomicU32::new(0));
        let counter = runs.clone();
        let failing = Handler::json(move |_: u32| {
            counter.fetch_add(1, SeqCst);
            async { Err(Error::conflict("no")) }
        });
        let no_wait = |_| std::time::Duration::ZERO;

        // The DLQ never accepts: 1 + 3 publishes, then stop and report.
        let broker = Arc::new(FlakyDeadLetters::default());
        broker.fail.store(u32::MAX, SeqCst);
        let mut d = dispatch(failing.clone(), true);
        d.messaging.broker = broker.clone();
        let health = MessagingHealth(d.messaging.clone());
        assert!(health.check().await.is_ok());
        let delivery = d.handle(None, Vec::new(), b"7".to_vec(), None).await;
        assert!(
            !d.settle_in_place(delivery, "kafka:orders:0:42", no_wait)
                .await
        );
        assert_eq!(broker.published.load(SeqCst), 4);
        assert_eq!(runs.load(SeqCst), 1, "the handler is not run again");
        let report = health.check().await.unwrap_err();
        assert!(report.contains("kafka:orders:0:42"), "{report}");
        assert!(report.contains("orders.dlq"), "{report}");

        // The DLQ accepts on the second retry: commit, nothing reported.
        let broker = Arc::new(FlakyDeadLetters::default());
        broker.fail.store(2, SeqCst);
        let mut d = dispatch(failing, true);
        d.messaging.broker = broker.clone();
        let delivery = d.handle(None, Vec::new(), b"7".to_vec(), None).await;
        assert!(
            d.settle_in_place(delivery, "kafka:orders:0:43", no_wait)
                .await
        );
        assert_eq!(broker.published.load(SeqCst), 3);
        assert!(MessagingHealth(d.messaging.clone()).check().await.is_ok());

        // JetStream: reported once the deliveries exceed the bound, cleared
        // when the message is settled.
        let letter = DeadLetter {
            topic: "orders.dlq".into(),
            key: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let health = MessagingHealth(d.messaging.clone());
        d.note_redelivery(&Delivery::Retry(letter.clone()), "nats:S:9", 3);
        assert!(health.check().await.is_ok());
        d.note_redelivery(&Delivery::Retry(letter), "nats:S:9", 4);
        assert!(health.check().await.unwrap_err().contains("nats:S:9"));
        d.note_redelivery(&Delivery::Done, "nats:S:10", 1);
        assert!(
            health.check().await.is_err(),
            "another message does not clear it"
        );
        d.note_redelivery(&Delivery::Done, "nats:S:9", 5);
        assert!(health.check().await.is_ok());
    }

    type Record = (String, Option<Vec<u8>>, TraceHeaders, Vec<u8>);

    /// A broker whose dead-letter topic refuses records larger than `limit`
    /// bytes (key + headers + body) as too large, after `transient`
    /// unavailable errors; records what it accepted.
    #[derive(Default)]
    struct SizeLimitedDeadLetters {
        limit: usize,
        transient: std::sync::atomic::AtomicU32,
        accepted: Mutex<Vec<Record>>,
    }

    #[async_trait]
    impl Broker for SizeLimitedDeadLetters {
        async fn publish(
            &self,
            topic: &str,
            key: Option<&[u8]>,
            headers: &[(String, String)],
            payload: Vec<u8>,
        ) -> Result<()> {
            use std::sync::atomic::Ordering::SeqCst;
            let left = self.transient.load(SeqCst);
            if left > 0 {
                self.transient.store(left - 1, SeqCst);
                return Err(Error::unavailable("dead-letter topic not writable"));
            }
            let size = key.map_or(0, <[u8]>::len)
                + headers
                    .iter()
                    .map(|(k, v)| k.len() + v.len())
                    .sum::<usize>()
                + payload.len();
            if size > self.limit {
                return Err(Error::too_large("MSG_SIZE_TOO_LARGE"));
            }
            self.accepted.lock().unwrap().push((
                topic.to_string(),
                key.map(<[u8]>::to_vec),
                headers.to_vec(),
                payload,
            ));
            Ok(())
        }
        async fn consume(
            &self,
            _topic: &str,
            _group: &str,
            _dispatch: Arc<Dispatch>,
        ) -> Result<tokio::task::JoinHandle<()>> {
            unreachable!()
        }
        async fn health(&self) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    /// A message within `max_payload_bytes` that the dead-letter topic
    /// refuses as too large (a permanent error) never stalls the consumer:
    /// it is dead-lettered without body and key, and given up with an
    /// error log if even that is refused. Transient errors still retry.
    #[test]
    fn a_dead_letter_too_large_for_the_topic_does_not_stall_the_consumer() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(too_large_dead_letters());
    }

    async fn too_large_dead_letters() {
        use std::sync::atomic::Ordering::SeqCst;
        let failing = Handler::json(|_: serde_json::Value| async { Err(Error::conflict("no")) });
        let no_wait = |_| std::time::Duration::ZERO;
        // 900 bytes: within max_payload (1024), above the topic's limit.
        let big = format!("\"{}\"", "x".repeat(898)).into_bytes();
        let headers = vec![(MESSAGE_ID_HEADER.to_string(), "m-1".to_string())];

        // Positive: a dead letter that fits keeps its body and key.
        let broker = Arc::new(SizeLimitedDeadLetters {
            limit: 2048,
            ..Default::default()
        });
        let mut d = dispatch(failing.clone(), true);
        d.messaging.broker = broker.clone();
        let delivery = d
            .handle(Some(b"k".to_vec()), headers.clone(), big.clone(), None)
            .await;
        assert_eq!(delivery, Delivery::Done);
        let accepted = broker.accepted.lock().unwrap().clone();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].0, "orders.dlq");
        assert_eq!(accepted[0].1.as_deref(), Some(&b"k"[..]));
        assert_eq!(accepted[0].3, big);
        assert!(
            !accepted[0]
                .2
                .iter()
                .any(|(k, _)| k == DEAD_LETTER_DROPPED_HEADER)
        );

        // The topic refuses the full record: dead-lettered without body
        // and key, with the original headers and the reason.
        let broker = Arc::new(SizeLimitedDeadLetters {
            limit: 500,
            ..Default::default()
        });
        let mut d = dispatch(failing.clone(), true);
        d.messaging.broker = broker.clone();
        let delivery = d
            .handle(Some(vec![b'k'; 200]), headers.clone(), big.clone(), None)
            .await;
        assert_eq!(delivery, Delivery::Done, "committed, not stalled");
        let accepted = broker.accepted.lock().unwrap().clone();
        assert_eq!(accepted.len(), 1);
        let (topic, key, sent_headers, body) = &accepted[0];
        assert_eq!(topic, "orders.dlq");
        assert!(key.is_none() && body.is_empty());
        assert!(
            sent_headers
                .iter()
                .any(|(k, v)| k == MESSAGE_ID_HEADER && v == "m-1")
        );
        let reason = sent_headers
            .iter()
            .find(|(k, _)| k == DEAD_LETTER_DROPPED_HEADER)
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(reason.contains("900 bytes"), "{reason}");

        // A transient failure first (Kafka settles in place), then the size
        // error: the retry falls back to the smaller dead letter and the
        // offset may be committed.
        let broker = Arc::new(SizeLimitedDeadLetters {
            limit: 500,
            ..Default::default()
        });
        broker.transient.store(2, SeqCst);
        let mut d = dispatch(failing.clone(), true);
        d.messaging.broker = broker.clone();
        let delivery = d.handle(None, headers.clone(), big.clone(), None).await;
        assert!(matches!(delivery, Delivery::Retry(_)));
        assert!(
            d.settle_in_place(delivery, "kafka:orders:0:7", no_wait)
                .await
        );
        assert_eq!(broker.accepted.lock().unwrap().len(), 1);
        assert!(MessagingHealth(d.messaging.clone()).check().await.is_ok());

        // Even the headers are refused: acknowledged without a dead letter
        // (logged), instead of stopping the partition on every restart.
        let broker = Arc::new(SizeLimitedDeadLetters {
            limit: 1,
            ..Default::default()
        });
        let mut d = dispatch(failing, true);
        d.messaging.broker = broker.clone();
        let delivery = d.handle(None, headers, big, None).await;
        assert_eq!(delivery, Delivery::Done);
        assert!(broker.accepted.lock().unwrap().is_empty());
        assert!(MessagingHealth(d.messaging.clone()).check().await.is_ok());
    }
}

#[cfg(all(test, feature = "otel"))]
mod trace_tests {
    use super::*;
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::layer::SubscriberExt;

    type Sent = (String, TraceHeaders, Vec<u8>);

    #[derive(Default)]
    struct Memory(Mutex<Vec<Sent>>);

    #[async_trait]
    impl Broker for Memory {
        async fn publish(
            &self,
            topic: &str,
            _key: Option<&[u8]>,
            headers: &[(String, String)],
            payload: Vec<u8>,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push((topic.to_string(), headers.to_vec(), payload));
            Ok(())
        }
        async fn consume(
            &self,
            _topic: &str,
            _group: &str,
            _dispatch: Arc<Dispatch>,
        ) -> Result<tokio::task::JoinHandle<()>> {
            unreachable!()
        }
        async fn health(&self) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    fn trace_id(headers: &[(String, String)]) -> Option<String> {
        headers
            .iter()
            .find(|(k, _)| k == "traceparent")
            .and_then(|(_, v)| v.split('-').nth(1).map(String::from))
    }

    #[test]
    fn trace_context_flows_through_messages() {
        let _serial = crate::delivery_tests::SERIAL
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
        tracing::subscriber::with_default(subscriber, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let memory = Arc::new(Memory::default());
                let messaging = Messaging {
                    broker: memory.clone(),
                    kind: "memory",
                    max_payload: 1024,
                    cloudevents: None,
                    trust_trace: true,
                    stalled: Stalled::default(),
                };
                let root = tracing::info_span!("root");
                let root_id = {
                    let _e = root.enter();
                    trace_id(&outgoing_trace_context()).expect("root span has a trace")
                };
                messaging
                    .publish("orders.created", &7u32)
                    .instrument(root.clone())
                    .await
                    .unwrap();
                let (_, headers, payload) = memory.0.lock().unwrap().pop().unwrap();
                assert_eq!(trace_id(&headers).as_deref(), Some(root_id.as_str()));
                // Outside any span the publish span starts a new trace.
                messaging.publish("orders.created", &8u32).await.unwrap();
                let fresh = trace_id(&memory.0.lock().unwrap().pop().unwrap().1).unwrap();
                assert_ne!(fresh, root_id);

                // The consumer continues the publisher's trace.
                let seen: Arc<Mutex<TraceHeaders>> = Arc::default();
                let sink = seen.clone();
                let dispatch = Dispatch {
                    topic: "orders.created".into(),
                    handler_name: "Test::on_order",
                    handler: Handler::json(move |_: u32| {
                        let sink = sink.clone();
                        async move {
                            *sink.lock().unwrap() = outgoing_trace_context();
                            Ok(())
                        }
                    }),
                    max_payload: 1024,
                    dead_letter: true,
                    dead_letter_retries: 3,
                    messaging: messaging.clone(),
                };
                assert_eq!(
                    dispatch
                        .handle(None, headers.clone(), payload.clone(), None)
                        .await,
                    Delivery::Done
                );
                assert_eq!(
                    trace_id(&seen.lock().unwrap()).as_deref(),
                    Some(root_id.as_str())
                );

                // Dead letters keep the trace.
                let failing = Dispatch {
                    handler: Handler::json(|_: u32| async { Err(Error::conflict("no")) }),
                    ..dispatch
                };
                assert_eq!(
                    failing
                        .handle(None, headers.clone(), payload.clone(), None)
                        .await,
                    Delivery::Done
                );
                let (topic, dlq_headers, _) = memory.0.lock().unwrap().pop().unwrap();
                assert_eq!(topic, "orders.created.dlq");
                assert_eq!(trace_id(&dlq_headers).as_deref(), Some(root_id.as_str()));

                // By default the producer's trace is not continued: the
                // consumer starts its own and only links to it.
                let untrusted = Dispatch {
                    topic: "orders.created".into(),
                    handler_name: "Test::on_order",
                    handler: Handler::json({
                        let sink = seen.clone();
                        move |_: u32| {
                            let sink = sink.clone();
                            async move {
                                *sink.lock().unwrap() = outgoing_trace_context();
                                Ok(())
                            }
                        }
                    }),
                    max_payload: 1024,
                    dead_letter: true,
                    dead_letter_retries: 3,
                    messaging: Messaging {
                        trust_trace: false,
                        ..messaging.clone()
                    },
                };
                assert_eq!(
                    untrusted
                        .handle(None, headers.clone(), payload.clone(), None)
                        .await,
                    Delivery::Done
                );
                let own = trace_id(&seen.lock().unwrap()).expect("the consumer has a trace");
                assert_ne!(own, root_id, "a producer's trace is not joined by default");
            });
        });
    }

    #[test]
    fn only_trace_context_is_kept() {
        let long = "x".repeat(600);
        let kept = trace_context([
            ("x-api-key", "secret"),
            (
                "TraceParent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ),
            ("tracestate", long.as_str()),
            ("baggage", "user=alice"),
        ]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, "traceparent");
    }

    #[test]
    fn message_ids() {
        assert!(valid_message_id("order-42"));
        assert!(valid_message_id(&uuid::Uuid::new_v4().to_string()));
        for bad in ["", "a:b", "a b", "ä", &"x".repeat(201)] {
            assert!(!valid_message_id(bad), "{bad:?}");
        }
        let headers = trace_context([("Phurax-Message-Id", "order-42"), ("x-other", "1")]);
        assert_eq!(
            MessageId::from_header(&headers).unwrap().as_str(),
            "order-42"
        );
        // A forged broker position is not accepted from a header.
        let forged = trace_context([("phurax-message-id", "kafka:orders:0:1")]);
        assert!(MessageId::from_header(&forged).is_none());
        assert!(
            MessageId::try_from("order-42".to_string())
                .unwrap()
                .is_assigned()
        );
    }
}

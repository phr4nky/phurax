//! Kafka backend: consumer groups with manual commits after handling
//! (at-least-once), idempotent producer.
//!
//! Extra librdkafka properties go under `[messaging.kafka]`, e.g.
//! `"security.protocol" = "SASL_SSL"`. Properties that would weaken the
//! delivery guarantees (`enable.auto.commit`, `group.id`, `enable.idempotence`)
//! are set by Phurax and cannot be overridden there.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{Config, Error, Result};
use rdkafka::ClientConfig;
use rdkafka::Message as _;
use rdkafka::client::ClientContext;
use rdkafka::consumer::{CommitMode, Consumer, ConsumerContext, StreamConsumer};
use rdkafka::error::{KafkaError, RDKafkaErrorCode};
use rdkafka::producer::{FutureProducer, FutureRecord, Producer};

use crate::{Broker, Dispatch};

const RESERVED: [&str; 4] = [
    "enable.auto.commit",
    "group.id",
    "enable.idempotence",
    "bootstrap.servers",
];

/// Logs librdkafka errors through `tracing`, except the expected
/// "unknown topic" while a subscribed topic is still being created.
struct QuietContext;

impl ClientContext for QuietContext {
    fn error(&self, error: KafkaError, reason: &str) {
        if error.rdkafka_error_code() == Some(RDKafkaErrorCode::UnknownTopicOrPartition) {
            tracing::debug!(%reason, "kafka: topic not created yet");
        } else {
            tracing::error!(error = %error, %reason, "kafka client error");
        }
    }
}

impl ConsumerContext for QuietContext {}

pub(crate) struct KafkaBroker {
    producer: FutureProducer,
    base: ClientConfig,
}

impl KafkaBroker {
    pub(crate) fn connect(config: &Config, url: &str) -> Result<Self> {
        let extra: BTreeMap<String, phurax_core::config::Value> =
            config.get_section("messaging.kafka")?;
        let mut base = ClientConfig::new();
        base.set("bootstrap.servers", url);
        for (k, v) in extra {
            if RESERVED.contains(&k.as_str()) {
                return Err(Error::config(format!(
                    "messaging.kafka.\"{k}\" is managed by Phurax and cannot be set (use messaging.url / messaging.group)"
                )));
            }
            let value = match v {
                phurax_core::config::Value::String(s) => s,
                other => other.to_string(),
            };
            base.set(k, value);
        }
        let producer: FutureProducer = base
            .clone()
            .set("enable.idempotence", "true")
            .set("message.timeout.ms", "15000")
            .create()
            .map_err(|e| Error::config(format!("cannot create the Kafka producer: {e}")))?;
        Ok(Self { producer, base })
    }
}

#[async_trait]
impl Broker for KafkaBroker {
    async fn publish(&self, topic: &str, key: Option<&[u8]>, payload: Vec<u8>) -> Result<()> {
        let mut record = FutureRecord::<[u8], [u8]>::to(topic).payload(&payload);
        if let Some(k) = key {
            record = record.key(k);
        }
        self.producer
            .send(record, Duration::from_secs(15))
            .await
            .map(|_| ())
            .map_err(|(e, _)| Error::internal(e))
    }

    async fn consume(
        &self,
        topic: &str,
        group: &str,
        dispatch: Arc<Dispatch>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let consumer: StreamConsumer<QuietContext> = self
            .base
            .clone()
            .set("group.id", group)
            .set("enable.auto.commit", "false")
            .set("auto.offset.reset", "earliest")
            .set("allow.auto.create.topics", "true")
            .set("topic.metadata.refresh.interval.ms", "5000")
            .create_with_context(QuietContext)
            .map_err(|e| Error::config(format!("cannot create the Kafka consumer: {e}")))?;
        consumer.subscribe(&[topic]).map_err(Error::internal)?;
        let topic = topic.to_string();
        Ok(tokio::spawn(async move {
            loop {
                match consumer.recv().await {
                    Ok(msg) => {
                        let key = msg.key().map(<[u8]>::to_vec);
                        let payload = msg.payload().map(<[u8]>::to_vec).unwrap_or_default();
                        dispatch.handle(key, payload).await;
                        if let Err(e) = consumer.commit_message(&msg, CommitMode::Async) {
                            tracing::warn!(topic = %topic, error = %e, "offset commit failed");
                        }
                    }
                    Err(e) => {
                        tracing::debug!(topic = %topic, error = %e, "kafka receive error");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }))
    }

    async fn health(&self) -> std::result::Result<(), String> {
        let producer = self.producer.clone();
        tokio::task::spawn_blocking(move || {
            producer
                .client()
                .fetch_metadata(None, Duration::from_secs(3))
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// Kafka advertises its own address to clients, so the host port must be
/// known before the container starts: a fixed port per project (override
/// with `devservices.kafka.port`).
#[cfg(feature = "devservices")]
pub(crate) async fn dev_service(config: &Config) -> Result<String> {
    let image: String =
        config.get_or("devservices.kafka.image", "apache/kafka:4.3.2".to_string())?;
    let project = phurax_devservices::project_name(config);
    let default_port = 19092
        + (project
            .bytes()
            .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b.into()))
            % 1000) as u16;
    let port: u16 = config.get_or("devservices.kafka.port", default_port)?;
    let spec = phurax_devservices::DevService::new("kafka", image, port)
        .host_port(port)
        .env("KAFKA_NODE_ID", "1")
        .env("KAFKA_PROCESS_ROLES", "broker,controller")
        .env(
            "KAFKA_LISTENERS",
            format!("PLAINTEXT://:{port},CONTROLLER://:9093"),
        )
        .env(
            "KAFKA_ADVERTISED_LISTENERS",
            format!("PLAINTEXT://127.0.0.1:{port}"),
        )
        .env("KAFKA_CONTROLLER_LISTENER_NAMES", "CONTROLLER")
        .env(
            "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP",
            "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT",
        )
        .env("KAFKA_CONTROLLER_QUORUM_VOTERS", "1@localhost:9093")
        .env("KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR", "1")
        .env("KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR", "1")
        .env("KAFKA_TRANSACTION_STATE_LOG_MIN_ISR", "1")
        .env("KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS", "0")
        .env("KAFKA_NUM_PARTITIONS", "1");
    let running = phurax_devservices::start(config, &spec).await?;
    let url = format!("{}:{}", running.host, running.port);
    // The published port opens before the broker answers: wait for metadata.
    let probe: rdkafka::producer::BaseProducer = ClientConfig::new()
        .set("bootstrap.servers", &url)
        .set("log_level", "0")
        .create()
        .map_err(|e| Error::config(format!("cannot create a Kafka client: {e}")))?;
    let probe = Arc::new(probe);
    phurax_devservices::retry(Duration::from_secs(60), || {
        let probe = probe.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                probe
                    .client()
                    .fetch_metadata(None, Duration::from_secs(2))
                    .map(|_| ())
                    .map_err(|e| Error::config(format!("Kafka Dev Service not ready: {e}")))
            })
            .await
            .map_err(Error::internal)?
        }
    })
    .await?;
    Ok(url)
}

//! Kafka backend: consumer groups with manual commits after handling
//! (at-least-once), idempotent producer.
//!
//! Extra librdkafka properties go under `[messaging.kafka]`:
//!
//! ```toml
//! [messaging.kafka]
//! "security.protocol" = "SASL_SSL"
//! "sasl.mechanism" = "SCRAM-SHA-512"
//! "sasl.username" = "billing"
//! "sasl.password" = "…"            # keep secrets out of the repository (env-specific config)
//! "ssl.ca.location" = "/etc/ssl/kafka-ca.pem"
//! ```
//!
//! Rules (checked at startup):
//! - properties that weaken delivery guarantees (`enable.auto.commit`,
//!   `group.id`, `enable.idempotence`, `bootstrap.servers`, and their librdkafka
//!   aliases `auto.commit.enable` and `metadata.broker.list`) are managed by Phurax;
//! - certificate and hostname verification cannot be switched off;
//! - SASL/PLAIN only over TLS (`SASL_SSL`): the password would travel in clear text;
//! - the producer's `message.max.bytes` defaults to `messaging.max_payload_bytes`
//!   plus 64 KiB (at least librdkafka's 1,000,000), so every accepted message can
//!   be dead-lettered; the topics' broker-side `max.message.bytes` must allow it too;
//! - in the `prod` profile the connection must use TLS (`SSL` or `SASL_SSL`)
//!   unless `messaging.allow_plaintext = true` (e.g. inside a service mesh with mTLS);
//! - post-quantum key exchange: TLS offers the hybrid X25519MLKEM768 first
//!   (OpenSSL 3.5+ default); with `[network] post_quantum = "require"` only
//!   hybrid groups are allowed (`ssl.curves.list`, which then cannot be set).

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

/// Properties Phurax manages, with the librdkafka aliases that set the
/// same value (CONFIGURATION.md): an alias would otherwise slip past the
/// check and override Phurax's setting.
const RESERVED: [&str; 6] = [
    "enable.auto.commit",
    "auto.commit.enable",
    "group.id",
    "enable.idempotence",
    "bootstrap.servers",
    "metadata.broker.list",
];

/// Refuses a property of `[messaging.kafka]` that Phurax manages.
fn check_reserved(key: &str) -> Result<()> {
    if RESERVED.contains(&key) {
        return Err(Error::config(format!(
            "messaging.kafka.\"{key}\" is managed by Phurax and cannot be set (use messaging.url / messaging.group)"
        )));
    }
    Ok(())
}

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

/// Startup checks of the effective client properties (see the module docs).
pub(crate) fn check_security(
    props: &BTreeMap<String, String>,
    profile: phurax_core::Profile,
    allow_plaintext: bool,
) -> Result<()> {
    let get = |k: &str| props.get(k).map(|v| v.trim().to_ascii_lowercase());
    // librdkafka reads `false`, `f` and `0` (any case) as false, and
    // refuses other spellings only at connect: only a true value passes.
    if let Some(v) = get("enable.ssl.certificate.verification")
        && !matches!(v.as_str(), "true" | "t" | "1")
    {
        return Err(Error::config(format!(
            "messaging.kafka.\"enable.ssl.certificate.verification\" = \"{v}\" is not allowed \
             (certificate verification cannot be switched off): remove the property, and \
             configure \"ssl.ca.location\" with the CA that signed the broker certificates"
        )));
    }
    if get("ssl.endpoint.identification.algorithm").is_some_and(|v| v != "https") {
        return Err(Error::config(
            "messaging.kafka.\"ssl.endpoint.identification.algorithm\" = \"none\" is not allowed: \
             it disables hostname verification",
        ));
    }
    let protocol = get("security.protocol").unwrap_or_else(|| "plaintext".into());
    let mechanism = get("sasl.mechanism").or_else(|| get("sasl.mechanisms"));
    if protocol == "sasl_plaintext" && mechanism.as_deref().unwrap_or("gssapi") == "plain" {
        return Err(Error::config(
            "SASL/PLAIN over SASL_PLAINTEXT sends the password in clear text: use \
             \"security.protocol\" = \"SASL_SSL\"",
        ));
    }
    let tls = matches!(protocol.as_str(), "ssl" | "sasl_ssl");
    if !tls && profile == phurax_core::Profile::Prod && !allow_plaintext {
        return Err(Error::config(format!(
            "Kafka connection without TLS (security.protocol = {protocol}) in prod: set \
             messaging.kafka.\"security.protocol\" = \"SSL\" or \"SASL_SSL\", or \
             messaging.allow_plaintext = true if the network already encrypts (service mesh)"
        )));
    }
    Ok(())
}

impl KafkaBroker {
    pub(crate) fn connect(config: &Config, url: &str) -> Result<Self> {
        let extra: BTreeMap<String, phurax_core::config::Value> =
            config.get_section("messaging.kafka")?;
        let mut base = ClientConfig::new();
        base.set("bootstrap.servers", url);
        let mut props = BTreeMap::new();
        for (k, v) in extra {
            check_reserved(&k)?;
            let value = match v {
                phurax_core::config::Value::String(s) => s,
                other => other.to_string(),
            };
            props.insert(k.clone(), value.clone());
            base.set(k, value);
        }
        check_security(
            &props,
            config.profile(),
            config.get_or("messaging.allow_plaintext", false)?,
        )?;
        let network = phurax_core::NetworkConfig::load(config)?;
        if let Some((key, value)) = post_quantum_groups(&props, network.post_quantum)? {
            base.set(key, value);
        }
        let max_payload: usize =
            config.get_or("messaging.max_payload_bytes", crate::DEFAULT_MAX_PAYLOAD)?;
        let mut producer = base.clone();
        if let Some(limit) = producer_message_max_bytes(&props, max_payload) {
            producer.set("message.max.bytes", limit.to_string());
        }
        let producer: FutureProducer = producer
            .set("enable.idempotence", "true")
            .set("message.timeout.ms", "15000")
            .create()
            .map_err(|e| Error::config(format!("cannot create the Kafka producer: {e}")))?;
        Ok(Self { producer, base })
    }
}

/// Room for the key, the headers (at most a few KiB, see
/// `trace_context`) and the record framing on top of the payload.
const RECORD_OVERHEAD: usize = 64 * 1024;

/// librdkafka's default and largest `message.max.bytes`.
const LIBRDKAFKA_DEFAULT_MAX_BYTES: usize = 1_000_000;
const LIBRDKAFKA_MAX_BYTES: usize = 1_000_000_000;

/// The producer's `message.max.bytes`, unless configured: large enough for
/// every message `messaging.max_payload_bytes` accepts (and so for its dead
/// letter), never below librdkafka's default. librdkafka's default of
/// 1,000,000 bytes is below the default payload limit of 1 MiB, so a
/// message in between could be consumed but neither published nor
/// dead-lettered.
fn producer_message_max_bytes(
    props: &BTreeMap<String, String>,
    max_payload: usize,
) -> Option<usize> {
    if props.contains_key("message.max.bytes") {
        return None;
    }
    Some(
        max_payload
            .saturating_add(RECORD_OVERHEAD)
            .clamp(LIBRDKAFKA_DEFAULT_MAX_BYTES, LIBRDKAFKA_MAX_BYTES),
    )
}

/// Maps a produce error: a record the client or the broker refuses for its
/// size is `Error::PayloadTooLarge` (permanent, see
/// `Dispatch::deliver_dead_letter`).
fn produce_error(e: KafkaError) -> Error {
    match e.rdkafka_error_code() {
        Some(RDKafkaErrorCode::MessageSizeTooLarge | RDKafkaErrorCode::MessageBatchTooLarge) => {
            Error::too_large(format!("Kafka refused the message as too large: {e}"))
        }
        _ => Error::internal(e),
    }
}

/// OpenSSL names of the hybrid post-quantum groups.
const HYBRID_GROUPS: &str = "X25519MLKEM768:SecP256r1MLKEM768";

/// The property that limits TLS to hybrid post-quantum key exchange under
/// `post_quantum = "require"`; `prefer` keeps OpenSSL's default, which
/// offers X25519MLKEM768 first.
fn post_quantum_groups(
    props: &BTreeMap<String, String>,
    policy: phurax_core::PostQuantum,
) -> Result<Option<(&'static str, &'static str)>> {
    if policy != phurax_core::PostQuantum::Require {
        return Ok(None);
    }
    for key in ["ssl.curves.list", "ssl.groups.list"] {
        if props.contains_key(key) {
            return Err(Error::config(format!(
                "messaging.kafka.\"{key}\" cannot be set with network.post_quantum = \"require\": \
                 Phurax allows only the hybrid groups ({HYBRID_GROUPS})"
            )));
        }
    }
    Ok(Some(("ssl.curves.list", HYBRID_GROUPS)))
}

fn kafka_trace_context(msg: &rdkafka::message::BorrowedMessage<'_>) -> super::TraceHeaders {
    use rdkafka::message::{Headers, Message};
    let Some(h) = msg.headers() else {
        return Vec::new();
    };
    let pairs: Vec<(&str, &str)> = h
        .iter()
        .filter_map(|h| Some((h.key, std::str::from_utf8(h.value?).ok()?)))
        .collect();
    super::trace_context(pairs)
}

#[async_trait]
impl Broker for KafkaBroker {
    async fn publish(
        &self,
        topic: &str,
        key: Option<&[u8]>,
        headers: &[(String, String)],
        payload: Vec<u8>,
    ) -> Result<()> {
        let mut record = FutureRecord::<[u8], [u8]>::to(topic).payload(&payload);
        if !headers.is_empty() {
            let mut owned = rdkafka::message::OwnedHeaders::new_with_capacity(headers.len());
            for (k, v) in headers {
                owned = owned.insert(rdkafka::message::Header {
                    key: k,
                    value: Some(v.as_bytes()),
                });
            }
            record = record.headers(owned);
        }
        if let Some(k) = key {
            record = record.key(k);
        }
        self.producer
            .send(record, Duration::from_secs(15))
            .await
            .map(|_| ())
            .map_err(|(e, _)| produce_error(e))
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
                        let headers = kafka_trace_context(&msg);
                        let position =
                            format!("kafka:{}:{}:{}", msg.topic(), msg.partition(), msg.offset());
                        // The offset is committed only once the message is
                        // handled or dead-lettered. While the dead-letter
                        // topic cannot be written, the dead letter is
                        // published again with backoff (the partition waits,
                        // keeping its order); after messaging.
                        // dead_letter_retries the consumer stops uncommitted
                        // and the health check reports it.
                        let delivery = dispatch
                            .handle(key, headers, payload, Some(position.clone()))
                            .await;
                        if !dispatch
                            .settle_in_place(delivery, &position, crate::retry_delay)
                            .await
                        {
                            return;
                        }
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
    let image = phurax_devservices::image(config, "kafka", "apache/kafka:4.3.2")?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    #[test]
    fn managed_properties_and_their_aliases_are_refused() {
        for key in [
            "enable.auto.commit",
            "auto.commit.enable",
            "group.id",
            "enable.idempotence",
            "bootstrap.servers",
            "metadata.broker.list",
        ] {
            let err = check_reserved(key).expect_err(key).to_string();
            assert!(err.contains(key), "{err}");
        }
        check_reserved("security.protocol").unwrap();
    }

    /// A TLS server offering only `groups`; records each agreed group.
    async fn tls_server(
        groups: Vec<&'static dyn tokio_rustls::rustls::crypto::SupportedKxGroup>,
    ) -> (u16, std::path::PathBuf, Arc<std::sync::Mutex<Vec<String>>>) {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        use tokio_rustls::rustls;
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test root ca");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ca = std::env::temp_dir().join(format!("phurax-kafka-pq-{nanos}.pem"));
        std::fs::write(&ca, ca_cert.pem()).unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, record) = (acceptor.clone(), record.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await
                        && let Some(g) = tls.get_ref().1.negotiated_key_exchange_group()
                    {
                        record.lock().unwrap().push(format!("{:?}", g.name()));
                    }
                });
            }
        });
        (port, ca, seen)
    }

    /// Lets librdkafka connect over TLS; returns the groups the server saw.
    async fn handshake(
        groups: Vec<&'static dyn tokio_rustls::rustls::crypto::SupportedKxGroup>,
        policy: phurax_core::PostQuantum,
    ) -> Vec<String> {
        let (port, ca, seen) = tls_server(groups).await;
        let mut config = ClientConfig::new();
        config
            .set("bootstrap.servers", format!("localhost:{port}"))
            .set("security.protocol", "SSL")
            .set("ssl.ca.location", ca.display().to_string())
            .set("log_level", "0");
        if let Some((k, v)) = post_quantum_groups(&BTreeMap::new(), policy).unwrap() {
            config.set(k, v);
        }
        let client: rdkafka::producer::BaseProducer = config.create().unwrap();
        let _ = tokio::task::spawn_blocking(move || {
            client.client().fetch_metadata(None, Duration::from_secs(2))
        })
        .await;
        let _ = std::fs::remove_file(ca);
        seen.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn tls_offers_and_can_require_post_quantum_key_exchange() {
        use phurax_core::PostQuantum::{Prefer, Require};
        use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group::{
            SECP256R1, X25519, X25519MLKEM768,
        };
        // Default: the hybrid group is offered first and chosen.
        let seen = handshake(vec![X25519, X25519MLKEM768], Prefer).await;
        assert!(
            !seen.is_empty() && seen.iter().all(|g| g == "X25519MLKEM768"),
            "{seen:?}"
        );
        // Prefer still talks to a classical broker.
        let seen = handshake(vec![X25519, SECP256R1], Prefer).await;
        assert!(!seen.is_empty(), "{seen:?}");
        // Require refuses it: no handshake completes.
        let seen = handshake(vec![X25519, SECP256R1], Require).await;
        assert!(seen.is_empty(), "{seen:?}");
        let seen = handshake(vec![X25519, X25519MLKEM768], Require).await;
        assert!(
            !seen.is_empty() && seen.iter().all(|g| g == "X25519MLKEM768"),
            "{seen:?}"
        );
        // The group list cannot be loosened by configuration.
        let err = post_quantum_groups(&props(&[("ssl.curves.list", "X25519")]), Require)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ssl.curves.list"), "{err}");
        assert!(
            post_quantum_groups(&props(&[("ssl.curves.list", "X25519")]), Prefer)
                .unwrap()
                .is_none()
        );
    }

    fn props(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn plaintext_only_outside_prod_or_when_allowed() {
        assert!(check_security(&props(&[]), Profile::Dev, false).is_ok());
        let err = check_security(&props(&[]), Profile::Prod, false).unwrap_err();
        assert!(err.to_string().contains("without TLS"), "{err}");
        assert!(check_security(&props(&[]), Profile::Prod, true).is_ok());
        assert!(
            check_security(
                &props(&[("security.protocol", "SASL_SSL")]),
                Profile::Prod,
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn verification_cannot_be_disabled() {
        let p = props(&[
            ("security.protocol", "SSL"),
            ("enable.ssl.certificate.verification", "false"),
        ]);
        assert!(check_security(&p, Profile::Dev, true).is_err());
        let p = props(&[
            ("security.protocol", "SSL"),
            ("ssl.endpoint.identification.algorithm", "NONE"),
        ]);
        assert!(check_security(&p, Profile::Dev, true).is_err());
    }

    /// Every spelling librdkafka reads as false is refused, not only
    /// `false` (a TOML integer `0` arrives as `"0"`).
    #[test]
    fn verification_cannot_be_disabled_by_any_spelling() {
        for off in ["0", "f", "F", "FALSE", " false ", "no", "off", ""] {
            let p = props(&[
                ("security.protocol", "SSL"),
                ("enable.ssl.certificate.verification", off),
            ]);
            assert!(check_security(&p, Profile::Prod, false).is_err(), "{off:?}");
        }
        for on in ["true", "TRUE", "t", "1"] {
            let p = props(&[
                ("security.protocol", "SSL"),
                ("enable.ssl.certificate.verification", on),
            ]);
            assert!(check_security(&p, Profile::Prod, false).is_ok(), "{on:?}");
        }
        for algorithm in ["none", "", " NONE"] {
            let p = props(&[
                ("security.protocol", "SSL"),
                ("ssl.endpoint.identification.algorithm", algorithm),
            ]);
            assert!(
                check_security(&p, Profile::Prod, false).is_err(),
                "{algorithm:?}"
            );
        }
        let p = props(&[
            ("security.protocol", "SSL"),
            ("ssl.endpoint.identification.algorithm", "HTTPS"),
        ]);
        assert!(check_security(&p, Profile::Prod, false).is_ok());
    }

    #[test]
    fn sasl_plain_needs_tls() {
        let p = props(&[
            ("security.protocol", "SASL_PLAINTEXT"),
            ("sasl.mechanism", "PLAIN"),
        ]);
        assert!(check_security(&p, Profile::Dev, true).is_err());
        let p = props(&[
            ("security.protocol", "SASL_SSL"),
            ("sasl.mechanism", "PLAIN"),
        ]);
        assert!(check_security(&p, Profile::Prod, false).is_ok());
    }

    /// Produces `bytes` with a producer of `message_max_bytes` (librdkafka's
    /// default if `None`) to an unreachable broker: the size check is local.
    async fn produce(message_max_bytes: Option<usize>, bytes: usize) -> Result<()> {
        let mut config = ClientConfig::new();
        config
            .set("bootstrap.servers", "127.0.0.1:1")
            .set("message.timeout.ms", "200")
            .set("log_level", "0");
        if let Some(limit) = message_max_bytes {
            config.set("message.max.bytes", limit.to_string());
        }
        let producer: FutureProducer = config.create().unwrap();
        let payload = vec![b'x'; bytes];
        producer
            .send(
                FutureRecord::<[u8], [u8]>::to("orders.dlq").payload(&payload),
                Duration::from_secs(1),
            )
            .await
            .map(|_| ())
            .map_err(|(e, _)| produce_error(e))
    }

    /// Every payload `messaging.max_payload_bytes` accepts fits the
    /// producer, so its dead letter can be published: librdkafka's default
    /// of 1,000,000 bytes is below the default payload limit of 1 MiB.
    #[tokio::test]
    async fn the_producer_takes_every_payload_the_consumer_accepts() {
        let limit = producer_message_max_bytes(&props(&[]), crate::DEFAULT_MAX_PAYLOAD).unwrap();
        assert!(
            limit >= crate::DEFAULT_MAX_PAYLOAD + RECORD_OVERHEAD,
            "{limit}"
        );
        // Small payload limits keep librdkafka's default, huge ones its cap.
        assert_eq!(
            producer_message_max_bytes(&props(&[]), 1024),
            Some(LIBRDKAFKA_DEFAULT_MAX_BYTES)
        );
        assert_eq!(
            producer_message_max_bytes(&props(&[]), usize::MAX),
            Some(LIBRDKAFKA_MAX_BYTES)
        );
        // An operator setting is kept.
        assert_eq!(
            producer_message_max_bytes(&props(&[("message.max.bytes", "500000")]), 1 << 20),
            None
        );
        // A payload between librdkafka's default and 1 MiB: refused as too
        // large (permanent) with the default, not refused for its size with
        // the computed limit (it only times out on the unreachable broker).
        let payload = crate::DEFAULT_MAX_PAYLOAD - 100;
        let err = produce(None, payload).await.unwrap_err();
        assert!(matches!(err, Error::PayloadTooLarge(_)), "{err}");
        let err = produce(Some(limit), payload).await.unwrap_err();
        assert!(!matches!(err, Error::PayloadTooLarge(_)), "{err}");
    }

    #[test]
    fn tls_and_sasl_are_compiled_in() {
        // librdkafka rejects these at creation time if built without SSL/SASL support.
        let producer: std::result::Result<FutureProducer, _> = ClientConfig::new()
            .set("bootstrap.servers", "127.0.0.1:1")
            .set("security.protocol", "SASL_SSL")
            .set("sasl.mechanism", "SCRAM-SHA-512")
            .set("sasl.username", "u")
            .set("sasl.password", "p")
            .create();
        assert!(producer.is_ok(), "{:?}", producer.err());
    }
}

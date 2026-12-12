//! NATS backend.
//!
//! Core NATS (default): queue groups, one member of a group gets each
//! message, at-most-once. JetStream (`messaging.nats.jetstream = true`):
//! publishes wait for the server's acknowledgement, consumers are durable
//! pull consumers (one per group and topic) that acknowledge after handling,
//! at-least-once.
//!
//! ```toml
//! [messaging.nats]
//! token = "…"                      # or user + password
//! user = "billing"
//! password = "…"
//! tls_required = true              # implied by a tls:// URL
//! root_ca = "/etc/nats/ca.pem"     # private CA
//! client_cert = "/etc/nats/client.pem"   # mTLS
//! client_key = "/etc/nats/client-key.pem"
//! jetstream = true
//! stream = "PHURAX"                # default: app.name in upper case
//! subjects = ["orders.>"]          # subjects the stream stores
//! create_stream = true             # default: true in dev/test, false in prod
//! ```
//!
//! In the `prod` profile the connection must use TLS (`tls://` URL or
//! `tls_required`) unless `messaging.allow_plaintext = true`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_nats::jetstream;
use async_trait::async_trait;
use futures_util::StreamExt;
use phurax_core::{Config, Error, Profile, Result};
use serde::Deserialize;

use crate::{Broker, Dispatch};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NatsConfig {
    token: Option<String>,
    user: Option<String>,
    password: Option<String>,
    tls_required: bool,
    root_ca: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    jetstream: bool,
    stream: Option<String>,
    subjects: Option<Vec<String>>,
    create_stream: Option<bool>,
}

/// Startup checks: TLS in prod, complete mTLS settings, one auth method.
fn check_security(
    cfg: &NatsConfig,
    url: &str,
    profile: Profile,
    allow_plaintext: bool,
) -> Result<()> {
    if cfg.client_cert.is_some() != cfg.client_key.is_some() {
        return Err(Error::config(
            "messaging.nats.client_cert and client_key must be set together (mTLS)",
        ));
    }
    if cfg.token.is_some() && (cfg.user.is_some() || cfg.password.is_some()) {
        return Err(Error::config(
            "messaging.nats: use either token or user/password, not both",
        ));
    }
    if cfg.user.is_some() != cfg.password.is_some() {
        return Err(Error::config(
            "messaging.nats.user and password must be set together",
        ));
    }
    let tls = cfg.tls_required
        || cfg.client_cert.is_some()
        || url
            .split(',')
            .all(|u| u.trim().to_ascii_lowercase().starts_with("tls://"));
    if !tls && profile == Profile::Prod && !allow_plaintext {
        return Err(Error::config(
            "NATS connection without TLS in prod: use a tls:// URL or messaging.nats.tls_required = true, \
             or messaging.allow_plaintext = true if the network already encrypts (service mesh)",
        ));
    }
    Ok(())
}

fn options(cfg: &NatsConfig) -> async_nats::ConnectOptions {
    let mut o = async_nats::ConnectOptions::new().name("phurax");
    if let Some(t) = &cfg.token {
        o = o.token(t.clone());
    }
    if let (Some(u), Some(p)) = (&cfg.user, &cfg.password) {
        o = o.user_and_password(u.clone(), p.clone());
    }
    if cfg.tls_required {
        o = o.require_tls(true);
    }
    if let Some(ca) = &cfg.root_ca {
        o = o.add_root_certificates(ca.clone());
    }
    if let (Some(c), Some(k)) = (&cfg.client_cert, &cfg.client_key) {
        o = o.add_client_certificate(c.clone(), k.clone());
    }
    o
}

struct JetStream {
    context: jetstream::Context,
    stream: String,
}

pub(crate) struct NatsBroker {
    client: async_nats::Client,
    jetstream: Option<JetStream>,
}

/// A stream name from the application name: `my-app` → `MY_APP`.
fn stream_name(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "PHURAX".into() } else { s }
}

/// A durable consumer name: letters, digits, `_` and `-` only.
fn durable_name(group: &str, topic: &str) -> String {
    format!("{group}-{topic}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Without configured subjects (dev/test), the stream stores all subjects
/// under the first segment of each consumed topic (`orders.placed` →
/// `orders.>`), which covers the topic, its dead letters and, in most
/// layouts, what the application publishes.
fn default_subjects() -> Vec<String> {
    let mut subjects: Vec<String> = crate::registrations()
        .into_iter()
        .map(|r| {
            let first = r.topic.split('.').next().unwrap_or(r.topic);
            format!("{first}.>")
        })
        .collect();
    subjects.sort();
    subjects.dedup();
    if subjects.is_empty() {
        subjects.push("events.>".into());
    }
    subjects
}

impl NatsBroker {
    pub(crate) async fn connect(config: &Config, url: &str) -> Result<Self> {
        let cfg: NatsConfig = config.get_section("messaging.nats")?;
        check_security(
            &cfg,
            url,
            config.profile(),
            config.get_or("messaging.allow_plaintext", false)?,
        )?;
        let start = Instant::now();
        let client = loop {
            match options(&cfg).connect(url).await {
                Ok(client) => break client,
                Err(e) if start.elapsed() > Duration::from_secs(30) => {
                    return Err(Error::config(format!("cannot connect to NATS: {e}")));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        };
        let jetstream = if cfg.jetstream {
            let context = jetstream::new(client.clone());
            let stream = match &cfg.stream {
                Some(s) => s.clone(),
                None => stream_name(&config.get_or("app.name", "phurax".to_string())?),
            };
            let create = cfg
                .create_stream
                .unwrap_or(config.profile().is_dev_or_test());
            if create {
                let subjects = cfg.subjects.clone().unwrap_or_else(default_subjects);
                context
                    .get_or_create_stream(jetstream::stream::Config {
                        name: stream.clone(),
                        subjects,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| {
                        Error::config(format!("cannot create JetStream stream `{stream}`: {e}"))
                    })?;
            } else {
                context.get_stream(&stream).await.map_err(|e| {
                    Error::config(format!(
                        "JetStream stream `{stream}` not found ({e}): create it, or set \
                         messaging.nats.create_stream = true"
                    ))
                })?;
            }
            Some(JetStream { context, stream })
        } else {
            None
        };
        Ok(Self { client, jetstream })
    }
}

fn nats_trace_context(headers: Option<&async_nats::HeaderMap>) -> super::TraceHeaders {
    let Some(h) = headers else {
        return Vec::new();
    };
    super::trace_context(
        super::TRACE_HEADERS
            .iter()
            .filter_map(|k| h.get(*k).map(|v| (*k, v.as_str()))),
    )
}

/// A message NATS refuses for its size: `Error::PayloadTooLarge`, which is
/// permanent (see `Dispatch::deliver_dead_letter`), as for Kafka.
fn too_large(e: &dyn std::fmt::Display) -> Error {
    Error::too_large(format!("NATS refused the message as too large: {e}"))
}

/// A core NATS publish error; a payload above the server's `max_payload`
/// is refused by the client before sending.
fn publish_error(e: async_nats::client::PublishError) -> Error {
    if e.kind() == async_nats::client::PublishErrorKind::MaxPayloadExceeded {
        too_large(&e)
    } else {
        Error::internal(e)
    }
}

/// A JetStream publish error: `Ok` with `Error::PayloadTooLarge` if the
/// client (server `max_payload`) or the stream (`max_msg_size`) refused the
/// message for its size; any other error is handed back.
fn jetstream_publish_error(
    e: jetstream::context::PublishError,
) -> std::result::Result<Error, jetstream::context::PublishError> {
    let stream_refused = || {
        std::error::Error::source(&e)
            .and_then(|s| s.downcast_ref::<jetstream::Error>())
            .is_some_and(|s| s.error_code() == jetstream::ErrorCode::STREAM_MESSAGE_EXCEEDS_MAXIMUM)
    };
    match e.kind() {
        jetstream::context::PublishErrorKind::MaxPayloadExceeded => Ok(too_large(&e)),
        jetstream::context::PublishErrorKind::Other if stream_refused() => Ok(too_large(&e)),
        _ => Err(e),
    }
}

#[async_trait]
impl Broker for NatsBroker {
    async fn publish(
        &self,
        topic: &str,
        _key: Option<&[u8]>,
        headers: &[(String, String)],
        payload: Vec<u8>,
    ) -> Result<()> {
        let mut map = async_nats::HeaderMap::new();
        for (k, v) in headers {
            map.insert(k.as_str(), v.as_str());
        }
        if let Some(js) = &self.jetstream {
            // The second await waits for the stream's acknowledgement: stored.
            let stored = js
                .context
                .publish_with_headers(topic.to_string(), map, payload.into())
                .await
                .map_err(|e| jetstream_publish_error(e).unwrap_or_else(Error::internal))?
                .await;
            return stored.map(|_| ()).map_err(|e| {
                jetstream_publish_error(e).unwrap_or_else(|e| {
                    Error::internal(std::io::Error::other(format!(
                        "JetStream did not store the message on `{topic}` (is it covered by stream `{}`?): {e}",
                        js.stream
                    )))
                })
            });
        }
        self.client
            .publish_with_headers(topic.to_string(), map, payload.into())
            .await
            .map_err(publish_error)?;
        // Wait until the server has the message, so a returned Ok means sent.
        self.client.flush().await.map_err(Error::internal)
    }

    async fn consume(
        &self,
        topic: &str,
        group: &str,
        dispatch: Arc<Dispatch>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        if let Some(js) = &self.jetstream {
            let stream = js
                .context
                .get_stream(&js.stream)
                .await
                .map_err(Error::internal)?;
            let name = durable_name(group, topic);
            let consumer: jetstream::consumer::PullConsumer = stream
                .get_or_create_consumer(
                    &name,
                    jetstream::consumer::pull::Config {
                        durable_name: Some(name.clone()),
                        filter_subject: topic.to_string(),
                        ack_policy: jetstream::consumer::AckPolicy::Explicit,
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| {
                    Error::config(format!("cannot create JetStream consumer `{name}`: {e}"))
                })?;
            let mut messages = consumer.messages().await.map_err(Error::internal)?;
            let topic = topic.to_string();
            return Ok(tokio::spawn(async move {
                while let Some(next) = messages.next().await {
                    match next {
                        Ok(msg) => {
                            let headers = nats_trace_context(msg.headers.as_ref());
                            let position = msg
                                .info()
                                .ok()
                                .map(|i| format!("nats:{}:{}", i.stream, i.stream_sequence));
                            let delivered = msg
                                .info()
                                .map(|i| u64::try_from(i.delivered).unwrap_or(1))
                                .unwrap_or(1);
                            let delivery = dispatch
                                .handle(None, headers, msg.payload.to_vec(), position.clone())
                                .await;
                            if let Some(position) = &position {
                                dispatch.note_redelivery(&delivery, position, delivered);
                            }
                            // A message neither handled nor dead-lettered is
                            // redelivered later instead of acknowledged.
                            let ack = match delivery {
                                crate::Delivery::Done => msg.ack().await,
                                crate::Delivery::Retry(_) => {
                                    let attempt = u32::try_from(delivered.saturating_sub(1))
                                        .unwrap_or(u32::MAX);
                                    msg.ack_with(jetstream::AckKind::Nak(Some(crate::retry_delay(
                                        attempt,
                                    ))))
                                    .await
                                }
                            };
                            if let Err(e) = ack {
                                tracing::warn!(topic = %topic, error = %e, "JetStream ack failed");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(topic = %topic, error = %e, "JetStream receive error");
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                    }
                }
            }));
        }
        let mut sub = self
            .client
            .queue_subscribe(topic.to_string(), group.to_string())
            .await
            .map_err(Error::internal)?;
        // Make sure the subscription is registered before publishers run.
        self.client.flush().await.map_err(Error::internal)?;
        Ok(tokio::spawn(async move {
            while let Some(msg) = sub.next().await {
                let headers = nats_trace_context(msg.headers.as_ref());
                // Core NATS has no redelivery: nothing to acknowledge.
                let _ = dispatch
                    .handle(None, headers, msg.payload.to_vec(), None)
                    .await;
            }
        }))
    }

    async fn health(&self) -> std::result::Result<(), String> {
        match self.client.connection_state() {
            async_nats::connection::State::Connected => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }
}

#[cfg(feature = "devservices")]
pub(crate) async fn dev_service(config: &phurax_core::Config) -> Result<String> {
    let image = phurax_devservices::image(config, "nats", "nats:2.15-alpine")?;
    // `-js` enables JetStream (used when messaging.nats.jetstream = true).
    let spec = phurax_devservices::DevService::new("nats", image, 4222).args(["-js"]);
    let running = phurax_devservices::start(config, &spec).await?;
    Ok(format!("nats://{}:{}", running.host, running.port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Size refusals are `PayloadTooLarge` (so a dead letter falls back to
    /// one without body, as for Kafka); other errors stay internal.
    #[test]
    fn size_refusals_are_payload_too_large() {
        use jetstream::context::{PublishError, PublishErrorKind};
        let size = |r: std::result::Result<Error, PublishError>| {
            matches!(r, Ok(Error::PayloadTooLarge(_)))
        };
        // The client's check against the server's `max_payload`.
        assert!(size(jetstream_publish_error(PublishError::new(
            PublishErrorKind::MaxPayloadExceeded
        ))));
        // The stream's `max_msg_size`, in the server's acknowledgement.
        let server = |err_code: u64| -> jetstream::Error {
            serde_json::from_value(serde_json::json!({
                "code": 400, "err_code": err_code, "description": "refused"
            }))
            .unwrap()
        };
        assert!(size(jetstream_publish_error(PublishError::with_source(
            PublishErrorKind::Other,
            server(10054)
        ))));
        // Not size errors: handed back.
        for e in [
            PublishError::with_source(PublishErrorKind::Other, server(10059)),
            PublishError::new(PublishErrorKind::Other),
            PublishError::new(PublishErrorKind::TimedOut),
            PublishError::new(PublishErrorKind::StreamNotFound),
        ] {
            assert!(jetstream_publish_error(e).is_err());
        }
    }

    /// Core NATS: a payload above the server's `max_payload` is refused
    /// locally with `MaxPayloadExceeded`, mapped like JetStream's.
    #[test]
    fn core_size_refusal_is_payload_too_large() {
        use async_nats::client::{PublishError, PublishErrorKind};
        assert!(matches!(
            publish_error(PublishError::new(PublishErrorKind::MaxPayloadExceeded)),
            Error::PayloadTooLarge(_)
        ));
        assert!(!matches!(
            publish_error(PublishError::new(PublishErrorKind::Send)),
            Error::PayloadTooLarge(_)
        ));
    }

    #[test]
    fn prod_needs_tls() {
        let cfg = NatsConfig::default();
        assert!(check_security(&cfg, "nats://h:4222", Profile::Dev, false).is_ok());
        assert!(check_security(&cfg, "nats://h:4222", Profile::Prod, false).is_err());
        assert!(check_security(&cfg, "nats://h:4222", Profile::Prod, true).is_ok());
        assert!(check_security(&cfg, "tls://h:4222", Profile::Prod, false).is_ok());
        assert!(check_security(&cfg, "tls://a:4222,nats://b:4222", Profile::Prod, false).is_err());
        let required = NatsConfig {
            tls_required: true,
            ..Default::default()
        };
        assert!(check_security(&required, "nats://h:4222", Profile::Prod, false).is_ok());
    }

    #[test]
    fn auth_settings_must_be_complete() {
        let half_mtls = NatsConfig {
            client_cert: Some("c.pem".into()),
            ..Default::default()
        };
        assert!(check_security(&half_mtls, "tls://h", Profile::Dev, false).is_err());
        let both = NatsConfig {
            token: Some("t".into()),
            user: Some("u".into()),
            password: Some("p".into()),
            ..Default::default()
        };
        assert!(check_security(&both, "tls://h", Profile::Dev, false).is_err());
        let no_password = NatsConfig {
            user: Some("u".into()),
            ..Default::default()
        };
        assert!(check_security(&no_password, "tls://h", Profile::Dev, false).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(stream_name("my-app"), "MY_APP");
        assert_eq!(
            durable_name("billing", "orders.placed"),
            "billing-orders_placed"
        );
    }
}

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
    claimed: Claimed,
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

/// The description a phurax durable carries: group and topic exactly
/// (`{:?}` quotes and escapes them, so it is injective where
/// [`durable_name`] is not).
fn consumer_description(group: &str, topic: &str) -> String {
    format!("{DESCRIPTION_PREFIX}group {group:?}, topic {topic:?}")
}

const DESCRIPTION_PREFIX: &str = "phurax: ";

/// [`durable_name`] maps `.` to `_` and joins with `-`, so `orders.placed`
/// and `orders_placed` (or groups `x.y` and `x_y`) share one name, and
/// `get_or_create_consumer` hands back an existing durable without comparing
/// its configuration. A durable found on the server is therefore used only
/// if it filters exactly this topic and, when it carries a phurax
/// description, that description names exactly this group and topic.
/// Durables created before descriptions were set are recognised by their
/// filter alone, so existing deployments keep their position. Anything else
/// is a start error instead of one handler receiving another topic's
/// messages.
fn check_durable(existing: &jetstream::consumer::Config, group: &str, topic: &str) -> Result<()> {
    let name = durable_name(group, topic);
    let fix = "rename the group or topic so their durable names differ, or delete the \
               durable consumer if it is stale (`nats consumer rm`)";
    let ours = consumer_description(group, topic);
    if let Some(other) = existing
        .description
        .as_deref()
        .filter(|d| *d != ours)
        .and_then(|d| d.strip_prefix(DESCRIPTION_PREFIX))
    {
        return Err(Error::config(format!(
            "JetStream durable consumer `{name}` belongs to another consumer ({other}), not \
             group {group:?}, topic {topic:?}: {fix}"
        )));
    }
    if existing.filter_subject != topic {
        return Err(Error::config(format!(
            "JetStream durable consumer `{name}` filters subject `{}`, not topic `{topic}`: {fix}",
            existing.filter_subject
        )));
    }
    Ok(())
}

/// Durable names taken by the consumers of this process, with the group
/// and topic that took them: a second (group, topic) pair mapping to the
/// same name is refused at start.
#[derive(Default)]
struct Claimed(std::sync::Mutex<std::collections::HashMap<String, (String, String)>>);

impl Claimed {
    fn claim(&self, group: &str, topic: &str) -> Result<String> {
        let name = durable_name(group, topic);
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match map.get(&name) {
            Some((g, t)) if g != group || t != topic => Err(Error::config(format!(
                "JetStream consumers group {g:?}, topic {t:?} and group {group:?}, topic {topic:?} \
                 would share the durable consumer `{name}` (`.` becomes `_`, `-` joins group and \
                 topic): rename one group or topic"
            ))),
            _ => {
                map.insert(name.clone(), (group.to_string(), topic.to_string()));
                Ok(name)
            }
        }
    }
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
            Some(JetStream {
                context,
                stream,
                claimed: Claimed::default(),
            })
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
            let name = js.claimed.claim(group, topic)?;
            let consumer: jetstream::consumer::PullConsumer = stream
                .get_or_create_consumer(
                    &name,
                    jetstream::consumer::pull::Config {
                        durable_name: Some(name.clone()),
                        description: Some(consumer_description(group, topic)),
                        filter_subject: topic.to_string(),
                        ack_policy: jetstream::consumer::AckPolicy::Explicit,
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| {
                    Error::config(format!("cannot create JetStream consumer `{name}`: {e}"))
                })?;
            check_durable(&consumer.cached_info().config, group, topic)?;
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

    /// K22: `durable_name` is lossy (`orders.placed` and `orders_placed`
    /// both map to `billing-orders_placed`), and `get_or_create_consumer`
    /// hands back an existing durable without comparing its filter. Two
    /// colliding consumers in one process are refused before the server is
    /// asked.
    #[test]
    fn colliding_durables_in_one_process_are_refused() {
        let claimed = Claimed::default();
        assert!(claimed.claim("billing", "orders.placed").is_ok());
        // The same group and topic again (a second handler instance): fine.
        assert!(claimed.claim("billing", "orders.placed").is_ok());
        let err = claimed
            .claim("billing", "orders_placed")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("orders.placed") && err.contains("orders_placed"),
            "{err}"
        );
        // `-` joins group and topic: (a-b, c) and (a, b-c) collide too.
        assert!(claimed.claim("a-b", "c").is_ok());
        assert!(claimed.claim("a", "b-c").is_err());
        // Groups collide like topics: `x.y` and `x_y` on one topic.
        assert!(claimed.claim("x.y", "t").is_ok());
        assert!(claimed.claim("x_y", "t").is_err());
    }

    /// K22: a durable found on the server must belong to this group and
    /// topic; one created for another topic (or another group) is refused
    /// instead of consumed with its old filter.
    #[test]
    fn existing_durable_of_another_topic_is_refused() {
        use jetstream::consumer::Config as C;
        let ours = C {
            durable_name: Some(durable_name("billing", "orders_placed")),
            description: Some(consumer_description("billing", "orders_placed")),
            filter_subject: "orders_placed".into(),
            ..Default::default()
        };
        assert!(check_durable(&ours, "billing", "orders_placed").is_ok());
        // Created by `orders.placed` in the same group: same name, other topic.
        let other_topic = C {
            description: Some(consumer_description("billing", "orders.placed")),
            filter_subject: "orders.placed".into(),
            ..ours.clone()
        };
        let err = check_durable(&other_topic, "billing", "orders_placed")
            .unwrap_err()
            .to_string();
        assert!(err.contains("orders.placed"), "{err}");
        // Created by group `x.y`; same topic and filter, other group.
        let other_group = C {
            description: Some(consumer_description("x.y", "t")),
            filter_subject: "t".into(),
            ..Default::default()
        };
        assert!(check_durable(&other_group, "x_y", "t").is_err());
        // A durable from before this check (no description) is still used
        // when its filter is exactly the topic ...
        let legacy = C {
            filter_subject: "orders_placed".into(),
            ..Default::default()
        };
        assert!(check_durable(&legacy, "billing", "orders_placed").is_ok());
        // ... and refused when it filters another subject.
        let legacy_other = C {
            filter_subject: "orders.placed".into(),
            ..Default::default()
        };
        assert!(check_durable(&legacy_other, "billing", "orders_placed").is_err());
        let unfiltered = C::default();
        assert!(check_durable(&unfiltered, "billing", "orders_placed").is_err());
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

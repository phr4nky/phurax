//! Transactional outbox (a database with transactions and `nats`/`kafka`):
//! publish messages in the same database transaction as the data they
//! describe.
//!
//! ```ignore
//! let mut tx = self.db.begin().await?;
//! sqlx::query("INSERT INTO orders …").execute(&mut *tx).await?;
//! self.outbox.publish(&mut tx, "orders.placed", &OrderPlaced { … }).await?;
//! tx.commit().await?;   // the order and its message, or neither
//! ```
//!
//! - The message is a row in `phurax_outbox` (created at startup), written
//!   with the caller's transaction: a rollback drops it, a commit keeps it.
//!   No message is ever sent for data that was not committed, and none is
//!   lost when the broker is down.
//! - A relay on every instance sends committed rows and deletes them. Rows
//!   are claimed so that other relays skip them (`FOR UPDATE SKIP LOCKED` on
//!   PostgreSQL, MySQL and Oracle, `READPAST` on SQL Server, a write lock on
//!   SQLite, a lease on MongoDB), so instances share the work without
//!   sending a row twice at the same time.
//! - **At least once:** a crash between sending and deleting sends the
//!   message again, with the same `phurax-message-id`: consumers marked
//!   `#[incoming("…", idempotent)]` skip the duplicate.
//! - Order: messages are sent in insertion order (of the row ids). After a
//!   failure the message is retried later with exponential backoff (up to
//!   `max_backoff_secs`), and no later message is sent before it: a relay
//!   sends a message only while no older one is pending, whether that one
//!   waits for its retry or another relay is sending it. After
//!   `max_attempts` a message is given up (logged as an error, kept in the
//!   table with `last_error`, counted by [`Outbox::failed`]) so it cannot
//!   block the outbox forever. Webhook deliveries, mails and tasks are
//!   independent: they neither wait for other rows nor hold them up.
//! - The trace context of the transaction is stored and continued when the
//!   message is sent (`otel`).
//!
//! ```toml
//! [outbox]
//! poll_interval_ms = 500
//! batch_size = 100
//! max_backoff_secs = 300
//! max_attempts = 50
//! ready_max_pending = 10000      # readiness DOWN above this backlog (off by default)
//! ready_max_age_secs = 300       # … or when the oldest message waits longer
//! ```
//!
//! Every 10 seconds the relay records the backlog as gauges:
//! `outbox_pending_messages`, `outbox_failed_messages` and
//! `outbox_oldest_pending_age_seconds`. With `ready_max_pending` or
//! `ready_max_age_secs`, the readiness check `outbox` reports DOWN while the
//! backlog is over the limit: the platform stops sending traffic that would
//! only grow it. All instances share one outbox, so all of them turn
//! unready together: set the limits well above normal peaks and alert on
//! the gauges first.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
#[cfg(feature = "messaging")]
use phurax_core::db::OutboxRecord;
use phurax_core::db::{OutboxStore, backoff_secs};
use phurax_core::{BoxFuture, Component, Container, Error, Extension, Result};
#[cfg(feature = "messaging")]
use phurax_messaging::Messaging;
use serde::Deserialize;
#[cfg(feature = "messaging")]
use serde::Serialize;
use tokio::sync::watch;

pub use phurax_core::db::{Backlog, OutboxEntry};

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct OutboxConfig {
    /// `false`: this instance records rows but leaves sending them to the
    /// instances that relay (API-only instances, tests).
    relay: bool,
    poll_interval_ms: u64,
    batch_size: i64,
    max_backoff_secs: u64,
    max_attempts: i32,
    ready_max_pending: Option<i64>,
    ready_max_age_secs: Option<u64>,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            relay: true,
            poll_interval_ms: 500,
            batch_size: 100,
            max_backoff_secs: 300,
            max_attempts: 50,
            ready_max_pending: None,
            ready_max_age_secs: None,
        }
    }
}

async fn backlog(store: &dyn OutboxStore, max_attempts: i32) -> Result<Backlog> {
    let b = store.outbox_backlog(max_attempts).await?;
    metrics::gauge!("outbox_pending_messages").set(b.pending as f64);
    metrics::gauge!("outbox_failed_messages").set(b.failed as f64);
    metrics::gauge!("outbox_oldest_pending_age_seconds").set(b.oldest_pending_age_secs);
    Ok(b)
}

/// Why the backlog is over a readiness limit, or `None`.
fn over_limit(b: &Backlog, max_pending: Option<i64>, max_age_secs: Option<u64>) -> Option<String> {
    if let Some(max) = max_pending
        && b.pending > max
    {
        return Some(format!(
            "{} messages waiting in the outbox (ready_max_pending = {max})",
            b.pending
        ));
    }
    if let Some(max) = max_age_secs
        && b.oldest_pending_age_secs > max as f64
    {
        return Some(format!(
            "the oldest outbox message waits for {:.0} s (ready_max_age_secs = {max})",
            b.oldest_pending_age_secs
        ));
    }
    None
}

/// Readiness from the last backlog the relay measured.
struct BacklogHealth {
    last: Arc<Mutex<Option<Backlog>>>,
    max_pending: Option<i64>,
    max_age_secs: Option<u64>,
}

#[async_trait]
impl phurax_core::HealthCheck for BacklogHealth {
    fn name(&self) -> &str {
        "outbox"
    }

    async fn check(&self) -> std::result::Result<(), String> {
        let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
        match last {
            Some(b) => over_limit(&b, self.max_pending, self.max_age_secs).map_or(Ok(()), Err),
            // Not measured yet: the database check reports database trouble.
            None => Ok(()),
        }
    }
}

/// Records messages in the caller's transaction. Inject it with
/// `#[inject] outbox: Outbox`.
#[derive(Clone)]
pub struct Outbox {
    #[cfg(feature = "messaging")]
    messaging: Option<Arc<Messaging>>,
    store: Arc<dyn OutboxStore>,
    max_attempts: i32,
}

impl Component for Outbox {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<crate::db::Db>().await?;
            let cfg: OutboxConfig = c.config().get_section("outbox")?;
            Ok(Self {
                #[cfg(feature = "messaging")]
                messaging: c.try_get::<Messaging>(),
                store: Arc::new((*db).clone()),
                max_attempts: cfg.max_attempts,
            })
        })
    }
}

impl Outbox {
    #[cfg(feature = "messaging")]
    /// Records `value` as JSON for `topic`; sent after `tx` commits.
    pub async fn publish<T: Serialize + ?Sized>(
        &self,
        tx: &mut crate::db::Connection,
        topic: &str,
        value: &T,
    ) -> Result<()> {
        let payload = serde_json::to_vec(value).map_err(Error::internal)?;
        self.publish_raw(tx, topic, None, payload).await
    }

    #[cfg(feature = "messaging")]
    /// Like [`publish`](Self::publish), with a key (Kafka partitioning).
    pub async fn publish_keyed<T: Serialize + ?Sized>(
        &self,
        tx: &mut crate::db::Connection,
        topic: &str,
        key: &str,
        value: &T,
    ) -> Result<()> {
        let payload = serde_json::to_vec(value).map_err(Error::internal)?;
        self.publish_raw(tx, topic, Some(key.as_bytes()), payload)
            .await
    }

    #[cfg(feature = "messaging")]
    /// Like [`publish`](Self::publish), under an id of the application (an
    /// order number): idempotent consumers handle an id once, however often
    /// it is recorded. See [`phurax_messaging::valid_message_id`].
    pub async fn publish_with_id<T: Serialize + ?Sized>(
        &self,
        tx: &mut crate::db::Connection,
        topic: &str,
        id: &str,
        value: &T,
    ) -> Result<()> {
        if !phurax_messaging::valid_message_id(id) {
            return Err(Error::bad_request(
                "invalid message id: 1 to 200 letters, digits, `.`, `_` or `-`",
            ));
        }
        let payload = serde_json::to_vec(value).map_err(Error::internal)?;
        self.record(tx, topic, None, Some(id), payload).await
    }

    #[cfg(feature = "messaging")]
    /// Records raw bytes for `topic`; sent after `tx` commits. Invalid
    /// topics and oversized payloads are refused here, not by the relay.
    pub async fn publish_raw(
        &self,
        tx: &mut crate::db::Connection,
        topic: &str,
        key: Option<&[u8]>,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.record(tx, topic, key, None, payload).await
    }

    #[cfg(feature = "messaging")]
    async fn record(
        &self,
        tx: &mut crate::db::Connection,
        topic: &str,
        key: Option<&[u8]>,
        id: Option<&str>,
        payload: Vec<u8>,
    ) -> Result<()> {
        // The relay's own topics, in any case: some databases compare
        // topics case-insensitively when they pick the ordered rows.
        if !phurax_messaging::valid_topic(topic)
            || !phurax_core::db::outbox_ordered(&topic.to_ascii_lowercase())
        {
            return Err(Error::bad_request(format!("invalid topic `{topic}`")));
        }
        let Some(messaging) = &self.messaging else {
            return Err(Error::config(
                "the outbox sends messages through a broker: configure `messaging.url` \
                 (nats or kafka)",
            ));
        };
        let limit = messaging.max_payload_bytes();
        if payload.len() > limit {
            return Err(Error::bad_request(format!(
                "message of {} bytes exceeds messaging.max_payload_bytes ({limit})",
                payload.len()
            )));
        }
        let trace = serde_json::to_string(&phurax_messaging::current_trace_context())
            .map_err(Error::internal)?;
        let generated;
        let message_id = match id {
            Some(id) => id,
            None => {
                generated = uuid::Uuid::new_v4().to_string();
                &generated
            }
        };
        crate::db::write_outbox(
            tx,
            OutboxRecord {
                topic,
                key,
                trace: &trace,
                payload: &payload,
                message_id,
                delay_secs: 0.0,
            },
        )
        .await
    }

    /// Messages that failed `max_attempts` times and are no longer sent
    /// (see `last_error` in `phurax_outbox`).
    pub async fn failed(&self) -> Result<i64> {
        Ok(self.store.outbox_backlog(self.max_attempts).await?.failed)
    }

    /// The oldest `limit` messages not sent yet, in sending order, without
    /// their payloads (for the Dev UI and operations tooling).
    pub async fn entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let mut entries = self.store.outbox_entries(limit.clamp(1, 1000)).await?;
        for e in &mut entries {
            e.given_up = e.attempts >= self.max_attempts;
        }
        Ok(entries)
    }

    /// The current backlog (also updates the outbox gauges).
    pub async fn backlog(&self) -> Result<Backlog> {
        backlog(&*self.store, self.max_attempts).await
    }

    /// Messages not sent yet (including those waiting for a retry and
    /// those that failed for good).
    pub async fn pending(&self) -> Result<i64> {
        let b = self.store.outbox_backlog(self.max_attempts).await?;
        Ok(b.pending + b.failed)
    }
}

/// Wakes a relay that waits for its first row (see [`wake`]).
static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Tells a waiting relay that a row was recorded. Senders that only some
/// applications use (mail) start the relay on their first row instead of
/// polling the database in every application with the feature.
#[allow(dead_code)]
pub(crate) fn wake() {
    WAKE.notify_waiters();
    WAKE.notify_one();
}

/// Where the relay sends rows.
pub(crate) struct Senders {
    #[cfg(feature = "messaging")]
    pub(crate) messaging: Option<Arc<Messaging>>,
    #[cfg(feature = "webhooks")]
    pub(crate) webhooks: Option<crate::webhooks::Deliverer>,
    #[cfg(feature = "mailer")]
    pub(crate) mail: Option<crate::mail::Mailer>,
    #[cfg(feature = "tasks")]
    pub(crate) tasks: Option<crate::tasks::Runner>,
}

impl Senders {
    async fn send(&self, row: &phurax_core::db::OutboxRow) -> Result<()> {
        #[cfg(feature = "tasks")]
        if row.topic.starts_with(crate::tasks::TOPIC_PREFIX) {
            return match &self.tasks {
                Some(t) => t.run(&row.topic, &row.message_id, &row.payload).await,
                None => Err(Error::unavailable(
                    "no #[task] methods in this version of the application",
                )),
            };
        }
        #[cfg(feature = "mailer")]
        if row.topic == crate::mail::TOPIC {
            return match &self.mail {
                Some(m) => m.deliver(&row.payload).await,
                None => Err(Error::config("no [mailer] configured")),
            };
        }
        #[cfg(feature = "webhooks")]
        if row.topic.starts_with(crate::webhooks::TOPIC_PREFIX) {
            return match &self.webhooks {
                Some(w) => w.deliver(&row.topic, &row.message_id, &row.payload).await,
                None => Err(Error::config("no [webhooks.endpoints] configured")),
            };
        }
        #[cfg(feature = "messaging")]
        if let Some(messaging) = &self.messaging {
            let trace: Vec<(String, String)> = serde_json::from_str(&row.trace).unwrap_or_default();
            return messaging
                .publish_recorded(
                    &row.topic,
                    row.key.as_deref(),
                    &trace,
                    &row.message_id,
                    row.payload.clone(),
                )
                .await;
        }
        Err(Error::config("no message broker configured"))
    }

    /// Webhook deliveries, mails and tasks are independent: one that fails
    /// must not hold up the others.
    fn independent(row: &phurax_core::db::OutboxRow) -> bool {
        !phurax_core::db::outbox_ordered(&row.topic)
    }
}

async fn relay_once(
    store: &dyn OutboxStore,
    senders: &Senders,
    cfg: &OutboxConfig,
) -> Result<usize> {
    let mut batch = store.claim_outbox(cfg.batch_size, cfg.max_attempts).await?;
    let mut sent = Vec::new();
    let mut failures = Vec::new();
    // After an ordered row failed, the later ordered rows wait for it; the
    // store leaves them out of the next batches until it is sent.
    let mut held = false;
    for row in batch.rows() {
        let independent = Senders::independent(row);
        if held && !independent {
            continue;
        }
        match senders.send(row).await {
            Ok(()) => sent.push(row.id),
            Err(e) => {
                let id = row.id;
                let topic = &row.topic;
                if row.attempts + 1 >= cfg.max_attempts {
                    tracing::error!(outbox_id = id, %topic, error = %e, "outbox: giving up after {} attempts; the row stays in phurax_outbox", row.attempts + 1);
                } else {
                    tracing::warn!(outbox_id = id, %topic, error = %e, "outbox: publish failed, will retry");
                }
                let msg: String = e.to_string().chars().take(500).collect();
                let delay = backoff_secs(
                    cfg.poll_interval_ms.max(100) as f64 / 1000.0,
                    row.attempts,
                    cfg.max_backoff_secs as f64,
                );
                failures.push((id, delay, msg));
                // Keep the order: later ordered rows wait for this one.
                held |= !independent;
            }
        }
    }
    for (id, delay, msg) in failures {
        batch.failed(id, delay, &msg).await?;
    }
    let n = sent.len();
    batch.finish(&sent).await?;
    Ok(n)
}

/// How often the relay measures the backlog.
const BACKLOG_INTERVAL: Duration = Duration::from_secs(10);

/// Creates the table and runs the relay when the database and a broker are
/// configured.
#[derive(Default)]
pub(crate) struct OutboxExtension {
    stop: Mutex<Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)>>,
}

#[async_trait]
impl Extension for OutboxExtension {
    fn name(&self) -> &'static str {
        "outbox"
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let Some(db) = container.try_get::<crate::db::Db>() else {
            return Ok(());
        };
        let senders = Senders {
            #[cfg(feature = "messaging")]
            messaging: if phurax_messaging::is_active(container.config())? {
                Some(container.get::<Messaging>().await?)
            } else {
                None
            },
            #[cfg(feature = "webhooks")]
            webhooks: crate::webhooks::Deliverer::from_config(container.config())?,
            #[cfg(feature = "mailer")]
            mail: Some((*container.get::<crate::mail::Mailer>().await?).clone()),
            #[cfg(feature = "tasks")]
            tasks: crate::tasks::Runner::build(container).await?,
        };
        // Brokers and webhook endpoints are configured: relay at once.
        // Mails and tasks may never be recorded: the relay starts with the
        // first one (or with rows left from an earlier run).
        #[allow(unused_mut)]
        let mut active = false;
        #[cfg(feature = "messaging")]
        {
            active |= senders.messaging.is_some();
        }
        #[cfg(feature = "webhooks")]
        {
            active |= senders.webhooks.is_some();
        }
        let eager = active;
        #[cfg(feature = "mailer")]
        {
            active |= senders.mail.is_some();
        }
        #[cfg(feature = "tasks")]
        {
            active |= senders.tasks.is_some();
        }
        let cfg: OutboxConfig = container.config().get_section("outbox")?;
        if !active || !cfg.relay {
            return Ok(());
        }
        if cfg.batch_size < 1 || cfg.poll_interval_ms == 0 || cfg.max_attempts < 1 {
            return Err(Error::config(
                "outbox: batch_size, poll_interval_ms and max_attempts must be at least 1",
            ));
        }
        let store: Arc<dyn OutboxStore> = Arc::new((*db).clone());
        // Mail creates the table with its first row; an application with
        // #[task] handlers records tasks from the start.
        #[allow(unused_mut)]
        let mut create = eager;
        #[cfg(feature = "tasks")]
        {
            create |= senders.tasks.is_some();
        }
        if create {
            store.create_outbox().await?;
        }
        let last = Arc::new(Mutex::new(None));
        if cfg.ready_max_pending.is_some() || cfg.ready_max_age_secs.is_some() {
            container.add_health_check(Arc::new(BacklogHealth {
                last: last.clone(),
                max_pending: cfg.ready_max_pending,
                max_age_secs: cfg.ready_max_age_secs,
            }));
        }
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            if !eager {
                // Rows left from an earlier run start the relay too.
                let pending = match store.outbox_backlog(cfg.max_attempts).await {
                    Ok(b) => b.pending,
                    // No table yet: nothing was ever recorded.
                    Err(_) => 0,
                };
                if pending == 0 {
                    tokio::select! {
                        _ = rx.changed() => return,
                        _ = WAKE.notified() => {}
                    }
                }
            }
            let idle = Duration::from_millis(cfg.poll_interval_ms);
            let mut measured: Option<std::time::Instant> = None;
            loop {
                if measured.is_none_or(|t| t.elapsed() >= BACKLOG_INTERVAL) {
                    measured = Some(std::time::Instant::now());
                    match backlog(&*store, cfg.max_attempts).await {
                        Ok(b) => *last.lock().unwrap_or_else(|e| e.into_inner()) = Some(b),
                        Err(e) => tracing::warn!(error = %e, "outbox backlog"),
                    }
                }
                let pause = match relay_once(&*store, &senders, &cfg).await {
                    // A full batch: more may be waiting.
                    Ok(n) if n as i64 == cfg.batch_size => Duration::ZERO,
                    Ok(_) => idle,
                    Err(e) => {
                        tracing::warn!(error = %e, "outbox relay");
                        idle
                    }
                };
                tokio::select! {
                    _ = rx.changed() => break,
                    _ = tokio::time::sleep(pause) => {}
                }
            }
        });
        *self.stop.lock().unwrap_or_else(|e| e.into_inner()) = Some((tx, task));
        Ok(())
    }

    async fn on_stop(&self) {
        let running = self.stop.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((tx, task)) = running {
            let _ = tx.send(true);
            // Let a pass in progress finish (it commits or rolls back).
            let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
        }
    }
}

#[cfg(test)]
mod backlog_tests {
    use super::*;

    #[test]
    fn readiness_limits() {
        let b = Backlog {
            pending: 50,
            failed: 3,
            oldest_pending_age_secs: 120.0,
        };
        assert_eq!(over_limit(&b, None, None), None);
        assert_eq!(over_limit(&b, Some(50), Some(120)), None);
        assert!(
            over_limit(&b, Some(49), None)
                .unwrap()
                .contains("50 messages")
        );
        assert!(over_limit(&b, None, Some(60)).unwrap().contains("120 s"));
    }
}

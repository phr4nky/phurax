//! Transactional outbox (features `postgres` and `nats`/`kafka`): publish
//! messages in the same database transaction as the data they describe.
//!
//! ```ignore
//! let mut tx = self.db.pool().begin().await?;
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
//!   are claimed with `FOR UPDATE SKIP LOCKED`, so instances share the work
//!   without sending a row twice at the same time.
//! - **At least once:** a crash between sending and deleting sends the
//!   message again, with the same `phurax-message-id`: consumers marked
//!   `#[incoming("…", idempotent)]` skip the duplicate.
//! - Order: rows are sent in insertion order; after a failure the relay
//!   stops the batch and retries later with exponential backoff (up to
//!   `max_backoff_secs`), so later messages do not overtake it. After
//!   `max_attempts` a message is given up (logged as an error, kept in the
//!   table with `last_error`, counted by [`Outbox::failed`]) so it cannot
//!   block the outbox forever.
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
use phurax_core::{BoxFuture, Component, Container, Error, Extension, Result};
use phurax_messaging::Messaging;
use phurax_sqlx::sqlx::{self, PgConnection, PgPool, Row};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_outbox (
    id BIGSERIAL PRIMARY KEY,
    topic TEXT NOT NULL,
    msg_key BYTEA,
    trace JSONB NOT NULL DEFAULT '[]',
    payload BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error TEXT,
    message_id TEXT NOT NULL DEFAULT gen_random_uuid()::text
)";

/// Tables created before message ids existed.
const ADD_MESSAGE_ID: &str = "ALTER TABLE phurax_outbox
ADD COLUMN IF NOT EXISTS message_id TEXT NOT NULL DEFAULT gen_random_uuid()::text";

const INSERT: &str = "INSERT INTO phurax_outbox (topic, msg_key, trace, payload, message_id)
VALUES ($1, $2, $3, $4, COALESCE($5, gen_random_uuid()::text))";

const CLAIM: &str =
    "SELECT id, topic, msg_key, trace, payload, attempts, message_id FROM phurax_outbox
WHERE next_attempt_at <= now() AND attempts < $2
ORDER BY id
LIMIT $1
FOR UPDATE SKIP LOCKED";

const DONE: &str = "DELETE FROM phurax_outbox WHERE id = ANY($1)";

const FAILED: &str = "UPDATE phurax_outbox
SET attempts = attempts + 1,
    next_attempt_at = now() + make_interval(secs => LEAST($2::float8 * power(2, attempts), $3::float8)),
    last_error = $4
WHERE id = $1";

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct OutboxConfig {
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
            poll_interval_ms: 500,
            batch_size: 100,
            max_backoff_secs: 300,
            max_attempts: 50,
            ready_max_pending: None,
            ready_max_age_secs: None,
        }
    }
}

const BACKLOG: &str = "SELECT
    count(*) FILTER (WHERE attempts < $1) AS pending,
    count(*) FILTER (WHERE attempts >= $1) AS failed,
    COALESCE(EXTRACT(EPOCH FROM now() - min(created_at) FILTER (WHERE attempts < $1)), 0)::float8 AS oldest
FROM phurax_outbox";

/// The outbox backlog at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Backlog {
    /// Messages still to be sent (including those waiting for a retry).
    pub pending: i64,
    /// Messages given up after `max_attempts`.
    pub failed: i64,
    /// How long the oldest pending message has been waiting, in seconds.
    pub oldest_pending_age_secs: f64,
}

async fn backlog(pool: &PgPool, max_attempts: i32) -> Result<Backlog> {
    let row = sqlx::query(BACKLOG)
        .bind(max_attempts)
        .fetch_one(pool)
        .await
        .map_err(Error::internal)?;
    let b = Backlog {
        pending: row.get("pending"),
        failed: row.get("failed"),
        oldest_pending_age_secs: row.get("oldest"),
    };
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
    messaging: Arc<Messaging>,
    pool: PgPool,
    max_attempts: i32,
}

impl Component for Outbox {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<phurax_sqlx::Db>().await?;
            let cfg: OutboxConfig = c.config().get_section("outbox")?;
            Ok(Self {
                messaging: c.get::<Messaging>().await?,
                pool: db.pool().clone(),
                max_attempts: cfg.max_attempts,
            })
        })
    }
}

impl Outbox {
    /// Records `value` as JSON for `topic`; sent after `tx` commits.
    pub async fn publish<T: Serialize + ?Sized>(
        &self,
        tx: &mut PgConnection,
        topic: &str,
        value: &T,
    ) -> Result<()> {
        let payload = serde_json::to_vec(value).map_err(Error::internal)?;
        self.publish_raw(tx, topic, None, payload).await
    }

    /// Like [`publish`](Self::publish), with a key (Kafka partitioning).
    pub async fn publish_keyed<T: Serialize + ?Sized>(
        &self,
        tx: &mut PgConnection,
        topic: &str,
        key: &str,
        value: &T,
    ) -> Result<()> {
        let payload = serde_json::to_vec(value).map_err(Error::internal)?;
        self.publish_raw(tx, topic, Some(key.as_bytes()), payload)
            .await
    }

    /// Like [`publish`](Self::publish), under an id of the application (an
    /// order number): idempotent consumers handle an id once, however often
    /// it is recorded. See [`phurax_messaging::valid_message_id`].
    pub async fn publish_with_id<T: Serialize + ?Sized>(
        &self,
        tx: &mut PgConnection,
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

    /// Records raw bytes for `topic`; sent after `tx` commits. Invalid
    /// topics and oversized payloads are refused here, not by the relay.
    pub async fn publish_raw(
        &self,
        tx: &mut PgConnection,
        topic: &str,
        key: Option<&[u8]>,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.record(tx, topic, key, None, payload).await
    }

    async fn record(
        &self,
        tx: &mut PgConnection,
        topic: &str,
        key: Option<&[u8]>,
        id: Option<&str>,
        payload: Vec<u8>,
    ) -> Result<()> {
        if !phurax_messaging::valid_topic(topic) {
            return Err(Error::bad_request(format!("invalid topic `{topic}`")));
        }
        let limit = self.messaging.max_payload_bytes();
        if payload.len() > limit {
            return Err(Error::bad_request(format!(
                "message of {} bytes exceeds messaging.max_payload_bytes ({limit})",
                payload.len()
            )));
        }
        let trace = serde_json::to_value(phurax_messaging::current_trace_context())
            .map_err(Error::internal)?;
        sqlx::query(INSERT)
            .bind(topic)
            .bind(key)
            .bind(trace)
            .bind(payload)
            .bind(id)
            .execute(tx)
            .await
            .map_err(Error::internal)?;
        Ok(())
    }

    /// Messages that failed `max_attempts` times and are no longer sent
    /// (see `last_error` in `phurax_outbox`).
    pub async fn failed(&self) -> Result<i64> {
        sqlx::query_scalar("SELECT count(*) FROM phurax_outbox WHERE attempts >= $1")
            .bind(self.max_attempts)
            .fetch_one(&self.pool)
            .await
            .map_err(Error::internal)
    }

    /// The oldest `limit` messages not sent yet, in sending order, without
    /// their payloads (for the Dev UI and operations tooling).
    pub async fn entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let rows = sqlx::query(
            "SELECT id, topic, message_id, attempts, length(payload) AS payload_bytes, last_error,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,
                    to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS next_attempt_at
             FROM phurax_outbox ORDER BY id LIMIT $1",
        )
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await
        .map_err(Error::internal)?;
        Ok(rows
            .iter()
            .map(|r| {
                let attempts: i32 = r.get("attempts");
                OutboxEntry {
                    id: r.get("id"),
                    topic: r.get("topic"),
                    message_id: r.get("message_id"),
                    attempts,
                    given_up: attempts >= self.max_attempts,
                    payload_bytes: r.get::<Option<i32>, _>("payload_bytes").unwrap_or(0),
                    created_at: r.get("created_at"),
                    next_attempt_at: r.get("next_attempt_at"),
                    last_error: r.get("last_error"),
                }
            })
            .collect())
    }

    /// The current backlog (also updates the outbox gauges).
    pub async fn backlog(&self) -> Result<Backlog> {
        backlog(&self.pool, self.max_attempts).await
    }

    /// Messages not sent yet (including those waiting for a retry and
    /// those that failed for good).
    pub async fn pending(&self) -> Result<i64> {
        sqlx::query_scalar("SELECT count(*) FROM phurax_outbox")
            .fetch_one(&self.pool)
            .await
            .map_err(Error::internal)
    }
}

/// A message waiting in the outbox (see [`Outbox::entries`]).
#[derive(Clone, Debug, Serialize)]
pub struct OutboxEntry {
    /// Row id (sending order).
    pub id: i64,
    /// Destination topic.
    pub topic: String,
    /// `phurax-message-id` it will carry.
    pub message_id: String,
    /// Failed sends so far.
    pub attempts: i32,
    /// `true` once `max_attempts` is reached: no longer sent.
    pub given_up: bool,
    /// Payload size (the payload itself is not exposed).
    pub payload_bytes: i32,
    /// When it was recorded (UTC).
    pub created_at: String,
    /// When the relay tries next (UTC).
    pub next_attempt_at: String,
    /// The last send error.
    pub last_error: Option<String>,
}

/// One relay pass: sends up to `batch` due messages; returns how many were
/// sent.
async fn relay_once(pool: &PgPool, messaging: &Messaging, cfg: &OutboxConfig) -> Result<usize> {
    let mut tx = pool.begin().await.map_err(Error::internal)?;
    let rows = sqlx::query(CLAIM)
        .bind(cfg.batch_size)
        .bind(cfg.max_attempts)
        .fetch_all(&mut *tx)
        .await
        .map_err(Error::internal)?;
    let mut sent = Vec::new();
    for row in &rows {
        let id: i64 = row.get("id");
        let topic: String = row.get("topic");
        let key: Option<Vec<u8>> = row.get("msg_key");
        let trace: serde_json::Value = row.get("trace");
        let trace: Vec<(String, String)> = serde_json::from_value(trace).unwrap_or_default();
        let payload: Vec<u8> = row.get("payload");
        let message_id: String = row.get("message_id");
        match messaging
            .publish_recorded(&topic, key.as_deref(), &trace, &message_id, payload)
            .await
        {
            Ok(()) => sent.push(id),
            Err(e) => {
                let attempts: i32 = row.get("attempts");
                if attempts + 1 >= cfg.max_attempts {
                    tracing::error!(outbox_id = id, %topic, error = %e, "outbox: giving up after {} attempts; the row stays in phurax_outbox", attempts + 1);
                } else {
                    tracing::warn!(outbox_id = id, %topic, error = %e, "outbox: publish failed, will retry");
                }
                let msg: String = e.to_string().chars().take(500).collect();
                sqlx::query(FAILED)
                    .bind(id)
                    .bind(cfg.poll_interval_ms.max(100) as f64 / 1000.0)
                    .bind(cfg.max_backoff_secs as f64)
                    .bind(msg)
                    .execute(&mut *tx)
                    .await
                    .map_err(Error::internal)?;
                // Keep the order: later rows wait for this one.
                break;
            }
        }
    }
    if !sent.is_empty() {
        sqlx::query(DONE)
            .bind(&sent)
            .execute(&mut *tx)
            .await
            .map_err(Error::internal)?;
    }
    tx.commit().await.map_err(Error::internal)?;
    Ok(sent.len())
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
        let (Some(db), true) = (
            container.try_get::<phurax_sqlx::Db>(),
            phurax_messaging::is_active(container.config())?,
        ) else {
            return Ok(());
        };
        let cfg: OutboxConfig = container.config().get_section("outbox")?;
        if cfg.batch_size < 1 || cfg.poll_interval_ms == 0 || cfg.max_attempts < 1 {
            return Err(Error::config(
                "outbox: batch_size, poll_interval_ms and max_attempts must be at least 1",
            ));
        }
        let pool = db.pool().clone();
        // Two instances creating the table at once may collide on the
        // catalog; the second attempt then sees the table.
        for attempt in 0..3 {
            let created = match sqlx::query(CREATE).execute(&pool).await {
                Ok(_) => sqlx::query(ADD_MESSAGE_ID).execute(&pool).await,
                Err(e) => Err(e),
            };
            match created {
                Ok(_) => break,
                Err(_) if attempt < 2 => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(e) => return Err(Error::internal(e)),
            }
        }
        let messaging = container.get::<Messaging>().await?;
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
            let idle = Duration::from_millis(cfg.poll_interval_ms);
            let mut measured: Option<std::time::Instant> = None;
            loop {
                if measured.is_none_or(|t| t.elapsed() >= BACKLOG_INTERVAL) {
                    measured = Some(std::time::Instant::now());
                    match backlog(&pool, cfg.max_attempts).await {
                        Ok(b) => *last.lock().unwrap_or_else(|e| e.into_inner()) = Some(b),
                        Err(e) => tracing::warn!(error = %e, "outbox backlog"),
                    }
                }
                let pause = match relay_once(&pool, &messaging, &cfg).await {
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

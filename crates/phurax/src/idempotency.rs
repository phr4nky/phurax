//! Idempotent consumers (features `postgres` and `nats`/`kafka`): a message
//! is handled at most once per consumer, however often it is delivered.
//!
//! ```ignore
//! #[consumer]
//! impl Billing {
//!     #[incoming("orders.placed", idempotent)]
//!     async fn on_order(&self, order: OrderPlaced) -> Result<()> { … }
//! }
//! ```
//!
//! Brokers deliver at least once: after a crash, a lost acknowledgement or a
//! second send from the [outbox](crate::outbox), a message arrives again.
//! With `idempotent`, the message's [`MessageId`] is recorded in
//! `phurax_processed_messages` in a transaction that commits only when the
//! handler succeeded:
//!
//! - a redelivery of a handled message is skipped (and acknowledged),
//! - a failed handler records nothing, so the message can be retried or
//!   replayed from the dead-letter topic,
//! - two deliveries of the same message at the same moment are handled once:
//!   the second waits on the first's row and is then skipped.
//!
//! The handler's own writes are not part of that transaction. If they must
//! happen exactly once, take the [`MessageId`] and record it in the same
//! transaction yourself with [`Processed::first_time`]:
//!
//! ```ignore
//! #[incoming("orders.placed")]
//! async fn on_order(&self, order: OrderPlaced, id: MessageId) -> Result<()> {
//!     let mut tx = self.db.pool().begin().await?;
//!     if !self.processed.first_time(&mut tx, "billing", &id).await? {
//!         return Ok(()); // handled before
//!     }
//!     sqlx::query("INSERT INTO invoices …").execute(&mut *tx).await?;
//!     tx.commit().await?;
//!     Ok(())
//! }
//! ```
//!
//! Records are kept for `retention_hours` (default 7 days), longer than any
//! redelivery should take.
//!
//! ```toml
//! [idempotency]
//! retention_hours = 168
//! ```

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{BoxFuture, Component, Container, Error, Extension, Result};
use phurax_messaging::MessageId;
use phurax_sqlx::sqlx::{self, PgConnection, PgPool};
use tokio::sync::{OnceCell, watch};

const CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_processed_messages (
    consumer TEXT NOT NULL,
    message_id TEXT NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, message_id)
)";

const CREATE_INDEX: &str = "CREATE INDEX IF NOT EXISTS phurax_processed_messages_at
ON phurax_processed_messages (processed_at)";

const CLAIM: &str = "INSERT INTO phurax_processed_messages (consumer, message_id)
VALUES ($1, $2) ON CONFLICT DO NOTHING";

const PURGE: &str = "DELETE FROM phurax_processed_messages
WHERE ctid IN (SELECT ctid FROM phurax_processed_messages
               WHERE processed_at < now() - make_interval(hours => $1) LIMIT 10000)";

/// The longest consumer name for [`Processed::first_time`].
const MAX_CONSUMER_LEN: usize = 200;

/// Which messages each consumer has handled. Inject it with
/// `#[inject] processed: Processed`.
pub struct Processed {
    pool: PgPool,
    table: Arc<OnceCell<()>>,
}

impl Component for Processed {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<phurax_sqlx::Db>().await?;
            Ok(Self {
                pool: db.pool().clone(),
                table: Arc::new(OnceCell::new()),
            })
        })
    }
}

async fn create_table(pool: &PgPool) -> Result<()> {
    // Two instances creating the table at once may collide on the catalog;
    // the second attempt then sees the table.
    for attempt in 0..3 {
        let created = match sqlx::query(CREATE).execute(pool).await {
            Ok(_) => sqlx::query(CREATE_INDEX).execute(pool).await,
            Err(e) => Err(e),
        };
        match created {
            Ok(_) => return Ok(()),
            Err(_) if attempt < 2 => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(e) => return Err(Error::internal(e)),
        }
    }
    Ok(())
}

impl Processed {
    async fn ready(&self) -> Result<()> {
        self.table
            .get_or_try_init(|| create_table(&self.pool))
            .await
            .map(|_| ())
    }

    /// Records in `conn`'s transaction that `consumer` handled `id`: `true`
    /// the first time, `false` if it was recorded before. Commit the
    /// transaction together with the handler's writes.
    pub async fn first_time(
        &self,
        conn: &mut PgConnection,
        consumer: &str,
        id: &MessageId,
    ) -> Result<bool> {
        if consumer.is_empty() || consumer.len() > MAX_CONSUMER_LEN {
            return Err(Error::bad_request(
                "consumer name must have 1 to 200 characters",
            ));
        }
        self.ready().await?;
        let done = sqlx::query(CLAIM)
            .bind(consumer)
            .bind(id.as_str())
            .execute(conn)
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    /// Runs `handler` unless `consumer` handled `id` before; records `id`
    /// only if the handler succeeds. Used by `#[incoming(…, idempotent)]`.
    #[doc(hidden)]
    pub async fn run<F>(&self, consumer: &str, id: &MessageId, handler: F) -> Result<()>
    where
        F: Future<Output = Result<()>>,
    {
        if id.as_str().starts_with("random:") {
            // Core NATS without JetStream: no redelivery, nothing to dedupe.
            return handler.await;
        }
        let mut tx = self.pool.begin().await.map_err(Error::internal)?;
        if !self.first_time(&mut tx, consumer, id).await? {
            tracing::debug!(consumer, message_id = %id, "duplicate message skipped");
            return Ok(());
        }
        handler.await?;
        tx.commit().await.map_err(Error::internal)
    }

    /// Whether `consumer` has handled `id` (committed).
    pub async fn contains(&self, consumer: &str, id: &MessageId) -> Result<bool> {
        self.ready().await?;
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM phurax_processed_messages WHERE consumer = $1 AND message_id = $2)",
        )
        .bind(consumer)
        .bind(id.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(Error::internal)
    }
}

/// Removes old records of handled messages.
#[derive(Default)]
pub(crate) struct IdempotencyExtension {
    stop: Mutex<Option<(watch::Sender<bool>, tokio::task::JoinHandle<()>)>>,
}

#[async_trait]
impl Extension for IdempotencyExtension {
    fn name(&self) -> &'static str {
        "idempotency"
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let (Some(db), true) = (
            container.try_get::<phurax_sqlx::Db>(),
            phurax_messaging::is_active(container.config())?,
        ) else {
            return Ok(());
        };
        let hours: i64 = container
            .config()
            .get_or("idempotency.retention_hours", 168i64)?;
        if !(1..=24 * 366).contains(&hours) {
            return Err(Error::config(
                "idempotency.retention_hours must be between 1 and 8784 (one year)",
            ));
        }
        let pool = db.pool().clone();
        create_table(&pool).await?;
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                match sqlx::query(PURGE).bind(hours as i32).execute(&pool).await {
                    // A full batch: more may be waiting.
                    Ok(r) if r.rows_affected() == 10_000 => continue,
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "idempotency: purging old records failed"),
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                    _ = rx.changed() => return,
                }
            }
        });
        *self.stop.lock().unwrap_or_else(|e| e.into_inner()) = Some((tx, task));
        Ok(())
    }

    async fn on_stop(&self) {
        let stop = self.stop.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((tx, task)) = stop {
            let _ = tx.send(true);
            let _ = task.await;
        }
    }
}

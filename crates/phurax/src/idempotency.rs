//! Idempotent consumers (a database with transactions and `nats`/`kafka`): a message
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
//!     let mut tx = self.db.begin().await?;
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
use phurax_core::db::{MAX_CONSUMER_LEN, ProcessedStore};
use phurax_core::{BoxFuture, Component, Container, Error, Extension, Result};
use phurax_messaging::MessageId;
use tokio::sync::{OnceCell, watch};

/// Rows deleted per purge statement.
const PURGE_BATCH: i64 = 10_000;

/// Which messages each consumer has handled. Inject it with
/// `#[inject] processed: Processed`.
pub struct Processed {
    store: Arc<dyn ProcessedStore>,
    table: Arc<OnceCell<()>>,
}

impl Component for Processed {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<crate::db::Db>().await?;
            Ok(Self {
                store: Arc::new((*db).clone()),
                table: Arc::new(OnceCell::new()),
            })
        })
    }
}

fn check_consumer(consumer: &str) -> Result<()> {
    if consumer.is_empty() || consumer.len() > MAX_CONSUMER_LEN {
        return Err(Error::bad_request(
            "consumer name must have 1 to 200 characters",
        ));
    }
    Ok(())
}

impl Processed {
    async fn ready(&self) -> Result<()> {
        self.table
            .get_or_try_init(|| self.store.create_processed())
            .await
            .map(|_| ())
    }

    /// Records in `tx`'s transaction that `consumer` handled `id`: `true`
    /// the first time, `false` if it was recorded before. Commit the
    /// transaction together with the handler's writes.
    pub async fn first_time(
        &self,
        tx: &mut crate::db::Connection,
        consumer: &str,
        id: &MessageId,
    ) -> Result<bool> {
        check_consumer(consumer)?;
        self.ready().await?;
        crate::db::claim_message(tx, consumer, id.as_str()).await
    }

    /// Runs `handler` unless `consumer` handled `id` before; records `id`
    /// only if the handler succeeds. Used by `#[incoming(…, idempotent)]`.
    #[doc(hidden)]
    pub async fn run<F>(&self, consumer: &str, id: &MessageId, handler: F) -> Result<()>
    where
        F: Future<Output = Result<()>> + Send,
    {
        if id.as_str().starts_with("random:") {
            // Core NATS without JetStream: no redelivery, nothing to dedupe.
            return handler.await;
        }
        check_consumer(consumer)?;
        self.ready().await?;
        if !self
            .store
            .run_once(consumer, id.as_str(), Box::pin(handler))
            .await?
        {
            tracing::debug!(consumer, message_id = %id, "duplicate message skipped");
        }
        Ok(())
    }

    /// Whether `consumer` has handled `id` (committed).
    pub async fn contains(&self, consumer: &str, id: &MessageId) -> Result<bool> {
        self.ready().await?;
        self.store.processed_contains(consumer, id.as_str()).await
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
            container.try_get::<crate::db::Db>(),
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
        let store: Arc<dyn ProcessedStore> = Arc::new((*db).clone());
        store.create_processed().await?;
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                match store.purge_processed(hours, PURGE_BATCH).await {
                    // A full batch: more may be waiting.
                    Ok(n) if n as i64 == PURGE_BATCH => continue,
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

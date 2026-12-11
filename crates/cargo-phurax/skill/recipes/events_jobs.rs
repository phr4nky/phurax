//! Recipe: events between services and scheduled jobs.
//! `cargo-phurax add nats` (or `kafka`); jobs need no extension.
//!
//! In dev and test the broker starts in Docker; production sets
//! `PHURAX_MESSAGING__URL`.

use phurax::prelude::*;
use serde::{Deserialize, Serialize};

/// An event: plain data, versioned by adding optional fields.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OrderPlaced {
    pub order_id: u64,
    pub total_cents: u64,
}

#[service]
pub struct Checkout {
    #[inject]
    messaging: Messaging,
}

impl Checkout {
    /// Publishes an event. When the event belongs to a database change, use
    /// the outbox instead, so both happen or neither does (see the reference).
    pub async fn placed(&self, order_id: u64, total_cents: u64) -> Result<()> {
        self.messaging
            .publish(
                "orders.placed",
                &OrderPlaced {
                    order_id,
                    total_cents,
                },
            )
            .await
    }
}

#[service]
pub struct Billing;

/// A consumer. Delivery is at least once: handlers must tolerate a repeat.
/// A handler that returns an error sends the message to `<topic>.dlq`.
#[consumer]
impl Billing {
    #[incoming("orders.placed")]
    async fn on_order(&self, order: OrderPlaced) -> Result<()> {
        tracing::info!(order = order.order_id, "invoice created");
        Ok(())
    }
}

#[service]
pub struct Housekeeping;

/// Jobs never overlap with themselves; failures are logged and the job
/// stays scheduled. Times are UTC.
#[scheduled]
impl Housekeeping {
    /// Every five minutes on every instance.
    #[every("5m")]
    async fn expire_carts(&self) -> Result<()> {
        Ok(())
    }

    /// At 03:00, and `[scheduler.jobs.nightly_report]` can change that.
    #[cron("0 3 * * *")]
    async fn nightly_report(&self) -> Result<()> {
        Ok(())
    }
}

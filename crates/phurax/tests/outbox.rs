//! Transactional outbox against Postgres and a real broker (Dev Services);
//! skipped without Docker.

use std::sync::Mutex;
use std::time::Duration;

use phurax::db::{Db, sqlx};
use phurax::outbox::Outbox;
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct OrderPlaced {
    id: i64,
}

static RECEIVED: Mutex<Vec<i64>> = Mutex::new(Vec::new());

#[service]
struct Orders {
    #[inject]
    db: Db,
    #[inject]
    outbox: Outbox,
}

impl Orders {
    /// Stores the orders and their messages in one transaction.
    async fn place(&self, ids: &[i64], commit: bool) -> Result<()> {
        let mut tx = self.db.pool().begin().await.map_err(Error::internal)?;
        for id in ids {
            sqlx::query("INSERT INTO outbox_it_orders (id) VALUES ($1)")
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(Error::internal)?;
            self.outbox
                .publish_keyed(
                    &mut tx,
                    "it.outbox.orders",
                    &id.to_string(),
                    &OrderPlaced { id: *id },
                )
                .await?;
        }
        if commit {
            tx.commit().await.map_err(Error::internal)?;
        } else {
            tx.rollback().await.map_err(Error::internal)?;
        }
        Ok(())
    }
}

#[service]
struct Shipping;

#[consumer]
impl Shipping {
    #[incoming("it.outbox.orders")]
    async fn on_order(&self, order: OrderPlaced) -> Result<()> {
        RECEIVED.lock().unwrap().push(order.id);
        Ok(())
    }
}

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[phurax::test]
async fn messages_follow_the_transaction() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    // PHURAX_IT_BROKER picks the broker when both are compiled in.
    let broker = std::env::var("PHURAX_IT_BROKER")
        .unwrap_or_else(|_| phurax::messaging::available_brokers()[0].to_string());
    let app = TestApp::start_with(
        Phurax::builder()
            .set("app.name", "phurax-outbox-it")
            .set("messaging.broker", broker)
            .set("outbox.poll_interval_ms", 100i64)
            .set("outbox.max_attempts", 2i64)
            .set("outbox.ready_max_age_secs", 3600i64),
    )
    .await;
    let db = app.container().get::<Db>().await.unwrap();
    for sql in [
        "DROP TABLE IF EXISTS outbox_it_orders",
        "CREATE TABLE outbox_it_orders (id BIGINT PRIMARY KEY)",
        "DELETE FROM phurax_outbox",
    ] {
        sqlx::query(sql).execute(db.pool()).await.unwrap();
    }
    let orders = app.container().get::<Orders>().await.unwrap();
    let outbox = app.container().get::<Outbox>().await.unwrap();

    // Rolled back: neither the order nor its message.
    orders.place(&[1], false).await.unwrap();
    // Committed: twenty orders, their messages in order.
    let ids: Vec<i64> = (100..120).collect();
    orders.place(&ids, true).await.unwrap();

    for _ in 0..120 {
        if RECEIVED.lock().unwrap().len() >= ids.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let received = RECEIVED.lock().unwrap().clone();
    assert_eq!(received, ids, "every committed message once, in order");
    assert_eq!(outbox.pending().await.unwrap(), 0);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM outbox_it_orders")
        .fetch_one(db.pool())
        .await
        .unwrap();
    assert_eq!(stored, 20);

    // Refused when recording: nothing reaches the table.
    let mut tx = db.pool().begin().await.unwrap();
    assert!(outbox.publish(&mut tx, "bad topic!", &1).await.is_err());
    let huge = vec![0u8; 2 * 1024 * 1024];
    assert!(
        outbox
            .publish_raw(&mut tx, "it.outbox.orders", None, huge)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    assert_eq!(outbox.pending().await.unwrap(), 0);

    // A row the broker refuses (written around the API) is retried with
    // backoff, then given up, and does not block later messages.
    sqlx::query("INSERT INTO phurax_outbox (topic, payload) VALUES ('bad topic!', '\\x7b7d')")
        .execute(db.pool())
        .await
        .unwrap();
    orders.place(&[200], true).await.unwrap();
    for _ in 0..80 {
        if outbox.failed().await.unwrap() == 1 && RECEIVED.lock().unwrap().contains(&200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(outbox.failed().await.unwrap(), 1);
    assert!(RECEIVED.lock().unwrap().contains(&200));
    let error: Option<String> =
        sqlx::query_scalar("SELECT last_error FROM phurax_outbox WHERE topic = 'bad topic!'")
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert!(error.is_some_and(|e| e.contains("topic")));

    // The backlog: the given-up row counts as failed, not pending.
    let backlog = outbox.backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.failed), (0, 1), "{backlog:?}");
    // The readiness check is registered (a limit is set) and passes.
    let check = app
        .container()
        .health_checks()
        .into_iter()
        .find(|c| c.name() == "outbox")
        .expect("outbox readiness check");
    assert_eq!(check.check().await, Ok(()));

    // What the Dev UI shows: the given-up row with its error, no payload.
    let entries = outbox.entries(100).await.unwrap();
    let given_up = entries.iter().find(|e| e.topic == "bad topic!").unwrap();
    assert!(given_up.given_up);
    assert_eq!(given_up.payload_bytes, 2);
    assert!(
        given_up
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("topic"))
    );
    assert!(!given_up.message_id.is_empty());
    assert!(
        given_up.created_at.ends_with('Z'),
        "{}",
        given_up.created_at
    );
    let json = serde_json::to_string(&entries).unwrap();
    assert!(!json.contains("payload\""), "{json}");
}

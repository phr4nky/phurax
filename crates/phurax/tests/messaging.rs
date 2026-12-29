//! Messaging against real brokers (Dev Services); skipped without Docker.
//! Run once per broker: `--features nats,devservices,testing` and
//! `--features kafka,devservices,testing`.

use std::sync::Mutex;
use std::time::Duration;

use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Validate, Clone, Debug, PartialEq)]
struct OrderPlaced {
    id: u32,
    /// Messages break this rule like a REST body would: dead letter.
    #[validate(range(max = 1_000_000))]
    total_cents: u64,
}

static RECEIVED: Mutex<Vec<OrderPlaced>> = Mutex::new(Vec::new());
static DEAD: Mutex<Vec<serde_json::Value>> = Mutex::new(Vec::new());

#[service]
struct Billing;

#[consumer]
impl Billing {
    #[incoming("it.orders")]
    async fn on_order(&self, order: OrderPlaced) -> Result<()> {
        if order.id == 13 {
            return Err(Error::bad_request("unlucky order"));
        }
        RECEIVED.lock().unwrap().push(order);
        Ok(())
    }

    /// Reads the dead-letter topic of `it.orders`.
    #[incoming("it.orders.dlq", group = "dlq-watch")]
    async fn on_dead(&self, raw: serde_json::Value) -> Result<()> {
        DEAD.lock().unwrap().push(raw);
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

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..120 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("timed out waiting for {what}");
}

#[phurax::test]
async fn publish_consume_and_dead_letter() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    // PHURAX_IT_BROKER picks the broker when both are compiled in.
    let brokers = phurax::messaging::available_brokers();
    let broker = std::env::var("PHURAX_IT_BROKER").unwrap_or_else(|_| brokers[0].to_string());
    eprintln!("broker: {broker}");
    // PHURAX_IT_JETSTREAM=1 runs the NATS test with durable JetStream consumers.
    let jetstream = std::env::var_os("PHURAX_IT_JETSTREAM").is_some();
    let app = TestApp::start_with(
        Phurax::builder()
            .set("app.name", "phurax-it")
            .set("messaging.broker", broker)
            .set("messaging.nats.jetstream", jetstream),
    )
    .await;
    let messaging = app.container().get::<Messaging>().await.unwrap();

    let order = OrderPlaced {
        id: 1,
        total_cents: 4200,
    };
    messaging
        .publish_keyed("it.orders", "1", &order)
        .await
        .unwrap();
    eventually("the order", || RECEIVED.lock().unwrap().contains(&order)).await;

    // Handler error and a payload of the wrong type both end in the DLQ.
    messaging
        .publish(
            "it.orders",
            &OrderPlaced {
                id: 13,
                total_cents: 1,
            },
        )
        .await
        .unwrap();
    messaging
        .publish("it.orders", &"not an order")
        .await
        .unwrap();
    // `#[derive(Validate)]` rules hold for messages as for REST bodies.
    messaging
        .publish(
            "it.orders",
            &OrderPlaced {
                id: 14,
                total_cents: 2_000_000,
            },
        )
        .await
        .unwrap();
    eventually("three dead letters", || DEAD.lock().unwrap().len() >= 3).await;
    assert!(
        RECEIVED
            .lock()
            .unwrap()
            .iter()
            .all(|o| o.id != 13 && o.id != 14)
    );

    // Topics are validated before anything is sent.
    assert!(messaging.publish("it.*", &order).await.is_err());

    let health: serde_json::Value = reqwest::get(app.url("/q/health/ready"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "UP", "{health}");

    // Producer and consumer metrics, with the failure kinds.
    let metrics = reqwest::get(app.url("/q/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected in [
        "messaging_client_sent_messages_total{",
        "messaging_client_operation_duration_seconds_count{",
        "messaging_process_duration_seconds_count{",
        "messaging_client_consumed_messages_total{",
        "destination=\"it.orders\"",
        "error_type=\"handler\"",
        "error_type=\"decode\"",
        "messaging_dead_letters_total{",
    ] {
        assert!(metrics.contains(expected), "{expected} missing:\n{metrics}");
    }
}

#[phurax::test]
async fn consumers_in_dev_ui() {
    // No broker is started: the extension is switched off, the inventory is still shown.
    let app = Phurax::builder_bare()
        .config(phurax::Config::from_toml_str("", phurax::Profile::Dev).unwrap())
        .set("server.port", 0i64)
        .set("messaging.enabled", false)
        .set("messaging.group", "billing")
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    let m: serde_json::Value = reqwest::get(format!("http://{addr}/q/dev/messaging.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m["active"], false);
    let consumers = m["consumers"].as_array().unwrap();
    assert_eq!(consumers.len(), 2);
    assert_eq!(consumers[0]["topic"], "it.orders");
    assert_eq!(consumers[0]["group"], "billing");
    assert_eq!(consumers[0]["dead_letter_topic"], "it.orders.dlq");
    assert_eq!(consumers[1]["group"], "dlq-watch");
}

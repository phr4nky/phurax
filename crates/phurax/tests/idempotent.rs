//! Idempotent consumers and message ids against Postgres and a real broker
//! (Dev Services); skipped without Docker.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use phurax::db::Db;
use phurax::idempotency::Processed;
use phurax::outbox::Outbox;
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Payment {
    reference: String,
}

/// How often each reference was handled.
static HANDLED: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);
/// References whose first attempt fails.
static FLAKY: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Ids seen by the plain consumer.
static IDS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn handled(reference: &str) -> u32 {
    HANDLED
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(reference).copied())
        .unwrap_or(0)
}

#[service]
struct Ledger;

#[consumer]
impl Ledger {
    #[incoming("it.idem.payments", idempotent)]
    async fn on_payment(&self, p: Payment) -> Result<()> {
        let mut flaky = FLAKY.lock().unwrap();
        if let Some(i) = flaky.iter().position(|r| *r == p.reference) {
            flaky.remove(i);
            return Err(Error::unavailable("first attempt fails"));
        }
        *HANDLED
            .lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .entry(p.reference)
            .or_default() += 1;
        Ok(())
    }

    #[incoming("it.idem.ids")]
    async fn on_id(&self, p: Payment, id: MessageId) -> Result<()> {
        IDS.lock()
            .unwrap()
            .push((p.reference, id.as_str().to_string()));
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

async fn wait_until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..120 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

#[phurax::test]
async fn duplicates_are_handled_once() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let broker = std::env::var("PHURAX_IT_BROKER")
        .unwrap_or_else(|_| phurax::messaging::available_brokers()[0].to_string());
    let app = TestApp::start_with(
        Phurax::builder()
            .set("app.name", "phurax-idempotent-it")
            .set("messaging.broker", broker)
            .set("outbox.poll_interval_ms", 100i64),
    )
    .await;
    let messaging = app.container().get::<Messaging>().await.unwrap();
    let processed = app.container().get::<Processed>().await.unwrap();
    // The Dev Service database outlives test runs: unique references.
    let run = uuid::Uuid::new_v4().simple().to_string();
    let r = |name: &str| format!("{name}-{run}");
    let pay = |name: &str| Payment { reference: r(name) };

    // The same id three times: handled once.
    for _ in 0..3 {
        messaging
            .publish_with_id("it.idem.payments", &r("one"), &pay("one"))
            .await
            .unwrap();
    }
    // A marker published afterwards: once it is handled, the duplicates
    // before it have been delivered too.
    messaging
        .publish_with_id("it.idem.payments", &r("marker"), &pay("marker"))
        .await
        .unwrap();
    wait_until("the marker", || handled(&r("marker")) == 1).await;
    assert_eq!(handled(&r("one")), 1);
    let id = |s: String| phurax::messaging::MessageId::try_from(s).unwrap();
    assert!(
        processed
            .contains(
                "idempotent::Ledger::on_payment@it.idem.payments",
                &id(r("one"))
            )
            .await
            .unwrap()
    );

    // A failed attempt records nothing: the replay is handled.
    FLAKY.lock().unwrap().push(r("flaky"));
    messaging
        .publish_with_id("it.idem.payments", &r("flaky"), &pay("flaky"))
        .await
        .unwrap();
    wait_until("the failed attempt", || FLAKY.lock().unwrap().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(handled(&r("flaky")), 0);
    assert!(
        !processed
            .contains(
                "idempotent::Ledger::on_payment@it.idem.payments",
                &id(r("flaky"))
            )
            .await
            .unwrap()
    );
    messaging
        .publish_with_id("it.idem.payments", &r("flaky"), &pay("flaky"))
        .await
        .unwrap();
    wait_until("the replay", || handled(&r("flaky")) == 1).await;

    // Without an application id every publish is a new message.
    messaging
        .publish("it.idem.payments", &pay("fresh"))
        .await
        .unwrap();
    messaging
        .publish("it.idem.payments", &pay("fresh"))
        .await
        .unwrap();
    wait_until("two fresh messages", || handled(&r("fresh")) == 2).await;

    // The outbox keeps the id: recorded twice, handled once.
    let db = app.container().get::<Db>().await.unwrap();
    let outbox = app.container().get::<Outbox>().await.unwrap();
    let mut tx = db.pool().begin().await.unwrap();
    for _ in 0..2 {
        outbox
            .publish_with_id(&mut tx, "it.idem.payments", &r("outbox"), &pay("outbox"))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    messaging
        .publish_with_id("it.idem.payments", &r("marker2"), &pay("marker2"))
        .await
        .unwrap();
    wait_until("the outbox messages", || {
        handled(&r("outbox")) == 1 && handled(&r("marker2")) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(handled(&r("outbox")), 1);

    // Consumers can take the id: the application's, or a generated UUID.
    messaging
        .publish_with_id("it.idem.ids", &r("given"), &pay("given"))
        .await
        .unwrap();
    messaging
        .publish("it.idem.ids", &pay("generated"))
        .await
        .unwrap();
    wait_until("both ids", || IDS.lock().unwrap().len() == 2).await;
    let ids = IDS.lock().unwrap().clone();
    let given = ids.iter().find(|(p, _)| *p == r("given")).unwrap();
    assert_eq!(given.1, r("given"));
    let generated = ids.iter().find(|(p, _)| *p == r("generated")).unwrap();
    assert!(
        uuid::Uuid::parse_str(&generated.1).is_ok(),
        "{}",
        generated.1
    );

    // Invalid ids are refused when publishing.
    for bad in ["", "a:b", "white space", &"x".repeat(201)] {
        assert!(
            messaging
                .publish_with_id("it.idem.ids", bad, &pay("bad"))
                .await
                .is_err(),
            "{bad:?}"
        );
    }
}

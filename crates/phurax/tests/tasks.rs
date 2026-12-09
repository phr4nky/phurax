//! Background tasks end to end: they run after the commit (never for rolled
//! back data), are retried after errors and panics, wait for their delay,
//! and do not hold up one another.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use phurax::db::Db;
use phurax::prelude::*;
use phurax::testing::TestApp;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct SendInvoice {
    invoice: String,
}

#[derive(Serialize, Deserialize)]
struct Flaky {
    key: String,
    fail_times: u32,
    panic: bool,
}

#[derive(Serialize, Deserialize)]
struct Remind {
    invoice: String,
}

#[service]
struct Billing {
    #[inject]
    db: Db,
    #[inject]
    tasks: Tasks,
    done: Mutex<Vec<String>>,
    tries: Mutex<HashMap<String, u32>>,
    reminded: Mutex<Option<Instant>>,
}

#[tasks]
impl Billing {
    #[task]
    async fn send_invoice(&self, task: SendInvoice) -> Result<()> {
        self.done.lock().unwrap().push(task.invoice);
        Ok(())
    }

    #[task(name = "flaky")]
    async fn flaky(&self, task: Flaky) -> Result<()> {
        let n = {
            let mut tries = self.tries.lock().unwrap();
            let n = tries.entry(task.key.clone()).or_default();
            *n += 1;
            *n
        };
        if n <= task.fail_times {
            if task.panic {
                panic!("attempt {n} panics");
            }
            return Err(Error::unavailable("not yet"));
        }
        self.done.lock().unwrap().push(task.key);
        Ok(())
    }

    #[task]
    async fn remind(&self, _task: Remind) -> Result<()> {
        *self.reminded.lock().unwrap() = Some(Instant::now());
        Ok(())
    }
}

impl Billing {
    async fn invoice(&self, name: &str, commit: bool) -> Result<String> {
        let mut tx = self.db.pool().begin().await.map_err(Error::internal)?;
        let id = self
            .tasks
            .enqueue(
                &mut tx,
                &SendInvoice {
                    invoice: name.into(),
                },
            )
            .await?;
        if commit {
            tx.commit().await.map_err(Error::internal)?;
        } else {
            tx.rollback().await.map_err(Error::internal)?;
        }
        Ok(id)
    }

    fn done(&self) -> Vec<String> {
        self.done.lock().unwrap().clone()
    }
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[phurax::test]
async fn tasks_run_after_the_commit_and_are_retried() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("outbox.poll_interval_ms", 50)
            .set("outbox.max_backoff_secs", 1),
    )
    .await;
    let billing = app.container().get::<Billing>().await.unwrap();

    // A failing and a panicking task come first: neither holds up the rest.
    let mut tx = billing.db.pool().begin().await.unwrap();
    for (key, panic) in [("fails", false), ("panics", true)] {
        billing
            .tasks
            .enqueue(
                &mut tx,
                &Flaky {
                    key: key.into(),
                    fail_times: 2,
                    panic,
                },
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    billing.invoice("rolled-back", false).await.unwrap();
    let id = billing.invoice("inv-1", true).await.unwrap();
    assert!(id.starts_with("task_"));

    eventually("the invoice", || billing.done().contains(&"inv-1".into())).await;
    eventually("the retried tasks", || {
        let done = billing.done();
        done.contains(&"fails".into()) && done.contains(&"panics".into())
    })
    .await;
    let tries = billing.tries.lock().unwrap().clone();
    assert_eq!(tries["fails"], 3, "{tries:?}");
    assert_eq!(tries["panics"], 3, "{tries:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let done = billing.done();
    assert!(!done.contains(&"rolled-back".into()), "{done:?}");
    assert_eq!(done.iter().filter(|d| *d == "inv-1").count(), 1, "once");

    // A delayed task waits for its time.
    let mut tx = billing.db.pool().begin().await.unwrap();
    let start = Instant::now();
    billing
        .tasks
        .enqueue_in(
            &mut tx,
            &Remind {
                invoice: "inv-1".into(),
            },
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    eventually("the reminder", || {
        billing.reminded.lock().unwrap().is_some()
    })
    .await;
    let ran = billing.reminded.lock().unwrap().unwrap();
    assert!(ran.duration_since(start) >= Duration::from_millis(900));

    // Too long a delay, too large a payload: refused when recording.
    let mut tx = billing.db.pool().begin().await.unwrap();
    let err = billing
        .tasks
        .enqueue_in(
            &mut tx,
            &Remind {
                invoice: "x".into(),
            },
            Duration::from_secs(400 * 24 * 3600),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 400);
    let err = billing
        .tasks
        .enqueue(
            &mut tx,
            &SendInvoice {
                invoice: "x".repeat(300 * 1024),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 413);
}

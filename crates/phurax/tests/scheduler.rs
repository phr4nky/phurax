//! Scheduled jobs: fixed rate and cron, failures and panics, no overlap,
//! manual triggers, configuration.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

static TICKS: AtomicU32 = AtomicU32::new(0);
static CRON_TICKS: AtomicU32 = AtomicU32::new(0);

#[service]
struct Jobs;

#[scheduled]
impl Jobs {
    /// Counts.
    #[every("200ms", delay = "50ms")]
    async fn tick(&self) -> Result<()> {
        TICKS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    #[cron("* * * * * *", name = "every_second")]
    async fn cron_tick(&self) -> Result<()> {
        CRON_TICKS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    #[every("150ms")]
    async fn fails(&self) -> Result<()> {
        Err(Error::conflict("nothing to do"))
    }

    #[every("150ms")]
    async fn panics(&self) -> Result<()> {
        panic!("boom")
    }

    #[every("1d")]
    async fn slow(&self) -> Result<()> {
        tokio::time::sleep(Duration::from_millis(300)).await;
        Ok(())
    }
}

async fn build(toml: &str) -> phurax::Result<phurax::App> {
    Phurax::builder()
        .config(Config::from_toml_str(toml, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
}

fn status<'a>(
    jobs: &'a [phurax::scheduler::JobStatus],
    name: &str,
) -> &'a phurax::scheduler::JobStatus {
    jobs.iter().find(|j| j.name == name).unwrap()
}

#[tokio::test]
async fn jobs_run_on_their_schedule() {
    let app = build("").await.unwrap();
    let scheduler = app.container().get::<Scheduler>().await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let ticks = TICKS.load(Ordering::SeqCst);
    // ~6 from the schedule (plus one trigger from a parallel test).
    assert!((4..=9).contains(&ticks), "ticks: {ticks}");
    assert!(CRON_TICKS.load(Ordering::SeqCst) >= 1);

    let jobs = scheduler.jobs();
    let tick = status(&jobs, "tick");
    assert_eq!(tick.schedule, "every 200ms");
    assert_eq!(tick.last_outcome.as_deref(), Some("ok"));
    assert!(tick.next_run.is_some());
    assert_eq!(
        status(&jobs, "every_second").schedule,
        "cron * * * * * * (UTC)"
    );
    assert_eq!(status(&jobs, "every_second").handler, "Jobs::cron_tick");
    // Failures and panics are counted; the jobs stay scheduled.
    let fails = status(&jobs, "fails");
    assert!(fails.failures >= 2, "{fails:?}");
    assert_eq!(fails.last_outcome.as_deref(), Some("failed: nothing to do"));
    let panics = status(&jobs, "panics");
    assert!(panics.failures >= 2, "{panics:?}");
    assert_eq!(panics.last_outcome.as_deref(), Some("failed (see the log)"));
}

#[tokio::test]
async fn disabled_scheduler_still_triggers() {
    let app = build("[scheduler]\nenabled = false\n").await.unwrap();
    let scheduler = app.container().get::<Scheduler>().await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(status(&scheduler.jobs(), "fails").runs, 0);

    assert!(scheduler.trigger("fails").await.is_err());
    assert_eq!(status(&scheduler.jobs(), "fails").runs, 1);
    // No overlap: a second trigger while the first runs is skipped.
    let (a, b) = tokio::join!(scheduler.trigger("slow"), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        scheduler.trigger("slow").await
    });
    assert_eq!((a.unwrap(), b.unwrap()), (true, false));
    assert_eq!(status(&scheduler.jobs(), "slow").skipped, 1);
    let err = scheduler.trigger("nope").await.unwrap_err();
    assert_eq!(err.status().as_u16(), 404);
}

#[tokio::test]
async fn configuration_overrides_and_errors() {
    let app = build(
        r#"
[scheduler.jobs.tick]
enabled = false
[scheduler.jobs.slow]
cron = "0 3 * * *"
"#,
    )
    .await
    .unwrap();
    let jobs = app.container().get::<Scheduler>().await.unwrap().jobs();
    assert!(!status(&jobs, "tick").enabled);
    assert_eq!(status(&jobs, "slow").schedule, "cron 0 3 * * * (UTC)");

    let err = build("[scheduler.jobs.typo]\nenabled = false\n")
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("[scheduler.jobs.typo]"), "{err}");
    let err = build("[scheduler.jobs.slow]\ncron = \"61 * * * *\"\n")
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("job `slow`"), "{err}");
    let err = build("[scheduler.jobs.slow]\nevery = \"1ms\"\n")
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("100ms"), "{err}");
}

#[tokio::test]
async fn jobs_in_dev_ui() {
    let app = Phurax::builder()
        .config(Config::from_toml_str("[scheduler]\nenabled = false\n", Profile::Dev).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let scheduler = app.container().get::<Scheduler>().await.unwrap();
    scheduler.trigger("tick").await.unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    let data: serde_json::Value = reqwest::get(format!("http://{addr}/q/dev/jobs.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(data["enabled"], false);
    let tick = data["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|j| j["name"] == "tick")
        .unwrap()
        .clone();
    assert_eq!(tick["runs"], 1);
    assert_eq!(tick["description"], "Counts.");
    let html = reqwest::get(format!("http://{addr}/q/dev/jobs"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        html.contains("Jobs::tick") && html.contains("every 200ms") && html.contains("disabled")
    );
}

//! `cluster` jobs run on one instance per tick (Postgres lock table).
//! Two application instances share one database (Dev Service); skipped
//! without Docker.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

static CLUSTER_RUNS: AtomicU32 = AtomicU32::new(0);
static LOCAL_RUNS: AtomicU32 = AtomicU32::new(0);
static ACTIVE: AtomicU32 = AtomicU32::new(0);
static MAX_ACTIVE: AtomicU32 = AtomicU32::new(0);

#[service]
struct Jobs;

#[scheduled]
impl Jobs {
    /// Once per cluster.
    #[every("1s", delay = "1500ms", cluster)]
    async fn report(&self) -> Result<()> {
        CLUSTER_RUNS.fetch_add(1, Ordering::SeqCst);
        let now = ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
        MAX_ACTIVE.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }

    /// On every instance.
    #[every("1s", delay = "1500ms")]
    async fn local_cache(&self) -> Result<()> {
        LOCAL_RUNS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .arg("info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

async fn instance(extra: &str) -> phurax::App {
    Phurax::builder()
        .config(Config::from_toml_str(extra, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_jobs_run_once_per_tick() {
    if !docker_available() {
        eprintln!("skipped: Docker is not available");
        return;
    }
    // Start from a clean lock table (the Dev Service database is reused).
    let setup = instance("[scheduler]\nenabled = false\n").await;
    let db = setup.container().get::<phurax::db::Db>().await.unwrap();
    phurax::db::sqlx::query("DROP TABLE IF EXISTS phurax_job_locks")
        .execute(db.pool())
        .await
        .unwrap();

    let a = instance("").await;
    let b = instance("").await;
    // Wait for ~4 ticks per instance (generous under load).
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while LOCAL_RUNS.load(Ordering::SeqCst) < 8 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let local = LOCAL_RUNS.load(Ordering::SeqCst);
    let cluster = CLUSTER_RUNS.load(Ordering::SeqCst);
    assert!(local >= 8, "local runs: {local}");
    // Never on two instances at once, and about once per tick in the
    // cluster: half as often as the job that runs on both instances.
    assert_eq!(MAX_ACTIVE.load(Ordering::SeqCst), 1);
    assert!(cluster >= 2, "cluster runs: {cluster}");
    assert!(
        cluster * 2 <= local + 3,
        "cluster runs: {cluster}, local runs: {local}"
    );

    let status = |app: &phurax::App| {
        let app = app.container().clone();
        async move {
            let s = app.get::<Scheduler>().await.unwrap();
            s.jobs().into_iter().find(|j| j.name == "report").unwrap()
        }
    };
    let (sa, sb) = (status(&a).await, status(&b).await);
    assert!(sa.cluster && sb.cluster);
    // A run may be in progress while the counters are read.
    let finished = sa.runs + sb.runs;
    assert!(
        u64::from(cluster).abs_diff(finished) <= 1,
        "{cluster} vs {finished}"
    );
    assert!(sa.ran_elsewhere + sb.ran_elsewhere >= 1, "{sa:?} {sb:?}");

    // A manual trigger runs regardless of the lock.
    let before = CLUSTER_RUNS.load(Ordering::SeqCst);
    // (Runs never overlap: retry if a scheduled run is going on right now.)
    let sched = a.container().get::<Scheduler>().await.unwrap();
    let mut ran = false;
    for _ in 0..20 {
        if sched.trigger("report").await.unwrap() {
            ran = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ran);
    assert!(CLUSTER_RUNS.load(Ordering::SeqCst) > before);
}

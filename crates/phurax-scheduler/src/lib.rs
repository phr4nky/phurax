//! Scheduled jobs.
//!
//! ```ignore
//! use phurax::prelude::*;
//!
//! #[service]
//! struct Housekeeping;
//!
//! #[scheduled]
//! impl Housekeeping {
//!     /// Removes expired sessions.
//!     #[every("5m")]
//!     async fn expire_sessions(&self) -> Result<()> { Ok(()) }
//!
//!     /// Nightly report, 03:00 UTC.
//!     #[cron("0 3 * * *")]
//!     async fn nightly_report(&self) -> Result<()> { Ok(()) }
//! }
//! ```
//!
//! A job never overlaps with itself: a run that is due while the previous
//! one is still going is skipped. Failures and panics are logged; the job
//! stays scheduled. Configuration:
//!
//! ```toml
//! [scheduler]
//! enabled = true                   # false: nothing runs on its own (Scheduler::trigger still works)
//!
//! [scheduler.jobs.expire_sessions]
//! enabled = false                  # switch one job off
//! every = "1m"                     # or cron = "…": override the schedule
//! ```
//!
//! Every instance of the application runs the jobs: for work that must
//! happen once per cluster, guard it (e.g. a database lock).

mod cron;

use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Extension, Result};
use serde::{Deserialize, Serialize};

pub use cron::{Cron, parse_duration};

type JobCall = dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync;

/// A callable job. Built by `#[scheduled]`; rarely used directly.
#[derive(Clone)]
pub struct JobFn(Arc<JobCall>);

impl JobFn {
    /// Wraps an async function.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        JobFn(Arc::new(move || Box::pin(f())))
    }
}

/// When a job runs.
#[derive(Clone, Copy, Debug)]
pub enum Schedule {
    /// `#[every("30s")]`: at a fixed rate.
    Every(&'static str),
    /// `#[cron("0 3 * * *")]`: at the times of a cron expression (UTC).
    Cron(&'static str),
}

/// A job method, registered by `#[scheduled]`.
pub struct JobRegistration {
    /// The job name (the method name unless `name = "…"`).
    pub name: &'static str,
    /// `Type::method`.
    pub handler: &'static str,
    /// From the method's doc comment.
    pub description: Option<&'static str>,
    /// The schedule from the attribute.
    pub schedule: Schedule,
    /// `delay = "…"`: wait before the first run of an `every` job (default:
    /// one period).
    pub initial_delay: Option<&'static str>,
    /// `cluster`: runs on one instance of the cluster per schedule tick.
    pub cluster: bool,
    /// Resolves the service and returns the callable job.
    pub build: fn(&Arc<Container>) -> BoxFuture<'_, Result<JobFn>>,
}

inventory::collect!(JobRegistration);

/// Decides which instance of a cluster runs a `cluster` job. Provided by
/// every database feature (table `phurax_job_locks`); register your own
/// as [`ClusterLocks`] for other stores.
#[async_trait]
pub trait ClusterLock: Send + Sync + 'static {
    /// `Some(lease)` if this instance may run `job` now. The lock expires
    /// after `at_most` if the instance dies; after a release it is held
    /// until `at_least` has passed since acquiring, so instances whose
    /// clocks differ a little do not run the same tick twice.
    async fn try_acquire(
        &self,
        job: &str,
        at_most: Duration,
        at_least: Duration,
    ) -> Result<Option<Box<dyn ClusterLease>>>;
}

/// A held cluster lock.
#[async_trait]
pub trait ClusterLease: Send {
    /// Ends the run (the lock stays until `at_least` has passed).
    async fn release(self: Box<Self>);
}

/// The cluster lock in use; inserted into the container by its provider.
#[derive(Clone)]
pub struct ClusterLocks(pub Arc<dyn ClusterLock>);

/// All registered jobs.
pub fn registrations() -> Vec<&'static JobRegistration> {
    inventory::iter::<JobRegistration>.into_iter().collect()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SchedulerConfig {
    enabled: bool,
    jobs: std::collections::BTreeMap<String, JobConfig>,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            jobs: Default::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct JobConfig {
    enabled: Option<bool>,
    every: Option<String>,
    cron: Option<String>,
    /// Run on one instance per tick (overrides the attribute).
    cluster: Option<bool>,
    /// Upper bound of a run for the cluster lock (default 15m).
    lock_at_most: Option<String>,
}

#[derive(Clone, Debug)]
enum Plan {
    Every { period: Duration, delay: Duration },
    Cron(Box<Cron>),
}

impl Plan {
    fn describe(&self, source: &str) -> String {
        match self {
            Plan::Every { .. } => format!("every {source}"),
            Plan::Cron(_) => format!("cron {source} (UTC)"),
        }
    }
}

/// The state of a job, as shown in the Dev UI.
#[derive(Clone, Debug, Serialize)]
pub struct JobStatus {
    /// Job name.
    pub name: &'static str,
    /// `Type::method`.
    pub handler: &'static str,
    /// Doc comment.
    pub description: Option<&'static str>,
    /// `every 30s` or `cron 0 3 * * * (UTC)`.
    pub schedule: String,
    /// `false` if switched off by configuration.
    pub enabled: bool,
    /// Running right now.
    pub running: bool,
    /// Completed runs.
    pub runs: u64,
    /// Failed runs (errors and panics).
    pub failures: u64,
    /// Runs skipped because the previous one was still going.
    pub skipped: u64,
    /// `true` if the job runs on one instance of the cluster per tick.
    pub cluster: bool,
    /// Ticks another instance of the cluster ran.
    pub ran_elsewhere: u64,
    /// Start of the last run (Unix seconds).
    pub last_run: Option<u64>,
    /// Duration of the last run in milliseconds.
    pub last_duration_ms: Option<u64>,
    /// `ok` or the error of the last run.
    pub last_outcome: Option<String>,
    /// Next scheduled run (Unix seconds).
    pub next_run: Option<u64>,
}

struct Job {
    reg: &'static JobRegistration,
    plan: Plan,
    enabled: bool,
    cluster: bool,
    lock_at_most: Duration,
    locks: Mutex<Option<ClusterLocks>>,
    call: Mutex<Option<JobFn>>,
    running: AtomicBool,
    status: Mutex<JobStatus>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Plan {
    /// Time until the next scheduled run (for a tick that just fired).
    fn until_next(&self) -> Duration {
        match self {
            Plan::Every { period, .. } => *period,
            Plan::Cron(c) => {
                let now = now_secs();
                match c.next_after(now) {
                    Some(next) => Duration::from_secs(next.saturating_sub(now).max(1)),
                    None => Duration::from_secs(60),
                }
            }
        }
    }
}

impl Job {
    /// A scheduled tick: for `cluster` jobs only if this instance gets the
    /// lock. Manual triggers ([`Scheduler::trigger`]) skip the lock.
    async fn tick(self: &Arc<Self>) -> Result<bool> {
        if !self.cluster {
            return self.run().await;
        }
        let Some(locks) = lock(&self.locks).clone() else {
            return Err(Error::internal(std::io::Error::other("no cluster lock")));
        };
        // Held for 90 % of the time to the next run: the same tick fired a
        // little later by another instance (other start time, other clock)
        // finds the lock taken, so the job runs once per period in the cluster.
        let at_least = self.plan.until_next().mul_f64(0.9);
        let lease = match locks
            .0
            .try_acquire(self.reg.name, self.lock_at_most, at_least)
            .await
        {
            Ok(Some(lease)) => lease,
            Ok(None) => {
                lock(&self.status).ran_elsewhere += 1;
                tracing::debug!(job = self.reg.name, "runs on another instance this time");
                return Ok(false);
            }
            Err(e) => {
                tracing::warn!(job = self.reg.name, error = %e, "cluster lock unavailable, run skipped");
                lock(&self.status).last_outcome = Some("skipped: cluster lock unavailable".into());
                return Err(e);
            }
        };
        let outcome = self.run().await;
        lease.release().await;
        outcome
    }

    /// Runs the job unless it is already running. `Ok(false)` = skipped.
    ///
    /// The run and its bookkeeping happen in a task of their own: a caller
    /// that stops waiting (a request that times out around
    /// [`Scheduler::trigger`]) neither stops the job nor leaves it marked as
    /// running.
    async fn run(self: &Arc<Self>) -> Result<bool> {
        if self.running.swap(true, Ordering::AcqRel) {
            lock(&self.status).skipped += 1;
            tracing::debug!(job = self.reg.name, "previous run still going, skipped");
            return Ok(false);
        }
        let Some(call) = lock(&self.call).clone() else {
            self.running.store(false, Ordering::Release);
            return Err(Error::internal(std::io::Error::other(
                "the scheduler has not started",
            )));
        };
        {
            let mut s = lock(&self.status);
            s.running = true;
            s.last_run = Some(now_secs());
        }
        let job = Arc::clone(self);
        match tokio::spawn(async move { job.complete(call).await }).await {
            Ok(outcome) => outcome,
            Err(e) => Err(Error::internal(e)),
        }
    }

    /// One run with its bookkeeping; `running` is set by the caller.
    async fn complete(&self, call: JobFn) -> Result<bool> {
        let started = std::time::Instant::now();
        // A panic in the job must not take the scheduler down.
        let outcome = match tokio::spawn((call.0)()).await {
            Ok(r) => r,
            Err(e) if e.is_panic() => {
                Err(Error::internal(std::io::Error::other("the job panicked")))
            }
            Err(e) => Err(Error::internal(e)),
        };
        let elapsed = started.elapsed();
        {
            let mut s = lock(&self.status);
            s.running = false;
            s.runs += 1;
            s.last_duration_ms = Some(elapsed.as_millis() as u64);
            match &outcome {
                Ok(()) => s.last_outcome = Some("ok".into()),
                Err(e) => {
                    s.failures += 1;
                    s.last_outcome = Some(if e.status().is_server_error() {
                        "failed (see the log)".into()
                    } else {
                        format!("failed: {e}")
                    });
                }
            }
        }
        self.running.store(false, Ordering::Release);
        match &outcome {
            Ok(()) => tracing::debug!(job = self.reg.name, ?elapsed, "job done"),
            Err(e) if e.status().is_server_error() => {
                tracing::error!(job = self.reg.name, handler = self.reg.handler, error = ?e, "job failed")
            }
            Err(e) => {
                tracing::warn!(job = self.reg.name, handler = self.reg.handler, error = %e, "job failed")
            }
        }
        outcome.map(|()| true)
    }
}

/// The scheduler: status of the jobs and manual triggers. Injectable.
#[derive(Clone)]
pub struct Scheduler {
    jobs: Arc<Vec<Arc<Job>>>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Scheduler {
    /// The state of every job.
    pub fn jobs(&self) -> Vec<JobStatus> {
        self.jobs.iter().map(|j| lock(&j.status).clone()).collect()
    }

    /// Runs a job now and waits for it (also when the scheduler or the job
    /// is switched off) – useful in tests. `Ok(false)` if it was already
    /// running.
    pub async fn trigger(&self, name: &str) -> Result<bool> {
        let job = self
            .jobs
            .iter()
            .find(|j| j.reg.name == name)
            .ok_or_else(|| Error::not_found(format!("no job named `{name}`")))?;
        job.run().await
    }
}

impl Component for Scheduler {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Scheduler>()
                .map(|s| (*s).clone())
                .ok_or_else(|| {
                    Error::Injection("`Scheduler` is provided by the scheduler extension".into())
                })
        })
    }
}

fn plan_for(reg: &JobRegistration, cfg: Option<&JobConfig>) -> Result<(Plan, String)> {
    let ctx = |e: String| Error::config(format!("job `{}`: {e}", reg.name));
    let (every, cron) = match cfg {
        Some(JobConfig {
            every: Some(_),
            cron: Some(_),
            ..
        }) => {
            return Err(ctx(
                "set either `every` or `cron` in [scheduler.jobs], not both".into(),
            ));
        }
        Some(JobConfig { every: Some(e), .. }) => (Some(e.clone()), None),
        Some(JobConfig { cron: Some(c), .. }) => (None, Some(c.clone())),
        _ => match reg.schedule {
            Schedule::Every(e) => (Some(e.to_string()), None),
            Schedule::Cron(c) => (None, Some(c.to_string())),
        },
    };
    if let Some(e) = every {
        let period = parse_duration(&e).map_err(ctx)?;
        if period < Duration::from_millis(100) {
            return Err(ctx("a period below 100ms would keep a core busy".into()));
        }
        let delay = match reg.initial_delay {
            Some(d) => parse_duration(d).map_err(ctx)?,
            None => period,
        };
        let plan = Plan::Every { period, delay };
        let text = plan.describe(&e);
        return Ok((plan, text));
    }
    let c = cron.expect("one of both");
    let plan = Plan::Cron(Box::new(Cron::parse(&c).map_err(ctx)?));
    let text = plan.describe(&c);
    Ok((plan, text))
}

fn load(config: &Config) -> Result<(bool, Vec<Arc<Job>>)> {
    let cfg: SchedulerConfig = config.get_section("scheduler")?;
    let regs = registrations();
    let mut names = HashSet::new();
    for r in &regs {
        if !names.insert(r.name) {
            return Err(Error::config(format!(
                "two scheduled jobs are named `{}`: use #[every(…, name = \"…\")] to rename one",
                r.name
            )));
        }
    }
    if let Some(unknown) = cfg.jobs.keys().find(|k| !names.contains(k.as_str())) {
        return Err(Error::config(format!(
            "[scheduler.jobs.{unknown}] configures a job that does not exist"
        )));
    }
    let mut jobs = Vec::new();
    for reg in regs {
        let jc = cfg.jobs.get(reg.name);
        let (plan, schedule) = plan_for(reg, jc)?;
        let enabled = jc.and_then(|j| j.enabled).unwrap_or(true);
        let cluster = jc.and_then(|j| j.cluster).unwrap_or(reg.cluster);
        let lock_at_most = match jc.and_then(|j| j.lock_at_most.as_deref()) {
            Some(s) => parse_duration(s)
                .map_err(|e| Error::config(format!("job `{}`: lock_at_most: {e}", reg.name)))?,
            None => Duration::from_secs(15 * 60),
        };
        jobs.push(Arc::new(Job {
            reg,
            plan,
            enabled,
            cluster,
            lock_at_most,
            locks: Mutex::new(None),
            call: Mutex::new(None),
            running: AtomicBool::new(false),
            status: Mutex::new(JobStatus {
                name: reg.name,
                handler: reg.handler,
                description: reg.description,
                schedule,
                enabled,
                running: false,
                runs: 0,
                failures: 0,
                skipped: 0,
                cluster,
                ran_elsewhere: 0,
                last_run: None,
                last_duration_ms: None,
                last_outcome: None,
                next_run: None,
            }),
        }));
    }
    jobs.sort_by_key(|j| j.reg.name);
    Ok((cfg.enabled, jobs))
}

async fn drive(job: Arc<Job>) {
    match job.plan.clone() {
        Plan::Every { period, delay } => {
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + delay, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                lock(&job.status).next_run =
                    Some(now_secs() + ticks.period().as_secs().min(delay.as_secs()));
                ticks.tick().await;
                lock(&job.status).next_run = Some(now_secs() + period.as_secs());
                let _ = job.tick().await;
            }
        }
        Plan::Cron(cron) => loop {
            let now = now_secs();
            let Some(next) = cron.next_after(now) else {
                tracing::warn!(job = job.reg.name, "the cron expression never fires again");
                lock(&job.status).next_run = None;
                return;
            };
            lock(&job.status).next_run = Some(next);
            // Sleep in steps, so a changed system clock is noticed.
            let wait = Duration::from_secs(next.saturating_sub(now)).min(Duration::from_secs(60));
            tokio::time::sleep(wait).await;
            if now_secs() >= next {
                let _ = job.tick().await;
            }
        },
    }
}

/// Runs the `#[scheduled]` jobs. Active when the application has jobs.
#[derive(Default)]
pub struct SchedulerExtension {
    scheduler: Mutex<Option<(bool, Scheduler)>>,
}

#[async_trait]
impl Extension for SchedulerExtension {
    fn name(&self) -> &'static str {
        "scheduler"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        if registrations().is_empty() {
            return Ok(());
        }
        let (enabled, jobs) = load(container.config())?;
        let scheduler = Scheduler {
            jobs: Arc::new(jobs),
            tasks: Arc::new(Mutex::new(Vec::new())),
        };
        container.insert(scheduler.clone());
        *lock(&self.scheduler) = Some((enabled, scheduler));
        Ok(())
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let Some((enabled, scheduler)) = lock(&self.scheduler).clone() else {
            return Ok(());
        };
        let locks = container.try_get::<ClusterLocks>().map(|l| (*l).clone());
        for job in scheduler.jobs.iter() {
            *lock(&job.call) = Some((job.reg.build)(container).await?);
            if job.cluster && job.enabled && enabled && locks.is_none() {
                return Err(Error::config(format!(
                    "job `{}` runs once per cluster, which needs a cluster lock: enable a \
                     database feature of phurax (`postgres`, `mysql`, … – table \
                     phurax_job_locks) and configure `db.url`, or set \
                     [scheduler.jobs.{}] cluster = false",
                    job.reg.name, job.reg.name
                )));
            }
            *lock(&job.locks) = locks.clone();
        }
        if !enabled {
            tracing::info!(
                jobs = scheduler.jobs.len(),
                "scheduler disabled (scheduler.enabled = false)"
            );
            return Ok(());
        }
        let mut tasks = lock(&scheduler.tasks);
        for job in scheduler.jobs.iter().filter(|j| j.enabled) {
            tracing::info!(job = job.reg.name, schedule = %lock(&job.status).schedule, "job scheduled");
            tasks.push(tokio::spawn(drive(job.clone())));
        }
        Ok(())
    }

    async fn on_stop(&self) {
        if let Some((_, scheduler)) = lock(&self.scheduler).clone() {
            for task in lock(&scheduler.tasks).drain(..) {
                task.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(schedule: Schedule, delay: Option<&'static str>) -> JobRegistration {
        fn build(_: &Arc<Container>) -> BoxFuture<'_, Result<JobFn>> {
            Box::pin(async { Ok(JobFn::new(|| async { Ok(()) })) })
        }
        JobRegistration {
            name: "j",
            handler: "T::j",
            description: None,
            schedule,
            initial_delay: delay,
            cluster: false,
            build,
        }
    }

    #[test]
    fn plans() {
        let (plan, text) = plan_for(&reg(Schedule::Every("30s"), None), None).unwrap();
        assert!(
            matches!(plan, Plan::Every { period, delay } if period == Duration::from_secs(30) && delay == period)
        );
        assert_eq!(text, "every 30s");
        let (_, text) = plan_for(
            &reg(Schedule::Every("30s"), None),
            Some(&JobConfig {
                cron: Some("0 3 * * *".into()),
                ..Default::default()
            }),
        )
        .unwrap();
        assert_eq!(text, "cron 0 3 * * * (UTC)");
        assert!(plan_for(&reg(Schedule::Every("10ms"), None), None).is_err());
        assert!(plan_for(&reg(Schedule::Cron("61 * * * *"), None), None).is_err());
        let (plan, _) = plan_for(&reg(Schedule::Every("1h"), Some("5s")), None).unwrap();
        assert!(matches!(plan, Plan::Every { delay, .. } if delay == Duration::from_secs(5)));
    }

    struct Fake(Option<bool>, Arc<Mutex<Vec<Duration>>>);

    struct Lease;

    #[async_trait]
    impl ClusterLease for Lease {
        async fn release(self: Box<Self>) {}
    }

    #[async_trait]
    impl ClusterLock for Fake {
        async fn try_acquire(
            &self,
            _job: &str,
            _at_most: Duration,
            at_least: Duration,
        ) -> Result<Option<Box<dyn ClusterLease>>> {
            lock(&self.1).push(at_least);
            match self.0 {
                Some(true) => Ok(Some(Box::new(Lease))),
                Some(false) => Ok(None),
                None => Err(Error::internal(std::io::Error::other("db down"))),
            }
        }
    }

    fn cluster_job(answer: Option<bool>, seen: Arc<Mutex<Vec<Duration>>>) -> Job {
        let reg: &'static JobRegistration = Box::leak(Box::new(reg(Schedule::Every("10s"), None)));
        let (plan, schedule) = plan_for(reg, None).unwrap();
        Job {
            reg,
            plan,
            enabled: true,
            cluster: true,
            lock_at_most: Duration::from_secs(900),
            locks: Mutex::new(Some(ClusterLocks(Arc::new(Fake(answer, seen))))),
            call: Mutex::new(Some(JobFn::new(|| async { Ok(()) }))),
            running: AtomicBool::new(false),
            status: Mutex::new(JobStatus {
                name: reg.name,
                handler: reg.handler,
                description: None,
                schedule,
                enabled: true,
                running: false,
                runs: 0,
                failures: 0,
                skipped: 0,
                cluster: true,
                ran_elsewhere: 0,
                last_run: None,
                last_duration_ms: None,
                last_outcome: None,
                next_run: None,
            }),
        }
    }

    /// A caller that stops waiting (a request that times out) must not
    /// leave the job marked as running for ever.
    #[tokio::test]
    async fn an_abandoned_trigger_does_not_block_the_job() {
        let mut job = cluster_job(Some(true), Arc::new(Mutex::new(Vec::new())));
        job.cluster = false;
        job.call = Mutex::new(Some(JobFn::new(|| async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(())
        })));
        let scheduler = Scheduler {
            jobs: Arc::new(vec![Arc::new(job)]),
            tasks: Arc::new(Mutex::new(Vec::new())),
        };
        let abandoned =
            tokio::time::timeout(Duration::from_millis(20), scheduler.trigger("j")).await;
        assert!(abandoned.is_err());
        // The run goes on without its caller and is accounted for.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let status = scheduler.jobs().remove(0);
        assert_eq!((status.running, status.runs), (false, 1), "{status:?}");
        assert!(scheduler.trigger("j").await.unwrap());
    }

    #[tokio::test]
    async fn cluster_ticks_follow_the_lock() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mine = Arc::new(cluster_job(Some(true), seen.clone()));
        assert!(mine.tick().await.unwrap());
        assert_eq!(lock(&mine.status).runs, 1);
        // The lock is held for 90 % of the period.
        assert_eq!(lock(&seen)[0], Duration::from_secs(9));

        let elsewhere = Arc::new(cluster_job(Some(false), seen.clone()));
        assert!(!elsewhere.tick().await.unwrap());
        let s = lock(&elsewhere.status).clone();
        assert_eq!((s.runs, s.ran_elsewhere), (0, 1));

        let down = Arc::new(cluster_job(None, seen));
        assert!(down.tick().await.is_err());
        let s = lock(&down.status).clone();
        assert_eq!(s.runs, 0);
        assert_eq!(
            s.last_outcome.as_deref(),
            Some("skipped: cluster lock unavailable")
        );
    }
}

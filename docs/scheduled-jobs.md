# Scheduled jobs

Built in, no feature needed:

```rust
#[scheduled]
impl Housekeeping {
    /// Removes expired sessions.
    #[every("5m")]
    async fn expire_sessions(&self) -> Result<()> { … }

    /// Nightly report, 03:00 UTC.
    #[cron("0 3 * * *")]
    async fn nightly_report(&self) -> Result<()> { … }
}
```

- `#[every("30s", delay = "5s")]` runs at a fixed rate; `#[cron("…")]` takes 5 fields (or 6 with
  seconds first), names like `MON` and `JAN`, and is evaluated in UTC.
- A job never overlaps with itself; failures and panics are logged and counted, the job stays
  scheduled.
- `[scheduler.jobs.<name>]` switches a job off (`enabled = false`) or replaces its schedule
  (`every`/`cron`) per environment; unknown job names and invalid schedules stop the startup.
  Periods and the shape of cron expressions are checked at compile time.
- `/q/dev/jobs` shows runs, failures, last outcome and next run; `cargo-phurax routes` lists the jobs.
- Tests: `scheduler.enabled = false` and `Scheduler::trigger("name").await` run a job on demand.
- `cluster` (`#[every("5m", cluster)]`, `#[cron("0 3 * * *", cluster)]` or
  `[scheduler.jobs.<name>] cluster = true`) runs a job on one instance per tick. With a database
  feature the lock lives in the table `phurax_job_locks` (created on first use) and uses the
  database clock; it is held for 90 % of the time to the next run, so instances started
  at different times still run the job once per period. A crashed instance frees the job after
  `lock_at_most` (default `15m`). Without a lock provider such a job stops the startup.
  Other jobs run on every instance.

//! Cluster lock for `#[every(…, cluster)]` / `#[cron(…, cluster)]` jobs on
//! Postgres (feature `postgres`).
//!
//! One row per job in `phurax_job_locks` (created on first use). An
//! instance takes the lock with a single conditional upsert, using the
//! database clock, so instances with different clocks agree:
//!
//! - taken while `locked_until` is in the past;
//! - `locked_until = now() + lock_at_most` while running (a crashed instance
//!   frees the job after that time);
//! - on release `locked_until = max(locked_at + at_least, now())`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{Container, Error, Extension, Result};
use phurax_scheduler::{ClusterLease, ClusterLock, ClusterLocks};
use phurax_sqlx::sqlx::{self, PgPool};
use tokio::sync::OnceCell;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_job_locks (
    name TEXT PRIMARY KEY,
    locked_until TIMESTAMPTZ NOT NULL,
    locked_at TIMESTAMPTZ NOT NULL,
    locked_by TEXT NOT NULL
)";

const ACQUIRE: &str = "INSERT INTO phurax_job_locks AS l (name, locked_until, locked_at, locked_by)
VALUES ($1, now() + make_interval(secs => $2), now(), $3)
ON CONFLICT (name) DO UPDATE
    SET locked_until = EXCLUDED.locked_until, locked_at = EXCLUDED.locked_at, locked_by = EXCLUDED.locked_by
    WHERE l.locked_until <= now()
RETURNING name";

const RELEASE: &str = "UPDATE phurax_job_locks
SET locked_until = GREATEST(locked_at + make_interval(secs => $2), now())
WHERE name = $1 AND locked_by = $3";

/// [`ClusterLock`] on a Postgres table.
pub struct PgClusterLock {
    pool: PgPool,
    owner: String,
    table: OnceCell<()>,
}

impl PgClusterLock {
    /// A lock on `pool`; `owner` identifies this instance in the table.
    pub fn new(pool: PgPool, owner: String) -> Self {
        Self {
            pool,
            owner,
            table: OnceCell::new(),
        }
    }

    async fn ensure_table(&self) -> Result<()> {
        self.table
            .get_or_try_init(|| async {
                // Two instances creating the table at once may collide on
                // the catalog; the second attempt then sees the table.
                for attempt in 0..3 {
                    match sqlx::query(CREATE).execute(&self.pool).await {
                        Ok(_) => return Ok(()),
                        Err(_) if attempt < 2 => {
                            tokio::time::sleep(Duration::from_millis(100)).await
                        }
                        Err(e) => return Err(Error::internal(e)),
                    }
                }
                Ok(())
            })
            .await
            .map(|_| ())
    }
}

struct PgLease {
    pool: PgPool,
    job: String,
    owner: String,
    at_least: Duration,
}

#[async_trait]
impl ClusterLock for PgClusterLock {
    async fn try_acquire(
        &self,
        job: &str,
        at_most: Duration,
        at_least: Duration,
    ) -> Result<Option<Box<dyn ClusterLease>>> {
        self.ensure_table().await?;
        let got: Option<String> = sqlx::query_scalar(ACQUIRE)
            .bind(job)
            .bind(at_most.as_secs_f64())
            .bind(&self.owner)
            .fetch_optional(&self.pool)
            .await
            .map_err(Error::internal)?;
        Ok(got.map(|_| {
            Box::new(PgLease {
                pool: self.pool.clone(),
                job: job.to_string(),
                owner: self.owner.clone(),
                at_least,
            }) as Box<dyn ClusterLease>
        }))
    }
}

#[async_trait]
impl ClusterLease for PgLease {
    async fn release(self: Box<Self>) {
        let res = sqlx::query(RELEASE)
            .bind(&self.job)
            .bind(self.at_least.as_secs_f64())
            .bind(&self.owner)
            .execute(&self.pool)
            .await;
        if let Err(e) = res {
            // The lock then expires after lock_at_most.
            tracing::warn!(job = %self.job, error = %e, "could not release the cluster lock");
        }
    }
}

/// Identifies this process: host, pid and a random part.
fn instance_id() -> String {
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    format!("{host}/{}/{nanos:08x}", std::process::id())
}

/// Registers the Postgres cluster lock when the database is configured.
pub(crate) struct ClusterLockExtension;

#[async_trait]
impl Extension for ClusterLockExtension {
    fn name(&self) -> &'static str {
        "cluster-lock"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        if container.try_get::<ClusterLocks>().is_some() {
            return Ok(());
        }
        if let Some(db) = container.try_get::<phurax_sqlx::Db>() {
            let lock = PgClusterLock::new(db.pool().clone(), instance_id());
            container.insert(ClusterLocks(Arc::new(lock)));
        }
        Ok(())
    }
}

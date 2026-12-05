//! Cluster lock for `#[every(…, cluster)]` / `#[cron(…, cluster)]` jobs on
//! the application's database (any database feature).
//!
//! One row (or document) per job in `phurax_job_locks`, created on first
//! use. An instance takes the lock with one conditional write on the
//! database clock, so instances with different clocks agree:
//!
//! - taken while `locked_until` is in the past;
//! - `locked_until = now + lock_at_most` while running (a crashed instance
//!   frees the job after that time);
//! - on release `locked_until = max(locked_at + at_least, now)`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::db::LockStore;
use phurax_core::{Container, Extension, Result};
use phurax_scheduler::{ClusterLease, ClusterLock, ClusterLocks};
use tokio::sync::OnceCell;

/// [`ClusterLock`] on a database table.
pub struct DbClusterLock {
    store: Arc<dyn LockStore>,
    owner: String,
    table: OnceCell<()>,
}

impl DbClusterLock {
    /// A lock on `store` (the application's `Db`); `owner` identifies this
    /// instance in the table.
    pub fn new(store: Arc<dyn LockStore>, owner: String) -> Self {
        Self {
            store,
            owner,
            table: OnceCell::new(),
        }
    }
}

struct Lease {
    store: Arc<dyn LockStore>,
    job: String,
    owner: String,
    at_least: Duration,
}

#[async_trait]
impl ClusterLock for DbClusterLock {
    async fn try_acquire(
        &self,
        job: &str,
        at_most: Duration,
        at_least: Duration,
    ) -> Result<Option<Box<dyn ClusterLease>>> {
        self.table
            .get_or_try_init(|| self.store.create_locks())
            .await?;
        let got = self
            .store
            .try_lock(job, &self.owner, at_most.as_secs_f64())
            .await?;
        Ok(got.then(|| {
            Box::new(Lease {
                store: self.store.clone(),
                job: job.to_string(),
                owner: self.owner.clone(),
                at_least,
            }) as Box<dyn ClusterLease>
        }))
    }
}

#[async_trait]
impl ClusterLease for Lease {
    async fn release(self: Box<Self>) {
        let res = self
            .store
            .unlock(&self.job, &self.owner, self.at_least.as_secs_f64())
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

/// Registers the database cluster lock when the database is configured.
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
        if let Some(db) = container.try_get::<crate::db::Db>() {
            let lock = DbClusterLock::new(Arc::new((*db).clone()), instance_id());
            container.insert(ClusterLocks(Arc::new(lock)));
        }
        Ok(())
    }
}

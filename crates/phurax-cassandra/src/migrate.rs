//! CQL migrations: `<version>_<name>.cql` files in `db.migrations`, applied
//! in version order and recorded in `phurax_migrations`.
//!
//! Cassandra cannot roll back schema changes: if a statement fails, the
//! statements before it stay applied and the migration is not recorded.
//! Write migrations so they can run again (`IF NOT EXISTS`).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use phurax_core::db::{LockStore, Migration, read_migrations};
use phurax_core::{Error, Result};

use crate::Db;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_migrations (
    version bigint PRIMARY KEY,
    description text,
    checksum text,
    applied_at timestamp
)";

/// The cluster lock that keeps two instances from migrating at once.
const LOCK: &str = "phurax:migrations";

/// Applies the pending migrations in `dir`.
pub(crate) async fn run(db: &Db, dir: &Path) -> Result<()> {
    let migrations = read_migrations(dir, &["cql"])?;
    db.ddl(CREATE).await?;
    db.create_locks().await?;
    let owner = format!(
        "migrate/{}/{:08x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default()
    );
    let start = Instant::now();
    while !db.try_lock(LOCK, &owner, 600.0).await? {
        if start.elapsed() > Duration::from_secs(660) {
            return Err(Error::config(
                "another instance has been migrating for 11 minutes: check it, or delete the \
                 row `phurax:migrations` from phurax_job_locks",
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let result = apply(db, dir, &migrations).await;
    db.unlock(LOCK, &owner, 0.0).await?;
    result
}

async fn apply(db: &Db, dir: &Path, migrations: &[Migration]) -> Result<()> {
    let applied = db
        .rows("SELECT version, checksum FROM phurax_migrations", ())
        .await?
        .iter()
        .map(|r| {
            Ok((
                r.get::<i64>("version")?,
                r.get::<Option<String>>("checksum")?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    for (version, checksum) in &applied {
        match migrations.iter().find(|m| m.version == *version) {
            None => {
                return Err(Error::config(format!(
                    "migration {version} was applied but its file is missing in {}: restore \
                     {version}_<name>.cql",
                    dir.display()
                )));
            }
            Some(m) if checksum.as_deref() != Some(m.checksum.as_str()) => {
                return Err(Error::config(format!(
                    "migration {} was changed after it was applied: restore it and put the \
                     change in a new migration",
                    file_of(dir, m).display()
                )));
            }
            Some(_) => {}
        }
    }
    for m in migrations
        .iter()
        .filter(|m| !applied.iter().any(|(v, _)| *v == m.version))
    {
        for (n, statement) in m.statements.iter().enumerate() {
            db.session()
                .get_session()
                .query_unpaged(statement.as_str(), ())
                .await
                .map_err(|e| {
                    Error::config(format!(
                        "migration {} failed at statement {}: {e}. Cassandra cannot roll back \
                         schema changes: the statements before it stay applied, so make \
                         migrations idempotent (IF NOT EXISTS)",
                        file_of(dir, m).display(),
                        n + 1
                    ))
                })?;
        }
        db.session()
            .get_session()
            .await_schema_agreement()
            .await
            .map_err(Error::internal)?;
        db.run(
            "INSERT INTO phurax_migrations (version, description, checksum, applied_at) \
             VALUES (?, ?, ?, toTimestamp(now()))",
            (m.version, &m.description, &m.checksum),
        )
        .await?;
        tracing::info!(version = m.version, description = %m.description, "migration applied");
    }
    Ok(())
}

/// The file of a migration, for messages.
fn file_of(dir: &Path, m: &Migration) -> PathBuf {
    std::fs::read_dir(dir)
        .ok()
        .and_then(|entries| {
            entries.filter_map(|e| e.ok()).map(|e| e.path()).find(|p| {
                p.extension().is_some_and(|e| e == "cql")
                    && p.file_stem()
                        .and_then(|s| s.to_str())
                        .and_then(|s| s.split('_').next())
                        .and_then(|v| v.parse::<i64>().ok())
                        == Some(m.version)
            })
        })
        .unwrap_or_else(|| dir.join(format!("{}_….cql", m.version)))
}

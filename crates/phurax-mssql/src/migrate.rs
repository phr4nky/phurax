//! Migrations: `<version>_<name>.sql` files, each applied in one
//! transaction and recorded in `_phurax_migrations`.

use std::path::Path;

use phurax_core::db::{Migration, read_migrations};
use phurax_core::{Error, Result};

use crate::{Connection, Db, column};

const TABLE: &str = "IF OBJECT_ID(N'_phurax_migrations', N'U') IS NULL
CREATE TABLE _phurax_migrations (
    version BIGINT NOT NULL PRIMARY KEY,
    description NVARCHAR(400) NOT NULL,
    checksum VARCHAR(32) NOT NULL,
    applied_at DATETIME2 NOT NULL
)";

// Instances starting at once migrate one after the other.
const LOCK: &str = "DECLARE @r INT;
EXEC @r = sp_getapplock @Resource = N'phurax_migrations', @LockMode = 'Exclusive',
    @LockOwner = 'Session', @LockTimeout = 120000;
SELECT @r AS r";

const UNLOCK: &str =
    "EXEC sp_releaseapplock @Resource = N'phurax_migrations', @LockOwner = 'Session'";

fn file_name(m: &Migration) -> String {
    if m.description.is_empty() {
        format!("{}.sql", m.version)
    } else {
        format!("{}_{}.sql", m.version, m.description.replace(' ', "_"))
    }
}

/// Applies the pending migrations in `dir`; returns how many.
pub(crate) async fn migrate(db: &Db, dir: &Path) -> Result<usize> {
    let migrations = read_migrations(dir, &["sql"])?;
    let mut conn = db.connection().await?;
    let rows = conn.fetch(LOCK, &[]).await?;
    let code: i32 = rows
        .first()
        .map(|r| column(r, "r"))
        .transpose()?
        .unwrap_or(-999);
    if code < 0 {
        return Err(Error::config(format!(
            "cannot migrate: the migration lock is held by another instance (sp_getapplock returned {code})"
        )));
    }
    let result = apply(&mut conn, &migrations, dir).await;
    conn.batch(UNLOCK).await.ok();
    // Never pooled again: a migration file may set options (`SET …`) or
    // leave other session state, and closing the session also releases the
    // lock if the unlock failed.
    conn.discard();
    result
}

async fn apply(conn: &mut Connection, migrations: &[Migration], dir: &Path) -> Result<usize> {
    conn.batch(TABLE).await?;
    let applied: Vec<(i64, String)> = conn
        .fetch(
            "SELECT version, checksum FROM _phurax_migrations ORDER BY version",
            &[],
        )
        .await?
        .iter()
        .map(|r| Ok((column(r, "version")?, column(r, "checksum")?)))
        .collect::<Result<_>>()?;
    for (version, checksum) in &applied {
        match migrations.iter().find(|m| m.version == *version) {
            None => {
                return Err(Error::config(format!(
                    "migration {version} was applied but its file is missing in {}; \
                     restore it (applied migrations must stay)",
                    dir.display()
                )));
            }
            Some(m) if m.checksum != *checksum => {
                return Err(Error::config(format!(
                    "migration {} in {} was changed after it was applied; \
                     restore it and put the change in a new migration",
                    file_name(m),
                    dir.display()
                )));
            }
            Some(_) => {}
        }
    }
    let mut count = 0;
    for m in migrations
        .iter()
        .filter(|m| !applied.iter().any(|(v, _)| *v == m.version))
    {
        conn.begin().await?;
        let result = async {
            for statement in &m.statements {
                conn.batch(statement).await?;
            }
            let description: String = m.description.chars().take(400).collect();
            conn.run(
                "INSERT INTO _phurax_migrations (version, description, checksum, applied_at)
                 VALUES (@P1, @P2, @P3, SYSUTCDATETIME())",
                &[&m.version, &description, &m.checksum],
            )
            .await
        }
        .await;
        match result {
            Ok(_) => conn.commit().await?,
            Err(e) => {
                if conn.rollback().await.is_err() {
                    conn.discard();
                }
                return Err(Error::config(format!(
                    "migration {} in {} failed: {e}",
                    file_name(m),
                    dir.display()
                )));
            }
        }
        tracing::info!(version = m.version, description = %m.description, "migration applied");
        count += 1;
    }
    Ok(count)
}

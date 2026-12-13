//! SQLite (feature `sqlite` of `phurax`), bundled: no server, no Docker.
//! Placeholders are `?` or `?1`, `?2`, ….
//!
//! Without `db.url`, dev mode uses `target/phurax/dev.sqlite` (kept across
//! restarts) and tests use a new file in the temporary directory per
//! application. Connections use WAL journaling, foreign keys and a busy
//! timeout of 5 seconds. Framework tables store times as Unix milliseconds.
//!
//! SQLite allows one writer at a time: fine for development, tests, edge and
//! single-instance deployments, not for several instances sharing a file.

use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::db::{
    ApiKeyRecord, ApiKeyStore, Backlog, LockStore, OutboxBatch, OutboxEntry, OutboxRecord,
    OutboxRow, OutboxStore, ProcessedStore, SubjectKeyStore, format_utc_millis, outbox_in_order,
    outbox_ordered_count, outbox_ordered_sql,
};
use phurax_core::{BoxFuture, Config, Error, Profile, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteJournalMode};
use sqlx::{Row as _, Sqlite};

use crate::{Dialect, create_tables};

crate::dialect_module!(sqlx::Sqlite, sqlx::SqliteConnection);

pub use crate::__sqlx_entity as __entity;

phurax_core::__timestamp_type!("microsecond");

// Stored as fixed-width UTC text (`2026-12-05T10:11:12.500000Z`), which
// sorts and compares like the time. Integers are read as Unix seconds.
impl sqlx::Type<Sqlite> for Timestamp {
    fn type_info() -> sqlx::sqlite::SqliteTypeInfo {
        <str as sqlx::Type<Sqlite>>::type_info()
    }

    fn compatible(ty: &sqlx::sqlite::SqliteTypeInfo) -> bool {
        use sqlx::TypeInfo as _;
        matches!(
            ty.name(),
            "TEXT" | "DATETIME" | "TIMESTAMP" | "DATE" | "INTEGER" | "NULL"
        )
    }
}

impl<'q> sqlx::Encode<'q, Sqlite> for Timestamp {
    fn encode_by_ref(
        &self,
        buf: &mut <Sqlite as sqlx::Database>::ArgumentBuffer,
    ) -> std::result::Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        let text = phurax_core::db::format_db_timestamp(self.0, 'T', "Z");
        <String as sqlx::Encode<Sqlite>>::encode(text, buf)
    }
}

impl<'r> sqlx::Decode<'r, Sqlite> for Timestamp {
    fn decode(
        value: sqlx::sqlite::SqliteValueRef<'r>,
    ) -> std::result::Result<Self, sqlx::error::BoxDynError> {
        use sqlx::{TypeInfo as _, ValueRef as _};
        if value.type_info().name() == "INTEGER" {
            let secs = <i64 as sqlx::Decode<Sqlite>>::decode(value)?;
            return Ok(Self(phurax_core::db::__jiff::Timestamp::from_second(secs)?));
        }
        let text = <&str as sqlx::Decode<Sqlite>>::decode(value)?;
        Ok(Self(phurax_core::db::parse_db_timestamp(text)?))
    }
}

/// The current time in Unix milliseconds, on the database clock.
const NOW_MS: &str = "CAST((julianday('now') - 2440587.5) * 86400000.0 AS INTEGER)";

impl Dialect for Sqlite {
    const KIND: &'static str = "sqlite";
    const NUMBERED: bool = true;
    const RETURNING: bool = true;
    const SYNTAX: phurax_core::db::SqlSyntax = phurax_core::db::SqlSyntax::SQLITE;

    fn placeholder(n: usize) -> String {
        format!("?{n}")
    }

    fn quote(ident: &str) -> String {
        crate::quote_with(ident, '"')
    }

    /// A column declared `COLLATE NOCASE` or `RTRIM` would fold the tenant.
    fn exact_eq(column: &str, param: usize) -> String {
        format!("{column} = ?{param} COLLATE BINARY")
    }

    fn connect_options(url: &str, password: Option<&str>) -> Result<SqliteConnectOptions> {
        if password.is_some() {
            return Err(Error::config(
                "db.password is set, but SQLite has no passwords: remove it, or use another database",
            ));
        }
        let options = SqliteConnectOptions::from_str(url).map_err(|_| {
            Error::config("db.url is not a valid SQLite URL (sqlite://path/to/file.db)")
        })?;
        Ok(options
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5)))
    }

    fn dev_url(config: &Config) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async move {
            let path = match config.profile() {
                Profile::Dev => {
                    let dir = std::path::Path::new("target").join("phurax");
                    std::fs::create_dir_all(&dir).map_err(|e| {
                        Error::config(format!("cannot create {}: {e}", dir.display()))
                    })?;
                    dir.join("dev.sqlite")
                }
                Profile::Test => {
                    let nanos = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or_default();
                    std::env::temp_dir()
                        .join(format!("phurax-test-{}-{nanos}.sqlite", std::process::id()))
                }
                _ => return Ok(None),
            };
            tracing::info!(path = %path.display(), "SQLite database for this profile");
            Ok(Some(format!("sqlite://{}", path.display())))
        })
    }

    crate::dialect::executor_impls!();
}

/// `?n, ?n+1, …` for `n` values.
fn marks(first: usize, n: usize) -> String {
    (first..first + n)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn millis(secs: f64) -> i64 {
    (secs.max(0.0) * 1000.0) as i64
}

// ------------------------------------------------------------------ outbox

const OUTBOX_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    topic TEXT NOT NULL,
    msg_key BLOB,
    trace TEXT NOT NULL,
    payload BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_error TEXT,
    message_id TEXT NOT NULL
)";

/// Records an outbox message in the caller's transaction.
pub async fn write_outbox(conn: &mut Connection, record: OutboxRecord<'_>) -> Result<()> {
    let sql = format!(
        "INSERT INTO phurax_outbox (topic, msg_key, trace, payload, message_id, created_at, next_attempt_at)
         VALUES (?1, ?2, ?3, ?4, ?5, {NOW_MS}, {NOW_MS} + ?6)"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(record.topic)
        .bind(record.key)
        .bind(record.trace)
        .bind(record.payload)
        .bind(record.message_id)
        .bind(millis(record.delay_secs))
        .execute(conn)
        .await
        .map_err(Error::internal)?;
    Ok(())
}

/// The claimed rows the relay may send (see `outbox_in_order`): ordered
/// rows behind one that waits for its retry are left out.
async fn in_order(
    tx: &mut SqliteConnection,
    rows: Vec<OutboxRow>,
    max_attempts: i32,
) -> Result<Vec<OutboxRow>> {
    let n = outbox_ordered_count(&rows);
    if n == 0 {
        return Ok(rows);
    }
    let sql = format!(
        "SELECT id FROM phurax_outbox WHERE attempts < ?1 AND {} ORDER BY id LIMIT ?2",
        outbox_ordered_sql("topic")
    );
    let head: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(max_attempts)
        .bind(n as i64)
        .fetch_all(tx)
        .await
        .map_err(Error::internal)?;
    Ok(outbox_in_order(rows, &head).0)
}

struct Batch {
    tx: sqlx::Transaction<'static, Sqlite>,
    rows: Vec<OutboxRow>,
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        let sql = format!(
            "UPDATE phurax_outbox SET attempts = attempts + 1,
                next_attempt_at = {NOW_MS} + ?2, last_error = ?3 WHERE id = ?1"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(millis(retry_after_secs))
            .bind(error)
            .execute(&mut *self.tx)
            .await
            .map_err(Error::internal)?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        if !sent.is_empty() {
            let sql = format!(
                "DELETE FROM phurax_outbox WHERE id IN ({})",
                marks(1, sent.len())
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for id in sent {
                q = q.bind(id);
            }
            q.execute(&mut *self.tx).await.map_err(Error::internal)?;
        }
        self.tx.commit().await.map_err(Error::internal)
    }
}

#[async_trait]
impl OutboxStore for Db {
    async fn create_outbox(&self) -> Result<()> {
        create_tables(self.pool(), &[OUTBOX_CREATE]).await
    }

    async fn claim_outbox(&self, limit: i64, max_attempts: i32) -> Result<Box<dyn OutboxBatch>> {
        // The write lock from the start: a second relay waits instead of
        // reading the same rows.
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(Error::internal)?;
        let sql = format!(
            "SELECT id, topic, msg_key, trace, payload, attempts, message_id FROM phurax_outbox
             WHERE next_attempt_at <= {NOW_MS} AND attempts < ?1 ORDER BY id LIMIT ?2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(max_attempts)
            .bind(limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(Error::internal)?;
        let rows = rows
            .iter()
            .map(|r| OutboxRow {
                id: r.get("id"),
                topic: r.get("topic"),
                key: r.get("msg_key"),
                trace: r.get("trace"),
                payload: r.get("payload"),
                attempts: r.get("attempts"),
                message_id: r.get("message_id"),
            })
            .collect();
        let rows = in_order(&mut tx, rows, max_attempts).await?;
        Ok(Box::new(Batch { tx, rows }))
    }

    async fn outbox_backlog(&self, max_attempts: i32) -> Result<Backlog> {
        let sql = format!(
            "SELECT
                COALESCE(SUM(attempts < ?1), 0) AS pending,
                COALESCE(SUM(attempts >= ?1), 0) AS failed,
                COALESCE({NOW_MS} - MIN(CASE WHEN attempts < ?1 THEN created_at END), 0) AS oldest_ms
             FROM phurax_outbox"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(max_attempts)
            .fetch_one(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(Backlog {
            pending: row.get("pending"),
            failed: row.get("failed"),
            oldest_pending_age_secs: row.get::<i64, _>("oldest_ms").max(0) as f64 / 1000.0,
        })
    }

    async fn outbox_entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let rows = sqlx::query(
            "SELECT id, topic, message_id, attempts, length(payload) AS payload_bytes, last_error,
                    created_at, next_attempt_at
             FROM phurax_outbox ORDER BY id LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(rows
            .iter()
            .map(|r| OutboxEntry {
                id: r.get("id"),
                topic: r.get("topic"),
                message_id: r.get("message_id"),
                attempts: r.get("attempts"),
                given_up: false,
                payload_bytes: r.get::<i64, _>("payload_bytes") as i32,
                created_at: format_utc_millis(r.get("created_at")),
                next_attempt_at: format_utc_millis(r.get("next_attempt_at")),
                last_error: r.get("last_error"),
            })
            .collect())
    }
}

// ------------------------------------------------------------- idempotency

const PROCESSED_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_processed_messages (
    consumer TEXT NOT NULL,
    message_id TEXT NOT NULL,
    processed_at INTEGER NOT NULL,
    PRIMARY KEY (consumer, message_id)
)";

const PROCESSED_INDEX: &str = "CREATE INDEX IF NOT EXISTS phurax_processed_messages_at
ON phurax_processed_messages (processed_at)";

/// Records in the caller's transaction that `consumer` handled `message_id`:
/// `true` the first time.
pub async fn claim_message(
    conn: &mut SqliteConnection,
    consumer: &str,
    message_id: &str,
) -> Result<bool> {
    let sql = format!(
        "INSERT OR IGNORE INTO phurax_processed_messages (consumer, message_id, processed_at)
         VALUES (?1, ?2, {NOW_MS})"
    );
    let done = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(consumer)
        .bind(message_id)
        .execute(conn)
        .await
        .map_err(Error::internal)?;
    Ok(done.rows_affected() == 1)
}

#[async_trait]
impl ProcessedStore for Db {
    async fn create_processed(&self) -> Result<()> {
        create_tables(self.pool(), &[PROCESSED_CREATE, PROCESSED_INDEX]).await
    }

    async fn processed_contains(&self, consumer: &str, message_id: &str) -> Result<bool> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM phurax_processed_messages WHERE consumer = ?1 AND message_id = ?2",
        )
        .bind(consumer)
        .bind(message_id)
        .fetch_one(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(n > 0)
    }

    async fn purge_processed(&self, hours: i64, limit: i64) -> Result<u64> {
        let sql = format!(
            "DELETE FROM phurax_processed_messages WHERE rowid IN (
                SELECT rowid FROM phurax_processed_messages
                WHERE processed_at < {NOW_MS} - ?1 * 3600000 LIMIT ?2)"
        );
        let done = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(hours)
            .bind(limit)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected())
    }

    async fn run_once<'a>(
        &'a self,
        consumer: &'a str,
        message_id: &'a str,
        handler: BoxFuture<'a, Result<()>>,
    ) -> Result<bool> {
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(Error::internal)?;
        if !claim_message(&mut tx, consumer, message_id).await? {
            return Ok(false);
        }
        handler.await?;
        tx.commit().await.map_err(Error::internal)?;
        Ok(true)
    }
}

// ------------------------------------------------------------ cluster lock

const LOCKS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_job_locks (
    name TEXT PRIMARY KEY,
    locked_until INTEGER NOT NULL,
    locked_at INTEGER NOT NULL,
    locked_by TEXT NOT NULL
)";

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        create_tables(self.pool(), &[LOCKS_CREATE]).await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        sqlx::query(
            "INSERT OR IGNORE INTO phurax_job_locks (name, locked_until, locked_at, locked_by)
             VALUES (?1, 0, 0, '')",
        )
        .bind(job)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        let sql = format!(
            "UPDATE phurax_job_locks
             SET locked_until = {NOW_MS} + ?2, locked_at = {NOW_MS}, locked_by = ?3
             WHERE name = ?1 AND locked_until <= {NOW_MS}"
        );
        let done = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(job)
            .bind(millis(at_most_secs))
            .bind(owner)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        let sql = format!(
            "UPDATE phurax_job_locks SET locked_until = MAX(locked_at + ?2, {NOW_MS})
             WHERE name = ?1 AND locked_by = ?3"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(job)
            .bind(millis(at_least_secs))
            .bind(owner)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(())
    }
}

// ---------------------------------------------------------------- API keys

const KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    subject TEXT NOT NULL,
    roles TEXT NOT NULL,
    permissions TEXT NOT NULL,
    tenant TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked_at INTEGER,
    last_used_at INTEGER
)";

macro_rules! select_keys {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    expires_at / 1000 AS expires_at, revoked_at IS NOT NULL AS revoked
FROM phurax_api_keys ",
            $tail
        )
    };
}

fn key_row(r: &sqlx::sqlite::SqliteRow) -> Result<ApiKeyRecord> {
    Ok(ApiKeyRecord {
        id: r.get("id"),
        name: r.get("name"),
        secret_hash: r.get("secret_hash"),
        subject: r.get("subject"),
        roles: crate::from_json_list(r.get("roles"))?,
        permissions: crate::from_json_list(r.get("permissions"))?,
        tenant: r.get("tenant"),
        expires_at: r.get("expires_at"),
        revoked: r.get::<i64, _>("revoked") != 0,
    })
}

#[async_trait]
impl ApiKeyStore for Db {
    async fn create_api_keys(&self) -> Result<()> {
        create_tables(self.pool(), &[KEYS_CREATE]).await
    }

    async fn insert_api_key(&self, k: &ApiKeyRecord, expires_in_secs: Option<i64>) -> Result<()> {
        let sql = format!(
            "INSERT INTO phurax_api_keys
                (id, name, secret_hash, subject, roles, permissions, tenant, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, {NOW_MS},
                     CASE WHEN ?8 IS NULL THEN NULL ELSE {NOW_MS} + ?8 * 1000 END)"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&k.id)
            .bind(&k.name)
            .bind(&k.secret_hash)
            .bind(&k.subject)
            .bind(crate::to_json_list(&k.roles)?)
            .bind(crate::to_json_list(&k.permissions)?)
            .bind(&k.tenant)
            .bind(expires_in_secs)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(())
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let sql = format!(
            "UPDATE phurax_api_keys SET revoked_at = {NOW_MS} WHERE id = ?1 AND revoked_at IS NULL"
        );
        let done = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        let rows = sqlx::query(select_keys!("ORDER BY created_at, id"))
            .fetch_all(self.pool())
            .await
            .map_err(Error::internal)?;
        rows.iter().map(key_row).collect()
    }

    async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        let row = sqlx::query(select_keys!("WHERE id = ?1"))
            .bind(id)
            .fetch_optional(self.pool())
            .await
            .map_err(Error::internal)?;
        row.as_ref().map(key_row).transpose()
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        let sql = format!("UPDATE phurax_api_keys SET last_used_at = {NOW_MS} WHERE id = ?1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(())
    }
}

const SUBJECT_KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_subject_keys (subject TEXT PRIMARY KEY, wrapped_key TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch()))";

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        create_tables(self.pool(), &[SUBJECT_KEYS_CREATE]).await
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT wrapped_key FROM phurax_subject_keys WHERE subject = ?1")
            .bind(subject)
            .fetch_optional(self.pool())
            .await
            .map_err(Error::internal)?;
        row.map(|r| r.try_get::<String, _>(0).map_err(Error::internal))
            .transpose()
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let done = sqlx::query(
            "INSERT OR IGNORE INTO phurax_subject_keys (subject, wrapped_key) VALUES (?1, ?2)",
        )
        .bind(subject)
        .bind(wrapped)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM phurax_subject_keys WHERE subject = ?1")
            .bind(subject)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }
}

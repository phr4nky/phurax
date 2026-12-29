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
//! The outbox relay and idempotent consumers therefore take that lock only
//! for short claims: they lease rows (renewed while they run, taken over
//! when a crashed holder's lease ends) and send or run the handler outside
//! any transaction.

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

// ------------------------------------------------------------------ leases

/// How long the outbox relay and `run_once` hold what they claimed without
/// renewing the lease. They renew it every third of this while they run,
/// so a slow send or handler keeps it; after a crash it ends and another
/// relay or delivery takes over (at least once, as before).
const LEASE_MILLIS: i64 = 60_000;

/// How long `run_once` waits for a message another delivery is handling.
const CLAIM_RETRY_LIMIT: Duration = Duration::from_secs(300);

/// A token naming one lease holder: unique within the process, and with
/// the process id and the start time, across processes sharing the file.
fn lease_token() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!(
        "{}-{nanos:x}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// Extends `lease_until` of the rows of `table` whose `column` is `token`
/// every third of `lease_millis`, until aborted. Each renewal is a short
/// write of its own.
fn renew_lease(
    pool: sqlx::SqlitePool,
    table: &'static str,
    column: &'static str,
    token: String,
    lease_millis: i64,
) -> tokio::task::JoinHandle<()> {
    let every = Duration::from_millis((lease_millis / 3).max(1) as u64);
    let sql = format!("UPDATE {table} SET lease_until = {NOW_MS} + ?1 WHERE {column} = ?2");
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        loop {
            tick.tick().await;
            let renewed = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .bind(lease_millis)
                .bind(&token)
                .execute(&pool)
                .await;
            if let Err(e) = renewed {
                tracing::warn!(error = %e, %table, "lease not renewed; another instance may take over when it ends");
            }
        }
    })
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
    message_id TEXT NOT NULL,
    lease TEXT,
    lease_until INTEGER NOT NULL DEFAULT 0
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

/// Outbox rows leased by one relay pass under `token`. The lease is taken
/// in a short transaction of its own: the relay sends without holding
/// SQLite's write lock, so the application keeps writing meanwhile.
struct Batch {
    pool: sqlx::SqlitePool,
    token: String,
    rows: Vec<OutboxRow>,
    done: bool,
    /// Renews the lease until the batch ends.
    renew: Option<tokio::task::JoinHandle<()>>,
}

impl Batch {
    fn stop_renewing(&mut self) {
        if let Some(task) = self.renew.take() {
            task.abort();
        }
    }
}

async fn release_outbox(pool: &sqlx::SqlitePool, token: &str) -> Result<()> {
    sqlx::query("UPDATE phurax_outbox SET lease = NULL, lease_until = 0 WHERE lease = ?1")
        .bind(token)
        .execute(pool)
        .await
        .map_err(Error::internal)?;
    Ok(())
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        let sql = format!(
            "UPDATE phurax_outbox SET attempts = attempts + 1,
                next_attempt_at = {NOW_MS} + ?2, last_error = ?3, lease = NULL, lease_until = 0
             WHERE id = ?1 AND lease = ?4"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(millis(retry_after_secs))
            .bind(error)
            .bind(&self.token)
            .execute(&self.pool)
            .await
            .map_err(Error::internal)?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        self.done = true;
        self.stop_renewing();
        if self.rows.is_empty() {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(Error::internal)?;
        if !sent.is_empty() {
            let sql = format!(
                "DELETE FROM phurax_outbox WHERE lease = ?1 AND id IN ({})",
                marks(2, sent.len())
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&self.token);
            for id in sent {
                q = q.bind(id);
            }
            q.execute(&mut *tx).await.map_err(Error::internal)?;
        }
        sqlx::query("UPDATE phurax_outbox SET lease = NULL, lease_until = 0 WHERE lease = ?1")
            .bind(&self.token)
            .execute(&mut *tx)
            .await
            .map_err(Error::internal)?;
        tx.commit().await.map_err(Error::internal)
    }
}

impl Drop for Batch {
    /// A batch dropped without `finish` gives its rows back at once,
    /// instead of when the lease ends.
    fn drop(&mut self) {
        self.stop_renewing();
        if self.done || self.rows.is_empty() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let pool = self.pool.clone();
            let token = std::mem::take(&mut self.token);
            rt.spawn(async move {
                if let Err(e) = release_outbox(&pool, &token).await {
                    tracing::debug!(error = %e, "outbox lease not released; it expires");
                }
            });
        }
    }
}

/// Columns added after the first release (`ALTER TABLE` on older tables).
const OUTBOX_COLUMNS: &[(&str, &str)] = &[
    ("lease", "ALTER TABLE phurax_outbox ADD COLUMN lease TEXT"),
    (
        "lease_until",
        "ALTER TABLE phurax_outbox ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0",
    ),
];

/// Adds the lease columns to an outbox table created before they existed.
async fn upgrade_outbox(pool: &sqlx::SqlitePool) -> Result<()> {
    let have: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('phurax_outbox')")
            .fetch_all(pool)
            .await
            .map_err(Error::internal)?;
    for &(column, alter) in OUTBOX_COLUMNS {
        if have.iter().any(|c| c == column) {
            continue;
        }
        if let Err(e) = sqlx::query(alter).execute(pool).await {
            // Another instance added it at the same moment.
            if !e.to_string().contains("duplicate column name") {
                return Err(Error::internal(e));
            }
        }
    }
    Ok(())
}

/// Leases up to `limit` due rows for `lease_millis` in a short
/// transaction; the batch renews the lease while it is alive.
async fn claim_outbox(db: &Db, limit: i64, max_attempts: i32, lease_millis: i64) -> Result<Batch> {
    let token = lease_token();
    // The write lock only for the claim: a second relay waits for it, then
    // skips the leased rows (like `SKIP LOCKED`).
    let mut tx = db
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(Error::internal)?;
    let sql = format!(
        "SELECT id, topic, msg_key, trace, payload, attempts, message_id FROM phurax_outbox
         WHERE next_attempt_at <= {NOW_MS} AND attempts < ?1 AND lease_until <= {NOW_MS}
         ORDER BY id LIMIT ?2"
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
    if !rows.is_empty() {
        let sql = format!(
            "UPDATE phurax_outbox SET lease = ?1, lease_until = {NOW_MS} + ?2 WHERE id IN ({})",
            marks(3, rows.len())
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&token)
            .bind(lease_millis);
        for row in &rows {
            q = q.bind(row.id);
        }
        q.execute(&mut *tx).await.map_err(Error::internal)?;
    }
    tx.commit().await.map_err(Error::internal)?;
    let renew = (!rows.is_empty()).then(|| {
        renew_lease(
            db.pool().clone(),
            "phurax_outbox",
            "lease",
            token.clone(),
            lease_millis,
        )
    });
    Ok(Batch {
        pool: db.pool().clone(),
        token,
        rows,
        done: false,
        renew,
    })
}

#[async_trait]
impl OutboxStore for Db {
    async fn create_outbox(&self) -> Result<()> {
        create_tables(self.pool(), &[OUTBOX_CREATE]).await?;
        upgrade_outbox(self.pool()).await
    }

    async fn claim_outbox(&self, limit: i64, max_attempts: i32) -> Result<Box<dyn OutboxBatch>> {
        Ok(Box::new(
            claim_outbox(self, limit, max_attempts, LEASE_MILLIS).await?,
        ))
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
        create_tables(
            self.pool(),
            &[PROCESSED_CREATE, PROCESSED_INDEX, PROCESSED_LEASES_CREATE],
        )
        .await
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
        run_once(self, consumer, message_id, handler, LEASE_MILLIS).await
    }
}

/// Deliveries of a message being handled: `(consumer, message_id)` leased
/// to `token` until `lease_until`. Not part of `phurax_processed_messages`,
/// so a lease never counts as handled.
const PROCESSED_LEASES_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_processed_leases (
    consumer TEXT NOT NULL,
    message_id TEXT NOT NULL,
    token TEXT NOT NULL,
    lease_until INTEGER NOT NULL,
    PRIMARY KEY (consumer, message_id)
)";

enum Lease {
    /// The message was handled before.
    Done,
    /// This call holds the message.
    Held,
    /// Another delivery is handling it.
    Busy,
}

/// In a short transaction: `Done` if `(consumer, message_id)` was handled,
/// else leases it to `token` unless another live lease holds it.
async fn lease_message(
    db: &Db,
    consumer: &str,
    message_id: &str,
    token: &str,
    lease_millis: i64,
) -> Result<Lease> {
    let mut tx = db
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(Error::internal)?;
    let done: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM phurax_processed_messages WHERE consumer = ?1 AND message_id = ?2",
    )
    .bind(consumer)
    .bind(message_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(Error::internal)?;
    if done > 0 {
        return Ok(Lease::Done);
    }
    let sql = format!(
        "INSERT INTO phurax_processed_leases (consumer, message_id, token, lease_until)
         VALUES (?1, ?2, ?3, {NOW_MS} + ?4)
         ON CONFLICT (consumer, message_id) DO UPDATE
            SET token = excluded.token, lease_until = excluded.lease_until
            WHERE lease_until <= {NOW_MS}"
    );
    let leased = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(consumer)
        .bind(message_id)
        .bind(token)
        .bind(lease_millis)
        .execute(&mut *tx)
        .await
        .map_err(Error::internal)?;
    tx.commit().await.map_err(Error::internal)?;
    Ok(if leased.rows_affected() == 1 {
        Lease::Held
    } else {
        Lease::Busy
    })
}

/// A held message lease: renewed while the handler runs, given back when
/// dropped before it was recorded as handled.
struct HeldMessage {
    pool: sqlx::SqlitePool,
    token: String,
    renew: tokio::task::JoinHandle<()>,
    done: bool,
}

impl Drop for HeldMessage {
    fn drop(&mut self) {
        self.renew.abort();
        if self.done {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let pool = self.pool.clone();
            let token = std::mem::take(&mut self.token);
            rt.spawn(async move {
                let released = sqlx::query("DELETE FROM phurax_processed_leases WHERE token = ?1")
                    .bind(&token)
                    .execute(&pool)
                    .await;
                if let Err(e) = released {
                    tracing::debug!(error = %e, "message lease not released; it expires");
                }
            });
        }
    }
}

/// `run_once` without holding SQLite's write lock while the handler runs
/// (its own writes go through other connections and would wait for it):
/// the message is leased in a short transaction, handled, then recorded
/// and the lease removed in another. A second delivery waits while the
/// lease lives, then is skipped (handled) or takes over (failed, crashed).
async fn run_once(
    db: &Db,
    consumer: &str,
    message_id: &str,
    handler: BoxFuture<'_, Result<()>>,
    lease_millis: i64,
) -> Result<bool> {
    let token = lease_token();
    let started = std::time::Instant::now();
    let mut backoff = Duration::from_millis(10);
    loop {
        match lease_message(db, consumer, message_id, &token, lease_millis).await? {
            Lease::Done => return Ok(false),
            Lease::Held => break,
            Lease::Busy if started.elapsed() < CLAIM_RETRY_LIMIT => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_millis(500));
            }
            Lease::Busy => {
                return Err(Error::unavailable(
                    "the message is being handled by another instance; try again later",
                ));
            }
        }
    }
    let mut held = HeldMessage {
        pool: db.pool().clone(),
        token: token.clone(),
        renew: renew_lease(
            db.pool().clone(),
            "phurax_processed_leases",
            "token",
            token.clone(),
            lease_millis,
        ),
        done: false,
    };
    // On failure the lease is given back (in `drop`): nothing is recorded.
    handler.await?;
    held.renew.abort();
    let mut tx = db
        .pool()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(Error::internal)?;
    claim_message(&mut tx, consumer, message_id).await?;
    sqlx::query("DELETE FROM phurax_processed_leases WHERE token = ?1")
        .bind(&token)
        .execute(&mut *tx)
        .await
        .map_err(Error::internal)?;
    tx.commit().await.map_err(Error::internal)?;
    held.done = true;
    Ok(true)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A file database (WAL, like `db.url`) with a short busy timeout, so a
    /// writer waiting on a held write lock fails fast.
    async fn file_db(dir: &tempfile::TempDir) -> Db {
        let url = format!("sqlite://{}", dir.path().join("t.sqlite").display());
        let options = <Sqlite as Dialect>::connect_options(&url, None)
            .unwrap()
            .busy_timeout(Duration::from_millis(300));
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE app (n INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        Db::new(pool)
    }

    async fn app_write(db: &Db) -> Result<()> {
        sqlx::query("INSERT INTO app (n) VALUES (1)")
            .execute(db.pool())
            .await
            .map(|_| ())
            .map_err(Error::internal)
    }

    async fn outbox_row(db: &Db, topic: &str, id: &str) {
        let mut tx = db.begin().await.unwrap();
        write_outbox(
            &mut tx,
            OutboxRecord {
                topic,
                key: None,
                trace: "[]",
                payload: b"{}",
                message_id: id,
                delay_secs: 0.0,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    /// F-012: while the relay sends, the application writes (the claim
    /// transaction used to stay open until `finish`).
    #[tokio::test]
    async fn outbox_send_does_not_hold_the_write_lock() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        db.create_outbox().await.unwrap();
        outbox_row(&db, "orders.placed", "a").await;

        let batch = OutboxStore::claim_outbox(&db, 10, 5).await.unwrap();
        assert_eq!(batch.rows().len(), 1);
        // "Sending": another connection writes meanwhile.
        app_write(&db)
            .await
            .expect("the claim holds the write lock");
        // A second relay skips the leased row instead of waiting.
        let other = OutboxStore::claim_outbox(&db, 10, 5).await.unwrap();
        assert!(other.rows().is_empty(), "{:?}", other.rows());
        other.finish(&[]).await.unwrap();

        let id = batch.rows()[0].id;
        batch.finish(&[id]).await.unwrap();
        assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 0);
    }

    /// A relay that dies mid-pass leaves its lease; when it ends, the rows
    /// are sent again (at least once).
    #[tokio::test]
    async fn expired_outbox_lease_is_claimed_again() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        db.create_outbox().await.unwrap();
        outbox_row(&db, "orders.placed", "a").await;

        let mut crashed = claim_outbox(&db, 10, 5, 300).await.unwrap();
        assert_eq!(crashed.rows.len(), 1);
        crashed.stop_renewing();
        crashed.done = true; // no release on drop: as if the process died
        drop(crashed);
        let batch = OutboxStore::claim_outbox(&db, 10, 5).await.unwrap();
        assert!(batch.rows().is_empty(), "the lease still holds");
        batch.finish(&[]).await.unwrap();

        tokio::time::sleep(Duration::from_millis(500)).await;
        let batch = OutboxStore::claim_outbox(&db, 10, 5).await.unwrap();
        assert_eq!(batch.rows().len(), 1);
        let id = batch.rows()[0].id;
        batch.finish(&[id]).await.unwrap();

        // A dropped batch gives its rows back at once.
        outbox_row(&db, "orders.placed", "b").await;
        drop(OutboxStore::claim_outbox(&db, 10, 5).await.unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let batch = OutboxStore::claim_outbox(&db, 10, 5).await.unwrap();
        assert_eq!(batch.rows().len(), 1);
    }

    /// An outbox table from before the lease columns is upgraded.
    #[tokio::test]
    async fn old_outbox_table_gets_the_lease_columns() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        let old = OUTBOX_CREATE.replace(
            ",\n    lease TEXT,\n    lease_until INTEGER NOT NULL DEFAULT 0\n",
            "\n",
        );
        assert!(!old.contains("lease"), "{old}");
        sqlx::query(sqlx::AssertSqlSafe(old))
            .execute(db.pool())
            .await
            .unwrap();
        outbox_row(&db, "orders.placed", "a").await;
        db.create_outbox().await.unwrap();
        db.create_outbox().await.unwrap();
        let batch = OutboxStore::claim_outbox(&db, 10, 5).await.unwrap();
        assert_eq!(batch.rows().len(), 1);
        let id = batch.rows()[0].id;
        batch.finish(&[id]).await.unwrap();
        assert_eq!(db.outbox_backlog(5).await.unwrap().pending, 0);
    }

    /// F-012: an idempotent handler's own writes (other connections) go
    /// through while it runs.
    #[tokio::test]
    async fn idempotent_handler_can_write() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        db.create_processed().await.unwrap();
        let handler = Box::pin(app_write(&db));
        assert!(db.run_once("c", "m1", handler).await.unwrap());
        assert!(db.processed_contains("c", "m1").await.unwrap());
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(n, 1);
        // Handled: skipped.
        assert!(
            !db.run_once("c", "m1", Box::pin(app_write(&db)))
                .await
                .unwrap()
        );
    }

    /// Two deliveries at the same moment run the handler once; a failed
    /// one records nothing and the message is handled again.
    #[tokio::test]
    async fn concurrent_deliveries_run_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        db.create_processed().await.unwrap();
        let ran = AtomicUsize::new(0);
        let handler = || {
            Box::pin(async {
                ran.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(300)).await;
                app_write(&db).await
            }) as BoxFuture<'_, Result<()>>
        };
        let (a, b) = tokio::join!(
            db.run_once("c", "m", handler()),
            db.run_once("c", "m", handler())
        );
        let mut results = [a.unwrap(), b.unwrap()];
        results.sort();
        assert_eq!(results, [false, true]);
        assert_eq!(ran.load(Ordering::SeqCst), 1);

        let failed = db
            .run_once(
                "c",
                "f",
                Box::pin(async { Err(Error::unavailable("boom")) }),
            )
            .await;
        assert!(failed.is_err());
        assert!(!db.processed_contains("c", "f").await.unwrap());
        assert!(db.run_once("c", "f", handler()).await.unwrap());
        assert_eq!(ran.load(Ordering::SeqCst), 2);
    }

    /// A delivery whose holder died takes over when the lease ends.
    #[tokio::test]
    async fn expired_message_lease_is_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let db = file_db(&dir).await;
        db.create_processed().await.unwrap();
        assert!(matches!(
            lease_message(&db, "c", "m", "dead", 300).await.unwrap(),
            Lease::Held
        ));
        let started = std::time::Instant::now();
        assert!(
            db.run_once("c", "m", Box::pin(async { Ok(()) }))
                .await
                .unwrap()
        );
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(db.processed_contains("c", "m").await.unwrap());
    }
}

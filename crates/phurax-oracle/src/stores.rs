//! The framework's tables on Oracle: outbox, handled messages, job locks and
//! API keys, subject keys. Times are `TIMESTAMP`s in UTC from the database clock
//! (`SYS_EXTRACT_UTC(SYSTIMESTAMP)`), so instances with different clocks
//! and time zones agree.

use std::sync::Arc;

use async_trait::async_trait;
use oracle::sql_type::{IntervalDS, OracleType, ToSql};
use phurax_core::db::{
    ApiKeyRecord, ApiKeyStore, Backlog, LockStore, OutboxBatch, OutboxEntry, OutboxRecord,
    OutboxRow, OutboxStore, ProcessedStore, SubjectKeyStore, outbox_in_order, outbox_ordered_count,
    outbox_ordered_sql,
};
use phurax_core::{BoxFuture, Error, Result};

use crate::{Connection, Db, blocking, db_error, is_code};

/// `ORA-00955`: name is already used by an existing object.
const NAME_IN_USE: i32 = 955;
/// `ORA-01408`: such column list already indexed.
const ALREADY_INDEXED: i32 = 1408;
/// `ORA-00001`: unique constraint violated.
const DUPLICATE: i32 = 1;

/// The database clock in UTC, as every statement here writes it.
#[cfg(test)]
const NOW: &str = "SYS_EXTRACT_UTC(SYSTIMESTAMP)";

/// Runs `CREATE TABLE`/`CREATE INDEX` statements, ignoring "already exists"
/// (Oracle before 23ai has no `IF NOT EXISTS`). Concurrent creators are safe:
/// the loser gets `ORA-00955`.
pub(crate) fn create_objects(conn: &oracle::Connection, statements: &[&str]) -> Result<()> {
    for s in statements {
        match conn.execute(s, &[]) {
            Ok(_) => {}
            Err(e) if is_code(&e, NAME_IN_USE) || is_code(&e, ALREADY_INDEXED) => {}
            Err(e) => return Err(db_error(e)),
        }
    }
    Ok(())
}

async fn create(db: &Db, statements: &'static [&'static str]) -> Result<()> {
    db.run(move |c| create_objects(c, statements)).await
}

fn rows_affected(stmt: &oracle::Statement) -> Result<u64> {
    stmt.row_count().map_err(db_error)
}

fn seconds(interval: &IntervalDS) -> f64 {
    f64::from(interval.days()) * 86_400.0
        + f64::from(interval.hours()) * 3_600.0
        + f64::from(interval.minutes()) * 60.0
        + f64::from(interval.seconds())
        + f64::from(interval.nanoseconds()) / 1e9
}

fn non_negative(secs: f64) -> f64 {
    if secs.is_finite() { secs.max(0.0) } else { 0.0 }
}

// ------------------------------------------------------------------ outbox

const OUTBOX_CREATE: &[&str] = &["CREATE TABLE phurax_outbox (
    id NUMBER(19) GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    topic VARCHAR2(400 CHAR) NOT NULL,
    msg_key BLOB,
    trace CLOB,
    payload BLOB,
    created_at TIMESTAMP NOT NULL,
    attempts NUMBER(10) DEFAULT 0 NOT NULL,
    next_attempt_at TIMESTAMP NOT NULL,
    last_error VARCHAR2(1000 CHAR),
    message_id VARCHAR2(200 CHAR) NOT NULL
)"];

const OUTBOX_INSERT: &str = "INSERT INTO phurax_outbox
    (topic, msg_key, trace, payload, message_id, created_at, next_attempt_at)
VALUES (:1, :2, :3, :4, :5, SYS_EXTRACT_UTC(SYSTIMESTAMP),
    SYS_EXTRACT_UTC(SYSTIMESTAMP) + NUMTODSINTERVAL(:6, 'SECOND'))";

// `FOR UPDATE SKIP LOCKED` cannot be combined with `FETCH FIRST` or
// `ROWNUM`: the cursor is read up to `limit` rows instead. Rows are locked
// as they are fetched, so rows beyond the limit stay free.
const OUTBOX_CLAIM: &str = "SELECT id, topic, msg_key, trace, payload, attempts, message_id
FROM phurax_outbox
WHERE next_attempt_at <= SYS_EXTRACT_UTC(SYSTIMESTAMP) AND attempts < :1
ORDER BY id
FOR UPDATE SKIP LOCKED";

const OUTBOX_FAILED: &str = "UPDATE phurax_outbox
SET attempts = attempts + 1,
    next_attempt_at = SYS_EXTRACT_UTC(SYSTIMESTAMP) + NUMTODSINTERVAL(:1, 'SECOND'),
    last_error = :2
WHERE id = :3";

const OUTBOX_BACKLOG: &str = "SELECT
    COUNT(CASE WHEN attempts < :1 THEN 1 END),
    COUNT(CASE WHEN attempts >= :2 THEN 1 END),
    SYS_EXTRACT_UTC(SYSTIMESTAMP) - MIN(CASE WHEN attempts < :3 THEN created_at END)
FROM phurax_outbox";

const OUTBOX_ENTRIES: &str = "SELECT id, topic, message_id, attempts,
    DBMS_LOB.GETLENGTH(payload), last_error,
    TO_CHAR(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
    TO_CHAR(next_attempt_at, 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
FROM phurax_outbox ORDER BY id FETCH FIRST :1 ROWS ONLY";

/// The longest `last_error` kept (characters).
const MAX_ERROR_CHARS: usize = 1000;
/// Oracle allows at most 1000 expressions in an `IN` list.
const DELETE_CHUNK: usize = 500;

/// Records an outbox message in the caller's transaction.
pub async fn write_outbox(conn: &mut Connection, record: OutboxRecord<'_>) -> Result<()> {
    let topic = record.topic.to_string();
    let key = record.key.map(<[u8]>::to_vec);
    let trace = record.trace.to_string();
    let payload = record.payload.to_vec();
    let message_id = record.message_id.to_string();
    let delay = record.delay_secs;
    conn.run(move |c| {
        let params: [&dyn ToSql; 6] = [
            &topic,
            &(&key, &OracleType::BLOB),
            &(&trace, &OracleType::CLOB),
            &(&payload, &OracleType::BLOB),
            &message_id,
            &delay,
        ];
        c.execute(OUTBOX_INSERT, &params).map_err(db_error)?;
        Ok(())
    })
    .await
}

fn delete_sent(conn: &oracle::Connection, sent: &[i64]) -> Result<()> {
    for chunk in sent.chunks(DELETE_CHUNK) {
        let sql = format!(
            "DELETE FROM phurax_outbox WHERE id IN ({})",
            crate::sql::placeholders(1, chunk.len())
        );
        let params: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
        conn.execute(&sql, &params).map_err(db_error)?;
    }
    Ok(())
}

/// Claimed rows and the transaction that holds their locks.
struct Batch {
    conn: Option<Arc<oracle::Connection>>,
    rows: Vec<OutboxRow>,
}

impl Batch {
    fn conn(&self) -> Result<Arc<oracle::Connection>> {
        self.conn
            .clone()
            .ok_or_else(|| Error::internal(anyhow::anyhow!("the outbox batch has ended")))
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            crate::rollback_detached(conn, false);
        }
    }
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        let conn = self.conn()?;
        let error: String = error.chars().take(MAX_ERROR_CHARS).collect();
        let secs = non_negative(retry_after_secs);
        blocking(move || {
            conn.execute(OUTBOX_FAILED, &[&secs, &error, &id])
                .map_err(db_error)?;
            Ok(())
        })
        .await
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        let conn = self
            .conn
            .take()
            .ok_or_else(|| Error::internal(anyhow::anyhow!("the outbox batch has ended")))?;
        let sent = sent.to_vec();
        blocking(move || {
            let done = delete_sent(&conn, &sent).and_then(|()| conn.commit().map_err(db_error));
            if done.is_err() {
                let _ = conn.rollback();
            }
            done
        })
        .await
    }
}

#[async_trait]
impl OutboxStore for Db {
    async fn create_outbox(&self) -> Result<()> {
        create(self, OUTBOX_CREATE).await
    }

    async fn claim_outbox(&self, limit: i64, max_attempts: i32) -> Result<Box<dyn OutboxBatch>> {
        let limit = limit.clamp(1, 10_000) as usize;
        let pool = self.pool();
        let (conn, rows) = blocking(move || {
            let conn = crate::acquire(&pool, false)?;
            let rows = claim(&conn, limit, max_attempts);
            match rows {
                Ok(rows) => Ok((conn, rows)),
                Err(e) => {
                    let _ = conn.rollback();
                    Err(e)
                }
            }
        })
        .await?;
        Ok(Box::new(Batch {
            conn: Some(Arc::new(conn)),
            rows,
        }))
    }

    async fn outbox_backlog(&self, max_attempts: i32) -> Result<Backlog> {
        self.run(move |c| {
            let row = c
                .query_row(
                    OUTBOX_BACKLOG,
                    &[&max_attempts, &max_attempts, &max_attempts],
                )
                .map_err(db_error)?;
            let age: Option<IntervalDS> = row.get(2).map_err(db_error)?;
            Ok(Backlog {
                pending: row.get(0).map_err(db_error)?,
                failed: row.get(1).map_err(db_error)?,
                oldest_pending_age_secs: age.as_ref().map(seconds).map_or(0.0, non_negative),
            })
        })
        .await
    }

    async fn outbox_entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let limit = limit.max(0);
        self.run(move |c| {
            let rows = c.query(OUTBOX_ENTRIES, &[&limit]).map_err(db_error)?;
            let mut out = Vec::new();
            for row in rows {
                let r = row.map_err(db_error)?;
                out.push(OutboxEntry {
                    id: r.get(0).map_err(db_error)?,
                    topic: r.get(1).map_err(db_error)?,
                    message_id: r.get(2).map_err(db_error)?,
                    attempts: r.get(3).map_err(db_error)?,
                    given_up: false,
                    payload_bytes: r
                        .get::<usize, Option<i64>>(4)
                        .map_err(db_error)?
                        .unwrap_or(0) as i32,
                    last_error: r.get(5).map_err(db_error)?,
                    created_at: r.get(6).map_err(db_error)?,
                    next_attempt_at: r.get(7).map_err(db_error)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

/// Fetches and locks up to `limit` due rows in the connection's transaction.
fn claim(conn: &oracle::Connection, limit: usize, max_attempts: i32) -> Result<Vec<OutboxRow>> {
    let batch = u32::try_from(limit).unwrap_or(u32::MAX);
    let mut stmt = conn
        .statement(OUTBOX_CLAIM)
        .prefetch_rows(batch)
        .fetch_array_size(batch)
        .build()
        .map_err(db_error)?;
    let mut out = Vec::new();
    for row in stmt.query(&[&max_attempts]).map_err(db_error)?.take(limit) {
        let r = row.map_err(db_error)?;
        out.push(OutboxRow {
            id: r.get(0).map_err(db_error)?,
            topic: r.get(1).map_err(db_error)?,
            key: r.get(2).map_err(db_error)?,
            trace: r
                .get::<usize, Option<String>>(3)
                .map_err(db_error)?
                .unwrap_or_else(|| "[]".into()),
            payload: r
                .get::<usize, Option<Vec<u8>>>(4)
                .map_err(db_error)?
                .unwrap_or_default(),
            attempts: r.get(5).map_err(db_error)?,
            message_id: r.get(6).map_err(db_error)?,
        });
    }
    drop(stmt);
    in_order(conn, out, max_attempts)
}

/// The claimed rows the relay may send (see `outbox_in_order`). The plain
/// read also sees the rows other relays hold. Rows left out stay locked
/// until the batch ends.
fn in_order(
    conn: &oracle::Connection,
    rows: Vec<OutboxRow>,
    max_attempts: i32,
) -> Result<Vec<OutboxRow>> {
    let n = outbox_ordered_count(&rows) as i64;
    if n == 0 {
        return Ok(rows);
    }
    let sql = format!(
        "SELECT id FROM phurax_outbox WHERE attempts < :1 AND {} ORDER BY id \
         FETCH FIRST :2 ROWS ONLY",
        outbox_ordered_sql("topic")
    );
    let mut head = Vec::new();
    for id in conn
        .query_as::<i64>(&sql, &[&max_attempts, &n])
        .map_err(db_error)?
    {
        head.push(id.map_err(db_error)?);
    }
    Ok(outbox_in_order(rows, &head).0)
}

// ------------------------------------------------------------- idempotency

const PROCESSED_CREATE: &[&str] = &[
    "CREATE TABLE phurax_processed_messages (
    consumer VARCHAR2(200 CHAR) NOT NULL,
    message_id VARCHAR2(200 CHAR) NOT NULL,
    processed_at TIMESTAMP NOT NULL,
    CONSTRAINT phurax_processed_messages_pk PRIMARY KEY (consumer, message_id)
)",
    "CREATE INDEX phurax_processed_messages_at ON phurax_processed_messages (processed_at)",
];

const PROCESSED_INSERT: &str = "INSERT INTO phurax_processed_messages
    (consumer, message_id, processed_at) VALUES (:1, :2, SYS_EXTRACT_UTC(SYSTIMESTAMP))";

fn claim_on(conn: &oracle::Connection, consumer: &str, message_id: &str) -> Result<bool> {
    // A failed statement does not end an Oracle transaction; a concurrent
    // insert of the same key waits until the other transaction ends.
    match conn.execute(PROCESSED_INSERT, &[&consumer, &message_id]) {
        Ok(_) => Ok(true),
        Err(e) if is_code(&e, DUPLICATE) => Ok(false),
        Err(e) => Err(db_error(e)),
    }
}

/// Records in the caller's transaction that `consumer` handled `message_id`:
/// `true` the first time. A concurrent claim of the same message waits on
/// the key until the other transaction ends.
pub async fn claim_message(
    conn: &mut Connection,
    consumer: &str,
    message_id: &str,
) -> Result<bool> {
    let consumer = consumer.to_string();
    let message_id = message_id.to_string();
    conn.run(move |c| claim_on(c, &consumer, &message_id)).await
}

/// `NLSSORT(<column>) = NLSSORT(<param>)` with `NLS_SORT=BINARY`: compares
/// the bytes whatever the session's NLS settings. `=` alone ignores case or
/// accents with `NLS_COMP=LINGUISTIC` and a `_CI`/`_AI` `NLS_SORT`, so an
/// erasure of `ALICE` would delete the key of `alice`. Placed next to a plain
/// `<column> = <param>`, which keeps the index usable.
macro_rules! binary_eq {
    ($column:literal, $param:literal) => {
        concat!(
            "NLSSORT(",
            $column,
            ", 'NLS_SORT=BINARY') = NLSSORT(",
            $param,
            ", 'NLS_SORT=BINARY')"
        )
    };
}

#[async_trait]
impl ProcessedStore for Db {
    async fn create_processed(&self) -> Result<()> {
        create(self, PROCESSED_CREATE).await
    }

    async fn processed_contains(&self, consumer: &str, message_id: &str) -> Result<bool> {
        let consumer = consumer.to_string();
        let message_id = message_id.to_string();
        self.run(move |c| {
            let n: i64 = c
                .query_row_as(
                    concat!(
                        "SELECT COUNT(*) FROM phurax_processed_messages WHERE consumer = :1 \
                         AND message_id = :2 AND ",
                        binary_eq!("consumer", ":3"),
                        " AND ",
                        binary_eq!("message_id", ":4")
                    ),
                    &[&consumer, &message_id, &consumer, &message_id],
                )
                .map_err(db_error)?;
            Ok(n > 0)
        })
        .await
    }

    async fn purge_processed(&self, hours: i64, limit: i64) -> Result<u64> {
        let limit = limit.max(0);
        self.run(move |c| {
            let stmt = c
                .execute(
                    "DELETE FROM phurax_processed_messages
                     WHERE processed_at < SYS_EXTRACT_UTC(SYSTIMESTAMP) - NUMTODSINTERVAL(:1, 'HOUR')
                       AND ROWNUM <= :2",
                    &[&hours, &limit],
                )
                .map_err(db_error)?;
            rows_affected(&stmt)
        })
        .await
    }

    async fn run_once<'a>(
        &'a self,
        consumer: &'a str,
        message_id: &'a str,
        handler: BoxFuture<'a, Result<()>>,
    ) -> Result<bool> {
        let mut tx = self.begin().await?;
        if !claim_message(&mut tx, consumer, message_id).await? {
            tx.rollback().await?;
            return Ok(false);
        }
        // An error drops `tx`, which rolls back.
        handler.await?;
        tx.commit().await?;
        Ok(true)
    }
}

// ------------------------------------------------------------ cluster lock

const LOCKS_CREATE: &[&str] = &["CREATE TABLE phurax_job_locks (
    name VARCHAR2(255 CHAR) NOT NULL PRIMARY KEY,
    locked_until TIMESTAMP NOT NULL,
    locked_at TIMESTAMP NOT NULL,
    locked_by VARCHAR2(255 CHAR)
)"];

const LOCK_INSERT: &str = "MERGE INTO phurax_job_locks l
USING (SELECT :1 AS name FROM DUAL) s ON (l.name = s.name)
WHEN NOT MATCHED THEN INSERT (name, locked_until, locked_at, locked_by)
VALUES (s.name, TIMESTAMP '1970-01-02 00:00:00', TIMESTAMP '1970-01-02 00:00:00', NULL)";

const LOCK_TAKE: &str = "UPDATE phurax_job_locks
SET locked_until = SYS_EXTRACT_UTC(SYSTIMESTAMP) + NUMTODSINTERVAL(:1, 'SECOND'),
    locked_at = SYS_EXTRACT_UTC(SYSTIMESTAMP),
    locked_by = :2
WHERE name = :3 AND locked_until <= SYS_EXTRACT_UTC(SYSTIMESTAMP)";

const LOCK_RELEASE: &str = "UPDATE phurax_job_locks
SET locked_until = GREATEST(locked_at + NUMTODSINTERVAL(:1, 'SECOND'), SYS_EXTRACT_UTC(SYSTIMESTAMP))
WHERE name = :2 AND locked_by = :3";

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        create(self, LOCKS_CREATE).await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        let job = job.to_string();
        let owner = owner.to_string();
        let secs = non_negative(at_most_secs);
        self.run(move |c| {
            // The row exists (free) after the merge; two instances merging at
            // once may collide on the key, which is fine. The conditional
            // update is atomic, so exactly one instance takes a free lock.
            match c.execute(LOCK_INSERT, &[&job]) {
                Ok(_) => {}
                Err(e) if is_code(&e, DUPLICATE) => {}
                Err(e) => return Err(db_error(e)),
            }
            let stmt = c
                .execute(LOCK_TAKE, &[&secs, &owner, &job])
                .map_err(db_error)?;
            Ok(rows_affected(&stmt)? == 1)
        })
        .await
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        let job = job.to_string();
        let owner = owner.to_string();
        let secs = non_negative(at_least_secs);
        self.run(move |c| {
            c.execute(LOCK_RELEASE, &[&secs, &job, &owner])
                .map_err(db_error)?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------- API keys

const KEYS_CREATE: &[&str] = &["CREATE TABLE phurax_api_keys (
    id VARCHAR2(64 CHAR) NOT NULL PRIMARY KEY,
    name VARCHAR2(200 CHAR) NOT NULL,
    secret_hash VARCHAR2(200 CHAR) NOT NULL,
    subject VARCHAR2(1000 CHAR) NOT NULL,
    roles CLOB,
    permissions CLOB,
    tenant VARCHAR2(1000 CHAR),
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP,
    revoked_at TIMESTAMP,
    last_used_at TIMESTAMP
)"];

const KEYS_INSERT: &str = "INSERT INTO phurax_api_keys
    (id, name, secret_hash, subject, roles, permissions, tenant, created_at, expires_at)
VALUES (:1, :2, :3, :4, :5, :6, :7, SYS_EXTRACT_UTC(SYSTIMESTAMP),
    CASE WHEN :8 IS NULL THEN NULL
         ELSE SYS_EXTRACT_UTC(SYSTIMESTAMP) + NUMTODSINTERVAL(:9, 'SECOND') END)";

macro_rules! select_keys {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    ROUND((CAST(expires_at AS DATE) - DATE '1970-01-01') * 86400),
    CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END
FROM phurax_api_keys ",
            $tail
        )
    };
}

fn json_list(list: &[String]) -> Result<String> {
    serde_json::to_string(list).map_err(Error::internal)
}

fn from_json_list(text: Option<String>) -> Result<Vec<String>> {
    match text {
        None => Ok(Vec::new()),
        Some(t) => serde_json::from_str(&t).map_err(Error::internal),
    }
}

fn key_row(r: &oracle::Row) -> Result<ApiKeyRecord> {
    Ok(ApiKeyRecord {
        id: r.get(0).map_err(db_error)?,
        name: r.get(1).map_err(db_error)?,
        secret_hash: r.get(2).map_err(db_error)?,
        subject: r.get(3).map_err(db_error)?,
        roles: from_json_list(r.get(4).map_err(db_error)?)?,
        permissions: from_json_list(r.get(5).map_err(db_error)?)?,
        tenant: r.get(6).map_err(db_error)?,
        expires_at: r.get(7).map_err(db_error)?,
        revoked: r.get::<usize, i64>(8).map_err(db_error)? != 0,
    })
}

fn keys(conn: &oracle::Connection, sql: &str, params: &[&dyn ToSql]) -> Result<Vec<ApiKeyRecord>> {
    let rows = conn.query(sql, params).map_err(db_error)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(key_row(&row.map_err(db_error)?)?);
    }
    Ok(out)
}

#[async_trait]
impl ApiKeyStore for Db {
    async fn create_api_keys(&self) -> Result<()> {
        create(self, KEYS_CREATE).await
    }

    async fn insert_api_key(&self, k: &ApiKeyRecord, expires_in_secs: Option<i64>) -> Result<()> {
        let k = k.clone();
        let roles = json_list(&k.roles)?;
        let permissions = json_list(&k.permissions)?;
        self.run(move |c| {
            let params: [&dyn ToSql; 9] = [
                &k.id,
                &k.name,
                &k.secret_hash,
                &k.subject,
                &(&roles, &OracleType::CLOB),
                &(&permissions, &OracleType::CLOB),
                &k.tenant,
                &expires_in_secs,
                &expires_in_secs,
            ];
            c.execute(KEYS_INSERT, &params).map_err(db_error)?;
            Ok(())
        })
        .await
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let id = id.to_string();
        self.run(move |c| {
            let stmt = c
                .execute(
                    "UPDATE phurax_api_keys SET revoked_at = SYS_EXTRACT_UTC(SYSTIMESTAMP)
                     WHERE id = :1 AND revoked_at IS NULL",
                    &[&id],
                )
                .map_err(db_error)?;
            Ok(rows_affected(&stmt)? == 1)
        })
        .await
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        self.run(|c| keys(c, select_keys!("ORDER BY created_at, id"), &[]))
            .await
    }

    async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        let id = id.to_string();
        self.run(move |c| {
            Ok(keys(c, select_keys!("WHERE id = :1"), &[&id])?
                .into_iter()
                .next())
        })
        .await
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        let id = id.to_string();
        self.run(move |c| {
            c.execute(
                "UPDATE phurax_api_keys SET last_used_at = SYS_EXTRACT_UTC(SYSTIMESTAMP) WHERE id = :1",
                &[&id],
            )
            .map_err(db_error)?;
            Ok(())
        })
        .await
    }
}

const SUBJECT_KEYS_CREATE: &[&str] = &["CREATE TABLE phurax_subject_keys (
    subject VARCHAR2(255 CHAR) NOT NULL PRIMARY KEY,
    wrapped_key VARCHAR2(4000 CHAR) NOT NULL,
    created_at TIMESTAMP DEFAULT SYS_EXTRACT_UTC(SYSTIMESTAMP) NOT NULL
)"];

/// Rows of `phurax_subject_keys` the database matched for a subject.
macro_rules! select_subject {
    ($columns:literal, $suffix:literal) => {
        concat!(
            "SELECT ",
            $columns,
            " FROM phurax_subject_keys WHERE subject = :1 AND ",
            binary_eq!("subject", ":2"),
            $suffix
        )
    };
}

const SUBJECT_KEY_GET: &str = select_subject!("subject, wrapped_key", "");
const SUBJECT_KEY_STORED: &str = select_subject!("subject", "");
const SUBJECT_KEY_LOCK: &str = select_subject!("subject", " FOR UPDATE");
const SUBJECT_KEY_DELETE: &str = concat!(
    "DELETE FROM phurax_subject_keys WHERE subject = :1 AND ",
    binary_eq!("subject", ":2")
);

/// The value of the row whose stored subject is `subject`, compared
/// exactly in Rust; `None` when the database matched no row.
///
/// The subject column is `VARCHAR2` in the database character set: in a
/// non-Unicode one (`WE8MSWIN1252`) characters it cannot hold are replaced
/// when the id is bound and stored, so two ids can become the same stored
/// value and share a row. A row matched only after that conversion is an
/// error, never another subject's key to read, keep or delete (F-013).
fn exact_subject<T>(subject: &str, rows: Vec<(String, T)>) -> Result<Option<T>> {
    if rows.is_empty() {
        return Ok(None);
    }
    rows.into_iter()
        .find(|(stored, _)| stored == subject)
        .map(|(_, v)| Some(v))
        .ok_or_else(|| {
            Error::internal(anyhow::anyhow!(
                "phurax_subject_keys holds the subject id only in another form (the database \
                 character set cannot hold it); nothing was read or changed. Use an AL32UTF8 \
                 database or subject ids it can hold (ASCII)"
            ))
        })
}

/// The rows `sql` matched for `subject`.
fn subject_rows<T: oracle::RowValue>(
    c: &oracle::Connection,
    sql: &str,
    subject: &str,
) -> Result<Vec<T>> {
    c.query_as::<T>(sql, &[&subject, &subject])
        .map_err(db_error)?
        .map(|r| r.map_err(db_error))
        .collect()
}

/// The stored subjects `sql` matched for `subject`, for [`exact_subject`].
fn stored_subjects(c: &oracle::Connection, sql: &str, subject: &str) -> Result<Vec<(String, ())>> {
    Ok(subject_rows::<String>(c, sql, subject)?
        .into_iter()
        .map(|s| (s, ()))
        .collect())
}

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        create(self, SUBJECT_KEYS_CREATE).await
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        let subject = subject.to_string();
        self.run(move |c| {
            let rows = subject_rows::<(String, String)>(c, SUBJECT_KEY_GET, &subject)?;
            exact_subject(&subject, rows)
        })
        .await
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let (subject, wrapped) = (subject.to_string(), wrapped.to_string());
        // In one transaction, read back: a row stored under another form of
        // the id is rolled back, and a duplicate must be this id's own row
        // (F-013).
        self.run_tx(move |c| {
            let inserted = match c.execute(
                "INSERT INTO phurax_subject_keys (subject, wrapped_key) VALUES (:1, :2)",
                &[&subject, &wrapped],
            ) {
                Ok(_) => true,
                Err(e) if is_code(&e, DUPLICATE) => false,
                Err(e) => return Err(db_error(e)),
            };
            match exact_subject(&subject, stored_subjects(c, SUBJECT_KEY_STORED, &subject)?)? {
                Some(()) => Ok(inserted),
                None => Err(Error::internal(anyhow::anyhow!(
                    "the stored subject key could not be read back"
                ))),
            }
        })
        .await
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        let subject = subject.to_string();
        // Only a row whose stored subject is exactly this id, locked while
        // it is compared (F-013).
        self.run_tx(move |c| {
            let stored = stored_subjects(c, SUBJECT_KEY_LOCK, &subject)?;
            if exact_subject(&subject, stored)?.is_none() {
                return Ok(false);
            }
            let stmt = c
                .execute(SUBJECT_KEY_DELETE, &[&subject, &subject])
                .map_err(db_error)?;
            Ok(rows_affected(&stmt)? == 1)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Framework-table lookups compare the bytes, not with the session's
    /// (possibly linguistic, case-insensitive) `=`.
    #[test]
    fn framework_lookups_compare_bytes() {
        assert_eq!(
            binary_eq!("subject", ":2"),
            "NLSSORT(subject, 'NLS_SORT=BINARY') = NLSSORT(:2, 'NLS_SORT=BINARY')"
        );
    }

    /// Subject keys are read, kept and deleted only for the exact id, not
    /// for another id the database character set made equal to it (F-013).
    #[test]
    fn subject_keys_compare_the_exact_id() {
        let rows = |stored: &[&str]| {
            stored
                .iter()
                .map(|s| (s.to_string(), format!("key of {s}")))
                .collect::<Vec<_>>()
        };
        assert_eq!(exact_subject("acme", rows(&[])).unwrap(), None);
        assert_eq!(
            exact_subject("acme", rows(&["acme"])).unwrap().as_deref(),
            Some("key of acme")
        );
        // `acāme` as WE8MSWIN1252 may store it: another subject's row.
        for stored in ["ac\u{bf}me", "acame", "ac?me"] {
            assert!(exact_subject("ac\u{101}me", rows(&[stored])).is_err());
        }
        assert!(exact_subject("acme", rows(&["ACME"])).is_err());
        assert_eq!(
            exact_subject("acme", rows(&["ACME", "acme"]))
                .unwrap()
                .as_deref(),
            Some("key of acme")
        );
        // Every statement on the table bounds the subject byte for byte.
        for s in [
            SUBJECT_KEY_GET,
            SUBJECT_KEY_STORED,
            SUBJECT_KEY_LOCK,
            SUBJECT_KEY_DELETE,
        ] {
            assert!(
                s.contains(concat!(
                    "WHERE subject = :1 AND ",
                    binary_eq!("subject", ":2")
                )),
                "{s}"
            );
        }
        assert!(SUBJECT_KEY_GET.starts_with("SELECT subject, wrapped_key FROM"));
        assert!(SUBJECT_KEY_STORED.starts_with("SELECT subject FROM"));
        assert!(SUBJECT_KEY_LOCK.ends_with(" FOR UPDATE"));
    }

    #[test]
    fn interval_seconds() {
        let i = IntervalDS::new(1, 2, 3, 4, 500_000_000).unwrap();
        assert_eq!(seconds(&i), 86_400.0 + 7_200.0 + 180.0 + 4.5);
        assert_eq!(non_negative(-3.0), 0.0);
        assert_eq!(non_negative(f64::NAN), 0.0);
    }

    #[test]
    fn claim_cannot_use_fetch_first() {
        // Oracle forbids FETCH FIRST / ROWNUM together with SKIP LOCKED.
        assert!(OUTBOX_CLAIM.ends_with("FOR UPDATE SKIP LOCKED"));
        assert!(!OUTBOX_CLAIM.contains("FETCH") && !OUTBOX_CLAIM.contains("ROWNUM"));
    }

    #[test]
    fn statements_use_the_database_clock() {
        for s in [
            OUTBOX_INSERT,
            OUTBOX_FAILED,
            PROCESSED_INSERT,
            LOCK_TAKE,
            LOCK_RELEASE,
            KEYS_INSERT,
        ] {
            assert!(s.contains(NOW), "{s}");
        }
    }

    #[test]
    fn json_lists_round_trip() {
        let l = vec!["a".to_string(), "b\"c".to_string()];
        assert_eq!(from_json_list(Some(json_list(&l).unwrap())).unwrap(), l);
        assert!(from_json_list(None).unwrap().is_empty());
    }
}

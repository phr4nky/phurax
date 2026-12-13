//! The framework tables on SQL Server: outbox, handled messages, cluster
//! locks, API keys and subject keys. Times come from the database clock in UTC
//! (`SYSUTCDATETIME()`); keys compare byte-wise (`Latin1_General_100_BIN2`).

use std::time::Duration;

use async_trait::async_trait;
use phurax_core::db::{
    ApiKeyRecord, ApiKeyStore, Backlog, LockStore, OutboxBatch, OutboxEntry, OutboxRecord,
    OutboxRow, OutboxStore, ProcessedStore, SubjectKeyStore, format_utc_millis, outbox_in_order,
    outbox_ordered_count, outbox_ordered_sql,
};
use phurax_core::{BoxFuture, Error, Result};
use tiberius::ToSql;

use crate::{Connection, Db, Row, Transaction, column};

/// Whole seconds (at most `i32::MAX`) and the remaining milliseconds, for
/// `DATEADD(MILLISECOND, ms, DATEADD(SECOND, s, …))`.
fn split_secs(secs: f64) -> (i32, i32) {
    let secs = if secs.is_finite() { secs.max(0.0) } else { 0.0 };
    let whole = secs.trunc().min(f64::from(i32::MAX));
    let ms = ((secs - secs.trunc()) * 1000.0).round().min(999.0);
    (whole as i32, ms as i32)
}

/// Runs `IF OBJECT_ID(…) IS NULL CREATE …` statements. Two instances
/// creating a table at once may collide on the catalog (2714); the next
/// attempt then sees the table.
async fn create_tables(db: &Db, statements: &[&'static str]) -> Result<()> {
    let mut attempt = 0;
    loop {
        let mut result = Ok(0);
        for s in statements {
            result = db.execute(s, &[]).await;
            if result.is_err() {
                break;
            }
        }
        match result {
            Ok(_) => return Ok(()),
            Err(_) if attempt < 2 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

fn to_json_list(list: &[String]) -> Result<String> {
    serde_json::to_string(list).map_err(Error::internal)
}

fn from_json_list(text: String) -> Result<Vec<String>> {
    serde_json::from_str(&text).map_err(Error::internal)
}

// ------------------------------------------------------------------ outbox

const OUTBOX_CREATE: &str = "IF OBJECT_ID(N'phurax_outbox', N'U') IS NULL
CREATE TABLE phurax_outbox (
    id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    topic NVARCHAR(400) NOT NULL,
    msg_key VARBINARY(MAX) NULL,
    trace NVARCHAR(MAX) NOT NULL,
    payload VARBINARY(MAX) NOT NULL,
    created_at DATETIME2 NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at DATETIME2 NOT NULL,
    last_error NVARCHAR(MAX) NULL,
    message_id NVARCHAR(200) NOT NULL
)";

const OUTBOX_INSERT: &str = "INSERT INTO phurax_outbox
    (topic, msg_key, trace, payload, message_id, created_at, next_attempt_at)
VALUES (@P1, @P2, @P3, @P4, @P5, SYSUTCDATETIME(),
    DATEADD(MILLISECOND, @P7, DATEADD(SECOND, @P6, SYSUTCDATETIME())))";

// UPDLOCK holds the rows until the batch ends; READPAST makes other relays
// skip them instead of waiting.
const OUTBOX_CLAIM: &str =
    "SELECT TOP (@P1) id, topic, msg_key, trace, payload, attempts, message_id
FROM phurax_outbox WITH (UPDLOCK, READPAST, ROWLOCK)
WHERE next_attempt_at <= SYSUTCDATETIME() AND attempts < @P2
ORDER BY id";

const OUTBOX_FAILED: &str = "UPDATE phurax_outbox
SET attempts = attempts + 1,
    next_attempt_at = DATEADD(MILLISECOND, @P2, DATEADD(SECOND, @P1, SYSUTCDATETIME())),
    last_error = @P3
WHERE id = @P4";

const OUTBOX_BACKLOG: &str = "SELECT
    CAST(COALESCE(SUM(CASE WHEN attempts < @P1 THEN 1 ELSE 0 END), 0) AS BIGINT) AS pending,
    CAST(COALESCE(SUM(CASE WHEN attempts >= @P1 THEN 1 ELSE 0 END), 0) AS BIGINT) AS failed,
    COALESCE(DATEDIFF_BIG(MILLISECOND,
        MIN(CASE WHEN attempts < @P1 THEN created_at END), SYSUTCDATETIME()), CAST(0 AS BIGINT)) AS oldest_ms
FROM phurax_outbox";

const OUTBOX_ENTRIES: &str = "SELECT TOP (@P1) id, topic, message_id, attempts,
    CAST(DATALENGTH(payload) AS INT) AS payload_bytes, last_error,
    DATEDIFF_BIG(MILLISECOND, '1970-01-01', created_at) AS created_ms,
    DATEDIFF_BIG(MILLISECOND, '1970-01-01', next_attempt_at) AS next_ms
FROM phurax_outbox ORDER BY id";

/// Records an outbox message in the caller's transaction (`&mut tx`).
pub async fn write_outbox(conn: &mut Connection, record: OutboxRecord<'_>) -> Result<()> {
    let (secs, ms) = split_secs(record.delay_secs);
    conn.run(
        OUTBOX_INSERT,
        &[
            &record.topic,
            &record.key,
            &record.trace,
            &record.payload,
            &record.message_id,
            &secs,
            &ms,
        ],
    )
    .await?;
    Ok(())
}

/// The claimed rows the relay may send (see `outbox_in_order`). The read
/// takes shared locks, which the other relays' `UPDLOCK`s allow, so it sees
/// the rows they hold; the topic is compared byte-wise. Rows left out stay
/// locked until the batch ends.
async fn in_order(
    tx: &mut Transaction,
    rows: Vec<OutboxRow>,
    max_attempts: i32,
) -> Result<Vec<OutboxRow>> {
    let n = outbox_ordered_count(&rows) as i64;
    if n == 0 {
        return Ok(rows);
    }
    let sql = format!(
        "SELECT TOP (@P1) id FROM phurax_outbox WHERE attempts < @P2 AND {} ORDER BY id",
        outbox_ordered_sql("topic COLLATE Latin1_General_100_BIN2")
    );
    let head = tx
        .fetch(&sql, &[&n, &max_attempts])
        .await?
        .iter()
        .map(|r| column::<i64>(r, "id"))
        .collect::<Result<Vec<_>>>()?;
    Ok(outbox_in_order(rows, &head).0)
}

struct Batch {
    tx: Transaction,
    rows: Vec<OutboxRow>,
}

fn outbox_row(r: &Row) -> Result<OutboxRow> {
    Ok(OutboxRow {
        id: column(r, "id")?,
        topic: column(r, "topic")?,
        key: column(r, "msg_key")?,
        trace: column(r, "trace")?,
        payload: column(r, "payload")?,
        attempts: column(r, "attempts")?,
        message_id: column(r, "message_id")?,
    })
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        let (secs, ms) = split_secs(retry_after_secs);
        self.tx
            .run(OUTBOX_FAILED, &[&secs, &ms, &error, &id])
            .await?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        // At most 2100 parameters per statement.
        for chunk in sent.chunks(1000) {
            let marks = (1..=chunk.len())
                .map(|i| format!("@P{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!("DELETE FROM phurax_outbox WHERE id IN ({marks})");
            let params: Vec<&dyn ToSql> = chunk.iter().map(|id| id as &dyn ToSql).collect();
            self.tx.run(&sql, &params).await?;
        }
        self.tx.commit().await
    }
}

#[async_trait]
impl OutboxStore for Db {
    async fn create_outbox(&self) -> Result<()> {
        create_tables(self, &[OUTBOX_CREATE]).await
    }

    async fn claim_outbox(&self, limit: i64, max_attempts: i32) -> Result<Box<dyn OutboxBatch>> {
        let mut tx = self.begin().await?;
        let rows = tx
            .fetch(OUTBOX_CLAIM, &[&limit.max(0), &max_attempts])
            .await?
            .iter()
            .map(outbox_row)
            .collect::<Result<Vec<_>>>()?;
        let rows = in_order(&mut tx, rows, max_attempts).await?;
        Ok(Box::new(Batch { tx, rows }))
    }

    async fn outbox_backlog(&self, max_attempts: i32) -> Result<Backlog> {
        let rows = self.query(OUTBOX_BACKLOG, &[&max_attempts]).await?;
        let r = first(&rows)?;
        Ok(Backlog {
            pending: column(r, "pending")?,
            failed: column(r, "failed")?,
            oldest_pending_age_secs: column::<i64>(r, "oldest_ms")?.max(0) as f64 / 1000.0,
        })
    }

    async fn outbox_entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let rows = self.query(OUTBOX_ENTRIES, &[&limit.max(0)]).await?;
        rows.iter()
            .map(|r| {
                Ok(OutboxEntry {
                    id: column(r, "id")?,
                    topic: column(r, "topic")?,
                    message_id: column(r, "message_id")?,
                    attempts: column(r, "attempts")?,
                    given_up: false,
                    payload_bytes: column(r, "payload_bytes")?,
                    created_at: format_utc_millis(column(r, "created_ms")?),
                    next_attempt_at: format_utc_millis(column(r, "next_ms")?),
                    last_error: column(r, "last_error")?,
                })
            })
            .collect()
    }
}

fn first(rows: &[Row]) -> Result<&Row> {
    rows.first()
        .ok_or_else(|| Error::internal(anyhow::anyhow!("query returned no row")))
}

// ------------------------------------------------------------- idempotency

const PROCESSED_CREATE: &str = "IF OBJECT_ID(N'phurax_processed_messages', N'U') IS NULL
CREATE TABLE phurax_processed_messages (
    consumer NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL,
    message_id NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL,
    processed_at DATETIME2 NOT NULL,
    PRIMARY KEY (consumer, message_id)
)";

const PROCESSED_INDEX: &str = "IF NOT EXISTS (SELECT 1 FROM sys.indexes
    WHERE name = N'phurax_processed_messages_at' AND object_id = OBJECT_ID(N'phurax_processed_messages'))
CREATE INDEX phurax_processed_messages_at ON phurax_processed_messages (processed_at)";

// No duplicate-key error: an error could doom the caller's transaction
// (XACT_ABORT). UPDLOCK + HOLDLOCK lock the key (or its gap), so a
// concurrent claim of the same message waits until this transaction ends
// and then sees the row.
const CLAIM: &str = "INSERT INTO phurax_processed_messages (consumer, message_id, processed_at)
SELECT @P1, @P2, SYSUTCDATETIME()
WHERE NOT EXISTS (SELECT 1 FROM phurax_processed_messages WITH (UPDLOCK, HOLDLOCK)
                  WHERE consumer = @P1 AND message_id = @P2)";

/// Records in the caller's transaction (`&mut tx`) that `consumer` handled
/// `message_id`: `true` the first time. A concurrent claim of the same
/// message waits on the key until the other transaction ends.
pub async fn claim_message(
    conn: &mut Connection,
    consumer: &str,
    message_id: &str,
) -> Result<bool> {
    match conn.run(CLAIM, &[&consumer, &message_id]).await {
        Ok(n) => Ok(n == 1),
        Err(Error::Conflict(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

#[async_trait]
impl ProcessedStore for Db {
    async fn create_processed(&self) -> Result<()> {
        create_tables(self, &[PROCESSED_CREATE, PROCESSED_INDEX]).await
    }

    async fn processed_contains(&self, consumer: &str, message_id: &str) -> Result<bool> {
        let rows = self
            .query(
                "SELECT COUNT_BIG(*) AS n FROM phurax_processed_messages
                 WHERE consumer = @P1 AND message_id = @P2",
                &[&consumer, &message_id],
            )
            .await?;
        Ok(column::<i64>(first(&rows)?, "n")? > 0)
    }

    async fn purge_processed(&self, hours: i64, limit: i64) -> Result<u64> {
        let hours = i32::try_from(hours.max(0)).unwrap_or(i32::MAX);
        self.execute(
            "DELETE TOP (@P2) FROM phurax_processed_messages
             WHERE processed_at < DATEADD(HOUR, -@P1, SYSUTCDATETIME())",
            &[&hours, &limit.max(0)],
        )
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
        if let Err(e) = handler.await {
            tx.rollback().await.ok();
            return Err(e);
        }
        tx.commit().await?;
        Ok(true)
    }
}

// ------------------------------------------------------------ cluster lock

const LOCKS_CREATE: &str = "IF OBJECT_ID(N'phurax_job_locks', N'U') IS NULL
CREATE TABLE phurax_job_locks (
    name NVARCHAR(255) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    locked_until DATETIME2 NOT NULL,
    locked_at DATETIME2 NOT NULL,
    locked_by NVARCHAR(255) NOT NULL
)";

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        create_tables(self, &[LOCKS_CREATE]).await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        // The row exists (free) after the first statement; the conditional
        // update is atomic, so exactly one instance matches a free lock.
        match self
            .execute(
                "INSERT INTO phurax_job_locks (name, locked_until, locked_at, locked_by)
                 SELECT @P1, '1970-01-02', '1970-01-02', N''
                 WHERE NOT EXISTS (SELECT 1 FROM phurax_job_locks WITH (UPDLOCK, HOLDLOCK)
                                   WHERE name = @P1)",
                &[&job],
            )
            .await
        {
            Ok(_) | Err(Error::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
        let (secs, ms) = split_secs(at_most_secs);
        let n = self
            .execute(
                "UPDATE phurax_job_locks
                 SET locked_until = DATEADD(MILLISECOND, @P2, DATEADD(SECOND, @P1, SYSUTCDATETIME())),
                     locked_at = SYSUTCDATETIME(), locked_by = @P3
                 WHERE name = @P4 AND locked_until <= SYSUTCDATETIME()",
                &[&secs, &ms, &owner, &job],
            )
            .await?;
        Ok(n == 1)
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        let (secs, ms) = split_secs(at_least_secs);
        self.execute(
            "UPDATE phurax_job_locks
             SET locked_until = CASE
                 WHEN DATEADD(MILLISECOND, @P2, DATEADD(SECOND, @P1, locked_at)) > SYSUTCDATETIME()
                 THEN DATEADD(MILLISECOND, @P2, DATEADD(SECOND, @P1, locked_at))
                 ELSE SYSUTCDATETIME() END
             WHERE name = @P3 AND locked_by = @P4",
            &[&secs, &ms, &job, &owner],
        )
        .await?;
        Ok(())
    }
}

// ---------------------------------------------------------------- API keys

const KEYS_CREATE: &str = "IF OBJECT_ID(N'phurax_api_keys', N'U') IS NULL
CREATE TABLE phurax_api_keys (
    id NVARCHAR(64) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    name NVARCHAR(200) NOT NULL,
    secret_hash NVARCHAR(128) NOT NULL,
    subject NVARCHAR(MAX) NOT NULL,
    roles NVARCHAR(MAX) NOT NULL,
    permissions NVARCHAR(MAX) NOT NULL,
    tenant NVARCHAR(MAX) NULL,
    created_at DATETIME2 NOT NULL,
    expires_at DATETIME2 NULL,
    revoked_at DATETIME2 NULL,
    last_used_at DATETIME2 NULL
)";

macro_rules! select_keys {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    DATEDIFF_BIG(SECOND, '1970-01-01', expires_at) AS expires_at,
    CAST(CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END AS INT) AS revoked
FROM phurax_api_keys ",
            $tail
        )
    };
}

fn key_row(r: &Row) -> Result<ApiKeyRecord> {
    Ok(ApiKeyRecord {
        id: column(r, "id")?,
        name: column(r, "name")?,
        secret_hash: column(r, "secret_hash")?,
        subject: column(r, "subject")?,
        roles: from_json_list(column(r, "roles")?)?,
        permissions: from_json_list(column(r, "permissions")?)?,
        tenant: column(r, "tenant")?,
        expires_at: column(r, "expires_at")?,
        revoked: column::<i32>(r, "revoked")? != 0,
    })
}

#[async_trait]
impl ApiKeyStore for Db {
    async fn create_api_keys(&self) -> Result<()> {
        create_tables(self, &[KEYS_CREATE]).await
    }

    async fn insert_api_key(&self, k: &ApiKeyRecord, expires_in_secs: Option<i64>) -> Result<()> {
        // DATEADD takes an INT: about 68 years at most.
        let expires: Option<i32> =
            expires_in_secs.map(|s| i32::try_from(s.max(0)).unwrap_or(i32::MAX));
        self.execute(
            "INSERT INTO phurax_api_keys
                (id, name, secret_hash, subject, roles, permissions, tenant, created_at, expires_at)
             VALUES (@P1, @P2, @P3, @P4, @P5, @P6, @P7, SYSUTCDATETIME(),
                     CASE WHEN @P8 IS NULL THEN NULL ELSE DATEADD(SECOND, @P8, SYSUTCDATETIME()) END)",
            &[
                &k.id,
                &k.name,
                &k.secret_hash,
                &k.subject,
                &to_json_list(&k.roles)?,
                &to_json_list(&k.permissions)?,
                &k.tenant,
                &expires,
            ],
        )
        .await?;
        Ok(())
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let n = self
            .execute(
                "UPDATE phurax_api_keys SET revoked_at = SYSUTCDATETIME()
                 WHERE id = @P1 AND revoked_at IS NULL",
                &[&id],
            )
            .await?;
        Ok(n == 1)
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        let rows = self
            .query(select_keys!("ORDER BY created_at, id"), &[])
            .await?;
        rows.iter().map(key_row).collect()
    }

    async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        let rows = self.query(select_keys!("WHERE id = @P1"), &[&id]).await?;
        rows.first().map(key_row).transpose()
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        self.execute(
            "UPDATE phurax_api_keys SET last_used_at = SYSUTCDATETIME() WHERE id = @P1",
            &[&id],
        )
        .await?;
        Ok(())
    }
}

const SUBJECT_KEYS_CREATE: &str = "IF OBJECT_ID(N'phurax_subject_keys', N'U') IS NULL
CREATE TABLE phurax_subject_keys (
    subject NVARCHAR(255) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    wrapped_key NVARCHAR(MAX) NOT NULL,
    created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
)";

/// `WHERE subject = @P1`, compared exactly: T-SQL's `=` ignores trailing
/// spaces under every collation (`victim ` equals `victim`). The first
/// comparison uses the key, the second compares the lengths in bytes.
macro_rules! exact_subject {
    () => {
        "WHERE subject = @P1 AND DATALENGTH(subject) = DATALENGTH(@P1)"
    };
}

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        create_tables(self, &[SUBJECT_KEYS_CREATE]).await
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        let rows = self
            .query(
                concat!(
                    "SELECT wrapped_key FROM phurax_subject_keys ",
                    exact_subject!()
                ),
                &[&subject],
            )
            .await?;
        rows.first().map(|r| column(r, "wrapped_key")).transpose()
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        // The lock hints make the existence check and the insert one step.
        let n = self
            .execute(
                "INSERT INTO phurax_subject_keys (subject, wrapped_key)
                 SELECT @P1, @P2 WHERE NOT EXISTS (
                     SELECT 1 FROM phurax_subject_keys WITH (UPDLOCK, HOLDLOCK) WHERE subject = @P1)",
                &[&subject, &wrapped],
            )
            .await?;
        Ok(n == 1)
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        let n = self
            .execute(
                concat!("DELETE FROM phurax_subject_keys ", exact_subject!()),
                &[&subject],
            )
            .await?;
        Ok(n == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_seconds() {
        assert_eq!(split_secs(0.2), (0, 200));
        assert_eq!(split_secs(30.0), (30, 0));
        assert_eq!(split_secs(-1.0), (0, 0));
        assert_eq!(split_secs(f64::NAN), (0, 0));
        assert_eq!(split_secs(1e12), (i32::MAX, 0));
    }
}

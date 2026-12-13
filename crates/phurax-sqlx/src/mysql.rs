//! MySQL 8 and MariaDB 10.6 or later (feature `mysql` of `phurax`).
//! Placeholders are `?`, bound in statement order.
//!
//! In dev and test without `db.url`, a Dev Service starts `mysql:8.4`.
//! Framework tables store times in UTC (`UTC_TIMESTAMP`) and compare keys
//! byte-wise (`utf8mb4_bin`), independent of the server's time zone and
//! collation.

use async_trait::async_trait;
use phurax_core::db::{
    ApiKeyRecord, ApiKeyStore, Backlog, LockStore, OutboxBatch, OutboxEntry, OutboxRecord,
    OutboxRow, OutboxStore, ProcessedStore, SubjectKeyStore, outbox_in_order, outbox_ordered_count,
    outbox_ordered_sql,
};
use phurax_core::{BoxFuture, Config, Error, Result};
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::{MySql, Row as _};

use crate::{Dialect, create_tables};

crate::dialect_module!(sqlx::MySql, sqlx::MySqlConnection);

pub use crate::__sqlx_entity as __entity;

phurax_core::__timestamp_type!("microsecond");

// Sent as UTC text (the server converts it to the column's type); read from
// the binary DATETIME/TIMESTAMP format. The session time zone is `+00:00`.
impl sqlx::Type<MySql> for Timestamp {
    fn type_info() -> sqlx::mysql::MySqlTypeInfo {
        <str as sqlx::Type<MySql>>::type_info()
    }

    fn compatible(ty: &sqlx::mysql::MySqlTypeInfo) -> bool {
        use sqlx::TypeInfo as _;
        matches!(ty.name(), "DATETIME" | "TIMESTAMP")
    }
}

impl sqlx::Encode<'_, MySql> for Timestamp {
    fn encode_by_ref(
        &self,
        buf: &mut Vec<u8>,
    ) -> std::result::Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        let text = phurax_core::db::format_db_timestamp(self.0, ' ', "");
        <&str as sqlx::Encode<MySql>>::encode(text.as_str(), buf)
    }
}

impl<'r> sqlx::Decode<'r, MySql> for Timestamp {
    fn decode(
        value: sqlx::mysql::MySqlValueRef<'r>,
    ) -> std::result::Result<Self, sqlx::error::BoxDynError> {
        let bytes = <&[u8] as sqlx::Decode<MySql>>::decode(value)?;
        Ok(Self(decode_mysql_datetime(bytes)?))
    }
}

/// The binary protocol's DATETIME: a length byte (0, 4, 7 or 11), then
/// year (u16 LE), month, day, hour, minute, second, microseconds (u32 LE).
/// Text results (`2026-12-05 10:11:12.5`) start with a digit instead.
fn decode_mysql_datetime(b: &[u8]) -> Result<phurax_core::db::__jiff::Timestamp> {
    let binary = matches!(b.first(), Some(0 | 4 | 7 | 11)) && b.len() == b[0] as usize + 1;
    if !binary {
        let text = std::str::from_utf8(b)
            .map_err(|_| Error::internal(anyhow::anyhow!("DATETIME is neither binary nor text")))?;
        return phurax_core::db::parse_db_timestamp(text);
    }
    let len = b[0];
    if len == 0 {
        return Err(Error::internal(anyhow::anyhow!(
            "zero DATETIME (0000-00-00) is not a timestamp"
        )));
    }
    let year = u16::from_le_bytes([b[1], b[2]]) as i16;
    let (month, day) = (b[3] as i8, b[4] as i8);
    let (hour, minute, second) = if len >= 7 {
        (b[5] as i8, b[6] as i8, b[7] as i8)
    } else {
        (0, 0, 0)
    };
    let micros = if len == 11 {
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]) as i32
    } else {
        0
    };
    phurax_core::db::from_utc_parts(year, month, day, hour, minute, second, micros * 1000)
}

/// `<statement> WHERE subject = ?`, compared exactly: `utf8mb4_bin` is a
/// `PAD SPACE` collation (`victim ` equals `victim`). The first comparison
/// uses the key, the second compares the bytes. Binds the subject twice.
macro_rules! exact_subject {
    ($statement:literal) => {
        concat!(
            $statement,
            " WHERE subject = ? AND CAST(subject AS BINARY) = CAST(? AS BINARY)"
        )
    };
}

const SUBJECT_KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_subject_keys (subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY, wrapped_key TEXT NOT NULL, created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6))";

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        create_tables(self.pool(), &[SUBJECT_KEYS_CREATE]).await
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        let row = sqlx::query(exact_subject!(
            "SELECT wrapped_key FROM phurax_subject_keys"
        ))
        .bind(subject)
        .bind(subject)
        .fetch_optional(self.pool())
        .await
        .map_err(Error::internal)?;
        row.map(|r| r.try_get::<String, _>(0).map_err(Error::internal))
            .transpose()
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let done = sqlx::query(
            "INSERT IGNORE INTO phurax_subject_keys (subject, wrapped_key) VALUES (?, ?)",
        )
        .bind(subject)
        .bind(wrapped)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        let done = sqlx::query(exact_subject!("DELETE FROM phurax_subject_keys"))
            .bind(subject)
            .bind(subject)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn decodes_binary_and_text_datetimes() {
        let want: phurax_core::db::__jiff::Timestamp =
            "2026-12-05T10:11:12.000500Z".parse().unwrap();
        let mut b = vec![11u8];
        b.extend(2026u16.to_le_bytes());
        b.extend([12, 5, 10, 11, 12]);
        b.extend(500u32.to_le_bytes());
        assert_eq!(decode_mysql_datetime(&b).unwrap(), want);
        assert_eq!(
            decode_mysql_datetime(b"2026-12-05 10:11:12.000500").unwrap(),
            want
        );
        let day = [4u8, 0xEA, 0x07, 12, 5];
        assert_eq!(
            decode_mysql_datetime(&day).unwrap(),
            "2026-12-05T00:00:00Z"
                .parse::<phurax_core::db::__jiff::Timestamp>()
                .unwrap()
        );
        assert!(decode_mysql_datetime(&[0]).is_err());
    }
}

impl Dialect for MySql {
    const KIND: &'static str = "mysql";
    const NUMBERED: bool = false;
    const RETURNING: bool = false;
    const SYNTAX: phurax_core::db::SqlSyntax = phurax_core::db::SqlSyntax::MYSQL;

    fn placeholder(_n: usize) -> String {
        "?".into()
    }

    fn quote(ident: &str) -> String {
        crate::quote_with(ident, '`')
    }

    const EXACT_EQ_BINDS: usize = 2;

    /// The default collations ignore case and accents (and trailing spaces
    /// with `PAD SPACE`): the first comparison can use the index, the
    /// second compares the bytes.
    fn exact_eq(column: &str, _param: usize) -> String {
        format!("({column} = ? AND CAST({column} AS BINARY) = CAST(? AS BINARY))")
    }

    fn connect_options(url: &str, password: Option<&str>) -> Result<MySqlConnectOptions> {
        let options: MySqlConnectOptions = url.parse().map_err(|_| {
            Error::config("db.url is not a valid MySQL URL (mysql://user:pass@host/db)")
        })?;
        Ok(match password {
            Some(p) => options.password(p),
            None => options,
        })
    }

    /// Every `ssl-mode` but `VERIFY_IDENTITY` accepts a connection anyone
    /// on the path can read or take over: `DISABLED` and `PREFERRED` (the
    /// default) one without TLS, `REQUIRED` one with any certificate (sqlx
    /// does not check it), `VERIFY_CA` one with a certificate of the given
    /// CA or of a public one, for any host name.
    fn plaintext(options: &MySqlConnectOptions) -> Option<String> {
        use sqlx::mysql::MySqlSslMode;
        if options.get_socket().is_some() {
            return None;
        }
        let mode = match options.get_ssl_mode() {
            MySqlSslMode::VerifyIdentity => return None,
            MySqlSslMode::Disabled => "DISABLED",
            MySqlSslMode::Preferred => "PREFERRED",
            MySqlSslMode::Required => "REQUIRED",
            MySqlSslMode::VerifyCa => "VERIFY_CA",
        };
        Some(format!(
            "ssl-mode={mode} (use ?ssl-mode=VERIFY_IDENTITY in db.url, with ssl-ca= for a \
             private CA)"
        ))
    }

    #[allow(unused_variables)]
    fn dev_url(config: &Config) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async move {
            #[cfg(feature = "devservices")]
            {
                let image = phurax_devservices::image(config, "mysql", "mysql:8.4")?;
                let spec = phurax_devservices::DevService::new("mysql", image, 3306)
                    // Root gets a random password nobody needs.
                    .env("MYSQL_RANDOM_ROOT_PASSWORD", "yes")
                    .env("MYSQL_DATABASE", "phurax")
                    .env("MYSQL_USER", "phurax")
                    .secret_env("MYSQL_PASSWORD");
                if let Some(r) = crate::dialect::dev_container(config, spec).await? {
                    return Ok(Some(format!(
                        "mysql://phurax:{}@{}:{}/phurax",
                        r.require_secret("mysql")?,
                        r.host,
                        r.port
                    )));
                }
            }
            Ok(None)
        })
    }

    crate::dialect::executor_impls!();
}

/// `?, ?, …` for `n` values.
fn marks(n: usize) -> String {
    vec!["?"; n].join(", ")
}

fn micros(secs: f64) -> i64 {
    (secs.max(0.0) * 1_000_000.0) as i64
}

// ------------------------------------------------------------------ outbox

const OUTBOX_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_outbox (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    topic TEXT NOT NULL,
    msg_key BLOB NULL,
    trace TEXT NOT NULL,
    payload LONGBLOB NOT NULL,
    created_at DATETIME(6) NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at DATETIME(6) NOT NULL,
    last_error TEXT NULL,
    message_id VARCHAR(200) NOT NULL
)";

const OUTBOX_INSERT: &str = "INSERT INTO phurax_outbox
    (topic, msg_key, trace, payload, message_id, created_at, next_attempt_at)
VALUES (?, ?, ?, ?, ?, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6) + INTERVAL ? MICROSECOND)";

const OUTBOX_CLAIM: &str =
    "SELECT id, topic, msg_key, trace, payload, attempts, message_id FROM phurax_outbox
WHERE next_attempt_at <= UTC_TIMESTAMP(6) AND attempts < ?
ORDER BY id
LIMIT ?
FOR UPDATE SKIP LOCKED";

const OUTBOX_FAILED: &str = "UPDATE phurax_outbox
SET attempts = attempts + 1,
    next_attempt_at = UTC_TIMESTAMP(6) + INTERVAL ? MICROSECOND,
    last_error = ?
WHERE id = ?";

const OUTBOX_BACKLOG: &str = "SELECT
    CAST(COALESCE(SUM(attempts < ?), 0) AS SIGNED) AS pending,
    CAST(COALESCE(SUM(attempts >= ?), 0) AS SIGNED) AS failed,
    CAST(COALESCE(TIMESTAMPDIFF(MICROSECOND,
        MIN(CASE WHEN attempts < ? THEN created_at END), UTC_TIMESTAMP(6)), 0) AS SIGNED) AS oldest_us
FROM phurax_outbox";

const OUTBOX_ENTRIES: &str = "SELECT id, topic, message_id, attempts,
        CAST(LENGTH(payload) AS SIGNED) AS payload_bytes, last_error,
        DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%sZ') AS created_at,
        DATE_FORMAT(next_attempt_at, '%Y-%m-%dT%H:%i:%sZ') AS next_attempt_at
 FROM phurax_outbox ORDER BY id LIMIT ?";

/// Records an outbox message in the caller's transaction.
pub async fn write_outbox(conn: &mut Connection, record: OutboxRecord<'_>) -> Result<()> {
    sqlx::query(OUTBOX_INSERT)
        .bind(record.topic)
        .bind(record.key)
        .bind(record.trace)
        .bind(record.payload)
        .bind(record.message_id)
        .bind(micros(record.delay_secs))
        .execute(conn)
        .await
        .map_err(Error::internal)?;
    Ok(())
}

/// The claimed rows the relay may send (see `outbox_in_order`). The plain
/// (consistent) read also sees the rows other relays hold; the topic is
/// compared as bytes, whatever the collation. Rows left out stay locked
/// until the batch ends.
async fn in_order(
    tx: &mut MySqlConnection,
    rows: Vec<OutboxRow>,
    max_attempts: i32,
) -> Result<Vec<OutboxRow>> {
    let n = outbox_ordered_count(&rows);
    if n == 0 {
        return Ok(rows);
    }
    let sql = format!(
        "SELECT id FROM phurax_outbox WHERE attempts < ? AND {} ORDER BY id LIMIT ?",
        outbox_ordered_sql("CAST(topic AS BINARY)")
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
    tx: sqlx::Transaction<'static, MySql>,
    rows: Vec<OutboxRow>,
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        sqlx::query(OUTBOX_FAILED)
            .bind(micros(retry_after_secs))
            .bind(error)
            .bind(id)
            .execute(&mut *self.tx)
            .await
            .map_err(Error::internal)?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        if !sent.is_empty() {
            let sql = format!(
                "DELETE FROM phurax_outbox WHERE id IN ({})",
                marks(sent.len())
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
        let mut tx = self.pool().begin().await.map_err(Error::internal)?;
        let rows = sqlx::query(OUTBOX_CLAIM)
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
        let row = sqlx::query(OUTBOX_BACKLOG)
            .bind(max_attempts)
            .bind(max_attempts)
            .bind(max_attempts)
            .fetch_one(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(Backlog {
            pending: row.get("pending"),
            failed: row.get("failed"),
            oldest_pending_age_secs: row.get::<i64, _>("oldest_us") as f64 / 1_000_000.0,
        })
    }

    async fn outbox_entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let rows = sqlx::query(OUTBOX_ENTRIES)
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
                created_at: r.get("created_at"),
                next_attempt_at: r.get("next_attempt_at"),
                last_error: r.get("last_error"),
            })
            .collect())
    }
}

// ------------------------------------------------------------- idempotency

const PROCESSED_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_processed_messages (
    consumer VARCHAR(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    message_id VARCHAR(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    processed_at DATETIME(6) NOT NULL,
    PRIMARY KEY (consumer, message_id),
    INDEX phurax_processed_messages_at (processed_at)
)";

/// Records in the caller's transaction that `consumer` handled `message_id`:
/// `true` the first time. A concurrent claim of the same message waits on
/// the key until the other transaction ends.
pub async fn claim_message(
    conn: &mut MySqlConnection,
    consumer: &str,
    message_id: &str,
) -> Result<bool> {
    // IGNORE also turns a value too long for its column into a truncated
    // one (a warning): two ids alike in their first 200 characters would be
    // one record. `phurax::idempotency` keeps both within the columns
    // (long broker positions are hashed); refuse anything else here.
    check_processed_lengths(consumer, message_id)?;
    let done = sqlx::query(
        "INSERT IGNORE INTO phurax_processed_messages (consumer, message_id, processed_at)
         VALUES (?, ?, UTC_TIMESTAMP(6))",
    )
    .bind(consumer)
    .bind(message_id)
    .execute(conn)
    .await
    .map_err(Error::internal)?;
    Ok(done.rows_affected() == 1)
}

/// The longest consumer name and message id `phurax_processed_messages`
/// holds (characters).
const PROCESSED_MAX_CHARS: usize = 200;

fn check_processed_lengths(consumer: &str, message_id: &str) -> Result<()> {
    if consumer.chars().count() > PROCESSED_MAX_CHARS
        || message_id.chars().count() > PROCESSED_MAX_CHARS
    {
        return Err(Error::internal(anyhow::anyhow!(
            "consumer name or message id longer than 200 characters: not recorded (it would be truncated)"
        )));
    }
    Ok(())
}

#[async_trait]
impl ProcessedStore for Db {
    async fn create_processed(&self) -> Result<()> {
        create_tables(self.pool(), &[PROCESSED_CREATE]).await
    }

    async fn processed_contains(&self, consumer: &str, message_id: &str) -> Result<bool> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM phurax_processed_messages WHERE consumer = ? AND message_id = ?",
        )
        .bind(consumer)
        .bind(message_id)
        .fetch_one(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(n > 0)
    }

    async fn purge_processed(&self, hours: i64, limit: i64) -> Result<u64> {
        let done = sqlx::query(
            "DELETE FROM phurax_processed_messages
             WHERE processed_at < UTC_TIMESTAMP(6) - INTERVAL ? HOUR LIMIT ?",
        )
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
        let mut tx = self.pool().begin().await.map_err(Error::internal)?;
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
    name VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
    locked_until DATETIME(6) NOT NULL,
    locked_at DATETIME(6) NOT NULL,
    locked_by VARCHAR(255) NOT NULL
)";

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        create_tables(self.pool(), &[LOCKS_CREATE]).await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        // The row exists (free) after the first statement; the conditional
        // update is atomic, so exactly one instance matches a free lock.
        sqlx::query(
            "INSERT IGNORE INTO phurax_job_locks (name, locked_until, locked_at, locked_by)
             VALUES (?, '1970-01-02 00:00:00', '1970-01-02 00:00:00', '')",
        )
        .bind(job)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        let done = sqlx::query(
            "UPDATE phurax_job_locks
             SET locked_until = UTC_TIMESTAMP(6) + INTERVAL ? MICROSECOND,
                 locked_at = UTC_TIMESTAMP(6), locked_by = ?
             WHERE name = ? AND locked_until <= UTC_TIMESTAMP(6)",
        )
        .bind(micros(at_most_secs))
        .bind(owner)
        .bind(job)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        sqlx::query(
            "UPDATE phurax_job_locks
             SET locked_until = GREATEST(locked_at + INTERVAL ? MICROSECOND, UTC_TIMESTAMP(6))
             WHERE name = ? AND locked_by = ?",
        )
        .bind(micros(at_least_secs))
        .bind(job)
        .bind(owner)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(())
    }
}

// ---------------------------------------------------------------- API keys

const KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_api_keys (
    id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    secret_hash VARCHAR(128) NOT NULL,
    subject TEXT NOT NULL,
    roles TEXT NOT NULL,
    permissions TEXT NOT NULL,
    tenant TEXT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NULL,
    revoked_at DATETIME(6) NULL,
    last_used_at DATETIME(6) NULL
)";

macro_rules! select_keys {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    CAST(TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', expires_at) AS SIGNED) AS expires_at,
    CAST(revoked_at IS NOT NULL AS SIGNED) AS revoked
FROM phurax_api_keys ",
            $tail
        )
    };
}

fn key_row(r: &sqlx::mysql::MySqlRow) -> Result<ApiKeyRecord> {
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
        sqlx::query(
            "INSERT INTO phurax_api_keys
                (id, name, secret_hash, subject, roles, permissions, tenant, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(6),
                     IF(? IS NULL, NULL, UTC_TIMESTAMP(6) + INTERVAL ? SECOND))",
        )
        .bind(&k.id)
        .bind(&k.name)
        .bind(&k.secret_hash)
        .bind(&k.subject)
        .bind(crate::to_json_list(&k.roles)?)
        .bind(crate::to_json_list(&k.permissions)?)
        .bind(&k.tenant)
        .bind(expires_in_secs)
        .bind(expires_in_secs)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(())
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE phurax_api_keys SET revoked_at = UTC_TIMESTAMP(6) WHERE id = ? AND revoked_at IS NULL",
        )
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
        let row = sqlx::query(select_keys!("WHERE id = ?"))
            .bind(id)
            .fetch_optional(self.pool())
            .await
            .map_err(Error::internal)?;
        row.as_ref().map(key_row).transpose()
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        sqlx::query("UPDATE phurax_api_keys SET last_used_at = UTC_TIMESTAMP(6) WHERE id = ?")
            .bind(id)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processed_ids_longer_than_the_column_are_refused() {
        let max = "é".repeat(PROCESSED_MAX_CHARS);
        assert!(check_processed_lengths(&max, &max).is_ok());
        let long = format!("kafka:{}:0:1", "t".repeat(200));
        assert!(check_processed_lengths("billing", &long).is_err());
        assert!(check_processed_lengths(&long, "order-1").is_err());
    }

    #[test]
    fn quotes_identifiers() {
        assert_eq!(MySql::quote("users"), "`users`");
        assert_eq!(MySql::quote("app.users"), "`app`.`users`");
        assert_eq!(MySql::quote("we`ird"), "`we``ird`");
    }

    #[test]
    fn tenant_filter_compares_bytes() {
        assert_eq!(
            MySql::exact_eq("`tenant`", 3),
            "(`tenant` = ? AND CAST(`tenant` AS BINARY) = CAST(? AS BINARY))"
        );
        assert_eq!(
            MySql::exact_eq("`t`", 1).matches('?').count(),
            MySql::EXACT_EQ_BINDS
        );
    }
}

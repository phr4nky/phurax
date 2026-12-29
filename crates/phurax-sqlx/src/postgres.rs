//! PostgreSQL (feature `postgres` of `phurax`). Placeholders are `$1`, `$2`, …
//!
//! In dev and test without `db.url`, a Dev Service starts `postgres:17-alpine`.

use async_trait::async_trait;
use phurax_core::db::{
    ApiKeyRecord, ApiKeyStore, Backlog, LockStore, OutboxBatch, OutboxEntry, OutboxRecord,
    OutboxRow, OutboxStore, ProcessedStore, SubjectKeyStore, outbox_in_order, outbox_ordered_count,
    outbox_ordered_sql,
};
use phurax_core::{BoxFuture, Config, Error, Result};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{Postgres, Row as _};

use crate::{Dialect, create_tables};

crate::dialect_module!(sqlx::Postgres, sqlx::PgConnection);

pub use crate::__sqlx_entity as __entity;

phurax_core::__timestamp_type!("microsecond");

/// Microseconds between the Unix epoch and PostgreSQL's (2000-01-01).
const PG_EPOCH_MICROS: i64 = 946_684_800_000_000;

impl sqlx::Type<Postgres> for Timestamp {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        sqlx::postgres::PgTypeInfo::with_name("timestamptz")
    }

    fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
        use sqlx::TypeInfo as _;
        matches!(ty.name(), "TIMESTAMPTZ" | "TIMESTAMP")
    }
}

impl sqlx::Encode<'_, Postgres> for Timestamp {
    fn encode_by_ref(
        &self,
        buf: &mut sqlx::postgres::PgArgumentBuffer,
    ) -> std::result::Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        let micros = self.0.as_microsecond() - PG_EPOCH_MICROS;
        <i64 as sqlx::Encode<Postgres>>::encode(micros, buf)
    }

    fn size_hint(&self) -> usize {
        std::mem::size_of::<i64>()
    }
}

impl<'r> sqlx::Decode<'r, Postgres> for Timestamp {
    fn decode(
        value: sqlx::postgres::PgValueRef<'r>,
    ) -> std::result::Result<Self, sqlx::error::BoxDynError> {
        match value.format() {
            sqlx::postgres::PgValueFormat::Binary => {
                let micros = <i64 as sqlx::Decode<Postgres>>::decode(value)?;
                Ok(Self(phurax_core::db::__jiff::Timestamp::from_microsecond(
                    micros + PG_EPOCH_MICROS,
                )?))
            }
            sqlx::postgres::PgValueFormat::Text => {
                Ok(Self(phurax_core::db::parse_db_timestamp(value.as_str()?)?))
            }
        }
    }
}

/// Run when a connection goes back to the pool (`db.reset_sessions`).
pub(crate) const RESET_SESSION: &str = "CLOSE ALL; SET SESSION AUTHORIZATION DEFAULT; RESET ALL; \
     UNLISTEN *; SELECT pg_advisory_unlock_all(); DISCARD TEMP; DISCARD SEQUENCES";

impl Dialect for Postgres {
    const KIND: &'static str = "postgres";
    const NUMBERED: bool = true;
    const RETURNING: bool = true;
    const SYNTAX: phurax_core::db::SqlSyntax = phurax_core::db::SqlSyntax::STANDARD;

    fn placeholder(n: usize) -> String {
        format!("${n}")
    }

    fn quote(ident: &str) -> String {
        crate::quote_with(ident, '"')
    }

    /// A column with a nondeterministic collation (an ICU collation with
    /// `deterministic = false`, e.g. `und-u-ks-level2`) would fold case or
    /// accents: the first comparison can use the index under the column's
    /// collation, the second compares under `"C"`, which is byte-wise. The
    /// parameter is numbered, so it is bound once.
    fn exact_eq(column: &str, param: usize) -> String {
        format!("({column} = ${param} AND {column} = ${param} COLLATE \"C\")")
    }

    /// What `DISCARD ALL` does, except `DEALLOCATE ALL` and `DISCARD
    /// PLANS`: sqlx keeps its prepared statements per connection. Settings
    /// from the connection string (`options=-c …`) are the reset values and
    /// stay.
    fn reset_sessions(options: sqlx::pool::PoolOptions<Self>) -> sqlx::pool::PoolOptions<Self> {
        options.after_release(|conn, _| {
            Box::pin(async move {
                sqlx::raw_sql(RESET_SESSION).execute(&mut *conn).await?;
                Ok(true)
            })
        })
    }

    fn connect_options(url: &str, password: Option<&str>) -> Result<PgConnectOptions> {
        let options: PgConnectOptions = url
            .parse()
            .map_err(|_| Error::config("db.url is not a valid PostgreSQL URL"))?;
        Ok(match password {
            Some(p) => options.password(p),
            None => options,
        })
    }

    /// Every `sslmode` but `verify-full` accepts a connection anyone on the
    /// path can read or take over: `disable`, `allow` and `prefer` (the
    /// default) one without TLS, `require` one with any certificate (sqlx
    /// does not check it), `verify-ca` one with a certificate of the given
    /// CA or of a public one, for any host name.
    fn plaintext(options: &PgConnectOptions) -> Option<String> {
        use sqlx::postgres::PgSslMode;
        if options.get_socket().is_some() || options.get_host().starts_with('/') {
            return None;
        }
        let mode = match options.get_ssl_mode() {
            PgSslMode::VerifyFull => return None,
            PgSslMode::Disable => "disable",
            PgSslMode::Allow => "allow",
            PgSslMode::Prefer => "prefer",
            PgSslMode::Require => "require",
            PgSslMode::VerifyCa => "verify-ca",
        };
        Some(format!(
            "sslmode={mode} (use ?sslmode=verify-full in db.url, with sslrootcert= for a \
             private CA)"
        ))
    }

    #[allow(unused_variables)]
    fn dev_url(config: &Config) -> BoxFuture<'_, Result<Option<String>>> {
        Box::pin(async move {
            #[cfg(feature = "devservices")]
            {
                let image = phurax_devservices::image(config, "postgres", "postgres:17-alpine")?;
                let spec = phurax_devservices::DevService::new("postgres", image, 5432)
                    .env("POSTGRES_USER", "phurax")
                    .secret_env("POSTGRES_PASSWORD")
                    .env("POSTGRES_DB", "phurax");
                if let Some(r) = crate::dialect::dev_container(config, spec).await? {
                    return Ok(Some(format!(
                        "postgres://phurax:{}@{}:{}/phurax",
                        r.require_secret("postgres")?,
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

// ------------------------------------------------------------------ outbox

const OUTBOX_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_outbox (
    id BIGSERIAL PRIMARY KEY,
    topic TEXT NOT NULL,
    msg_key BYTEA,
    trace JSONB NOT NULL DEFAULT '[]',
    payload BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error TEXT,
    message_id TEXT NOT NULL DEFAULT gen_random_uuid()::text
)";

/// Tables created before message ids existed.
const OUTBOX_ADD_MESSAGE_ID: &str = "ALTER TABLE phurax_outbox
ADD COLUMN IF NOT EXISTS message_id TEXT NOT NULL DEFAULT gen_random_uuid()::text";

const OUTBOX_INSERT: &str =
    "INSERT INTO phurax_outbox (topic, msg_key, trace, payload, message_id, next_attempt_at)
VALUES ($1, $2, $3::jsonb, $4, $5, now() + make_interval(secs => $6))";

const OUTBOX_CLAIM: &str =
    "SELECT id, topic, msg_key, trace::text AS trace, payload, attempts, message_id FROM phurax_outbox
WHERE next_attempt_at <= now() AND attempts < $2
ORDER BY id
LIMIT $1
FOR UPDATE SKIP LOCKED";

const OUTBOX_DONE: &str = "DELETE FROM phurax_outbox WHERE id = ANY($1)";

const OUTBOX_FAILED: &str = "UPDATE phurax_outbox
SET attempts = attempts + 1,
    next_attempt_at = now() + make_interval(secs => $2),
    last_error = $3
WHERE id = $1";

const OUTBOX_BACKLOG: &str = "SELECT
    count(*) FILTER (WHERE attempts < $1) AS pending,
    count(*) FILTER (WHERE attempts >= $1) AS failed,
    COALESCE(EXTRACT(EPOCH FROM now() - min(created_at) FILTER (WHERE attempts < $1)), 0)::float8 AS oldest
FROM phurax_outbox";

const OUTBOX_ENTRIES: &str = "SELECT id, topic, message_id, attempts, length(payload) AS payload_bytes, last_error,
        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,
        to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS next_attempt_at
 FROM phurax_outbox ORDER BY id LIMIT $1";

/// Records an outbox message in the caller's transaction.
pub async fn write_outbox(conn: &mut Connection, record: OutboxRecord<'_>) -> Result<()> {
    sqlx::query(OUTBOX_INSERT)
        .bind(record.topic)
        .bind(record.key)
        .bind(record.trace)
        .bind(record.payload)
        .bind(record.message_id)
        .bind(record.delay_secs)
        .execute(conn)
        .await
        .map_err(Error::internal)?;
    Ok(())
}

/// The claimed rows the relay may send (see `outbox_in_order`). The plain
/// read also sees the rows other relays hold. Rows left out stay locked
/// until the batch ends.
async fn in_order(
    tx: &mut PgConnection,
    rows: Vec<OutboxRow>,
    max_attempts: i32,
) -> Result<Vec<OutboxRow>> {
    let n = outbox_ordered_count(&rows);
    if n == 0 {
        return Ok(rows);
    }
    let sql = format!(
        "SELECT id FROM phurax_outbox WHERE attempts < $1 AND {} ORDER BY id LIMIT $2",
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
    tx: sqlx::Transaction<'static, Postgres>,
    rows: Vec<OutboxRow>,
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        sqlx::query(OUTBOX_FAILED)
            .bind(id)
            .bind(retry_after_secs)
            .bind(error)
            .execute(&mut *self.tx)
            .await
            .map_err(Error::internal)?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        if !sent.is_empty() {
            sqlx::query(OUTBOX_DONE)
                .bind(sent)
                .execute(&mut *self.tx)
                .await
                .map_err(Error::internal)?;
        }
        self.tx.commit().await.map_err(Error::internal)
    }
}

#[async_trait]
impl OutboxStore for Db {
    async fn create_outbox(&self) -> Result<()> {
        create_tables(self.pool(), &[OUTBOX_CREATE, OUTBOX_ADD_MESSAGE_ID]).await
    }

    async fn claim_outbox(&self, limit: i64, max_attempts: i32) -> Result<Box<dyn OutboxBatch>> {
        let mut tx = self.pool().begin().await.map_err(Error::internal)?;
        let rows = sqlx::query(OUTBOX_CLAIM)
            .bind(limit)
            .bind(max_attempts)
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
            .fetch_one(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(Backlog {
            pending: row.get("pending"),
            failed: row.get("failed"),
            oldest_pending_age_secs: row.get("oldest"),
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
                payload_bytes: r.get::<Option<i32>, _>("payload_bytes").unwrap_or(0),
                created_at: r.get("created_at"),
                next_attempt_at: r.get("next_attempt_at"),
                last_error: r.get("last_error"),
            })
            .collect())
    }
}

// ------------------------------------------------------------- idempotency

const PROCESSED_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_processed_messages (
    consumer TEXT NOT NULL,
    message_id TEXT NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, message_id)
)";

const PROCESSED_INDEX: &str = "CREATE INDEX IF NOT EXISTS phurax_processed_messages_at
ON phurax_processed_messages (processed_at)";

const PROCESSED_CLAIM: &str = "INSERT INTO phurax_processed_messages (consumer, message_id)
VALUES ($1, $2) ON CONFLICT DO NOTHING";

const PROCESSED_PURGE: &str = "DELETE FROM phurax_processed_messages
WHERE ctid IN (SELECT ctid FROM phurax_processed_messages
               WHERE processed_at < now() - make_interval(hours => $1) LIMIT $2)";

/// Records in the caller's transaction that `consumer` handled `message_id`:
/// `true` the first time.
pub async fn claim_message(
    conn: &mut PgConnection,
    consumer: &str,
    message_id: &str,
) -> Result<bool> {
    let done = sqlx::query(PROCESSED_CLAIM)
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
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM phurax_processed_messages WHERE consumer = $1 AND message_id = $2)",
        )
        .bind(consumer)
        .bind(message_id)
        .fetch_one(self.pool())
        .await
        .map_err(Error::internal)
    }

    async fn purge_processed(&self, hours: i64, limit: i64) -> Result<u64> {
        let done = sqlx::query(PROCESSED_PURGE)
            .bind(hours as i32)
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
    name TEXT PRIMARY KEY,
    locked_until TIMESTAMPTZ NOT NULL,
    locked_at TIMESTAMPTZ NOT NULL,
    locked_by TEXT NOT NULL
)";

const LOCK_ACQUIRE: &str = "INSERT INTO phurax_job_locks AS l (name, locked_until, locked_at, locked_by)
VALUES ($1, now() + make_interval(secs => $2), now(), $3)
ON CONFLICT (name) DO UPDATE
    SET locked_until = EXCLUDED.locked_until, locked_at = EXCLUDED.locked_at, locked_by = EXCLUDED.locked_by
    WHERE l.locked_until <= now()
RETURNING name";

const LOCK_RELEASE: &str = "UPDATE phurax_job_locks
SET locked_until = GREATEST(locked_at + make_interval(secs => $2), now())
WHERE name = $1 AND locked_by = $3";

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        create_tables(self.pool(), &[LOCKS_CREATE]).await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        let got: Option<String> = sqlx::query_scalar(LOCK_ACQUIRE)
            .bind(job)
            .bind(at_most_secs)
            .bind(owner)
            .fetch_optional(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(got.is_some())
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        sqlx::query(LOCK_RELEASE)
            .bind(job)
            .bind(at_least_secs)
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
    roles TEXT[] NOT NULL DEFAULT '{}',
    permissions TEXT[] NOT NULL DEFAULT '{}',
    tenant TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ
)";

macro_rules! select_keys {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at, revoked_at IS NOT NULL AS revoked
FROM phurax_api_keys ",
            $tail
        )
    };
}

fn key_row(r: &sqlx::postgres::PgRow) -> ApiKeyRecord {
    ApiKeyRecord {
        id: r.get("id"),
        name: r.get("name"),
        secret_hash: r.get("secret_hash"),
        subject: r.get("subject"),
        roles: r.get("roles"),
        permissions: r.get("permissions"),
        tenant: r.get("tenant"),
        expires_at: r.get("expires_at"),
        revoked: r.get("revoked"),
    }
}

#[async_trait]
impl ApiKeyStore for Db {
    async fn create_api_keys(&self) -> Result<()> {
        create_tables(self.pool(), &[KEYS_CREATE]).await
    }

    async fn insert_api_key(&self, k: &ApiKeyRecord, expires_in_secs: Option<i64>) -> Result<()> {
        sqlx::query(
            "INSERT INTO phurax_api_keys (id, name, secret_hash, subject, roles, permissions, tenant, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8::bigint IS NULL THEN NULL ELSE now() + make_interval(secs => $8::bigint) END)",
        )
        .bind(&k.id)
        .bind(&k.name)
        .bind(&k.secret_hash)
        .bind(&k.subject)
        .bind(&k.roles)
        .bind(&k.permissions)
        .bind(&k.tenant)
        .bind(expires_in_secs)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(())
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE phurax_api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(self.pool())
        .await
        .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        let rows = sqlx::query(select_keys!("ORDER BY created_at"))
            .fetch_all(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(rows.iter().map(key_row).collect())
    }

    async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        let row = sqlx::query(select_keys!("WHERE id = $1"))
            .bind(id)
            .fetch_optional(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(row.as_ref().map(key_row))
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        sqlx::query("UPDATE phurax_api_keys SET last_used_at = now() WHERE id = $1")
            .bind(id)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(())
    }
}

const SUBJECT_KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_subject_keys (subject VARCHAR(255) PRIMARY KEY, wrapped_key TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())";

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        create_tables(self.pool(), &[SUBJECT_KEYS_CREATE]).await
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT wrapped_key FROM phurax_subject_keys WHERE subject = $1")
            .bind(subject)
            .fetch_optional(self.pool())
            .await
            .map_err(Error::internal)?;
        row.map(|r| r.try_get::<String, _>(0).map_err(Error::internal))
            .transpose()
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let done = sqlx::query("INSERT INTO phurax_subject_keys (subject, wrapped_key) VALUES ($1, $2) ON CONFLICT (subject) DO NOTHING")
            .bind(subject)
            .bind(wrapped)
            .execute(self.pool())
            .await
            .map_err(Error::internal)?;
        Ok(done.rows_affected() == 1)
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM phurax_subject_keys WHERE subject = $1")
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

    #[test]
    fn quotes_identifiers() {
        assert_eq!(Postgres::quote("users"), "\"users\"");
        assert_eq!(Postgres::quote("app.users"), "\"app\".\"users\"");
        assert_eq!(Postgres::quote("we\"ird"), "\"we\"\"ird\"");
    }
    /// The tenant filter compares under `"C"` as well, so a column with a
    /// nondeterministic (case- or accent-insensitive) collation does not
    /// let `ACME` see the rows of `acme`.
    #[test]
    fn tenant_filter_is_exact_whatever_the_collation() {
        assert_eq!(
            Postgres::exact_eq("\"tenant\"", 2),
            "(\"tenant\" = $2 AND \"tenant\" = $2 COLLATE \"C\")"
        );
        assert_eq!(Postgres::EXACT_EQ_BINDS, 1);
    }
}

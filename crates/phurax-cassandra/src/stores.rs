//! The tables the framework keeps: cluster locks, API keys and subject keys. (No outbox
//! and no handled-messages table: both need transactions.)

use async_trait::async_trait;
use phurax_core::db::{ApiKeyRecord, ApiKeyStore, LockStore, SubjectKeyStore};
use phurax_core::{Error, Result};
use scylla::value::CqlTimestamp;

use crate::{Db, Row};

// ------------------------------------------------------------ cluster lock
//
// `locked_until` decides (milliseconds, on the clock of the coordinating
// node); the TTL only removes rows nobody released. Every change is a
// conditional write, so two instances never both take a lock.

const LOCKS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_job_locks (
    name text PRIMARY KEY,
    locked_by text,
    locked_at timestamp,
    locked_until timestamp
)";

const LOCK_INSERT: &str = "INSERT INTO phurax_job_locks (name, locked_by, locked_at, locked_until)
VALUES (?, ?, ?, ?) IF NOT EXISTS USING TTL ?";

/// Takes over an expired lock, if nobody changed it since it was read.
const LOCK_TAKE_OVER: &str = "UPDATE phurax_job_locks USING TTL ?
SET locked_by = ?, locked_at = ?, locked_until = ? WHERE name = ? IF locked_until = ?";

const LOCK_READ: &str =
    "SELECT locked_by, locked_at, locked_until FROM phurax_job_locks WHERE name = ?";

/// Keeps a released lock until `at_least` has passed.
const LOCK_KEEP: &str = "UPDATE phurax_job_locks USING TTL ?
SET locked_by = ?, locked_at = ?, locked_until = ? WHERE name = ? IF locked_by = ? AND locked_at = ?";

const LOCK_DELETE: &str =
    "DELETE FROM phurax_job_locks WHERE name = ? IF locked_by = ? AND locked_at = ?";

/// Cassandra's largest TTL: 20 years.
const MAX_TTL: i64 = 630_720_000;

/// Seconds as whole milliseconds, rounded up.
fn millis(secs: f64) -> i64 {
    if secs.is_finite() && secs > 0.0 {
        (secs * 1000.0).ceil().min(MAX_TTL as f64 * 1000.0) as i64
    } else {
        0
    }
}

/// A TTL that outlives `ms` (whole seconds, rounded up, plus one).
fn ttl(ms: i64) -> i32 {
    ((ms.max(0) + 999) / 1000 + 1).clamp(1, MAX_TTL) as i32
}

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        self.ddl(LOCKS_CREATE).await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        let hold = millis(at_most_secs);
        // A lock that expires between reading and taking it over makes the
        // conditional write fail; then the row is gone and the insert works.
        for _ in 0..3 {
            let now = self.server_now().await?;
            let until = CqlTimestamp(now + hold);
            let (applied, row) = self
                .lwt(
                    LOCK_INSERT,
                    (job, owner, CqlTimestamp(now), until, ttl(hold)),
                )
                .await?;
            if applied {
                return Ok(true);
            }
            let held: Option<CqlTimestamp> = row.get("locked_until")?;
            if held.is_some_and(|h| h.0 > now) {
                return Ok(false);
            }
            let (applied, _) = self
                .lwt(
                    LOCK_TAKE_OVER,
                    (ttl(hold), owner, CqlTimestamp(now), until, job, held),
                )
                .await?;
            if applied {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        let Some(row) = self.first(LOCK_READ, (job,)).await? else {
            return Ok(());
        };
        let by: Option<String> = row.get("locked_by")?;
        let at: Option<CqlTimestamp> = row.get("locked_at")?;
        let (Some(by), Some(at)) = (by, at) else {
            return Ok(());
        };
        if by != owner {
            // Another owner's lock (ours expired and was taken): not ours to end.
            return Ok(());
        }
        let now = self.server_now().await?;
        let until = at.0 + millis(at_least_secs);
        if until <= now {
            self.lwt(LOCK_DELETE, (job, owner, at)).await?;
        } else {
            self.lwt(
                LOCK_KEEP,
                (
                    ttl(until - now),
                    owner,
                    at,
                    CqlTimestamp(until),
                    job,
                    owner,
                    at,
                ),
            )
            .await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- API keys

const KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_api_keys (
    id text PRIMARY KEY,
    name text,
    secret_hash text,
    subject text,
    roles list<text>,
    permissions list<text>,
    tenant text,
    created_at timestamp,
    expires_at timestamp,
    revoked_at timestamp,
    last_used_at timestamp
)";

const KEYS_INSERT: &str = "INSERT INTO phurax_api_keys
(id, name, secret_hash, subject, roles, permissions, tenant, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) IF NOT EXISTS";

const KEYS_SELECT: &str = "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    created_at, expires_at, revoked_at FROM phurax_api_keys";

const KEYS_SELECT_ONE: &str = "SELECT id, name, secret_hash, subject, roles, permissions, tenant,
    created_at, expires_at, revoked_at FROM phurax_api_keys WHERE id = ?";

/// Only an existing, unrevoked key (`secret_hash` as read: an `UPDATE` must
/// not create a row).
const KEYS_REVOKE: &str = "UPDATE phurax_api_keys SET revoked_at = toTimestamp(now())
WHERE id = ? IF revoked_at = null AND secret_hash = ?";

const KEYS_TOUCH: &str =
    "UPDATE phurax_api_keys SET last_used_at = toTimestamp(now()) WHERE id = ?";

/// A stored key, or `None` for a row without a secret (left by a `touch`
/// of a key that does not exist).
fn key_row(r: &Row) -> Result<Option<(ApiKeyRecord, i64)>> {
    let Some(secret_hash) = r.get::<Option<String>>("secret_hash")? else {
        return Ok(None);
    };
    let text = |c: &str| r.get::<Option<String>>(c).map(Option::unwrap_or_default);
    let list = |c: &str| {
        r.get::<Option<Vec<String>>>(c)
            .map(Option::unwrap_or_default)
    };
    let created: Option<CqlTimestamp> = r.get("created_at")?;
    let expires: Option<CqlTimestamp> = r.get("expires_at")?;
    let revoked: Option<CqlTimestamp> = r.get("revoked_at")?;
    Ok(Some((
        ApiKeyRecord {
            id: r.get("id")?,
            name: text("name")?,
            secret_hash,
            subject: text("subject")?,
            roles: list("roles")?,
            permissions: list("permissions")?,
            tenant: r.get("tenant")?,
            expires_at: expires.map(|t| t.0.div_euclid(1000)),
            revoked: revoked.is_some(),
        },
        created.map_or(0, |t| t.0),
    )))
}

#[async_trait]
impl ApiKeyStore for Db {
    async fn create_api_keys(&self) -> Result<()> {
        self.ddl(KEYS_CREATE).await
    }

    async fn insert_api_key(&self, k: &ApiKeyRecord, expires_in_secs: Option<i64>) -> Result<()> {
        let now = self.server_now().await?;
        let expires =
            expires_in_secs.map(|s| CqlTimestamp(now.saturating_add(s.saturating_mul(1000))));
        let (applied, _) = self
            .lwt(
                KEYS_INSERT,
                (
                    &k.id,
                    &k.name,
                    &k.secret_hash,
                    &k.subject,
                    &k.roles,
                    &k.permissions,
                    &k.tenant,
                    CqlTimestamp(now),
                    expires,
                ),
            )
            .await?;
        if !applied {
            // Never overwrite a key: its secret would change.
            return Err(Error::conflict("resource already exists"));
        }
        Ok(())
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let Some(row) = self.first(KEYS_SELECT_ONE, (id,)).await? else {
            return Ok(false);
        };
        let Some((key, _)) = key_row(&row)? else {
            return Ok(false);
        };
        if key.revoked {
            return Ok(false);
        }
        // Seen by every datacenter's next read (F-023).
        Ok(self
            .lwt_everywhere(KEYS_REVOKE, (id, &key.secret_hash))
            .await?
            .0)
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        let mut keys = Vec::new();
        for row in self.rows(KEYS_SELECT, ()).await? {
            if let Some(k) = key_row(&row)? {
                keys.push(k);
            }
        }
        keys.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.id.cmp(&b.0.id)));
        Ok(keys.into_iter().map(|(k, _)| k).collect())
    }

    async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        match self.first(KEYS_SELECT_ONE, (id,)).await? {
            Some(row) => Ok(key_row(&row)?.map(|(k, _)| k)),
            None => Ok(None),
        }
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        self.run(KEYS_TOUCH, (id,)).await?;
        Ok(())
    }
}

// ------------------------------------------------------------ subject keys
//
// Conditional writes (Paxos at SERIAL, across datacenters): of two instances
// creating a key for the same subject, exactly one succeeds; a delete is
// seen by every later read.

const SUBJECT_KEYS_CREATE: &str = "CREATE TABLE IF NOT EXISTS phurax_subject_keys (
    subject text PRIMARY KEY,
    wrapped_key text,
    created_at timestamp
)";

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        self.ddl(SUBJECT_KEYS_CREATE).await
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        // The delete is a conditional write acknowledged by a quorum in
        // every datacenter: a read at LOCAL_QUORUM after it no longer sees
        // the key, wherever it runs.
        match self
            .first(
                "SELECT wrapped_key FROM phurax_subject_keys WHERE subject = ?",
                (subject,),
            )
            .await?
        {
            Some(row) => row.get::<Option<String>>("wrapped_key"),
            None => Ok(None),
        }
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let now = self.server_now().await?;
        Ok(self
            .lwt(
                "INSERT INTO phurax_subject_keys (subject, wrapped_key, created_at) \
                 VALUES (?, ?, ?) IF NOT EXISTS",
                (subject, wrapped, CqlTimestamp(now)),
            )
            .await?
            .0)
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        // Seen by every datacenter's next read (F-023).
        Ok(self
            .lwt_everywhere(
                "DELETE FROM phurax_subject_keys WHERE subject = ? IF EXISTS",
                (subject,),
            )
            .await?
            .0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttls_outlive_the_lock() {
        assert_eq!(millis(0.2), 200);
        assert_eq!(millis(-1.0), 0);
        assert_eq!(millis(f64::NAN), 0);
        assert_eq!(ttl(200), 2);
        assert_eq!(ttl(0), 1);
        assert_eq!(ttl(30_000), 31);
        assert_eq!(ttl(i64::MAX / 2), MAX_TTL as i32);
    }
}

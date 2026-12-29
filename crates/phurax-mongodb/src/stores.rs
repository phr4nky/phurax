//! The collections the framework keeps: outbox, handled messages, cluster
//! locks and API keys. Times come from the database clock (`$$NOW`,
//! `$currentDate`) and are stored as BSON dates.

use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::bson::spec::BinarySubtype;
use mongodb::bson::{Binary, Bson, DateTime, Document, doc, oid::ObjectId};
use mongodb::options::{IndexOptions, ReturnDocument};
use mongodb::{ClientSession, Collection, Database, IndexModel};
use phurax_core::db::{
    ApiKeyRecord, ApiKeyStore, Backlog, LockStore, OutboxBatch, OutboxEntry, OutboxRecord,
    OutboxRow, OutboxStore, ProcessedStore, SubjectKeyStore, format_utc_millis, outbox_in_order,
    outbox_ordered_count,
};
use phurax_core::{BoxFuture, Error, Result};

use crate::{Db, commit, internal, is_duplicate, is_transient, start_transaction};

const OUTBOX: &str = "phurax_outbox";
const COUNTERS: &str = "phurax_counters";
const PROCESSED: &str = "phurax_processed_messages";
const LOCKS: &str = "phurax_job_locks";
const KEYS: &str = "phurax_api_keys";
const SUBJECT_KEYS: &str = "phurax_subject_keys";

/// How long the relay holds claimed outbox messages without renewing the
/// lease. A batch renews it every third of this while it is alive, so a
/// pass that takes longer (a slow webhook, a task near `tasks.timeout_secs`)
/// keeps its messages: another relay never sends them at the same time.
const LEASE_MILLIS: i64 = 60_000;

/// How long `run_once` retries a claim that conflicts with a concurrent
/// transaction for the same message.
const CLAIM_RETRY_LIMIT: Duration = Duration::from_secs(300);

fn millis(secs: f64) -> i64 {
    if secs.is_finite() {
        (secs * 1000.0).round().clamp(0.0, i64::MAX as f64) as i64
    } else {
        0
    }
}

fn binary(bytes: &[u8]) -> Bson {
    Bson::Binary(Binary {
        subtype: BinarySubtype::Generic,
        bytes: bytes.to_vec(),
    })
}

fn bytes_of(doc: &Document, key: &str) -> Option<Vec<u8>> {
    match doc.get(key) {
        Some(Bson::Binary(b)) => Some(b.bytes.clone()),
        _ => None,
    }
}

fn int_of(doc: &Document, key: &str) -> i64 {
    match doc.get(key) {
        Some(Bson::Int32(n)) => i64::from(*n),
        Some(Bson::Int64(n)) => *n,
        Some(Bson::Double(n)) => *n as i64,
        _ => 0,
    }
}

fn str_of(doc: &Document, key: &str) -> Option<String> {
    match doc.get(key) {
        Some(Bson::String(s)) => Some(s.clone()),
        _ => None,
    }
}

fn millis_of(doc: &Document, key: &str) -> Option<i64> {
    match doc.get(key) {
        Some(Bson::DateTime(t)) => Some(t.timestamp_millis()),
        _ => None,
    }
}

fn malformed(collection: &str) -> Error {
    Error::internal(anyhow::anyhow!("malformed document in {collection}"))
}

/// The database a session's client was built for (its default database,
/// set from `db.url` by [`Db::connect`]).
fn session_database(session: &ClientSession) -> Result<Database> {
    session.client().default_database().ok_or_else(|| {
        Error::internal(anyhow::anyhow!(
            "the session's client has no default database: create it with phurax_mongodb::Db::connect"
        ))
    })
}

/// Creates an index; an equal existing index is fine. Concurrent creation
/// of the same index by several instances is retried once.
async fn ensure_index(coll: &Collection<Document>, keys: Document, name: &str) -> Result<()> {
    let model = IndexModel::builder()
        .keys(keys)
        .options(IndexOptions::builder().name(name.to_string()).build())
        .build();
    let mut attempt = 0;
    loop {
        match coll.create_index(model.clone()).await {
            Ok(_) => return Ok(()),
            Err(_) if attempt < 2 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(internal(e)),
        }
    }
}

// ------------------------------------------------------------------ outbox

/// The next outbox id, from a counter document. Runs outside the caller's
/// transaction, so concurrent publishers do not conflict on the counter;
/// ids of rolled-back transactions are skipped.
async fn next_outbox_id(database: &Database) -> Result<i64> {
    let counters: Collection<Document> = database.collection(COUNTERS);
    let mut attempt = 0;
    loop {
        let r = counters
            .find_one_and_update(doc! { "_id": OUTBOX }, doc! { "$inc": { "seq": 1_i64 } })
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await;
        match r {
            Ok(Some(d)) => return Ok(int_of(&d, "seq")),
            Ok(None) => return Err(malformed(COUNTERS)),
            // Two first upserts at once: the loser sees the document now.
            Err(e) if is_duplicate(&e) && attempt < 3 => attempt += 1,
            Err(e) => return Err(internal(e)),
        }
    }
}

/// Records an outbox message in the caller's transaction.
pub async fn write_outbox(conn: &mut ClientSession, record: OutboxRecord<'_>) -> Result<()> {
    let database = session_database(conn)?;
    let id = next_outbox_id(&database).await?;
    let key = record.key.map(binary).unwrap_or(Bson::Null);
    // An upsert of a fresh id inserts; `$currentDate` takes the database
    // clock. Values in `$setOnInsert` are literals.
    database
        .collection::<Document>(OUTBOX)
        .update_one(
            doc! { "_id": id },
            doc! {
                "$setOnInsert": {
                    "topic": record.topic,
                    "key": key,
                    "trace": record.trace,
                    "payload": binary(record.payload),
                    "attempts": 0_i32,
                    "last_error": Bson::Null,
                    "message_id": record.message_id,
                },
                "$currentDate": { "created_at": true, "next_attempt_at": true },
            },
        )
        .upsert(true)
        .session(&mut *conn)
        .await
        .map_err(crate::write_error)?;
    if record.delay_secs > 0.0 {
        // Due later, by the database clock (a pipeline update reads `$$NOW`).
        database
            .collection::<Document>(OUTBOX)
            .update_one(
                doc! { "_id": id },
                vec![doc! { "$set": {
                    "next_attempt_at": { "$add": ["$$NOW", millis(record.delay_secs)] },
                } }],
            )
            .session(conn)
            .await
            .map_err(crate::write_error)?;
    }
    Ok(())
}

/// Outbox documents leased by one relay pass under `token`.
struct Batch {
    coll: Collection<Document>,
    token: ObjectId,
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

/// Extends the lease of the documents under `token` every third of
/// `lease_millis`, until aborted.
fn renew_lease(
    coll: Collection<Document>,
    token: ObjectId,
    lease_millis: i64,
) -> tokio::task::JoinHandle<()> {
    let every = Duration::from_millis((lease_millis / 3).max(1) as u64);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        loop {
            tick.tick().await;
            let renewed = coll
                .update_many(
                    doc! { "lease": token },
                    vec![doc! { "$set": {
                        "lease_until": { "$add": ["$$NOW", lease_millis] },
                    } }],
                )
                .await;
            if let Err(e) = renewed {
                tracing::warn!(error = %e, "outbox: lease not renewed; another relay may send these messages when it ends");
            }
        }
    })
}

#[async_trait]
impl OutboxBatch for Batch {
    fn rows(&self) -> &[OutboxRow] {
        &self.rows
    }

    async fn failed(&mut self, id: i64, retry_after_secs: f64, error: &str) -> Result<()> {
        self.coll
            .update_one(
                doc! { "_id": id, "lease": self.token },
                vec![
                    doc! { "$set": {
                        "attempts": { "$add": ["$attempts", 1_i32] },
                        "next_attempt_at": { "$add": ["$$NOW", millis(retry_after_secs)] },
                        // `$literal`: a message starting with `$` is not a field path.
                        "last_error": { "$literal": error },
                    } },
                    doc! { "$unset": ["lease", "lease_until"] },
                ],
            )
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sent: &[i64]) -> Result<()> {
        self.done = true;
        self.stop_renewing();
        if !sent.is_empty() {
            self.coll
                .delete_many(doc! { "_id": { "$in": sent }, "lease": self.token })
                .await
                .map_err(internal)?;
        }
        if !self.rows.is_empty() {
            release(&self.coll, self.token).await?;
        }
        Ok(())
    }
}

impl Drop for Batch {
    /// A batch dropped without `finish` gives its messages back at once,
    /// instead of when the lease ends.
    fn drop(&mut self) {
        self.stop_renewing();
        if self.done || self.rows.is_empty() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let coll = self.coll.clone();
            let token = self.token;
            rt.spawn(async move {
                if let Err(e) = release(&coll, token).await {
                    tracing::debug!(error = %e, "outbox lease not released; it expires");
                }
            });
        }
    }
}

async fn release(coll: &Collection<Document>, token: ObjectId) -> Result<()> {
    coll.update_many(
        doc! { "lease": token },
        doc! { "$unset": { "lease": "", "lease_until": "" } },
    )
    .await
    .map_err(internal)?;
    Ok(())
}

fn outbox_row(d: &Document) -> Result<OutboxRow> {
    Ok(OutboxRow {
        id: match d.get("_id") {
            Some(Bson::Int64(n)) => *n,
            _ => return Err(malformed(OUTBOX)),
        },
        topic: str_of(d, "topic").ok_or_else(|| malformed(OUTBOX))?,
        key: bytes_of(d, "key"),
        trace: str_of(d, "trace").unwrap_or_else(|| "[]".into()),
        payload: bytes_of(d, "payload").ok_or_else(|| malformed(OUTBOX))?,
        attempts: int_of(d, "attempts") as i32,
        message_id: str_of(d, "message_id").ok_or_else(|| malformed(OUTBOX))?,
    })
}

/// Leases up to `limit` due outbox documents for `lease_millis`, renewed
/// while the batch is alive.
pub(crate) async fn claim_outbox(
    db: &Db,
    limit: i64,
    max_attempts: i32,
    lease_millis: i64,
) -> Result<Box<dyn OutboxBatch>> {
    let coll = db.collection::<Document>(OUTBOX);
    let token = ObjectId::new();
    // Due, not given up, and not leased by another relay (or its lease
    // ended). Each document is leased atomically, so two relays never
    // get the same one.
    let filter = doc! {
        "attempts": { "$lt": max_attempts },
        "$expr": { "$and": [
            { "$lte": ["$next_attempt_at", "$$NOW"] },
            { "$lte": [{ "$ifNull": ["$lease_until", DateTime::from_millis(0)] }, "$$NOW"] },
        ] },
    };
    let lease = vec![doc! { "$set": {
        "lease": token,
        "lease_until": { "$add": ["$$NOW", lease_millis] },
    } }];
    let mut batch = Batch {
        coll: coll.clone(),
        token,
        rows: Vec::new(),
        done: false,
        renew: None,
    };
    while (batch.rows.len() as i64) < limit {
        let claimed = coll
            .find_one_and_update(filter.clone(), lease.clone())
            .sort(doc! { "_id": 1 })
            .projection(doc! { "lease": 0, "lease_until": 0 })
            .return_document(ReturnDocument::After)
            .await
            .map_err(internal)?;
        match claimed {
            Some(d) => batch.rows.push(outbox_row(&d)?),
            None => break,
        }
    }
    let n = outbox_ordered_count(&batch.rows) as i64;
    if n > 0 {
        // The oldest pending ordered documents, whoever leases them.
        let head: Vec<Document> = coll
            .find(doc! {
                "attempts": { "$lt": max_attempts },
                "topic": { "$not": independent_prefixes(), "$ne": "phurax.mail" },
            })
            .sort(doc! { "_id": 1 })
            .limit(n)
            .projection(doc! { "_id": 1 })
            .await
            .map_err(internal)?
            .try_collect()
            .await
            .map_err(internal)?;
        let head: Vec<i64> = head
            .iter()
            .filter_map(|d| match d.get("_id") {
                Some(Bson::Int64(id)) => Some(*id),
                _ => None,
            })
            .collect();
        let (keep, left) = outbox_in_order(std::mem::take(&mut batch.rows), &head);
        batch.rows = keep;
        if !left.is_empty() {
            // Not sent in this pass: give them back at once.
            coll.update_many(
                doc! { "_id": { "$in": left }, "lease": token },
                doc! { "$unset": { "lease": "", "lease_until": "" } },
            )
            .await
            .map_err(internal)?;
        }
    }
    if !batch.rows.is_empty() {
        batch.renew = Some(renew_lease(coll, token, lease_millis));
    }
    Ok(Box::new(batch))
}

/// Topics of independent documents (see `phurax_core::db::outbox_ordered`)
/// besides `phurax.mail`: webhook deliveries and tasks (case-sensitive).
fn independent_prefixes() -> Bson {
    Bson::RegularExpression(mongodb::bson::Regex {
        pattern: r"^phurax\.(webhooks|tasks)\.".into(),
        options: String::new(),
    })
}

#[async_trait]
impl OutboxStore for Db {
    async fn create_outbox(&self) -> Result<()> {
        let coll = self.collection::<Document>(OUTBOX);
        ensure_index(&coll, doc! { "next_attempt_at": 1 }, "next_attempt_at").await?;
        ensure_index(&coll, doc! { "lease": 1 }, "lease").await
    }

    async fn claim_outbox(&self, limit: i64, max_attempts: i32) -> Result<Box<dyn OutboxBatch>> {
        claim_outbox(self, limit, max_attempts, LEASE_MILLIS).await
    }

    async fn outbox_backlog(&self, max_attempts: i32) -> Result<Backlog> {
        let pending = doc! { "$lt": ["$attempts", max_attempts] };
        let mut cursor = self
            .collection::<Document>(OUTBOX)
            .aggregate([
                doc! { "$group": {
                    "_id": Bson::Null,
                    "pending": { "$sum": { "$cond": [pending.clone(), 1_i64, 0_i64] } },
                    "failed": { "$sum": { "$cond": [pending.clone(), 0_i64, 1_i64] } },
                    "oldest": { "$min": { "$cond": [pending, "$created_at", Bson::Null] } },
                } },
                doc! { "$project": {
                    "pending": 1,
                    "failed": 1,
                    "age": { "$cond": [
                        { "$eq": [{ "$type": "$oldest" }, "date"] },
                        { "$divide": [{ "$subtract": ["$$NOW", "$oldest"] }, 1000.0] },
                        0.0,
                    ] },
                } },
            ])
            .await
            .map_err(internal)?;
        let Some(d) = cursor.try_next().await.map_err(internal)? else {
            return Ok(Backlog::default());
        };
        Ok(Backlog {
            pending: int_of(&d, "pending"),
            failed: int_of(&d, "failed"),
            oldest_pending_age_secs: match d.get("age") {
                Some(Bson::Double(a)) => a.max(0.0),
                _ => int_of(&d, "age").max(0) as f64,
            },
        })
    }

    async fn outbox_entries(&self, limit: i64) -> Result<Vec<OutboxEntry>> {
        let cursor = self
            .collection::<Document>(OUTBOX)
            .aggregate([
                doc! { "$sort": { "_id": 1 } },
                doc! { "$limit": limit.max(1) },
                doc! { "$project": {
                    "topic": 1, "message_id": 1, "attempts": 1, "last_error": 1,
                    "created_at": 1, "next_attempt_at": 1,
                    "payload_bytes": { "$binarySize": "$payload" },
                } },
            ])
            .await
            .map_err(internal)?;
        let docs: Vec<Document> = cursor.try_collect().await.map_err(internal)?;
        docs.iter()
            .map(|d| {
                Ok(OutboxEntry {
                    id: match d.get("_id") {
                        Some(Bson::Int64(n)) => *n,
                        _ => return Err(malformed(OUTBOX)),
                    },
                    topic: str_of(d, "topic").unwrap_or_default(),
                    message_id: str_of(d, "message_id").unwrap_or_default(),
                    attempts: int_of(d, "attempts") as i32,
                    given_up: false,
                    payload_bytes: int_of(d, "payload_bytes") as i32,
                    created_at: format_utc_millis(millis_of(d, "created_at").unwrap_or(0)),
                    next_attempt_at: format_utc_millis(
                        millis_of(d, "next_attempt_at").unwrap_or(0),
                    ),
                    last_error: str_of(d, "last_error"),
                })
            })
            .collect()
    }
}

// ------------------------------------------------------------- idempotency

fn processed_key(consumer: &str, message_id: &str) -> Document {
    // Field order matters for equality on embedded documents: always c, m.
    doc! { "c": consumer, "m": message_id }
}

/// The claim itself: an upsert that inserts `{_id: {c, m}, at: $$NOW}` and
/// leaves an existing document unchanged. Unlike a plain insert, a
/// duplicate is not an error, so the transaction stays usable (MongoDB
/// aborts a transaction on a duplicate key error). A concurrent
/// transaction claiming the same pair makes this fail with a write
/// conflict (`TransientTransactionError`) instead of waiting.
async fn claim(
    database: &Database,
    session: &mut ClientSession,
    consumer: &str,
    message_id: &str,
) -> mongodb::error::Result<bool> {
    let r = database
        .collection::<Document>(PROCESSED)
        .update_one(
            doc! { "_id": processed_key(consumer, message_id) },
            vec![doc! { "$set": { "at": { "$ifNull": ["$at", "$$NOW"] } } }],
        )
        .upsert(true)
        .session(session)
        .await;
    match r {
        Ok(done) => Ok(done.upserted_id.is_some()),
        Err(e) if is_duplicate(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Records in the caller's transaction that `consumer` handled
/// `message_id`: `true` the first time, `false` if it was recorded before
/// (also earlier in the same transaction).
///
/// If another transaction is claiming the same message at the same moment,
/// this fails with `409 Conflict` (and MongoDB aborts the transaction):
/// retry the whole transaction.
pub async fn claim_message(
    conn: &mut ClientSession,
    consumer: &str,
    message_id: &str,
) -> Result<bool> {
    let database = session_database(conn)?;
    claim(&database, conn, consumer, message_id)
        .await
        .map_err(crate::write_error)
}

#[async_trait]
impl ProcessedStore for Db {
    async fn create_processed(&self) -> Result<()> {
        ensure_index(&self.collection(PROCESSED), doc! { "at": 1 }, "at").await
    }

    async fn processed_contains(&self, consumer: &str, message_id: &str) -> Result<bool> {
        let n = self
            .collection::<Document>(PROCESSED)
            .count_documents(doc! { "_id": processed_key(consumer, message_id) })
            .limit(1)
            .await
            .map_err(internal)?;
        Ok(n > 0)
    }

    async fn purge_processed(&self, hours: i64, limit: i64) -> Result<u64> {
        if limit <= 0 {
            return Ok(0);
        }
        let coll = self.collection::<Document>(PROCESSED);
        let age = hours.max(0).saturating_mul(3_600_000);
        let cursor = coll
            .find(doc! { "$expr": { "$lt": ["$at", { "$subtract": ["$$NOW", age] }] } })
            .projection(doc! { "_id": 1 })
            .limit(limit)
            .await
            .map_err(internal)?;
        let ids: Vec<Bson> = cursor
            .try_collect::<Vec<Document>>()
            .await
            .map_err(internal)?
            .into_iter()
            .filter_map(|mut d| d.remove("_id"))
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }
        let done = coll
            .delete_many(doc! { "_id": { "$in": ids } })
            .await
            .map_err(internal)?;
        Ok(done.deleted_count)
    }

    async fn run_once<'a>(
        &'a self,
        consumer: &'a str,
        message_id: &'a str,
        handler: BoxFuture<'a, Result<()>>,
    ) -> Result<bool> {
        let client = self.client();
        let database = self.database();
        let started = Instant::now();
        let mut backoff = Duration::from_millis(10);
        // The claim is retried (before the handler runs) while another
        // transaction holds the same message: until that one commits (then
        // the message exists: `false`) or aborts (then this one claims it).
        let mut session = loop {
            let mut session = start_transaction(&client).await?;
            match claim(&database, &mut session, consumer, message_id).await {
                Ok(true) => break session,
                Ok(false) => {
                    let _ = session.abort_transaction().await;
                    return Ok(false);
                }
                Err(e) if is_transient(&e) && started.elapsed() < CLAIM_RETRY_LIMIT => {
                    let _ = session.abort_transaction().await;
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_millis(500));
                }
                Err(e) if is_transient(&e) => {
                    return Err(Error::unavailable(
                        "the message is being handled by another instance; try again later",
                    ));
                }
                Err(e) => return Err(internal(e)),
            }
        };
        if let Err(e) = handler.await {
            let _ = session.abort_transaction().await;
            return Err(e);
        }
        commit(&mut session).await?;
        Ok(true)
    }
}

// ------------------------------------------------------------ cluster lock

#[async_trait]
impl LockStore for Db {
    async fn create_locks(&self) -> Result<()> {
        // One document per job under `_id`: no index needed. Creating the
        // collection up front keeps the first lock out of a catalog change.
        ensure_index(
            &self.collection(LOCKS),
            doc! { "locked_until": 1 },
            "locked_until",
        )
        .await
    }

    async fn try_lock(&self, job: &str, owner: &str, at_most_secs: f64) -> Result<bool> {
        // One atomic update of the job's document (created if missing):
        // if its lock has run out, it takes the new owner and a fresh
        // token; otherwise it stays as it is. The token shows who won.
        let token = ObjectId::new();
        let free = "$__free";
        let pick = |new: Bson, old: &str| doc! { "$cond": [free, new, old] };
        let update = vec![
            doc! { "$set": { "__free": { "$lte": [
                { "$ifNull": ["$locked_until", DateTime::from_millis(0)] },
                "$$NOW",
            ] } } },
            doc! { "$set": {
                "locked_until": pick(
                    doc! { "$add": ["$$NOW", millis(at_most_secs)] }.into(),
                    "$locked_until",
                ),
                "locked_at": pick("$$NOW".into(), "$locked_at"),
                // `$literal`: an owner starting with `$` is not a field path.
                "locked_by": pick(doc! { "$literal": owner }.into(), "$locked_by"),
                "token": pick(token.into(), "$token"),
            } },
            doc! { "$unset": "__free" },
        ];
        let coll = self.collection::<Document>(LOCKS);
        let mut attempt = 0;
        loop {
            let r = coll
                .find_one_and_update(doc! { "_id": job }, update.clone())
                .upsert(true)
                .return_document(ReturnDocument::After)
                .projection(doc! { "token": 1 })
                .await;
            match r {
                Ok(Some(d)) => return Ok(d.get_object_id("token").ok() == Some(token)),
                Ok(None) => return Ok(false),
                // Two first locks at once: the loser sees the document now.
                Err(e) if is_duplicate(&e) && attempt < 3 => attempt += 1,
                Err(e) => return Err(internal(e)),
            }
        }
    }

    async fn unlock(&self, job: &str, owner: &str, at_least_secs: f64) -> Result<()> {
        self.collection::<Document>(LOCKS)
            .update_one(
                doc! { "_id": job, "locked_by": owner },
                vec![doc! { "$set": { "locked_until": { "$max": [
                    { "$add": ["$locked_at", millis(at_least_secs)] },
                    "$$NOW",
                ] } } }],
            )
            .await
            .map_err(internal)?;
        Ok(())
    }
}

// ---------------------------------------------------------------- API keys

fn key_record(d: &Document) -> Result<ApiKeyRecord> {
    let strings = |key: &str| -> Vec<String> {
        match d.get(key) {
            Some(Bson::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => Vec::new(),
        }
    };
    Ok(ApiKeyRecord {
        id: str_of(d, "_id").ok_or_else(|| malformed(KEYS))?,
        name: str_of(d, "name").ok_or_else(|| malformed(KEYS))?,
        secret_hash: str_of(d, "secret_hash").ok_or_else(|| malformed(KEYS))?,
        subject: str_of(d, "subject").ok_or_else(|| malformed(KEYS))?,
        roles: strings("roles"),
        permissions: strings("permissions"),
        tenant: str_of(d, "tenant"),
        expires_at: millis_of(d, "expires_at").map(|ms| ms.div_euclid(1000)),
        revoked: millis_of(d, "revoked_at").is_some(),
    })
}

#[async_trait]
impl ApiKeyStore for Db {
    async fn create_api_keys(&self) -> Result<()> {
        ensure_index(
            &self.collection(KEYS),
            doc! { "created_at": 1 },
            "created_at",
        )
        .await
    }

    async fn insert_api_key(&self, k: &ApiKeyRecord, expires_in_secs: Option<i64>) -> Result<()> {
        let expires = match expires_in_secs {
            Some(s) => Bson::Document(doc! { "$add": ["$$NOW", s.saturating_mul(1000)] }),
            None => Bson::Null,
        };
        let literal = |v: Bson| doc! { "$literal": v };
        let new = doc! {
            "_id": literal(k.id.clone().into()),
            "name": literal(k.name.clone().into()),
            "secret_hash": literal(k.secret_hash.clone().into()),
            "subject": literal(k.subject.clone().into()),
            "roles": literal(k.roles.clone().into()),
            "permissions": literal(k.permissions.clone().into()),
            "tenant": literal(k.tenant.clone().map(Bson::String).unwrap_or(Bson::Null)),
            "created_at": "$$NOW",
            "expires_at": expires,
            "revoked_at": Bson::Null,
            "last_used_at": Bson::Null,
        };
        // An insert that can use `$$NOW`: the upsert creates the document;
        // an existing key keeps its document unchanged (and is reported).
        let done = self
            .collection::<Document>(KEYS)
            .update_one(
                doc! { "_id": &k.id },
                vec![doc! { "$replaceRoot": { "newRoot": { "$cond": [
                    { "$eq": [{ "$type": "$created_at" }, "missing"] },
                    new,
                    "$$ROOT",
                ] } } }],
            )
            .upsert(true)
            .await
            .map_err(crate::write_error)?;
        if done.upserted_id.is_none() {
            return Err(Error::conflict("an API key with this id exists"));
        }
        Ok(())
    }

    async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let done = self
            .collection::<Document>(KEYS)
            .update_one(
                doc! { "_id": id, "revoked_at": Bson::Null },
                vec![doc! { "$set": { "revoked_at": "$$NOW" } }],
            )
            .await
            .map_err(internal)?;
        Ok(done.modified_count == 1)
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        let cursor = self
            .collection::<Document>(KEYS)
            .find(doc! {})
            .sort(doc! { "created_at": 1, "_id": 1 })
            .await
            .map_err(internal)?;
        let docs: Vec<Document> = cursor.try_collect().await.map_err(internal)?;
        docs.iter().map(key_record).collect()
    }

    async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        self.collection::<Document>(KEYS)
            .find_one(doc! { "_id": id })
            .await
            .map_err(internal)?
            .as_ref()
            .map(key_record)
            .transpose()
    }

    async fn touch_api_key(&self, id: &str) -> Result<()> {
        self.collection::<Document>(KEYS)
            .update_one(
                doc! { "_id": id },
                vec![doc! { "$set": { "last_used_at": "$$NOW" } }],
            )
            .await
            .map_err(internal)?;
        Ok(())
    }
}

#[async_trait]
impl SubjectKeyStore for Db {
    async fn create_subject_keys(&self) -> Result<()> {
        // `_id` is the subject: unique without another index.
        Ok(())
    }

    async fn get_subject_key(&self, subject: &str) -> Result<Option<String>> {
        let found = self
            .collection::<Document>(SUBJECT_KEYS)
            .find_one(doc! { "_id": subject })
            .await
            .map_err(internal)?;
        Ok(found.and_then(|d| d.get_str("wrapped_key").ok().map(str::to_string)))
    }

    async fn insert_subject_key(&self, subject: &str, wrapped: &str) -> Result<bool> {
        let done = self
            .collection::<Document>(SUBJECT_KEYS)
            .update_one(
                doc! { "_id": subject },
                vec![doc! { "$set": {
                    "wrapped_key": { "$ifNull": ["$wrapped_key", { "$literal": wrapped }] },
                    "created_at": { "$ifNull": ["$created_at", "$$NOW"] },
                } }],
            )
            .upsert(true)
            .await;
        match done {
            Ok(done) => Ok(done.upserted_id.is_some()),
            // Two upserts of the same new subject: the other one won.
            Err(e) if crate::is_duplicate(&e) => Ok(false),
            Err(e) => Err(internal(e)),
        }
    }

    async fn delete_subject_key(&self, subject: &str) -> Result<bool> {
        let done = self
            .collection::<Document>(SUBJECT_KEYS)
            .delete_one(doc! { "_id": subject })
            .await
            .map_err(internal)?;
        Ok(done.deleted_count == 1)
    }
}

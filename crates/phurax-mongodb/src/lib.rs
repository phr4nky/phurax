//! MongoDB persistence for Phurax: client, entities, repositories, and the
//! collections the framework keeps (outbox, handled messages, cluster locks,
//! API keys).
//!
//! An application enables the `mongodb` feature of `phurax`; `phurax::db` is
//! then this crate:
//!
//! ```ignore
//! use phurax::db::bson::doc;
//!
//! #[derive(Entity, Serialize, Deserialize)]
//! #[entity(table = "users")]           // the collection
//! struct User { id: String, name: String, email: String }
//!
//! #[service]
//! struct UserService {
//!     #[inject]
//!     users: Repository<User>,
//! }
//!
//! // users.find_by_id(&id), users.list_all(), users.persist(&user),
//! // users.update(&user), users.delete_by_id(&id), users.count(),
//! // users.find(doc! { "email": email }).one()
//! // users.find(doc! { "age": { "$gte": 18 } }).sort(doc! { "name": 1 }).all()
//!
//! // Multi-tenant: mark the field with #[tenant]; then only
//! // docs.tenant(&tenant).list_all() etc. compile.
//! ```
//!
//! The primary key is stored as `_id` (the repository renames the `#[id]`
//! field on the way in and out); every other field keeps its name. Values are
//! stored as serde serializes them to BSON. In filters and sorts, refer to
//! the key as `_id`.
//!
//! Configuration:
//!
//! ```toml
//! [db]
//! url = "mongodb://user:pass@db.example:27017/app?replicaSet=rs0&tls=true"  # or mongodb+srv://…
//! password = "…"           # optional: replaces the password of the URL
//! max_connections = 10     # maximum pool size
//! # url omitted in dev/test: a Dev Service (mongo:8.0, single-node replica set)
//! ```
//!
//! The database is the one named in the URL (default `phurax`). In prod a
//! connection without verified TLS (`mongodb://` without `tls=true`,
//! `tls=false`, `tlsInsecure`, `tlsAllowInvalid…`) is refused unless
//! `allow_plaintext = true` in `[db]` (the network already encrypts).
//!
//! # Transactions need a replica set
//!
//! MongoDB has multi-document transactions only on a replica set or a
//! sharded cluster, not on a standalone server. [`Db::begin`], the
//! transactional outbox and idempotent consumers (`#[incoming(…, idempotent)]`)
//! need one; a single-node replica set is enough (the Dev Service is one).
//!
//! ```ignore
//! let mut tx = db.begin().await?;
//! db.collection::<Document>("orders").insert_one(order).session(&mut *tx).await?;
//! outbox.publish(&mut tx, "orders.placed", &event).await?;
//! tx.commit().await?;
//! ```
//!
//! # Filters and operator injection
//!
//! [`Repository::find`] takes a BSON filter document. Build it with `doc!`
//! and pass untrusted input only as *values*: `doc! { "email": email }`.
//! Never deserialize a filter from request JSON: a client could send
//! operators such as `{"$ne": null}`, `{"$where": …}` or `{"$regex": …}`
//! and read documents the query was not meant to return. A `String` value
//! is always compared literally, even if it starts with `$`. For
//! tenant-scoped entities the filter is combined with the tenant as
//! `{"$and": [filter, {tenant: …}]}`, so `$or` in the filter cannot widen
//! it to other tenants.
//!
//! # Points in time
//!
//! [`Timestamp`] (a `jiff::Timestamp`) is stored as a BSON `DateTime`, so
//! `$gt`/`$lt` and sorts compare times, not text. BSON keeps milliseconds:
//! a sub-millisecond part is truncated on write (towards the past, e.g.
//! `…12.3459Z` is stored as `…12.345Z`). Reading also accepts RFC 3339
//! strings, so documents written as text still load. In JSON responses a
//! `Timestamp` is RFC 3339 text. Filter with the value itself:
//!
//! ```ignore
//! #[derive(Entity, Serialize)]
//! #[entity(table = "events")]
//! struct Event { id: String, at: Timestamp, done: Option<Timestamp> }
//!
//! let since = Timestamp::now();
//! events.find(doc! { "at": { "$gt": since } }).sort(doc! { "at": 1 }).all()
//! ```
//!
//! Only entity fields of type `Timestamp` or `Option<Timestamp>` are stored
//! as `DateTime`; a `Timestamp` nested in another value (a `Vec`, a struct)
//! is stored as RFC 3339 text.
//!
//! # Limitations
//!
//! - No migrations: create indexes in code (`db.collection(..).create_index(..)`).
//!   A `db.migrations` directory is ignored (logged once at start).
//! - Idempotent consumers run the handler inside a transaction; MongoDB
//!   aborts transactions older than `transactionLifetimeLimitSeconds`
//!   (default 60 s), so a handler must finish within that time.
//! - The outbox relay leases claimed messages for 60 s; a relay pass that
//!   takes longer may see another relay send the same messages (consumers
//!   are idempotent by message id).

use std::any::TypeId;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::bson::{self as bson_crate, Bson, Document, doc};
use mongodb::options::{ClientOptions, Collation};
use mongodb::{Client, ClientSession, Collection, Database};
use phurax_core::db::__jiff;
use phurax_core::{
    BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result, Tenant,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use mongodb;
pub use mongodb::bson;

#[cfg(feature = "devservices")]
mod dev;
mod stores;

pub use stores::{claim_message, write_outbox};

/// Which database this is.
pub const KIND: &str = "mongodb";

/// Marker type for the `Entity`, `Unscoped` and `TenantScoped` traits.
#[derive(Clone, Copy, Debug)]
pub enum Backend {}

/// A document: what [`Entity::from_row`] reads.
pub type Row = Document;

/// What `&mut tx` derefs to: pass it to `Outbox::publish`,
/// `Processed::first_time`, and driver calls with `.session(&mut *tx)`.
pub type Connection = ClientSession;

/// The database name used when `db.url` names none.
pub const DEFAULT_DATABASE: &str = "phurax";

// ---------------------------------------------------------------------- Db

struct Handle {
    client: Client,
    database: Database,
}

/// The MongoDB client and database, injectable with `#[inject] db: Db`.
///
/// Cloning is cheap. When credentials are rotated (`db.url` /
/// `db.password` from a secret source), a new client replaces the old one;
/// operations already running finish on the old one.
#[derive(Clone)]
pub struct Db {
    handle: Arc<RwLock<Handle>>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("database", &self.database().name())
            .finish_non_exhaustive()
    }
}

impl Db {
    /// Wraps a client and the database `database` (useful in tests).
    pub fn new(client: Client, database: &str) -> Self {
        let database = client.database(database);
        Self {
            handle: Arc::new(RwLock::new(Handle { client, database })),
        }
    }

    /// Connects to `url` (`mongodb://…` or `mongodb+srv://…`); `password`
    /// replaces the URL's password, `max_pool_size` limits connections.
    /// The client connects lazily: this fails only on an invalid URL.
    pub async fn connect(url: &str, password: Option<&str>, max_pool_size: u32) -> Result<Self> {
        let (client, database) = build_client(url, password, max_pool_size).await?;
        Ok(Self::new(client, &database))
    }

    /// The current client.
    pub fn client(&self) -> Client {
        self.read().client.clone()
    }

    /// The application's database (from `db.url`, default `phurax`).
    pub fn database(&self) -> Database {
        self.read().database.clone()
    }

    /// A collection of the application's database.
    pub fn collection<T: Send + Sync>(&self, name: &str) -> Collection<T> {
        self.read().database.collection(name)
    }

    /// Starts a transaction: `let mut tx = db.begin().await?; …;
    /// tx.commit().await?`. Needs a replica set or sharded cluster.
    pub async fn begin(&self) -> Result<Transaction> {
        let session = start_transaction(&self.client()).await?;
        Ok(Transaction {
            session,
            done: false,
        })
    }

    /// Runs `ping`.
    pub async fn ping(&self) -> Result<()> {
        self.database()
            .run_command(doc! { "ping": 1 })
            .await
            .map(|_| ())
            .map_err(internal)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Handle> {
        self.handle.read().unwrap_or_else(|e| e.into_inner())
    }

    fn replace(&self, client: Client, database: &str) {
        let database = client.database(database);
        let mut h = self.handle.write().unwrap_or_else(|e| e.into_inner());
        *h = Handle { client, database };
    }
}

impl Component for Db {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Db>().map(|d| (*d).clone()).ok_or_else(|| {
                Error::Injection(
                    "`Db` is provided by the mongodb extension, which did not start".into(),
                )
            })
        })
    }
}

/// Parses `db.url` into client options; the database name comes from the
/// URL path (default [`DEFAULT_DATABASE`]) and becomes the client's default
/// database, which [`write_outbox`] and [`claim_message`] use.
async fn client_options(
    url: &str,
    password: Option<&str>,
    max_pool_size: u32,
) -> Result<(ClientOptions, String)> {
    const FORM: &str = "db.url must be a MongoDB URL like `mongodb://user:pass@host:27017/app` \
                        or `mongodb+srv://user:pass@cluster.example/app`";
    if !(url.starts_with("mongodb://") || url.starts_with("mongodb+srv://")) {
        return Err(Error::config(FORM));
    }
    // The driver's message may quote parts of the URL; it is not repeated
    // here, so a password in the URL never reaches the log.
    let mut options = ClientOptions::parse(url)
        .await
        .map_err(|_| Error::config(FORM))?;
    if let Some(p) = password {
        match options.credential.as_mut() {
            Some(c) if c.username.is_some() => c.password = Some(p.to_string()),
            _ => {
                return Err(Error::config(
                    "db.password is set, but db.url has no user name: use \
                     `mongodb://user@host:27017/app` with db.password",
                ));
            }
        }
    }
    if max_pool_size == 0 {
        return Err(Error::config("db.max_connections must be at least 1"));
    }
    options.max_pool_size = Some(max_pool_size);
    if options.app_name.is_none() {
        options.app_name = Some("phurax".into());
    }
    let database = options
        .default_database
        .clone()
        .unwrap_or_else(|| DEFAULT_DATABASE.to_string());
    options.default_database = Some(database.clone());
    Ok((options, database))
}

/// Why `url` travels without verified TLS, if it does: `mongodb://`
/// without `tls=true` (or `ssl=true`), `tls=false` (also for
/// `mongodb+srv://`, which turns TLS on by default), or TLS without the
/// certificate or host name check (`tlsInsecure`,
/// `tlsAllowInvalidCertificates`, `tlsAllowInvalidHostnames`). `None` for
/// verified TLS and for Unix sockets only.
///
/// Read like the driver does: option values are percent-decoded (names
/// too, which only makes the check stricter), and a host is a Unix socket
/// only with a literal, lower-case `.sock` suffix.
fn plaintext(url: &str) -> Option<&'static str> {
    let srv = url.starts_with("mongodb+srv://");
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, q),
        None => (rest, ""),
    };
    let hosts = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let hosts = hosts.split('/').next().unwrap_or_default();
    if !hosts.is_empty() && hosts.split(',').all(|h| h.ends_with(".sock")) {
        return None;
    }
    let mut tls = srv;
    let mut unverified = false;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let on = percent_decode(v).eq_ignore_ascii_case("true");
        match percent_decode(k).to_ascii_lowercase().as_str() {
            "tls" | "ssl" => tls = on,
            "tlsinsecure" | "tlsallowinvalidcertificates" | "tlsallowinvalidhostnames" => {
                unverified |= on;
            }
            _ => {}
        }
    }
    if !tls {
        Some("no TLS (add tls=true to db.url)")
    } else if unverified {
        Some(
            "TLS without the certificate check (remove tlsInsecure / tlsAllowInvalid… from db.url)",
        )
    } else {
        None
    }
}

/// `s` with `%XX` escapes decoded (invalid UTF-8 replaced), as the driver
/// decodes connection string option values.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The prod check of `url` (see [`plaintext`]): an error unless
/// `db.allow_plaintext` (the network already encrypts), as
/// `messaging.allow_plaintext` for Kafka and NATS.
fn check_transport(url: &str, prod: bool, allow_plaintext: bool) -> Result<()> {
    match plaintext(url) {
        Some(why) if prod && !allow_plaintext => Err(Error::config(format!(
            "MongoDB connection without verified TLS in prod: {why}, or db.allow_plaintext = \
             true if the network already encrypts (service mesh)"
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    /// Plaintext and unverified MongoDB connections are refused in
    /// prod unless `db.allow_plaintext`.
    #[test]
    fn prod_refuses_plaintext_mongodb() {
        for url in [
            "mongodb://u:p@db.internal:27017/app",
            "mongodb://db1.internal,db2.internal/app?replicaSet=rs0",
            "mongodb://db.internal/app?tls=false",
            "mongodb+srv://u:p@cluster.example/app?tls=false",
            "mongodb+srv://cluster.example/app?SSL=false",
            "mongodb://db.internal/app?tls=true&tlsInsecure=true",
            "mongodb+srv://cluster.example/app?tlsAllowInvalidCertificates=true",
            "mongodb://db.internal/app?tls=true&tlsAllowInvalidHostnames=true",
        ] {
            let e = check_transport(url, true, false)
                .expect_err(url)
                .to_string();
            assert!(e.contains("db.allow_plaintext"), "{e}");
            assert!(!e.contains("u:p"), "{e}");
            assert!(check_transport(url, true, true).is_ok(), "{url}");
            assert!(check_transport(url, false, false).is_ok(), "{url}");
        }
        for url in [
            "mongodb://u:p@db.internal:27017/app?tls=true",
            "mongodb://db.internal/app?replicaSet=rs0&ssl=true",
            "mongodb://db.internal/app?TLS=TRUE&tlsInsecure=false",
            "mongodb+srv://u:p@cluster.example/app",
            "mongodb://%2Ftmp%2Fmongodb-27017.sock/app",
        ] {
            assert!(check_transport(url, true, false).is_ok(), "{url}");
        }
    }

    /// r2-K02 / r2-K23: the driver percent-decodes option values and takes
    /// only a literal lower-case `.sock` host for a Unix socket; the prod
    /// check reads the URL the same way.
    #[test]
    fn prod_check_reads_the_url_like_the_driver() {
        for url in [
            "mongodb://db.internal/app?tls=true&tlsInsecure=%74rue",
            "mongodb://db.internal/app?tls=true&tlsInsecure=%54RUE",
            "mongodb://db.internal/app?tls=true&tlsAllowInvalidCertificates=tru%65",
            "mongodb://db.internal/app?tls=true&%74lsAllowInvalidHostnames=true",
            "mongodb+srv://cluster.example/app?tls=fals%65",
            "mongodb://db.internal/app?tls=%74rue&tls=false",
            "mongodb://DB.SOCK/app",
            "mongodb://db.Sock/app",
            "mongodb://%2Ftmp%2Fm.sock,db.SOCK/app",
        ] {
            assert!(check_transport(url, true, false).is_err(), "{url}");
        }
        for url in [
            "mongodb://db.internal/app?tls=%74rue",
            "mongodb://db.internal/app?tls=true&tlsInsecure=fals%65",
            "mongodb://%2Ftmp%2Fa.sock,%2Ftmp%2Fb.sock/app",
        ] {
            assert!(check_transport(url, true, false).is_ok(), "{url}");
        }
    }
}

async fn build_client(
    url: &str,
    password: Option<&str>,
    max_pool_size: u32,
) -> Result<(Client, String)> {
    let (options, database) = client_options(url, password, max_pool_size).await?;
    if matches!(options.tls, Some(mongodb::options::Tls::Enabled(_)))
        && phurax_core::net::post_quantum_required()
    {
        tracing::warn!(
            "network.post_quantum = \"require\": the MongoDB driver offers the hybrid \
             X25519MLKEM768 first but cannot refuse servers without it"
        );
    }
    let client = Client::with_options(options)
        .map_err(|e| Error::config(format!("db.url: cannot create a MongoDB client: {e}")))?;
    Ok((client, database))
}

// ---------------------------------------------------------------- errors

/// MongoDB's duplicate key error.
const DUPLICATE_KEY: i32 = 11000;

/// The server error code of a driver error, if any.
pub(crate) fn error_code(e: &mongodb::error::Error) -> Option<i32> {
    use mongodb::error::{ErrorKind, WriteFailure};
    match e.kind.as_ref() {
        ErrorKind::Command(c) => Some(c.code),
        ErrorKind::Write(WriteFailure::WriteError(w)) => Some(w.code),
        ErrorKind::Write(WriteFailure::WriteConcernError(w)) => Some(w.code),
        ErrorKind::InsertMany(m) => m
            .write_errors
            .as_ref()
            .and_then(|w| w.first())
            .map(|w| w.code),
        _ => None,
    }
}

pub(crate) fn is_duplicate(e: &mongodb::error::Error) -> bool {
    error_code(e) == Some(DUPLICATE_KEY)
}

/// A write conflict with a concurrent transaction: the whole transaction
/// may be retried.
pub(crate) fn is_transient(e: &mongodb::error::Error) -> bool {
    e.contains_label(mongodb::error::TRANSIENT_TRANSACTION_ERROR)
}

pub(crate) fn internal(e: mongodb::error::Error) -> Error {
    Error::internal(e)
}

/// Duplicate key → 409, other errors → 500.
fn write_error(e: mongodb::error::Error) -> Error {
    if is_duplicate(&e) {
        Error::conflict("resource already exists")
    } else if is_transient(&e) {
        Error::conflict("a concurrent transaction changed the same document; retry")
    } else {
        internal(e)
    }
}

// ------------------------------------------------------------ transactions

async fn start_transaction(client: &Client) -> Result<ClientSession> {
    let mut session = client.start_session().await.map_err(internal)?;
    session.start_transaction().await.map_err(|e| {
        Error::internal(anyhow::Error::new(e).context(
            "cannot start a MongoDB transaction (transactions need a replica set or a sharded cluster)",
        ))
    })?;
    Ok(session)
}

/// Commits, retrying when the outcome is unknown (as the driver
/// specification recommends; a commit is idempotent).
pub(crate) async fn commit(session: &mut ClientSession) -> Result<()> {
    let mut attempt = 0;
    loop {
        match session.commit_transaction().await {
            Ok(()) => return Ok(()),
            Err(e)
                if attempt < 3
                    && e.contains_label(mongodb::error::UNKNOWN_TRANSACTION_COMMIT_RESULT) =>
            {
                attempt += 1;
            }
            Err(e) => return Err(write_error(e)),
        }
    }
}

/// A transaction from [`Db::begin`]. Derefs to the [`ClientSession`]: pass
/// `&mut tx` to `Outbox::publish`, `&mut *tx` to driver calls'
/// `.session(..)`. Dropped without [`commit`](Self::commit), it is aborted.
pub struct Transaction {
    session: ClientSession,
    done: bool,
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl Transaction {
    /// Commits the transaction.
    pub async fn commit(mut self) -> Result<()> {
        self.done = true;
        commit(&mut self.session).await
    }

    /// Aborts the transaction.
    pub async fn rollback(mut self) -> Result<()> {
        self.done = true;
        self.session.abort_transaction().await.map_err(internal)
    }
}

impl Deref for Transaction {
    type Target = ClientSession;
    fn deref(&self) -> &ClientSession {
        &self.session
    }
}

impl DerefMut for Transaction {
    fn deref_mut(&mut self) -> &mut ClientSession {
        &mut self.session
    }
}

// The driver aborts a transaction still in progress when its session is
// dropped, so a `Transaction` dropped without `commit` never commits.

// ---------------------------------------------------------------- entities

/// Collects the fields of an entity into a document. Used by the code
/// `#[derive(Entity)]` generates.
#[derive(Debug, Default)]
pub struct Binder {
    doc: Document,
}

impl Binder {
    /// Adds field `column` with `value` serialized to BSON. A
    /// [`Timestamp`] or `Option<Timestamp>` becomes a BSON `DateTime`.
    pub fn bind<T: Serialize + ?Sized + 'static>(
        &mut self,
        column: &'static str,
        value: &T,
    ) -> Result<()> {
        let mut v = bson_crate::to_bson(value)
            .map_err(|e| Error::internal(anyhow::anyhow!("cannot encode field `{column}`: {e}")))?;
        if is_timestamp::<T>() {
            v = timestamp_to_bson(column, v)?;
        }
        self.doc.insert(column, v);
        Ok(())
    }

    /// The document built so far.
    pub fn into_document(self) -> Document {
        self.doc
    }
}

/// Reads field `name` of `row` (used by the code `#[derive(Entity)]`
/// generates). A missing field reads as `null`, so `Option` fields may be
/// absent. A [`Timestamp`] field reads a BSON `DateTime` or RFC 3339 text.
pub fn column<T: DeserializeOwned + 'static>(row: &Row, name: &str) -> Result<T> {
    let mut value = row.get(name).cloned().unwrap_or(Bson::Null);
    if is_timestamp::<T>() {
        value = timestamp_from_bson(name, value)?;
    }
    bson_crate::from_bson(value)
        .map_err(|e| Error::internal(anyhow::anyhow!("cannot read field `{name}`: {e}")))
}

// -------------------------------------------------------------- timestamps

phurax_core::__timestamp_type!("millisecond");

/// Milliseconds since the Unix epoch, the sub-millisecond part truncated
/// towards the past (what a BSON `DateTime` keeps).
fn bson_millis(t: __jiff::Timestamp) -> i64 {
    // Always in range: jiff's timestamps span less than ±2^63 ms.
    i64::try_from(t.as_nanosecond().div_euclid(1_000_000)).unwrap_or(i64::MAX)
}

/// The stored form: a BSON `DateTime`, milliseconds, truncated.
impl From<Timestamp> for bson_crate::DateTime {
    fn from(t: Timestamp) -> Self {
        bson_crate::DateTime::from_millis(bson_millis(t.0))
    }
}

/// For filters: `doc! { "at": { "$gt": ts } }` compares as a `DateTime`.
impl From<Timestamp> for Bson {
    fn from(t: Timestamp) -> Self {
        Bson::DateTime(t.into())
    }
}

/// Fails for a `DateTime` outside jiff's range (years -9999 to 9999).
impl TryFrom<bson_crate::DateTime> for Timestamp {
    type Error = __jiff::Error;

    fn try_from(d: bson_crate::DateTime) -> std::result::Result<Self, Self::Error> {
        __jiff::Timestamp::from_millisecond(d.timestamp_millis()).map(Self)
    }
}

/// Whether a field of type `T` is stored as a BSON `DateTime`.
fn is_timestamp<T: ?Sized + 'static>() -> bool {
    let t = TypeId::of::<T>();
    t == TypeId::of::<Timestamp>() || t == TypeId::of::<Option<Timestamp>>()
}

/// A serialized `Timestamp` (RFC 3339 text) as the `DateTime` it is stored as.
fn timestamp_to_bson(column: &str, value: Bson) -> Result<Bson> {
    match value {
        Bson::String(text) => {
            let t: Timestamp = text.parse().map_err(|e| {
                Error::internal(anyhow::anyhow!("cannot encode field `{column}`: {e}"))
            })?;
            Ok(t.into())
        }
        other => Ok(other),
    }
}

/// A stored `DateTime` as the RFC 3339 text `Timestamp` deserializes from;
/// text and `null` pass unchanged.
fn timestamp_from_bson(name: &str, value: Bson) -> Result<Bson> {
    match value {
        Bson::DateTime(d) => {
            let t = Timestamp::try_from(d).map_err(|e| {
                Error::internal(anyhow::anyhow!(
                    "cannot read field `{name}`: {d} is not a valid timestamp: {e}"
                ))
            })?;
            Ok(Bson::String(t.to_string()))
        }
        other => Ok(other),
    }
}

/// A collection mapping. Derive it with `#[derive(Entity)]`; `TABLE` is the
/// collection name.
pub trait Entity<B = Backend>: Sized + Send + Sync + Unpin + 'static {
    /// Type of the primary key (stored as `_id`).
    type Id: Serialize + DeserializeOwned + Send + Sync;
    /// Collection name.
    const TABLE: &'static str;
    /// Primary key field (stored as `_id`).
    const ID_COLUMN: &'static str;
    /// All fields, in declaration order.
    const COLUMNS: &'static [&'static str];
    /// The tenant field of a multi-tenant entity (`#[tenant]` field).
    const TENANT_COLUMN: Option<&'static str> = None;
    /// The primary key value.
    fn id(&self) -> &Self::Id;
    /// The tenant the document belongs to (multi-tenant entities only).
    fn tenant(&self) -> Option<&str> {
        None
    }
    /// Binds all fields.
    fn bind_columns(&self, binder: &mut Binder) -> Result<()>;
    /// Reads a document with all fields (the key under `ID_COLUMN`).
    fn from_row(row: &Row) -> Result<Self>;
}

/// An entity without a tenant field: the [`Repository`] methods work directly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is tenant-scoped, so it can only be accessed for one tenant",
    label = "needs a tenant",
    note = "use `repo.tenant(&tenant).<method>(..)` and take `tenant: Tenant` as a handler parameter"
)]
pub trait Unscoped<B = Backend>: Entity<B> {}

/// An entity with a `#[tenant]` field: access goes through [`Repository::tenant`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no tenant column",
    note = "mark the tenant column with #[tenant] in #[derive(Entity)], or use the repository directly"
)]
pub trait TenantScoped<B = Backend>: Entity<B> {}

/// Extra impls for `#[derive(Entity)]`: none on MongoDB.
#[doc(hidden)]
#[macro_export]
macro_rules! __entity {
    ($t:ty) => {};
}

/// The document stored for `entity`: `ID_COLUMN` renamed to `_id`, first.
fn to_document<E: Entity>(entity: &E) -> Result<Document> {
    let mut b = Binder::default();
    entity.bind_columns(&mut b)?;
    let mut fields = b.doc;
    let id = fields.remove(E::ID_COLUMN).ok_or_else(|| {
        Error::internal(anyhow::anyhow!(
            "entity did not bind its id field `{}`",
            E::ID_COLUMN
        ))
    })?;
    let mut doc = Document::new();
    doc.insert("_id", id);
    doc.extend(fields);
    Ok(doc)
}

/// Reads a stored document: `_id` renamed back to `ID_COLUMN`.
fn from_document<E: Entity>(mut doc: Document) -> Result<E> {
    if let Some(id) = doc.remove("_id") {
        doc.insert(E::ID_COLUMN, id);
    }
    E::from_row(&doc)
}

fn id_bson<E: Entity>(id: &E::Id) -> Result<Bson> {
    bson_crate::to_bson(id)
        .map_err(|e| Error::internal(anyhow::anyhow!("cannot encode the id: {e}")))
}

fn short_name<E>() -> &'static str {
    let full = std::any::type_name::<E>();
    full.rsplit("::").next().unwrap_or(full)
}

fn not_found<E>() -> Error {
    Error::not_found(format!("{} not found", short_name::<E>()))
}

// -------------------------------------------------------------- repository

/// CRUD operations for an entity. Inject it: `#[inject] users: Repository<User>`.
///
/// For tenant-scoped entities (`#[tenant]` field) every operation goes through
/// [`Repository::tenant`]; calling the unscoped methods does not compile.
pub struct Repository<E> {
    db: Db,
    _entity: PhantomData<fn() -> E>,
}

impl<E> Clone for Repository<E> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

impl<E: Entity> Component for Repository<E> {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<Db>().await?;
            Ok(Self::new((*db).clone()))
        })
    }
}

/// The operations behind both the unscoped and the tenant-scoped API.
/// `tenant` adds `tenant_field = <tenant>` to every filter.
struct Ops<'a, E> {
    db: &'a Db,
    tenant: Option<&'a str>,
    _entity: PhantomData<fn() -> E>,
}

impl<E: Entity> Ops<'_, E> {
    fn coll(&self) -> Collection<Document> {
        self.db.collection(E::TABLE)
    }

    fn tenant_column() -> Result<&'static str> {
        E::TENANT_COLUMN
            .ok_or_else(|| Error::internal(anyhow::anyhow!("entity has no tenant column")))
    }

    /// `{}` or `{tenant: t}`.
    fn scope(&self) -> Result<Document> {
        let mut d = Document::new();
        if let Some(t) = self.tenant {
            d.insert(Self::tenant_column()?, t);
        }
        Ok(d)
    }

    fn by_id(&self, id: &E::Id) -> Result<Document> {
        let mut d = doc! { "_id": id_bson::<E>(id)? };
        d.extend(self.scope()?);
        Ok(d)
    }

    fn check_owner(&self, entity: &E) -> Result<()> {
        match self.tenant {
            Some(t) if entity.tenant() != Some(t) => {
                Err(Error::forbidden("the entity belongs to another tenant"))
            }
            _ => Ok(()),
        }
    }

    /// The `simple` (binary) collation for scoped operations: a collection
    /// created with a case- or accent-insensitive default collation would
    /// otherwise let tenant `ACME` match the documents of `acme`. Unscoped
    /// operations keep the collection's collation.
    fn collation(&self) -> Option<Collation> {
        self.tenant.map(|_| exact_collation())
    }

    async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        Ok(self
            .coll()
            .find_one(self.by_id(id)?)
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?
            .map(from_document)
            .transpose()?
            .filter(|e| owns(self.tenant, e)))
    }

    async fn collect(&self, cursor: mongodb::Cursor<Document>) -> Result<Vec<E>> {
        let docs: Vec<Document> = cursor.try_collect().await.map_err(internal)?;
        let rows = docs
            .into_iter()
            .map(from_document)
            .collect::<Result<Vec<E>>>()?;
        Ok(rows.into_iter().filter(|e| owns(self.tenant, e)).collect())
    }

    async fn list_all(&self) -> Result<Vec<E>> {
        let cursor = self
            .coll()
            .find(self.scope()?)
            .sort(doc! { "_id": 1 })
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?;
        self.collect(cursor).await
    }

    async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = u64::from(size.clamp(1, 1000));
        let cursor = self
            .coll()
            .find(self.scope()?)
            .sort(doc! { "_id": 1 })
            .skip(u64::from(page) * size)
            .limit(size as i64)
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?;
        self.collect(cursor).await
    }

    async fn count(&self) -> Result<i64> {
        let n = self
            .coll()
            .count_documents(self.scope()?)
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?;
        Ok(i64::try_from(n).unwrap_or(i64::MAX))
    }

    async fn persist(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let doc = to_document(entity)?;
        self.coll().insert_one(&doc).await.map_err(write_error)?;
        from_document(doc)
    }

    async fn update(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let doc = to_document(entity)?;
        let done = self
            .coll()
            .replace_one(self.by_id(entity.id())?, &doc)
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(write_error)?;
        if done.matched_count == 0 {
            return Err(not_found::<E>());
        }
        from_document(doc)
    }

    async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let done = self
            .coll()
            .delete_one(self.by_id(id)?)
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?;
        Ok(done.deleted_count > 0)
    }

    fn find(&self, filter: Document) -> Find<E> {
        Find {
            filter,
            sort: None,
            limit: None,
            tenant: self.tenant.map(String::from),
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

impl<E: Entity> Repository<E> {
    /// A repository on an explicit [`Db`] (useful in tests).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            _entity: PhantomData,
        }
    }

    /// The database, for hand-written queries.
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// The entity's collection, for hand-written queries. For tenant-scoped
    /// entities, filter by the tenant yourself.
    pub fn collection(&self) -> Collection<Document> {
        self.db.collection(E::TABLE)
    }

    fn ops(&self) -> Ops<'_, E> {
        Ops {
            db: &self.db,
            tenant: None,
            _entity: PhantomData,
        }
    }

    /// The operations for one tenant. Every query is filtered by the tenant
    /// field, and writes of documents of other tenants fail with `403`.
    pub fn tenant<'a>(&'a self, tenant: &'a Tenant) -> Scoped<'a, E>
    where
        E: TenantScoped,
    {
        Scoped {
            ops: Ops {
                db: &self.db,
                tenant: Some(tenant.id()),
                _entity: PhantomData,
            },
        }
    }

    /// Loads by primary key.
    pub async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>>
    where
        E: Unscoped,
    {
        self.ops().find_by_id(id).await
    }

    /// Loads by primary key, `404` if it does not exist.
    pub async fn get(&self, id: &E::Id) -> Result<E>
    where
        E: Unscoped,
    {
        self.ops().find_by_id(id).await?.ok_or_else(not_found::<E>)
    }

    /// All documents, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>>
    where
        E: Unscoped,
    {
        self.ops().list_all().await
    }

    /// One page of documents (pages start at 0, at most 1000 per page),
    /// ordered by primary key.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>>
    where
        E: Unscoped,
    {
        self.ops().page(page, size).await
    }

    /// Number of documents.
    pub async fn count(&self) -> Result<i64>
    where
        E: Unscoped,
    {
        self.ops().count().await
    }

    /// Inserts a document and returns it. `409` on a duplicate key.
    pub async fn persist(&self, entity: &E) -> Result<E>
    where
        E: Unscoped,
    {
        self.ops().persist(entity).await
    }

    /// Replaces a document by primary key. `404` if it does not exist.
    pub async fn update(&self, entity: &E) -> Result<E>
    where
        E: Unscoped,
    {
        self.ops().update(entity).await
    }

    /// Deletes by primary key; `true` if a document was deleted.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool>
    where
        E: Unscoped,
    {
        self.ops().delete_by_id(id).await
    }

    /// A query with a filter document:
    /// `users.find(doc! { "email": email }).one().await`.
    ///
    /// Build the filter with `doc!` and pass untrusted input only as values;
    /// never deserialize a filter from request JSON (operator injection, see
    /// the crate documentation). The key is `_id` in filters.
    pub fn find(&self, filter: Document) -> Find<E>
    where
        E: Unscoped,
    {
        self.ops().find(filter)
    }
}

/// The repository operations for one tenant, from [`Repository::tenant`].
pub struct Scoped<'a, E> {
    ops: Ops<'a, E>,
}

impl<E: Entity> Scoped<'_, E> {
    /// Loads by primary key within the tenant.
    pub async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        self.ops.find_by_id(id).await
    }

    /// Loads by primary key within the tenant, `404` otherwise (also when the
    /// document belongs to another tenant, so ids of other tenants are not
    /// revealed).
    pub async fn get(&self, id: &E::Id) -> Result<E> {
        self.ops.find_by_id(id).await?.ok_or_else(not_found::<E>)
    }

    /// All documents of the tenant, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>> {
        self.ops.list_all().await
    }

    /// One page of the tenant's documents.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        self.ops.page(page, size).await
    }

    /// Number of documents of the tenant.
    pub async fn count(&self) -> Result<i64> {
        self.ops.count().await
    }

    /// Inserts a document; `403` if the entity's tenant is not this tenant.
    ///
    /// The key is unique across tenants: `409` for an id another tenant
    /// already uses tells the caller that the id exists. Let the server
    /// choose ids (a random UUID) for tenant data, or put the tenant into
    /// the key, rather than accepting ids from clients.
    pub async fn persist(&self, entity: &E) -> Result<E> {
        self.ops.persist(entity).await
    }

    /// Replaces a document of the tenant; `403` for a foreign entity, `404`
    /// if the document does not exist in this tenant.
    pub async fn update(&self, entity: &E) -> Result<E> {
        self.ops.update(entity).await
    }

    /// Deletes a document of the tenant; `false` if there is none.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        self.ops.delete_by_id(id).await
    }

    /// Like [`Repository::find`]; the filter is combined with the tenant as
    /// `{"$and": [filter, {tenant: …}]}`, so `$or` in it cannot widen it.
    /// It runs under the `simple` (binary) collation, whatever the
    /// collection's default collation, so string comparisons in the filter
    /// and the sort are binary too.
    pub fn find(&self, filter: Document) -> Find<E> {
        self.ops.find(filter)
    }
}

/// A query built by [`Repository::find`] or [`Scoped::find`].
pub struct Find<E> {
    filter: Document,
    sort: Option<Document>,
    limit: Option<i64>,
    tenant: Option<String>,
    db: Db,
    _entity: PhantomData<fn() -> E>,
}

impl<E: Entity> Find<E> {
    /// Sets the order: `.sort(doc! { "name": 1, "_id": -1 })`.
    pub fn sort(mut self, sort: Document) -> Self {
        self.sort = Some(sort);
        self
    }

    /// Returns at most `n` documents.
    pub fn limit(mut self, n: i64) -> Self {
        self.limit = Some(n);
        self
    }

    /// Scoped finds compare under the `simple` (binary) collation, like the
    /// other scoped operations: under a case- or accent-folding collection
    /// collation another tenant's documents would match the tenant filter
    /// and take the first (or `limit`) slots before the exact check in Rust
    /// drops them. The caller's filter and sort are compared binary too.
    fn collation(&self) -> Option<Collation> {
        self.tenant.as_ref().map(|_| exact_collation())
    }

    fn filter(&self) -> Result<Document> {
        match &self.tenant {
            None => Ok(self.filter.clone()),
            Some(t) => {
                let col = Ops::<E>::tenant_column()?;
                let mut scope = Document::new();
                scope.insert(col, t.as_str());
                Ok(doc! { "$and": [self.filter.clone(), scope] })
            }
        }
    }

    /// All matching documents.
    pub async fn all(self) -> Result<Vec<E>> {
        let coll: Collection<Document> = self.db.collection(E::TABLE);
        let cursor = coll
            .find(self.filter()?)
            .maybe(self.sort.clone(), |a, s| a.sort(s))
            .maybe(self.limit, |a, n| a.limit(n))
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?;
        let docs: Vec<Document> = cursor.try_collect().await.map_err(internal)?;
        let rows = docs
            .into_iter()
            .map(from_document)
            .collect::<Result<Vec<E>>>()?;
        let tenant = self.tenant.as_deref();
        Ok(rows.into_iter().filter(|e| owns(tenant, e)).collect())
    }

    /// The first matching document, if any.
    pub async fn optional(self) -> Result<Option<E>> {
        let coll: Collection<Document> = self.db.collection(E::TABLE);
        Ok(coll
            .find_one(self.filter()?)
            .maybe(self.sort.clone(), |a, s| a.sort(s))
            .maybe(self.collation(), |a, c| a.collation(c))
            .await
            .map_err(internal)?
            .map(from_document)
            .transpose()?
            .filter(|e| owns(self.tenant.as_deref(), e)))
    }

    /// The first matching document, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional().await?.ok_or_else(not_found::<E>)
    }
}

/// The `simple` collation: binary comparison of strings, whatever the
/// collection's default collation.
fn exact_collation() -> Collation {
    Collation::builder().locale("simple").build()
}

/// Whether a document read in the scope of `tenant` belongs to it, compared
/// exactly in Rust, whatever the collation let through.
fn owns<E: Entity>(tenant: Option<&str>, entity: &E) -> bool {
    tenant.is_none_or(|t| entity.tenant() == Some(t))
}

/// Applies a builder step only when a value is present.
trait OptionalStep: Sized {
    fn maybe<T>(self, value: Option<T>, step: impl FnOnce(Self, T) -> Self) -> Self {
        match value {
            Some(v) => step(self, v),
            None => self,
        }
    }
}

impl<T> OptionalStep for T {}

// --------------------------------------------------------------- extension

/// Connects to MongoDB, registers `Db` and a health check named `mongodb`,
/// and follows rotated credentials.
#[derive(Debug, Default)]
pub struct DbExtension {
    _private: (),
}

struct Health(Db);

#[async_trait]
impl HealthCheck for Health {
    fn name(&self) -> &str {
        KIND
    }
    async fn check(&self) -> std::result::Result<(), String> {
        self.0.ping().await.map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Extension for DbExtension {
    fn name(&self) -> &'static str {
        KIND
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        #[cfg(feature = "devservices")]
        if !config.contains("db.url")
            && let Some(url) = dev::dev_url(config).await?
        {
            config.set("db.url", url);
        }
        #[cfg(not(feature = "devservices"))]
        let _ = config;
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let url: String = config.get_opt("db.url")?.ok_or_else(|| {
            Error::config(
                "db.url is not set: add `[db] url = \"mongodb://user:pass@host:27017/app\"` \
                 to phurax.toml or set PHURAX_DB_URL",
            )
        })?;
        let password: Option<String> = config.get_opt("db.password")?;
        let max: u32 = config.get_or("db.max_connections", 10)?;
        let prod = config.profile() == phurax_core::Profile::Prod;
        let allow_plaintext: bool = config.get_or("db.allow_plaintext", false)?;
        check_transport(&url, prod, allow_plaintext)?;
        let db = Db::connect(&url, password.as_deref(), max).await?;
        let wait = if config.profile().is_dev_or_test() {
            90
        } else {
            10
        };
        retry(Duration::from_secs(wait), || async {
            db.ping()
                .await
                .map_err(|e| Error::config(format!("cannot connect to MongoDB (db.url): {e}")))
        })
        .await?;
        note_migrations(config)?;
        container.add_health_check(Arc::new(Health(db.clone())));
        if let Some(secrets) = container.try_get::<phurax_core::Secrets>() {
            let transport = (prod, allow_plaintext);
            rotate_credentials(&db, (*secrets).clone(), url, password, max, transport);
        }
        tracing::info!(database = %db.database().name(), "MongoDB connected");
        container.insert(db);
        Ok(())
    }
}

/// MongoDB has no schema migrations; a configured directory with files is
/// mentioned once, so nobody wonders why its scripts did not run.
fn note_migrations(config: &Config) -> Result<()> {
    static NOTED: std::sync::Once = std::sync::Once::new();
    let dir: String = config.get_or("db.migrations", "migrations".to_string())?;
    let has_files = std::fs::read_dir(&dir)
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    if has_files {
        NOTED.call_once(|| {
            tracing::info!(
                dir,
                "MongoDB applies no migrations; create indexes in code (db.collection(..).create_index(..))"
            );
        });
    }
    Ok(())
}

/// Follows rotated `db.url` / `db.password` secrets. The driver cannot
/// change the credentials of a live client, so a new client replaces it;
/// operations already running finish on the old one.
fn rotate_credentials(
    db: &Db,
    secrets: phurax_core::Secrets,
    url: String,
    password: Option<String>,
    max: u32,
    (prod, allow_plaintext): (bool, bool),
) {
    let handle: Weak<RwLock<Handle>> = Arc::downgrade(&db.handle);
    let mut changes = secrets.subscribe();
    let mut current = (url, password);
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            let Some(handle) = handle.upgrade() else {
                return;
            };
            let next = (
                secrets
                    .get("db.url")
                    .map(|s| s.expose().to_string())
                    .unwrap_or_else(|| current.0.clone()),
                secrets
                    .get("db.password")
                    .map(|s| s.expose().to_string())
                    .or_else(|| current.1.clone()),
            );
            if next == current {
                continue;
            }
            let built = match check_transport(&next.0, prod, allow_plaintext) {
                Ok(()) => build_client(&next.0, next.1.as_deref(), max).await,
                Err(e) => Err(e),
            };
            match built {
                Ok((client, database)) => {
                    Db { handle }.replace(client, &database);
                    tracing::info!(target: "phurax::audit", action = "credentials.rotated", "MongoDB credentials rotated: a new client uses them");
                    current = next;
                }
                Err(e) => tracing::warn!(error = %e, "rotated MongoDB credentials not applied"),
            }
        }
    });
}

async fn retry<T, F, Fut>(timeout: Duration, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let start = std::time::Instant::now();
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) if start.elapsed() > timeout => return Err(e),
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

#[cfg(test)]
mod tests;

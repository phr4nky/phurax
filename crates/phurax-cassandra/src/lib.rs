//! Apache Cassandra and ScyllaDB persistence for Phurax (feature
//! `cassandra` of `phurax`), on the [ScyllaDB driver](scylla), which speaks
//! the CQL protocol of both.
//!
//! An application uses it through `phurax::db`, like every database:
//!
//! ```ignore
//! #[derive(Entity, Serialize)]
//! #[entity(table = "users")]
//! struct User { id: Uuid, name: String, email: String }
//!
//! #[service]
//! struct UserService {
//!     #[inject]
//!     users: Repository<User>,
//! }
//!
//! // users.find_by_id(&id), users.list_all(), users.persist(&user),
//! // users.update(&user), users.delete_by_id(&id), users.count(),
//! // users.find("email = ?").bind(email).allow_filtering().one()
//!
//! // Multi-tenant: mark the column with #[tenant]; then only
//! // docs.tenant(&tenant).list_all() etc. compile.
//! ```
//!
//! The table comes from a CQL migration (`migrations/1_users.cql`):
//!
//! ```text
//! CREATE TABLE IF NOT EXISTS users (id uuid PRIMARY KEY, name text, email text);
//! ```
//!
//! Configuration:
//!
//! ```toml
//! [db]
//! url = "cassandra://user:pass@host1:9042,host2:9042/app"  # or scylla://…; omitted in dev/test: a Dev Service
//! # password = "…"             # replaces the URL's password (PHURAX_DB_PASSWORD, secrets)
//! # keyspace = "app"           # replaces the URL's path
//! # local_datacenter = "dc1"   # prefer the nodes of this datacenter
//! # serial_consistency = "local_serial"  # default "serial": conditional writes agree across datacenters
//! # tls = true                 # TLS with the system roots, network.ca_certs and tls_ca
//! # tls_ca = "/etc/ssl/cassandra-ca.pem"
//! migrate_at_start = true      # default: true in dev/test, false in prod
//! migrations = "migrations"    # <version>_<name>.cql files
//! ```
//!
//! In dev and test a missing keyspace is created (`SimpleStrategy`, one
//! replica); in prod it must exist, with the replication the cluster needs.
//! Without `db.url` in dev and test a Dev Service starts `cassandra:5.0`
//! (feature `devservices`); Cassandra needs about a minute to start.
//!
//! # What differs from SQL databases
//!
//! - **No transactions.** Cassandra has no multi-row transactions, so
//!   `db.begin()`, the transactional outbox and idempotent consumers
//!   (`#[incoming(…, idempotent)]`) do not exist with this backend; using
//!   them does not compile. Make message handlers idempotent themselves.
//! - **Lightweight transactions.** `persist` (`INSERT … IF NOT EXISTS`),
//!   `update` (`IF EXISTS`), `delete_by_id`, the cluster lock and API keys
//!   use conditional writes (Paxos): correct under concurrency, but about four
//!   times the round trips of a plain write. Do not mix them with plain
//!   writes to the same rows.
//! - **Whole-table reads.** Cassandra orders rows only within a partition,
//!   so `list_all` and `page` read the whole table (or the whole tenant) and
//!   sort it by primary key in the application. They are meant for small
//!   tables; query large ones with [`Repository::find`] on their partition
//!   key. `count` (`SELECT COUNT(*)`) also scans the table.
//! - **Tenants.** A tenant-scoped entity works with `PRIMARY KEY (id)` (the
//!   tenant is then compared on every row, with `ALLOW FILTERING` for
//!   `list_all`, `page`, `count` and `find`: a scan of the table) and with
//!   `PRIMARY KEY ((tenant), id)`, which reads one partition per tenant and
//!   is the recommended layout. Other primary keys are refused (the
//!   repository needs the whole key from the entity's id and tenant).
//! - **`find`.** The clause is CQL: `?` placeholders, no `OR`. Cassandra
//!   refuses clauses that need a scan unless you call
//!   [`Find::allow_filtering`]. For tenants the statement is
//!   `WHERE "tenant" = ? AND <clause>`, with `ALLOW FILTERING` added when the
//!   tenant is not the partition key.
//! - **Nulls.** A `None` field writes a null (a tombstone); an empty list
//!   or set reads back as null, so map such columns as `Option<Vec<_>>`.
//! - **Clock.** Cluster locks (`phurax_job_locks`) and API key expiry use the
//!   clock of the coordinating node (`toTimestamp(now())`), so instances with
//!   different clocks agree; keep the cluster's clocks in sync (NTP). Rows
//!   of locks nobody released expire by TTL.
//! - **TLS.** The driver checks the certificate against the IP address of
//!   each node it connects to: node certificates need IP subject
//!   alternative names. Outside dev and test a connection without TLS is
//!   refused unless `db.allow_plaintext = true` (the network already
//!   encrypts, e.g. a service mesh).
//!
//! Values bind with the driver's [`SerializeValue`] and read with its
//! `DeserializeValue`: `String`, `i64` (`bigint`), `i32` (`int`), `bool`,
//! `f64` (`double`), `uuid::Uuid` (`uuid`), [`Timestamp`] (`timestamp`),
//! `Vec<T>` (`list`), `Option<T>` and more.
//!
//! [`Timestamp`] (a `jiff::Timestamp`) is stored with the millisecond
//! precision of CQL's `timestamp`: finer digits are dropped when it is
//! written (truncated toward the Unix epoch, like
//! `jiff::Timestamp::as_millisecond`). It also reads `date` columns (midnight
//! UTC).
//!
//! Hand-written CQL goes through [`Db::session`], a [`CachingSession`]
//! (prepared statements are cached).

use std::collections::HashMap;
use std::marker::PhantomData;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{StreamExt, TryStreamExt};
use phurax_core::{
    BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result, Tenant,
};
use scylla::client::caching_session::CachingSession;
use scylla::deserialize::row::{ColumnIterator, DeserializeRow};
use scylla::deserialize::value::DeserializeValue;
use scylla::deserialize::{DeserializationError, FrameSlice, TypeCheckError};
use scylla::frame::response::result::{ColumnSpec, ColumnType, NativeType};
use scylla::response::query_result::{IntoRowsResultError, QueryResult};
use scylla::serialize::row::SerializeRow;

pub use scylla;
pub use scylla::serialize::value::SerializeValue;

mod connect;
mod migrate;
mod stores;

/// Which database this is.
pub const KIND: &str = "cassandra";

/// Marker type for the backend traits ([`Entity<Backend>`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct Backend;

// ------------------------------------------------------------------- session

/// The connection to the cluster, injectable with `#[inject] db: Db`.
///
/// Cheap to clone. When the credentials rotate (secrets), a new session
/// replaces the old one for every clone.
#[derive(Clone)]
pub struct Db {
    shared: Arc<Shared>,
}

struct Shared {
    session: RwLock<Arc<CachingSession>>,
    keyspace: String,
    /// Primary keys of the tables used by repositories.
    tables: Mutex<HashMap<String, Arc<TableKey>>>,
    /// The consistency of [`Db::lwt_everywhere`], once read from the
    /// keyspace's replication.
    everywhere: Mutex<Option<scylla::statement::Consistency>>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("keyspace", &self.shared.keyspace)
            .finish_non_exhaustive()
    }
}

impl Db {
    /// Wraps a session whose keyspace is `keyspace` (useful in tests).
    pub fn new(session: CachingSession, keyspace: impl Into<String>) -> Self {
        Self {
            shared: Arc::new(Shared {
                session: RwLock::new(Arc::new(session)),
                keyspace: keyspace.into(),
                tables: Mutex::new(HashMap::new()),
                everywhere: Mutex::new(None),
            }),
        }
    }

    /// The current session, for hand-written CQL:
    /// `db.session().execute_unpaged("SELECT … WHERE id = ?", (id,)).await`.
    pub fn session(&self) -> Arc<CachingSession> {
        self.shared
            .session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The keyspace of the session.
    pub fn keyspace(&self) -> &str {
        &self.shared.keyspace
    }

    fn replace_session(&self, session: CachingSession) {
        *self
            .shared
            .session
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(session);
    }

    /// Runs one statement (prepared and cached) and returns its result.
    pub(crate) async fn run(&self, cql: &str, values: impl SerializeRow) -> Result<QueryResult> {
        self.session()
            .execute_unpaged(cql, values)
            .await
            .map_err(Error::internal)
    }

    /// The rows of a statement, read page by page.
    pub(crate) async fn rows(&self, cql: &str, values: impl SerializeRow) -> Result<Vec<Row>> {
        let session = self.session();
        let pager = session
            .execute_iter(cql, values)
            .await
            .map_err(Error::internal)?;
        pager
            .rows_stream::<Row>()
            .map_err(Error::internal)?
            .try_collect()
            .await
            .map_err(Error::internal)
    }

    /// The first row of a statement, if any (reads one page at most).
    pub(crate) async fn first(&self, cql: &str, values: impl SerializeRow) -> Result<Option<Row>> {
        Ok(rows_of(self.run(cql, values).await?)?.into_iter().next())
    }

    /// Runs a conditional statement (`IF …`): whether it was applied, and
    /// the row Cassandra returns with `[applied]`.
    pub(crate) async fn lwt(&self, cql: &str, values: impl SerializeRow) -> Result<(bool, Row)> {
        let row = self.first(cql, values).await?.ok_or_else(|| {
            Error::internal(anyhow::anyhow!("a conditional statement returned no row"))
        })?;
        Ok((column::<bool>(&row, "[applied]")?, row))
    }

    /// [`lwt`](Self::lwt) whose write, once agreed, is acknowledged by a
    /// quorum in every datacenter (`EACH_QUORUM`; `QUORUM` for a keyspace
    /// that is not replicated per datacenter, where Cassandra refuses
    /// `EACH_QUORUM` and both are the same): a read at LOCAL_QUORUM in any
    /// datacenter sees it as soon as this returns. For changes that take a
    /// right away (a revoked API key, a deleted subject key).
    pub(crate) async fn lwt_everywhere(
        &self,
        cql: &str,
        values: impl SerializeRow,
    ) -> Result<(bool, Row)> {
        let mut statement = scylla::statement::Statement::new(cql);
        statement.set_consistency(self.everywhere().await?);
        let result = self
            .session()
            .execute_unpaged(statement, values)
            .await
            .map_err(Error::internal)?;
        let row = rows_of(result)?.into_iter().next().ok_or_else(|| {
            Error::internal(anyhow::anyhow!("a conditional statement returned no row"))
        })?;
        Ok((column::<bool>(&row, "[applied]")?, row))
    }

    /// `EACH_QUORUM` for a keyspace with `NetworkTopologyStrategy`, else
    /// `QUORUM` (read once).
    async fn everywhere(&self) -> Result<scylla::statement::Consistency> {
        use scylla::statement::Consistency;
        if let Some(c) = *self
            .shared
            .everywhere
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Ok(c);
        }
        let row = self
            .first(
                "SELECT replication FROM system_schema.keyspaces WHERE keyspace_name = ?",
                (self.keyspace(),),
            )
            .await?;
        let replication: HashMap<String, String> = match row {
            Some(r) => r
                .get::<Option<HashMap<String, String>>>("replication")?
                .unwrap_or_default(),
            None => HashMap::new(),
        };
        let c = if replication
            .get("class")
            .is_some_and(|c| c.ends_with("NetworkTopologyStrategy"))
        {
            Consistency::EachQuorum
        } else {
            Consistency::Quorum
        };
        *self
            .shared
            .everywhere
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(c);
        Ok(c)
    }

    /// Runs a schema statement (not prepared) and waits until the nodes
    /// agree on the schema. Two instances creating the same table at once
    /// may collide; the statement is then retried.
    pub(crate) async fn ddl(&self, cql: &str) -> Result<()> {
        let mut attempt = 0;
        loop {
            let session = self.session();
            let raw = session.get_session();
            let result = match raw.query_unpaged(cql, ()).await {
                Ok(_) => raw
                    .await_schema_agreement()
                    .await
                    .map(|_| ())
                    .map_err(Error::internal),
                Err(e) => Err(Error::internal(e)),
            };
            match result {
                Ok(()) => return Ok(()),
                Err(_) if attempt < 2 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The clock of the coordinating node, in Unix milliseconds.
    pub(crate) async fn server_now(&self) -> Result<i64> {
        let row = self
            .first("SELECT toTimestamp(now()) FROM system.local", ())
            .await?
            .ok_or_else(|| Error::internal(anyhow::anyhow!("system.local returned no row")))?;
        let ts: scylla::value::CqlTimestamp = row.get_at(0)?;
        Ok(ts.0)
    }

    /// The primary key of `table` (`keyspace.table` or a table of the
    /// session's keyspace), from the schema; cached.
    async fn table_key(&self, table: &str) -> Result<Arc<TableKey>> {
        if let Some(k) = self
            .shared
            .tables
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(table)
        {
            return Ok(k.clone());
        }
        let (keyspace, name) = table.split_once('.').unwrap_or((self.keyspace(), table));
        let rows = self
            .rows(
                "SELECT column_name, kind, position FROM system_schema.columns \
                 WHERE keyspace_name = ? AND table_name = ?",
                (keyspace, name),
            )
            .await?;
        let mut partition = Vec::new();
        let mut clustering = Vec::new();
        for r in &rows {
            let column: String = r.get("column_name")?;
            let kind: String = r.get("kind")?;
            let position: i32 = r.get("position")?;
            match kind.as_str() {
                "partition_key" => partition.push((position, column)),
                "clustering" => clustering.push((position, column)),
                _ => {}
            }
        }
        if partition.is_empty() {
            return Err(Error::internal(anyhow::anyhow!(
                "table `{table}` does not exist in keyspace `{keyspace}`: create it in a CQL \
                 migration (db.migrations)"
            )));
        }
        partition.sort();
        clustering.sort();
        let key = Arc::new(TableKey {
            partition: partition.into_iter().map(|(_, c)| c).collect(),
            clustering: clustering.into_iter().map(|(_, c)| c).collect(),
        });
        self.shared
            .tables
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(table.to_string(), key.clone());
        Ok(key)
    }
}

impl Component for Db {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Db>().map(|d| (*d).clone()).ok_or_else(|| {
                Error::Injection(
                    "`Db` is provided by the cassandra extension, which did not start".into(),
                )
            })
        })
    }
}

/// The rows of a result (none for statements without rows).
pub(crate) fn rows_of(result: QueryResult) -> Result<Vec<Row>> {
    match result.into_rows_result() {
        Ok(rows) => rows
            .rows::<Row>()
            .map_err(Error::internal)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::internal),
        Err(IntoRowsResultError::ResultNotRows(_)) => Ok(Vec::new()),
        Err(e) => Err(Error::internal(e)),
    }
}

/// Refuses a `find` clause or `order_by` fragment that could leave its
/// place in the statement: the shared check (parentheses, `;`, `--`, `/*`,
/// backslashes, unclosed quotes), plus CQL's own `//` comments and `$$`
/// strings outside quotes. Fragments are literals of the application; the
/// error is internal (`500`).
pub(crate) fn check_cql(what: &str, cql: &str) -> Result<()> {
    use phurax_core::db::{SqlSyntax, check_clause};

    check_clause(what, cql, SqlSyntax::STANDARD)?;
    // Quotes are balanced now; look outside them.
    let mut quote: Option<char> = None;
    let mut prev = '\0';
    for c in cql.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if (c == '/' || c == '$') && prev == c => {
                return Err(Error::internal(anyhow::anyhow!(
                    "{what} `{cql}` is refused: `{c}{c}` (a CQL comment or string) is not \
                     allowed; write it as a plain condition with placeholders"
                )));
            }
            None => {}
        }
        // A closing quote must not pair with the next character.
        prev = if quote.is_none() && (c == '\'' || c == '"') {
            '\0'
        } else {
            c
        };
    }
    Ok(())
}

/// Quotes each `.`-separated part of a CQL identifier, doubling `"`.
pub(crate) fn quote(ident: &str) -> String {
    ident
        .split('.')
        .map(|p| format!("\"{}\"", p.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(".")
}

// ---------------------------------------------------------------- rows, binds

phurax_core::__timestamp_type!("millisecond");

/// Milliseconds since the Unix epoch: CQL's `timestamp`. Sub-millisecond
/// digits are truncated (toward the epoch).
fn to_cql(t: Timestamp) -> scylla::value::CqlTimestamp {
    scylla::value::CqlTimestamp(t.0.as_millisecond())
}

/// The time of a CQL `timestamp`; an error outside jiff's range
/// (years -9999 to 9999).
fn from_cql(
    ts: scylla::value::CqlTimestamp,
) -> std::result::Result<Timestamp, phurax_core::db::__jiff::Error> {
    phurax_core::db::__jiff::Timestamp::from_millisecond(ts.0).map(Timestamp)
}

/// Midnight UTC of a CQL `date` (days with the epoch at 2^31).
fn from_cql_date(
    date: scylla::value::CqlDate,
) -> std::result::Result<Timestamp, phurax_core::db::__jiff::Error> {
    let days = i64::from(date.0) - (1 << 31);
    phurax_core::db::__jiff::Timestamp::from_second(days * 86_400).map(Timestamp)
}

impl SerializeValue for Timestamp {
    /// Writes a CQL `timestamp` (milliseconds; finer digits are truncated).
    fn serialize<'b>(
        &self,
        typ: &ColumnType,
        writer: scylla::serialize::writers::CellWriter<'b>,
    ) -> std::result::Result<
        scylla::serialize::writers::WrittenCellProof<'b>,
        scylla::serialize::SerializationError,
    > {
        to_cql(*self).serialize(typ, writer)
    }
}

impl<'f, 'm> DeserializeValue<'f, 'm> for Timestamp {
    fn type_check(typ: &ColumnType) -> std::result::Result<(), TypeCheckError> {
        <scylla::value::CqlTimestamp as DeserializeValue>::type_check(typ).or_else(|e| {
            <scylla::value::CqlDate as DeserializeValue>::type_check(typ).map_err(|_| e)
        })
    }

    fn deserialize(
        typ: &'m ColumnType<'m>,
        v: Option<FrameSlice<'f>>,
    ) -> std::result::Result<Self, DeserializationError> {
        let t = match typ {
            ColumnType::Native(NativeType::Date) => from_cql_date(
                <scylla::value::CqlDate as DeserializeValue>::deserialize(typ, v)?,
            ),
            _ => from_cql(<scylla::value::CqlTimestamp as DeserializeValue>::deserialize(typ, v)?),
        };
        t.map_err(DeserializationError::new)
    }
}

/// One column of a [`Row`]: name, type and the raw value.
#[derive(Clone, Debug)]
struct Cell {
    name: String,
    typ: ColumnType<'static>,
    value: Option<bytes::Bytes>,
}

/// A result row, read by column name with [`column()`] or [`Row::get`].
///
/// It keeps the serialized values, so any type with the driver's
/// `DeserializeValue` can be read. Also usable with the driver directly:
/// `pager.rows_stream::<Row>()`.
#[derive(Clone, Debug, Default)]
pub struct Row {
    cells: Vec<Cell>,
}

impl Row {
    /// Reads column `name`.
    pub fn get<T>(&self, name: &str) -> Result<T>
    where
        T: for<'f, 'm> DeserializeValue<'f, 'm>,
    {
        let cell =
            self.cells.iter().find(|c| c.name == name).ok_or_else(|| {
                Error::internal(anyhow::anyhow!("the result has no column `{name}`"))
            })?;
        decode(cell)
    }

    /// Reads the column at `index` (0-based).
    pub fn get_at<T>(&self, index: usize) -> Result<T>
    where
        T: for<'f, 'm> DeserializeValue<'f, 'm>,
    {
        let cell = self
            .cells
            .get(index)
            .ok_or_else(|| Error::internal(anyhow::anyhow!("the result has no column {index}")))?;
        decode(cell)
    }

    /// The column names, in result order.
    pub fn columns(&self) -> impl Iterator<Item = &str> {
        self.cells.iter().map(|c| c.name.as_str())
    }
}

fn decode<T>(cell: &Cell) -> Result<T>
where
    T: for<'f, 'm> DeserializeValue<'f, 'm>,
{
    let fail = |e: &dyn std::fmt::Display| {
        Error::internal(anyhow::anyhow!(
            "column `{}` cannot be read as {}: {e}",
            cell.name,
            std::any::type_name::<T>()
        ))
    };
    T::type_check(&cell.typ).map_err(|e| fail(&e))?;
    T::deserialize(&cell.typ, cell.value.as_ref().map(FrameSlice::new)).map_err(|e| fail(&e))
}

impl<'f, 'm> DeserializeRow<'f, 'm> for Row {
    fn type_check(_specs: &[ColumnSpec]) -> std::result::Result<(), TypeCheckError> {
        Ok(())
    }

    fn deserialize(row: ColumnIterator<'f, 'm>) -> std::result::Result<Self, DeserializationError> {
        let mut cells = Vec::with_capacity(row.columns_remaining());
        for column in row {
            let column = column?;
            cells.push(Cell {
                name: column.spec.name().to_string(),
                typ: column.spec.typ().clone().into_owned(),
                value: column.slice.map(|s| s.to_bytes()),
            });
        }
        Ok(Self { cells })
    }
}

/// Reads column `name` of `row` (used by the code `#[derive(Entity)]`
/// generates).
pub fn column<T>(row: &Row, name: &str) -> Result<T>
where
    T: for<'f, 'm> DeserializeValue<'f, 'm>,
{
    row.get(name)
}

type BoxedValue<'a> = Box<dyn SerializeValue + Send + Sync + 'a>;

/// A borrowed bind value.
type Value<'v> = &'v (dyn SerializeValue + Sync);

/// Collects the column values of an entity. Used by the code
/// `#[derive(Entity)]` generates.
#[derive(Default)]
pub struct Binder {
    values: Vec<(&'static str, BoxedValue<'static>)>,
}

impl Binder {
    /// Adds the value of `column` (any type with the driver's
    /// [`SerializeValue`]; it is cloned).
    pub fn bind<T>(&mut self, column: &'static str, value: &T) -> Result<()>
    where
        T: SerializeValue + Clone + Send + Sync + 'static,
    {
        self.values.push((column, Box::new(value.clone())));
        Ok(())
    }

    fn get(&self, column: &str) -> Result<Value<'_>> {
        self.values
            .iter()
            .find(|(c, _)| *c == column)
            .map(|(_, v)| &**v as Value<'_>)
            .ok_or_else(|| {
                Error::internal(anyhow::anyhow!("no value was bound for column `{column}`"))
            })
    }
}

// ------------------------------------------------------------------ entities

/// A table mapping. Derive it with `#[derive(Entity)]`.
pub trait Entity<B>: Sized + Send + Sync + 'static {
    /// Type of the primary key (ordered: `list_all` sorts by it).
    type Id: SerializeValue + Ord + Send + Sync;
    /// Table name (`table` or `keyspace.table`).
    const TABLE: &'static str;
    /// Primary key column.
    const ID_COLUMN: &'static str;
    /// All columns, in field order.
    const COLUMNS: &'static [&'static str];
    /// The tenant column of a multi-tenant entity (`#[tenant]` field).
    const TENANT_COLUMN: Option<&'static str> = None;
    /// The primary key value.
    fn id(&self) -> &Self::Id;
    /// The tenant the row belongs to (multi-tenant entities only).
    fn tenant(&self) -> Option<&str> {
        None
    }
    /// Binds all columns in [`Entity::COLUMNS`] order.
    fn bind_columns(&self, binder: &mut Binder) -> Result<()>;
    /// Reads a row with all [`Entity::COLUMNS`].
    fn from_row(row: &Row) -> Result<Self>;
}

/// An entity without a tenant column: the [`Repository`] methods work directly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is tenant-scoped, so it can only be accessed for one tenant",
    label = "needs a tenant",
    note = "use `repo.tenant(&tenant).<method>(..)` and take `tenant: Tenant` as a handler parameter"
)]
pub trait Unscoped<B>: Entity<B> {}

/// An entity with a `#[tenant]` column: access goes through [`Repository::tenant`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no tenant column",
    note = "mark the tenant column with #[tenant] in #[derive(Entity)], or use the repository directly"
)]
pub trait TenantScoped<B>: Entity<B> {}

/// Extra items for `#[derive(Entity)]`: none on Cassandra.
#[doc(hidden)]
#[macro_export]
macro_rules! __cassandra_entity {
    ($t:ty) => {};
}
#[doc(hidden)]
pub use crate::__cassandra_entity as __entity;

/// The primary key of a table.
#[derive(Debug)]
struct TableKey {
    partition: Vec<String>,
    clustering: Vec<String>,
}

impl TableKey {
    fn contains(&self, column: &str) -> bool {
        self.partition
            .iter()
            .chain(&self.clustering)
            .any(|c| c == column)
    }
}

fn short_name<E>() -> &'static str {
    let full = std::any::type_name::<E>();
    full.rsplit("::").next().unwrap_or(full)
}

fn not_found<E>() -> Error {
    Error::not_found(format!("{} not found", short_name::<E>()))
}

// -------------------------------------------------------------- repositories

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

impl<E: Entity<Backend>> Component for Repository<E> {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<Db>().await?;
            Ok(Self::new((*db).clone()))
        })
    }
}

/// How the tenant filter applies to a table.
struct Layout {
    key: Arc<TableKey>,
    /// The tenant column is part of the primary key.
    tenant_in_key: bool,
    /// `WHERE tenant = ?` selects whole partitions (no `ALLOW FILTERING`).
    tenant_is_partition: bool,
}

/// The CQL behind both the unscoped and the tenant-scoped API.
struct Ops<'a, E> {
    db: &'a Db,
    tenant: Option<&'a str>,
    _entity: PhantomData<fn() -> E>,
}

impl<'a, E: Entity<Backend>> Ops<'a, E> {
    fn columns() -> String {
        E::COLUMNS
            .iter()
            .map(|c| quote(c))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn select() -> String {
        format!("SELECT {} FROM {}", Self::columns(), quote(E::TABLE))
    }

    fn tenant_column() -> Result<&'static str> {
        E::TENANT_COLUMN
            .ok_or_else(|| Error::internal(anyhow::anyhow!("entity has no tenant column")))
    }

    /// Reads the table's key and checks that the entity maps all of it.
    async fn layout(&self) -> Result<Layout> {
        let key = self.db.table_key(E::TABLE).await?;
        let allowed = |c: &String| c == E::ID_COLUMN || Some(c.as_str()) == E::TENANT_COLUMN;
        if !key.contains(E::ID_COLUMN) || !key.partition.iter().chain(&key.clustering).all(allowed)
        {
            let tenant = E::TENANT_COLUMN
                .map(|t| format!(", or PRIMARY KEY (({t}), {})", E::ID_COLUMN))
                .unwrap_or_default();
            return Err(Error::internal(anyhow::anyhow!(
                "table `{}` has the primary key ({}): a repository of {} needs PRIMARY KEY ({}){tenant}",
                E::TABLE,
                key.partition
                    .iter()
                    .chain(&key.clustering)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                short_name::<E>(),
                E::ID_COLUMN,
            )));
        }
        let tenant_in_key = E::TENANT_COLUMN.is_some_and(|t| key.contains(t));
        let tenant_is_partition =
            E::TENANT_COLUMN.is_some_and(|t| key.partition.len() == 1 && key.partition[0] == t);
        Ok(Layout {
            key,
            tenant_in_key,
            tenant_is_partition,
        })
    }

    /// ` WHERE "tenant" = ?[ ALLOW FILTERING]` for scoped scans.
    fn scan_filter(&self, layout: &Layout) -> Result<String> {
        match self.tenant {
            None => Ok(String::new()),
            Some(_) => {
                let filtering = if layout.tenant_is_partition {
                    ""
                } else {
                    " ALLOW FILTERING"
                };
                Ok(format!(
                    " WHERE {} = ?{filtering}",
                    quote(Self::tenant_column()?)
                ))
            }
        }
    }

    fn check_owner(&self, entity: &E) -> Result<()> {
        match self.tenant {
            Some(t) if entity.tenant() != Some(t) => {
                Err(Error::forbidden("the entity belongs to another tenant"))
            }
            _ => Ok(()),
        }
    }

    /// ` WHERE "id" = ?[ AND "tenant" = ?]` and its values.
    fn key_filter<'v>(
        &'v self,
        layout: &Layout,
        id: &'v E::Id,
    ) -> Result<(String, Vec<Value<'v>>)> {
        let mut cql = format!(" WHERE {} = ?", quote(E::ID_COLUMN));
        let mut values: Vec<Value<'v>> = vec![id];
        if layout.tenant_in_key
            && let Some(t) = &self.tenant
        {
            cql.push_str(&format!(" AND {} = ?", quote(Self::tenant_column()?)));
            values.push(t);
        }
        Ok((cql, values))
    }

    async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        let layout = self.layout().await?;
        let (filter, values) = self.key_filter(&layout, id)?;
        let row = self
            .db
            .first(&format!("{}{filter}", Self::select()), values)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let entity = E::from_row(&row)?;
        // With `PRIMARY KEY (id)` the tenant is compared here: another
        // tenant's row is never returned.
        match self.tenant {
            Some(t) if entity.tenant() != Some(t) => Ok(None),
            _ => Ok(Some(entity)),
        }
    }

    async fn list_all(&self) -> Result<Vec<E>> {
        let layout = self.layout().await?;
        let cql = format!("{}{}", Self::select(), self.scan_filter(&layout)?);
        let values: Vec<Value<'_>> = self.tenant.iter().map(|t| t as Value<'_>).collect();
        let mut all = self
            .db
            .rows(&cql, values)
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<E>>>()?;
        if let Some(t) = self.tenant {
            all.retain(|e| e.tenant() == Some(t));
        }
        all.sort_by(|a, b| a.id().cmp(b.id()));
        Ok(all)
    }

    async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = size.clamp(1, 1000) as usize;
        Ok(self
            .list_all()
            .await?
            .into_iter()
            .skip((page as usize).saturating_mul(size))
            .take(size)
            .collect())
    }

    async fn count(&self) -> Result<i64> {
        let layout = self.layout().await?;
        let cql = format!(
            "SELECT COUNT(*) FROM {}{}",
            quote(E::TABLE),
            self.scan_filter(&layout)?
        );
        let values: Vec<Value<'_>> = self.tenant.iter().map(|t| t as Value<'_>).collect();
        let row = self
            .db
            .first(&cql, values)
            .await?
            .ok_or_else(|| Error::internal(anyhow::anyhow!("COUNT(*) returned no row")))?;
        row.get_at(0)
    }

    async fn persist(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        self.layout().await?;
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        let values = E::COLUMNS
            .iter()
            .map(|c| binder.get(c))
            .collect::<Result<Vec<_>>>()?;
        let cql = format!(
            "INSERT INTO {} ({}) VALUES ({}) IF NOT EXISTS",
            quote(E::TABLE),
            Self::columns(),
            vec!["?"; E::COLUMNS.len()].join(", ")
        );
        let (applied, _) = self.db.lwt(&cql, values).await?;
        if !applied {
            return Err(Error::conflict("resource already exists"));
        }
        self.find_by_id(entity.id())
            .await?
            .ok_or_else(not_found::<E>)
    }

    async fn update(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let layout = self.layout().await?;
        // Key and tenant columns keep their values.
        let sets: Vec<&str> = E::COLUMNS
            .iter()
            .copied()
            .filter(|c| !layout.key.contains(c) && Some(*c) != E::TENANT_COLUMN)
            .collect();
        if sets.is_empty() {
            return self
                .find_by_id(entity.id())
                .await?
                .ok_or_else(not_found::<E>);
        }
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        let mut values = sets
            .iter()
            .map(|c| binder.get(c))
            .collect::<Result<Vec<_>>>()?;
        let (filter, key_values) = self.key_filter(&layout, entity.id())?;
        values.extend(key_values);
        let condition = self.condition(&layout, &mut values)?;
        let cql = format!(
            "UPDATE {} SET {}{filter}{condition}",
            quote(E::TABLE),
            sets.iter()
                .map(|c| format!("{} = ?", quote(c)))
                .collect::<Vec<_>>()
                .join(", "),
        );
        let (applied, _) = self.db.lwt(&cql, values).await?;
        if !applied {
            return Err(not_found::<E>());
        }
        self.find_by_id(entity.id())
            .await?
            .ok_or_else(not_found::<E>)
    }

    /// ` IF "tenant" = ?` when the tenant is not in the key, else ` IF EXISTS`.
    fn condition<'v>(&'v self, layout: &Layout, values: &mut Vec<Value<'v>>) -> Result<String> {
        match &self.tenant {
            Some(t) if !layout.tenant_in_key => {
                values.push(t);
                Ok(format!(" IF {} = ?", quote(Self::tenant_column()?)))
            }
            _ => Ok(" IF EXISTS".into()),
        }
    }

    async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let layout = self.layout().await?;
        let (filter, mut values) = self.key_filter(&layout, id)?;
        let condition = self.condition(&layout, &mut values)?;
        let cql = format!("DELETE FROM {}{filter}{condition}", quote(E::TABLE));
        Ok(self.db.lwt(&cql, values).await?.0)
    }

    fn find<'q>(&self, where_clause: &'static str) -> Find<'q, E> {
        Find {
            clause: where_clause,
            order: None,
            allow_filtering: false,
            tenant: self.tenant.map(String::from),
            values: Vec::new(),
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

impl<E: Entity<Backend>> Repository<E> {
    /// A repository on an explicit session (useful in tests).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            _entity: PhantomData,
        }
    }

    /// The database, for hand-written CQL.
    pub fn db(&self) -> &Db {
        &self.db
    }

    fn ops(&self) -> Ops<'_, E> {
        Ops {
            db: &self.db,
            tenant: None,
            _entity: PhantomData,
        }
    }

    /// The operations for one tenant. Every query is filtered by the tenant
    /// column, and writes of rows of other tenants fail with `403`.
    pub fn tenant<'a>(&'a self, tenant: &'a Tenant) -> Scoped<'a, E>
    where
        E: TenantScoped<Backend>,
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
        E: Unscoped<Backend>,
    {
        self.ops().find_by_id(id).await
    }

    /// Loads by primary key, `404` if it does not exist.
    pub async fn get(&self, id: &E::Id) -> Result<E>
    where
        E: Unscoped<Backend>,
    {
        self.ops().find_by_id(id).await?.ok_or_else(not_found::<E>)
    }

    /// All rows, ordered by primary key. Reads the whole table (see the
    /// crate docs); use [`Repository::find`] for large tables.
    pub async fn list_all(&self) -> Result<Vec<E>>
    where
        E: Unscoped<Backend>,
    {
        self.ops().list_all().await
    }

    /// One page of rows (pages start at 0), ordered by primary key. Reads
    /// the whole table, like [`Repository::list_all`].
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>>
    where
        E: Unscoped<Backend>,
    {
        self.ops().page(page, size).await
    }

    /// Number of rows (`SELECT COUNT(*)`: a scan of the table).
    pub async fn count(&self) -> Result<i64>
    where
        E: Unscoped<Backend>,
    {
        self.ops().count().await
    }

    /// Inserts a row (`IF NOT EXISTS`) and returns it as stored. `409` if
    /// the key exists.
    pub async fn persist(&self, entity: &E) -> Result<E>
    where
        E: Unscoped<Backend>,
    {
        self.ops().persist(entity).await
    }

    /// Updates all columns of a row by primary key (`IF EXISTS`). `404` if
    /// it does not exist.
    pub async fn update(&self, entity: &E) -> Result<E>
    where
        E: Unscoped<Backend>,
    {
        self.ops().update(entity).await
    }

    /// Deletes by primary key (`IF EXISTS`); `true` if a row was deleted.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool>
    where
        E: Unscoped<Backend>,
    {
        self.ops().delete_by_id(id).await
    }

    /// A query with a CQL `WHERE` clause and bind parameters:
    /// `users.find("email = ?").bind(email).allow_filtering().one().await`.
    ///
    /// The clause must be a string literal (`&'static str`). Values go in
    /// through `bind`, never through string formatting, so this API cannot
    /// be used for CQL injection by accident. Cassandra refuses clauses
    /// that need a scan unless [`Find::allow_filtering`] is called.
    pub fn find<'q>(&self, where_clause: &'static str) -> Find<'q, E>
    where
        E: Unscoped<Backend>,
    {
        self.ops().find(where_clause)
    }
}

/// The repository operations for one tenant, from [`Repository::tenant`].
pub struct Scoped<'a, E> {
    ops: Ops<'a, E>,
}

impl<E: Entity<Backend>> Scoped<'_, E> {
    /// Loads by primary key within the tenant.
    pub async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        self.ops.find_by_id(id).await
    }

    /// Loads by primary key within the tenant, `404` otherwise (also when the
    /// row belongs to another tenant, so ids of other tenants are not revealed).
    pub async fn get(&self, id: &E::Id) -> Result<E> {
        self.ops.find_by_id(id).await?.ok_or_else(not_found::<E>)
    }

    /// All rows of the tenant, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>> {
        self.ops.list_all().await
    }

    /// One page of the tenant's rows.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        self.ops.page(page, size).await
    }

    /// Number of rows of the tenant.
    pub async fn count(&self) -> Result<i64> {
        self.ops.count().await
    }

    /// Inserts a row; `403` if the entity's tenant is not this tenant.
    ///
    /// The key is unique across tenants: `409` for an id another tenant
    /// already uses tells the caller that the id exists. Let the server
    /// choose ids (a random UUID) for tenant data, or put the tenant into
    /// the key, rather than accepting ids from clients.
    pub async fn persist(&self, entity: &E) -> Result<E> {
        self.ops.persist(entity).await
    }

    /// Updates a row of the tenant; `403` for a foreign entity, `404` if the
    /// row does not exist in this tenant.
    pub async fn update(&self, entity: &E) -> Result<E> {
        self.ops.update(entity).await
    }

    /// Deletes a row of the tenant; `false` if there is none.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        self.ops.delete_by_id(id).await
    }

    /// Like [`Repository::find`], restricted to the tenant: the statement
    /// is `WHERE "tenant" = ? AND <clause>`. The tenant filter comes first,
    /// and clauses that could leave their place (unbalanced parentheses,
    /// `;`, comments, `$$` strings, backslashes) are refused with `500`, so
    /// the clause cannot widen it. `ALLOW FILTERING` is added when the
    /// tenant is not the partition key.
    pub fn find<'q>(&self, where_clause: &'static str) -> Find<'q, E> {
        self.ops.find(where_clause)
    }
}

/// A query built by [`Repository::find`] or [`Scoped::find`].
pub struct Find<'q, E> {
    clause: &'static str,
    order: Option<&'static str>,
    allow_filtering: bool,
    tenant: Option<String>,
    values: Vec<BoxedValue<'q>>,
    db: Db,
    _entity: PhantomData<fn() -> E>,
}

impl<'q, E: Entity<Backend>> Find<'q, E> {
    /// Binds the next `?`.
    pub fn bind<T>(mut self, value: T) -> Self
    where
        T: SerializeValue + Send + Sync + 'q,
    {
        self.values.push(Box::new(value));
        self
    }

    /// Sets `ORDER BY` (literal only, like the clause; Cassandra orders by
    /// clustering columns within one partition only).
    pub fn order_by(mut self, order: &'static str) -> Self {
        self.order = Some(order);
        self
    }

    /// Adds `ALLOW FILTERING`: Cassandra then scans for rows the clause
    /// cannot find by key. Costly on large tables.
    pub fn allow_filtering(mut self) -> Self {
        self.allow_filtering = true;
        self
    }

    async fn prepare(&self) -> Result<(String, Vec<Value<'_>>)> {
        check_cql("find clause", self.clause)?;
        if let Some(order) = self.order {
            check_cql("order_by", order)?;
        }
        let ops = Ops::<E> {
            db: &self.db,
            tenant: self.tenant.as_deref(),
            _entity: PhantomData,
        };
        let mut values: Vec<Value<'_>> = Vec::new();
        let mut cql = format!("{} WHERE ", Ops::<E>::select());
        let mut filtering = self.allow_filtering;
        if let Some(t) = &self.tenant {
            // First, so that a comment in the clause cannot cut it off.
            let layout = ops.layout().await?;
            cql.push_str(&format!("{} = ? AND ", quote(Ops::<E>::tenant_column()?)));
            values.push(t);
            filtering |= !layout.tenant_is_partition;
        }
        cql.push_str(self.clause);
        values.extend(self.values.iter().map(|v| &**v as Value<'_>));
        if let Some(order) = self.order {
            cql.push_str(" ORDER BY ");
            cql.push_str(order);
        }
        if filtering && !self.clause.to_ascii_uppercase().contains("ALLOW FILTERING") {
            cql.push_str(" ALLOW FILTERING");
        }
        Ok((cql, values))
    }

    fn entities(&self, rows: Vec<Row>) -> Result<Vec<E>> {
        rows.iter()
            .map(E::from_row)
            // Also compared here, in case the clause changed the meaning.
            .filter(|e| match (&self.tenant, e) {
                (Some(t), Ok(e)) => e.tenant() == Some(t.as_str()),
                _ => true,
            })
            .collect()
    }

    /// All matching rows (in Cassandra's order unless `order_by` is set).
    pub async fn all(self) -> Result<Vec<E>> {
        let (cql, values) = self.prepare().await?;
        let rows = self.db.rows(&cql, values).await?;
        self.entities(rows)
    }

    /// The first matching row, if any.
    pub async fn optional(self) -> Result<Option<E>> {
        let (cql, values) = self.prepare().await?;
        let session = self.db.session();
        let mut stream = session
            .execute_iter(cql.as_str(), values)
            .await
            .map_err(Error::internal)?
            .rows_stream::<Row>()
            .map_err(Error::internal)?;
        while let Some(row) = stream.next().await {
            let row = row.map_err(Error::internal)?;
            if let Some(e) = self.entities(vec![row])?.pop() {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }

    /// The first matching row, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional().await?.ok_or_else(not_found::<E>)
    }
}

// ----------------------------------------------------------------- extension

/// Connects to the cluster, runs CQL migrations and registers the health
/// check `cassandra`.
#[derive(Default)]
pub struct DbExtension {
    // Not a unit struct: the facade builds every backend's extension with
    // `DbExtension::default()`.
    _private: (),
}

struct Health(Db);

#[async_trait]
impl HealthCheck for Health {
    fn name(&self) -> &str {
        KIND
    }
    async fn check(&self) -> std::result::Result<(), String> {
        self.0
            .first("SELECT release_version FROM system.local", ())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Extension for DbExtension {
    fn name(&self) -> &'static str {
        KIND
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        if !config.contains("db.url")
            && let Some(url) = dev_url(config).await?
        {
            config.set("db.url", url);
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let url: String = config.get("db.url")?;
        let password: Option<String> = config.get_opt("db.password")?;
        let connector = connect::Connector::from_config(config)?;
        let settings = connector.settings(&url, password.as_deref())?;
        let dev = config.profile().is_dev_or_test();
        connect::check_plaintext(
            config.get_or("db.tls", false)?,
            !dev,
            config.get_or("db.allow_plaintext", false)?,
        )?;
        // Cassandra takes a minute to start: wait longer for a Dev Service.
        let wait = Duration::from_secs(if dev { 180 } else { 10 });
        let session = retry(wait, || connect::open(&settings)).await?;
        connect::use_keyspace(&session, &settings.keyspace, dev).await?;
        let db = Db::new(session, settings.keyspace.clone());
        let migrate: bool = config.get_or("db.migrate_at_start", dev)?;
        if migrate {
            let dir: String = config.get_or("db.migrations", "migrations".to_string())?;
            let path = Path::new(&dir);
            if path.is_dir() {
                migrate::run(&db, path).await?;
                tracing::info!(dir, "database migrations applied");
            }
        }
        container.add_health_check(Arc::new(Health(db.clone())));
        if let Some(secrets) = container.try_get::<phurax_core::Secrets>() {
            rotate_credentials(&db, (*secrets).clone(), connector, url, password);
        }
        tracing::info!(database = KIND, keyspace = %settings.keyspace, "database connected");
        container.insert(db);
        Ok(())
    }
}

/// Follows rotated `db.url` / `db.password` secrets: a new session with the
/// new credentials replaces the old one (statements running on the old one
/// finish there).
fn rotate_credentials(
    db: &Db,
    secrets: phurax_core::Secrets,
    connector: connect::Connector,
    url: String,
    password: Option<String>,
) {
    let weak: Weak<Shared> = Arc::downgrade(&db.shared);
    let mut changes = secrets.subscribe();
    let mut current = (url, password);
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            let Some(shared) = weak.upgrade() else { return };
            let db = Db { shared };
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
            let reconnect = async {
                let settings = connector.settings(&next.0, next.1.as_deref())?;
                if settings.keyspace != db.keyspace() {
                    return Err(Error::config(
                        "a rotated db.url names another keyspace: restart to change it",
                    ));
                }
                let session = connect::open(&settings).await?;
                connect::use_keyspace(&session, &settings.keyspace, false).await?;
                Ok::<_, Error>(session)
            };
            match reconnect.await {
                Ok(session) => {
                    db.replace_session(session);
                    tracing::info!(target: "phurax::audit", action = "credentials.rotated", "database credentials rotated: a new session uses them");
                    current = next;
                }
                Err(e) => tracing::warn!(error = %e, "rotated database credentials not applied"),
            }
        }
    });
}

/// The `db.url` of a Dev Service in dev and test, or `None`.
#[allow(unused_variables)]
async fn dev_url(config: &Config) -> Result<Option<String>> {
    #[cfg(feature = "devservices")]
    {
        if !phurax_devservices::enabled(config) {
            return Ok(None);
        }
        let image = phurax_devservices::image(config, "cassandra", "cassandra:5.0")?;
        let spec = phurax_devservices::DevService::new("cassandra", image, 9042)
            // Small heap: a development node, not a production one.
            .env("MAX_HEAP_SIZE", "512M")
            .env("HEAP_NEWSIZE", "128M")
            .env("CASSANDRA_DC", "datacenter1")
            // The node announces this address in system.local; the driver
            // connects to it (with the published port), not to the
            // container's address, which the host may not reach.
            .env("CASSANDRA_BROADCAST_RPC_ADDRESS", "127.0.0.1");
        let r = phurax_devservices::start(config, &spec).await?;
        Ok(Some(format!("cassandra://{}:{}/phurax", r.host, r.port)))
    }
    #[cfg(not(feature = "devservices"))]
    Ok(None)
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
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_identifiers() {
        assert_eq!(quote("users"), "\"users\"");
        assert_eq!(quote("app.users"), "\"app\".\"users\"");
        assert_eq!(quote("we\"ird"), "\"we\"\"ird\"");
    }

    #[test]
    fn find_clauses_cannot_leave_their_place() {
        for ok in [
            "title = ?",
            "a = ? AND b IN (?, ?)",
            "name = 'it''s // $$ -- here'",
            "\"we//ird\" = ?",
        ] {
            assert!(check_cql("find clause", ok).is_ok(), "{ok}");
        }
        for bad in [
            "title = ?) OR (1=1",
            "title = ? OR 1=1 --",
            "title = ? /* x */",
            "title = ? // x",
            "title = $$x$$",
            "title = ?; DROP TABLE t",
            "title = 'open",
            "title = 'a\\'",
        ] {
            assert!(
                matches!(check_cql("find clause", bad), Err(Error::Internal(_))),
                "{bad}"
            );
        }
    }

    fn cell(typ: NativeType, value: Option<&[u8]>) -> Cell {
        Cell {
            name: "at".into(),
            typ: ColumnType::Native(typ),
            value: value.map(bytes::Bytes::copy_from_slice),
        }
    }

    /// The `[value]` a type writes for a CQL type: length prefix, bytes.
    fn written<T: SerializeValue>(value: &T, typ: NativeType) -> Vec<u8> {
        let mut buf = Vec::new();
        value
            .serialize(
                &ColumnType::Native(typ),
                scylla::serialize::writers::CellWriter::new(&mut buf),
            )
            .unwrap();
        buf
    }

    #[test]
    fn timestamps_are_cql_milliseconds() {
        let t: Timestamp = "2026-12-05T10:11:12.345Z".parse().unwrap();
        let ms = 1_796_465_472_345_i64;
        assert_eq!(t.as_millisecond(), ms);
        // Written like the driver's own `CqlTimestamp`.
        let bytes = written(&t, NativeType::Timestamp);
        assert_eq!(
            bytes,
            written(&scylla::value::CqlTimestamp(ms), NativeType::Timestamp)
        );
        assert_eq!(&bytes[4..], ms.to_be_bytes());
        // And read back.
        let read: Timestamp = decode(&cell(NativeType::Timestamp, Some(&bytes[4..]))).unwrap();
        assert_eq!(read, t);

        // Sub-millisecond digits are truncated when written.
        let fine: Timestamp = "2026-12-05T10:11:12.345999Z".parse().unwrap();
        assert_eq!(written(&fine, NativeType::Timestamp), bytes);

        // Before the epoch.
        let old: Timestamp = "1901-02-03T04:05:06.789Z".parse().unwrap();
        let b = written(&old, NativeType::Timestamp);
        assert!(i64::from_be_bytes(b[4..].try_into().unwrap()) < 0);
        assert_eq!(
            decode::<Timestamp>(&cell(NativeType::Timestamp, Some(&b[4..]))).unwrap(),
            old
        );

        // Nulls read as `None`; a non-null column needs a value.
        let null = cell(NativeType::Timestamp, None);
        assert_eq!(decode::<Option<Timestamp>>(&null).unwrap(), None);
        assert!(decode::<Timestamp>(&null).is_err());
        assert_eq!(
            written(&Some(t), NativeType::Timestamp),
            written(&t, NativeType::Timestamp)
        );

        // Other column types are refused, for reads and writes.
        assert!(decode::<Timestamp>(&cell(NativeType::Text, Some(b"x"))).is_err());
        assert!(decode::<Timestamp>(&cell(NativeType::BigInt, Some(&bytes[4..]))).is_err());
        let mut buf = Vec::new();
        assert!(
            t.serialize(
                &ColumnType::Native(NativeType::Text),
                scylla::serialize::writers::CellWriter::new(&mut buf),
            )
            .is_err()
        );

        // Out of jiff's range (years -9999 to 9999): an error, not a panic.
        let far = i64::MAX.to_be_bytes();
        assert!(decode::<Timestamp>(&cell(NativeType::Timestamp, Some(&far))).is_err());
    }

    #[test]
    fn dates_read_as_midnight_utc() {
        let date = |days: u32| (days.to_be_bytes(), NativeType::Date);
        let (b, typ) = date((1 << 31) + 1);
        let t: Timestamp = decode(&cell(typ, Some(&b))).unwrap();
        assert_eq!(t.to_string(), "1970-01-02T00:00:00Z");
        let (b, typ) = date((1 << 31) - 1);
        let t: Timestamp = decode(&cell(typ, Some(&b))).unwrap();
        assert_eq!(t.to_string(), "1969-12-31T00:00:00Z");
        let (b, typ) = date(0);
        assert!(
            decode::<Timestamp>(&cell(typ, Some(&b))).is_err(),
            "out of range"
        );
    }

    #[test]
    fn binder_keeps_values_by_column() {
        let mut b = Binder::default();
        b.bind("name", &"x".to_string()).unwrap();
        b.bind("note", &None::<String>).unwrap();
        assert!(b.get("name").is_ok());
        assert!(b.get("note").is_ok());
        assert!(b.get("other").is_err());
    }
}

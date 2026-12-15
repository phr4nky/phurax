//! Microsoft SQL Server persistence for Phurax (feature `mssql` of
//! `phurax`), on [tiberius](https://docs.rs/tiberius) with a bb8 pool.
//!
//! The application uses it through `phurax::db`, like every database:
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
//! // users.find("email = @P1").bind(email).one()
//!
//! // Transactions: `&mut tx` is a `&mut Connection`.
//! let mut tx = db.begin().await?;
//! tx.execute("UPDATE accounts SET balance = balance - @P1 WHERE id = @P2", &[&amount, &from]).await?;
//! outbox.publish(&mut tx, "transfers", &event).await?;
//! tx.commit().await?;
//! ```
//!
//! Configuration:
//!
//! ```toml
//! [db]
//! url = "mssql://app:pass@sql.corp.example:1433/app"  # omitted in dev/test: a Dev Service
//! max_connections = 10
//! migrate_at_start = true                             # default: true in dev/test, false in prod
//! migrations = "migrations"
//! # allow_plaintext = true                           # prod: accept encrypt=false / trust_server_certificate=true
//! ```
//!
//! # `db.url`
//!
//! `mssql://user:password@host:port/database` (also `sqlserver://`); the
//! port defaults to 1433, `%`-escape `@ : / ? # %` in the user, password
//! and database. `db.password` (or a secret of that name) replaces the
//! password. Only SQL Server authentication is supported. Options:
//!
//! | Option | Meaning |
//! |---|---|
//! | `encrypt=true` | default: TLS for everything, certificate verified against the system roots |
//! | `encrypt=strict` | TDS 8.0: TLS before the first byte (SQL Server 2022, Azure SQL) |
//! | `encrypt=false` | only the login is encrypted (logged as a warning; refused in prod) |
//! | `ca_cert=/etc/ssl/corp-ca.pem` | trust an internal CA in addition to the system roots |
//! | `trust_server_certificate=true` | no certificate verification; for development servers only (refused in prod) |
//! | `hostname_in_certificate=name` | expected name in the certificate (connecting by IP or alias) |
//! | `application_name=name` | shown in `sys.dm_exec_sessions` (default `phurax`) |
//! | `command_timeout=60` | seconds a server round-trip may take (default 30, `0` = none) |
//!
//! # SQL
//!
//! Placeholders are `@P1`, `@P2`, … (numbered, a value may be used twice).
//! `find` clauses and hand-written queries are string literals; values go
//! in as parameters only. A `find` clause or `order_by` with unbalanced
//! parentheses or quotes, `;` or a comment is refused (`500`, the reason
//! in the log): it could escape the tenant filter. Identifiers are quoted `[name]`; a `.` in a table
//! name separates the schema (`#[entity(table = "sales.orders")]`).
//! Entity fields map like this: `String` ↔ `NVARCHAR`, `i64` ↔ `BIGINT`,
//! `i32` ↔ `INT`, `bool` ↔ `BIT`, `f64` ↔ `FLOAT`, `Vec<u8>` ↔ `VARBINARY`,
//! `Uuid` ↔ `UNIQUEIDENTIFIER`, [`Timestamp`] ↔ `DATETIMEOFFSET`,
//! `tiberius::numeric::Numeric` ↔ `DECIMAL`; `Option<T>` for `NULL`. Other
//! field types implement [`SqlValue`] and [`FromColumn`].
//!
//! # Timestamps
//!
//! [`Timestamp`] (a `jiff::Timestamp`) is written as `DATETIMEOFFSET` with
//! offset `+00:00` and 100-nanosecond precision; declare its columns
//! `DATETIMEOFFSET(7)` (or `DATETIME2(7)`, which then holds the UTC time).
//! It reads `DATETIMEOFFSET` with any offset as the
//! instant it stands for, and `DATETIME2`, `DATETIME` and `SMALLDATETIME` as
//! UTC. A timestamp before the year 1 (which SQL Server cannot store) is
//! sent as text, and the statement fails with a conversion error.
//! `Timestamp` and `Option<Timestamp>` bind in entities and `find` (see
//! [`SqlValue`]); hand-written queries (`&[&dyn ToSql]`) take `&ts` for a
//! `Timestamp`, but not an `Option<Timestamp>` (tiberius' `ToSql` cannot be
//! implemented for it outside tiberius).
//!
//! # Migrations
//!
//! Files `<version>_<name>.sql` in `db.migrations`, applied in version
//! order, each in one transaction, and recorded in `_phurax_migrations`.
//! Statements end with `;` — **`GO` is not supported** (it is not SQL but a
//! client command); `CREATE PROCEDURE`/`VIEW`/`TRIGGER` work because every
//! statement runs as its own batch. Statements that SQL Server refuses in a
//! transaction (`CREATE DATABASE`, `ALTER DATABASE`, full-text catalogs)
//! cannot be migrations. Start-up fails, naming the file, when an applied
//! migration was edited or deleted; several instances starting at once
//! migrate one after the other (`sp_getapplock`).
//!
//! # Framework tables
//!
//! The outbox, idempotent consumers, cluster locks and API keys create
//! their tables (`phurax_*`) in the login's default schema. Times are
//! `DATETIME2` in UTC from the database clock (`SYSUTCDATETIME()`); keys
//! compare exactly (`Latin1_General_100_BIN2`). SQL Server 2017 or later
//! (or Azure SQL) is required.
//!
//! # Dev Service
//!
//! Without `db.url` in dev and test, a container of
//! `mcr.microsoft.com/mssql/server:2022-latest` starts (`linux/amd64`;
//! emulated on Apple silicon, the first start takes a minute or two) and the
//! database `phurax` is created. Another image (such as
//! `mcr.microsoft.com/azure-sql-edge`) can be set with
//! `devservices.mssql.image`. Running the image accepts the SQL Server EULA
//! (developer edition).
//!
//! # Transactions
//!
//! A [`Transaction`] dropped without `commit` is rolled back (in a
//! background task, so the next statement on that connection waits for
//! it); a connection never returns to the pool with a transaction open or
//! a response half read. The pool also checks out connections with
//! `IF @@TRANCOUNT > 0 ROLLBACK`, which ends transactions opened by
//! hand-written `BEGIN TRANSACTION`.
//!
//! # Limitations
//!
//! - Integrated (Windows/Kerberos) and Entra ID authentication are not
//!   supported.
//! - A connection whose request was cancelled (a dropped future, a command
//!   timeout) is closed rather than reused.

use std::marker::PhantomData;
use std::sync::Arc;

use phurax_core::{BoxFuture, Component, Container, Error, Result, Tenant};
use tiberius::{ColumnData, FromSqlOwned, ToSql};

mod conn;
mod extension;
mod migrate;
mod stores;
mod timestamp;
mod url;

pub use conn::{Connection, Manager, PooledConnection, Transaction, is_input_error};
pub use extension::DbExtension;
pub use phurax_core::db::OutboxRecord;
pub use stores::{claim_message, write_outbox};
pub use tiberius;
pub use timestamp::Timestamp;

use conn::as_params;

/// Which database this is.
pub const KIND: &str = "mssql";

/// Marker type for the backend traits ([`Entity<Backend>`](Entity)).
#[derive(Clone, Copy, Debug, Default)]
pub struct Backend;

/// A result row.
pub type Row = tiberius::Row;

/// The connection pool, injectable with `#[inject] db: Db`.
#[derive(Clone)]
pub struct Db {
    pool: bb8::Pool<Manager>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("state", &self.pool.state())
            .finish()
    }
}

fn pool_err(e: bb8::RunError<Error>) -> Error {
    match e {
        bb8::RunError::User(e) => e,
        bb8::RunError::TimedOut => Error::unavailable("no database connection available"),
    }
}

impl Db {
    /// Wraps a pool (useful in tests).
    pub fn new(pool: bb8::Pool<Manager>) -> Self {
        Self { pool }
    }

    /// The bb8 pool.
    pub fn pool(&self) -> &bb8::Pool<Manager> {
        &self.pool
    }

    /// A connection from the pool, for hand-written queries.
    pub async fn connection(&self) -> Result<PooledConnection> {
        self.pool.get_owned().await.map_err(pool_err)
    }

    /// Starts a transaction: `let mut tx = db.begin().await?; …; tx.commit().await?`.
    pub async fn begin(&self) -> Result<Transaction> {
        Transaction::begin(self.connection().await?).await
    }

    /// Rows of a query on a pooled connection:
    /// `db.query("SELECT … WHERE id = @P1", &[&id])`. A statement that may
    /// leave session state behind closes the connection afterwards, as for
    /// [`Connection::query`].
    pub async fn query(&self, sql: &'static str, params: &[&dyn ToSql]) -> Result<Vec<Row>> {
        self.connection().await?.fetch(sql, params).await
    }

    /// Runs a statement on a pooled connection; returns the affected rows.
    pub async fn execute(&self, sql: &'static str, params: &[&dyn ToSql]) -> Result<u64> {
        self.connection().await?.run(sql, params).await
    }

    pub(crate) async fn fetch(
        &self,
        sql: &str,
        params: &[ColumnData<'static>],
    ) -> Result<Vec<Row>> {
        self.connection()
            .await?
            .fetch(sql, &as_params(params))
            .await
    }

    pub(crate) async fn run(&self, sql: &str, params: &[ColumnData<'static>]) -> Result<u64> {
        self.connection().await?.run(sql, &as_params(params)).await
    }
}

impl Component for Db {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Db>().map(|d| (*d).clone()).ok_or_else(|| {
                Error::Injection(
                    "`Db` is provided by the mssql extension, which did not start".into(),
                )
            })
        })
    }
}

// ------------------------------------------------------------------ values

/// A value of any lifetime as an owned parameter.
pub(crate) fn owned(data: ColumnData<'_>) -> ColumnData<'static> {
    use std::borrow::Cow;
    match data {
        ColumnData::U8(v) => ColumnData::U8(v),
        ColumnData::I16(v) => ColumnData::I16(v),
        ColumnData::I32(v) => ColumnData::I32(v),
        ColumnData::I64(v) => ColumnData::I64(v),
        ColumnData::F32(v) => ColumnData::F32(v),
        ColumnData::F64(v) => ColumnData::F64(v),
        ColumnData::Bit(v) => ColumnData::Bit(v),
        ColumnData::String(v) => ColumnData::String(v.map(|s| Cow::Owned(s.into_owned()))),
        ColumnData::Guid(v) => ColumnData::Guid(v),
        ColumnData::Binary(v) => ColumnData::Binary(v.map(|b| Cow::Owned(b.into_owned()))),
        ColumnData::Numeric(v) => ColumnData::Numeric(v),
        ColumnData::Xml(v) => ColumnData::Xml(v.map(|x| Cow::Owned(x.into_owned()))),
        ColumnData::DateTime(v) => ColumnData::DateTime(v),
        ColumnData::SmallDateTime(v) => ColumnData::SmallDateTime(v),
        ColumnData::Time(v) => ColumnData::Time(v),
        ColumnData::Date(v) => ColumnData::Date(v),
        ColumnData::DateTime2(v) => ColumnData::DateTime2(v),
        ColumnData::DateTimeOffset(v) => ColumnData::DateTimeOffset(v),
    }
}

/// A value for a bind parameter (entity fields, keys, `find(..).bind(..)`).
///
/// Implemented for `bool`, `u8`, `i16`, `i32`, `i64`, `f32`, `f64`, `str`,
/// `String`, `Cow<str>`, `[u8]`, `Vec<u8>`, `Cow<[u8]>`, `Uuid`,
/// `Numeric`, `XmlData` and [`Timestamp`], for references to them and for
/// `Option<T>` (`NULL` of `T`'s SQL type). Implement it for your own field
/// types; `Option` of them then works too.
///
/// (A trait of its own rather than [`tiberius::ToSql`]: Rust allows no
/// `ToSql` impl for `Option<Timestamp>` outside tiberius.)
pub trait SqlValue: Send + Sync {
    /// The parameter value.
    fn sql_value(&self) -> ColumnData<'_>;
    /// `NULL` of this type's SQL type, for `None`.
    fn sql_null() -> ColumnData<'static>;
}

macro_rules! sql_value {
    ($($t:ty => $variant:ident),* $(,)?) => {$(
        impl SqlValue for $t {
            fn sql_value(&self) -> ColumnData<'_> {
                ToSql::to_sql(self)
            }
            fn sql_null() -> ColumnData<'static> {
                ColumnData::$variant(None)
            }
        }
    )*};
}

sql_value!(
    bool => Bit,
    u8 => U8,
    i16 => I16,
    i32 => I32,
    i64 => I64,
    f32 => F32,
    f64 => F64,
    String => String,
    std::borrow::Cow<'_, str> => String,
    Vec<u8> => Binary,
    std::borrow::Cow<'_, [u8]> => Binary,
    tiberius::Uuid => Guid,
    tiberius::numeric::Numeric => Numeric,
    tiberius::xml::XmlData => Xml,
    Timestamp => DateTimeOffset,
);

impl SqlValue for str {
    fn sql_value(&self) -> ColumnData<'_> {
        ColumnData::String(Some(self.into()))
    }
    fn sql_null() -> ColumnData<'static> {
        ColumnData::String(None)
    }
}

impl SqlValue for [u8] {
    fn sql_value(&self) -> ColumnData<'_> {
        ColumnData::Binary(Some(self.into()))
    }
    fn sql_null() -> ColumnData<'static> {
        ColumnData::Binary(None)
    }
}

impl<T: SqlValue + ?Sized> SqlValue for &T {
    fn sql_value(&self) -> ColumnData<'_> {
        (**self).sql_value()
    }
    fn sql_null() -> ColumnData<'static> {
        T::sql_null()
    }
}

impl<T: SqlValue> SqlValue for Option<T> {
    fn sql_value(&self) -> ColumnData<'_> {
        match self {
            Some(v) => v.sql_value(),
            None => T::sql_null(),
        }
    }
    fn sql_null() -> ColumnData<'static> {
        T::sql_null()
    }
}

/// Collects bind parameters. Used by the code `#[derive(Entity)]` generates.
#[derive(Default)]
pub struct Binder {
    params: Vec<ColumnData<'static>>,
}

impl Binder {
    /// Adds a parameter. `column` names it (SQL binds by position).
    pub fn bind<T: SqlValue + ?Sized>(&mut self, column: &'static str, value: &T) -> Result<()> {
        let _ = column;
        self.push(value);
        Ok(())
    }

    fn push<T: SqlValue + ?Sized>(&mut self, value: &T) {
        self.params.push(owned(value.sql_value()));
    }

    fn push_str(&mut self, value: &str) {
        self.push(&value);
    }

    fn len(&self) -> usize {
        self.params.len()
    }
}

/// A Rust type read from a column. Implemented for the types tiberius
/// converts (see the crate docs) and their `Option`; implement it for your
/// own types to use them as entity fields.
pub trait FromColumn: Sized {
    /// Converts the column value.
    fn from_column(data: ColumnData<'static>) -> std::result::Result<Self, String>;
}

macro_rules! from_column {
    ($($t:ty),* $(,)?) => {$(
        impl FromColumn for $t {
            fn from_column(data: ColumnData<'static>) -> std::result::Result<Self, String> {
                <$t as FromSqlOwned>::from_sql_owned(data)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "is NULL; use an Option field".to_string())
            }
        }
        impl FromColumn for Option<$t> {
            fn from_column(data: ColumnData<'static>) -> std::result::Result<Self, String> {
                <$t as FromSqlOwned>::from_sql_owned(data).map_err(|e| e.to_string())
            }
        }
    )*};
}

from_column!(
    bool,
    u8,
    i16,
    i32,
    i64,
    f32,
    f64,
    String,
    Vec<u8>,
    tiberius::Uuid,
    tiberius::numeric::Numeric,
    tiberius::xml::XmlData,
    Timestamp,
);

/// Reads column `name` of `row` (used by the code `#[derive(Entity)]`
/// generates).
pub fn column<T: FromColumn>(row: &Row, name: &str) -> Result<T> {
    let data = row.get_column_data(name).map_err(Error::internal)?;
    T::from_column(data.clone())
        .map_err(|e| Error::internal(anyhow::anyhow!("column `{name}`: {e}")))
}

// ---------------------------------------------------------------- entities

/// A table mapping. Derive it with `#[derive(Entity)]`.
pub trait Entity<B>: Sized + Send + Sync + Unpin + 'static {
    /// Type of the primary key.
    type Id: SqlValue;
    /// Table name (`schema.table` allowed).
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

/// Extra impls for `#[derive(Entity)]`: none on SQL Server.
#[doc(hidden)]
#[macro_export]
macro_rules! __mssql_entity {
    ($t:ty) => {};
}
#[doc(hidden)]
pub use crate::__mssql_entity as __entity;

/// Quotes an identifier as `[name]`; `.` separates schema and name.
pub(crate) fn quote(ident: &str) -> String {
    ident
        .split('.')
        .map(|p| format!("[{}]", p.replace(']', "]]")))
        .collect::<Vec<_>>()
        .join(".")
}

fn placeholder(n: usize) -> String {
    format!("@P{n}")
}

fn short_name<E>() -> &'static str {
    let full = std::any::type_name::<E>();
    full.rsplit("::").next().unwrap_or(full)
}

fn not_found<E>() -> Error {
    Error::not_found(format!("{} not found", short_name::<E>()))
}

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
            let db: Arc<Db> = c.get::<Db>().await?;
            Ok(Self::new((*db).clone()))
        })
    }
}

/// The SQL behind both the unscoped and the tenant-scoped API. `tenant` adds
/// `AND [tenant_column] = @Pn` to every statement, compared exactly
/// ([`tenant_eq`]), and rows read are checked again in Rust.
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

    fn id_filter(param: usize) -> String {
        format!(" WHERE {} = {}", quote(E::ID_COLUMN), placeholder(param))
    }

    /// ` AND [tenant] = @Pn` (or `WHERE …` when `first`), if scoped.
    fn tenant_filter(&self, param: usize, first: bool) -> Result<String> {
        match self.tenant {
            None => Ok(String::new()),
            Some(_) => {
                let kw = if first { "WHERE" } else { "AND" };
                Ok(format!(" {kw} {}", tenant_eq::<E>(param)?))
            }
        }
    }

    /// The row, if it belongs to the tenant (see [`owns`]).
    fn owned(&self, row: Option<E>) -> Option<E> {
        row.filter(|e| owns(self.tenant, e))
    }

    fn bind_tenant(&self, binder: &mut Binder) {
        if let Some(t) = self.tenant {
            binder.push_str(t);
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

    /// `SELECT … WHERE [id] = @Pid [AND [tenant] = @Pt]`.
    fn select_by_id(&self, id_param: usize, tenant_param: usize) -> Result<String> {
        Ok(format!(
            "{}{}{}",
            Self::select(),
            Self::id_filter(id_param),
            self.tenant_filter(tenant_param, false)?
        ))
    }

    async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        let sql = self.select_by_id(1, 2)?;
        let mut b = Binder::default();
        b.push(id);
        self.bind_tenant(&mut b);
        let row = self
            .db
            .fetch(&sql, &b.params)
            .await?
            .first()
            .map(E::from_row)
            .transpose()?;
        Ok(self.owned(row))
    }

    async fn list_all(&self) -> Result<Vec<E>> {
        let sql = format!(
            "{}{} ORDER BY {}",
            Self::select(),
            self.tenant_filter(1, true)?,
            quote(E::ID_COLUMN)
        );
        let mut b = Binder::default();
        self.bind_tenant(&mut b);
        let rows = self
            .db
            .fetch(&sql, &b.params)
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(rows.into_iter().filter(|e| owns(self.tenant, e)).collect())
    }

    async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = i64::from(size.clamp(1, 1000));
        let scoped = usize::from(self.tenant.is_some());
        let sql = format!(
            "{}{} ORDER BY {} OFFSET {} ROWS FETCH NEXT {} ROWS ONLY",
            Self::select(),
            self.tenant_filter(1, true)?,
            quote(E::ID_COLUMN),
            placeholder(1 + scoped),
            placeholder(2 + scoped),
        );
        let mut b = Binder::default();
        self.bind_tenant(&mut b);
        b.push(&(i64::from(page) * size));
        b.push(&size);
        let rows = self
            .db
            .fetch(&sql, &b.params)
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(rows.into_iter().filter(|e| owns(self.tenant, e)).collect())
    }

    async fn count(&self) -> Result<i64> {
        let sql = format!(
            "SELECT COUNT_BIG(*) AS n FROM {}{}",
            quote(E::TABLE),
            self.tenant_filter(1, true)?
        );
        let mut b = Binder::default();
        self.bind_tenant(&mut b);
        let rows = self.db.fetch(&sql, &b.params).await?;
        let row = rows
            .first()
            .ok_or_else(|| Error::internal(anyhow::anyhow!("COUNT returned no row")))?;
        column(row, "n")
    }

    /// The position (1-based) of the key among the columns.
    fn id_param() -> Result<usize> {
        E::COLUMNS
            .iter()
            .position(|c| *c == E::ID_COLUMN)
            .map(|i| i + 1)
            .ok_or_else(|| Error::internal(anyhow::anyhow!("id column missing in COLUMNS")))
    }

    // Writes run as one batch with a SELECT of the stored row (instead of
    // `OUTPUT INSERTED`, which SQL Server refuses on tables with triggers).
    // An error in the write (duplicate key) fails the whole call. Scoped
    // writes run in a transaction that commits only after the stored row
    // passed the exact owner check in Rust, so a row the tenant does not
    // own (a VARCHAR tenant column stores `acāme` as `acame`) never stays.

    /// Runs the batch `sql` in a transaction and commits only if `check`
    /// accepts the first row it returns; otherwise rolls back.
    async fn fetch_checked<T>(
        &self,
        sql: &str,
        params: &[ColumnData<'static>],
        check: impl FnOnce(Option<E>) -> Result<T>,
    ) -> Result<T> {
        let mut tx = self.db.begin().await?;
        let row = tx
            .fetch(sql, &as_params(params))
            .await?
            .first()
            .map(E::from_row)
            .transpose()?;
        match check(row) {
            Ok(v) => {
                tx.commit().await?;
                Ok(v)
            }
            Err(e) => {
                tx.rollback().await?;
                Err(e)
            }
        }
    }

    async fn persist(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let placeholders = (1..=E::COLUMNS.len())
            .map(placeholder)
            .collect::<Vec<_>>()
            .join(", ");
        let mut b = Binder::default();
        entity.bind_columns(&mut b)?;
        let tenant_param = b.len() + 1;
        self.bind_tenant(&mut b);
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({placeholders}); {}",
            quote(E::TABLE),
            Self::columns(),
            self.select_by_id(Self::id_param()?, tenant_param)?,
        );
        if self.tenant.is_some() {
            return self
                .fetch_checked(&sql, &b.params, |row| inserted(self.tenant, row))
                .await;
        }
        let row = self
            .db
            .fetch(&sql, &b.params)
            .await?
            .first()
            .map(E::from_row)
            .transpose()?;
        inserted(None, row)
    }

    async fn update(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let id_param = Self::id_param()?;
        let mut b = Binder::default();
        entity.bind_columns(&mut b)?;
        // Key and tenant columns keep their values.
        let mut sets = E::COLUMNS
            .iter()
            .enumerate()
            .filter(|(_, c)| **c != E::ID_COLUMN && Some(**c) != E::TENANT_COLUMN)
            .map(|(i, c)| format!("{} = {}", quote(c), placeholder(i + 1)))
            .collect::<Vec<_>>()
            .join(", ");
        if sets.is_empty() {
            sets = format!("{0} = {0}", quote(E::ID_COLUMN));
        }
        let tenant_param = b.len() + 1;
        self.bind_tenant(&mut b);
        let filter = format!(
            "{}{}",
            Self::id_filter(id_param),
            self.tenant_filter(tenant_param, false)?
        );
        let sql = format!(
            "UPDATE {} SET {sets}{filter}; IF @@ROWCOUNT > 0 {}",
            quote(E::TABLE),
            self.select_by_id(id_param, tenant_param)?,
        );
        if self.tenant.is_some() {
            return self
                .fetch_checked(&sql, &b.params, |row| updated(self.tenant, row))
                .await;
        }
        let row = self
            .db
            .fetch(&sql, &b.params)
            .await?
            .first()
            .map(E::from_row)
            .transpose()?;
        updated(None, row)
    }

    async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let sql = format!(
            "DELETE FROM {}{}{}",
            quote(E::TABLE),
            Self::id_filter(1),
            self.tenant_filter(2, false)?
        );
        let mut b = Binder::default();
        b.push(id);
        self.bind_tenant(&mut b);
        if self.tenant.is_none() {
            return Ok(self.db.run(&sql, &b.params).await? > 0);
        }
        // Scoped: the rows the filter matches are locked and checked
        // exactly in Rust first; rows of another tenant are not deleted.
        let lock = locked_by_id::<E>(1, 2)?;
        let mut tx = self.db.begin().await?;
        let rows = tx
            .fetch(&lock, &as_params(&b.params))
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<_>>>()?;
        if !all_owned(self.tenant, &rows) {
            tx.rollback().await?;
            return Ok(false);
        }
        let deleted = tx.run(&sql, &as_params(&b.params)).await?;
        if deleted != rows.len() as u64 {
            // A row appeared after the check: undo, do not guess.
            tx.rollback().await?;
            return Err(Error::conflict(
                "the row changed during the delete; retry the request",
            ));
        }
        tx.commit().await?;
        Ok(deleted > 0)
    }

    fn find(&self, where_clause: &'static str) -> Find<E> {
        Find {
            clause: where_clause,
            order: None,
            tenant: self.tenant.map(String::from),
            binder: Binder::default(),
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

/// `[tenant] = @Pn`, compared exactly. SQL Server's `=` follows the
/// column's collation (case- and accent-insensitive by default) and ignores
/// trailing spaces under every collation: the first comparison can use the
/// index, the second compares code points with a terminator appended.
fn tenant_eq<E: Entity<Backend>>(param: usize) -> Result<String> {
    let col = quote(
        E::TENANT_COLUMN
            .ok_or_else(|| Error::internal(anyhow::anyhow!("entity has no tenant column")))?,
    );
    let p = placeholder(param);
    Ok(format!(
        "({col} = {p} AND ({col} + N'|') COLLATE Latin1_General_100_BIN2 = ({p} + N'|'))"
    ))
}

/// Whether a row read in the scope of `tenant` belongs to it, compared
/// exactly in Rust, whatever the database's `=` let through.
fn owns<E: Entity<Backend>>(tenant: Option<&str>, entity: &E) -> bool {
    tenant.is_none_or(|t| entity.tenant() == Some(t))
}

/// `SELECT … WITH (UPDLOCK, HOLDLOCK) WHERE [id] = @Pid AND <tenant>`: the
/// rows a scoped delete would match, locked until the transaction ends.
fn locked_by_id<E: Entity<Backend>>(id_param: usize, tenant_param: usize) -> Result<String> {
    Ok(format!(
        "SELECT {} FROM {} WITH (UPDLOCK, HOLDLOCK){} AND {}",
        Ops::<E>::columns(),
        quote(E::TABLE),
        Ops::<E>::id_filter(id_param),
        tenant_eq::<E>(tenant_param)?
    ))
}

/// The row an insert read back, if it is the tenant's.
///
/// A tenant column that cannot hold the id exactly (`VARCHAR`, which stores
/// characters outside its code page as a best-fit look-alike; a too short
/// column; a trigger) stores another value, possibly another tenant's id.
/// That is an error, and the scoped insert's transaction rolls back.
fn inserted<E: Entity<Backend>>(tenant: Option<&str>, stored: Option<E>) -> Result<E> {
    match (tenant, stored) {
        (_, Some(e)) if owns(tenant, &e) => Ok(e),
        (None, _) => Err(not_found::<E>()),
        (Some(_), _) => Err(Error::internal(anyhow::anyhow!(
            "the inserted {} was stored with a tenant id other than the scope's; the insert was \
             rolled back. Make the tenant column hold every tenant id exactly (NVARCHAR, long \
             enough)",
            short_name::<E>()
        ))),
    }
}

/// The row an update read back, `404` (and the scoped update rolled back)
/// if it is not the tenant's.
fn updated<E: Entity<Backend>>(tenant: Option<&str>, stored: Option<E>) -> Result<E> {
    stored
        .filter(|e| owns(tenant, e))
        .ok_or_else(not_found::<E>)
}

/// Whether every row a scoped statement matched belongs to `tenant`.
fn all_owned<E: Entity<Backend>>(tenant: Option<&str>, rows: &[E]) -> bool {
    rows.iter().all(|e| owns(tenant, e))
}

impl<E: Entity<Backend>> Repository<E> {
    /// A repository on an explicit pool (useful in tests).
    pub fn new(db: Db) -> Self {
        Self {
            db,
            _entity: PhantomData,
        }
    }

    /// The pool, for hand-written queries.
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

    /// All rows, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>>
    where
        E: Unscoped<Backend>,
    {
        self.ops().list_all().await
    }

    /// One page of rows (pages start at 0), ordered by primary key.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>>
    where
        E: Unscoped<Backend>,
    {
        self.ops().page(page, size).await
    }

    /// Number of rows.
    pub async fn count(&self) -> Result<i64>
    where
        E: Unscoped<Backend>,
    {
        self.ops().count().await
    }

    /// Inserts a row and returns it as stored. `409` on a duplicate key.
    pub async fn persist(&self, entity: &E) -> Result<E>
    where
        E: Unscoped<Backend>,
    {
        self.ops().persist(entity).await
    }

    /// Updates all columns of a row by primary key. `404` if it does not exist.
    pub async fn update(&self, entity: &E) -> Result<E>
    where
        E: Unscoped<Backend>,
    {
        self.ops().update(entity).await
    }

    /// Deletes by primary key; `true` if a row was deleted.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool>
    where
        E: Unscoped<Backend>,
    {
        self.ops().delete_by_id(id).await
    }

    /// A query with a `WHERE` clause and bind parameters:
    /// `users.find("email = @P1").bind(email).one().await`.
    ///
    /// The clause must be a string literal (`&'static str`). Values go in
    /// through `bind`, never through string formatting, so this API cannot
    /// be used for SQL injection by accident.
    pub fn find(&self, where_clause: &'static str) -> Find<E>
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

    /// All rows of the tenant.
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
    /// The row is read back in the insert's transaction: if the tenant
    /// column stored another value than the tenant id (a column that cannot
    /// hold its characters or its length), the insert is rolled back and
    /// fails with `500`.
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

    /// Like [`Repository::find`]; the clause is wrapped in parentheses and
    /// combined with the tenant filter, so `OR` in the clause cannot widen it.
    pub fn find(&self, where_clause: &'static str) -> Find<E> {
        self.ops.find(where_clause)
    }
}

/// Refuses a `find` clause or `order_by` that could escape its place in the
/// statement: unbalanced parentheses or quotes, `;`, and comments (which
/// could hide the tenant filter). These are programming errors in a
/// literal, reported as `500` with the reason in the log.
fn check_fragment(what: &str, sql: &str) -> Result<()> {
    phurax_core::db::check_clause(what, sql, phurax_core::db::SqlSyntax::MSSQL)
}

/// A query built by [`Repository::find`] or [`Scoped::find`].
pub struct Find<E> {
    clause: &'static str,
    order: Option<&'static str>,
    tenant: Option<String>,
    binder: Binder,
    db: Db,
    _entity: PhantomData<fn() -> E>,
}

impl<E: Entity<Backend>> Find<E> {
    /// Binds the next parameter (`@P1`, `@P2`, … in order of the calls).
    /// Values implement [`SqlValue`]: `i64`, `String`, `&str`, `Uuid`,
    /// [`Timestamp`], their `Option`, ….
    pub fn bind<T: SqlValue>(mut self, value: T) -> Self {
        self.binder.push(&value);
        self
    }

    /// Sets `ORDER BY` (literal only, like the clause).
    pub fn order_by(mut self, order: &'static str) -> Self {
        self.order = Some(order);
        self
    }

    fn prepare(mut self) -> Result<(String, Vec<ColumnData<'static>>, Db)> {
        check_fragment("find clause", self.clause)?;
        if let Some(order) = self.order {
            check_fragment("order_by", order)?;
        }
        // The tenant filter comes first: the clause sits in its own
        // parentheses after it and cannot reach it.
        let mut sql = Ops::<E>::select();
        if let Some(t) = &self.tenant {
            let param = self.binder.len() + 1;
            sql.push_str(&format!(" WHERE {} AND", tenant_eq::<E>(param)?));
            self.binder.push_str(t);
        } else {
            sql.push_str(" WHERE");
        }
        sql.push_str(&format!(" ({})", self.clause));
        if let Some(order) = self.order {
            sql.push_str(" ORDER BY ");
            sql.push_str(order);
        }
        Ok((sql, self.binder.params, self.db))
    }

    /// All matching rows.
    pub async fn all(self) -> Result<Vec<E>> {
        let tenant = self.tenant.clone();
        let (sql, params, db) = self.prepare()?;
        let rows = db
            .fetch(&sql, &params)
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter(|e| owns(tenant.as_deref(), e))
            .collect())
    }

    /// The first matching row, if any.
    pub async fn optional(self) -> Result<Option<E>> {
        let tenant = self.tenant.clone();
        let (sql, params, db) = self.prepare()?;
        let row = db
            .fetch(&sql, &params)
            .await?
            .first()
            .map(E::from_row)
            .transpose()?;
        Ok(row.filter(|e| owns(tenant.as_deref(), e)))
    }

    /// The first matching row, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional().await?.ok_or_else(not_found::<E>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Doc {
        id: String,
        tenant: String,
    }

    impl Entity<Backend> for Doc {
        type Id = String;
        const TABLE: &'static str = "docs";
        const ID_COLUMN: &'static str = "id";
        const COLUMNS: &'static [&'static str] = &["id", "tenant"];
        const TENANT_COLUMN: Option<&'static str> = Some("tenant");
        fn id(&self) -> &String {
            &self.id
        }
        fn tenant(&self) -> Option<&str> {
            Some(&self.tenant)
        }
        fn bind_columns(&self, b: &mut Binder) -> Result<()> {
            b.bind("id", &self.id)?;
            b.bind("tenant", &self.tenant)
        }
        fn from_row(_: &Row) -> Result<Self> {
            unreachable!("not read in unit tests")
        }
    }

    #[test]
    fn tenant_filter_compares_exactly() {
        // Index-friendly `=`, then a binary comparison that also sees
        // trailing spaces (`=` pads under every collation).
        assert_eq!(
            tenant_eq::<Doc>(3).unwrap(),
            "([tenant] = @P3 AND ([tenant] + N'|') COLLATE Latin1_General_100_BIN2 = (@P3 + N'|'))"
        );
    }

    #[test]
    fn rows_of_other_tenants_are_dropped_in_rust() {
        let row = Doc {
            id: "1".into(),
            tenant: "acme".into(),
        };
        assert!(owns(Some("acme"), &row));
        for other in ["ACME", "acme ", "Acme", "acmé"] {
            assert!(!owns(Some(other), &row), "{other}");
        }
        assert!(owns::<Doc>(None, &row));
    }

    #[test]
    fn scoped_writes_roll_back_rows_stored_for_another_tenant() {
        let doc = |tenant: &str| Doc {
            id: "1".into(),
            tenant: tenant.into(),
        };
        // A VARCHAR tenant column stores `acāme` as `acame` (best fit): the
        // read-back in the insert's transaction finds no row of the tenant
        // (or one the Rust check refuses), and that rolls the insert back.
        let err = inserted::<Doc>(Some("acāme"), None).unwrap_err();
        assert_eq!(err.status(), 500);
        assert!(err.to_string().contains("rolled back"), "{err}");
        let err = inserted(Some("acāme"), Some(doc("acame"))).unwrap_err();
        assert_eq!(err.status(), 500);
        assert_eq!(
            inserted(Some("acme"), Some(doc("acme"))).unwrap().tenant,
            "acme"
        );
        assert_eq!(inserted(None, Some(doc("acme"))).unwrap().tenant, "acme");
        assert_eq!(inserted::<Doc>(None, None).unwrap_err().status(), 404);

        assert_eq!(
            updated(Some("acāme"), Some(doc("acame")))
                .unwrap_err()
                .status(),
            404
        );
        assert_eq!(
            updated::<Doc>(Some("acme"), None).unwrap_err().status(),
            404
        );
        assert_eq!(
            updated(Some("acme"), Some(doc("acme"))).unwrap().tenant,
            "acme"
        );

        assert!(!all_owned(Some("acāme"), &[doc("acame")]));
        assert!(!all_owned(Some("acme"), &[doc("acme"), doc("ACME")]));
        assert!(all_owned(Some("acme"), &[doc("acme")]));
        assert!(all_owned::<Doc>(Some("acme"), &[]));
    }

    #[test]
    fn scoped_delete_locks_the_rows_it_checks() {
        assert_eq!(
            locked_by_id::<Doc>(1, 2).unwrap(),
            format!(
                "SELECT [id], [tenant] FROM [docs] WITH (UPDLOCK, HOLDLOCK) WHERE [id] = @P1 AND {}",
                tenant_eq::<Doc>(2).unwrap()
            )
        );
    }

    #[test]
    fn quotes_identifiers() {
        assert_eq!(quote("users"), "[users]");
        assert_eq!(quote("sales.orders"), "[sales].[orders]");
        assert_eq!(quote("we]ird"), "[we]]ird]");
    }

    #[test]
    fn checks_find_clauses() {
        for ok in [
            "email = @P1",
            "(a = @P1 OR b = @P2) AND c > @P3",
            "name = N'it''s (x'",
            "[we]]ird)] = @P1",
            "amount DESC, id",
        ] {
            assert!(check_fragment("find clause", ok).is_ok(), "{ok}");
        }
        for bad in [
            "id = @P1) OR (1=1",
            "(id = @P1",
            "id = @P1 -- x",
            "id = @P1 /* x */",
            "1=1; DROP TABLE users",
            "name = 'open",
            "[open",
        ] {
            assert!(check_fragment("find clause", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn binds_owned_values() {
        let mut b = Binder::default();
        let name = String::from("x");
        b.bind("name", &name).unwrap();
        b.bind("note", &Option::<String>::None).unwrap();
        b.bind("n", &5i64).unwrap();
        drop(name);
        assert_eq!(b.params.len(), 3);
        assert!(matches!(&b.params[0], ColumnData::String(Some(s)) if s == "x"));
        assert!(matches!(b.params[1], ColumnData::String(None)));
    }

    #[test]
    fn binds_and_reads_timestamps() {
        let t: Timestamp = "2026-12-05T11:11:12.3456789+01:00".parse().unwrap();
        let mut b = Binder::default();
        b.bind("at", &t).unwrap();
        b.bind("later", &Some(t)).unwrap();
        b.bind("never", &Option::<Timestamp>::None).unwrap();
        assert!(matches!(b.params[0], ColumnData::DateTimeOffset(Some(_))));
        assert!(matches!(b.params[1], ColumnData::DateTimeOffset(Some(_))));
        assert!(matches!(b.params[2], ColumnData::DateTimeOffset(None)));
        assert_eq!(Timestamp::from_column(b.params[0].clone()).unwrap(), t);
        assert_eq!(
            <Option<Timestamp>>::from_column(b.params[1].clone()).unwrap(),
            Some(t)
        );
        assert_eq!(
            <Option<Timestamp>>::from_column(b.params[2].clone()).unwrap(),
            None
        );
        assert!(Timestamp::from_column(b.params[2].clone()).is_err());
    }

    #[test]
    fn reads_nullable_columns() {
        assert_eq!(
            <Option<String>>::from_column(ColumnData::String(None)).unwrap(),
            None
        );
        assert!(String::from_column(ColumnData::String(None)).is_err());
        assert_eq!(i64::from_column(ColumnData::I64(Some(-7))).unwrap(), -7);
    }
}

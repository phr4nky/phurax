//! SQL persistence on SQLx in the style of Hibernate Panache, for
//! PostgreSQL ([`postgres`]), MySQL/MariaDB ([`mysql`]) and SQLite
//! ([`sqlite`]).
//!
//! An application uses one of them through `phurax::db`, chosen by the
//! feature of `phurax` (`postgres`, `mysql` or `sqlite`):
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
//! // users.find("email = $1").bind(email).one()    -- PostgreSQL
//! // users.find("email = ?").bind(email).one()     -- MySQL, SQLite
//!
//! // Multi-tenant: mark the column with #[tenant]; then only
//! // docs.tenant(&tenant).list_all() etc. compile.
//! ```
//!
//! Configuration:
//!
//! ```toml
//! [db]
//! url = "postgres://user:pass@localhost/app"   # or mysql://…, sqlite://…
//! max_connections = 10                          # omitted url in dev/test: a Dev Service
//! migrate_at_start = true                       # default: true in dev/test, false in prod
//! migrations = "migrations"
//! # allow_plaintext = true                      # prod: accept a connection without verified TLS
//! ```
//!
//! In prod a PostgreSQL or MySQL connection that accepts no TLS or an
//! unchecked one is refused: every PostgreSQL `sslmode` but `verify-full`
//! (`prefer` is the default; `require` accepts any certificate, `verify-ca`
//! a certificate for any host name) and every MySQL `ssl-mode` but
//! `VERIFY_IDENTITY` (`PREFERRED` is the default, likewise `REQUIRED` and
//! `VERIFY_CA`). Use `sslmode=verify-full` / `ssl-mode=VERIFY_IDENTITY`
//! (with `sslrootcert=` / `ssl-ca=` for a private CA), or set
//! `db.allow_plaintext = true` when the network already encrypts (a service
//! mesh, a local proxy). Unix sockets are not checked.

// Without a dialect feature only the generic core is built.
#![cfg_attr(
    not(any(feature = "postgres", feature = "mysql", feature = "sqlite")),
    allow(dead_code, unused_imports, unused_macros)
)]

// SQLite needs no Dev Service container.
#[cfg(all(
    feature = "devservices",
    not(any(feature = "postgres", feature = "mysql"))
))]
use phurax_devservices as _;
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{
    BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result, Tenant,
};
use sqlx::pool::PoolOptions;
use sqlx::{Arguments, Decode, Encode, Pool, Type};

pub use sqlx;

mod dialect;
#[cfg(feature = "mysql")]
pub mod mysql;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use dialect::{Dialect, Exec};

/// The connection pool, injectable with `#[inject] db: Db`.
#[derive(Debug)]
pub struct Db<D: Dialect>(Pool<D>);

impl<D: Dialect> Clone for Db<D> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<D: Dialect> Db<D> {
    /// Wraps a pool (useful in tests).
    pub fn new(pool: Pool<D>) -> Self {
        Self(pool)
    }

    /// The underlying SQLx pool, for hand-written queries.
    pub fn pool(&self) -> &Pool<D> {
        &self.0
    }

    /// Starts a transaction: `let mut tx = db.begin().await?; …; tx.commit().await?`.
    pub async fn begin(&self) -> Result<sqlx::Transaction<'static, D>> {
        Ok(self.0.begin().await?)
    }
}

impl<D: Dialect> Deref for Db<D> {
    type Target = Pool<D>;
    fn deref(&self) -> &Pool<D> {
        &self.0
    }
}

impl<D: Dialect> Component for Db<D> {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Db<D>>().map(|d| (*d).clone()).ok_or_else(|| {
                Error::Injection(format!(
                    "`Db` is provided by the {} extension, which did not start",
                    D::KIND
                ))
            })
        })
    }
}

/// Collects bind parameters. Used by the code `#[derive(Entity)]` generates.
pub struct Binder<D: Dialect> {
    args: D::Arguments,
}

impl<D: Dialect> Default for Binder<D> {
    fn default() -> Self {
        Self {
            args: Default::default(),
        }
    }
}

impl<D: Dialect> Binder<D> {
    /// Adds a parameter. `column` names it (used by document databases;
    /// SQL binds by position).
    pub fn bind<'t, T: Encode<'t, D> + Type<D>>(
        &mut self,
        column: &'static str,
        value: T,
    ) -> Result<()> {
        let _ = column;
        self.push(value)
    }

    fn push<'t, T: Encode<'t, D> + Type<D>>(&mut self, value: T) -> Result<()> {
        self.args
            .add(value)
            .map_err(|e| Error::internal(anyhow::anyhow!("cannot encode parameter: {e}")))
    }

    fn len(&self) -> usize {
        self.args.len()
    }
}

/// Reads column `name` of `row` (used by the code `#[derive(Entity)]`
/// generates).
pub fn column<D: Dialect, T>(row: &D::Row, name: &str) -> Result<T>
where
    T: for<'r> Decode<'r, D> + Type<D>,
{
    Ok(D::get(row, name)?)
}

/// A table mapping. Derive it with `#[derive(Entity)]`.
pub trait Entity<D: Dialect>: Sized + Send + Sync + Unpin + 'static {
    /// Type of the primary key.
    type Id: for<'q> Encode<'q, D> + Type<D> + Send + Sync;
    /// Table name.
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
    fn bind_columns(&self, binder: &mut Binder<D>) -> Result<()>;
    /// Reads a row with all [`Entity::COLUMNS`].
    fn from_row(row: &D::Row) -> Result<Self>;
}

/// An entity without a tenant column: the [`Repository`] methods work directly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is tenant-scoped, so it can only be accessed for one tenant",
    label = "needs a tenant",
    note = "use `repo.tenant(&tenant).<method>(..)` and take `tenant: Tenant` as a handler parameter"
)]
pub trait Unscoped<D: Dialect>: Entity<D> {}

/// An entity with a `#[tenant]` column: access goes through [`Repository::tenant`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no tenant column",
    note = "mark the tenant column with #[tenant] in #[derive(Entity)], or use the repository directly"
)]
pub trait TenantScoped<D: Dialect>: Entity<D> {}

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
pub struct Repository<E, D: Dialect> {
    db: Db<D>,
    _entity: PhantomData<fn() -> E>,
}

impl<E, D: Dialect> Clone for Repository<E, D> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

impl<E: Entity<D>, D: Dialect> Component for Repository<E, D> {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<Db<D>>().await?;
            Ok(Self {
                db: (*db).clone(),
                _entity: PhantomData,
            })
        })
    }
}

/// The SQL behind both the unscoped and the tenant-scoped API. `tenant` adds
/// `AND tenant_column = <param>` to every statement, compared exactly
/// ([`Dialect::exact_eq`]), and rows read are checked again in Rust.
struct Ops<'a, E, D: Dialect> {
    db: &'a Db<D>,
    tenant: Option<&'a str>,
    _entity: PhantomData<fn() -> E>,
}

impl<'a, E: Entity<D>, D: Dialect> Ops<'a, E, D> {
    fn columns() -> String {
        E::COLUMNS
            .iter()
            .map(|c| D::quote(c))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn select() -> String {
        format!("SELECT {} FROM {}", Self::columns(), D::quote(E::TABLE))
    }

    fn id_filter(param: usize) -> String {
        format!(
            " WHERE {} = {}",
            D::quote(E::ID_COLUMN),
            D::placeholder(param)
        )
    }

    /// ` AND "tenant" = <param>` (or `WHERE …` when `first`), if scoped.
    fn tenant_filter(&self, param: usize, first: bool) -> Result<String> {
        match self.tenant {
            None => Ok(String::new()),
            Some(_) => {
                let kw = if first { "WHERE" } else { "AND" };
                Ok(format!(" {kw} {}", tenant_eq::<E, D>(param)?))
            }
        }
    }

    /// The parameters [`Self::tenant_filter`] binds.
    fn tenant_binds(&self) -> usize {
        if self.tenant.is_some() {
            D::EXACT_EQ_BINDS
        } else {
            0
        }
    }

    fn bind_tenant(&self, binder: &mut Binder<D>) -> Result<()> {
        if let Some(t) = self.tenant {
            for _ in 0..D::EXACT_EQ_BINDS {
                D::bind_string(&mut binder.args, t.to_string())?;
            }
        }
        Ok(())
    }

    /// Rows of the tenant only, whatever the database's `=` let through.
    fn owned(&self, rows: Vec<E>) -> Vec<E> {
        rows.into_iter().filter(|e| owns(self.tenant, e)).collect()
    }

    fn check_owner(&self, entity: &E) -> Result<()> {
        match self.tenant {
            Some(t) if entity.tenant() != Some(t) => {
                Err(Error::forbidden("the entity belongs to another tenant"))
            }
            _ => Ok(()),
        }
    }

    async fn find_by_id_in(&self, ex: Exec<'_, D>, id: &E::Id) -> Result<Option<E>> {
        let sql = format!(
            "{}{}{}",
            Self::select(),
            Self::id_filter(1),
            self.tenant_filter(2, false)?
        );
        let mut b = Binder::<D>::default();
        b.push(id)?;
        self.bind_tenant(&mut b)?;
        Ok(D::fetch_optional(ex, sql, b.args)
            .await?
            .map(|r| E::from_row(&r))
            .transpose()?
            .filter(|e| owns(self.tenant, e)))
    }

    async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        self.find_by_id_in(Exec::Pool(self.db.pool()), id).await
    }

    async fn list_all(&self) -> Result<Vec<E>> {
        let sql = format!(
            "{}{} ORDER BY {}",
            Self::select(),
            self.tenant_filter(1, true)?,
            D::quote(E::ID_COLUMN)
        );
        let mut b = Binder::<D>::default();
        self.bind_tenant(&mut b)?;
        let rows = D::fetch_all(Exec::Pool(self.db.pool()), sql, b.args)
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(self.owned(rows))
    }

    async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = size.clamp(1, 1000) as i64;
        let scoped = self.tenant_binds();
        let sql = format!(
            "{}{} ORDER BY {} {}",
            Self::select(),
            self.tenant_filter(1, true)?,
            D::quote(E::ID_COLUMN),
            D::limit_offset(1 + scoped, 2 + scoped)
        );
        let mut b = Binder::<D>::default();
        self.bind_tenant(&mut b)?;
        D::bind_i64(&mut b.args, size)?;
        D::bind_i64(&mut b.args, page as i64 * size)?;
        let rows = D::fetch_all(Exec::Pool(self.db.pool()), sql, b.args)
            .await?
            .iter()
            .map(E::from_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(self.owned(rows))
    }

    async fn count(&self) -> Result<i64> {
        let sql = format!(
            "SELECT COUNT(*) FROM {}{}",
            D::quote(E::TABLE),
            self.tenant_filter(1, true)?
        );
        let mut b = Binder::<D>::default();
        self.bind_tenant(&mut b)?;
        let row = D::fetch_one(Exec::Pool(self.db.pool()), sql, b.args).await?;
        D::get_count(&row)
    }

    async fn persist(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let placeholders = (1..=E::COLUMNS.len())
            .map(D::placeholder)
            .collect::<Vec<_>>()
            .join(", ");
        let insert = format!(
            "INSERT INTO {} ({}) VALUES ({placeholders})",
            D::quote(E::TABLE),
            Self::columns(),
        );
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        if D::RETURNING && self.tenant.is_none() {
            let sql = format!("{insert} RETURNING {}", Self::columns());
            let row = D::fetch_one(Exec::Pool(self.db.pool()), sql, binder.args).await?;
            return E::from_row(&row);
        }
        // Scoped (or without RETURNING): the stored row is read back with
        // the exact tenant filter and checked in Rust inside the insert's
        // transaction, which commits only if it is the tenant's. RETURNING
        // would report the values sent, not what the column kept (a
        // trigger, a column that converts or truncates the id).
        let mut tx = self.db.begin().await?;
        D::execute(Exec::Conn(&mut *tx), insert, binder.args).await?;
        let stored = self
            .find_by_id_in(Exec::Conn(&mut *tx), entity.id())
            .await?;
        match inserted(self.tenant, stored) {
            Ok(e) => {
                tx.commit().await?;
                Ok(e)
            }
            Err(e) => {
                tx.rollback().await?;
                Err(e)
            }
        }
    }

    async fn update(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let id_pos = E::COLUMNS
            .iter()
            .position(|c| *c == E::ID_COLUMN)
            .ok_or_else(|| Error::internal(anyhow::anyhow!("id column missing in COLUMNS")))?;
        let mut binder = Binder::<D>::default();
        entity.bind_columns(&mut binder)?;
        let (sets, id_param) = if D::NUMBERED {
            // Key and tenant columns keep their values.
            let sets = E::COLUMNS
                .iter()
                .enumerate()
                .filter(|(_, c)| **c != E::ID_COLUMN && Some(**c) != E::TENANT_COLUMN)
                .map(|(i, c)| format!("{} = {}", D::quote(c), D::placeholder(i + 1)))
                .collect::<Vec<_>>()
                .join(", ");
            (sets, id_pos + 1)
        } else {
            // Positional parameters bind in statement order: every column
            // in field order (key and tenant set to the values they already
            // have, which the filters below guarantee), then the filters.
            let sets = E::COLUMNS
                .iter()
                .map(|c| format!("{} = ?", D::quote(c)))
                .collect::<Vec<_>>()
                .join(", ");
            binder.push(entity.id())?;
            (sets, 0)
        };
        let tenant_param = binder.len() + 1;
        let filter = self.tenant_filter(tenant_param, false)?;
        self.bind_tenant(&mut binder)?;
        let update = format!(
            "UPDATE {} SET {sets}{}{filter}",
            D::quote(E::TABLE),
            Self::id_filter(id_param),
        );
        // A row the database's `=` matched but that is not the tenant's
        // (checked exactly in Rust) is rolled back, not changed.
        let mut tx = self.db.begin().await?;
        let stored = if D::RETURNING {
            let sql = format!("{update} RETURNING {}", Self::columns());
            D::fetch_optional(Exec::Conn(&mut *tx), sql, binder.args)
                .await?
                .map(|r| E::from_row(&r))
                .transpose()?
                .filter(|e| owns(self.tenant, e))
        } else {
            D::execute(Exec::Conn(&mut *tx), update, binder.args).await?;
            // MySQL counts changed rows, not matched ones: read back instead.
            self.find_by_id_in(Exec::Conn(&mut *tx), entity.id())
                .await?
        };
        match stored {
            Some(e) => {
                tx.commit().await?;
                Ok(e)
            }
            None => {
                tx.rollback().await?;
                Err(not_found::<E>())
            }
        }
    }

    async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let sql = format!(
            "DELETE FROM {}{}{}",
            D::quote(E::TABLE),
            Self::id_filter(1),
            self.tenant_filter(2, false)?
        );
        let mut b = Binder::<D>::default();
        b.push(id)?;
        self.bind_tenant(&mut b)?;
        if self.tenant.is_none() {
            return Ok(D::execute(Exec::Pool(self.db.pool()), sql, b.args).await? > 0);
        }
        if !D::RETURNING {
            // Scoped without RETURNING (MySQL): the rows the filter matches
            // are locked and checked exactly in Rust first; rows of another
            // tenant are not deleted.
            let lock = format!(
                "{}{}{} FOR UPDATE",
                Self::select(),
                Self::id_filter(1),
                self.tenant_filter(2, false)?
            );
            let mut lb = Binder::<D>::default();
            lb.push(id)?;
            self.bind_tenant(&mut lb)?;
            let mut tx = self.db.begin().await?;
            let rows = D::fetch_all(Exec::Conn(&mut *tx), lock, lb.args)
                .await?
                .iter()
                .map(E::from_row)
                .collect::<Result<Vec<_>>>()?;
            if !rows.iter().all(|e| owns(self.tenant, e)) {
                tx.rollback().await?;
                return Ok(false);
            }
            let deleted = D::execute(Exec::Conn(&mut *tx), sql, b.args).await?;
            if deleted != rows.len() as u64 {
                // A row appeared after the check: undo, do not guess.
                tx.rollback().await?;
                return Err(Error::conflict(
                    "the row changed during the delete; retry the request",
                ));
            }
            tx.commit().await?;
            return Ok(deleted > 0);
        }
        // Scoped: the deleted row is checked exactly in Rust as well, and
        // a row of another tenant is rolled back.
        let sql = format!("{sql} RETURNING {}", Self::columns());
        let mut tx = self.db.begin().await?;
        let rows = D::fetch_all(Exec::Conn(&mut *tx), sql, b.args).await?;
        let mut deleted = false;
        for row in &rows {
            if !owns(self.tenant, &E::from_row(row)?) {
                tx.rollback().await?;
                return Ok(false);
            }
            deleted = true;
        }
        tx.commit().await?;
        Ok(deleted)
    }

    fn find(&self, where_clause: &'static str) -> Find<E, D> {
        Find {
            clause: where_clause,
            order: None,
            tenant: self.tenant.map(String::from),
            binder: Binder::default(),
            error: None,
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

/// `tenant_column = <param>`, compared exactly ([`Dialect::exact_eq`]).
fn tenant_eq<E: Entity<D>, D: Dialect>(param: usize) -> Result<String> {
    let col = E::TENANT_COLUMN
        .ok_or_else(|| Error::internal(anyhow::anyhow!("entity has no tenant column")))?;
    Ok(D::exact_eq(&D::quote(col), param))
}

/// The row an insert read back (with the exact tenant filter), if it is the
/// tenant's.
///
/// A tenant column that cannot hold the id exactly (a character set without
/// its characters, a too short column with MySQL's strict mode off, a
/// trigger) stores another value, possibly another tenant's id. That is an
/// error, and the insert's transaction rolls back.
fn inserted<E: Entity<D>, D: Dialect>(tenant: Option<&str>, stored: Option<E>) -> Result<E> {
    match (tenant, stored) {
        (_, Some(e)) if owns(tenant, &e) => Ok(e),
        (None, _) => Err(not_found::<E>()),
        (Some(_), _) => Err(Error::internal(anyhow::anyhow!(
            "the inserted {} was stored with a tenant id other than the scope's; the insert was \
             rolled back. Make the tenant column hold every tenant id exactly (a Unicode \
             character set such as utf8mb4, long enough, strict sql_mode on MySQL)",
            short_name::<E>()
        ))),
    }
}

/// Whether a row read in the scope of `tenant` belongs to it, compared
/// exactly in Rust: the database's `=` may ignore case, accents or trailing
/// spaces (collations of MySQL and SQL Server).
fn owns<E: Entity<D>, D: Dialect>(tenant: Option<&str>, entity: &E) -> bool {
    tenant.is_none_or(|t| entity.tenant() == Some(t))
}

impl<E: Entity<D>, D: Dialect> Repository<E, D> {
    /// A repository on an explicit pool (useful in tests).
    pub fn new(db: Db<D>) -> Self {
        Self {
            db,
            _entity: PhantomData,
        }
    }

    /// The pool, for hand-written queries.
    pub fn db(&self) -> &Db<D> {
        &self.db
    }

    fn ops(&self) -> Ops<'_, E, D> {
        Ops {
            db: &self.db,
            tenant: None,
            _entity: PhantomData,
        }
    }

    /// The operations for one tenant. Every query is filtered by the tenant
    /// column, and writes of rows of other tenants fail with `403`.
    pub fn tenant<'a>(&'a self, tenant: &'a Tenant) -> Scoped<'a, E, D>
    where
        E: TenantScoped<D>,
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
        E: Unscoped<D>,
    {
        self.ops().find_by_id(id).await
    }

    /// Loads by primary key, `404` if it does not exist.
    pub async fn get(&self, id: &E::Id) -> Result<E>
    where
        E: Unscoped<D>,
    {
        self.ops().find_by_id(id).await?.ok_or_else(not_found::<E>)
    }

    /// All rows, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>>
    where
        E: Unscoped<D>,
    {
        self.ops().list_all().await
    }

    /// One page of rows (pages start at 0), ordered by primary key.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>>
    where
        E: Unscoped<D>,
    {
        self.ops().page(page, size).await
    }

    /// Number of rows.
    pub async fn count(&self) -> Result<i64>
    where
        E: Unscoped<D>,
    {
        self.ops().count().await
    }

    /// Inserts a row and returns it as stored. `409` on a duplicate key.
    pub async fn persist(&self, entity: &E) -> Result<E>
    where
        E: Unscoped<D>,
    {
        self.ops().persist(entity).await
    }

    /// Updates all columns of a row by primary key. `404` if it does not exist.
    pub async fn update(&self, entity: &E) -> Result<E>
    where
        E: Unscoped<D>,
    {
        self.ops().update(entity).await
    }

    /// Deletes by primary key; `true` if a row was deleted.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool>
    where
        E: Unscoped<D>,
    {
        self.ops().delete_by_id(id).await
    }

    /// A query with a `WHERE` clause and bind parameters:
    /// `users.find("email = $1").bind(email).one().await` (PostgreSQL;
    /// `?` on MySQL and SQLite).
    ///
    /// The clause must be a string literal (`&'static str`). Values go in
    /// through `bind`, never through string formatting, so this API cannot
    /// be used for SQL injection by accident.
    pub fn find(&self, where_clause: &'static str) -> Find<E, D>
    where
        E: Unscoped<D>,
    {
        self.ops().find(where_clause)
    }
}

/// The repository operations for one tenant, from [`Repository::tenant`].
pub struct Scoped<'a, E, D: Dialect> {
    ops: Ops<'a, E, D>,
}

impl<E: Entity<D>, D: Dialect> Scoped<'_, E, D> {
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
    pub fn find(&self, where_clause: &'static str) -> Find<E, D> {
        self.ops.find(where_clause)
    }
}

/// A query built by [`Repository::find`] or [`Scoped::find`].
pub struct Find<E, D: Dialect> {
    clause: &'static str,
    order: Option<&'static str>,
    tenant: Option<String>,
    binder: Binder<D>,
    error: Option<Error>,
    db: Db<D>,
    _entity: PhantomData<fn() -> E>,
}

impl<E: Entity<D>, D: Dialect> Find<E, D> {
    /// Binds the next parameter (`$n` on PostgreSQL, `?` elsewhere).
    pub fn bind<'t, T: Encode<'t, D> + Type<D>>(mut self, value: T) -> Self {
        if self.error.is_none()
            && let Err(e) = self.binder.push(value)
        {
            self.error = Some(e);
        }
        self
    }

    /// Sets `ORDER BY` (literal only, like the clause).
    pub fn order_by(mut self, order: &'static str) -> Self {
        self.order = Some(order);
        self
    }

    fn prepare(mut self) -> Result<(String, D::Arguments, Db<D>)> {
        if let Some(e) = self.error {
            return Err(e);
        }
        // `(clause) AND tenant = …` holds only if the clause cannot leave
        // its parentheses.
        phurax_core::db::check_clause("find clause", self.clause, D::SYNTAX)?;
        if let Some(order) = self.order {
            phurax_core::db::check_clause("order_by", order, D::SYNTAX)?;
        }
        let mut sql = format!("{} WHERE ({})", Ops::<E, D>::select(), self.clause);
        if let Some(t) = &self.tenant {
            let param = self.binder.len() + 1;
            sql.push_str(" AND ");
            sql.push_str(&tenant_eq::<E, D>(param)?);
            for _ in 0..D::EXACT_EQ_BINDS {
                D::bind_string(&mut self.binder.args, t.clone())?;
            }
        }
        if let Some(order) = self.order {
            sql.push_str(" ORDER BY ");
            sql.push_str(order);
        }
        Ok((sql, self.binder.args, self.db))
    }

    /// All matching rows.
    pub async fn all(self) -> Result<Vec<E>> {
        let tenant = self.tenant.clone();
        let (sql, args, db) = self.prepare()?;
        let rows = D::fetch_all(Exec::Pool(db.pool()), sql, args)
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
        let (sql, args, db) = self.prepare()?;
        Ok(D::fetch_optional(Exec::Pool(db.pool()), sql, args)
            .await?
            .map(|r| E::from_row(&r))
            .transpose()?
            .filter(|e| owns(tenant.as_deref(), e)))
    }

    /// The first matching row, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional().await?.ok_or_else(not_found::<E>)
    }
}

/// Starts the pool, runs migrations and registers a health check. One per
/// dialect: [`postgres::DbExtension`], [`mysql::DbExtension`],
/// [`sqlite::DbExtension`].
pub struct DbExtension<D: Dialect>(PhantomData<fn() -> D>);

impl<D: Dialect> Default for DbExtension<D> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

struct Health<D: Dialect>(Pool<D>);

#[async_trait]
impl<D: Dialect> HealthCheck for Health<D> {
    fn name(&self) -> &str {
        D::KIND
    }
    async fn check(&self) -> std::result::Result<(), String> {
        D::execute(Exec::Pool(&self.0), "SELECT 1".into(), Default::default())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl<D: Dialect> Extension for DbExtension<D> {
    fn name(&self) -> &'static str {
        D::KIND
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        if !config.contains("db.url")
            && let Some(url) = D::dev_url(config).await?
        {
            config.set("db.url", url);
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let url: String = config.get("db.url")?;
        let password: Option<String> = config.get_opt("db.password")?;
        let connect = D::connect_options(&url, password.as_deref())?;
        let transport = Transport::from_config(config)?;
        transport.check::<D>(&connect)?;
        let max: u32 = config.get_or("db.max_connections", 10)?;
        let options = PoolOptions::<D>::new()
            .max_connections(max)
            .acquire_timeout(Duration::from_secs(5));
        let options = D::pool_options(options);
        let reset: bool = config.get_or("db.reset_sessions", true)?;
        let options = if reset {
            D::reset_sessions(options)
        } else {
            options
        };
        let wait = if config.profile().is_dev_or_test() {
            90
        } else {
            10
        };
        let pool = retry(Duration::from_secs(wait), || {
            let options = options.clone();
            let connect = connect.clone();
            async move {
                options
                    .connect_with(connect)
                    .await
                    .map_err(|e| Error::config(format!("cannot connect to the database: {e}")))
            }
        })
        .await?;
        let migrate: bool =
            config.get_or("db.migrate_at_start", config.profile().is_dev_or_test())?;
        if migrate {
            let dir: String = config.get_or("db.migrations", "migrations".to_string())?;
            let path = Path::new(&dir);
            if path.is_dir() {
                D::migrate(&pool, path)
                    .await
                    .map_err(|e| Error::config(format!("migration failed ({dir}): {e}")))?;
                tracing::info!(dir, "database migrations applied");
            }
        }
        container.add_health_check(Arc::new(Health(pool.clone())));
        if let Some(secrets) = container.try_get::<phurax_core::Secrets>() {
            rotate_credentials::<D>(pool.clone(), (*secrets).clone(), url, password, transport);
        }
        tracing::info!(database = D::KIND, "database connected");
        container.insert(Db(pool));
        Ok(())
    }
}

/// Whether connections without (verified) TLS are refused: in prod,
/// unless `db.allow_plaintext = true` (the network already encrypts, e.g.
/// a service mesh or a local proxy), as `messaging.allow_plaintext` for
/// Kafka and NATS.
#[derive(Clone, Copy)]
struct Transport {
    refuse_plaintext: bool,
}

impl Transport {
    fn from_config(config: &Config) -> Result<Self> {
        let allow: bool = config.get_or("db.allow_plaintext", false)?;
        Ok(Self {
            refuse_plaintext: config.profile() == phurax_core::Profile::Prod && !allow,
        })
    }

    fn check<D: Dialect>(
        self,
        options: &<D::Connection as sqlx::Connection>::Options,
    ) -> Result<()> {
        match D::plaintext(options) {
            Some(how) if self.refuse_plaintext => Err(Error::config(format!(
                "{} connection without verified TLS in prod: {how}, or db.allow_plaintext = true \
                 if the network already encrypts (service mesh)",
                D::KIND
            ))),
            _ => Ok(()),
        }
    }
}

/// Follows rotated `db.url` / `db.password` secrets: new connections use
/// the new credentials, open ones are kept until the pool retires them.
/// A rotated `db.url` without TLS is not applied in prod (see
/// [`Transport`]).
fn rotate_credentials<D: Dialect>(
    pool: Pool<D>,
    secrets: phurax_core::Secrets,
    url: String,
    password: Option<String>,
    transport: Transport,
) {
    let mut changes = secrets.subscribe();
    let mut current = (url, password);
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            if pool.is_closed() {
                return;
            }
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
            match D::connect_options(&next.0, next.1.as_deref())
                .and_then(|o| transport.check::<D>(&o).map(|()| o))
            {
                Ok(options) => {
                    pool.set_connect_options(options);
                    tracing::info!(target: "phurax::audit", action = "credentials.rotated", "database credentials rotated: new connections use them");
                    current = next;
                }
                Err(e) => tracing::warn!(error = %e, "rotated database credentials not applied"),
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

/// Defines the items every dialect module exports: the names `phurax::db`
/// gives applications and the code `#[derive(Entity)]` generates.
macro_rules! dialect_module {
    ($backend:ty, $conn:ty) => {
        /// The SQLx database type.
        pub type Backend = $backend;
        /// Which database this is (`postgres`, `mysql`, `sqlite`).
        pub const KIND: &str = <$backend as $crate::Dialect>::KIND;
        /// The connection pool, injectable with `#[inject] db: Db`.
        pub type Db = $crate::Db<Backend>;
        /// CRUD operations for an entity: `#[inject] users: Repository<User>`.
        pub type Repository<E> = $crate::Repository<E, Backend>;
        /// Repository operations for one tenant.
        pub type Scoped<'a, E> = $crate::Scoped<'a, E, Backend>;
        /// A query built by `Repository::find`.
        pub type Find<E> = $crate::Find<E, Backend>;
        /// Bind parameters for `#[derive(Entity)]`.
        pub type Binder = $crate::Binder<Backend>;
        /// A result row.
        pub type Row = <Backend as $crate::sqlx::Database>::Row;
        /// What `&mut tx` derefs to: pass it to `Outbox::publish` and
        /// `Processed::first_time`.
        pub type Connection = $conn;
        /// A transaction from `db.begin()`.
        pub type Transaction = $crate::sqlx::Transaction<'static, Backend>;
        /// The extension that starts the pool.
        pub type DbExtension = $crate::DbExtension<Backend>;
        pub use $crate::{Entity, TenantScoped, Unscoped, sqlx};

        /// Reads a column (used by `#[derive(Entity)]`).
        pub fn column<T>(row: &Row, name: &str) -> $crate::__Result<T>
        where
            T: for<'r> $crate::sqlx::Decode<'r, Backend> + $crate::sqlx::Type<Backend>,
        {
            $crate::column::<Backend, T>(row, name)
        }
    };
}
pub(crate) use dialect_module;

#[doc(hidden)]
pub type __Result<T> = Result<T>;

/// Implements `sqlx::FromRow` for an entity, so that it also works with
/// hand-written `sqlx::query_as`. Used by `#[derive(Entity)]`.
#[doc(hidden)]
#[macro_export]
macro_rules! __sqlx_entity {
    ($t:ty) => {
        impl<'r> ::phurax::db::sqlx::FromRow<'r, ::phurax::db::Row> for $t {
            fn from_row(
                row: &'r ::phurax::db::Row,
            ) -> ::std::result::Result<Self, ::phurax::db::sqlx::Error> {
                <$t as ::phurax::db::Entity<::phurax::db::Backend>>::from_row(row)
                    .map_err(|e| ::phurax::db::sqlx::Error::Decode(::std::boxed::Box::new(e)))
            }
        }
    };
}

/// Quotes each `.`-separated part of `ident` with `q`, doubling `q` inside.
pub(crate) fn quote_with(ident: &str, q: char) -> String {
    ident
        .split('.')
        .map(|p| format!("{q}{}{q}", p.replace(q, &format!("{q}{q}"))))
        .collect::<Vec<_>>()
        .join(".")
}

/// Runs `CREATE TABLE IF NOT EXISTS …` statements. Two instances creating a
/// table at once may collide on the catalog; the second attempt then sees
/// the table.
pub(crate) async fn create_tables<D: Dialect>(pool: &Pool<D>, statements: &[&str]) -> Result<()> {
    let mut attempt = 0;
    loop {
        let mut result = Ok(0);
        for s in statements {
            result = D::execute(Exec::Pool(pool), (*s).to_string(), Default::default()).await;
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
            Err(e) => return Err(Error::internal(e)),
        }
    }
}

/// A string list as a JSON array, for databases without array columns.
#[allow(dead_code)]
pub(crate) fn to_json_list(list: &[String]) -> Result<String> {
    serde_json::to_string(list).map_err(Error::internal)
}

/// Reads a list written by [`to_json_list`].
#[allow(dead_code)]
pub(crate) fn from_json_list(text: String) -> Result<Vec<String>> {
    serde_json::from_str(&text).map_err(Error::internal)
}

#[cfg(all(test, feature = "sqlite"))]
mod tenant_tests {
    use super::*;
    use sqlx::Sqlite;

    #[derive(Clone, Debug, PartialEq)]
    struct Doc {
        id: String,
        tenant: String,
        title: String,
    }

    impl Entity<Sqlite> for Doc {
        type Id = String;
        const TABLE: &'static str = "docs";
        const ID_COLUMN: &'static str = "id";
        const COLUMNS: &'static [&'static str] = &["id", "tenant", "title"];
        const TENANT_COLUMN: Option<&'static str> = Some("tenant");
        fn id(&self) -> &String {
            &self.id
        }
        fn tenant(&self) -> Option<&str> {
            Some(&self.tenant)
        }
        fn bind_columns(&self, b: &mut Binder<Sqlite>) -> Result<()> {
            b.bind("id", self.id.clone())?;
            b.bind("tenant", self.tenant.clone())?;
            b.bind("title", self.title.clone())
        }
        fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self> {
            Ok(Self {
                id: column::<Sqlite, _>(row, "id")?,
                tenant: column::<Sqlite, _>(row, "tenant")?,
                title: column::<Sqlite, _>(row, "title")?,
            })
        }
    }
    impl TenantScoped<Sqlite> for Doc {}

    fn doc(id: &str, tenant: &str) -> Doc {
        Doc {
            id: id.into(),
            tenant: tenant.into(),
            title: "plan".into(),
        }
    }

    #[test]
    fn rows_of_other_tenants_are_dropped_in_rust() {
        assert!(owns::<Doc, Sqlite>(Some("acme"), &doc("1", "acme")));
        for other in ["ACME", "acme ", "Acme", "acmé"] {
            assert!(
                !owns::<Doc, Sqlite>(Some(other), &doc("1", "acme")),
                "{other}"
            );
        }
        assert!(owns::<Doc, Sqlite>(None, &doc("1", "acme")));
    }

    #[test]
    fn tenant_filter_compares_exactly() {
        assert_eq!(
            tenant_eq::<Doc, Sqlite>(2).unwrap(),
            "\"tenant\" = ?2 COLLATE BINARY"
        );
    }

    /// A column that folds case (like the default collations of MySQL and
    /// SQL Server): tenant `ACME` must not see or change rows of `acme`.
    #[tokio::test]
    async fn case_insensitive_columns_do_not_join_tenants() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE docs (id TEXT PRIMARY KEY, tenant TEXT COLLATE NOCASE NOT NULL, \
             title TEXT NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let repo = Repository::<Doc, Sqlite>::new(Db::new(pool));
        let acme = Tenant::new_unchecked("acme");
        let plan = doc("1", "acme");
        repo.tenant(&acme).persist(&plan).await.unwrap();

        let upper = Tenant::new_unchecked("ACME");
        let other = repo.tenant(&upper);
        assert_eq!(other.find_by_id(&plan.id).await.unwrap(), None);
        assert!(other.list_all().await.unwrap().is_empty());
        assert!(other.page(0, 10).await.unwrap().is_empty());
        assert_eq!(other.count().await.unwrap(), 0);
        assert!(
            other
                .find("title = ?1")
                .bind("plan".to_string())
                .all()
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            other
                .find("title = ?1")
                .bind("plan".to_string())
                .optional()
                .await
                .unwrap(),
            None
        );
        assert!(matches!(
            other.update(&doc("1", "ACME")).await,
            Err(Error::NotFound(_))
        ));
        assert!(!other.delete_by_id(&plan.id).await.unwrap());

        // acme's row is untouched and still acme's.
        let mine = repo.tenant(&acme);
        assert_eq!(mine.list_all().await.unwrap(), vec![plan.clone()]);
        assert_eq!(mine.count().await.unwrap(), 1);
    }

    /// A tenant column that stores another value than the one inserted (a
    /// non-Unicode column with best-fit conversion, truncation with strict
    /// mode off; here a trigger does it): the scoped insert must not leave
    /// a row in the other tenant behind.
    #[tokio::test]
    async fn persist_rolls_back_a_row_stored_for_another_tenant() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE docs (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, title TEXT NOT NULL)",
            "CREATE TRIGGER best_fit AFTER INSERT ON docs WHEN NEW.tenant = 'acāme' \
             BEGIN UPDATE docs SET tenant = 'acame' WHERE id = NEW.id; END",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let repo = Repository::<Doc, Sqlite>::new(Db::new(pool.clone()));
        let attacker = Tenant::new_unchecked("acāme");
        let err = repo
            .tenant(&attacker)
            .persist(&doc("1", "acāme"))
            .await
            .unwrap_err();
        assert_eq!(err.status(), 500, "{err}");
        // Nothing was planted in tenant `acame`.
        let victim = Tenant::new_unchecked("acame");
        assert_eq!(repo.tenant(&victim).count().await.unwrap(), 0);
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM docs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0);

        // Other tenants still insert as before.
        let acme = Tenant::new_unchecked("acme");
        let plan = doc("2", "acme");
        assert_eq!(repo.tenant(&acme).persist(&plan).await.unwrap(), plan);
    }
}

/// In prod a database connection that accepts no TLS, or TLS
/// without a check, is refused unless `db.allow_plaintext` says the
/// network encrypts.
#[cfg(all(test, feature = "postgres", feature = "mysql", feature = "sqlite"))]
mod transport_tests {
    use super::*;
    use phurax_core::Profile;

    fn transport(toml: &str, profile: Profile) -> Transport {
        Transport::from_config(&Config::from_toml_str(toml, profile).unwrap()).unwrap()
    }

    fn check<D: Dialect>(t: Transport, url: &str) -> Result<()> {
        t.check::<D>(&D::connect_options(url, None).unwrap())
    }

    #[test]
    fn prod_refuses_plaintext_database_connections() {
        // sqlx takes PGSSLMODE as the default: not this test then.
        if std::env::var_os("PGSSLMODE").is_some() {
            return;
        }
        let prod = transport("", Profile::Prod);
        // No TLS, TLS without a certificate check (sqlx: `require` and
        // `REQUIRED` accept any certificate), and TLS without a hostname
        // check (`verify-ca` and `VERIFY_CA` accept any certificate of the
        // given CA or of a public one, for any host): refused, and the
        // message names only the verifying mode.
        for url in [
            "postgres://u@db.internal/app",
            "postgres://u@db.internal/app?sslmode=disable",
            "postgres://u@db.internal/app?sslmode=allow",
            "postgres://u@db.internal/app?sslmode=prefer",
            "postgres://u@db.internal/app?sslmode=require",
            "postgres://u@db.internal/app?sslmode=verify-ca",
            "postgres://u@db.internal/app?sslmode=verify-ca&sslrootcert=/etc/ca.pem",
        ] {
            let e = check::<sqlx::Postgres>(prod, url)
                .expect_err(url)
                .to_string();
            assert!(e.contains("db.allow_plaintext"), "{e}");
            assert!(e.contains("sslmode=verify-full"), "{e}");
            assert!(!e.contains("require)") && !e.contains("or sslmode="), "{e}");
        }
        for url in [
            "mysql://u@db.internal/app",
            "mysql://u@db.internal/app?ssl-mode=DISABLED",
            "mysql://u@db.internal/app?ssl-mode=PREFERRED",
            "mysql://u@db.internal/app?ssl-mode=REQUIRED",
            "mysql://u@db.internal/app?ssl-mode=VERIFY_CA",
        ] {
            let e = check::<sqlx::MySql>(prod, url).expect_err(url).to_string();
            assert!(e.contains("ssl-mode=VERIFY_IDENTITY"), "{e}");
            assert!(!e.contains("REQUIRED)"), "{e}");
        }
        // TLS with the certificate and the hostname verified: accepted.
        check::<sqlx::Postgres>(prod, "postgres://u@db.internal/app?sslmode=verify-full").unwrap();
        check::<sqlx::MySql>(prod, "mysql://u@db.internal/app?ssl-mode=VERIFY_IDENTITY").unwrap();
        // No network: a Unix socket, SQLite.
        check::<sqlx::Postgres>(prod, "postgres://u@%2Fvar%2Frun%2Fpostgresql/app").unwrap();
        check::<sqlx::Postgres>(prod, "postgres:///app?host=/var/run/postgresql").unwrap();
        check::<sqlx::MySql>(prod, "mysql://u@localhost/app?socket=/run/mysqld.sock").unwrap();
        check::<sqlx::Sqlite>(prod, "sqlite::memory:").unwrap();
        // The explicit opt-out, and dev/test, as before.
        let mesh = transport("[db]\nallow_plaintext = true\n", Profile::Prod);
        check::<sqlx::Postgres>(mesh, "postgres://u@db.internal/app").unwrap();
        check::<sqlx::MySql>(mesh, "mysql://u@db.internal/app").unwrap();
        let dev = transport("", Profile::Dev);
        check::<sqlx::Postgres>(dev, "postgres://u@localhost/app").unwrap();
    }
}

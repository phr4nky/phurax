//! PostgreSQL persistence in the style of Hibernate Panache.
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
//! // users.find("email = $1").bind(email).one()
//!
//! // Multi-tenant: mark the column with #[tenant]; then only
//! // docs.tenant(&tenant).list_all() etc. compile.
//! ```
//!
//! Configuration:
//!
//! ```toml
//! [db]
//! url = "postgres://user:pass@localhost/app"   # omitted in dev/test: a Dev Service starts
//! max_connections = 10
//! migrate_at_start = true                       # default: true in dev/test, false in prod
//! migrations = "migrations"
//! ```

use std::marker::PhantomData;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{
    BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result, Tenant,
};
use sqlx::postgres::{PgArguments, PgPoolOptions, PgRow};
use sqlx::{Arguments, AssertSqlSafe, Encode, FromRow, PgPool, Postgres, Type};

pub use sqlx;

/// The connection pool, injectable with `#[inject] db: Db`.
#[derive(Clone, Debug)]
pub struct Db(PgPool);

impl Db {
    /// Wraps a pool (useful in tests).
    pub fn new(pool: PgPool) -> Self {
        Self(pool)
    }

    /// The underlying SQLx pool, for hand-written queries.
    pub fn pool(&self) -> &PgPool {
        &self.0
    }
}

impl Deref for Db {
    type Target = PgPool;
    fn deref(&self) -> &PgPool {
        &self.0
    }
}

impl Component for Db {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Db>().map(|d| (*d).clone()).ok_or_else(|| {
                Error::Injection(
                    "`Db` is provided by the postgres extension, which did not start".into(),
                )
            })
        })
    }
}

/// Collects bind parameters. Used by the code `#[derive(Entity)]` generates.
#[derive(Default)]
pub struct Binder {
    args: PgArguments,
}

impl Binder {
    /// Adds a parameter.
    pub fn bind<'t, T: Encode<'t, Postgres> + Type<Postgres>>(&mut self, value: T) -> Result<()> {
        self.args
            .add(value)
            .map_err(|e| Error::internal(anyhow::anyhow!("cannot encode parameter: {e}")))
    }
}

/// A table mapping. Derive it with `#[derive(Entity)]`.
pub trait Entity: for<'r> FromRow<'r, PgRow> + Send + Sync + Unpin + 'static {
    /// Type of the primary key.
    type Id: for<'q> Encode<'q, Postgres> + Type<Postgres> + Send + Sync;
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
    fn bind_columns(&self, binder: &mut Binder) -> Result<()>;
}

/// An entity without a tenant column: the [`Repository`] methods work directly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is tenant-scoped, so it can only be accessed for one tenant",
    label = "needs a tenant",
    note = "use `repo.tenant(&tenant).<method>(..)` and take `tenant: Tenant` as a handler parameter"
)]
pub trait Unscoped: Entity {}

/// An entity with a `#[tenant]` column: access goes through [`Repository::tenant`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no tenant column",
    note = "mark the tenant column with #[tenant] in #[derive(Entity)], or use the repository directly"
)]
pub trait TenantScoped: Entity {}

fn quote_ident(name: &str) -> String {
    name.split('.')
        .map(|p| format!("\"{}\"", p.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(".")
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

impl<E: Entity> Component for Repository<E> {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let db = c.get::<Db>().await?;
            Ok(Self {
                db: (*db).clone(),
                _entity: PhantomData,
            })
        })
    }
}

/// The SQL behind both the unscoped and the tenant-scoped API. `tenant` adds
/// `AND tenant_column = $n` to every statement.
struct Ops<'a, E> {
    db: &'a Db,
    tenant: Option<&'a str>,
    _entity: PhantomData<fn() -> E>,
}

impl<'a, E: Entity> Ops<'a, E> {
    fn columns() -> String {
        E::COLUMNS
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn select() -> String {
        format!("SELECT {} FROM {}", Self::columns(), quote_ident(E::TABLE))
    }

    /// ` AND "tenant" = $n` (or `WHERE …` when `first`), if scoped.
    fn tenant_filter(&self, param: usize, first: bool) -> Result<String> {
        match self.tenant {
            None => Ok(String::new()),
            Some(_) => {
                let col = E::TENANT_COLUMN.ok_or_else(|| {
                    Error::internal(anyhow::anyhow!("entity has no tenant column"))
                })?;
                let kw = if first { "WHERE" } else { "AND" };
                Ok(format!(" {kw} {} = ${param}", quote_ident(col)))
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

    async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        let sql = format!(
            "{} WHERE {} = $1{}",
            Self::select(),
            quote_ident(E::ID_COLUMN),
            self.tenant_filter(2, false)?
        );
        let mut q = sqlx::query_as::<Postgres, E>(AssertSqlSafe(sql)).bind(id);
        if let Some(t) = self.tenant {
            q = q.bind(t);
        }
        Ok(q.fetch_optional(self.db.pool()).await?)
    }

    async fn list_all(&self) -> Result<Vec<E>> {
        let sql = format!(
            "{}{} ORDER BY {}",
            Self::select(),
            self.tenant_filter(1, true)?,
            quote_ident(E::ID_COLUMN)
        );
        let mut q = sqlx::query_as::<Postgres, E>(AssertSqlSafe(sql));
        if let Some(t) = self.tenant {
            q = q.bind(t);
        }
        Ok(q.fetch_all(self.db.pool()).await?)
    }

    async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = size.clamp(1, 1000) as i64;
        let sql = format!(
            "{}{} ORDER BY {} LIMIT $1 OFFSET $2",
            Self::select(),
            self.tenant_filter(3, true)?,
            quote_ident(E::ID_COLUMN)
        );
        let mut q = sqlx::query_as::<Postgres, E>(AssertSqlSafe(sql))
            .bind(size)
            .bind(page as i64 * size);
        if let Some(t) = self.tenant {
            q = q.bind(t);
        }
        Ok(q.fetch_all(self.db.pool()).await?)
    }

    async fn count(&self) -> Result<i64> {
        let sql = format!(
            "SELECT COUNT(*) FROM {}{}",
            quote_ident(E::TABLE),
            self.tenant_filter(1, true)?
        );
        let mut q = sqlx::query_as::<Postgres, (i64,)>(AssertSqlSafe(sql));
        if let Some(t) = self.tenant {
            q = q.bind(t);
        }
        Ok(q.fetch_one(self.db.pool()).await?.0)
    }

    async fn persist(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let placeholders = (1..=E::COLUMNS.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({placeholders}) RETURNING {}",
            quote_ident(E::TABLE),
            Self::columns(),
            Self::columns()
        );
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        Ok(
            sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(sql), binder.args)
                .fetch_one(self.db.pool())
                .await?,
        )
    }

    async fn update(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let id_pos = E::COLUMNS
            .iter()
            .position(|c| *c == E::ID_COLUMN)
            .ok_or_else(|| Error::internal(anyhow::anyhow!("id column missing in COLUMNS")))?
            + 1;
        let sets = E::COLUMNS
            .iter()
            .enumerate()
            .filter(|(_, c)| **c != E::ID_COLUMN && Some(**c) != E::TENANT_COLUMN)
            .map(|(i, c)| format!("{} = ${}", quote_ident(c), i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        let tenant_param = E::COLUMNS.len() + 1;
        let filter = self.tenant_filter(tenant_param, false)?;
        if let Some(t) = self.tenant {
            binder.bind(t)?;
        }
        let sql = format!(
            "UPDATE {} SET {sets} WHERE {} = ${id_pos}{filter} RETURNING {}",
            quote_ident(E::TABLE),
            quote_ident(E::ID_COLUMN),
            Self::columns()
        );
        sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(sql), binder.args)
            .fetch_optional(self.db.pool())
            .await?
            .ok_or_else(not_found::<E>)
    }

    async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let sql = format!(
            "DELETE FROM {} WHERE {} = $1{}",
            quote_ident(E::TABLE),
            quote_ident(E::ID_COLUMN),
            self.tenant_filter(2, false)?
        );
        let mut q = sqlx::query::<Postgres>(AssertSqlSafe(sql)).bind(id);
        if let Some(t) = self.tenant {
            q = q.bind(t);
        }
        Ok(q.execute(self.db.pool()).await?.rows_affected() > 0)
    }

    fn find(&self, where_clause: &'static str) -> Find<E> {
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

impl<E: Entity> Repository<E> {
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

    /// All rows, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>>
    where
        E: Unscoped,
    {
        self.ops().list_all().await
    }

    /// One page of rows (pages start at 0), ordered by primary key.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>>
    where
        E: Unscoped,
    {
        self.ops().page(page, size).await
    }

    /// Number of rows.
    pub async fn count(&self) -> Result<i64>
    where
        E: Unscoped,
    {
        self.ops().count().await
    }

    /// Inserts a row and returns it as stored. `409` on a duplicate key.
    pub async fn persist(&self, entity: &E) -> Result<E>
    where
        E: Unscoped,
    {
        self.ops().persist(entity).await
    }

    /// Updates all columns of a row by primary key. `404` if it does not exist.
    pub async fn update(&self, entity: &E) -> Result<E>
    where
        E: Unscoped,
    {
        self.ops().update(entity).await
    }

    /// Deletes by primary key; `true` if a row was deleted.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool>
    where
        E: Unscoped,
    {
        self.ops().delete_by_id(id).await
    }

    /// A query with a `WHERE` clause and bind parameters:
    /// `users.find("email = $1").bind(email).one().await`.
    ///
    /// The clause must be a string literal (`&'static str`). Values go in
    /// through `bind`, never through string formatting, so this API cannot
    /// be used for SQL injection by accident.
    pub fn find(&self, where_clause: &'static str) -> Find<E>
    where
        E: Unscoped,
    {
        self.ops().find(where_clause)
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

/// A query built by [`Repository::find`] or [`Scoped::find`].
pub struct Find<E> {
    clause: &'static str,
    order: Option<&'static str>,
    tenant: Option<String>,
    binder: Binder,
    error: Option<Error>,
    db: Db,
    _entity: PhantomData<fn() -> E>,
}

impl<E: Entity> Find<E> {
    /// Binds the next `$n` parameter.
    pub fn bind<'t, T: Encode<'t, Postgres> + Type<Postgres>>(mut self, value: T) -> Self {
        if self.error.is_none()
            && let Err(e) = self.binder.bind(value)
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

    fn prepare(mut self) -> Result<(String, PgArguments, Db)> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let mut sql = format!("{} WHERE ({})", Ops::<E>::select(), self.clause);
        if let Some(t) = self.tenant.take() {
            let col = E::TENANT_COLUMN
                .ok_or_else(|| Error::internal(anyhow::anyhow!("entity has no tenant column")))?;
            let param = self.binder.args.len() + 1;
            sql.push_str(&format!(" AND {} = ${param}", quote_ident(col)));
            self.binder.bind(t)?;
        }
        if let Some(order) = self.order {
            sql.push_str(" ORDER BY ");
            sql.push_str(order);
        }
        Ok((sql, self.binder.args, self.db))
    }

    /// All matching rows.
    pub async fn all(self) -> Result<Vec<E>> {
        let (sql, args, db) = self.prepare()?;
        Ok(
            sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(sql), args)
                .fetch_all(db.pool())
                .await?,
        )
    }

    /// The first matching row, if any.
    pub async fn optional(self) -> Result<Option<E>> {
        let (sql, args, db) = self.prepare()?;
        Ok(
            sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(sql), args)
                .fetch_optional(db.pool())
                .await?,
        )
    }

    /// The first matching row, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional().await?.ok_or_else(not_found::<E>)
    }
}

/// Starts the pool, runs migrations and registers a health check.
#[derive(Default)]
pub struct PostgresExtension;

struct PgHealth(PgPool);

#[async_trait]
impl HealthCheck for PgHealth {
    fn name(&self) -> &str {
        "postgres"
    }
    async fn check(&self) -> std::result::Result<(), String> {
        sqlx::query("SELECT 1")
            .execute(&self.0)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Extension for PostgresExtension {
    fn name(&self) -> &'static str {
        "postgres"
    }

    #[allow(unused_variables)]
    async fn configure(&self, config: &mut Config) -> Result<()> {
        #[cfg(feature = "devservices")]
        if !config.contains("db.url") && phurax_devservices::enabled(config) {
            let image: String = config.get_or(
                "devservices.postgres.image",
                "postgres:17-alpine".to_string(),
            )?;
            let spec = phurax_devservices::DevService::new("postgres", image, 5432)
                .env("POSTGRES_USER", "phurax")
                .env("POSTGRES_PASSWORD", "phurax")
                .env("POSTGRES_DB", "phurax");
            let running = phurax_devservices::start(config, &spec).await?;
            config.set(
                "db.url",
                format!(
                    "postgres://phurax:phurax@{}:{}/phurax",
                    running.host, running.port
                ),
            );
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let url: String = config.get("db.url")?;
        let password: Option<String> = config.get_opt("db.password")?;
        let connect = connect_options(&url, password.as_deref())?;
        let max: u32 = config.get_or("db.max_connections", 10)?;
        let options = PgPoolOptions::new()
            .max_connections(max)
            .acquire_timeout(Duration::from_secs(5));
        let wait = if config.profile().is_dev_or_test() {
            60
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
                let migrator = sqlx::migrate::Migrator::new(path)
                    .await
                    .map_err(|e| Error::config(format!("cannot read migrations in {dir}: {e}")))?;
                migrator
                    .run(&pool)
                    .await
                    .map_err(|e| Error::config(format!("migration failed: {e}")))?;
                tracing::info!(dir, "database migrations applied");
            }
        }
        container.add_health_check(Arc::new(PgHealth(pool.clone())));
        if let Some(secrets) = container.try_get::<phurax_core::Secrets>() {
            rotate_credentials(pool.clone(), (*secrets).clone(), url, password);
        }
        container.insert(Db(pool));
        Ok(())
    }
}

/// Connection options from `db.url`, with `db.password` (if set) replacing
/// the URL's password.
fn connect_options(url: &str, password: Option<&str>) -> Result<sqlx::postgres::PgConnectOptions> {
    let options: sqlx::postgres::PgConnectOptions = url
        .parse()
        .map_err(|_| Error::config("db.url is not a valid PostgreSQL URL"))?;
    Ok(match password {
        Some(p) => options.password(p),
        None => options,
    })
}

/// Follows rotated `db.url` / `db.password` secrets: new connections use
/// the new credentials, open ones are kept until the pool retires them.
fn rotate_credentials(
    pool: PgPool,
    secrets: phurax_core::Secrets,
    url: String,
    password: Option<String>,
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
            match connect_options(&next.0, next.1.as_deref()) {
                Ok(options) => {
                    pool.set_connect_options(options);
                    tracing::info!(target: "phurax::audit", "database credentials rotated: new connections use them");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_identifiers() {
        assert_eq!(quote_ident("users"), "\"users\"");
        assert_eq!(quote_ident("app.users"), "\"app\".\"users\"");
        assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
    }
}

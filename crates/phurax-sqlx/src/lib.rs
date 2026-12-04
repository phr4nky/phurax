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
use phurax_core::{BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result};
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
    /// The primary key value.
    fn id(&self) -> &Self::Id;
    /// Binds all columns in [`Entity::COLUMNS`] order.
    fn bind_columns(&self, binder: &mut Binder) -> Result<()>;
}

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

/// CRUD operations for an entity. Inject it: `#[inject] users: Repository<User>`.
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

    /// Loads by primary key.
    pub async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        let sql = format!(
            "{} WHERE {} = $1",
            Self::select(),
            quote_ident(E::ID_COLUMN)
        );
        Ok(sqlx::query_as::<Postgres, E>(AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(self.db.pool())
            .await?)
    }

    /// Loads by primary key, `404` if it does not exist.
    pub async fn get(&self, id: &E::Id) -> Result<E> {
        self.find_by_id(id)
            .await?
            .ok_or_else(|| Error::not_found(format!("{} not found", short_name::<E>())))
    }

    /// All rows, ordered by primary key.
    pub async fn list_all(&self) -> Result<Vec<E>> {
        let sql = format!("{} ORDER BY {}", Self::select(), quote_ident(E::ID_COLUMN));
        Ok(sqlx::query_as::<Postgres, E>(AssertSqlSafe(sql))
            .fetch_all(self.db.pool())
            .await?)
    }

    /// One page of rows (pages start at 0), ordered by primary key.
    pub async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = size.clamp(1, 1000) as i64;
        let sql = format!(
            "{} ORDER BY {} LIMIT $1 OFFSET $2",
            Self::select(),
            quote_ident(E::ID_COLUMN)
        );
        Ok(sqlx::query_as::<Postgres, E>(AssertSqlSafe(sql))
            .bind(size)
            .bind(page as i64 * size)
            .fetch_all(self.db.pool())
            .await?)
    }

    /// Number of rows.
    pub async fn count(&self) -> Result<i64> {
        let sql = format!("SELECT COUNT(*) FROM {}", quote_ident(E::TABLE));
        let (n,): (i64,) = sqlx::query_as(AssertSqlSafe(sql))
            .fetch_one(self.db.pool())
            .await?;
        Ok(n)
    }

    /// Inserts a row and returns it as stored. `409` on a duplicate key.
    pub async fn persist(&self, entity: &E) -> Result<E> {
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

    /// Updates all columns of a row by primary key. `404` if it does not exist.
    pub async fn update(&self, entity: &E) -> Result<E> {
        let id_pos = E::COLUMNS
            .iter()
            .position(|c| *c == E::ID_COLUMN)
            .ok_or_else(|| Error::internal(anyhow::anyhow!("id column missing in COLUMNS")))?
            + 1;
        let sets = E::COLUMNS
            .iter()
            .enumerate()
            .filter(|(_, c)| **c != E::ID_COLUMN)
            .map(|(i, c)| format!("{} = ${}", quote_ident(c), i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "UPDATE {} SET {sets} WHERE {} = ${id_pos} RETURNING {}",
            quote_ident(E::TABLE),
            quote_ident(E::ID_COLUMN),
            Self::columns()
        );
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(sql), binder.args)
            .fetch_optional(self.db.pool())
            .await?
            .ok_or_else(|| Error::not_found(format!("{} not found", short_name::<E>())))
    }

    /// Deletes by primary key; `true` if a row was deleted.
    pub async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let sql = format!(
            "DELETE FROM {} WHERE {} = $1",
            quote_ident(E::TABLE),
            quote_ident(E::ID_COLUMN)
        );
        let done = sqlx::query::<Postgres>(AssertSqlSafe(sql))
            .bind(id)
            .execute(self.db.pool())
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// A query with a `WHERE` clause and bind parameters:
    /// `users.find("email = $1").bind(email).one().await`.
    ///
    /// The clause must be a string literal (`&'static str`). Values go in
    /// through `bind`, never through string formatting, so this API cannot
    /// be used for SQL injection by accident.
    pub fn find(&self, where_clause: &'static str) -> Find<E> {
        Find {
            sql: format!("{} WHERE {where_clause}", Self::select()),
            binder: Binder::default(),
            error: None,
            db: self.db.clone(),
            _entity: PhantomData,
        }
    }
}

/// A query built by [`Repository::find`].
pub struct Find<E> {
    sql: String,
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

    /// Appends `ORDER BY` (literal only, like the clause).
    pub fn order_by(mut self, order: &'static str) -> Self {
        self.sql.push_str(" ORDER BY ");
        self.sql.push_str(order);
        self
    }

    /// All matching rows.
    pub async fn all(self) -> Result<Vec<E>> {
        if let Some(e) = self.error {
            return Err(e);
        }
        Ok(
            sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(self.sql), self.binder.args)
                .fetch_all(self.db.pool())
                .await?,
        )
    }

    /// The first matching row, if any.
    pub async fn optional(self) -> Result<Option<E>> {
        if let Some(e) = self.error {
            return Err(e);
        }
        Ok(
            sqlx::query_as_with::<Postgres, E, _>(AssertSqlSafe(self.sql), self.binder.args)
                .fetch_optional(self.db.pool())
                .await?,
        )
    }

    /// The first matching row, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional()
            .await?
            .ok_or_else(|| Error::not_found(format!("{} not found", short_name::<E>())))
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
            let url = url.clone();
            async move {
                options
                    .connect(&url)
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
        container.insert(Db(pool));
        Ok(())
    }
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

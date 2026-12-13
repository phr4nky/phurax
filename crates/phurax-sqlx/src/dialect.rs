//! What differs between the SQL databases: placeholders, quoting, `RETURNING`,
//! connection options, Dev Services, and the execution calls whose trait
//! bounds cannot be written generically.

use std::path::Path;

use phurax_core::{BoxFuture, Config, Result};
use sqlx::pool::PoolOptions;
use sqlx::{Decode, Pool, Type};

/// Where a statement runs: on the pool or on a connection (in a transaction).
pub enum Exec<'e, D: Dialect> {
    /// A pooled connection for this statement.
    Pool(&'e Pool<D>),
    /// A given connection, e.g. `&mut *tx`.
    Conn(&'e mut D::Connection),
}

/// A SQL database supported by this crate.
pub trait Dialect: sqlx::Database + Sized {
    /// Name of the extension and its health check (`postgres`, `mysql`, `sqlite`).
    const KIND: &'static str;
    /// `true` if placeholders carry their position (`$1`, `?1`); `false` for
    /// plain `?`, bound in statement order.
    const NUMBERED: bool;
    /// `true` if `INSERT`/`UPDATE … RETURNING` is supported.
    const RETURNING: bool;
    /// Quotes and comments, for checking `find` fragments.
    const SYNTAX: phurax_core::db::SqlSyntax;

    /// The placeholder for parameter `n` (1-based).
    fn placeholder(n: usize) -> String;

    /// Quotes an identifier; `.` separates schema and name.
    fn quote(ident: &str) -> String;

    /// How often [`Dialect::exact_eq`] binds its value.
    const EXACT_EQ_BINDS: usize = 1;

    /// `column = <param>`, comparing exactly: no case or accent folding and
    /// no padding, whatever the column's collation (the tenant filter).
    /// Binds the value [`Dialect::EXACT_EQ_BINDS`] times.
    fn exact_eq(column: &str, param: usize) -> String {
        format!("{column} = {}", Self::placeholder(param))
    }

    /// `LIMIT <p> OFFSET <p>` for parameters `limit` and `offset`.
    fn limit_offset(limit: usize, offset: usize) -> String {
        format!(
            "LIMIT {} OFFSET {}",
            Self::placeholder(limit),
            Self::placeholder(offset)
        )
    }

    /// Connection options from `db.url`, with `db.password` (if set)
    /// replacing the URL's password.
    fn connect_options(
        url: &str,
        password: Option<&str>,
    ) -> Result<<Self::Connection as sqlx::Connection>::Options>;

    /// How the connection described by `options` travels without TLS or
    /// with TLS whose certificate or host name is not verified (e.g.
    /// `sslmode=prefer`, `require`, `verify-ca`), for the prod check
    /// (`db.allow_plaintext`); `None` when both are verified or there is no
    /// network (a Unix socket, SQLite).
    fn plaintext(options: &<Self::Connection as sqlx::Connection>::Options) -> Option<String> {
        let _ = options;
        None
    }

    /// Dialect-specific pool settings.
    fn pool_options(options: PoolOptions<Self>) -> PoolOptions<Self> {
        options
    }

    /// Resets the session state an application may have left on a
    /// connection (`SET`, `set_config(…, false)`, `SET ROLE`, temporary
    /// tables, advisory locks) when it goes back to the pool, so the next
    /// user does not inherit it (`db.reset_sessions`). Only PostgreSQL
    /// does: MySQL has no reset statement that keeps sqlx's session
    /// settings and prepared statements, SQLite runs in the process.
    fn reset_sessions(options: PoolOptions<Self>) -> PoolOptions<Self> {
        options
    }

    /// The `db.url` to use in dev and test when none is configured: a Dev
    /// Service, or `None`.
    fn dev_url(config: &Config) -> BoxFuture<'_, Result<Option<String>>>;

    /// Runs the migrations in `dir`.
    fn migrate<'a>(pool: &'a Pool<Self>, dir: &'a Path) -> BoxFuture<'a, anyhow::Result<()>>;

    /// All rows.
    fn fetch_all<'e>(
        ex: Exec<'e, Self>,
        sql: String,
        args: Self::Arguments,
    ) -> BoxFuture<'e, sqlx::Result<Vec<Self::Row>>>;

    /// The first row, if any.
    fn fetch_optional<'e>(
        ex: Exec<'e, Self>,
        sql: String,
        args: Self::Arguments,
    ) -> BoxFuture<'e, sqlx::Result<Option<Self::Row>>>;

    /// Exactly one row.
    fn fetch_one<'e>(
        ex: Exec<'e, Self>,
        sql: String,
        args: Self::Arguments,
    ) -> BoxFuture<'e, sqlx::Result<Self::Row>>;

    /// Runs a statement; returns the affected rows.
    fn execute<'e>(
        ex: Exec<'e, Self>,
        sql: String,
        args: Self::Arguments,
    ) -> BoxFuture<'e, sqlx::Result<u64>>;

    /// Reads a column by name.
    fn get<T>(row: &Self::Row, name: &str) -> sqlx::Result<T>
    where
        T: for<'r> Decode<'r, Self> + Type<Self>;

    /// Binds an `i64`.
    fn bind_i64(args: &mut Self::Arguments, value: i64) -> Result<()>;

    /// Binds a string.
    fn bind_string(args: &mut Self::Arguments, value: String) -> Result<()>;

    /// Reads `COUNT(*)` from the first column.
    fn get_count(row: &Self::Row) -> Result<i64>;
}

/// Implements the execution calls of [`Dialect`] for a concrete database,
/// where SQLx's executor bounds hold.
macro_rules! executor_impls {
    () => {
        fn fetch_all<'e>(
            ex: $crate::Exec<'e, Self>,
            sql: String,
            args: Self::Arguments,
        ) -> ::phurax_core::BoxFuture<'e, ::sqlx::Result<Vec<Self::Row>>> {
            Box::pin(async move {
                let q = ::sqlx::query_with::<Self, _>(::sqlx::AssertSqlSafe(sql), args);
                match ex {
                    $crate::Exec::Pool(p) => q.fetch_all(p).await,
                    $crate::Exec::Conn(c) => q.fetch_all(&mut *c).await,
                }
            })
        }

        fn fetch_optional<'e>(
            ex: $crate::Exec<'e, Self>,
            sql: String,
            args: Self::Arguments,
        ) -> ::phurax_core::BoxFuture<'e, ::sqlx::Result<Option<Self::Row>>> {
            Box::pin(async move {
                let q = ::sqlx::query_with::<Self, _>(::sqlx::AssertSqlSafe(sql), args);
                match ex {
                    $crate::Exec::Pool(p) => q.fetch_optional(p).await,
                    $crate::Exec::Conn(c) => q.fetch_optional(&mut *c).await,
                }
            })
        }

        fn fetch_one<'e>(
            ex: $crate::Exec<'e, Self>,
            sql: String,
            args: Self::Arguments,
        ) -> ::phurax_core::BoxFuture<'e, ::sqlx::Result<Self::Row>> {
            Box::pin(async move {
                let q = ::sqlx::query_with::<Self, _>(::sqlx::AssertSqlSafe(sql), args);
                match ex {
                    $crate::Exec::Pool(p) => q.fetch_one(p).await,
                    $crate::Exec::Conn(c) => q.fetch_one(&mut *c).await,
                }
            })
        }

        fn execute<'e>(
            ex: $crate::Exec<'e, Self>,
            sql: String,
            args: Self::Arguments,
        ) -> ::phurax_core::BoxFuture<'e, ::sqlx::Result<u64>> {
            Box::pin(async move {
                let q = ::sqlx::query_with::<Self, _>(::sqlx::AssertSqlSafe(sql), args);
                let done = match ex {
                    $crate::Exec::Pool(p) => q.execute(p).await?,
                    $crate::Exec::Conn(c) => q.execute(&mut *c).await?,
                };
                Ok(done.rows_affected())
            })
        }

        fn get<T>(row: &Self::Row, name: &str) -> ::sqlx::Result<T>
        where
            T: for<'r> ::sqlx::Decode<'r, Self> + ::sqlx::Type<Self>,
        {
            ::sqlx::Row::try_get(row, name)
        }

        fn bind_i64(args: &mut Self::Arguments, value: i64) -> ::phurax_core::Result<()> {
            ::sqlx::Arguments::add(args, value).map_err(|e| {
                ::phurax_core::Error::internal(::anyhow::anyhow!("cannot encode parameter: {e}"))
            })
        }

        fn bind_string(args: &mut Self::Arguments, value: String) -> ::phurax_core::Result<()> {
            ::sqlx::Arguments::add(args, value).map_err(|e| {
                ::phurax_core::Error::internal(::anyhow::anyhow!("cannot encode parameter: {e}"))
            })
        }

        fn get_count(row: &Self::Row) -> ::phurax_core::Result<i64> {
            Ok(::sqlx::Row::try_get::<i64, _>(row, 0usize)?)
        }

        fn migrate<'a>(
            pool: &'a ::sqlx::Pool<Self>,
            dir: &'a ::std::path::Path,
        ) -> ::phurax_core::BoxFuture<'a, ::anyhow::Result<()>> {
            Box::pin(async move {
                let migrator = ::sqlx::migrate::Migrator::new(dir).await?;
                migrator.run(pool).await?;
                Ok(())
            })
        }
    };
}
pub(crate) use executor_impls;

/// A Dev Service container for a database server; returns its address.
/// (SQLite needs none.)
#[cfg(all(feature = "devservices", any(feature = "postgres", feature = "mysql")))]
pub(crate) async fn dev_container(
    config: &Config,
    spec: phurax_devservices::DevService,
) -> Result<Option<phurax_devservices::Running>> {
    if !phurax_devservices::enabled(config) {
        return Ok(None);
    }
    phurax_devservices::start(config, &spec).await.map(Some)
}

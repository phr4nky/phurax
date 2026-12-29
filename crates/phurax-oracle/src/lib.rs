//! Oracle Database persistence for Phurax (feature `oracle` of `phurax`):
//! entities, repositories, transactions, and the framework's tables
//! (transactional outbox, idempotent consumers, cluster locks, API keys).
//!
//! Applications use it as `phurax::db`:
//!
//! ```ignore
//! use phurax::prelude::*;
//!
//! #[derive(Entity, Serialize)]
//! #[entity(table = "users")]
//! struct User { id: String, name: String, email: String }
//!
//! #[service]
//! struct UserService {
//!     #[inject]
//!     users: Repository<User>,
//! }
//!
//! // users.find_by_id(&id), users.list_all(), users.page(0, 20),
//! // users.persist(&user), users.update(&user), users.delete_by_id(&id),
//! // users.count(), users.find("email = :1").bind(email).one()
//!
//! // Transactions (the outbox and idempotent consumers take `&mut tx`):
//! let mut tx = db.begin().await?;
//! outbox.publish(&mut tx, "users.created", &user).await?;
//! tx.commit().await?;
//! ```
//!
//! Configuration:
//!
//! ```toml
//! [db]
//! url = "oracle://app:secret@db.example:1521/ORCLPDB1"  # omitted in dev/test: a Dev Service
//! # password = "…"              # overrides the URL's password (PHURAX_DB__PASSWORD)
//! max_connections = 10          # size of the session pool
//! migrate_at_start = true       # default: true in dev/test, false in prod
//! migrations = "migrations"     # <version>_<name>.sql files
//! # oracle.lib_dir = "/opt/oracle/instantclient_23_9"   # where libclntsh is
//! # allow_plaintext = true      # prod: accept oracle:// or ssl_server_dn_match=false
//! ```
//!
//! `db.url` is `oracle://user:password@host[:port]/service_name` (Easy
//! Connect; port 1521 by default). `oracles://` connects with TLS (`tcps`)
//! and checks that the server certificate names the host
//! (`ssl_server_dn_match=true` unless the URL sets it). In prod, `oracle://`
//! and `ssl_server_dn_match=false` stop the start unless
//! `db.allow_plaintext = true` (the network already encrypts, or the
//! server enforces native network encryption);
//! query parameters are passed on to Easy Connect Plus, e.g.
//! `?connect_timeout=10&wallet_location=/etc/oracle/wallet`. Percent-encode
//! `@`, `:` and `%` in the user and password.
//!
//! # The Oracle Instant Client
//!
//! The driver (ODPI-C, crate `oracle`) loads the Oracle Client library
//! (`libclntsh`) at runtime; it is not linked and not shipped. Install the
//! [Oracle Instant Client](https://www.oracle.com/database/technologies/instant-client.html)
//! (Basic or Basic Light, 19c or later) and make it findable: put its
//! directory on `LD_LIBRARY_PATH` (Linux), set `db.oracle.lib_dir`
//! (`PHURAX_DB__ORACLE__LIB_DIR`, recommended on macOS, where
//! `DYLD_LIBRARY_PATH` is often stripped), or install it system-wide
//! (`ldconfig`). Without it the application refuses to start with an error
//! that says so. Container images need it too, e.g. on Oracle Linux:
//! `dnf install oracle-instantclient-release-23ai-el9 && dnf install oracle-instantclient-basic`.
//!
//! # Mapping
//!
//! - Identifiers are quoted in upper case (`"USERS"."EMAIL"`), matching tables
//!   created unquoted (`CREATE TABLE users (email …)`); reserved words work as
//!   column names. Columns are read back by name, case-insensitively.
//! - Field types are those of the `oracle` crate (`ToSql` + `FromSql`):
//!   `String`, integers, `f32`/`f64`, `Vec<u8>` (`RAW`/`BLOB`), `bool`
//!   (`BOOLEAN`, 23ai only), [`Timestamp`], `oracle::sql_type::Timestamp`,
//!   and `Option` of them.
//!   `Uuid` is not supported: store ids as `String` (`VARCHAR2(36)`).
//! - **Empty strings are `NULL` in Oracle**: `Some(String::new())` is read back
//!   as `None`, and a `NOT NULL` column refuses `""` (a `500`). Validate
//!   required strings as non-empty.
//! - Placeholders are `:1`, `:2`, … and are bound **in the order they appear**
//!   (Oracle binds by position), so write each placeholder once:
//!   `users.find("email = :1 AND active = :2").bind(email).bind(1)`.
//!   A tenant-scoped `find` wraps the clause in parentheses and ANDs the
//!   tenant filter; clauses (and `order_by`) that could leave the
//!   parentheses, end the statement or start a comment (`) OR (`, `;`, `--`,
//!   `/*`) are refused with a `500`.
//! - [`Timestamp`] (a `jiff::Timestamp`) is bound as `TIMESTAMP WITH TIME
//!   ZONE` in UTC; declare its columns `TIMESTAMP(6) WITH TIME ZONE` (or
//!   `TIMESTAMP(9) …` for nanoseconds). It reads `TIMESTAMP WITH TIME ZONE`
//!   with any offset, and `TIMESTAMP` and `DATE`, which are taken as UTC.
//!   Every session runs in UTC (`ALTER SESSION SET TIME_ZONE = 'UTC'` when it
//!   is created), whatever the time zone of the machine: `TIMESTAMP WITH
//!   LOCAL TIME ZONE` reads as UTC, and a plain `TIMESTAMP` column (holding
//!   the UTC time) compares with a bound `Timestamp` directly. Sessions
//!   that ran hand-written SQL (`with_connection`, `Connection::with`) are
//!   not reused (`db.reset_sessions`, default `true`), so session state
//!   set there (contexts, package variables, `ALTER SESSION`) never
//!   reaches another request; with `db.reset_sessions = false` they go back
//!   to the pool with that state, so do not change the session time zone
//!   there.
//! - Paging uses `OFFSET … ROWS FETCH NEXT … ROWS ONLY` (Oracle 12c or later).
//! - A duplicate key (`ORA-00001`) is `Error::Conflict` (409); a missing row
//!   `Error::NotFound` (404); other driver errors are `500`s whose details are
//!   only logged.
//!
//! # Migrations
//!
//! Files `<version>_<name>.sql` in `db.migrations`, applied in version order
//! and recorded in `phurax_migrations` (an applied file must not change).
//! Statements end with `;`. PL/SQL blocks and stored code (`BEGIN … END;`,
//! `CREATE OR REPLACE TRIGGER …`) contain `;` themselves: in such a file end
//! **every** statement with a line holding only `/`, as in SQL*Plus. Oracle
//! commits DDL implicitly, so a migration that fails half-way is not rolled
//! back: fix it by hand and start again. Run migrations from one instance
//! (the default in `prod` is not to run them at start).
//!
//! # Blocking calls
//!
//! The driver is synchronous. Every database call runs on Tokio's blocking
//! thread pool (`spawn_blocking`), never on the async workers. Hand-written
//! SQL goes through [`Db::with_connection`] and [`Connection::with`], which
//! run a closure there.
//!
//! # Limitations
//!
//! - Oracle Database 12.2 or later (identity columns, `OFFSET`/`FETCH`,
//!   128-byte names). Framework tables are created with `CREATE TABLE` and
//!   `ORA-00955` is ignored, so 19c and 21c work as well as 23ai.
//! - A string bound to a `VARCHAR2` parameter is limited to 32767 bytes; use
//!   `CLOB` columns with hand-written SQL for longer text.
//! - Migrations take no lock: two instances migrating at once may fail on
//!   `phurax_migrations` (the second one stops; restart it).

use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use oracle::sql_type::{FromSql, ToSql};
use phurax_core::{BoxFuture, Component, Container, Error, Result, Tenant};

pub use oracle;

mod extension;
mod sql;
mod stores;
mod timestamp;
mod url;

pub use extension::{CLIENT_MISSING, DbExtension, client_available};
pub use stores::{claim_message, write_outbox};

phurax_core::__timestamp_type!("nanosecond");

/// Which database this is.
pub const KIND: &str = "oracle";

/// Marker type for the [`Entity`] traits (`Entity<Backend>`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Backend;

/// A result row (what [`Entity::from_row`] reads).
pub type Row = oracle::Row;

// ------------------------------------------------------------------ errors

/// The driver error as a Phurax error: a duplicate key (`ORA-00001`) is a
/// `409`, "no rows" a `404`, anything else a `500` whose message is only
/// logged. Of those, the errors the statement's values caused
/// ([`is_input_error`]) are no fault of the database: `#[retry]` and
/// `#[circuit_breaker]` skip them.
pub fn db_error(err: oracle::Error) -> Error {
    if is_code(&err, 1) {
        return Error::conflict("resource already exists");
    }
    if err.kind() == oracle::ErrorKind::NoDataFound {
        return Error::not_found("resource not found");
    }
    Error::internal(err)
}

/// Oracle errors caused by the values a statement carries, not by the
/// database or the session (the counterpart of SQLSTATE classes `22` and
/// `23`): a constraint (`ORA-02290` check, `ORA-02291` parent key not
/// found, `ORA-02292` child record found, `ORA-01400` / `ORA-01407`
/// `NULL`), a value too large (`ORA-12899`, `ORA-01401`, `ORA-01438`,
/// `ORA-01426`), a value that does not convert (`ORA-01722`, `ORA-06502`,
/// and the date errors `ORA-01830`, `ORA-01839`, `ORA-01840`, `ORA-01841`,
/// `ORA-01843`, `ORA-01847`, `ORA-01858`, `ORA-01861`) and a division by
/// zero (`ORA-01476`).
const INPUT_ERRORS: [i32; 20] = [
    1400, 1401, 1407, 1426, 1438, 1476, 1722, 1830, 1839, 1840, 1841, 1843, 1847, 1858, 1861, 2290,
    2291, 2292, 6502, 12899,
];

/// `true` for a database error the statement's values caused: a foreign
/// key, check or `NOT NULL` constraint, a value too large, a conversion or
/// a division by zero. Such an error is an answer to bad input, not a fault
/// of the database, so `#[retry]` does not repeat it and a
/// `#[circuit_breaker]` shared by every caller does not count it.
pub fn is_input_error(err: &oracle::Error) -> bool {
    err.db_error()
        .is_some_and(|d| INPUT_ERRORS.contains(&d.code()))
}

/// Whether `err` is `ORA-<code>`.
pub(crate) fn is_code(err: &oracle::Error, code: i32) -> bool {
    err.db_error().is_some_and(|d| d.code() == code)
}

/// Runs `f` on the blocking thread pool.
pub(crate) async fn blocking<T, F>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::internal(anyhow::anyhow!("database call did not finish: {e}")))?
}

// ------------------------------------------------------------------ params

/// A bind parameter (an owned value, so it can move to the blocking thread
/// where the statement runs).
pub struct Param(Box<dyn ToSql + Send + Sync>);

impl Param {
    /// Any value the `oracle` crate can bind, e.g. a type that has no
    /// [`IntoParam`] implementation: `.bind(Param::new(value))`.
    pub fn new<T: ToSql + Send + Sync + 'static>(value: T) -> Self {
        Self(Box::new(value))
    }

    pub(crate) fn as_sql(&self) -> &dyn ToSql {
        &*self.0
    }
}

impl std::fmt::Debug for Param {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Values may be secrets: never printed.
        f.write_str("Param(..)")
    }
}

/// Values accepted by [`Find::bind`]: strings (`&str`, `String`), numbers,
/// `bool`, bytes, [`Timestamp`], the driver's date and interval types,
/// references to them and `Option`s of them. Wrap other `ToSql` types in [`Param::new`].
pub trait IntoParam {
    /// The value as a parameter.
    fn into_param(self) -> Param;
}

impl IntoParam for Param {
    fn into_param(self) -> Param {
        self
    }
}

macro_rules! into_param {
    ($($t:ty),* $(,)?) => {$(
        impl IntoParam for $t {
            fn into_param(self) -> Param {
                Param::new(self)
            }
        }
        impl IntoParam for &$t {
            fn into_param(self) -> Param {
                Param::new(self.clone())
            }
        }
        impl IntoParam for Option<$t> {
            fn into_param(self) -> Param {
                Param::new(self)
            }
        }
        impl IntoParam for &Option<$t> {
            fn into_param(self) -> Param {
                Param::new(self.clone())
            }
        }
    )*};
}

into_param!(
    String,
    i8,
    i16,
    i32,
    i64,
    isize,
    u8,
    u16,
    u32,
    u64,
    usize,
    f32,
    f64,
    bool,
    Vec<u8>,
    oracle::sql_type::Timestamp,
    oracle::sql_type::IntervalDS,
    oracle::sql_type::IntervalYM,
    Timestamp,
);

impl IntoParam for &str {
    fn into_param(self) -> Param {
        Param::new(self.to_string())
    }
}

impl IntoParam for Option<&str> {
    fn into_param(self) -> Param {
        Param::new(self.map(str::to_string))
    }
}

impl IntoParam for &[u8] {
    fn into_param(self) -> Param {
        Param::new(self.to_vec())
    }
}

/// Collects bind parameters. Used by the code `#[derive(Entity)]` generates.
#[derive(Debug, Default)]
pub struct Binder {
    params: Vec<Param>,
}

impl Binder {
    /// Adds a parameter (`column` names it for document databases; SQL
    /// binds by position).
    pub fn bind<T>(&mut self, column: &'static str, value: &T) -> Result<()>
    where
        T: ToSql + Clone + Send + Sync + 'static,
    {
        let _ = column;
        self.params.push(Param::new(value.clone()));
        Ok(())
    }

    fn push(&mut self, p: Param) {
        self.params.push(p);
    }
}

/// The parameters as the driver takes them.
pub(crate) fn refs(params: &[Param]) -> Vec<&dyn ToSql> {
    params.iter().map(Param::as_sql).collect()
}

/// Reads column `name` of `row` (case-insensitive: Oracle reports unquoted
/// names in upper case). Used by the code `#[derive(Entity)]` generates.
pub fn column<T: FromSql>(row: &Row, name: &str) -> Result<T> {
    row.get::<&str, T>(name)
        .map_err(|e| Error::internal(anyhow::anyhow!("cannot read column `{name}`: {e}")))
}

// --------------------------------------------------------------------- Db

struct Shared {
    pool: RwLock<oracle::pool::Pool>,
    /// `db.reset_sessions`: sessions that ran hand-written SQL leave the
    /// pool instead of going back to it.
    reset_sessions: bool,
}

/// The session pool, injectable with `#[inject] db: Db`.
#[derive(Clone)]
pub struct Db {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Db(oracle)")
    }
}

impl Component for Db {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Db>().map(|d| (*d).clone()).ok_or_else(|| {
                Error::Injection(
                    "`Db` is provided by the oracle extension, which did not start".into(),
                )
            })
        })
    }
}

/// The statement every new session runs once: times compare and convert
/// in UTC, whatever the client machine's time zone.
pub(crate) const SESSION_SETUP: &str = "ALTER SESSION SET TIME_ZONE = 'UTC'";

fn acquire(pool: &oracle::pool::Pool, autocommit: bool) -> Result<oracle::Connection> {
    let mut conn = pool
        .get()
        .map_err(|e| Error::internal(anyhow::anyhow!("no database connection available: {e}")))?;
    // Pooled sessions keep the setting; only a new one needs it.
    if conn.is_new_connection() {
        conn.execute(SESSION_SETUP, &[]).map_err(|e| {
            Error::internal(anyhow::anyhow!(
                "cannot set the session time zone to UTC: {e}"
            ))
        })?;
    }
    conn.set_autocommit(autocommit);
    Ok(conn)
}

impl Db {
    /// Wraps a pool built with `oracle::pool::PoolBuilder` (useful in tests).
    /// Sessions that ran hand-written SQL are not reused (see
    /// [`Db::with_connection`]).
    pub fn new(pool: oracle::pool::Pool) -> Self {
        Self::with_reset(pool, true)
    }

    pub(crate) fn with_reset(pool: oracle::pool::Pool, reset_sessions: bool) -> Self {
        Self {
            shared: Arc::new(Shared {
                pool: RwLock::new(pool),
                reset_sessions,
            }),
        }
    }

    /// The current session pool (it is replaced when credentials rotate).
    /// Its methods block: call them inside `spawn_blocking`.
    pub fn pool(&self) -> oracle::pool::Pool {
        self.shared
            .pool
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn replace_pool(&self, pool: oracle::pool::Pool) -> oracle::pool::Pool {
        let mut guard = self.shared.pool.write().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut *guard, pool)
    }

    /// Runs `f` on a pooled connection in autocommit mode (each statement
    /// commits), on the blocking thread pool. For hand-written SQL:
    ///
    /// ```ignore
    /// let n: i64 = db
    ///     .with_connection(|c| c.query_row_as("SELECT COUNT(*) FROM users", &[]))
    ///     .await?;
    /// ```
    ///
    /// The session then leaves the pool instead of going back to it, so
    /// state `f` may have set (`DBMS_SESSION.SET_CONTEXT`, package
    /// variables, `ALTER SESSION`, a client identifier) never reaches the
    /// next user; the pool opens a new session when it needs one. This holds
    /// also when `f` panics (the call then fails with `500`).
    /// `db.reset_sessions = false` keeps such sessions in the pool, except
    /// after a panic.
    pub async fn with_connection<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&oracle::Connection) -> oracle::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.pool();
        let discard = self.shared.reset_sessions;
        blocking(move || {
            let conn = acquire(&pool, true)?;
            // Also when `f` panics: the session may hold the state it set.
            let _release = OnRelease::new(|panicking| {
                if drop_session(discard, panicking) {
                    discard_session(&conn);
                }
            });
            f(&conn).map_err(db_error)
        })
        .await
    }

    /// Like [`Db::with_connection`], with Phurax errors.
    pub(crate) async fn run<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&oracle::Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.pool();
        blocking(move || {
            let conn = acquire(&pool, true)?;
            let _release = OnRelease::new(|panicking| {
                if drop_session(false, panicking) {
                    discard_session(&conn);
                }
            });
            f(&conn)
        })
        .await
    }

    /// Runs `f` in one transaction: committed if it returns `Ok`, rolled
    /// back otherwise.
    pub(crate) async fn run_tx<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&oracle::Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.pool();
        blocking(move || {
            let conn = acquire(&pool, false)?;
            // A panic in `f` ends the session, which rolls its work back.
            let _release = OnRelease::new(|panicking| {
                if drop_session(false, panicking) {
                    discard_session(&conn);
                }
            });
            match f(&conn) {
                Ok(v) => {
                    conn.commit().map_err(db_error)?;
                    Ok(v)
                }
                Err(e) => {
                    let _ = conn.rollback();
                    Err(e)
                }
            }
        })
        .await
    }

    /// Starts a transaction: `let mut tx = db.begin().await?; …;
    /// tx.commit().await?`. Dropping it without `commit` rolls back.
    pub async fn begin(&self) -> Result<Transaction> {
        let pool = self.pool();
        let conn = blocking(move || acquire(&pool, false)).await?;
        Ok(Transaction {
            conn: Some(Connection {
                conn: Arc::new(conn),
                reset_sessions: self.shared.reset_sessions,
                used: false,
                panicked: Arc::new(AtomicBool::new(false)),
            }),
        })
    }
}

/// Runs its closure when dropped, with whether the thread is panicking: a
/// panic in code run on a session (caught by `spawn_blocking`) still
/// releases the session the safe way.
struct OnRelease<F: FnOnce(bool)>(Option<F>);

impl<F: FnOnce(bool)> OnRelease<F> {
    fn new(release: F) -> Self {
        Self(Some(release))
    }
}

impl<F: FnOnce(bool)> Drop for OnRelease<F> {
    fn drop(&mut self) {
        if let Some(release) = self.0.take() {
            release(std::thread::panicking());
        }
    }
}

/// Whether a session leaves the pool when released: after hand-written SQL
/// (`db.reset_sessions`), and after any panic, which may have left session
/// state or an open transaction behind.
fn drop_session(reset_after_use: bool, panicking: bool) -> bool {
    reset_after_use || panicking
}

/// The release guard of code run on a transaction's session: when that code
/// panics, notes it in `panicked` and runs `drop_session` (drops the session
/// from the pool) at once, whatever `db.reset_sessions` says, as
/// [`Db::with_connection`] does. The transaction cannot tell which state the
/// panic left behind (an `ALTER SESSION`, a package variable, half its work).
fn drop_on_panic(
    panicked: Arc<AtomicBool>,
    drop_session: impl FnOnce(),
) -> OnRelease<impl FnOnce(bool)> {
    OnRelease::new(move |panicking| {
        if panicking {
            panicked.store(true, Ordering::Release);
            drop_session();
        }
    })
}

/// Whether the end of a transaction drops its session from the pool: after
/// hand-written SQL with `db.reset_sessions`, unless a panic dropped it
/// already ([`drop_on_panic`]).
fn transaction_discards(reset_sessions: bool, used: bool, panicked: &AtomicBool) -> bool {
    reset_sessions && used && !panicked.load(Ordering::Acquire)
}

/// Drops `conn`'s session from the pool when it is released, instead of
/// returning it for reuse.
fn discard_session(conn: &oracle::Connection) {
    if let Err(e) = conn.close_with_mode(oracle::conn::CloseMode::Drop) {
        tracing::warn!(error = %e, "oracle: a session that ran hand-written SQL could not be dropped from the pool; it may be reused with its session state");
    }
}

// ------------------------------------------------------------ transactions

/// A connection inside a [`Transaction`]: what `&mut tx` derefs to, passed
/// to `Outbox::publish` and `Processed::first_time`.
pub struct Connection {
    conn: Arc<oracle::Connection>,
    reset_sessions: bool,
    /// Hand-written SQL ran ([`Connection::with`]): the session leaves the
    /// pool at the end of the transaction (`db.reset_sessions`).
    used: bool,
    /// Code run on the session panicked: the session was dropped from the
    /// pool then (see [`drop_on_panic`]).
    panicked: Arc<AtomicBool>,
}

impl Connection {
    fn discard(&self) -> bool {
        transaction_discards(self.reset_sessions, self.used, &self.panicked)
    }

    /// Whether a panic dropped the session (the transaction is lost).
    fn panicked(&self) -> bool {
        self.panicked.load(Ordering::Acquire)
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connection(oracle)")
    }
}

impl Connection {
    /// Runs `f` on this connection (in its transaction), on the blocking
    /// thread pool. For hand-written SQL:
    ///
    /// ```ignore
    /// let mut tx = db.begin().await?;
    /// tx.with(|c| c.execute("UPDATE accounts SET balance = balance - :1 WHERE id = :2", &[&10, &id]).map(|_| ()))
    ///     .await?;
    /// tx.commit().await?;
    /// ```
    ///
    /// As with [`Db::with_connection`], the session then leaves the pool
    /// when the transaction ends. If `f` panics, the call fails with `500`
    /// and the session leaves the pool at once, also with
    /// `db.reset_sessions = false`: its work is rolled back and the
    /// transaction can only end (`commit` then fails).
    pub async fn with<T, F>(&mut self, f: F) -> Result<T>
    where
        F: FnOnce(&oracle::Connection) -> oracle::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        self.used = true;
        self.run(move |c| f(c).map_err(db_error)).await
    }

    pub(crate) async fn run<T, F>(&mut self, f: F) -> Result<T>
    where
        F: FnOnce(&oracle::Connection) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        let panicked = self.panicked.clone();
        blocking(move || {
            // Also when `f` panics: the session may hold the state it set.
            let _release = drop_on_panic(panicked, || discard_session(&conn));
            f(&conn)
        })
        .await
    }
}

/// A transaction from [`Db::begin`]. Dropped without [`commit`](Self::commit),
/// it rolls back.
pub struct Transaction {
    conn: Option<Connection>,
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Transaction(oracle)")
    }
}

impl Transaction {
    fn take(&mut self) -> Result<(Arc<oracle::Connection>, bool)> {
        let c = self
            .conn
            .take()
            .ok_or_else(|| Error::internal(anyhow::anyhow!("the transaction has ended")))?;
        if c.panicked() {
            return Err(Error::internal(anyhow::anyhow!(
                "the transaction's session was dropped after code run on it panicked; its work was rolled back"
            )));
        }
        let discard = c.discard();
        Ok((c.conn, discard))
    }

    /// Commits the transaction.
    pub async fn commit(mut self) -> Result<()> {
        let (conn, discard) = self.take()?;
        blocking(move || {
            let done = conn.commit().map_err(db_error);
            if done.is_err() {
                let _ = conn.rollback();
            }
            if discard {
                discard_session(&conn);
            }
            done
        })
        .await
    }

    /// Rolls the transaction back.
    pub async fn rollback(mut self) -> Result<()> {
        if self.conn.as_ref().is_some_and(Connection::panicked) {
            // The panic dropped the session, which rolled its work back.
            self.conn = None;
            return Ok(());
        }
        let (conn, discard) = self.take()?;
        blocking(move || {
            let done = conn.rollback().map_err(db_error);
            if discard {
                discard_session(&conn);
            }
            done
        })
        .await
    }
}

impl Deref for Transaction {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        // `conn` is only taken by `commit`/`rollback`, which consume `self`.
        self.conn
            .as_ref()
            .unwrap_or_else(|| unreachable!("transaction used after it ended"))
    }
}

impl DerefMut for Transaction {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn
            .as_mut()
            .unwrap_or_else(|| unreachable!("transaction used after it ended"))
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // After a panic the session is gone already (with its work).
        if let Some(c) = self.conn.take().filter(|c| !c.panicked()) {
            let discard = c.discard();
            rollback_detached(c.conn, discard);
        }
    }
}

/// Rolls back and releases a connection without blocking the caller;
/// `discard` drops its session from the pool.
pub(crate) fn rollback_detached(conn: Arc<oracle::Connection>, discard: bool) {
    let work = move || {
        let _ = conn.rollback();
        if discard {
            discard_session(&conn);
        }
        drop(conn);
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn_blocking(work);
        }
        Err(_) => work(),
    }
}

// ---------------------------------------------------------------- entities

/// A table mapping. Derive it with `#[derive(Entity)]`.
pub trait Entity<B = Backend>: Sized + Send + Sync + 'static {
    /// Type of the primary key.
    type Id: ToSql + Clone + Send + Sync + 'static;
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
    /// Reads a row with all [`Entity::COLUMNS`].
    fn from_row(row: &Row) -> Result<Self>;
}

/// An entity without a tenant column: the [`Repository`] methods work directly.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is tenant-scoped, so it can only be accessed for one tenant",
    label = "needs a tenant",
    note = "use `repo.tenant(&tenant).<method>(..)` and take `tenant: Tenant` as a handler parameter"
)]
pub trait Unscoped<B = Backend>: Entity<B> {}

/// An entity with a `#[tenant]` column: access goes through [`Repository::tenant`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no tenant column",
    note = "mark the tenant column with #[tenant] in #[derive(Entity)], or use the repository directly"
)]
pub trait TenantScoped<B = Backend>: Entity<B> {}

/// Extra items for `#[derive(Entity)]` (none on Oracle).
#[doc(hidden)]
#[macro_export]
macro_rules! __entity {
    ($t:ty) => {};
}

fn short_name<E>() -> &'static str {
    let full = std::any::type_name::<E>();
    full.rsplit("::").next().unwrap_or(full)
}

fn not_found<E>() -> Error {
    Error::not_found(format!("{} not found", short_name::<E>()))
}

fn query_rows(conn: &oracle::Connection, sql: &str, params: &[Param]) -> Result<Vec<Row>> {
    conn.query(sql, &refs(params))
        .map_err(db_error)?
        .collect::<oracle::Result<Vec<Row>>>()
        .map_err(db_error)
}

fn query_entities<E: Entity>(
    conn: &oracle::Connection,
    sql: &str,
    params: &[Param],
) -> Result<Vec<E>> {
    query_rows(conn, sql, params)?
        .iter()
        .map(E::from_row)
        .collect()
}

fn execute(conn: &oracle::Connection, sql: &str, params: &[Param]) -> Result<u64> {
    conn.execute(sql, &refs(params))
        .map_err(db_error)?
        .row_count()
        .map_err(db_error)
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

/// The statements behind both the unscoped and the tenant-scoped API.
struct Ops<'a, E> {
    db: &'a Db,
    tenant: Option<&'a str>,
    _entity: PhantomData<fn() -> E>,
}

impl<'a, E: Entity> Ops<'a, E> {
    fn table(&self) -> Result<sql::Table<'static>> {
        scoped_table::<E>(self.tenant)
    }

    fn tenant_param(&self, params: &mut Vec<Param>) {
        if let Some(t) = self.tenant {
            for _ in 0..sql::TENANT_BINDS {
                params.push(Param::new(t.to_string()));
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

    fn by_id(&self, id: &E::Id) -> Result<(String, Vec<Param>)> {
        let sql = self.table()?.find_by_id();
        let mut params = vec![Param::new(id.clone())];
        self.tenant_param(&mut params);
        Ok((sql, params))
    }

    async fn find_by_id(&self, id: &E::Id) -> Result<Option<E>> {
        let (sql, params) = self.by_id(id)?;
        let row = self
            .db
            .run(move |c| Ok(query_entities::<E>(c, &sql, &params)?.into_iter().next()))
            .await?;
        Ok(row.filter(|e| owns(self.tenant, e)))
    }

    async fn list_all(&self) -> Result<Vec<E>> {
        let sql = self.table()?.list_all();
        let mut params = Vec::new();
        self.tenant_param(&mut params);
        let rows = self
            .db
            .run(move |c| query_entities::<E>(c, &sql, &params))
            .await?;
        Ok(only_owned(self.tenant, rows))
    }

    async fn page(&self, page: u32, size: u32) -> Result<Vec<E>> {
        let size = i64::from(size.clamp(1, 1000));
        let sql = self.table()?.page();
        let mut params = Vec::new();
        self.tenant_param(&mut params);
        params.push(Param::new(i64::from(page) * size));
        params.push(Param::new(size));
        let rows = self
            .db
            .run(move |c| query_entities::<E>(c, &sql, &params))
            .await?;
        Ok(only_owned(self.tenant, rows))
    }

    async fn count(&self) -> Result<i64> {
        let sql = self.table()?.count();
        let mut params = Vec::new();
        self.tenant_param(&mut params);
        let tenant = self.tenant.map(String::from);
        self.db
            .run(move |c| {
                let rows = query_rows(c, &sql, &params)?;
                if tenant.is_none() {
                    let row = rows
                        .first()
                        .ok_or_else(|| Error::internal(anyhow::anyhow!("COUNT returned no row")))?;
                    return row.get::<usize, i64>(0).map_err(db_error);
                }
                let groups = rows
                    .iter()
                    .map(|r| {
                        Ok((
                            r.get::<usize, Option<String>>(0).map_err(db_error)?,
                            r.get::<usize, i64>(1).map_err(db_error)?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(exact_count(tenant.as_deref(), groups))
            })
            .await
    }

    async fn persist(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let insert = self.table()?.insert();
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        let (select, by_id) = self.by_id(entity.id())?;
        let tenant = self.tenant.map(String::from);
        // The owner check runs inside the transaction: an error rolls the
        // insert back, so no row stays that is not the tenant's.
        self.db
            .run_tx(move |c| {
                execute(c, &insert, &binder.params)?;
                let stored = query_entities::<E>(c, &select, &by_id)?.into_iter().next();
                inserted(tenant.as_deref(), stored)
            })
            .await
    }

    async fn update(&self, entity: &E) -> Result<E> {
        self.check_owner(entity)?;
        let table = self.table()?;
        let mut binder = Binder::default();
        entity.bind_columns(&mut binder)?;
        let mut values: Vec<Option<Param>> = binder.params.into_iter().map(Some).collect();
        let (select, by_id) = self.by_id(entity.id())?;
        let Some(update) = table.update(E::TENANT_COLUMN) else {
            // Only the key (and tenant): nothing to change.
            return self
                .find_by_id(entity.id())
                .await?
                .ok_or_else(not_found::<E>);
        };
        let mut params = Vec::new();
        for i in table.update_columns(E::TENANT_COLUMN) {
            params.push(values.get_mut(i).and_then(Option::take).ok_or_else(|| {
                Error::internal(anyhow::anyhow!(
                    "bind_columns bound fewer values than COLUMNS"
                ))
            })?);
        }
        params.push(Param::new(entity.id().clone()));
        self.tenant_param(&mut params);
        let tenant = self.tenant.map(String::from);
        // A row the filter matched but that is not the tenant's (checked
        // exactly in Rust) is rolled back, not changed.
        self.db
            .run_tx(move |c| {
                if execute(c, &update, &params)? == 0 {
                    return Err(not_found::<E>());
                }
                let stored = query_entities::<E>(c, &select, &by_id)?.into_iter().next();
                updated(tenant.as_deref(), stored)
            })
            .await
    }

    async fn delete_by_id(&self, id: &E::Id) -> Result<bool> {
        let table = self.table()?;
        let sql = table.delete();
        let mut params = vec![Param::new(id.clone())];
        self.tenant_param(&mut params);
        let Some(tenant) = self.tenant.map(String::from) else {
            return Ok(self.db.run(move |c| execute(c, &sql, &params)).await? > 0);
        };
        // Scoped: the rows the filter matches are locked and checked
        // exactly in Rust first; rows of another tenant are not deleted.
        let lock = table.find_by_id_for_update();
        let (_, lock_params) = self.by_id(id)?;
        self.db
            .run_tx(move |c| {
                let rows = query_entities::<E>(c, &lock, &lock_params)?;
                if !all_owned(Some(&tenant), &rows) {
                    return Ok(false);
                }
                let deleted = execute(c, &sql, &params)?;
                if deleted != rows.len() as u64 {
                    // A row appeared after the check: undo, do not guess.
                    return Err(Error::conflict(
                        "the row changed during the delete; retry the request",
                    ));
                }
                Ok(deleted > 0)
            })
            .await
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

/// The longest tenant id (UTF-8 bytes) a scoped statement accepts.
///
/// The exact tenant filter compares `NLSSORT(..., 'NLS_SORT=BINARY')`
/// values, and with `MAX_STRING_SIZE=STANDARD` Oracle truncates them at
/// 2000 bytes: two longer ids that share a 2000-byte prefix would compare
/// equal. 1000 UTF-8 bytes take at most 2000 bytes in every database or
/// national character set (single-byte, AL32UTF8, UTF8, AL16UTF16), so ids
/// up to this length are always compared in full.
const MAX_TENANT_BYTES: usize = 1000;

/// Refuses a tenant scope that the database could not compare exactly,
/// before any statement runs.
fn check_tenant_len(tenant: &str) -> Result<()> {
    if tenant.len() > MAX_TENANT_BYTES {
        return Err(Error::bad_request(format!(
            "tenant id is {} bytes long; Oracle repositories compare tenant ids exactly only up \
             to {MAX_TENANT_BYTES} bytes, so use shorter tenant ids",
            tenant.len()
        )));
    }
    Ok(())
}

/// The statements of `E`, scoped to `tenant` if given. Every repository
/// statement (reads, `count`, `update`, `delete`, `find`) is built here, so
/// a tenant id that cannot be compared exactly is refused before any runs.
fn scoped_table<E: Entity>(tenant: Option<&str>) -> Result<sql::Table<'static>> {
    let tenant =
        match tenant {
            None => None,
            Some(t) => {
                check_tenant_len(t)?;
                Some(E::TENANT_COLUMN.ok_or_else(|| {
                    Error::internal(anyhow::anyhow!("entity has no tenant column"))
                })?)
            }
        };
    Ok(sql::Table {
        table: E::TABLE,
        id: E::ID_COLUMN,
        columns: E::COLUMNS,
        tenant,
    })
}

/// Whether a row read in the scope of `tenant` belongs to it, compared
/// exactly in Rust, whatever the database's `=` let through.
fn owns<E: Entity>(tenant: Option<&str>, entity: &E) -> bool {
    tenant.is_none_or(|t| entity.tenant() == Some(t))
}

/// The row an insert read back in its transaction, if it is the tenant's.
///
/// A tenant column that cannot hold the id exactly (a non-Unicode character
/// set, a too short column, a trigger) stores another value, possibly
/// another tenant's id. That is an error, so the transaction rolls the
/// insert back.
fn inserted<E: Entity>(tenant: Option<&str>, stored: Option<E>) -> Result<E> {
    match (tenant, stored) {
        (_, Some(e)) if owns(tenant, &e) => Ok(e),
        (None, _) => Err(not_found::<E>()),
        (Some(_), _) => Err(Error::internal(anyhow::anyhow!(
            "the inserted {} was stored with a tenant id other than the scope's; the insert was \
             rolled back. Make the tenant column hold every tenant id exactly (NVARCHAR2 or an \
             AL32UTF8 database, long enough)",
            short_name::<E>()
        ))),
    }
}

/// The row an update read back in its transaction, `404` (and the update
/// rolled back) if it is not the tenant's.
fn updated<E: Entity>(tenant: Option<&str>, stored: Option<E>) -> Result<E> {
    stored
        .filter(|e| owns(tenant, e))
        .ok_or_else(not_found::<E>)
}

/// Whether every row a scoped statement matched belongs to `tenant`.
fn all_owned<E: Entity>(tenant: Option<&str>, rows: &[E]) -> bool {
    rows.iter().all(|e| owns(tenant, e))
}

/// The rows counted per stored tenant value that belong to `tenant`,
/// compared exactly in Rust (all of them if unscoped).
fn exact_count(tenant: Option<&str>, groups: Vec<(Option<String>, i64)>) -> i64 {
    groups
        .into_iter()
        .filter(|(stored, _)| tenant.is_none_or(|t| stored.as_deref() == Some(t)))
        .map(|(_, n)| n)
        .sum()
}

/// The rows of `rows` that belong to `tenant` (all of them if unscoped).
fn only_owned<E: Entity>(tenant: Option<&str>, rows: Vec<E>) -> Vec<E> {
    rows.into_iter().filter(|e| owns(tenant, e)).collect()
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

    /// One page of rows (pages start at 0, at most 1000 rows), ordered by
    /// primary key.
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
    /// `users.find("email = :1").bind(email).one().await`.
    ///
    /// The clause must be a string literal (`&'static str`). Values go in
    /// through `bind`, never through string formatting, so this API cannot
    /// be used for SQL injection by accident. Placeholders are bound in the
    /// order they appear; write each one once.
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

/// A query built by [`Repository::find`] or [`Scoped::find`].
pub struct Find<E> {
    clause: &'static str,
    order: Option<&'static str>,
    tenant: Option<String>,
    binder: Binder,
    db: Db,
    _entity: PhantomData<fn() -> E>,
}

impl<E: Entity> Find<E> {
    /// Binds the next parameter (`:1`, `:2`, … in the order they appear).
    pub fn bind(mut self, value: impl IntoParam) -> Self {
        self.binder.push(value.into_param());
        self
    }

    /// Sets `ORDER BY` (literal only, like the clause).
    pub fn order_by(mut self, order: &'static str) -> Self {
        self.order = Some(order);
        self
    }

    fn prepare(mut self) -> Result<(String, Vec<Param>, Option<String>, Db)> {
        // A clause that could leave its parentheses, end the statement or
        // comment out the rest (and so the tenant filter) is refused.
        let syntax = phurax_core::db::SqlSyntax::STANDARD;
        phurax_core::db::check_clause("find clause", self.clause, syntax)?;
        if let Some(order) = self.order {
            phurax_core::db::check_clause("order_by", order, syntax)?;
        }
        let tenant = self.tenant.take();
        let table = scoped_table::<E>(tenant.as_deref())?;
        let sql = table.find(self.clause, self.binder.params.len(), self.order);
        if let Some(t) = &tenant {
            for _ in 0..sql::TENANT_BINDS {
                self.binder.push(Param::new(t.clone()));
            }
        }
        Ok((sql, self.binder.params, tenant, self.db))
    }

    /// All matching rows.
    pub async fn all(self) -> Result<Vec<E>> {
        let (sql, params, tenant, db) = self.prepare()?;
        let rows = db
            .run(move |c| query_entities::<E>(c, &sql, &params))
            .await?;
        Ok(only_owned(tenant.as_deref(), rows))
    }

    /// The first matching row, if any.
    pub async fn optional(self) -> Result<Option<E>> {
        Ok(self.all().await?.into_iter().next())
    }

    /// The first matching row, `404` if none.
    pub async fn one(self) -> Result<E> {
        self.optional().await?.ok_or_else(not_found::<E>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(deprecated)]
    fn oci(e: oracle::DbError) -> oracle::Error {
        oracle::Error::OciError(e)
    }

    /// F-009: constraint and data errors are the caller's input, not a
    /// fault of the database; a lost session or listener is.
    #[test]
    fn constraint_and_data_errors_are_input_errors() {
        let ora = |code| {
            oci(oracle::DbError::new(
                code,
                0,
                format!("ORA-{code:05}"),
                "dpiStmt_execute",
                "execute",
            ))
        };
        for code in [
            2291, 2292, 1400, 1407, 2290, 12899, 1438, 1722, 1840, 1841, 1858, 1476,
        ] {
            let err = ora(code);
            assert!(is_input_error(&err), "ORA-{code:05}");
            assert!(matches!(db_error(err), Error::Internal(_)));
        }
        // Session killed, end of file on the channel, no listener, deadlock,
        // table missing (a deployment fault), duplicate key (a 409).
        for code in [28, 3113, 12541, 60, 942, 1] {
            assert!(!is_input_error(&ora(code)), "ORA-{code:05}");
        }
    }

    #[test]
    fn duplicate_keys_are_conflicts() {
        let dup = oci(oracle::DbError::new(
            1,
            0,
            "ORA-00001: unique constraint (APP.PK) violated",
            "dpiStmt_execute",
            "execute",
        ));
        assert!(matches!(db_error(dup), Error::Conflict(m) if m == "resource already exists"));
        let other = oci(oracle::DbError::new(
            942,
            0,
            "ORA-00942: table or view does not exist",
            "dpiStmt_execute",
            "execute",
        ));
        let e = db_error(other);
        assert!(matches!(e, Error::Internal(_)));
        assert_eq!(e.status(), 500);
    }

    #[derive(Debug)]
    struct Doc {
        id: String,
        tenant: String,
    }

    impl Entity for Doc {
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
        fn bind_columns(&self, _: &mut Binder) -> Result<()> {
            unreachable!("not used by the test")
        }
        fn from_row(_: &Row) -> Result<Self> {
            unreachable!("not used by the test")
        }
    }

    #[test]
    fn rows_of_other_tenants_are_dropped_in_rust() {
        let doc = |id: &str, tenant: &str| Doc {
            id: id.into(),
            tenant: tenant.into(),
        };
        assert!(owns(Some("acme"), &doc("1", "acme")));
        // What a linguistic (_CI/_AI) comparison or CHAR padding lets through.
        for other in ["ACME", "acme ", "Acme", "acmé"] {
            assert!(!owns(Some(other), &doc("1", "acme")), "{other}");
        }
        assert!(owns::<Doc>(None, &doc("1", "acme")));
        let rows = vec![doc("1", "acme"), doc("2", "ACME"), doc("3", "acme   ")];
        let kept: Vec<String> = only_owned(Some("acme"), rows)
            .into_iter()
            .map(|d| d.id)
            .collect();
        assert_eq!(kept, ["1"]);
    }

    #[test]
    fn scoped_writes_roll_back_rows_stored_for_another_tenant() {
        let doc = |tenant: &str| Doc {
            id: "1".into(),
            tenant: tenant.into(),
        };
        // A tenant column in a non-Unicode character set stores `acāme` as
        // `acame`, and the read-back's filter (the bind converted to that
        // character set) matches it: the insert must not stay.
        let err = inserted(Some("acāme"), Some(doc("acame"))).unwrap_err();
        assert_eq!(err.status(), 500);
        assert!(err.to_string().contains("rolled back"), "{err}");
        let err = inserted::<Doc>(Some("acāme"), None).unwrap_err();
        assert_eq!(err.status(), 500);
        assert_eq!(
            inserted(Some("acme"), Some(doc("acme"))).unwrap().tenant,
            "acme"
        );
        assert_eq!(inserted(None, Some(doc("acme"))).unwrap().tenant, "acme");
        assert_eq!(inserted::<Doc>(None, None).unwrap_err().status(), 404);

        // Update: the row another tenant owns is not changed (404, rolled back).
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

        // Delete: rows of another tenant are not deleted.
        assert!(!all_owned(Some("acāme"), &[doc("acame")]));
        assert!(!all_owned(Some("acme"), &[doc("acme"), doc("ACME")]));
        assert!(all_owned(Some("acme"), &[doc("acme")]));
        assert!(all_owned::<Doc>(Some("acme"), &[]));
        assert!(all_owned(None, &[doc("other")]));
    }

    #[test]
    fn tenant_ids_too_long_to_compare_exactly_are_refused() {
        assert!(check_tenant_len("acme").is_ok());
        assert!(check_tenant_len(&"a".repeat(MAX_TENANT_BYTES)).is_ok());
        let err = check_tenant_len(&"a".repeat(MAX_TENANT_BYTES + 1)).unwrap_err();
        assert_eq!(err.status(), 400);
        assert!(err.to_string().contains("use shorter tenant ids"), "{err}");
        // Bytes, not characters: 334 three-byte characters are 1002 bytes.
        assert!(check_tenant_len(&"€".repeat(334)).is_err());

        // Every statement (Ops::table, Find::prepare) is built through
        // scoped_table, which refuses the scope before any SQL exists.
        let long = "a".repeat(MAX_TENANT_BYTES + 1);
        let err = scoped_table::<Doc>(Some(&long)).err().unwrap();
        assert_eq!(err.status(), 400);
        let ok = scoped_table::<Doc>(Some("acme")).unwrap();
        assert_eq!(ok.tenant, Some("tenant"));
        assert!(scoped_table::<Doc>(None).unwrap().tenant.is_none());
    }

    #[test]
    fn a_panicking_closure_drops_its_session() {
        use std::sync::{Arc, Mutex};
        // What the release guard of `with_connection`, `run` and `run_tx`
        // saw: whether the closure panicked.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = |seen: &Arc<Mutex<Vec<bool>>>| {
            let seen = seen.clone();
            OnRelease::new(move |panicking| seen.lock().unwrap().push(panicking))
        };
        {
            let _release = record(&seen);
        }
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _release = record(&seen);
            panic!("app code panicked after setting session state");
        }));
        assert!(caught.is_err());
        assert_eq!(*seen.lock().unwrap(), [false, true]);

        // A session leaves the pool after hand-written SQL (reset_sessions)
        // and after any panic, whatever reset_sessions says.
        assert!(drop_session(true, false));
        assert!(drop_session(false, true));
        assert!(drop_session(true, true));
        assert!(!drop_session(false, false));
    }

    /// F-011: a panic in code run on a transaction's session
    /// (`Connection::with`, `Connection::run`) drops the session also with
    /// `db.reset_sessions = false`, and the transaction then neither rolls
    /// back nor drops it again.
    #[test]
    fn a_panic_in_a_transaction_drops_its_session() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};
        let panicked = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(Mutex::new(0));
        let guard = |panicked: &Arc<AtomicBool>, dropped: &Arc<Mutex<i32>>| {
            let dropped = dropped.clone();
            drop_on_panic(panicked.clone(), move || *dropped.lock().unwrap() += 1)
        };
        // A closure that returns keeps the session in the transaction.
        {
            let _release = guard(&panicked, &dropped);
        }
        assert!(!panicked.load(Ordering::Acquire));
        assert_eq!(*dropped.lock().unwrap(), 0);
        assert!(!transaction_discards(false, true, &panicked));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _release = guard(&panicked, &dropped);
            panic!("app code panicked after ALTER SESSION");
        }));
        assert!(caught.is_err());
        assert!(panicked.load(Ordering::Acquire));
        assert_eq!(
            *dropped.lock().unwrap(),
            1,
            "dropped once, when it panicked"
        );
        // The transaction's end does not drop it a second time (it is gone).
        assert!(!transaction_discards(false, true, &panicked));
        assert!(!transaction_discards(true, true, &panicked));
        // Without a panic, as before: dropped after hand-written SQL with
        // db.reset_sessions.
        let clean = AtomicBool::new(false);
        assert!(transaction_discards(true, true, &clean));
        assert!(!transaction_discards(true, false, &clean));
        assert!(!transaction_discards(false, true, &clean));
    }

    #[test]
    fn params_do_not_print_values() {
        let p = "s3cret".into_param();
        assert_eq!(format!("{p:?}"), "Param(..)");
        let mut b = Binder::default();
        b.bind("password", &"s3cret".to_string()).unwrap();
        assert!(!format!("{b:?}").contains("s3cret"));
    }

    /// F-015: a tenant column in a non-Unicode character set converts a
    /// tenant id lossily (`acāme` becomes `acame`): the SQL filter then
    /// matches another tenant's rows. Only groups whose stored tenant value
    /// equals the scope exactly are counted.
    #[test]
    fn scoped_counts_only_exact_tenant_matches() {
        let groups = vec![
            (Some("acame".to_string()), 7),
            (Some("ac\u{101}me".to_string()), 2),
            (None, 5),
        ];
        assert_eq!(exact_count(Some("ac\u{101}me"), groups.clone()), 2);
        assert_eq!(exact_count(Some("acame"), groups.clone()), 7);
        assert_eq!(exact_count(Some("ACAME"), groups.clone()), 0);
        assert_eq!(exact_count(Some("other"), Vec::new()), 0);
    }
}

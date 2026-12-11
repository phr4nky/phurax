//! Connections, the bb8 pool manager and transactions.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, RwLock};

use phurax_core::{Error, Result};
use tiberius::{Client, ColumnData, Row, ToSql};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use crate::url::ConnectOptions;

/// Maps a driver error: duplicate keys (2627, 2601) become `409`, anything
/// else an internal error whose details are logged, never shown to clients.
pub(crate) fn db_err(e: tiberius::error::Error) -> Error {
    match e.code() {
        Some(2627 | 2601) => Error::conflict("resource already exists"),
        _ => Error::internal(e),
    }
}

/// `true` for driver errors after which the connection is out of sync with
/// the server (I/O, protocol, timeouts); server errors leave it usable.
fn breaks_connection(e: &tiberius::error::Error) -> bool {
    use tiberius::error::Error as E;
    !matches!(e, E::Server(_) | E::Conversion(_))
}

/// Whether `sql` may change state that outlives it on the connection and
/// that the next user must not inherit: the security context and the
/// session context. (Ordinary `SET` options and temporary tables are not
/// detected; use [`Connection::client`] for those, which always closes the
/// connection.)
fn changes_session(sql: &str) -> bool {
    let words: Vec<String> = sql
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    words.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("EXECUTE" | "EXEC", "AS") | ("SET", "CONTEXT_INFO")
        )
    }) || words.iter().any(|w| {
        matches!(
            w.as_str(),
            "SP_SET_SESSION_CONTEXT" | "SETUSER" | "SP_SETAPPROLE"
        )
    })
}

pub(crate) fn as_params<'a>(params: &'a [ColumnData<'static>]) -> Vec<&'a dyn ToSql> {
    params.iter().map(|p| p as &dyn ToSql).collect()
}

/// One connection to SQL Server: what `&mut tx` derefs to.
///
/// Hand-written queries take a string literal and `@P1`, `@P2`, … for the
/// values: `conn.query("SELECT name FROM users WHERE id = @P1", &[&id])`.
/// [`Connection::client`] gives the tiberius client for everything else.
pub struct Connection {
    client: Client<Compat<TcpStream>>,
    /// A transaction was begun and not yet committed or rolled back.
    in_transaction: bool,
    /// A request was sent and its response not read to the end (the future
    /// was dropped): the connection is out of sync.
    busy: bool,
    broken: bool,
    /// The connection may carry session state of its user (the raw client
    /// was handed out, or a statement changed the security context or
    /// `SESSION_CONTEXT`): the pool closes it instead of giving it to the
    /// next user, as SQL Server has no reset a client can send in T-SQL.
    stateful: bool,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("in_transaction", &self.in_transaction)
            .finish_non_exhaustive()
    }
}

impl Connection {
    pub(crate) async fn open(options: &ConnectOptions) -> Result<Self> {
        let config = options.config.clone();
        let tcp = TcpStream::connect(config.get_addr()).await.map_err(|e| {
            Error::internal(anyhow::anyhow!("cannot connect to {}: {e}", options.target))
        })?;
        tcp.set_nodelay(true).map_err(Error::internal)?;
        let client = Client::connect(config, tcp.compat_write())
            .await
            .map_err(|e| {
                Error::internal(anyhow::anyhow!("cannot log in to {}: {e}", options.target))
            })?;
        Ok(Self {
            client,
            in_transaction: false,
            busy: false,
            broken: false,
            stateful: false,
        })
    }

    fn done<T>(&mut self, result: tiberius::Result<T>) -> Result<T> {
        self.busy = false;
        result.map_err(|e| {
            if breaks_connection(&e) {
                self.broken = true;
            }
            db_err(e)
        })
    }

    pub(crate) async fn fetch(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<Vec<Row>> {
        self.busy = true;
        let result = match self.client.query(sql, params).await {
            Ok(stream) => stream.into_first_result().await,
            Err(e) => Err(e),
        };
        self.done(result)
    }

    pub(crate) async fn run(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<u64> {
        self.busy = true;
        let result = self.client.execute(sql, params).await.map(|r| r.total());
        self.done(result)
    }

    /// Runs a parameterless batch (migrations, transaction control).
    pub(crate) async fn batch(&mut self, sql: &str) -> Result<()> {
        self.busy = true;
        let result = match self.client.simple_query(sql).await {
            Ok(stream) => stream.into_results().await.map(|_| ()),
            Err(e) => Err(e),
        };
        self.done(result)
    }

    /// Rows of a query: `conn.query("SELECT … WHERE id = @P1", &[&id])`.
    ///
    /// A statement that changes the session's security context or context
    /// (`EXECUTE AS`, `sp_set_session_context`, `CONTEXT_INFO`, `SETUSER`)
    /// makes the pool close the connection afterwards, so the next request
    /// never runs as this one's user or tenant.
    pub async fn query(&mut self, sql: &'static str, params: &[&dyn ToSql]) -> Result<Vec<Row>> {
        self.note_session_state(sql);
        self.fetch(sql, params).await
    }

    /// Runs a statement; returns the affected rows. Session state as for
    /// [`Connection::query`].
    pub async fn execute(&mut self, sql: &'static str, params: &[&dyn ToSql]) -> Result<u64> {
        self.note_session_state(sql);
        self.run(sql, params).await
    }

    /// The tiberius client, for what [`Connection::query`] does not cover.
    ///
    /// The pool closes the connection when it is returned instead of
    /// reusing it: a result stream dropped half-read would leave it out of
    /// sync, and what was sent through it may have changed the session (a
    /// security context, `SESSION_CONTEXT`, `SET` options, temporary
    /// tables). Do not commit or roll back the transaction of a
    /// [`Transaction`] through it.
    pub fn client(&mut self) -> &mut Client<Compat<TcpStream>> {
        self.stateful = true;
        &mut self.client
    }

    fn note_session_state(&mut self, sql: &str) {
        if changes_session(sql) {
            self.stateful = true;
        }
    }

    /// Whether this connection is inside a transaction begun by Phurax.
    pub fn in_transaction(&self) -> bool {
        self.in_transaction
    }

    pub(crate) async fn begin(&mut self) -> Result<()> {
        self.batch("BEGIN TRANSACTION").await?;
        self.in_transaction = true;
        Ok(())
    }

    pub(crate) async fn commit(&mut self) -> Result<()> {
        match self.batch("COMMIT TRANSACTION").await {
            Ok(()) => {
                self.in_transaction = false;
                Ok(())
            }
            Err(e) => {
                // The server may have rolled back already (deadlock victim);
                // make sure nothing stays open, else discard the connection.
                self.rollback().await.ok();
                Err(e)
            }
        }
    }

    /// Rolls back whatever is open, also a transaction the server ended.
    pub(crate) async fn rollback(&mut self) -> Result<()> {
        self.batch("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION")
            .await?;
        self.in_transaction = false;
        Ok(())
    }

    /// Marks the connection so that the pool closes it instead of reusing it.
    pub(crate) fn discard(&mut self) {
        self.broken = true;
    }
}

/// The bb8 connection manager. Options are shared with the credential
/// rotation, so new connections use the current credentials.
#[derive(Clone, Debug)]
pub struct Manager {
    options: Arc<RwLock<ConnectOptions>>,
}

impl Manager {
    pub(crate) fn new(options: Arc<RwLock<ConnectOptions>>) -> Self {
        Self { options }
    }

    fn current(&self) -> ConnectOptions {
        self.options
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl bb8::ManageConnection for Manager {
    type Connection = Connection;
    type Error = Error;

    async fn connect(&self) -> Result<Connection> {
        Connection::open(&self.current()).await
    }

    async fn is_valid(&self, conn: &mut Connection) -> Result<()> {
        // Also ends a transaction left open by hand-written SQL.
        conn.batch("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION; SELECT 1")
            .await?;
        conn.in_transaction = false;
        Ok(())
    }

    fn has_broken(&self, conn: &mut Connection) -> bool {
        conn.broken || conn.busy || conn.in_transaction || conn.stateful
    }
}

/// A connection borrowed from the pool, returned when dropped.
pub type PooledConnection = bb8::PooledConnection<'static, Manager>;

/// A transaction from [`Db::begin`](crate::Db::begin). `&mut tx` is a
/// `&mut Connection` for hand-written queries, `Outbox::publish` and
/// `Processed::first_time`.
///
/// Dropped without [`commit`](Transaction::commit), it is rolled back: in a
/// background task when a Tokio runtime is running, otherwise by closing the
/// connection. A connection never returns to the pool with a transaction
/// open.
pub struct Transaction {
    conn: Option<PooledConnection>,
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Transaction")
    }
}

impl Transaction {
    pub(crate) async fn begin(mut conn: PooledConnection) -> Result<Self> {
        conn.begin().await?;
        Ok(Self { conn: Some(conn) })
    }

    fn conn(&mut self) -> &mut PooledConnection {
        self.conn
            .as_mut()
            .expect("transaction is open until commit, rollback or drop")
    }

    /// Commits the transaction.
    pub async fn commit(mut self) -> Result<()> {
        self.conn().commit().await
    }

    /// Rolls the transaction back.
    pub async fn rollback(mut self) -> Result<()> {
        self.conn().rollback().await
    }
}

impl Deref for Transaction {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("transaction is open until commit, rollback or drop")
    }
}

impl DerefMut for Transaction {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn()
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        let Some(mut conn) = self.conn.take() else {
            return;
        };
        if !conn.in_transaction {
            return;
        }
        if conn.busy || conn.broken {
            // Out of sync: closing the connection makes the server roll back.
            conn.discard();
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    if let Err(e) = conn.rollback().await {
                        tracing::debug!(error = %e, "rollback of a dropped transaction failed");
                        conn.discard();
                    }
                });
            }
            Err(_) => conn.discard(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Statements that leave a security or session context behind make the
    /// pool close the connection; ordinary statements keep it pooled.
    #[test]
    fn detects_statements_that_change_the_session() {
        for sql in [
            "EXECUTE AS USER = N'tenant_a'",
            "exec as login = 'x'",
            "EXEC sp_set_session_context N'tenant', @P1",
            "EXEC sys.sp_set_session_context @key = N'tenant', @value = @P1",
            "SET CONTEXT_INFO 0x01",
            "SETUSER 'x'",
            "EXEC sp_setapprole 'role', 'pw'",
        ] {
            assert!(changes_session(sql), "{sql}");
        }
        for sql in [
            "SELECT name FROM users WHERE id = @P1",
            "UPDATE t SET executed_as = @P1",
            "INSERT INTO t (context) VALUES (@P1)",
        ] {
            assert!(!changes_session(sql), "{sql}");
        }
    }
}

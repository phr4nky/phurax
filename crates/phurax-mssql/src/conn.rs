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
/// Of those, the errors the statement's values caused ([`is_input_error`])
/// are no fault of the database: `#[retry]` and `#[circuit_breaker]` skip
/// them.
pub(crate) fn db_err(e: tiberius::error::Error) -> Error {
    match e.code() {
        Some(2627 | 2601) => Error::conflict("resource already exists"),
        _ => Error::internal(e),
    }
}

/// SQL Server errors caused by the values a statement carries, not by the
/// server or the connection (the counterpart of SQLSTATE classes `22` and
/// `23`): a constraint (`547` foreign key or check, `515` `NULL` into a
/// `NOT NULL` column), a value too long (`2628`, `8152`), a conversion or
/// overflow (`220`, `232`, `241`, `242`, `244`, `245`, `248`, `517`,
/// `8114`, `8115`) and a division by zero (`8134`).
const INPUT_ERRORS: [u32; 15] = [
    220, 232, 241, 242, 244, 245, 248, 515, 517, 547, 2628, 8114, 8115, 8134, 8152,
];

/// Whether SQL Server error `code` was caused by the statement's values
/// (see [`INPUT_ERRORS`]).
fn input_code(code: u32) -> bool {
    INPUT_ERRORS.contains(&code)
}

/// `true` for a server error the statement's values caused: a foreign key,
/// check or `NOT NULL` constraint, a value too long, a conversion or an
/// overflow. Such an error is an answer to bad input, not a fault of the
/// database, so `#[retry]` does not repeat it and a `#[circuit_breaker]`
/// shared by every caller does not count it.
pub fn is_input_error(e: &tiberius::error::Error) -> bool {
    matches!(e, tiberius::error::Error::Server(_)) && e.code().is_some_and(input_code)
}

/// `true` for driver errors after which the connection is out of sync with
/// the server (I/O, protocol, timeouts); server errors leave it usable.
fn breaks_connection(e: &tiberius::error::Error) -> bool {
    use tiberius::error::Error as E;
    !matches!(e, E::Server(_) | E::Conversion(_))
}

/// `sql` without its comments (`--` to the end of the line, `/* … */`,
/// which nest in T-SQL). String literals are kept: a keyword inside one
/// only makes [`changes_session`] close a connection it could have kept.
fn strip_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if depth > 0 {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                depth -= 1;
                out.push(' ');
            } else if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                depth += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            out.push(c);
            if c == q {
                // A doubled closing character (`]]`, `''`, `""`) is an
                // escape: still inside.
                if chars.peek() == Some(&q) {
                    out.push(q);
                    chars.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        match c {
            '\'' | '"' | '[' => {
                quote = Some(if c == '[' { ']' } else { c });
                out.push(c);
            }
            '-' if chars.peek() == Some(&'-') => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                out.push('\n');
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                depth = 1;
            }
            _ => out.push(c),
        }
    }
    out
}

/// Whether `sql` may change state that outlives it on the connection and
/// that the next user must not inherit, so the pool must close the
/// connection instead of reusing it. Conservative: everything that is not
/// recognisably a plain statement counts.
/// - the security context and the session context set directly
///   (`EXECUTE AS`, `sp_set_session_context`, `SET CONTEXT_INFO`,
///   `SETUSER`, `sp_setapprole`);
/// - any procedure call or dynamic SQL (`EXEC`/`EXECUTE`, `sp_executesql`,
///   or a text that does not start with a known statement keyword, such as
///   a bare procedure name), as a procedure may set any of the above: the
///   usual row-level-security wrapper `EXEC dbo.set_tenant @P1`;
/// - temporary tables and procedures (`#name`);
/// - keys opened for the session (`OPEN SYMMETRIC KEY`, `OPEN MASTER KEY`),
///   anywhere in the text;
/// - a `SET` option anywhere in the text (`SET LANGUAGE …`, also after
///   another statement: `SELECT 1; SET ANSI_NULLS OFF`). Only `SET @v …`
///   (a variable) and `SET <column> =` (an `UPDATE`/`MERGE` assignment,
///   also `+=` and the other compound operators) are no option; anything
///   else after `SET` counts;
/// - transactions and cursors opened by the text itself (`BEGIN TRAN`,
///   `SAVE TRANSACTION`, `DECLARE … CURSOR`): a transaction or a global
///   cursor left open would reach the next user.
///
/// tiberius sends these texts through `sp_executesql`, whose end already
/// undoes `SET` options; the `SET` and transaction rules are a
/// conservative second line (a few connections, never a leak).
///
/// Not detected: state set by a trigger the statement fires
/// (`sp_set_session_context` or `SET CONTEXT_INFO` inside a trigger lasts
/// for the session). The client cannot see triggers; do not set session
/// context in triggers, or run such statements through
/// [`Connection::client`], which always closes the connection.
fn changes_session(sql: &str) -> bool {
    let stripped = strip_comments(sql);
    changes_session_words(&stripped) || sets_session_state(&tokens(&stripped))
}

/// A token of T-SQL text without comments: string literals and quoted
/// identifiers are single tokens, so a keyword inside them does not count.
#[derive(Debug, PartialEq)]
enum Token<'a> {
    /// A keyword, a plain identifier or a `@variable` / `#temp` name.
    Word(&'a str),
    /// `[name]` or `"name"`.
    Quoted,
    /// `'text'`.
    Literal,
    Punct(char),
}

fn tokens(sql: &str) -> Vec<Token<'_>> {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '@' | '#' | '$');
    let mut out = Vec::new();
    let mut chars = sql.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        if word(c) {
            let mut end = i + c.len_utf8();
            while let Some(&(j, d)) = chars.peek() {
                if !word(d) {
                    break;
                }
                end = j + d.len_utf8();
                chars.next();
            }
            out.push(Token::Word(&sql[i..end]));
            continue;
        }
        let close = match c {
            '\'' => Some('\''),
            '"' => Some('"'),
            '[' => Some(']'),
            _ => None,
        };
        let Some(close) = close else {
            out.push(Token::Punct(c));
            continue;
        };
        // Up to the closing character; a doubled one is an escape.
        while let Some((_, d)) = chars.next() {
            if d == close {
                if chars.peek().is_some_and(|&(_, e)| e == close) {
                    chars.next();
                    continue;
                }
                break;
            }
        }
        out.push(if c == '\'' {
            Token::Literal
        } else {
            Token::Quoted
        });
    }
    out
}

/// `SET` options, transactions, cursors and opened keys anywhere in the
/// text (see [`changes_session`]). Fails closed: a `SET` not followed by a
/// variable or by `<column> =` counts.
fn sets_session_state(tokens: &[Token<'_>]) -> bool {
    for (i, t) in tokens.iter().enumerate() {
        let Token::Word(w) = t else { continue };
        if ["TRAN", "TRANSACTION", "CURSOR"]
            .iter()
            .any(|k| w.eq_ignore_ascii_case(k))
        {
            // `SET TRANSACTION ISOLATION LEVEL`, `BEGIN TRAN`, `SAVE TRAN`,
            // `COMMIT TRAN`, `DECLARE c CURSOR`: all leave state or end
            // one the pool tracks.
            return true;
        }
        if w.eq_ignore_ascii_case("OPEN")
            && matches!(tokens.get(i + 1), Some(Token::Word(k))
                if k.eq_ignore_ascii_case("SYMMETRIC") || k.eq_ignore_ascii_case("MASTER"))
        {
            // `OPEN SYMMETRIC KEY` / `OPEN MASTER KEY`: open for the session.
            return true;
        }
        if !w.eq_ignore_ascii_case("SET") {
            continue;
        }
        let mut j = i + 1;
        match tokens.get(j) {
            Some(Token::Word(v)) if v.starts_with('@') => continue,
            Some(Token::Word(_) | Token::Quoted) => j += 1,
            _ => return true,
        }
        // A qualified column: `t.col`, `[t].[col]`.
        while matches!(tokens.get(j), Some(Token::Punct('.')))
            && matches!(tokens.get(j + 1), Some(Token::Word(_) | Token::Quoted))
        {
            j += 2;
        }
        let assignment = match tokens.get(j) {
            Some(Token::Punct('=')) => true,
            Some(Token::Punct('+' | '-' | '*' | '/' | '%' | '&' | '^' | '|')) => {
                matches!(tokens.get(j + 1), Some(Token::Punct('=')))
            }
            _ => false,
        };
        if !assignment {
            return true;
        }
    }
    false
}

/// The keyword checks of [`changes_session`] on the words of `sql` (comments
/// stripped; words inside literals count too, which only costs a
/// connection).
fn changes_session_words(sql: &str) -> bool {
    let words: Vec<String> = sql
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '@' | '#' | '$')))
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    let Some(first) = words.first() else {
        return false;
    };
    let plain_start = matches!(
        first.as_str(),
        "SELECT"
            | "INSERT"
            | "UPDATE"
            | "DELETE"
            | "MERGE"
            | "WITH"
            | "DECLARE"
            | "IF"
            | "BEGIN"
            | "CREATE"
            | "ALTER"
            | "DROP"
            | "TRUNCATE"
            | "COMMIT"
            | "ROLLBACK"
            | "SAVE"
            | "WAITFOR"
            | "THROW"
            | "RAISERROR"
            | "PRINT"
            | "RETURN"
    ) || (first == "SET" && words.get(1).is_some_and(|w| w.starts_with('@')));
    !plain_start
        || words
            .windows(2)
            .any(|w| w[0] == "SET" && w[1] == "CONTEXT_INFO")
        || words.iter().any(|w| {
            w.starts_with('#')
                || matches!(
                    w.as_str(),
                    "EXEC"
                        | "EXECUTE"
                        | "SP_EXECUTESQL"
                        | "SP_SET_SESSION_CONTEXT"
                        | "SETUSER"
                        | "SP_SETAPPROLE"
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

    /// Every statement with parameters passes here (`Db::query`,
    /// `Connection::query`, repositories, `find` clauses), so session state
    /// is noted for all of them.
    pub(crate) async fn fetch(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<Vec<Row>> {
        self.note_session_state(sql);
        self.busy = true;
        let result = match self.client.query(sql, params).await {
            Ok(stream) => stream.into_first_result().await,
            Err(e) => Err(e),
        };
        self.done(result)
    }

    pub(crate) async fn run(&mut self, sql: &str, params: &[&dyn ToSql]) -> Result<u64> {
        self.note_session_state(sql);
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
    /// (`EXECUTE AS`, `sp_set_session_context`, `CONTEXT_INFO`, `SETUSER`),
    /// calls a procedure or dynamic SQL (`EXEC …`, `sp_executesql`), creates
    /// a temporary table, opens a transaction or cursor, or sets an option
    /// (`SET …` anywhere in the text) makes the pool close the connection afterwards, so the next request
    /// never runs as this one's user or tenant. Plain statements keep it
    /// pooled.
    pub async fn query(&mut self, sql: &'static str, params: &[&dyn ToSql]) -> Result<Vec<Row>> {
        self.fetch(sql, params).await
    }

    /// Runs a statement; returns the affected rows. Session state as for
    /// [`Connection::query`].
    pub async fn execute(&mut self, sql: &'static str, params: &[&dyn ToSql]) -> Result<u64> {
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

    /// F-009: constraint and data errors are the caller's input, not a
    /// fault of the database; deadlocks, timeouts and lost connections are.
    #[test]
    fn constraint_and_data_errors_are_input_errors() {
        // FK / check, NOT NULL, too long (2019+ and older), conversions,
        // overflow, out-of-range dates, division by zero.
        for code in [547, 515, 2628, 8152, 245, 8114, 241, 242, 220, 8115, 8134] {
            assert!(input_code(code), "{code}");
        }
        // Deadlock victim, lock timeout, server shutting down, login
        // failed, database unavailable: faults.
        for code in [1205, 1222, 6005, 18456, 40613, 2627, 2601] {
            assert!(!input_code(code), "{code}");
        }
        // Errors without a server code are never input errors.
        let io = tiberius::error::Error::Io {
            kind: std::io::ErrorKind::ConnectionReset,
            message: "reset".into(),
        };
        assert!(!is_input_error(&io));
        assert!(!is_input_error(&tiberius::error::Error::Conversion(
            "x".into()
        )));
    }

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
            // A procedure that sets the session context (RLS wrapper), and
            // dynamic SQL (K74/R2-K23 bypass).
            "EXEC dbo.set_tenant @P1",
            "dbo.set_tenant @P1",
            "[dbo].[set_tenant] @P1",
            "EXECUTE sp_executesql @P1",
            "EXEC(@P1)",
            "DECLARE @s NVARCHAR(100) = @P1; EXEC (@s)",
            "SELECT 1; EXEC dbo.set_tenant @P1",
            "/* SELECT */ dbo.set_tenant @P1",
            "-- SELECT\ndbo.set_tenant @P1",
            // Session-scoped objects and options.
            "CREATE TABLE #scratch (id INT)",
            "SELECT * INTO #scratch FROM t",
            "SET LANGUAGE us_english",
            "SET ANSI_NULLS OFF",
            // Options after the first statement (K74 rest).
            "SELECT 1; SET ANSI_NULLS OFF",
            "UPDATE t SET a = @P1; SET LANGUAGE us_english",
            "UPDATE t SET a = @P1\nSET DATEFORMAT dmy",
            "SELECT 1 SET NOCOUNT ON",
            "DECLARE @x INT = 1; set xact_abort on",
            "SELECT 1; SET IDENTITY_INSERT t ON",
            "SELECT 1; SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED",
            "SELECT 1; SET ROWCOUNT 1",
            "SELECT 1; SET CONTEXT_INFO 0x01",
            "SELECT 1; /* x */ SET /* y */ QUOTED_IDENTIFIER OFF",
            "SELECT 1; SET",
            "UPDATE t SET a = 1; IF 1 = 1 SET LOCK_TIMEOUT 0",
            // Transactions and cursors opened by the text.
            "BEGIN TRAN; UPDATE t SET a = 1",
            "SELECT 1; BEGIN TRANSACTION",
            "SAVE TRANSACTION s",
            "DECLARE c CURSOR GLOBAL FOR SELECT 1; OPEN c",
        ] {
            assert!(changes_session(sql), "{sql}");
        }
        for sql in [
            "SELECT name FROM users WHERE id = @P1",
            "UPDATE t SET executed_as = @P1",
            "INSERT INTO t (context) VALUES (@P1)",
            "  select 1",
            "WITH x AS (SELECT 1 AS a) SELECT a FROM x",
            "SET @x = 1",
            "IF OBJECT_ID(N'x', N'U') IS NULL CREATE TABLE x (id INT)",
            "DELETE FROM t WHERE id = @P1 -- not EXEC dbo.x\n",
            // Assignments are no options.
            "UPDATE t SET a = @P1, b = @P2 WHERE id = @P3",
            "UPDATE [t] SET [a] = @P1; IF @@ROWCOUNT > 0 SELECT [a] FROM [t]",
            "UPDATE t SET t.a = 1, [b] += 2 WHERE x = 'SET LANGUAGE x'",
            "UPDATE t SET \"a\" -= 1",
            "MERGE t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a;",
            "DECLARE @n INT; SET @n = 1; SELECT @n",
            "SELECT 'BEGIN TRAN; SET NOCOUNT ON' AS note",
            "SELECT [transaction], [cursor] FROM t",
            // The lock a scoped delete takes before its owner check.
            "SELECT [id] FROM [t] WITH (UPDLOCK, HOLDLOCK) WHERE [id] = @P1",
        ] {
            assert!(!changes_session(sql), "{sql}");
        }
    }

    /// An opened key stays open for the session, also after a
    /// plain first statement.
    #[test]
    fn opening_a_key_changes_the_session() {
        for sql in [
            "OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c",
            "SELECT 1; OPEN SYMMETRIC KEY k DECRYPTION BY CERTIFICATE c",
            "SELECT 1\nopen master key decryption by password = @P1",
            "UPDATE t SET a = 1; /* x */ OPEN /* y */ SYMMETRIC KEY k DECRYPTION BY PASSWORD = @P1",
        ] {
            assert!(changes_session(sql), "{sql}");
        }
        assert!(!changes_session("SELECT [open], [master] FROM t"));
    }

    /// `]]` inside a bracketed identifier is an escaped `]`, not its
    /// end: what follows it is still inside the identifier, and a statement
    /// after it is not hidden as a comment.
    #[test]
    fn escaped_brackets_do_not_hide_statements() {
        assert_eq!(
            strip_comments("SELECT [a]]--b] FROM t"),
            "SELECT [a]]--b] FROM t"
        );
        assert_eq!(
            strip_comments("SELECT [a]]/*b] FROM t"),
            "SELECT [a]]/*b] FROM t"
        );
        for sql in [
            "SELECT [a]]--] FROM t; EXEC dbo.set_tenant @P1",
            "SELECT [a]]/*] FROM t; EXEC dbo.set_tenant @P1 /* x */",
            "SELECT 'it''s' AS [x]]--]; SET LANGUAGE us_english",
        ] {
            assert!(changes_session(sql), "{sql}");
        }
        assert!(!changes_session("SELECT [a]]b] FROM t -- EXEC x"));
    }
}

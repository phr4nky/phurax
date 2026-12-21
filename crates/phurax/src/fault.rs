//! Fault tolerance: runtime behind `#[retry]`, `#[timeout]` and
//! `#[circuit_breaker]`.
//!
//! ```ignore
//! #[service]
//! struct Payments { #[inject] http: PaymentClient }
//!
//! impl Payments {
//!     #[circuit_breaker(failures = 5, open_for = "30s")]
//!     #[retry(max = 3, delay = "100ms")]
//!     #[timeout("2s")]
//!     pub async fn charge(&self, order: &Order) -> Result<Receipt> { … }
//! }
//! ```
//!
//! However the attributes are written, they apply in this order: the
//! circuit breaker (outermost) sees the result after all retries; each retry
//! attempt has its own timeout. Only server errors (5xx: internal errors,
//! timeouts, unavailable dependencies) are retried and counted by the
//! breaker – a `404` or a validation error is an answer, not a fault. So
//! are internal errors the input caused (see [`is_transient`]): a database
//! constraint or data violation, JSON that does not parse, an upstream that
//! rejects the request with a `4xx` (through the REST client). The breaker is
//! one per annotated method (and `Self` type, also in a generic impl),
//! shared by every caller in the process, so a caller must not be able to
//! open it for everyone with bad input.

use std::future::Future;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use phurax_core::{Error, Result};

#[doc(hidden)]
pub fn __typed<T, F: Future<Output = T>>(f: F) -> F {
    f
}

/// Runs `fut` with a time limit; a late result becomes `503`.
pub async fn timeout<T>(
    limit: Duration,
    name: &'static str,
    fut: impl Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => {
            tracing::warn!(operation = name, ?limit, "timed out");
            Err(Error::unavailable(format!(
                "`{name}` timed out after {limit:?}"
            )))
        }
    }
}

/// How `#[retry]` waits between attempts.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    /// Retries after the first attempt.
    pub max_retries: u32,
    /// Wait before the first retry.
    pub delay: Duration,
    /// Factor applied to the wait after each retry.
    pub backoff: f64,
    /// Upper bound for the wait.
    pub max_delay: Duration,
    /// Randomise waits by ±25 % (avoids synchronised retry storms).
    pub jitter: bool,
}

fn jitter(d: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.subsec_nanos())
        .unwrap_or_default();
    // 0.75 ..= 1.25
    let factor = 0.75 + f64::from(nanos % 1000) / 2000.0;
    d.mul_f64(factor)
}

/// `true` for errors worth retrying (and counted by a circuit breaker):
/// server-side faults, not answers. Internal errors that the input caused
/// are answers too, though they are `500` responses: a database constraint
/// or data violation (SQLSTATE classes `22` and `23`: a foreign key, a
/// check, a value too long; through the SQL database features, the same
/// errors of SQL Server (`phurax_mssql::is_input_error`) and Oracle
/// (`phurax_oracle::is_input_error`), a MongoDB document that fails
/// validation, a Cassandra statement whose values are `Invalid`), JSON
/// that does not parse or does not fit its type, and an upstream's `4xx`
/// answer other than `408` and `429` (`phurax_client::UpstreamRejected`,
/// feature `rest-client`): the upstream works and rejected what the caller
/// sent.
pub fn is_transient(e: &Error) -> bool {
    e.status().is_server_error() && !caused_by_input(e)
}

/// Whether an internal error comes from the input, not from a dependency.
fn caused_by_input(e: &Error) -> bool {
    let Error::Internal(inner) = e else {
        return false;
    };
    if let Some(json) = inner.downcast_ref::<serde_json::Error>() {
        return !json.is_io();
    }
    #[cfg(feature = "rest-client")]
    if let Some(rejected) = inner.downcast_ref::<phurax_client::UpstreamRejected>() {
        return rejected.is_rejection();
    }
    #[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
    if let Some(phurax_sqlx::sqlx::Error::Database(db)) =
        inner.downcast_ref::<phurax_sqlx::sqlx::Error>()
    {
        use phurax_sqlx::sqlx::error::ErrorKind;
        return !matches!(db.kind(), ErrorKind::Other)
            || db
                .code()
                .is_some_and(|c| c.starts_with("22") || c.starts_with("23"));
    }
    #[cfg(feature = "mssql")]
    if let Some(e) = inner.downcast_ref::<phurax_mssql::tiberius::error::Error>() {
        return phurax_mssql::is_input_error(e);
    }
    #[cfg(feature = "oracle")]
    if let Some(e) = inner.downcast_ref::<phurax_oracle::oracle::Error>() {
        return phurax_oracle::is_input_error(e);
    }
    #[cfg(feature = "mongodb")]
    if let Some(e) = inner.downcast_ref::<phurax_mongodb::mongodb::error::Error>() {
        return mongodb_input_error(e);
    }
    #[cfg(feature = "cassandra")]
    if let Some(e) = inner.downcast_ref::<phurax_cassandra::scylla::errors::ExecutionError>() {
        return cassandra_input_error(e);
    }
    false
}

/// A MongoDB write the document caused: it failed the collection's
/// validation (`121`, `$jsonSchema`) or is larger than a document may be
/// (`10334`).
#[cfg(feature = "mongodb")]
fn mongodb_input_error(e: &phurax_mongodb::mongodb::error::Error) -> bool {
    use phurax_mongodb::mongodb::error::{ErrorKind, WriteFailure};
    const INPUT: [i32; 2] = [121, 10334];
    match e.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(w)) => INPUT.contains(&w.code),
        ErrorKind::InsertMany(m) => m
            .write_errors
            .as_ref()
            .is_some_and(|w| !w.is_empty() && w.iter().all(|w| INPUT.contains(&w.code))),
        ErrorKind::Command(c) => INPUT.contains(&c.code),
        _ => false,
    }
}

/// A Cassandra statement its values made invalid: the node answered
/// `Invalid` (an empty or `null` key, a value the column does not take, a
/// batch too large), or the driver refused the values before sending
/// them (they do not serialize, or the key is too long).
#[cfg(feature = "cassandra")]
fn cassandra_input_error(e: &phurax_cassandra::scylla::errors::ExecutionError) -> bool {
    use phurax_cassandra::scylla::errors::{
        BadQuery, DbError, ExecutionError, RequestAttemptError,
    };
    matches!(
        e,
        ExecutionError::LastAttemptError(RequestAttemptError::DbError(DbError::Invalid, _))
            | ExecutionError::BadQuery(
                BadQuery::SerializationError(_) | BadQuery::ValuesTooLongForKey(..)
            )
    )
}

/// Runs `op` until it succeeds, fails with a client error, or the retries
/// are used up.
pub async fn retry<T, F, Fut>(policy: RetryPolicy, name: &'static str, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut wait = policy.delay;
    let mut attempt = 0u32;
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) if attempt < policy.max_retries && is_transient(&e) => {
                attempt += 1;
                let pause = if policy.jitter { jitter(wait) } else { wait };
                tracing::warn!(operation = name, attempt, max = policy.max_retries, error = %e, ?pause, "retrying");
                tokio::time::sleep(pause).await;
                wait = wait.mul_f64(policy.backoff.max(1.0)).min(policy.max_delay);
            }
            Err(e) => return Err(e),
        }
    }
}

const CLOSED: u8 = 0;
const OPEN: u8 = 1;
const HALF_OPEN: u8 = 2;

/// A circuit breaker: after `failures` consecutive server errors it opens
/// and fails fast with `503` for `open_for`; then one trial call decides
/// whether it closes again. One instance per annotated method (and `Self`
/// type).
pub struct CircuitBreaker {
    failures: u32,
    open_for_ms: u64,
    owners: crate::cache::PerOwner,
    state: AtomicU8,
    consecutive: AtomicU32,
    opened_at_ms: AtomicU64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// The state of a circuit breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitState {
    /// Calls go through.
    Closed,
    /// Calls fail fast.
    Open,
    /// One trial call is going through.
    HalfOpen,
}

impl CircuitBreaker {
    /// A closed breaker.
    pub const fn new(failures: u32, open_for_ms: u64) -> Self {
        Self {
            failures,
            open_for_ms,
            owners: crate::cache::PerOwner::new(),
            state: AtomicU8::new(CLOSED),
            consecutive: AtomicU32::new(0),
            opened_at_ms: AtomicU64::new(0),
        }
    }

    /// The breaker of a method for its `Self` type `owner` (generated
    /// code): one per type also in a generic impl, so `Repo<A>` failing
    /// does not open `Repo<B>`'s breaker (F-014).
    #[doc(hidden)]
    pub fn __owned_by(&'static self, owner: &'static str) -> &'static Self {
        self.owners
            .get(owner, || Self::new(self.failures, self.open_for_ms))
            .unwrap_or(self)
    }

    /// The current state.
    pub fn state(&self) -> CircuitState {
        match self.state.load(Ordering::Acquire) {
            OPEN => CircuitState::Open,
            HALF_OPEN => CircuitState::HalfOpen,
            _ => CircuitState::Closed,
        }
    }

    /// Runs `fut` through the breaker.
    pub async fn call<T>(
        &self,
        name: &'static str,
        fut: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        // Dropped at the end, after the state is decided, or with the call.
        let mut _trial = None;
        match self.state.load(Ordering::Acquire) {
            OPEN => {
                let elapsed = now_ms().saturating_sub(self.opened_at_ms.load(Ordering::Acquire));
                // Exactly one caller wins the trial.
                if elapsed < self.open_for_ms
                    || self
                        .state
                        .compare_exchange(OPEN, HALF_OPEN, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                {
                    return Err(Error::unavailable(format!(
                        "`{name}` is unavailable (circuit open)"
                    )));
                }
                _trial = Some(Trial(self));
            }
            HALF_OPEN => {
                return Err(Error::unavailable(format!(
                    "`{name}` is unavailable (circuit half-open)"
                )));
            }
            _ => {}
        }
        let result = fut.await;
        match &result {
            Err(e) if is_transient(e) => {
                let n = self.consecutive.fetch_add(1, Ordering::AcqRel) + 1;
                let trial = self.state.load(Ordering::Acquire) == HALF_OPEN;
                if trial || n >= self.failures {
                    self.opened_at_ms.store(now_ms(), Ordering::Release);
                    if self.state.swap(OPEN, Ordering::AcqRel) != OPEN {
                        tracing::warn!(
                            operation = name,
                            failures = n,
                            open_for_ms = self.open_for_ms,
                            "circuit opened"
                        );
                    }
                }
            }
            _ => {
                self.consecutive.store(0, Ordering::Release);
                if self.state.swap(CLOSED, Ordering::AcqRel) != CLOSED {
                    tracing::info!(operation = name, "circuit closed");
                }
            }
        }
        result
    }
}

/// The trial call of a half-open breaker. Dropped without an outcome (the
/// caller's request timed out, the caller went away), it opens the breaker
/// again: otherwise it would stay half-open, and fail every call, for the
/// life of the process.
struct Trial<'a>(&'a CircuitBreaker);

impl Drop for Trial<'_> {
    fn drop(&mut self) {
        let breaker = self.0;
        // Still half-open: no call recorded an outcome since the trial began.
        if breaker.state.load(Ordering::Acquire) == HALF_OPEN {
            breaker.opened_at_ms.store(now_ms(), Ordering::Release);
            breaker.state.store(OPEN, Ordering::Release);
            tracing::warn!("circuit trial abandoned, circuit open again");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trial call whose caller goes away (request timeout, client
    /// disconnect) must not leave the breaker half-open for ever.
    #[tokio::test]
    async fn an_abandoned_trial_does_not_block_the_breaker() {
        let breaker = CircuitBreaker::new(1, 20);
        let failed: Result<()> = breaker
            .call("dep", async { Err(Error::unavailable("down")) })
            .await;
        assert!(failed.is_err());
        assert_eq!(breaker.state(), CircuitState::Open);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let trial = breaker.call("dep", async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), trial)
                .await
                .is_err()
        );
        // Open again, and the next trial is allowed after `open_for`.
        assert_eq!(breaker.state(), CircuitState::Open);
        tokio::time::sleep(Duration::from_millis(30)).await;
        breaker.call("dep", async { Ok(()) }).await.unwrap();
        assert_eq!(breaker.state(), CircuitState::Closed);
    }
    use std::sync::atomic::AtomicU32;

    #[tokio::test]
    async fn retries_only_transient_errors() {
        let policy = RetryPolicy {
            max_retries: 3,
            delay: Duration::from_millis(1),
            backoff: 2.0,
            max_delay: Duration::from_millis(5),
            jitter: true,
        };
        let calls = AtomicU32::new(0);
        let r: Result<u32> = retry(policy, "t", || async {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                Err(Error::unavailable("down"))
            } else {
                Ok(n)
            }
        })
        .await;
        assert_eq!(r.unwrap(), 2);
        calls.store(0, Ordering::SeqCst);
        let r: Result<()> = retry(policy, "t", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(Error::not_found("no"))
        })
        .await;
        assert!(r.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        calls.store(0, Ordering::SeqCst);
        let r: Result<()> = retry(policy, "t", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(Error::unavailable("down"))
        })
        .await;
        assert!(r.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn breaker_opens_and_recovers() {
        let cb = CircuitBreaker::new(2, 50);
        let fail = || async { Err::<(), _>(Error::unavailable("down")) };
        let _ = cb.call("t", fail()).await;
        assert_eq!(cb.state(), CircuitState::Closed);
        let _ = cb.call("t", fail()).await;
        assert_eq!(cb.state(), CircuitState::Open);
        // Fails fast without calling.
        let called = AtomicU32::new(0);
        let r = cb
            .call("t", async {
                called.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await;
        assert_eq!(r.unwrap_err().status().as_u16(), 503);
        assert_eq!(called.load(Ordering::SeqCst), 0);
        tokio::time::sleep(Duration::from_millis(60)).await;
        // Failed trial: open again.
        let _ = cb.call("t", fail()).await;
        assert_eq!(cb.state(), CircuitState::Open);
        tokio::time::sleep(Duration::from_millis(60)).await;
        cb.call("t", async { Ok(()) }).await.unwrap();
        assert_eq!(cb.state(), CircuitState::Closed);
        // Client errors do not count.
        for _ in 0..5 {
            let _ = cb
                .call("t", async { Err::<(), _>(Error::bad_request("x")) })
                .await;
        }
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    /// F-016: an upstream that rejects the request (`400`, `404`, `422`
    /// …) is an answer to the caller's input: not retried, not counted by
    /// the breaker every caller shares. `408`, `429` and `5xx` (and a
    /// hand-made rejection with a non-`4xx` status) still are.
    #[cfg(feature = "rest-client")]
    #[tokio::test]
    async fn upstream_rejections_are_neither_retried_nor_counted() {
        use phurax_client::UpstreamRejected;
        use phurax_client::reqwest::StatusCode;
        let rejected =
            |s: u16| Error::internal(UpstreamRejected::new(StatusCode::from_u16(s).unwrap(), "x"));
        let policy = RetryPolicy {
            max_retries: 3,
            delay: Duration::from_millis(1),
            backoff: 1.0,
            max_delay: Duration::from_millis(1),
            jitter: false,
        };
        let cb = CircuitBreaker::new(2, 60_000);
        let calls = AtomicU32::new(0);
        for status in [400, 404, 422, 400, 422, 403, 409] {
            calls.store(0, Ordering::SeqCst);
            let e = cb
                .call(
                    "t",
                    retry(policy, "t", || async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Err::<(), _>(rejected(status))
                    }),
                )
                .await
                .unwrap_err();
            assert_eq!(e.status().as_u16(), 500);
            assert!(!is_transient(&e), "{status}");
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{status} was retried");
        }
        assert_eq!(cb.state(), CircuitState::Closed);
        // A mark with a status that says "try again" (or a 5xx) is ignored.
        for status in [408, 429, 500, 503] {
            assert!(is_transient(&rejected(status)), "{status}");
        }
        // A failing upstream still is retried and opens the breaker.
        for _ in 0..2 {
            calls.store(0, Ordering::SeqCst);
            let _ = cb
                .call(
                    "t",
                    retry(policy, "t", || async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Err::<(), _>(rejected(502))
                    }),
                )
                .await;
            assert_eq!(calls.load(Ordering::SeqCst), 4);
        }
        assert_eq!(cb.state(), CircuitState::Open);
    }

    /// K72: errors the input caused (a constraint violation, JSON that
    /// does not parse) are `500`s, but no fault: a caller cannot open the
    /// breaker every caller shares with bad input; a dependency still can.
    #[tokio::test]
    async fn errors_caused_by_the_input_do_not_open_the_breaker() {
        let cb = CircuitBreaker::new(1, 60_000);
        let bad_json = || async {
            let parsed: std::result::Result<u32, _> = serde_json::from_str("{not json");
            Ok::<_, Error>(parsed?)
        };
        for _ in 0..5 {
            let e = cb.call("t", bad_json()).await.unwrap_err();
            assert_eq!(e.status().as_u16(), 500);
            assert!(!is_transient(&e));
        }
        assert_eq!(cb.state(), CircuitState::Closed);
        #[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
        {
            use phurax_sqlx::sqlx;
            #[derive(Debug)]
            struct Db(&'static str, fn() -> sqlx::error::ErrorKind);
            impl std::fmt::Display for Db {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(self.0)
                }
            }
            impl std::error::Error for Db {}
            impl sqlx::error::DatabaseError for Db {
                fn message(&self) -> &str {
                    "violation"
                }
                fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
                    Some(self.0.into())
                }
                fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                    self
                }
                fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                    self
                }
                fn into_error(
                    self: Box<Self>,
                ) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                    self
                }
                fn kind(&self) -> sqlx::error::ErrorKind {
                    (self.1)()
                }
            }
            let db = |code, kind: fn() -> sqlx::error::ErrorKind| {
                Error::from(sqlx::Error::Database(Box::new(Db(code, kind))))
            };
            for e in [
                db("23503", || sqlx::error::ErrorKind::ForeignKeyViolation),
                db("23514", || sqlx::error::ErrorKind::CheckViolation),
                db("22001", || sqlx::error::ErrorKind::Other),
            ] {
                assert_eq!(e.status().as_u16(), 500);
                let _ = cb.call("t", async { Err::<(), _>(e) }).await;
            }
            assert_eq!(cb.state(), CircuitState::Closed);
            // A database that is down is a fault.
            let down = db("57P01", || sqlx::error::ErrorKind::Other);
            assert!(is_transient(&down));
            let _ = cb.call("t", async { Err::<(), _>(down) }).await;
            assert_eq!(cb.state(), CircuitState::Open);
        }
    }

    /// F-009: constraint and data errors of the other database features
    /// are answers too: a caller who sends a missing foreign key, a `NULL`
    /// or a value too long must not open a breaker shared by everyone.
    #[cfg(any(
        feature = "mssql",
        feature = "oracle",
        feature = "mongodb",
        feature = "cassandra"
    ))]
    #[tokio::test]
    async fn constraint_errors_of_every_database_do_not_open_the_breaker() {
        let cb = CircuitBreaker::new(1, 60_000);
        #[cfg_attr(
            not(any(feature = "oracle", feature = "mongodb", feature = "cassandra")),
            allow(unused_mut)
        )]
        let mut input: Vec<Error> = Vec::new();
        let mut faults: Vec<Error> = Vec::new();
        #[cfg(feature = "oracle")]
        {
            use phurax_oracle::oracle;
            #[allow(deprecated)]
            let ora = |code: i32| {
                Error::internal(oracle::Error::OciError(oracle::DbError::new(
                    code,
                    0,
                    format!("ORA-{code:05}"),
                    "dpiStmt_execute",
                    "execute",
                )))
            };
            // Parent key not found, child record found, NULL, check, too
            // long, precision, not a number, bad dates.
            for code in [
                2291, 2292, 1400, 1407, 2290, 12899, 1438, 1722, 1840, 1841, 1858,
            ] {
                input.push(ora(code));
            }
            // A session killed, the listener gone: faults.
            faults.push(ora(28));
            faults.push(ora(12541));
        }
        #[cfg(feature = "mongodb")]
        {
            use phurax_mongodb::{bson, mongodb};
            let write = |code: i32| {
                let w: mongodb::error::WriteError =
                    bson::from_document(bson::doc! { "code": code, "errmsg": "failed" }).unwrap();
                Error::internal(mongodb::error::Error::from(
                    mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(w)),
                ))
            };
            // Document failed validation ($jsonSchema), document too large.
            input.push(write(121));
            input.push(write(10334));
            // Not primary: a fault.
            faults.push(write(10107));
        }
        #[cfg(feature = "cassandra")]
        {
            use phurax_cassandra::scylla::errors::{
                BadQuery, DbError, ExecutionError, RequestAttemptError,
            };
            input.push(Error::internal(ExecutionError::LastAttemptError(
                RequestAttemptError::DbError(DbError::Invalid, "Key may not be empty".into()),
            )));
            input.push(Error::internal(ExecutionError::BadQuery(
                BadQuery::ValuesTooLongForKey(70_000, 65_535),
            )));
            faults.push(Error::internal(ExecutionError::LastAttemptError(
                RequestAttemptError::DbError(DbError::Overloaded, "overloaded".into()),
            )));
        }
        #[cfg(feature = "mssql")]
        {
            // Server errors cannot be built outside tiberius (see the
            // codes' test in phurax-mssql); a broken connection is a fault.
            faults.push(Error::internal(phurax_mssql::tiberius::error::Error::Io {
                kind: std::io::ErrorKind::ConnectionReset,
                message: "reset".into(),
            }));
        }
        for e in input {
            assert_eq!(e.status().as_u16(), 500);
            assert!(!is_transient(&e), "{e}");
            let _ = cb.call("t", async { Err::<(), _>(e) }).await;
        }
        assert_eq!(cb.state(), CircuitState::Closed);
        for e in faults {
            assert!(is_transient(&e), "{e}");
        }
    }

    #[tokio::test]
    async fn timeouts_are_503() {
        let r: Result<()> = timeout(Duration::from_millis(10), "slow", async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(())
        })
        .await;
        assert_eq!(r.unwrap_err().status().as_u16(), 503);
    }
}

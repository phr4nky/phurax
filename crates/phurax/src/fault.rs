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
//! breaker – a `404` or a validation error is an answer, not a fault.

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

/// `true` for errors worth retrying: server-side faults, not answers.
pub fn is_transient(e: &Error) -> bool {
    e.status().is_server_error()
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
/// whether it closes again. One instance per annotated method.
pub struct CircuitBreaker {
    failures: u32,
    open_for_ms: u64,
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
            state: AtomicU8::new(CLOSED),
            consecutive: AtomicU32::new(0),
            opened_at_ms: AtomicU64::new(0),
        }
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

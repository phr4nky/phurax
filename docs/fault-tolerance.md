# Fault tolerance

`#[retry]`, `#[timeout]` and `#[circuit_breaker]` go on any `async fn … -> Result<T>`, typically
the service method that calls another system:

```rust
impl Payments {
    #[circuit_breaker(failures = 5, open_for = "30s")]
    #[retry(max = 3, delay = "100ms", backoff = 2.0)]
    #[timeout("2s")]
    pub async fn charge(&self, order: Order) -> Result<Receipt> { … }
}
```

- The order is fixed, however the attributes are written: the breaker sees the result after all
  retries, and each attempt has its own timeout.
- Only server errors are retried and counted (internal errors, timeouts, unavailable
  dependencies). A `404` or a validation error is an answer, not a fault, and so is an internal
  error the input caused: a database constraint or data violation (SQLSTATE `22`/`23`: foreign
  key, check, value too long; the same errors of SQL Server and Oracle, a MongoDB document that
  fails validation, a Cassandra statement the node finds `Invalid`) or JSON that does not parse.
- There is one breaker per annotated method (per `Self` type in a generic `impl<T>`), shared by every
  caller in the process: put it on the call to the other system, not on a method whose failures
  callers can cause.
- Retries wait with exponential backoff (capped by `max_delay`, default 10 s) and ±25 % jitter.
  At most 10 retries; arguments are cloned for every attempt.
- A timeout and an open breaker are `503` responses with an error id; the cause (and nothing from
  the failed call) appears only in the log.
- `Error::unavailable("…")` marks a dependency as down from your own code.
- Options are checked at compile time; the attributes refuse functions that return no `Result`.

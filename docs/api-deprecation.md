# Retiring endpoints

An old API version is announced with the standard headers, and you can see who still calls it
before it goes away:

```rust
#[get("/v1/users/{id}")]
#[authenticated]
#[api_deprecated(since = "2026-12-01", sunset = "2027-06-30", link = "https://api.example.com/migrate/v2")]
async fn user_v1(&self, id: u64) -> Result<UserV1> { /* … */ }
```

```toml
[http.deprecation]
enforce_sunset = true   # default false: answer 410 Gone from the sunset day on
```

- Every response of the endpoint, refusals included, carries `Deprecation: @1796083200`
  (RFC 9745), `Sunset: Wed, 30 Jun 2027 00:00:00 GMT` (RFC 8594) and
  `Link: <https://api.example.com/migrate/v2>; rel="deprecation"`, added to any `Link` the handler
  sets. `sunset` and `link` are optional.
- Dates are `YYYY-MM-DD`, the start of that day in UTC. They are checked at compile time: real
  days, `sunset` after `since`, `link` an `https://` URL or a path starting with `/`.
- After `#[controller]` it deprecates every endpoint of the controller; an endpoint's own
  attribute wins.
- With `enforce_sunset = true` the endpoint answers `410 Gone` (a problem response naming the
  date and the link) from the sunset day on, for every caller and before the handler runs.
  The default is `false`: removing the endpoint stays a decision in the code.
- Who still calls: each request counts in `http_deprecated_requests_total{method, route}`, and
  the first request of each caller (subject and OAuth client, or address) per endpoint and day is
  logged at `info` under the target `phurax::deprecation` (at most 10 000 callers a day).
- OpenAPI marks the operation `deprecated: true` with `x-sunset`, `x-deprecated-since`, the link as
  `externalDocs` and a `410` response. `cargo-phurax routes` shows the dates, and
  `cargo-phurax verify` warns (without failing) when a sunset is less than 30 days away or past
  while the endpoint still exists.

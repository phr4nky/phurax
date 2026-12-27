# HTTP hardening and rate limits

Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`/`-Resource-Policy: same-origin`, a
Content Security Policy that allows nothing (HTML pages: inline styles, no scripts), and in `prod`
`Strict-Transport-Security`. Responses to requests with credentials (an `Authorization` header,
a cookie, an API key or a client certificate) get `Cache-Control: no-store` unless the handler
sets its own, also with `[http.headers] enabled = false`.

```toml
[http]
max_body_bytes = 1048576        # 413 problem response beyond
request_timeout_secs = 30       # 503 problem response, 0 = off
max_connections = 10000         # open connections at most; more wait in the backlog
max_connections_per_client = 256 # open connections of one client address (0 = off)
header_read_timeout_secs = 30   # a request's headers (and a connection's first request) by then
idle_timeout_secs = 300         # no byte in either direction, or no open request: close (0 = off)

[http.cors]                     # no CORS headers at all unless origins are listed
allowed_origins = ["https://app.example.com"]
allow_credentials = true        # "*" together with credentials is a startup error

[http.rate_limit]
requests_per_minute = 600       # per client IP (0 = off); /q/health is never limited
trusted_proxies = ["10.0.0.1", "10.0.5.0/28"]  # only the proxies themselves (addresses or CIDR
                                # ranges): X-Forwarded-For / Forwarded: for= only believed from these (entries may
                                # carry a port; an unparsable one stops at the last trusted proxy)
forwarded_header = "x-forwarded-for"  # the header those proxies write, the only one read ("forwarded":
                                # RFC 7239); unset: both, and if they disagree the proxy's address counts
ipv6_prefix = 64                # IPv6 clients are counted per /64 network
per_principal = 300             # per authenticated subject and minute (0 = off)
per_tenant = 3000               # per tenant and minute, all its users together
store = "redis"                 # share these counters between instances ("memory" by default)
max_entries = 100000            # memory store: most counters kept
```

Slow or silent clients cannot hold the server's sockets (plain and TLS): request headers must be
complete within `header_read_timeout_secs`, a connection that never sends a request or goes quiet
for `idle_timeout_secs` is closed, a TLS handshake must finish within that deadline and
`[server.tls] handshake_timeout_secs`, and at most `max_connections` are open at once (a warning
is logged when the cap is reached). `idle_timeout_secs` also closes a connection that had no
request open for that long, even if it keeps sending HTTP/2 pings. Upgraded connections
(WebSockets) count towards `max_connections` until they close. One client address (an IPv6 /64 by
default, see `rate_limit.ipv6_prefix`) holds at most `max_connections_per_client` connections;
further ones are closed at once. Connections over HTTP/3 (and WebTransport) count against the same
share. Peers in `rate_limit.trusted_proxies` are not limited here: behind a proxy the peer is the
proxy, so list it there and limit connections per client on the proxy (an unlisted proxy's clients
share one address's share). `trusted_proxies` takes addresses and CIDR ranges (`/0` is refused).
List only the proxies themselves (in Kubernetes the ingress controller's pod IPs or a range only its
pods get, not the cluster's pod network): every host in a listed range could forge its client
address in `X-Forwarded-For` and get a fresh rate limit and connection share per forged address.
Set `forwarded_header` to the header your proxies write (`"x-forwarded-for"` or `"forwarded"`):
only that one is read, so a client cannot send the other one to be counted as the proxy (prod warns
at start when `trusted_proxies` is set without it).
The first time a client address reaches the limit, the log names it once. The per-IP limiter
tracks at most 100,000 clients; when its table is full, the oldest window of the clients with the
fewest requests is dropped (it starts a fresh window on its next request), so new clients are never
refused for lack of room and a client over its limit is not reset by requests from many other
addresses. Configuration errors name the key, never the value you set.

**Per-user and per-tenant limits.**
- **What is counted:** `per_principal` and `per_tenant` run after authentication, so they count
  verified identities, not addresses. Users behind one NAT don't share a budget, and changing
  addresses doesn't buy one user more. A request refused by `per_principal` does not count
  toward `per_tenant`, so one member over its own limit cannot lock the rest of its tenant out.
  Principals that an endpoint attaches itself, after the global layers ran, are counted there: a
  redeemed WebSocket ticket as its subject, against both limits; the holder of a signed link in the
  link's own namespace (signing key, subject and client network), so a link cannot spend the budget
  of the user it was made for.
- **Public endpoints:** on a `#[permit_all]` endpoint with `#[rate_limit]` (a login), every request
  also counts against its client address, with or without a token: own accounts' tokens do not add
  budgets.
- **Over the limit:** the answer is `429` with `Retry-After`. Each refusal is written to the
  `phurax::audit` log and counted in `http_server_rate_limited_total{scope}`.
- **Shared counters:** `store = "redis"` shares the counters between instances. Keys hold SHA-256
  hashes, never subject or tenant ids.
- **When Redis is down:** each instance keeps counting on its own instead of letting everything
  through.
- **Memory store bound:** the memory store (and the fallback while Redis is down) keeps at most
  `max_entries` counters (default 100000), each owned by a client: an IPv6 `/48` (or the shorter
  `ipv6_prefix`), an IPv4 `/24`, a principal or a tenant. When it is full, ended windows go first.
  Then a new client takes room from the owner holding the most counters, if that one holds at least
  two more; that owner gives up its oldest counter below half its limit (else its oldest), and its
  hits stay in its own shared counter, so no limit is reset. Otherwise the new client is counted
  with the other clients of its own network (or the same principal or tenant). When as many owners
  as counters fill the store, one of the oldest counters that used less than half its limit (else
  the oldest) is dropped and starts afresh, so clients of different networks never share a budget
  and filling the store locks nobody out (`http_server_rate_limit_aggregated_total`, a warning once
  a minute). No request scans the counters.
- **Custom extensions:** an extension that authenticates requests returns `true` from
  `Extension::provides_identity`, so the limits see its principal.

**Limits per endpoint.** Expensive or sensitive endpoints get a tighter limit of their own,
on top of the global limits:

```rust
#[post("/login")]
#[permit_all]
#[rate_limit(per_minute = 5)]     // also per_second, per_hour; or on the whole #[controller]
async fn login(&self, Json(form): Json<Login>) -> Result<Session> { … }
```

- **Separate counters:** each endpoint counts per principal. Anonymous requests count per client
  address, with `X-Forwarded-For` and `Forwarded: for=` honored only behind `trusted_proxies` (only
  the one named by `forwarded_header`; without it, if both name a client and disagree, the proxy's
  address counts). All principals of one
  client address (network) together get ten times the limit, so own accounts cannot multiply it
  without end; behind a proxy, configure `trusted_proxies` so clients are told apart.
- **Refused requests count:** the limit is checked before the access rule, so failed attempts use
  up the budget too and a brute-force attempt is limited whether it succeeds or not. A request
  refused by a principal's own limit, or one the access rule will refuse, counts only for that
  principal, not toward the share of its client address, so one account cannot lock the others at
  its address out.
- **Same store and answer as the global limits:** memory or Redis, `429` with `Retry-After`, an
  audit entry and `http_server_rate_limited_total{scope="endpoint"}`.
- **Visible:** `cargo-phurax routes` shows the limit, and OpenAPI documents the `429` and
  `x-phurax-rate-limit`.

Header values can be changed under `[http.headers]` (`hsts`, `content_security_policy`,
`frame_options`, `referrer_policy`, `cross_origin_resource_policy`). Swagger UI runs under its own
CSP that only allows the pinned, integrity-checked bundle.

# Configuration

```toml
# phurax.toml
[app]
namespace = "orders"     # separates this app's keys in a shared Redis (default `app.name`; in prod
                         # with Redis one of them is required, dev/test fall back to the
                         # executable's name); staging and prod on one Redis need two values
# store_secret from PHURAX_APP__STORE_SECRET (32+ bytes, the same on every instance): an HMAC on
# sessions, passkeys, WebSocket tickets, paused agent runs, cached values and idempotency records in Redis
greeting = "Hello"

[db]
max_connections = 20

[auth.oidc]
issuer = "https://idp.example.com/realms/main"
audience = "my-api"

[dev]
app.greeting = "Hello from dev mode"
```

Several applications can share one Redis: every key starts with `phurax:<app.namespace>:` and
values that grant access (sessions, pending logins, passkeys, WebSocket tickets, paused agent
runs) carry the
namespace. In prod, an application that uses Redis must set `app.name` or `app.namespace`; the
start fails otherwise, because the executable's name (often `server` in container images) does not
separate applications. The namespace only keeps honest applications apart: set `app.store_secret`
to add an HMAC-SHA256 over the namespace, the key and the value, so a client that can write to the
Redis but does not know the secret cannot plant or move these records. In prod the secret is
required when sessions (and passkeys, `auth.session.store = "redis"`), WebSocket tickets
(`http.websockets.ticket_store = "redis"`), idempotency records (`http.idempotency.store =
"redis"`) or paused agent runs (`[llm.approvals] store = "redis"`) are in Redis: the start fails
without it. Redis caches (`#[cached(store = "redis")]`) without it stay off (values are computed,
an error is logged). `app.allow_store_without_secret = true` starts
anyway (with a warning) for a Redis only this application can write; it does not apply to paused
agent runs, which would run a tool as any caller. A secret shorter than 32 bytes stops the start. Setting or changing the secret
ends the stored sessions, tickets, passkeys and paused agent runs, empties the Redis caches and frees the kept Idempotency-Keys. The HMAC stops forged values but not replays:
someone who can read and write the Redis can put back an older value under the same key, for
example a passkey list from before a passkey was removed. Restrict Redis access as well.

Read a section with a typed struct:

```rust
#[config("app")]
pub struct AppConfig {
    pub greeting: String,
}
```

Priority: file < profile section < environment (`PHURAX_DB__URL` sets `db.url`). The profile comes
from `PHURAX_PROFILE` (`dev`, `test`, `prod`; default `prod`). Missing properties stop the startup
with the name of the variable to set.

| Key                    | Default                                  |
|------------------------|------------------------------------------|
| `server.host`          | `127.0.0.1` (dev/test), `0.0.0.0` (prod) |
| `server.port`          | `8080` (random in test)                  |
| `app.name` / `app.namespace` | required in prod when Redis is used |
| `app.store_secret`     | unset; required in prod with sessions, WebSocket tickets, idempotency records or paused agent runs in Redis (Redis caches stay off without it) |
| `app.allow_store_without_secret` | `false` (`true`: prod starts without `app.store_secret`, sessions, tickets, caches and idempotency records only) |
| `log.level` / `log.format` | `info` / `pretty` (dev/test), `json` (prod) |
| `db.url`               | Dev Service in dev/test                  |
| `db.migrate_at_start`  | `true` in dev/test, `false` in prod      |
| `redis.url`            | Dev Service in dev/test                  |
| `auth.oidc.issuer`     | Keycloak Dev Service in dev/test; `https` required in prod |
| `auth.oidc.audience`   | required in prod                         |
| `auth.oidc.id_token_clients` | `[auth.session] client_id` when sessions are on; otherwise required outside dev/test (`[]`: off) |
| `auth.oidc.post_quantum` | `allow`; `require`: only tokens signed with ML-DSA |
| `auth.dpop.post_quantum` | `allow`; `require`: only DPoP proofs signed with ML-DSA |
| `devservices.enabled`  | `true`                                   |
| `openapi.public`       | `true` in dev/test; `false` in prod (`/q/openapi` answers `401` without a login) |
| `openapi.swagger_ui`   | `true` in dev/test, `false` in prod      |
| `http.max_body_bytes`  | `1048576`                                |
| `http.request_timeout_secs` | `30`                                |
| `http.max_connections` | `10000`                                  |
| `http.max_connections_per_client` | `256` (`0`: off)              |
| `http.header_read_timeout_secs` | `30`                            |
| `http.idle_timeout_secs` | `300` (`0`: off)                       |
| `http.websockets.max_connections_per_client` | `50`               |
| `http.websockets.idle_timeout_secs` | `300` (`0`: off)            |
| `server.http3.idle_timeout_secs` | `30` (1 to 600): idle connections close, and a request body or response without progress for this long ends |
| `server.http3.handshake_timeout_secs` | `10` (1 to 60)          |
| `http.cors.allowed_origins` | `[]` (no CORS)                      |
| `http.rate_limit.requests_per_minute` | `0` (off)                 |
| `http.rate_limit.per_principal`       | `0` (off)                 |
| `http.rate_limit.per_tenant`          | `0` (off)                 |
| `http.rate_limit.max_entries`         | `100000` (memory store)   |
| `http.idempotency.store`              | `memory`                  |
| `http.idempotency.max_entries`        | `100000`                  |
| `http.idempotency.max_memory_bytes`   | `67108864`                |
| `http.idempotency.max_entries_per_caller` | a hundredth of `max_entries` (at least 100) |
| `http.idempotency.max_response_bytes` | `1048576`                 |
| `http.idempotency.max_request_bytes`  | `http.max_body_bytes`     |
| `http.idempotency.max_redis_bytes`    | `1073741824` (`0`: no bound) |
| `http.idempotency.max_memory_bytes_per_caller` | a hundredth of `max_memory_bytes` (at least 64 KiB) |
| `http.deprecation.enforce_sunset`     | `false`                   |
| `auth.session.enabled`                | `false`                   |
| `auth.session.max_pending_per_client` | `1000`                    |
| `auth.session.max_sessions_per_subject` | `100` (memory, Redis)   |
| `auth.session.logout_id_token_hint`   | `false`                   |
| `auth.passkeys.register_max_auth_age_secs` | `300`                |
| `auth.api_keys.enabled`               | `false`                   |
| `otel.endpoint` (feature `otel`) | unset: no export (`OTEL_EXPORTER_OTLP_ENDPOINT` works too) |
| `otel.sample_ratio`    | `1.0` (parent-based for trusted callers) |
| `otel.trust_incoming_context` | `trusted_proxies`                |
| `otel.allow_plaintext` | `false`: in prod an `http://` collector must run on this host |
| `messaging.trust_incoming_context` | `false`: consumers link the producer's trace (`true`/`"always"` continue it, `"never"` = `false`) |
| `messaging.dead_letter_retries` | `12` (about four minutes)         |
| `grpc.max_health_watchers` | `100`                                 |
| `grpc.max_health_watchers_per_client` | a tenth of `max_health_watchers` |
| `secrets.refresh_secs` | `30` (`0`: read once at startup)        |

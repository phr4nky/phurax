# Extensions

Enable with `cargo-phurax add <name>` (or Cargo features of `phurax`):

| Name            | Gives you                                                                 |
|-----------------|---------------------------------------------------------------------------|
| `observability` | (default) logs (pretty in dev, JSON in prod), `/q/health/*`, `/q/metrics` (in prod: `[metrics] token` as Bearer; with `allow_private_peers = true` direct requests from private addresses: not HTTP/1.0, no forwarding header, not from a `trusted_proxies` peer; or `public = true`; none of them: `404` for everyone, warned at start) |
| `otel`          | OpenTelemetry tracing: OTLP/HTTP export, W3C `traceparent`             |
| `postgres`      | `Db`, `#[derive(Entity)]`, `Repository<T>`, migrations at startup          |
| `mysql`, `sqlite`, `mssql`, `oracle` | the same on MySQL/MariaDB, SQLite, SQL Server, Oracle (one database per application, see [Databases](databases.md)) |
| `mongodb`, `cassandra` | `#[derive(Entity)]` and `Repository<T>` on MongoDB documents or Cassandra/ScyllaDB tables |
| `redis`         | injectable `Redis` client                                                 |
| `rest-client`   | `RestClient`, `#[rest_client("name")]` with SSRF protection                |
| `vault`         | secrets from HashiCorp Vault (KV v2), reloaded while running               |
| `ai`            | MCP tools, resources, prompts with access rules; injection guards          |
| `llm`           | `Llm`: Anthropic and OpenAI-compatible models with tenant budgets, PII redaction, fallback, audit |
| `knowledge`     | `Knowledge`: documents searched by meaning, answers with sources, per tenant and role (memory, pgvector) |
| `oidc`          | bearer-token authentication, `#[authenticated]`, `#[roles_allowed]`, `#[permissions_allowed]` |
| `openapi`       | `/q/openapi` (in prod for logged-in callers only, unless `openapi.public = true`), `/q/swagger-ui`; schemas for types with `#[derive(JsonSchema)]` |
| `nats`          | messaging on NATS: `#[consumer]`, `#[incoming("topic")]`, `Messaging`      |
| `kafka`         | messaging on Apache Kafka (consumer groups, at-least-once)                 |
| `devservices`   | Docker containers for the database, Redis, Keycloak, NATS, Kafka in dev and test |
| `grpc`          | gRPC services, unary and streaming: `#[grpc("package.Service")]`, `#[rpc]`, `#[grpc_message]`, `#[grpc_enum]` |
| `websockets`    | `WsUpgrade` endpoints with origin check, limits and browser tickets       |
| `tasks`         | `#[tasks]`/`#[task]`, `Tasks::enqueue`: durable background tasks run after the commit, retried, delayed |
| `graphql`       | `#[graphql]` with `#[query]`/`#[mutation]`: a schema from the Rust types, access rules per field, depth and complexity limits |
| `tls`           | TLS in the application (`[server.tls]`), ML-DSA certificates from `cargo-phurax pki`, client certificates as principals (`[auth.mtls]`) |
| `audit-trail`   | `phurax::audit` events as a hash chain with ML-DSA-65 signed checkpoints; `cargo-phurax audit-trail verify` |
| `security-events` | `phurax::audit` events (logins, refusals, rate limits, approvals) as OCSF 1.3 for SIEMs, to the log or a collector |
| `signed-urls`   | `SignedUrls`, `#[signed_url]`: time-limited links to GET endpoints without a token, key rotation |
| `encryption`    | `Encryption`: field encryption, AES-256-GCM or hybrid ML-KEM-768 + X25519 keys, context-bound, rotation, blind indexes; `Erasure`: crypto-shredding per data subject |
| `mailer`        | `Mailer`: SMTP with TLS, mails sent after the commit, kept in memory in dev and test |
| `pagination`    | `PageRequest<K>`, `Page<T>`: keyset pagination with sealed cursors and `Link` headers |
| `testing`       | `TestApp`, `TestIdentity`                                                 |

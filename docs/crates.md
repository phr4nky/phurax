# Crates

| Crate                 | Purpose                                                  |
|-----------------------|----------------------------------------------------------|
| `phurax`              | the facade applications depend on; features = extensions |
| `phurax-core`         | config, DI container, errors, security model, extension API |
| `phurax-macros`       | `#[service]`, `#[controller]`, `#[derive(Entity)]`, …     |
| `phurax-http`         | HTTP layer on hyper: routing, extractors, responses, middleware |
| `phurax-web`          | router assembly, responses, server, Security Dev UI      |
| `phurax-security`     | OIDC / JWT                                               |
| `phurax-sqlx`         | PostgreSQL, MySQL/MariaDB, SQLite: entities, repositories |
| `phurax-mssql`        | SQL Server                                               |
| `phurax-oracle`       | Oracle Database                                          |
| `phurax-mongodb`      | MongoDB                                                  |
| `phurax-cassandra`    | Apache Cassandra, ScyllaDB                               |
| `phurax-redis`        | Redis                                                    |
| `phurax-client`       | outgoing HTTP (REST client) with SSRF protection         |
| `phurax-openapi`      | OpenAPI and Swagger UI                                   |
| `phurax-ai`           | MCP server, tool-call authorization, prompt-injection guards |
| `phurax-llm`          | LLM gateway: providers, fallback, PII redaction, answer guards, tenant budgets, prompt caching, batches, agents, OpenTelemetry GenAI spans |
| `phurax-knowledge`    | Knowledge: chunking, vector stores (memory, pgvector), answers with sources |
| `phurax-observability`| logging, health, metrics                                 |
| `phurax-devservices`  | Docker-based Dev Services                                |
| `phurax-messaging`    | NATS and Kafka consumers and publishers                  |
| `phurax-scheduler`    | scheduled jobs: `#[every]`, `#[cron]`, once per cluster   |
| `phurax-trail`        | audit trail format: chained records, ML-DSA-65 checkpoints, verifier |
| `cargo-phurax`        | the CLI                                                  |
| `examples/hello`      | minimal application                                      |
| `examples/users`      | Postgres, Redis, OIDC, OpenAPI                           |

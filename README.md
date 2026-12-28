<p align="center">
  <img src="assets/phurax-logo.png" alt="Phurax logo: an armoured crab next to #[phurax]" width="540">
</p>

# Phurax

**The cloud-native, security-first enterprise framework for Rust that AI agents love to work with.**

Declarative REST endpoints, dependency injection, typed configuration, Dev Services and a
hot-restarting dev mode, built on Tokio, Axum, Tower, Serde and SQLx.

- **Deny by default, checked by the compiler.** An endpoint without an access rule
  [does not build](docs/security.md).
- **Hardened authentication.** [OIDC/JWT and DPoP](docs/authentication.md),
  [sessions and passkeys](docs/sessions.md), [API keys](docs/api-keys.md), [mTLS](docs/tls.md).
- **Security reviews from the code.** A [threat model](docs/threat-model.md), a
  [data map](docs/data-classification.md), an [API diff](docs/api-diff.md) and
  [SBOM and CBOM](docs/audit.md) from the CLI.
- **AI with guard rails.** [MCP tools](docs/mcp.md) under the same access rules, and an
  [LLM gateway](docs/llm.md) with PII redaction and tenant budgets.
- **Production behaviour built in.** [Idempotency keys](docs/idempotency.md),
  [load shedding](docs/load-shedding.md), [tracing](docs/opentelemetry.md) and a signed
  [audit trail](docs/audit-trail.md).

> Status: early (0.1). APIs may still change. Feedback and contributions are welcome.

## Quickstart

```sh
cargo install --locked --git https://github.com/phr4nky/phurax cargo-phurax
cargo-phurax new hello
cd hello
cargo-phurax dev          # http://127.0.0.1:8080/hello/world, restarts on every change
```

Add capabilities as you need them:

```sh
cargo-phurax add postgres oidc openapi
```

In dev and test, Postgres and Keycloak then start in Docker by themselves
([Dev Services](docs/dev-services.md)). Always call the CLI as `cargo-phurax`, not
`cargo phurax`: [why, and how to pin a version](docs/install.md).

## A tour in one file

```rust
use phurax::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Entity, Serialize, Clone)]
#[entity(table = "users")]
pub struct User {
    pub id: Uuid,
    pub name: String,
    pub email: String,
}

#[derive(Deserialize)]
pub struct NewUser {
    pub name: String,
    pub email: String,
}

#[service]
pub struct UserService {
    #[inject]
    users: Repository<User>,
}

#[controller("/api/users")]
impl UserService {
    /// Loads one user.
    #[get("/{id}")]
    #[authenticated]
    async fn find(&self, id: Uuid) -> Result<User> {
        self.users.get(&id).await              // 404 if missing
    }

    /// Creates a user.
    #[post("/")]
    #[roles_allowed("admin")]
    #[audited]
    async fn create(&self, Json(new): Json<NewUser>) -> Result<Created<User>> {
        let user = User { id: Uuid::new_v4(), name: new.name, email: new.email };
        Ok(Created(self.users.persist(&user).await?))   // 409 on duplicates
    }
}

#[application]
async fn main() {
    Phurax::run().await;
}
```

That is the whole application: routing, JSON, DI, database access, authentication, role checks,
audit trail, problem-details errors, health checks, metrics and an OpenAPI document.

## Documentation

| Area | Pages |
|---|---|
| **Start** | [Installing the CLI](docs/install.md) · [Configuration](docs/configuration.md) · [Secrets](docs/secrets.md) · [Feature flags](docs/feature-flags.md) · [Dev Services](docs/dev-services.md) · [Testing](docs/testing.md) · [Extensions](docs/extensions.md) |
| **Security** | [Security model](docs/security.md) · [Authentication](docs/authentication.md) · [Permissions](docs/permissions.md) · [Multi-tenancy](docs/multi-tenancy.md) · [API keys](docs/api-keys.md) · [Sessions and passkeys](docs/sessions.md) · [Signed URLs](docs/signed-urls.md) · [TLS and mTLS](docs/tls.md) · [HTTP hardening](docs/http-hardening.md) · [Field encryption](docs/field-encryption.md) |
| **Evidence and reviews** | [Audit and supply chain](docs/audit.md) · [Audit trail](docs/audit-trail.md) · [Security events](docs/security-events.md) · [Data classification](docs/data-classification.md) · [Threat model](docs/threat-model.md) · [API changes](docs/api-diff.md) |
| **APIs** | [gRPC](docs/grpc.md) · [GraphQL](docs/graphql.md) · [WebSockets and SSE](docs/websockets.md) · [HTTP/3 and WebTransport](docs/http3.md) · [REST client](docs/rest-client.md) · [File uploads](docs/uploads.md) |
| **Endpoint behaviour** | [Validation](docs/validation.md) · [Pagination](docs/pagination.md) · [Middleware](docs/middleware.md) · [Idempotent requests](docs/idempotency.md) · [Conditional requests](docs/conditional-requests.md) · [Load shedding](docs/load-shedding.md) · [Retiring endpoints](docs/api-deprecation.md) |
| **AI in your application** | [MCP](docs/mcp.md) · [LLM gateway](docs/llm.md) · [AI governance](docs/ai-governance.md) · [Agents](docs/llm-agents.md) · [Knowledge (RAG)](docs/knowledge.md) · [Evaluation](docs/evaluation.md) |
| **Data and messaging** | [Databases](docs/databases.md) · [Messaging](docs/messaging.md) · [Transactional outbox](docs/outbox.md) · [Background tasks](docs/tasks.md) · [Scheduled jobs](docs/scheduled-jobs.md) · [Webhooks](docs/webhooks.md) · [Mail](docs/mail.md) · [Caching](docs/caching.md) · [Fault tolerance](docs/fault-tolerance.md) |
| **Operations** | [OpenTelemetry](docs/opentelemetry.md) · [Container images](docs/containers.md) · [Kubernetes](docs/kubernetes.md) · [Enterprise environments](docs/enterprise.md) |
| **For coding agents** | [Skill and verify](docs/agents.md) · [Crates](docs/crates.md) |

The project's own rules: [security policy](SECURITY.md), [enterprise use](ENTERPRISE.md),
[contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md). For coding agents:
[AGENTS.md](AGENTS.md) and [llms.txt](llms.txt).

## Roadmap

Next:

- **Security**
  - Post-quantum passkeys, once browsers and authenticators offer them

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in Phurax by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.

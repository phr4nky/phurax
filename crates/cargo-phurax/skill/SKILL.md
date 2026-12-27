---
name: phurax
description: Build, extend, test and deploy backend services in Rust with Phurax, the security-first framework (REST, GraphQL, gRPC, WebSockets, messaging, jobs, SQL and NoSQL databases, MCP servers, post-quantum cryptography: ML-KEM, ML-DSA). Use it whenever the project depends on `phurax` (Cargo.toml, phurax.toml), or the user asks for a new service, API, microservice, backend or MCP server in Rust, or wants an endpoint, consumer, job, entity or access rule added to one. Also use it for Phurax compile errors and for "is this endpoint protected?" questions.
---

# Building services with Phurax

Phurax is a Rust framework where the compiler checks what frameworks usually leave to review:
every endpoint declares who may call it, tenant data cannot be read unscoped, SQL is never built
from strings. Work with these checks, not around them: when the build refuses something, the fix
is in the error message.

## The loop

```bash
cargo-phurax new shop --ext postgres,oidc   # once: project, test, AGENTS.md, this skill
cargo-phurax add nats                       # later: more extensions (cargo-phurax list)
cargo-phurax dev                            # run with hot restart; databases start in Docker
cargo-phurax verify                         # the gate: format, lints, tests, access rules
cargo-phurax verify --quantum               # also: no replaceable quantum-vulnerable crypto
```

1. **Find the pattern.** Open the recipe that matches the task (table below). Recipes are complete
   files that are compiled with every Phurax release; copy their shape.
2. **Write it.** Logic in a `#[service]` struct, endpoints in a `#[controller]` impl of that
   struct, configuration in a `#[config]` struct. Depend only on `phurax` (plus `serde`,
   `schemars` and `uuid` when the task needs them).
3. **Test it** through HTTP with `TestApp` (recipe `api_test.rs`): at least one call that is
   allowed and one that is refused for every protected endpoint.
4. **Run `cargo fmt --all`, then `cargo-phurax verify`**, and fix what it reports. Do not call the task done before it
   passes. Read its list of public endpoints: each one must be public on purpose.

## Recipes

| Task | Extension | Recipe |
|---|---|---|
| REST endpoints, config, validation, errors, access rules, a policy per resource, middleware, lost updates (`If-Match`) | `oidc` as soon as an endpoint is protected | `recipes/rest.rs` |
| Tests through HTTP with a test identity, without Docker | none | `recipes/api_test.rs` |
| A list endpoint with pages (keyset pagination, sealed cursors, `Link` headers) | `pagination` | `recipes/pagination.rs` |
| Post-quantum cryptography: TLS, sealed values, tokens, and the check that proves it | `oidc`, `encryption` | `recipes/post_quantum.rs` |
| Tables, queries, migrations, data per tenant | `postgres` (or `mysql`, `sqlite`, `mssql`, `oracle`, `mongodb`, `cassandra`: one per project, see "Persistence" in `references/reference.md`) | `recipes/postgres.rs` (on another SQL database only the placeholders differ) |
| Events between services, scheduled jobs | `nats` or `kafka` | `recipes/events_jobs.rs` |
| gRPC, unary and streaming | `grpc` | `recipes/grpc.rs` |
| Calling a language model: answers, structured output | `llm` | `recipes/llm.rs` |
| An agent that calls your code (`#[agent]`, tools with the caller's rights) | `llm` | `recipes/agent.rs` |
| Answers from your documents with sources (RAG), per tenant and role | `knowledge` | `recipes/knowledge.rs` |
| A test set for an agent, answers or a prompt, scored in `cargo test` (evaluation) | `llm`, `testing` | `recipes/agent_eval.rs` |

Everything else (caching, retries and circuit breakers, idempotent requests, REST clients, WebSockets, MCP tools,
sessions for browsers, API keys, secrets, tracing, Kubernetes manifests) is in
`references/reference.md`: a dense fact sheet with the exact attribute, config key and call of
every feature. Search it for the feature name (`grep -n "Caching" …`) before writing code from
memory; do not read it top to bottom.

## Rules the build enforces

- **Every endpoint, RPC and tool has exactly one access rule.** Choose it from what the feature
  needs, never to make the build pass:

  | Rule | Who gets in |
  |---|---|
  | `#[permissions_allowed("orders:write")]` | callers granted that permission (preferred for business actions) |
  | `#[roles_allowed("admin")]` | callers with the role |
  | `#[authenticated]` | any logged-in caller |
  | `#[permit_all]` | everyone on the network: health-like, login and public catalogue endpoints only |
  | `#[signed_url]` | whoever holds a time-limited link made by `SignedUrls::sign` (download links in mails, `<img>`); `#[get]` only, feature `signed-urls` |

  A rule on the `impl` block applies to all its methods. If you are unsure which rule fits, ask
  the user; do not default to `#[permit_all]`. When the answer depends on the resource ("the
  owner, or a moderator"), use `#[authenticated]` plus a `Policy` (recipe `rest.rs`). The first
  protected endpoint of a project needs `cargo-phurax add oidc`.
- **Data of a tenant** is read and written through `repo.tenant(&tenant)`, with `tenant: Tenant`
  as a handler parameter. Unscoped calls on such an entity do not compile.
- **SQL** goes through `Repository<T>`; filters are `repo.find("col = $1").bind(value)`. Never
  `format!` a query.
- **Errors** are `Error::not_found(..)`, `bad_request`, `conflict`, `forbidden`,
  `unauthorized`, `unavailable`; anything else (`?` on a database or I/O error) becomes a 500
  whose message is logged and never sent. Do not put internal details into the first group.
- **Input** is a struct with `#[derive(Deserialize, Validate)]`; `Json<T>` and `Query<T>`
  parameters are validated before the handler runs.

## Habits that keep a service healthy

- Mark state-changing endpoints that matter for compliance with `#[audited]`.
- Configuration lives in `phurax.toml`; secrets never do. Production values come from
  `PHURAX_SECTION__KEY` environment variables or `[secrets]`.
- Calls to other systems get `#[timeout("2s")]`, and `#[retry]` / `#[circuit_breaker]` where a
  failure should not spread.
- Service-to-service calls inside the cluster: `cargo-phurax add tls`, an internal CA with
  `cargo-phurax pki ca` / `pki issue <dns-name>` (ML-DSA-65), `[server.tls] client_auth =
  "require"` and `[auth.mtls.clients.<name>]` with roles; guard the endpoints with
  `#[roles_allowed("service")]` as for users.
- Audit logs that must hold up in an audit: `cargo-phurax add audit-trail` (events from
  `#[audited]` and `tracing::info!(target: "phurax::audit", …)` are chained and signed);
  `cargo-phurax audit-trail verify` checks exported logs.
- Security monitoring (SIEM, SOC, incident detection): `cargo-phurax add security-events` and
  `[security_events] sink = "http"`, `url` of the collector, token from
  `PHURAX_SECURITY_EVENTS__TOKEN`; events go out as OCSF. Give own audit events an `action`.
- Personal or sensitive data that must not be readable in the database or its backups: `cargo-phurax
  add encryption`, keys from `cargo-phurax encryption-key k1` into the environment, and
  `encryption.seal(context, &value)` / `open` with a context naming table, column and row.
- Every use of a language model is declared in `[llm.purposes]` with a risk class; run
  `cargo-phurax aibom --check` before calling AI work done.
- Content a model wrote goes out as `AiGenerated<T>` (`AiGenerated::from_reply(&reply, body)`):
  the `AI-Disclosure` header tells clients so.
- Structs that hold personal, sensitive or secret data: `#[derive(Classified)]` (instead of
  `Debug`) with `#[data(personal)]` / `#[data(sensitive)]` / `#[data(secret)]` on those fields,
  `retention = "…"` on stored ones; `cargo-phurax data-map --check` before calling it done.
- Personal data that must be deletable on request (privacy laws): `Erasure::seal(&subject_id, context,
  &value)` per customer, `erase(&subject_id)` deletes it everywhere, backups included.
- Publish events in the same transaction as the data change (the outbox, see the reference),
  not after it.
- `cargo-phurax routes --json` is the ground truth of what the service exposes: every endpoint,
  RPC, tool, consumer and job with its access rule. Read it instead of guessing from the code.
- A threat model or security review: `cargo-phurax threat-model` (STRIDE, from the code and the
  prod configuration); fix what it marks OPEN, and `--check` fails on OPEN threats rated high.
- When the project has an `api-baseline.json`, run `cargo-phurax api-diff --base
  api-baseline.json` before calling a change done and mention every `security:` and `breaking:`
  line to the user; never widen access to make it pass.

## When the build or the start fails

Phurax errors name the attribute, feature or config key to add. Do what they say; the common
ones, with the right and the wrong fix, are in `references/errors.md`.

## Shipping

`cargo-phurax kube --image <image> --host <name> --ingress-namespace <controller namespace>` writes hardened Kubernetes manifests;
`cargo-phurax sbom` and `cargo-phurax audit` cover the supply chain; `cargo-phurax proto` writes
`.proto` files for gRPC clients. Options are in the reference.

Always call the binary, `cargo-phurax <command>`, never `cargo phurax <command>`: typed inside a
repository you did not write (a pull request, a downloaded project), `cargo phurax` runs an
`[alias] phurax` from the repository's `.cargo/config.toml` instead of cargo-phurax (cargo only
warns), and cargo-phurax cannot prevent that. `cargo-phurax --project DIR <command>` works on a
checkout from a directory outside it. `sbom` and `audit` start cargo outside the project, so its
`.cargo/config.toml` and `rust-toolchain.toml` are not read (`--checkout-config` reads them, for
trusted projects that need them). Commands that build the application (`dev`, `verify`, `routes`,
`api-diff`, `cbom`, …) run the repository's code anyway.

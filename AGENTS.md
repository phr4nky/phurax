# AGENTS.md

Guidance for AI coding agents (and humans) working on the Phurax framework itself.
For applications built *with* Phurax, `cargo-phurax new` generates a separate AGENTS.md.

## Project in one paragraph

Phurax is a cloud-native, security-first enterprise framework for Rust inspired by Quarkus.
Applications depend on the facade crate `phurax`; its Cargo features enable extensions.
Procedural macros (`phurax-macros`) generate code that refers to `::phurax::…` paths only.
The framework is **deny-by-default**: every endpoint must declare an access rule, enforced at
compile time.

## Commands

| Task                    | Command                                                              |
|-------------------------|----------------------------------------------------------------------|
| Build everything        | `cargo build --workspace --all-features`                             |
| All tests              | `cargo test --workspace --all-features`                              |
| Macro diagnostics      | `cargo test -p phurax --test ui` (default features only)             |
| Persistence diagnostics| `cargo test -p phurax --features postgres --test ui_postgres`        |
| One database backend   | `cargo test -p phurax --no-default-features --features mysql,devservices,testing --test db` (any of `postgres`, `mysql`, `sqlite`, `mssql`, `oracle`, `mongodb`, `cassandra`) |
| Lints (must be clean)   | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| Format                  | `cargo fmt --all`                                                    |
| Update UI test output   | `TRYBUILD=overwrite cargo test -p phurax --test ui`                  |
| Dependency policy       | `cargo deny check`                                                   |
| Run an example          | `cd examples/hello && cargo run` (or `cargo-phurax dev`)             |

Tests in `examples/users` start Postgres and Redis containers; they skip themselves without Docker.
`--all-features` builds the facade against PostgreSQL only (the first database feature wins, see
`crates/phurax/build.rs`): check a change to persistence with the conformance test (`tests/db.rs`)
on every backend it touches.

## Layout

- `crates/phurax-core` – `Config`, `Container`/`Component` (DI), `Error`, `Access`/`Principal`, `Extension`, `Secrets` (files; Vault source in `phurax/src/secrets.rs`), `NetworkConfig` (`net.rs`: internal CAs and egress proxy for every outgoing HTTP client)
- `crates/phurax-macros` – `#[service]`, `#[config]`, `#[controller]` + verbs/access attributes, `#[consumer]`/`#[incoming]`, `#[derive(Entity)]`, `#[application]`
- `crates/phurax-http` – the HTTP layer on hyper, in the shape of axum, which it replaces: `Router` (`router.rs`; path tree and path parameters in `path.rs`), extractors, responses, SSE, WebSockets, middleware as a flat list per route. Public as `phurax::http`; generated code uses it as `::phurax::__private::http`. No dependency on axum or tower
- `crates/phurax-web` – CORS (`cors.rs`), controller registry (`inventory`), `RouteInfo`, responses (`AiGenerated` and the `AI-Disclosure` header in `disclosure.rs`), server, Security Dev UI, TLS server (`tls.rs`; client certificates → principals in `phurax/src/mtls.rs`), gRPC runtime (`grpc.rs`; `#[grpc]`/`#[grpc_message]` in `phurax-macros/src/grpc.rs`), HTTP hardening (`hardening.rs`) with load shedding (`shedding.rs`: `[http.load_shedding]`, adaptive limit), conditional requests (`conditional.rs`: `ETag`, `IfMatch`, `Tagged`, the `[http.etags]` layer used by `hardening.rs`)
- `crates/phurax` – facade, lifecycle (`Phurax`, `PhuraxBuilder`, `App`), `testing`
- Databases: `phurax-core/src/db.rs` is the contract every backend implements (names `phurax::db` exports, stores for outbox, handled messages, cluster locks, API keys, subject keys for `Erasure`); `phurax-sqlx` (PostgreSQL, MySQL, SQLite over one generic core and a `Dialect` per database), `phurax-mssql`, `phurax-oracle`, `phurax-mongodb`, `phurax-cassandra`. The facade picks `phurax::db` in `build.rs` (`cfg(phurax_db = "…")`, `phurax_db_tx` when the backend has transactions); `#[derive(Entity)]` emits only `::phurax::db::…` paths
- `crates/phurax-{security,redis,openapi,observability,devservices,messaging}` – extensions (`messaging`: NATS/Kafka consumers, `#[consumer]` in `phurax-macros/src/consumer.rs`)
- `crates/cargo-phurax` – CLI (`new`, `add`, `list`, `dev`, `verify`, `skill`, `routes`, `proto`, `sbom`, `cbom`, `audit`, `kube`, `pki` in `pki.rs`, `aibom`, `third-parties`, `data-map` in `data_map.rs`; the register itself in `phurax/src/third_parties.rs`; `threat-model` in `threat_model.rs`, a table of STRIDE rules over the app's self-report, whose `hardening` section is built in `phurax/src/introspect.rs`; `api-diff` in `api_diff.rs`, fed by the self-report in `phurax/src/app.rs`); templates in `templates/`; the skill for coding agents in `skill/` (recipes compiled by `crates/phurax/tests/skill_recipes*.rs`; `references/reference.md` is a copy of `llms.txt`, kept equal by a test)
- `docs/` – the documentation, one page per topic, linked from the README; the website is generated from it
- `examples/` – `hello` (minimal), `users` (Postgres, Redis, OIDC, OpenAPI)
- `crates/phurax-ai` – MCP server (`mcp.rs`), prompt-injection guards (`guard.rs`); `#[tools]`/`#[tool]` in `phurax-macros/src/tools.rs`
- `crates/phurax-llm` – LLM gateway `Llm`: providers (`provider.rs`: Anthropic Messages API, OpenAI-compatible, mock), PII placeholders (`pii.rs`), tenant token budgets (`budget.rs`), governance (`governance.rs`, AI-BOM and governance findings in `aibom.rs`), agents and their tool loop (`agent.rs`; `#[agent]` in `phurax-macros/src/agent.rs`), embeddings (`Llm::embed`), test sets and the judge (`eval.rs`)
- `crates/phurax/src/idempotency_key.rs` – `#[idempotent]` endpoints (`Idempotency-Key` header, memory/Redis store); not to be confused with `idempotency.rs` (idempotent message consumers)
- `crates/phurax/src/signed_urls.rs` – `SignedUrls` (feature `signed-urls`): signing, verification, keys; `Access::SignedUrl` and `SignedUrlGrant` in `phurax-core/src/security.rs`, verified by the access guard `__guard` in `phurax-web/src/lib.rs`
- Data classification: registry and `DataField` in `phurax-core/src/data.rs`, `#[derive(Classified)]` in `phurax-macros/src/classified.rs` (`#[derive(Entity)]` registers its table there too), the `data` self-report in `phurax/src/data.rs`, `x-data-classification` in `phurax-openapi`
- `crates/phurax-observability` – one layer per request for id, span and metrics (`Observe` in `lib.rs`), span fields as JSON (`span_fields.rs`; must log the same as `tracing-subscriber`'s formatter, a test compares them)
- `crates/phurax/src/security_events.rs` – `phurax::audit` events as OCSF for SIEMs (feature `security-events`); the request scope that adds `client_ip` is in `phurax-core/src/audit.rs`, unreported 401/403/429 are logged by the outermost layer in `phurax-web/src/hardening.rs`
- `crates/phurax/src/deprecation.rs` – `#[api_deprecated]` at runtime (headers, `410` with `[http.deprecation] enforce_sunset`, metric, caller log); attribute checks in `phurax-macros/src/deprecation.rs`, dates and header values in `phurax-web/src/deprecation.rs`
- `crates/phurax/src/pagination.rs` – keyset pagination (feature `pagination`): `PageRequest<K>` extractor, `Page<T>` responder with `Link` headers, sealed cursors; `#[controller]` marks `RouteInfo::paginated` (OpenAPI `cursor`/`limit`, `__page_schema_of!`)
- `crates/phurax-trail` – audit trail format (records, chain, ML-DSA-65 checkpoints, verifier), shared by `phurax/src/audit_trail.rs` (writer, fed by a tracing layer in `phurax-observability`) and `cargo-phurax audit-trail`
- `crates/phurax-knowledge` – `Knowledge`: chunking (`chunk.rs`), `KnowledgeStore` with readers and the memory store (`store.rs`), pgvector store (`postgres.rs`)

## Rules

1. **Security first.** Never weaken a default to make something work: no bypass of access rules,
   no leaking of internal error messages, no symmetric JWT algorithms, no SQL built from runtime
   strings. If a change touches authentication, authorization, token handling or SQL, add a test
   that proves the attack fails.
2. **Generated code uses absolute paths** (`::phurax::…`, `::core::…`, `::std::…`) so it works in
   any user crate. Generated code must not require the user to depend on crates other than `phurax`
   (exceptions: `serde` for their own derives, `schemars` for OpenAPI schemas).
3. **Errors must say how to fix them.** Compile errors (`syn::Error`) and startup errors
   (`Error::Config`) name the attribute, key or environment variable to add.
4. **Low learning curve.** Prefer one obvious idiom over options. New public API needs a doc
   comment and, when user-facing, an entry in the matching page of `docs/`. The README stays
   short: it links every page of `docs/`.
5. **Keep the build clean**: `cargo fmt`, clippy with `-D warnings`, all tests green. `unsafe` is
   denied workspace-wide.
6. Use `phurax.toml`, `PHURAX_*` and the `phurax` name consistently.
7. Changes to macro diagnostics need updated `.stderr` files in `crates/phurax/tests/ui`.
8. Record user-visible changes in `CHANGELOG.md` under *Unreleased*. (`CHANGELOG-DEVELOPMENT.md` is the
   closed log from before 0.1.0.)
9. Keep agents current: a new user-facing feature gets an `llms.txt` entry (copy the file to
   `crates/cargo-phurax/skill/references/reference.md`), and a recipe in the skill when it is a
   common task. New diagnostics get a row in `skill/references/errors.md`.

## Branches

`feature/*` (or `fix/*`) → PR into `develop` → `release/x.y.z` → PR into `main` → tag `vx.y.z`
(automatic) → back-merge into `develop`. Never commit to `main` or `develop` directly; never merge
pull requests on your own. Details in CONTRIBUTING.md.

## Commits

Conventional style (`feat(macros): …`, `fix(security): …`, `docs: …`). Small, focused commits.

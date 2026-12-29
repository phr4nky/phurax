# AGENTS.md

This is a [Phurax](https://github.com/phr4nky/phurax) application. Notes for AI coding agents.

**Read the Phurax skill first:** `.agents/skills/phurax/SKILL.md` (the same files are in
`.claude/skills/phurax`). It has the workflow, recipes that are compiled and tested with the
framework (`recipes/`: REST, pagination, post-quantum cryptography, databases, gRPC, …), every
feature with its exact attribute and config key (`references/reference.md`) and the fixes for
build errors (`references/errors.md`). `cargo-phurax skill` updates both copies.

## Commands
Call the CLI as `cargo-phurax <command>`, never `cargo phurax <command>`: in a checkout someone
else changed, `cargo phurax` runs an `[alias] phurax` from `.cargo/config.toml` instead.

- `cargo-phurax verify` – format, lints, tests and the access rule of every endpoint. **Run it
  before calling work done**, and read its list of public endpoints.
- `cargo-phurax dev` – run with hot restart (profile `dev`, Dev Services in Docker)
- `cargo test` – tests (profile `test`)
- `cargo-phurax routes --json` – every endpoint, RPC, tool, consumer and job with its access rule
- `cargo-phurax list` / `cargo-phurax add <extension>` – show and enable extensions (one database:
  postgres, mysql, sqlite, mssql, oracle, mongodb or cassandra; redis, oidc, openapi, nats, kafka,
  grpc, websockets, rest-client, ai, vault)

## Conventions
- Business logic lives in `#[service]` structs; dependencies come in through `#[inject]` fields.
- Endpoints are methods in a `#[controller("/base")] impl` block.
- **Every endpoint needs an access rule**: `#[permissions_allowed("resource:action")]`,
  `#[roles_allowed("role")]`, `#[authenticated]` or `#[permit_all]`. The build fails without
  one; never add `#[permit_all]` just to make it compile – choose the rule the feature actually
  needs, and ask when it is unclear.
- Mark state-changing endpoints that matter for compliance with `#[audited]`.
- Return `phurax::Result<T>`; use `Error::not_found(..)`, `Error::bad_request(..)` etc.
  Internal errors are logged and hidden from clients automatically.
- Input structs derive `Validate`; `Json<T>` and `Query<T>` are checked before the handler runs.
- Configuration goes into `phurax.toml` and is read through `#[config("section")]` structs.
- Multi-tenant data: put `#[tenant]` on the tenant column and access it through
  `repo.tenant(&tenant)` with `tenant: Tenant` as handler parameter.
- SQL: use `Repository<T>`; custom filters with `repo.find("col = $1").bind(v)`; never
  build SQL with `format!`.
- Every protected endpoint gets a test with a call that is allowed and one that is refused.
- Do not commit secrets; production values come from `PHURAX_*` environment variables.

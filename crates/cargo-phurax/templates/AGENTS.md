# AGENTS.md

This is a [Phurax](https://github.com/phr4nky/phurax) application. Notes for AI coding agents:

## Commands
- `cargo phurax dev` – run with hot restart (profile `dev`, Dev Services in Docker)
- `cargo test` – tests (profile `test`)
- `cargo phurax routes --json` – every endpoint with its access rule
- `cargo phurax add <extension>` – enable postgres, redis, oidc, openapi, nats, kafka
- `cargo clippy --all-targets -- -D warnings` – must stay clean

## Conventions
- Business logic lives in `#[service]` structs; dependencies come in through `#[inject]` fields.
- Endpoints are methods in a `#[controller("/base")] impl` block.
- **Every endpoint needs an access rule**: `#[permit_all]`, `#[authenticated]` or
  `#[roles_allowed("role")]`. The build fails without one; never add `#[permit_all]`
  just to make it compile – choose the rule the feature actually needs.
- Mark state-changing endpoints that matter for compliance with `#[audited]`.
- Return `phurax::Result<T>`; use `Error::not_found(..)`, `Error::bad_request(..)` etc.
  Internal errors are logged and hidden from clients automatically.
- Configuration goes into `phurax.toml` and is read through `#[config("section")]` structs.
- Multi-tenant data: put `#[tenant]` on the tenant column and access it through
  `repo.tenant(&tenant)` with `tenant: Tenant` as handler parameter.
- SQL: use `Repository<T>`; custom filters with `repo.find("col = $1").bind(v)`; never
  build SQL with `format!`.
- Do not commit secrets; production values come from `PHURAX_*` environment variables.

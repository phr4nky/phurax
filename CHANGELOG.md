# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Multi-tenancy: `#[tenant]` column in `#[derive(Entity)]`, `Tenant` extractor from the verified
  token, `Repository::tenant(&tenant)` with tenant-filtered queries; unscoped access to
  tenant-scoped entities is a compile error. `TestIdentity` accepts `user@tenant; roles`.
- Core: typed configuration (`phurax.toml`, profiles, `PHURAX_*` overrides), dependency injection
  with startup cycle detection, problem-details errors, extension API.
- Macros: `#[application]`, `#[service]`, `#[config]`, `#[controller]` with `#[get]`/`#[post]`/
  `#[put]`/`#[patch]`/`#[delete]`, `#[permit_all]`/`#[authenticated]`/`#[roles_allowed]`
  (deny-by-default, enforced at compile time), `#[audited]`, `#[derive(Entity)]`, `#[phurax::test]`.
- Extensions: observability (logs, health, Prometheus metrics), PostgreSQL (`Repository<T>`,
  migrations), Redis, OIDC/JWT, OpenAPI 3.1 + Swagger UI, Dev Services (Postgres, Redis, Keycloak).
- Security Dev UI at `/q/dev/security`, audit events on `phurax::audit`.
- CLI `cargo phurax`: `new`, `add`, `list`, `dev`, `routes`, `sbom`, `audit`.
- Examples `hello` and `users`.

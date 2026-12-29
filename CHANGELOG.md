# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-29

The first release. APIs may still change: before 1.0, a new minor version (0.2.0) can contain
breaking changes, and each is listed here.

### Added

- **Applications:** `#[controller]`, `#[service]` and `#[config]` with dependency injection,
  layered configuration with profiles, middleware, validation, health checks, and an own HTTP layer
  on hyper (`phurax::http`).
- **Access rules:** every endpoint declares who may call it, or the application does not build.
  Roles, permissions, policies, rate limits and multi-tenancy.
- **Authentication:** OpenID Connect and JWT, DPoP, browser sessions, passkeys, API keys, client
  certificates (mTLS), signed URLs.
- **Post-quantum cryptography:** hybrid key exchange (X25519MLKEM768) for TLS and HTTP/3, ML-DSA
  certificates from an internal CA, tokens and DPoP proofs signed with ML-DSA, field encryption with
  ML-KEM-768, and `cargo-phurax verify --quantum` as a gate.
- **APIs:** REST with OpenAPI 3.1, gRPC, GraphQL, WebSockets, server-sent events, HTTP/3 and
  WebTransport, file uploads, webhooks, a REST client with SSRF protection.
- **Endpoint behaviour:** idempotency keys, conditional requests, keyset pagination, load shedding,
  deprecation of endpoints.
- **Data:** PostgreSQL, MySQL/MariaDB, SQLite, SQL Server, Oracle, MongoDB and Cassandra/ScyllaDB
  with `#[derive(Entity)]` and `Repository<T>`; Redis, caching, field encryption and erasure.
- **Messaging and jobs:** NATS and Kafka, a transactional outbox, background tasks, scheduled jobs,
  mail.
- **AI:** an MCP server under the same access rules, an LLM gateway with budgets and redaction of
  personal data, agents with human approval, A2A and AG-UI, knowledge (RAG), evaluation, governance.
- **Evidence:** a signed audit trail, security events for SIEMs (OCSF), OpenTelemetry; SBOM, CBOM,
  AI-BOM, threat model, data map, API diff and the register of third parties from the CLI.
- **Development:** `cargo-phurax` with hot restart, Dev Services in Docker, the Dev UI, hardened
  Kubernetes manifests, and a skill with tested recipes for Claude Code and Codex.

Needs Rust 1.95 or newer. The
[documentation](https://github.com/phr4nky/phurax/blob/v0.1.0/README.md#documentation) has a page
per topic; the
[development log](https://github.com/phr4nky/phurax/blob/v0.1.0/CHANGELOG-DEVELOPMENT.md) has every
change before this release.

[Unreleased]: https://github.com/phr4nky/phurax/compare/v0.1.0...HEAD

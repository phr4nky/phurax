# Audit and supply chain

- `#[audited]` writes one structured event per request (who, what, outcome) to the tracing target
  `phurax::audit`.
- `cargo-phurax add audit-trail` chains those events and signs checkpoints with ML-DSA-65;
  `cargo-phurax audit-trail verify` proves that no record of an exported log was altered,
  removed, inserted or reordered up to its last signed record, and that every chain begins with
  its start record (`--expect-from` for rotated logs); a log cut after that or a chain
  left out is only found with `--complete`, `--expect-until` or `--expect-seq` (see
  [Audit trail](audit-trail.md)).
- `cargo-phurax add security-events` streams them, with refused logins and requests and rate
  limits, to a SIEM as OCSF events (see [Security events](security-events.md)).
- `/q/dev/security` (dev profile) and `cargo-phurax routes [--json]` show every endpoint with its rule,
  every MCP tool with its rule and every message consumer.
- The Dev UI at `/q/dev` (dev profile; answers only a loopback client with a localhost `Host`,
  whatever `server.host` binds; `[devui] allow_remote = true` opens it, e.g. for a dev container)
  shows the effective configuration with secrets and key rings masked (key rings with a fingerprint), the components in the container, running Dev Services and live health checks,
  plus messaging, jobs, caches, the outbox (messages not sent yet and given-up ones with their last
  error; sizes, never payloads) and the effective OpenTelemetry export (endpoint with the password
  masked, sampling, metric names, the current page's `traceparent`). Secrets are also masked
  when they sit in URL query strings (also after an `@` in the query), in a URL whose user part is
  only a token (`https://TOKEN@host`), in list items or in values that look like key material (PEM
  blocks, `Bearer`/`Basic` values). The Dev UI is never readable through CORS, and it refuses
  requests that a proxy forwarded (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Via`, …), browser
  requests from other origins, HTTP/1.0 requests (nginx's default towards upstreams) and every
  request from a peer in `http.rate_limit.trusted_proxies`. A proxy on this machine that uses
  HTTP/1.1, adds none of these headers, rewrites `Host` to localhost and is not listed in
  `trusted_proxies` cannot be told apart from a local client: list it there, or do not put a dev
  server behind it.
- `cargo-phurax sbom` writes a CycloneDX SBOM (`--package <name> [--target <triple>]` limits it to
  one binary and what it is built from; crates from crates.io get `pkg:cargo/<name>@<version>`,
  from another registry or git a `repository_url` or `vcs_url` qualifier, and local crates
  (members, path dependencies) no package URL but the property `phurax:source = path`);
  `cargo-phurax audit` runs the installed `cargo-deny` and
  `cargo-audit` directly, so an `[alias]` in the checkout's `.cargo/config.toml` cannot redirect
  them. The CLI writes no output through a symbolic link and replaces files atomically.
- **Call the binary, `cargo-phurax <command>`.** This README, the agent skill, the files
  `cargo-phurax new` writes and the CLI's own messages all do. Typed inside a checkout, `cargo
  phurax …` runs an `[alias] phurax` from the checkout's `.cargo/config.toml` (or one in a parent
  directory) instead of the installed cargo-phurax, and cargo only warns about it, so in a pull
  request or a downloaded project that would run the project's command. A `rust-toolchain.toml`
  with a `path =` toolchain does the same: rustup runs the checkout's own `cargo` before
  cargo-phurax ever starts, so cargo-phurax cannot even warn about it. `cargo-phurax …` cannot
  be redirected by a checkout. cargo-phurax warns when it finds such an alias (also in a file
  the configuration pulls in with `include`), and refuses to run when cargo started it while one
  is visible.
- **Commands that build the application run the repository's code**: `dev`, `verify`, `routes`,
  `proto`, `api-diff`, `cbom`, `aibom`, `third-parties`, `threat-model` and `data-map` build the
  project and run it (build scripts, proc macros, the application itself), whatever directory
  they start in; their `--help` says so. Do not run them on a checkout you do not trust; there
  use `sbom` and `audit`, which run none of the project's code.
- `--project DIR` works on the project in DIR from the directory you are in, e.g.
  `cargo-phurax --project ../shop sbom`: cargo looks for aliases and its configuration where it is
  started, not in DIR.
- `sbom` and `audit` start cargo (and cargo-deny with the metadata cargo-phurax made) outside the
  project with `--manifest-path`, so the project's `.cargo/config.toml` and `rust-toolchain.toml`
  are not read: a checkout cannot make them run its programs (`[build] rustc`, a credential
  provider, a toolchain of its own). A project that needs its own configuration to resolve its
  dependencies (a registry, source replacement or `[patch]` defined there) gets an error that
  names the file; pass `--checkout-config` for repositories you trust.
- `audit` does not let cargo-deny or cargo-audit read their configuration from the project
  either: it chooses where the advisory database is cloned to and where git runs (cargo-deny
  expands environment variables in `[advisories] db-path`), which a checkout could point at a git
  directory of its own or anywhere outside it. cargo-deny always gets a configuration
  cargo-phurax writes to the temporary directory: the project's `deny.toml` (or `.deny.toml`,
  `.cargo/deny.toml`, `.config/deny.toml`, where cargo-deny looks) with its policy (`[bans]`,
  `[licenses]`, `[sources]`, `[graph]`, `[output]`, and in `[advisories]` the ignored advisories,
  `yanked`, `unmaintained`, `unsound` and the other lint settings), but without `db-path`,
  `db-urls` and `git-fetch-with-cli`, so cargo-deny uses the RustSec database in
  `$CARGO_HOME/advisory-dbs`, and without `[[licenses.clarify]]` entries whose `license-files`
  and `[[bans.build.bypass]]` entries whose `allow` paths are not plain relative paths (absolute,
  `..`) or are links out of the checkout in the project's crates, which cargo-deny would open
  outside the crate; it names the keys and entries it left out, and refuses a `[graph] targets`
  entry that is no target triple (empty, starting with `-`, a path, or a `.json` file:
  cargo-deny passes it on to `cargo fetch --target`). With `[bans.build]` in the policy it refuses
  a checkout where a build-script or proc-macro crate's directory holds a FIFO, socket or device,
  or a link that leads out of the checkout or to something that is not a regular file: cargo-deny
  would open them while scanning for build-time executables.
  cargo-audit starts outside the
  project with the project's `Cargo.lock` (which must exist), `--db $CARGO_HOME/advisory-db` and
  the RustSec URL, and gets only `[advisories] ignore` of the project's `.cargo/audit.toml` (as
  `--ignore`). With `--checkout-config` both read the project's own configuration, as before.
- `sbom`, `audit`, `kube`, `add` and `pki` read the checkout's files (`Cargo.toml`,
  `phurax.toml`, `deny.toml`, `deny.exceptions.toml`, `.cargo/audit.toml`, `.dockerignore`) only
  as regular files: a symbolic link there is refused (or, for an ignore file, protects nothing),
  so a checkout cannot make them read a file outside of it and quote it in an error. Before cargo
  runs, `sbom` and `audit` check every file cargo will read the same way, also with
  `--checkout-config`: the manifests of the workspace root (also one above the directory you start
  in), of its members (globs included) and of every path dependency, and `Cargo.lock`; each must
  be a regular file inside the checkout (the git work tree, else the workspace root), reached
  without a link. `audit` also checks the files of the project's crates that cargo-deny opens
  and hashes: each `license-file`, build script, and `LICENSE*`/`COPYING*` entry must lead (links
  followed) to a regular file inside the checkout; for a git dependency, inside its git checkout
  (a `deny.toml` clarify or bypass entry for it that leads out is dropped). Registry crates are
  not checked. When cargo fails, only its first `error:` line is shown, never the file lines
  it quotes below; run the command it names for the details. A TOML error
  in `deny.toml` or `.cargo/audit.toml` names the line and column, not the line's content. Names
  from the checkout (keys, file names, `package.name`), errors and the output of cargo-deny and
  cargo-audit (which quote the checkout's files in their diagnostics) are printed with control
  characters as visible escapes (`\u{1b}`), so a checkout cannot send escape sequences to your
  terminal.
- To make a typed `cargo phurax` safe in every checkout, catch it in your shell before cargo sees
  it (sh, bash, zsh; cargo-phurax prints this line when it finds a shadowing alias):

  ```sh
  cargo() { if [ "${1-}" = phurax ]; then shift; command cargo-phurax "$@"; else command cargo "$@"; fi; }
  ```

  An alias of your own does not help: for a checkout alias in list form (`phurax = ["run",
  "--"]`) cargo appends `CARGO_ALIAS_PHURAX` to the checkout's list instead of replacing it, and
  it does not expand aliases given with `--config`. Cargo has announced that an alias shadowing an
  installed subcommand will become a hard error (rust-lang/cargo#10049); until then, nothing in
  cargo-phurax can stop a hand-typed `cargo phurax` inside a hostile checkout.
- `cargo-phurax cbom` writes the crypto inventory (CycloneDX 1.6 CBOM, `cbom.cdx.json`): every
  algorithm and protocol the framework uses in the application (TLS groups and suites, token
  signatures, session encryption, hashes, randomness), what for, and its NIST quantum security
  level; the summary marks what a quantum computer breaks. `phurax::crypto::inventory(config)`
  returns the same list.
- **Quantum readiness.** Every algorithm a quantum computer breaks says what replacing it takes:
  `FIX` (this application can, and how: `[network] post_quantum = "require"`, `whsec_` instead of
  `whsk_` webhook keys), `WAIT` (no post-quantum replacement yet: passkeys) or `EXT` (others decide:
  the identity provider that signs access tokens, the clients that sign DPoP proofs, certificates of the servers it calls,
  Ed25519 webhooks from a sender).
  Its own `[server.tls]` certificates count by their algorithm: ML-DSA from `cargo-phurax pki` is
  quantum-safe, classical ones are `FIX`. A file counts as ML-DSA only when the first certificate's
  key is ML-DSA and every certificate in it is signed with ML-DSA (a classical key signed by an
  ML-DSA CA is `FIX`).
  `cargo-phurax verify --quantum` (or `cargo-phurax cbom --check` alone, for CI) fails on `FIX`
  with the prod configuration. Keeping one for now takes a written reason, recorded in the CBOM:

  ```toml
  [crypto.accept]
  "network.post_quantum" = "the payment provider offers ML-KEM from Q3"
  ```
- `cargo-phurax third-parties` writes the register of third-party providers
  (`third-parties.cdx.json`, CycloneDX 1.6 services) for outsourcing, vendor and supply-chain
  reviews: every service outside the application that the prod configuration (or `--profile`)
  connects to, from REST clients and their token endpoints, LLM providers, the database, Redis,
  the broker, the identity provider, Vault, SMTP, the OTLP and SIEM collectors and webhook targets. MCP and
  A2A clients appear as users of their REST client. Endpoints are reduced to scheme, host and
  port: never credentials, paths or query strings. In `messaging.url`, everything up to the last
  server that carries credentials (`user:password@`) is treated as possibly part of a password and
  only that server is listed; keep broker credentials in `[messaging.nats]` or `[messaging.kafka]`
  to have every server listed. What the configuration cannot know is described per host:

  ```toml
  [third_parties."api.anthropic.com"]
  provider = "Anthropic PBC"
  critical = true                       # the application cannot work without it
  contract = "MSA-2026-17"
  exit_plan = "fallback to the local model, runbook 12"
  location = "US"
  data = ["prompts", "personal data (redacted)"]
  ```

  ```text
    KIND       HOST                             PROVIDER                 CRITICAL SOURCE
    database   db.prod.example.com              Acme Cloud               yes      db.url
    cache      cache.prod.example.com           ?                                 redis.url
    ERROR    cache.prod.example.com: who provides it? add [third_parties."cache.prod.example.com"] …
    ERROR    cache.prod.example.com: redis.url connects without encryption …
  ```

  `--check` fails on a host nobody described, a critical provider without `contract` or
  `exit_plan`, and unencrypted connections to other machines; descriptions of hosts the profile no
  longer uses are noted. URLs set through `PHURAX_*` variables count, so run it with the
  deployment's environment. `phurax::third_parties::inventory(config)` returns the same list.
- `cargo-phurax threat-model` writes a STRIDE threat model derived from the application itself
  (`threat-model.md`, or `--format json`): what Phurax already mitigates and what is still open,
  with the fix. See [Threat model from the code](threat-model.md).
- `cargo-phurax api-diff --base api-baseline.json --check` compares the API with a committed
  snapshot and fails a merge request that widens access (an endpoint made public, a role added,
  a rate limit or `#[audited]` dropped) or breaks clients, unless the change is accepted with a
  reason (see [API changes in review](api-diff.md)).
- `cargo-phurax data-map` lists where personal, sensitive and secret data lives and flows
  (types, tables, endpoints, LLM uses, third parties) from `#[derive(Classified)]`; `--check` fails
  on endpoints that return secrets (see [Data classification](data-classification.md)).
- Field encryption (`cargo-phurax add encryption`) seals personal data before it is stored, with
  AES-256 or hybrid post-quantum keys; see [Field encryption](field-encryption.md). `Erasure` deletes
  a data subject's data everywhere, backups included, by deleting its key.
- Released `cargo-phurax` binaries come with an SBOM and a signed SLSA build provenance
  attestation: `gh attestation verify cargo-phurax-*.tar.gz --repo phr4nky/phurax
  --signer-workflow phr4nky/phurax/.github/workflows/release.yml --source-ref refs/heads/main`
  (see [SECURITY.md](../SECURITY.md)).
- `Repository::find` only accepts SQL clauses as string literals (BSON filters on MongoDB); values
  always go through `bind`.
- Dev Service ports bind to `127.0.0.1`; the server binds to `127.0.0.1` in dev/test.

See [SECURITY.md](../SECURITY.md) for reporting vulnerabilities.

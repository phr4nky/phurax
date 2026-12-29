//! `cargo-phurax` – the Phurax command line.

mod api_diff;
mod data_map;
mod fsx;
mod glob;
mod isolate;
mod kube;
mod pki;
mod shadow;
mod skill;
mod term;
mod threat_model;

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Value};

const GIT_URL: &str = "https://github.com/phr4nky/phurax";

/// Serializes tests that change the working directory.
#[cfg(test)]
static CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Parser)]
#[command(name = "cargo", bin_name = "cargo")]
enum CargoCli {
    /// The Phurax command line.
    Phurax(Cli),
}

#[derive(Parser)]
#[command(
    version,
    about = "The Phurax command line",
    after_help = "Run the binary directly: `cargo-phurax <command>` (e.g. `cargo-phurax \
                  audit`, `cargo-phurax pki ca`). Typed inside a checkout, `cargo phurax` runs \
                  an [alias] phurax from the checkout's .cargo/config.toml (or the cargo of a \
                  toolchain its rust-toolchain.toml names) instead of cargo-phurax (cargo only \
                  warns), and nothing in cargo-phurax can prevent that. From outside the \
                  checkout: `cargo-phurax --project DIR <command>`."
)]
struct Cli {
    /// Work on the project in DIR, as if started there. Start from a
    /// directory you trust: cargo looks for `[alias] phurax` (and the rest
    /// of its configuration) where it is started, not in DIR.
    #[arg(long, global = true, value_name = "DIR")]
    project: Option<PathBuf>,
    #[command(subcommand)]
    command: Cmd,
}

/// The warning in the help of every command that builds the project.
const BUILDS_AND_RUNS: &str = "Warning: builds and runs the project's code (build scripts, \
                               macros, the application); do not run it on untrusted checkouts. \
                               There use `sbom` and `audit`, which run none of it.";

#[derive(Subcommand)]
enum TrailCmd {
    /// Create a signing key: prints the secret (once) for the environment
    /// and the public key for whoever verifies the trail.
    Key {
        /// Key id (lowercase letters, digits, `_`), e.g. `a2026`.
        id: String,
    },
    /// Check exported logs (JSON lines, any format with the `audit_trail`
    /// field; stdin without files): no record altered, removed, inserted or
    /// reordered, and every checkpoint signed by a trusted key.
    ///
    /// Every chain must begin with its signed start record (seq 0): a chain
    /// whose beginning is missing is an error unless --expect-from names
    /// it (a rotated log) or --allow-partial is given.
    ///
    /// What the log alone cannot prove: records cut after the last signed
    /// record (no stop record only gives a warning), and a whole chain (one
    /// instance's log) left out of the export. Whoever controls every copy
    /// of the log can do both. Catch them with knowledge from outside the
    /// log: --complete for instances that have shut down, --expect-until for
    /// running ones, and --expect-seq with the anchors of an earlier
    /// verification. Ship the log to a store the application cannot delete
    /// from.
    Verify {
        /// Log files to check (all of them at once: a chain may span files).
        files: Vec<PathBuf>,
        /// A trusted public key, `ID=BASE64` or `ID=@FILE`; repeat for
        /// rotated keys. Required unless --unpinned.
        #[arg(long = "public-key", value_name = "ID=KEY")]
        public_keys: Vec<String>,
        /// Without --public-key, check against the key named in the trail:
        /// a consistency check only, reported UNVERIFIED (proves nothing
        /// against someone who rewrote the whole trail).
        #[arg(long, conflicts_with = "public_keys")]
        unpinned: bool,
        /// Every chain must run from its start to its stop record (instances
        /// that have shut down): a missing beginning or end is an error.
        #[arg(long)]
        complete: bool,
        /// RFC 3339 UTC time, e.g. 2026-12-09T10:00:00Z: every chain without
        /// a stop record needs a signed record at or after it (instances
        /// sign a checkpoint every `checkpoint_secs`).
        #[arg(long, value_name = "TIME")]
        expect_until: Option<String>,
        /// A chain that must be in the input with signed records up to at
        /// least SEQ: an `anchor:` line of an earlier verification. Repeat
        /// for every chain.
        #[arg(long = "expect-seq", value_name = "CHAIN=SEQ")]
        expect_seq: Vec<String>,
        /// A chain whose older records were rotated away after an earlier
        /// verification: it must be in the input from at most SEQ on (use
        /// that verification's `anchor:` value). Repeat for every chain.
        #[arg(long = "expect-from", value_name = "CHAIN=SEQ")]
        expect_from: Vec<String>,
        /// Accept chains that begin after their start record, with a
        /// warning: the records before the first one in the input are not
        /// checked, and whoever edits the log can remove them.
        #[arg(long, conflicts_with = "complete")]
        allow_partial: bool,
    },
}

#[derive(Subcommand)]
enum PkiCmd {
    /// Create the root: ca.crt (trust it) and ca.key (keep it secret).
    Ca {
        /// Directory of the CA.
        #[arg(long, default_value = "pki")]
        dir: PathBuf,
        /// The CA's common name.
        #[arg(long, default_value = "Phurax internal CA")]
        name: String,
        /// Validity in days.
        #[arg(long, default_value_t = 3650)]
        days: u32,
        /// ECDSA P-256 instead of ML-DSA-65, for clients that cannot verify
        /// ML-DSA yet (browsers, older TLS stacks).
        #[arg(long)]
        classic: bool,
        /// Write the key even into a git work tree that does not ignore it
        /// (refused by default: `git add -A` would commit it).
        #[arg(long)]
        allow_unignored: bool,
    },
    /// Issue a certificate for a service: `<name>.crt` and `<name>.key`.
    Issue {
        /// The DNS name (or IP address) clients use, e.g. billing.shop.internal.
        name: String,
        /// More names for the same certificate.
        #[arg(long = "san", value_name = "NAME")]
        extra: Vec<String>,
        /// What the certificate is for.
        #[arg(long, value_enum, default_value = "both")]
        usage: pki::Usage,
        /// Directory of the CA.
        #[arg(long, default_value = "pki")]
        dir: PathBuf,
        /// Validity in days; short-lived certificates limit a stolen key.
        #[arg(long, default_value_t = 90)]
        days: u32,
        /// Write the key even into a git work tree that does not ignore it
        /// (refused by default: `git add -A` would commit it).
        #[arg(long)]
        allow_unignored: bool,
    },
    /// Record the CA key in --dir as your own (created with an earlier
    /// cargo-phurax or on another machine): `pki issue` warns about a CA key
    /// `pki ca` did not create for you, which may have come with a source
    /// archive.
    TrustCa {
        /// Directory of the CA.
        #[arg(long, default_value = "pki")]
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
// Parsed once per run: the size of the largest variant does not matter.
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Create a new Phurax application.
    New {
        /// Directory and package name.
        name: String,
        /// Extensions to enable right away (postgres, mysql, sqlite, mssql,
        /// oracle, mongodb, cassandra, redis, oidc, openapi, …).
        #[arg(short, long, value_delimiter = ',')]
        ext: Vec<String>,
        /// Use a local checkout of Phurax instead of the git repository.
        #[arg(long, conflicts_with_all = ["phurax_git", "phurax_registry"])]
        phurax_path: Option<PathBuf>,
        /// Take Phurax from this git repository, e.g. an internal mirror
        /// (default: $PHURAX_GIT, then the public repository).
        #[arg(long, value_name = "URL", conflicts_with = "phurax_registry")]
        phurax_git: Option<String>,
        /// Take Phurax from this Cargo registry, as named in
        /// .cargo/config.toml (default: $PHURAX_REGISTRY).
        #[arg(long, value_name = "NAME")]
        phurax_registry: Option<String>,
    },
    /// Enable extensions in the current project.
    Add {
        /// postgres, mysql, sqlite, mssql, oracle, mongodb, cassandra, redis, oidc, openapi, …
        #[arg(required = true)]
        extensions: Vec<String>,
    },
    /// List the available extensions.
    List,
    /// Run in dev mode: rebuild and restart on every change.
    #[command(after_help = BUILDS_AND_RUNS)]
    Dev {
        /// Binary to run if the package has several.
        #[arg(long)]
        bin: Option<String>,
    },
    /// Print every endpoint with its access rule.
    #[command(after_help = BUILDS_AND_RUNS)]
    Routes {
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Check the project the way a reviewer would: format, lints, tests, and
    /// the access rule of every endpoint. Run it before calling work done.
    #[command(after_help = BUILDS_AND_RUNS)]
    Verify {
        /// Also fail on cryptography a quantum computer breaks that this
        /// application could replace now (prod configuration).
        #[arg(long)]
        quantum: bool,
    },
    /// Install the Phurax skill for coding agents (guide, reference, tested
    /// recipes) into .claude/skills (Claude Code) and .agents/skills (Codex)
    /// of this project.
    Skill {
        /// Install for all projects of this user (~/.claude/skills and
        /// ~/.agents/skills).
        #[arg(long)]
        global: bool,
        /// Only into this skills directory, e.g. `.agents/skills`.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Write the .proto files of the `#[grpc]` services, for clients in any language.
    #[command(after_help = BUILDS_AND_RUNS)]
    Proto {
        /// Output directory.
        #[arg(short, long, default_value = "proto")]
        output: PathBuf,
    },
    /// Write a CycloneDX SBOM of all dependencies to sbom.cdx.json.
    Sbom {
        /// Output file.
        #[arg(short, long, default_value = "sbom.cdx.json")]
        output: PathBuf,
        /// Only this workspace package and what it is built from (normal and
        /// build dependencies, no dev-dependencies): the SBOM of one binary.
        #[arg(short, long)]
        package: Option<String>,
        /// Only dependencies used on this target triple, e.g.
        /// x86_64-unknown-linux-gnu.
        #[arg(long)]
        target: Option<String>,
        /// Let cargo read the project's `.cargo/config.toml` and
        /// `rust-toolchain.toml` (needed for registries, source replacement
        /// or `[patch]` defined there). Only in repositories you trust: they
        /// can name programs cargo runs. By default cargo starts outside the
        /// project and reads none of it.
        #[arg(long)]
        checkout_config: bool,
    },
    /// Write the crypto inventory (CycloneDX 1.6 CBOM): every algorithm and
    /// protocol the framework uses in this application, what for, and
    /// whether it withstands a quantum computer.
    #[command(after_help = BUILDS_AND_RUNS)]
    Cbom {
        /// Output file.
        #[arg(short, long, default_value = "cbom.cdx.json")]
        output: PathBuf,
        /// The profile whose configuration counts.
        #[arg(long, default_value = "prod")]
        profile: String,
        /// Fail when the application could replace cryptography a quantum
        /// computer breaks and has not accepted keeping it (`[crypto.accept]`).
        #[arg(long)]
        check: bool,
    },
    /// Write the AI bill of materials (CycloneDX 1.6 ML-BOM): models,
    /// declared uses with risk class and owner, agents with their tools, and
    /// what an AI governance review asks about first.
    #[command(after_help = BUILDS_AND_RUNS)]
    Aibom {
        /// Output file.
        #[arg(short, long, default_value = "aibom.cdx.json")]
        output: PathBuf,
        /// The profile whose configuration counts.
        #[arg(long, default_value = "prod")]
        profile: String,
        /// Fail on findings marked ERROR (no risk class, a high-risk use
        /// without tamper-evident records or caller rules, …).
        #[arg(long)]
        check: bool,
    },
    /// Write the register of third-party providers (CycloneDX 1.6 services):
    /// every API, LLM provider, database, cache, broker, identity provider,
    /// secret store, mail and telemetry server the application connects to,
    /// with what `[third_parties."host"]` says about its provider.
    #[command(after_help = BUILDS_AND_RUNS)]
    ThirdParties {
        /// Output file.
        #[arg(short, long, default_value = "third-parties.cdx.json")]
        output: PathBuf,
        /// The profile whose configuration counts.
        #[arg(long, default_value = "prod")]
        profile: String,
        /// Fail on findings marked ERROR (a provider nobody described, a
        /// critical one without contract or exit plan, a plaintext
        /// connection).
        #[arg(long)]
        check: bool,
    },
    /// Write the threat model (STRIDE) derived from the application itself:
    /// elements, trust boundaries, entry points with their access rules, and
    /// per threat the Phurax control that mitigates it or the fix.
    #[command(after_help = BUILDS_AND_RUNS)]
    ThreatModel {
        /// Output file (default threat-model.md, or threat-model.json).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// The profile whose configuration counts.
        #[arg(long, default_value = "prod")]
        profile: String,
        /// `md` for people, `json` for tools.
        #[arg(long, default_value = "md", value_parser = ["md", "json"])]
        format: String,
        /// Fail on OPEN threats rated high.
        #[arg(long)]
        check: bool,
    },
    /// Compare the API with a saved snapshot: what a change breaks for
    /// clients and, first, what it opens up (an endpoint that became public,
    /// a role added to a rule, a rate limit or `#[audited]` removed).
    #[command(after_help = BUILDS_AND_RUNS)]
    ApiDiff {
        /// Write a snapshot of the API (commit it, e.g. `api-baseline.json`).
        #[arg(long, value_name = "FILE", conflicts_with_all = ["base", "check"])]
        save: Option<PathBuf>,
        /// The snapshot to compare with.
        #[arg(long, value_name = "FILE", required_unless_present = "save")]
        base: Option<PathBuf>,
        /// The profile whose configuration counts.
        #[arg(long, default_value = "prod")]
        profile: String,
        /// Fail on wider access and breaking changes not accepted under
        /// `[api_diff.accept]` in phurax.toml.
        #[arg(long)]
        check: bool,
        /// Output format.
        #[arg(long, value_enum, default_value = "text")]
        format: DiffFormat,
    },
    /// Write the data map: which types hold personal, sensitive or secret
    /// data (`#[derive(Classified)]`), the tables they are stored in, the
    /// endpoints that receive or return them, and the LLM uses and third
    /// parties that receive data. A record of processing from code.
    #[command(after_help = BUILDS_AND_RUNS)]
    DataMap {
        /// Output file (default: data-map.md, or data-map.json with
        /// `--format json`).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// The profile whose configuration counts.
        #[arg(long, default_value = "prod")]
        profile: String,
        /// `md` or `json`.
        #[arg(long, default_value = "md")]
        format: String,
        /// Fail on findings marked ERROR (an endpoint that returns a secret
        /// field); warnings (no retention period, sensitive data stored in
        /// plain text, personal data sent to an LLM unredacted) are shown.
        #[arg(long)]
        check: bool,
    },
    /// Check dependencies for known vulnerabilities and license issues
    /// (with cargo-deny, else cargo-audit).
    ///
    /// By default neither cargo nor the tool reads the project's
    /// configuration: cargo-deny gets a deny.toml cargo-phurax writes from
    /// the project's policy without `db-path`, `db-urls` and
    /// `git-fetch-with-cli` (the advisory database stays in
    /// `$CARGO_HOME`), cargo-audit only the ignored advisories of
    /// `.cargo/audit.toml`.
    Audit {
        /// Let cargo read the project's `.cargo/config.toml` and
        /// `rust-toolchain.toml` (see `sbom --checkout-config`), and
        /// cargo-deny or cargo-audit their whole configuration in the
        /// project (advisory database location included). Only in
        /// repositories you trust.
        #[arg(long)]
        checkout_config: bool,
    },
    /// Create an API key for a machine client: prints the key (once) and the
    /// configuration entry, which holds only its hash.
    ApiKey {
        /// Name of the client (letters, digits, `-`, `_`).
        name: String,
        /// Permissions of the key, e.g. `orders:read,orders:write`.
        #[arg(long, value_delimiter = ',')]
        permissions: Vec<String>,
        /// Roles of the key.
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
    },
    /// The signed audit trail: create its signing key, verify exported logs.
    AuditTrail {
        #[command(subcommand)]
        action: TrailCmd,
    },
    /// Create a field encryption key: prints it (once) as environment
    /// variables for your secret store, and the `[encryption]` entry.
    EncryptionKey {
        /// Key id (lowercase letters, digits, `_`), e.g. `k2026`.
        id: Option<String>,
        /// A hybrid post-quantum key pair (ML-KEM-768 + X25519): instances
        /// with only the public key seal values but cannot open them.
        #[arg(long)]
        hybrid: bool,
        /// The key for blind indexes (`[encryption] index_key`) instead.
        #[arg(long, conflicts_with_all = ["id", "hybrid"])]
        index: bool,
    },
    /// Create a key for signed URLs: prints it (once) as an environment
    /// variable for your secret store, and the `[signed_urls]` entry.
    SignedUrlKey {
        /// Key id (lowercase letters, digits, `_`), e.g. `k1`.
        id: String,
    },
    /// An internal CA with post-quantum (ML-DSA-65) certificates for TLS
    /// and mTLS between services.
    Pki {
        #[command(subcommand)]
        action: PkiCmd,
    },
    /// Write hardened Kubernetes manifests (Deployment, Service, NetworkPolicy, …).
    Kube {
        /// Container image (default `<name>:<version>`).
        #[arg(long)]
        image: Option<String>,
        /// Namespace.
        #[arg(long)]
        namespace: Option<String>,
        /// Number of pods.
        #[arg(long, default_value_t = 2)]
        replicas: u32,
        /// A Secret whose keys become environment variables (e.g. PHURAX_DB__URL).
        #[arg(long)]
        env_from_secret: Option<String>,
        /// One environment variable from a Secret key: NAME=secret/key (repeatable).
        #[arg(long, value_name = "NAME=SECRET/KEY")]
        secret_env: Vec<String>,
        /// A Secret mounted as files and reloaded when it changes (`[secrets] dir`).
        #[arg(long, value_name = "SECRET")]
        secret_files: Option<String>,
        /// Public host name: adds an Ingress with TLS (management routes
        /// under /q/ are not published).
        #[arg(long)]
        host: Option<String>,
        /// TLS Secret of the Ingress (default `<name>-tls`).
        #[arg(long)]
        tls_secret: Option<String>,
        /// ingressClassName of the Ingress.
        #[arg(long)]
        ingress_class: Option<String>,
        /// cert-manager ClusterIssuer for the TLS certificate.
        #[arg(long)]
        cert_manager_issuer: Option<String>,
        /// Namespace of the ingress controller (needed with --host): its
        /// pods may reach the pods.
        #[arg(long)]
        ingress_namespace: Option<String>,
        /// Another namespace whose pods may reach the pods, e.g. the one of
        /// your Prometheus or of services calling this one (repeatable). By
        /// default only pods of the own namespace may.
        #[arg(long, value_name = "NAMESPACE")]
        allow_namespace: Vec<String>,
        /// Let every pod in the cluster reach the pods (no `from` in the
        /// NetworkPolicy).
        #[arg(long)]
        allow_all_namespaces: bool,
        /// Adds a HorizontalPodAutoscaler from --replicas up to this many pods.
        #[arg(long)]
        max_replicas: Option<u32>,
        /// Average CPU utilisation (percent) the autoscaler aims at.
        #[arg(long, default_value_t = 70)]
        cpu_target: u32,
        /// Output file (`-` for stdout).
        #[arg(short, long, default_value = "kubernetes.yaml")]
        output: PathBuf,
    },
}

struct Extension {
    name: &'static str,
    features: &'static [&'static str],
    deps: &'static [(&'static str, &'static str)],
    about: &'static str,
}

const EXTENSIONS: &[Extension] = &[
    Extension {
        name: "postgres",
        features: &["postgres", "devservices"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "PostgreSQL: Db, #[derive(Entity)], Repository<T>, migrations; Dev Service in dev/test",
    },
    Extension {
        name: "mysql",
        features: &["mysql", "devservices"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "MySQL 8 / MariaDB 10.6+: same API as postgres (placeholders `?`); Dev Service in dev/test",
    },
    Extension {
        name: "sqlite",
        features: &["sqlite"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "SQLite, bundled: same API as postgres (placeholders `?`); a file in target/ for dev, one per test",
    },
    Extension {
        name: "mssql",
        features: &["mssql", "devservices"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "Microsoft SQL Server / Azure SQL: same API as postgres (placeholders `@P1`); Dev Service in dev/test",
    },
    Extension {
        name: "oracle",
        features: &["oracle", "devservices"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "Oracle Database (needs the Oracle Instant Client): same API as postgres (placeholders `:1`); Dev Service in dev/test",
    },
    Extension {
        name: "mongodb",
        features: &["mongodb", "devservices"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "MongoDB: #[derive(Entity)] documents, Repository<T> with BSON filters, transactions; replica-set Dev Service",
    },
    Extension {
        name: "cassandra",
        features: &["cassandra", "devservices"],
        deps: &[("uuid", r#"{ version = "1", features = ["v4", "serde"] }"#)],
        about: "Apache Cassandra / ScyllaDB: Repository<T> on CQL, lightweight transactions; no outbox or idempotent consumers",
    },
    Extension {
        name: "redis",
        features: &["redis", "devservices"],
        deps: &[],
        about: "Redis client (injectable `Redis`); Dev Service in dev/test",
    },
    Extension {
        name: "rest-client",
        features: &["rest-client"],
        deps: &[],
        about: "REST client with SSRF protection: RestClient, #[rest_client(\"name\")] with [rest_clients.<name>]",
    },
    Extension {
        name: "vault",
        features: &["vault"],
        deps: &[],
        about: "Secrets from HashiCorp Vault (KV v2) under [secrets.vault], reloaded while running",
    },
    Extension {
        name: "grpc",
        features: &["grpc"],
        deps: &[],
        about: "gRPC services: #[grpc(\"package.Service\")] with #[rpc] methods and #[grpc_message] structs, under the access rules of REST endpoints",
    },
    Extension {
        name: "websockets",
        features: &["websockets"],
        deps: &[],
        about: "WebSocket endpoints (WsUpgrade) with access rules, origin check, limits and browser tickets under [http.websockets]",
    },
    Extension {
        name: "uploads",
        features: &["uploads"],
        deps: &[],
        about: "File uploads (Uploads): multipart/form-data streamed to storage, size limits and content types checked by their bytes under [http.uploads]",
    },
    Extension {
        name: "http3",
        features: &["http3"],
        deps: &[],
        about: "HTTP/3 (QUIC) next to HTTP/1.1 and HTTP/2 with TLS 1.3 and post-quantum key exchange, announced with Alt-Svc, under [server.http3]",
    },
    Extension {
        name: "tls",
        features: &["tls"],
        deps: &[],
        about: "TLS in the application under [server.tls]: ML-DSA certificates, client certificates (mTLS) as principals under [auth.mtls], reload on rotation",
    },
    Extension {
        name: "webtransport",
        features: &["webtransport"],
        deps: &[],
        about: "WebTransport over HTTP/3: streams and datagrams with browsers (WebTransport extractor), access rules and origin checks under [server.http3.webtransport]",
    },
    Extension {
        name: "audit-trail",
        features: &["audit-trail"],
        deps: &[],
        about: "Tamper-evident audit log: phurax::audit events hash-chained, checkpoints signed with ML-DSA-65 (cargo-phurax audit-trail verify)",
    },
    Extension {
        name: "security-events",
        features: &["security-events"],
        deps: &[],
        about: "Security events for SIEMs: logins, refusals, rate limits, approvals as OCSF 1.3, to the log or a collector over HTTPS ([security_events])",
    },
    Extension {
        name: "encryption",
        features: &["encryption"],
        deps: &[],
        about: "Field encryption: Encryption::seal/open with AES-256 or hybrid ML-KEM-768 + X25519 keys (cargo-phurax encryption-key)",
    },
    Extension {
        name: "signed-urls",
        features: &["signed-urls"],
        deps: &[],
        about: "Signed URLs: time-limited links to #[signed_url] GET endpoints without a token, HMAC-SHA256 with key rotation (cargo-phurax signed-url-key)",
    },
    Extension {
        name: "pagination",
        features: &["pagination"],
        deps: &[],
        about: "Keyset pagination: PageRequest<K> in, Page<T> out; AES-256-GCM sealed cursors bound to endpoint, caller and expiry, Link headers, under [pagination]",
    },
    Extension {
        name: "tasks",
        features: &["tasks"],
        deps: &[],
        about: "Background tasks: #[tasks]/#[task], Tasks::enqueue in a transaction, run after the commit with retries and delays (needs a database)",
    },
    Extension {
        name: "graphql",
        features: &["graphql"],
        deps: &[("schemars", "1")],
        about: "GraphQL: #[graphql] with #[query]/#[mutation], a schema from the Rust types, access rules per field, depth and complexity limits",
    },
    Extension {
        name: "mailer",
        features: &["mailer"],
        deps: &[],
        about: "Mailer: SMTP with TLS, mails sent after the commit through the outbox, kept in memory in dev and test under [mailer]",
    },
    Extension {
        name: "webhooks",
        features: &["webhooks"],
        deps: &[],
        about: "Webhooks (Standard Webhooks): signed deliveries with retries through the outbox, verified incoming ones under [webhooks]",
    },
    Extension {
        name: "ai",
        features: &["ai"],
        deps: &[("schemars", r#"{ version = "1", features = ["uuid1"] }"#)],
        about: "MCP server: #[tools] with tools, resources, prompts; access rules, audit, rate limits, SSE progress; prompt-injection guards",
    },
    Extension {
        name: "llm",
        features: &["llm"],
        deps: &[("schemars", r#"{ version = "1", features = ["uuid1"] }"#)],
        about: "LLM gateway: Llm for Anthropic and OpenAI-compatible models under [llm.models]; tenant budgets, PII redaction, fallback, declared uses, #[agent]s that call your #[tool]s, audit, metrics",
    },
    Extension {
        name: "knowledge",
        features: &["knowledge"],
        deps: &[("schemars", r#"{ version = "1", features = ["uuid1"] }"#)],
        about: "Knowledge: documents searched by meaning, answers with sources (RAG), filtered by tenant and roles; memory or pgvector store",
    },
    Extension {
        name: "oidc",
        features: &["oidc", "devservices"],
        deps: &[],
        about: "OpenID Connect bearer tokens, #[authenticated], #[roles_allowed]; Keycloak Dev Service",
    },
    Extension {
        name: "openapi",
        features: &["openapi"],
        deps: &[("schemars", r#"{ version = "1", features = ["uuid1"] }"#)],
        about: "OpenAPI 3.1 at /q/openapi, Swagger UI at /q/swagger-ui",
    },
    Extension {
        name: "nats",
        features: &["nats", "devservices"],
        deps: &[],
        about: "Messaging on NATS: #[consumer], #[incoming(\"topic\")], Messaging; Dev Service in dev/test",
    },
    Extension {
        name: "kafka",
        features: &["kafka", "devservices"],
        deps: &[],
        about: "Messaging on Apache Kafka (consumer groups, at-least-once); Dev Service in dev/test",
    },
];

/// A new API key and its configuration entry.
fn api_key(name: &str, permissions: &[String], roles: &[String]) -> anyhow::Result<String> {
    use sha2::Digest;
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:*".contains(&b))
    };
    if !valid(name) || name.contains([':', '*', '.']) {
        anyhow::bail!("`{name}` is not a key name: use letters, digits, `-` and `_`");
    }
    if let Some(bad) = permissions.iter().chain(roles).find(|p| !valid(p)) {
        anyhow::bail!("`{bad}` is not a permission or role name");
    }
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut id = [0u8; 8];
    let mut secret = [0u8; 32];
    getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let (id, secret) = (hex(&id), hex(&secret));
    let hash = hex(&sha2::Sha256::digest(secret.as_bytes()));
    let list = |items: &[String]| {
        items
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Ok(format!(
        "API key for `{name}` (hand it to the client now: it is not stored and not shown again):\n\n  \
         phx_{id}_{secret}\n\nAdd to phurax.toml (it holds only a hash):\n\n\
         [auth.api_keys]\nenabled = true\n\n\
         [auth.api_keys.keys.{name}]\nid = \"{id}\"\nhash = \"sha256:{hash}\"\n\
         permissions = [{}]\nroles = [{}]\n",
        list(permissions),
        list(roles)
    ))
}

/// A signing key for the audit trail: the seed (secret) and the public key.
fn trail_key(id: &str) -> anyhow::Result<String> {
    use base64::Engine;
    let seed = phurax_trail::generate_seed().map_err(anyhow::Error::msg)?;
    let key = phurax_trail::SigningKey::from_seed(id, &seed).map_err(anyhow::Error::msg)?;
    Ok(format!(
        "Audit trail signing key `{id}` (ML-DSA-65). Put the secret in your secret store now: it \
         is not shown again.\n\n  PHURAX_AUDIT_TRAIL__SIGNING_KEY={}\n\nAdd to phurax.toml:\n\n\
         [audit_trail]\nkey_id = \"{id}\"\n\nPublic key, for whoever verifies the trail (keep it \
         where the application cannot change it):\n\n  {id}={}\n",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed),
        key.public_key()
    ))
}

/// Trusted keys from `ID=BASE64` or `ID=@FILE`.
fn trusted_keys(specs: &[String]) -> Result<std::collections::BTreeMap<String, String>> {
    let mut keys = std::collections::BTreeMap::new();
    for spec in specs {
        let Some((id, value)) = spec.split_once('=') else {
            bail!("--public-key takes ID=KEY or ID=@FILE, e.g. a2026=MIIB…");
        };
        let value = match value.strip_prefix('@') {
            Some(path) => fs::read_to_string(path)
                .with_context(|| format!("cannot read {path}"))?
                .trim()
                .to_string(),
            None => value.trim().to_string(),
        };
        keys.insert(id.to_string(), value);
    }
    Ok(keys)
}

/// What `audit-trail verify` expects besides an unbroken, signed chain.
fn trail_expect(
    unpinned: bool,
    complete: bool,
    until: Option<String>,
    seq: &[String],
) -> Result<phurax_trail::Expect> {
    Ok(phurax_trail::Expect {
        allow_unpinned: unpinned,
        complete,
        until,
        seq: chain_seqs("--expect-seq", seq)?,
    })
}

/// `CHAIN=SEQ` arguments of `flag`, by chain.
fn chain_seqs(flag: &str, specs: &[String]) -> Result<std::collections::BTreeMap<String, u64>> {
    let mut seqs = std::collections::BTreeMap::new();
    for spec in specs {
        let Some((chain, n)) = spec.rsplit_once('=') else {
            bail!("{flag} takes CHAIN=SEQ, e.g. shop/3f9a1c0d5e7b2a41=1841");
        };
        let n: u64 = n
            .trim()
            .parse()
            .with_context(|| format!("{flag} {spec}: SEQ is not a number"))?;
        seqs.insert(chain.to_string(), n);
    }
    Ok(seqs)
}

/// Where `audit-trail verify` lets chains begin: at their start record,
/// unless `--expect-from` or `--allow-partial` say otherwise.
fn trail_start(from: &[String], allow_partial: bool) -> Result<phurax_trail::Start> {
    Ok(phurax_trail::Start {
        from: chain_seqs("--expect-from", from)?,
        allow_partial,
    })
}

fn trail_verify(
    files: &[PathBuf],
    public_keys: &[String],
    expect: &phurax_trail::Expect,
    start: &phurax_trail::Start,
) -> Result<()> {
    let trusted = trusted_keys(public_keys)?;
    let mut text = String::new();
    if files.is_empty() {
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
    } else {
        for f in files {
            text.push_str(
                &fs::read_to_string(f).with_context(|| format!("cannot read {}", f.display()))?,
            );
            text.push('\n');
        }
    }
    let report = phurax_trail::verify_from(text.lines(), &trusted, expect, start);
    print!("{}", trail_summary(&report, expect));
    if !report.ok() {
        bail!("the audit trail does not verify");
    }
    Ok(())
}

/// What `audit-trail verify` prints. Chain names and the messages that
/// quote them come from the log, which is what is being checked: they are
/// escaped ([`term::safe`]).
fn trail_summary(report: &phurax_trail::Report, expect: &phurax_trail::Expect) -> String {
    let mut out = format!("{} records\n", report.records);
    for (chain, first, last, signed) in &report.chains {
        out.push_str(&format!(
            "  chain {}: records {first}..={last}, {signed} signed\n",
            term::safe(chain)
        ));
    }
    if report.pinned {
        // Keep these outside the log: the next verification proves that
        // nothing up to here was cut or left out.
        for (chain, head) in &report.heads {
            out.push_str(&format!(
                "  anchor: --expect-seq {}={head}\n",
                term::safe(chain)
            ));
        }
        if !report.heads.is_empty() {
            out.push_str(
                "  note: once the records verified here are rotated out of the log, pass the \
                 anchors as --expect-from CHAIN=SEQ as well\n",
            );
        }
    }
    for w in &report.warnings {
        out.push_str(&format!("  warning: {}\n", term::safe(w)));
    }
    for e in &report.errors {
        out.push_str(&format!("  ERROR: {}\n", term::safe(e)));
    }
    if report.ok() && !report.pinned {
        out.push_str(
            "UNVERIFIED: signer not pinned. The trail is consistent with the key named in it, \
             which proves nothing against someone who rewrote the whole trail; pass the trusted \
             key with --public-key ID=KEY\n",
        );
    } else if report.ok() && expect.complete {
        out.push_str("verified: complete and unaltered (every chain from start to stop)\n");
    } else if report.ok() {
        // Without --complete nothing showed that no chain or tail is
        // missing: "complete" would claim more than was checked.
        out.push_str("verified: unaltered up to the last signed record\n");
        if expect.until.is_none() && expect.seq.is_empty() {
            out.push_str(
                "  note: records cut after the last signed record, or a whole chain left out, \
                 are only found with --complete, --expect-until or --expect-seq\n",
            );
        } else {
            out.push_str(
                "  note: completeness of chains not checked (only with --complete); \
                 --expect-until/--expect-seq were met\n",
            );
        }
    }
    out
}

/// A field encryption key in the format `phurax::encryption` reads: 32
/// random bytes, or ML-KEM-768 (decapsulation key ‖ encapsulation key) with
/// X25519, all base64url.
fn encryption_key(id: Option<&str>, hybrid: bool, index: bool) -> anyhow::Result<String> {
    use aws_lc_rs::agreement::{PrivateKey, X25519};
    use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
    use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    let fail = |_| anyhow::anyhow!("key generation failed");
    let mut key = [0u8; 32];
    if index {
        aws_lc_rs::rand::fill(&mut key).map_err(fail)?;
        return Ok(format!(
            "Blind index key (keep it for the life of the data: a new one changes every index):\n\n  \
             PHURAX_ENCRYPTION__INDEX_KEY={}\n",
            B64.encode(key)
        ));
    }
    let Some(id) = id else {
        anyhow::bail!("name the key: `cargo-phurax encryption-key k1` (or --index)");
    };
    let valid = (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        anyhow::bail!("`{id}` is not a key id: 1–32 lowercase letters, digits or `_`");
    }
    let env = format!("PHURAX_ENCRYPTION__KEYS__{}", id.to_ascii_uppercase());
    let vars = if hybrid {
        let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(fail)?;
        let ek = dk
            .encapsulation_key()
            .and_then(|k| k.key_bytes())
            .map_err(fail)?;
        let dk = dk.key_bytes().map_err(fail)?;
        let x = PrivateKey::generate(&X25519).map_err(fail)?;
        let xp = x.compute_public_key().map_err(fail)?;
        let xs: Curve25519SeedBin<'_> = x.as_be_bytes().map_err(fail)?;
        format!(
            "  {env}__PUBLIC_KEY={}\n\nOnly on the instances that open values:\n\n  \
             {env}__PRIVATE_KEY={}\n",
            B64.encode([ek.as_ref(), xp.as_ref()].concat()),
            B64.encode([dk.as_ref(), xs.as_ref()].concat())
        )
    } else {
        aws_lc_rs::rand::fill(&mut key).map_err(fail)?;
        format!("  {env}__KEY={}\n", B64.encode(key))
    };
    Ok(format!(
        "Encryption key `{id}` (put it in your secret store now: it is not shown again):\n\n{vars}\n\
         Add to phurax.toml (it seals new values; keep older keys configured until their values \
         are resealed):\n\n[encryption]\nprimary = \"{id}\"\n"
    ))
}

/// A signed URL key in the format `phurax::signed_urls` reads: 32 random
/// bytes, base64url.
fn signed_url_key(id: &str) -> anyhow::Result<String> {
    use base64::Engine;
    let valid = (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        anyhow::bail!("`{id}` is not a key id: 1–32 lowercase letters, digits or `_`");
    }
    let mut key = [0u8; 32];
    aws_lc_rs::rand::fill(&mut key).map_err(|_| anyhow::anyhow!("key generation failed"))?;
    Ok(format!(
        "Signed URL key `{id}` (put it in your secret store now: it is not shown again):\n\n  \
         PHURAX_SIGNED_URLS__KEYS__{}={}\n\n\
         Add to phurax.toml (it signs new links; keep the previous key configured until its \
         links have expired):\n\n[signed_urls]\ncurrent = \"{id}\"\n",
        id.to_ascii_uppercase(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
    ))
}

/// The command line as clap expects it: `cargo-phurax …` passes `phurax` as
/// the first argument; a direct `cargo-phurax …` does not, so it is added.
/// `true` with the arguments when cargo started this process.
fn cargo_args(args: Vec<std::ffi::OsString>, cargo_env: bool) -> (Vec<std::ffi::OsString>, bool) {
    if args.get(1).is_some_and(|a| a == "phurax") {
        (args, cargo_env)
    } else {
        let mut out = Vec::with_capacity(args.len() + 1);
        let mut it = args.into_iter();
        out.extend(it.next());
        out.push("phurax".into());
        out.extend(it);
        (out, false)
    }
}

/// Refuses (started by cargo) or warns (started directly) when an
/// `[alias] phurax` shadows `cargo phurax` in the current directory.
fn check_shadowing_alias(via_cargo: bool) -> Result<()> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(());
    };
    let home = isolate::cargo_home();
    let env = std::env::var("CARGO_ALIAS_PHURAX").ok();
    let sources = shadow::alias_sources(&cwd, home.as_deref(), env.as_deref());
    if sources.is_empty() {
        return Ok(());
    }
    if via_cargo {
        bail!("{}", shadow::message(&sources, true));
    }
    eprint!("{}", shadow::message(&sources, false));
    Ok(())
}

/// `--project DIR`: continue as if started in DIR. Cargo chose what to run
/// from the directory it was started in, so an alias there was checked
/// already; an alias in DIR only means that `cargo phurax` must not be
/// typed there, which the user is told.
fn enter_project(dir: &Path) -> Result<()> {
    let dir = dir
        .canonicalize()
        .with_context(|| format!("--project: cannot read {}", dir.display()))?;
    if !dir.is_dir() {
        bail!("--project: {} is not a directory", dir.display());
    }
    let home = isolate::cargo_home();
    let sources = shadow::alias_sources(&dir, home.as_deref(), None);
    let start = std::env::current_dir().ok();
    let outside: Vec<String> = start
        .as_deref()
        .map(|s| shadow::alias_sources(s, home.as_deref(), None))
        .unwrap_or_default();
    let new: Vec<String> = sources
        .into_iter()
        .filter(|s| !outside.contains(s))
        .collect();
    if !new.is_empty() {
        eprint!("{}", shadow::project_message(&new));
    }
    std::env::set_current_dir(&dir)
        .with_context(|| format!("--project: cannot change to {}", dir.display()))
}

fn main() {
    let (args, via_cargo) = cargo_args(
        std::env::args_os().collect(),
        std::env::var_os("CARGO").is_some(),
    );
    if let Err(e) = check_shadowing_alias(via_cargo) {
        eprintln!("error: {}", term::safe_lines(&format!("{e:#}")));
        std::process::exit(1);
    }
    let CargoCli::Phurax(cli) = CargoCli::parse_from(args);
    if let Some(dir) = &cli.project
        && let Err(e) = enter_project(dir)
    {
        eprintln!("error: {}", term::safe_lines(&format!("{e:#}")));
        std::process::exit(1);
    }
    let result = match cli.command {
        Cmd::New {
            name,
            ext,
            phurax_path,
            phurax_git,
            phurax_registry,
        } => {
            let env = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
            Source::choose(
                phurax_path,
                phurax_git,
                phurax_registry,
                env("PHURAX_GIT"),
                env("PHURAX_REGISTRY"),
            )
            .and_then(|source| new_project(&name, &ext, &source))
        }
        Cmd::Add { extensions } => add(Path::new("."), &extensions),
        Cmd::List => {
            for e in EXTENSIONS {
                println!("{:<10} {}", e.name, e.about);
            }
            Ok(())
        }
        Cmd::Dev { bin } => dev(bin.as_deref()),
        Cmd::Routes { json } => routes(json),
        Cmd::Verify { quantum } => verify(quantum),
        Cmd::Skill { global, dir } => install_skill(global, dir.as_deref()),
        Cmd::Proto { output } => proto(&output),
        Cmd::Sbom {
            output,
            package,
            target,
            checkout_config,
        } => sbom(
            &output,
            package.as_deref(),
            target.as_deref(),
            checkout_config,
        ),
        Cmd::Cbom {
            output,
            profile,
            check,
        } => cbom(&output, &profile, check),
        Cmd::Aibom {
            output,
            profile,
            check,
        } => aibom(&output, &profile, check),
        Cmd::ThirdParties {
            output,
            profile,
            check,
        } => third_parties(&output, &profile, check),
        Cmd::ThreatModel {
            output,
            profile,
            format,
            check,
        } => threat_model(output, &profile, &format, check),
        Cmd::ApiDiff {
            save,
            base,
            profile,
            check,
            format,
        } => match (save, base) {
            (Some(file), _) => api_snapshot(&file, &profile),
            (None, Some(base)) => api_diff(&base, &profile, check, format),
            (None, None) => Err(anyhow::anyhow!("pass --save FILE or --base FILE")),
        },
        Cmd::DataMap {
            output,
            profile,
            format,
            check,
        } => data_map(output, &profile, &format, check),
        Cmd::Audit { checkout_config } => audit(checkout_config),
        Cmd::AuditTrail {
            action: TrailCmd::Key { id },
        } => trail_key(&id).map(|out| print!("{out}")),
        Cmd::AuditTrail {
            action:
                TrailCmd::Verify {
                    files,
                    public_keys,
                    unpinned,
                    complete,
                    expect_until,
                    expect_seq,
                    expect_from,
                    allow_partial,
                },
        } => trail_expect(unpinned, complete, expect_until, &expect_seq).and_then(|expect| {
            let start = trail_start(&expect_from, allow_partial)?;
            trail_verify(&files, &public_keys, &expect, &start)
        }),
        Cmd::EncryptionKey { id, hybrid, index } => {
            encryption_key(id.as_deref(), hybrid, index).map(|out| print!("{out}"))
        }
        Cmd::SignedUrlKey { id } => signed_url_key(&id).map(|out| print!("{out}")),
        Cmd::Pki {
            action:
                PkiCmd::Ca {
                    dir,
                    name,
                    days,
                    classic,
                    allow_unignored,
                },
        } => pki::ca(&dir, &name, days, classic, allow_unignored).map(|out| print!("{out}")),
        Cmd::Pki {
            action:
                PkiCmd::Issue {
                    name,
                    extra,
                    usage,
                    dir,
                    days,
                    allow_unignored,
                },
        } => {
            pki::issue(&dir, &name, &extra, usage, days, allow_unignored).map(|out| print!("{out}"))
        }
        Cmd::Pki {
            action: PkiCmd::TrustCa { dir },
        } => pki::trust_ca(&dir).map(|out| print!("{out}")),
        Cmd::ApiKey {
            name,
            permissions,
            roles,
        } => api_key(&name, &permissions, &roles).map(|out| print!("{out}")),
        Cmd::Kube {
            image,
            namespace,
            replicas,
            env_from_secret,
            secret_env,
            secret_files,
            host,
            tls_secret,
            ingress_class,
            cert_manager_issuer,
            ingress_namespace,
            allow_namespace,
            allow_all_namespaces,
            max_replicas,
            cpu_target,
            output,
        } => kube_cmd(
            kube::KubeOptions {
                image,
                namespace,
                replicas,
                env_from_secret,
                secret_env,
                secret_files,
                host,
                tls_secret,
                ingress_class,
                cert_manager_issuer,
                ingress_namespace,
                allow_namespaces: allow_namespace,
                allow_all_namespaces,
                max_replicas,
                cpu_target,
                ..Default::default()
            },
            &output,
        ),
    };
    if let Err(e) = result {
        eprintln!("error: {}", term::safe_lines(&format!("{e:#}")));
        std::process::exit(1);
    }
}

fn kube_cmd(options: kube::KubeOptions, output: &Path) -> Result<()> {
    if options.replicas == 0 {
        bail!("--replicas must be at least 1");
    }
    let (name, version, port) = kube::project(Path::new("."))?;
    let yaml = kube::render(&name, &version, port, &options)?;
    if output == Path::new("-") {
        print!("{yaml}");
    } else {
        fsx::write(output, yaml)?;
        let mut kinds = vec!["Deployment", "Service", "ServiceAccount", "NetworkPolicy"];
        if options.host.is_some() {
            kinds.push("Ingress");
        }
        if options.max_replicas.is_some() {
            kinds.push("HorizontalPodAutoscaler");
        }
        if options.replicas > 1 {
            kinds.push("PodDisruptionBudget");
        }
        println!(
            "wrote {} ({}): review it, then `kubectl apply -f {}`",
            output.display(),
            kinds.join(", "),
            output.display()
        );
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
}

/// Where a new project takes Phurax from.
#[derive(Debug, PartialEq)]
enum Source {
    /// A local checkout.
    Path(PathBuf),
    /// The public repository, pinned to the commit this cargo-phurax was
    /// built from: a new project never follows a moving branch. Built from a
    /// package (crates.io), the release of the same version there.
    Upstream,
    /// A git repository given by the user (a mirror): taken as it is.
    Git(String),
    /// A Cargo registry by its name in `.cargo/config.toml`.
    Registry(String),
}

impl Source {
    /// Options win over the environment; a registry wins over a mirror.
    fn choose(
        path: Option<PathBuf>,
        git: Option<String>,
        registry: Option<String>,
        env_git: Option<String>,
        env_registry: Option<String>,
    ) -> Result<Self> {
        let source = match (path, git, registry) {
            (Some(path), _, _) => Source::Path(path),
            (_, Some(git), _) => Source::Git(git),
            (_, _, Some(registry)) => Source::Registry(registry),
            _ => match (env_registry, env_git) {
                (Some(registry), _) => Source::Registry(registry),
                (_, Some(git)) => Source::Git(git),
                _ => Source::Upstream,
            },
        };
        match &source {
            Source::Git(url) if url.trim().is_empty() || url.contains(char::is_whitespace) => {
                bail!(
                    "`{url}` is not a git URL: pass --phurax-git https://git.corp.example/mirrors/phurax"
                )
            }
            // Cargo.toml is committed.
            Source::Git(url) if git_url_credentials(url) => {
                bail!(
                    "the git URL holds credentials (a password or token before `@`): leave them \
                     out and let git's credential helper answer (an ssh user name such as \
                     ssh://git@host/repo is fine)"
                )
            }
            Source::Registry(name)
                if name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
            {
                bail!(
                    "`{name}` is not a registry name: pass the name from [registries] in .cargo/config.toml, e.g. --phurax-registry corp"
                )
            }
            _ => {}
        }
        Ok(source)
    }
}

/// Whether a git URL carries credentials: any user info in an http(s) or
/// other URL (`https://TOKEN@host/…` is a token, as is `user:pass@`), a
/// password in an ssh URL, or a URL without a scheme that has an `@`
/// (cargo needs a scheme anyway).
fn git_url_credentials(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.contains('@');
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let Some((userinfo, _)) = authority.rsplit_once('@') else {
        return false;
    };
    let ssh = matches!(
        scheme.to_ascii_lowercase().as_str(),
        "ssh" | "git+ssh" | "ssh+git"
    );
    !ssh || userinfo.contains(':') || userinfo.contains('%')
}

/// The commit cargo-phurax was built from; none in a build from a package.
const BUILT_FROM: Option<&str> = option_env!("PHURAX_GIT_REV");

fn phurax_dependency(source: &Source, rev: Option<&str>, features: &[&str]) -> Result<String> {
    let mut table = InlineTable::new();
    match source {
        Source::Path(p) => {
            let abs = p
                .canonicalize()
                .with_context(|| format!("{} does not exist", p.display()))?;
            let crate_dir = if abs.join("crates/phurax").is_dir() {
                abs.join("crates/phurax")
            } else {
                abs
            };
            table.insert("path", Value::from(crate_dir.display().to_string()));
        }
        Source::Upstream => {
            if let Some(rev) = rev {
                table.insert("git", Value::from(GIT_URL));
                table.insert("rev", Value::from(rev));
            } else {
                table.insert("version", Value::from(env!("CARGO_PKG_VERSION")));
            }
        }
        Source::Git(url) => {
            table.insert("git", Value::from(url.as_str()));
        }
        Source::Registry(name) => {
            table.insert("version", Value::from(env!("CARGO_PKG_VERSION")));
            table.insert("registry", Value::from(name.as_str()));
        }
    }
    if !features.is_empty() {
        table.insert(
            "features",
            Value::Array(features.iter().copied().collect::<Array>()),
        );
    }
    Ok(table.to_string())
}

/// `cargo-phurax skill`.
fn install_skill(global: bool, dir: Option<&Path>) -> Result<()> {
    for skills in skill::skills_dirs(global, dir)? {
        println!(
            "Installed the Phurax skill in {} ({} files).",
            skill::install(&skills)?.display(),
            skill::FILES.len()
        );
    }
    println!(
        "Agents that read skills from there now know how to build with Phurax; run the command \
         again after updating cargo-phurax."
    );
    Ok(())
}

fn new_project(name: &str, ext: &[String], source: &Source) -> Result<()> {
    if !valid_name(name) {
        bail!(
            "`{name}` is not a valid package name (letters, digits, `-`, `_`; starts with a letter)"
        );
    }
    let dir = Path::new(name);
    if dir.exists() {
        bail!("{} already exists", dir.display());
    }
    fsx::create_dir_all(dir.join("src"))?;
    fsx::create_dir_all(dir.join("tests"))?;
    let manifest = format!(
        r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
phurax = {dep}
serde = {{ version = "1", features = ["derive"] }}

[dev-dependencies]
phurax = {dev_dep}
reqwest = {{ version = "0.13", default-features = false, features = ["json", "rustls"] }}
serde_json = "1"
"#,
        dep = phurax_dependency(source, BUILT_FROM, &[])?,
        dev_dep = phurax_dependency(source, BUILT_FROM, &["testing"])?,
    );
    fsx::write(dir.join("Cargo.toml"), manifest)?;
    fsx::write(
        dir.join("src/main.rs"),
        include_str!("../templates/main.rs"),
    )?;
    fsx::write(
        dir.join("tests/api.rs"),
        include_str!("../templates/api_test.rs"),
    )?;
    fsx::write(
        dir.join("phurax.toml"),
        include_str!("../templates/phurax.toml").replace("{{name}}", name),
    )?;
    fsx::write(
        dir.join("AGENTS.md"),
        include_str!("../templates/AGENTS.md"),
    )?;
    // Claude Code reads CLAUDE.md; one source for all agents.
    fsx::write(dir.join("CLAUDE.md"), "@AGENTS.md\n")?;
    for skills in skill::DIRS {
        skill::install(&dir.join(skills))?;
    }
    fsx::write(
        dir.join(".gitignore"),
        include_str!("../templates/gitignore"),
    )?;
    // Keeps target/, .env and the private keys of `cargo-phurax pki` out of
    // Docker build contexts (`COPY . .`).
    fsx::write(
        dir.join(".dockerignore"),
        include_str!("../templates/dockerignore"),
    )?;
    if !ext.is_empty() {
        add(dir, ext)?;
    }
    println!(
        "Created {name}.\n\n  cd {name}\n  cargo-phurax dev\n\nThen open http://127.0.0.1:8080/hello/world\n\n\
         Coding agents: AGENTS.md and the Phurax skill are in the project (Claude Code, Codex);\n\
         `cargo-phurax verify` checks their work."
    );
    Ok(())
}

/// Database features of `phurax`: an application enables one.
const DATABASES: &[&str] = &[
    "postgres",
    "mysql",
    "sqlite",
    "mssql",
    "oracle",
    "mongodb",
    "cassandra",
];

/// Adds `wanted` to the features of a `phurax` dependency. A database
/// feature replaces another database feature (an application uses one);
/// returns the replaced ones.
fn set_features(item: &mut Item, wanted: &[&str]) -> Result<Vec<String>> {
    if let Some(s) = item.as_str() {
        let mut t = InlineTable::new();
        t.insert("version", Value::from(s));
        *item = Item::Value(Value::InlineTable(t));
    }
    let table = item
        .as_table_like_mut()
        .context("unexpected form of the phurax dependency")?;
    let mut features: BTreeSet<String> = table
        .get("features")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let mut replaced = Vec::new();
    if wanted.iter().any(|w| DATABASES.contains(w)) {
        for db in DATABASES {
            if !wanted.contains(db) && features.remove(*db) {
                replaced.push(db.to_string());
            }
        }
    }
    features.extend(wanted.iter().map(|s| s.to_string()));
    table.insert(
        "features",
        Item::Value(Value::Array(features.iter().map(String::as_str).collect())),
    );
    Ok(replaced)
}

fn add(dir: &Path, names: &[String]) -> Result<()> {
    let path = fsx::checkout_file(dir, "Cargo.toml")?
        .with_context(|| format!("no Cargo.toml in {}", dir.display()))?;
    let text = fsx::read_checkout(&path)?;
    let mut doc: DocumentMut = text.parse()?;
    for name in names {
        let ext = EXTENSIONS
            .iter()
            .find(|e| e.name == name)
            .with_context(|| format!("unknown extension `{name}` (see `cargo-phurax list`)"))?;
        let mut replaced = BTreeSet::new();
        for section in ["dependencies", "dev-dependencies"] {
            if let Some(item) = doc.get_mut(section).and_then(|d| d.get_mut("phurax")) {
                replaced.extend(set_features(item, ext.features)?);
            }
        }
        for old in &replaced {
            println!(
                "replaced {old} by {}: an application uses one database (move its tables and \
                 migrations yourself)",
                ext.name
            );
        }
        if doc
            .get("dependencies")
            .and_then(|d| d.get("phurax"))
            .is_none()
        {
            bail!("Cargo.toml has no `phurax` dependency");
        }
        for (dep, spec) in ext.deps {
            let deps = doc["dependencies"]
                .as_table_like_mut()
                .context("[dependencies] is not a table")?;
            if deps.get(dep).is_none() {
                let value: Value = spec.parse()?;
                deps.insert(dep, Item::Value(value));
            }
        }
        // SQL and CQL schemas; MongoDB creates collections on first use.
        if DATABASES.contains(&ext.name) && ext.name != "mongodb" {
            fsx::create_dir_all(dir.join("migrations"))?;
        }
        println!("added {} – {}", ext.name, ext.about);
    }
    fsx::write(&path, doc.to_string())?;
    Ok(())
}

/// Builds the package and returns the path of its binary.
fn build(bin: Option<&str>) -> Result<Option<PathBuf>> {
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.args(["build", "--message-format=json-render-diagnostics"]);
    if let Some(b) = bin {
        cmd.args(["--bin", b]);
    }
    let out = cmd
        .stderr(Stdio::inherit())
        .output()
        .context("cannot run cargo")?;
    if !out.status.success() {
        return Ok(None);
    }
    let mut exe = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Ok(msg) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if msg["reason"] == "compiler-artifact"
            && msg["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|v| v == "bin"))
            && let Some(path) = msg["executable"].as_str()
        {
            exe = Some(PathBuf::from(path));
        }
    }
    exe.map(Some).context("the package has no binary target")
}

fn stop(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

enum DevEvent {
    Changed,
    Restart,
    Quit,
}

fn dev(bin: Option<&str>) -> Result<()> {
    let (tx, rx) = mpsc::channel::<DevEvent>();
    let (ftx, frx) = mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = notify::recommended_watcher(ftx)?;
    for p in [
        "src",
        "migrations",
        "templates",
        "static",
        "phurax.toml",
        "Cargo.toml",
    ] {
        let path = Path::new(p);
        if path.exists() {
            use notify::Watcher;
            watcher.watch(path, notify::RecursiveMode::Recursive)?;
        }
    }
    let changes = tx.clone();
    std::thread::spawn(move || {
        for ev in frx.into_iter().flatten() {
            if matches!(ev.kind, notify::EventKind::Access(_)) {
                continue;
            }
            if changes.send(DevEvent::Changed).is_err() {
                break;
            }
        }
    });
    let keys = tx;
    std::thread::spawn(move || {
        for line in std::io::stdin()
            .lock()
            .lines()
            .map_while(std::result::Result::ok)
        {
            let ev = match line.trim() {
                "q" => DevEvent::Quit,
                "r" | "s" | "" => DevEvent::Restart,
                _ => continue,
            };
            if keys.send(ev).is_err() {
                break;
            }
        }
    });

    println!("phurax dev mode – Enter or r: restart, q: quit");
    let mut child: Option<Child> = None;
    loop {
        match build(bin)? {
            Some(exe) => {
                if let Some(mut c) = child.take() {
                    stop(&mut c);
                }
                child = Some(
                    Command::new(&exe)
                        .env("PHURAX_PROFILE", "dev")
                        .spawn()
                        .with_context(|| format!("cannot start {}", exe.display()))?,
                );
            }
            None => eprintln!("build failed – the previous version keeps running"),
        }
        // Wait for the next event, then debounce bursts of file events.
        let first = rx.recv()?;
        if matches!(first, DevEvent::Quit) {
            break;
        }
        let deadline = Instant::now() + Duration::from_millis(300);
        while let Ok(ev) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            if matches!(ev, DevEvent::Quit) {
                if let Some(mut c) = child.take() {
                    stop(&mut c);
                }
                return Ok(());
            }
        }
        println!("change detected – rebuilding");
    }
    if let Some(mut c) = child.take() {
        stop(&mut c);
    }
    Ok(())
}

/// A file name the application may ask for: `shop.v1.proto`.
fn proto_file_name(name: &str) -> bool {
    name.ends_with(".proto")
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

fn proto(output: &Path) -> Result<()> {
    let exe = build(None)?.context("build failed")?;
    let out = Command::new(exe).env("PHURAX_PRINT_ROUTES", "1").output()?;
    if !out.status.success() {
        bail!("the application could not list its services");
    }
    let all: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let files = all["proto"].as_object().cloned().unwrap_or_default();
    if files.is_empty() {
        bail!(
            "the application has no gRPC services: add the extension (`cargo-phurax add grpc`) and a \
             #[grpc(\"package.Service\")] impl block with #[rpc] methods"
        );
    }
    fsx::create_dir_all(output)?;
    for (name, content) in &files {
        if !proto_file_name(name) {
            bail!("refusing to write `{name}`: not a .proto file name");
        }
        let path = output.join(name);
        fsx::write(&path, content.as_str().unwrap_or_default())?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

fn cbom(output: &Path, profile: &str, check: bool) -> Result<()> {
    if !matches!(profile, "dev" | "test" | "prod") {
        bail!("--profile is dev, test or prod");
    }
    let (name, version, _) = kube::project(Path::new("."))?;
    let components = crypto_components(profile)?;
    let text = cbom_text(&name, &version, components.clone())?;
    fsx::write(output, &text.0)?;
    print!("{}", text.1);
    println!("wrote {}", output.display());
    if check {
        quantum_gate(&components)?;
    }
    Ok(())
}

/// What the application reports about itself for a profile.
fn app_report(profile: &str) -> Result<serde_json::Value> {
    let exe = build(None)?.context("build failed")?;
    let out = Command::new(exe)
        .env("PHURAX_PRINT_ROUTES", "1")
        .env("PHURAX_PROFILE", profile)
        .output()?;
    if !out.status.success() {
        bail!("the application could not report on itself");
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

/// The crypto inventory the application reports for a profile.
fn crypto_components(profile: &str) -> Result<Vec<serde_json::Value>> {
    let report = app_report(profile)?;
    let Some(components) = report["crypto"].as_array().cloned() else {
        bail!("this version of phurax reports no crypto inventory: update the phurax dependency");
    };
    Ok(components)
}

fn property(c: &serde_json::Value, key: &str) -> String {
    c["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["name"] == key)
        .and_then(|p| p["value"].as_str())
        .unwrap_or_default()
        .to_string()
}

/// How an asset stands: `ok`, `FIX` (this application can replace it),
/// `WAIT` (no replacement yet), `EXT` (others decide), `ACCEPTED`, or `WEAK`
/// (an older phurax that does not say).
fn quantum_status(c: &serde_json::Value) -> &'static str {
    if property(c, "phurax:quantum-safe") == "true" {
        return "ok";
    }
    if !property(c, "phurax:accepted").is_empty() {
        return "ACCEPTED";
    }
    match property(c, "phurax:migration").as_str() {
        "fix" => "FIX",
        "waiting" => "WAIT",
        "external" => "EXT",
        _ => "WEAK",
    }
}

/// The quantum-readiness gate: fails on what this application could
/// replace now and has not accepted keeping.
fn quantum_gate(components: &[serde_json::Value]) -> Result<()> {
    let (report, blocking) = quantum_report(components);
    print!("{report}");
    if blocking > 0 {
        bail!(
            "{blocking} quantum-vulnerable asset(s) this application can replace: do what FIX \
             says, or accept one with a reason under [crypto.accept] (key: its source)"
        );
    }
    Ok(())
}

fn quantum_report(components: &[serde_json::Value]) -> (String, usize) {
    // One line per status, source and note: the TLS policy covers several
    // key exchange groups.
    let mut lines: Vec<(&str, String, String, Vec<String>)> = Vec::new();
    let mut blocking = 0;
    for c in components {
        let status = quantum_status(c);
        let name = term::safe(c["name"].as_str().unwrap_or_default());
        let source = term::safe(&property(c, "phurax:source"));
        let note = match status {
            "ok" => continue,
            "ACCEPTED" => format!("accepted: {}", term::safe(&property(c, "phurax:accepted"))),
            "WEAK" => "no migration data: update the phurax dependency".to_string(),
            _ => term::safe(&property(c, "phurax:migration-note")),
        };
        if matches!(status, "FIX" | "WEAK") {
            blocking += 1;
        }
        match lines
            .iter_mut()
            .find(|(st, so, n, _)| *st == status && *so == source && *n == note)
        {
            Some(line) => line.3.push(name),
            None => lines.push((status, source, note, vec![name])),
        }
    }
    let mut out = String::new();
    for (status, source, note, names) in &lines {
        out.push_str(&format!(
            "  {status:<8} {} [{source}] — {note}\n",
            names.join(", ")
        ));
    }
    if out.is_empty() {
        out.push_str("Every algorithm withstands a quantum computer.\n");
    } else {
        out.insert_str(0, "Quantum readiness:\n");
    }
    (out, blocking)
}

/// The CBOM file and a summary for the terminal.
fn cbom_text(
    name: &str,
    version: &str,
    components: Vec<serde_json::Value>,
) -> Result<(String, String)> {
    let mut table = String::new();
    let mut broken = 0;
    for c in &components {
        let status = quantum_status(c);
        if status != "ok" {
            broken += 1;
        }
        table.push_str(&format!(
            "  {status:<8} {} — {}\n",
            term::safe(c["name"].as_str().unwrap_or_default()),
            term::safe(&property(c, "phurax:purpose"))
        ));
    }
    table.push_str(&format!(
        "{} assets, {broken} not quantum-safe (FIX: this application can replace it; WAIT: no \
         post-quantum replacement yet; EXT: others decide). `cargo-phurax verify --quantum` \
         fails on FIX.\n",
        components.len()
    ));
    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid_v4()?),
        "version": 1,
        "metadata": {
            "component": { "type": "application", "name": name, "version": version },
            "tools": { "components": [{ "type": "application", "name": "cargo-phurax", "version": env!("CARGO_PKG_VERSION") }] },
        },
        "components": components,
    });
    Ok((serde_json::to_string_pretty(&bom)?, table))
}

fn aibom(output: &Path, profile: &str, check: bool) -> Result<()> {
    if !matches!(profile, "dev" | "test" | "prod") {
        bail!("--profile is dev, test or prod");
    }
    let (name, version, _) = kube::project(Path::new("."))?;
    let report = app_report(profile)?;
    let (bom, text, errors) = aibom_text(&name, &version, &report["ai"])?;
    fsx::write(output, bom)?;
    print!("{text}");
    println!("wrote {}", output.display());
    if check && errors > 0 {
        bail!("{errors} finding(s) to fix before the review (or the release)");
    }
    Ok(())
}

/// The AI-BOM and its summary from the application's `ai` report: (BOM,
/// text, number of errors).
fn aibom_text(
    name: &str,
    version: &str,
    ai: &serde_json::Value,
) -> Result<(String, String, usize)> {
    if ai.is_null() {
        bail!("the application reports no AI use: it has no `llm` feature (or an older phurax)");
    }
    if let Some(e) = ai["error"].as_str() {
        bail!("the [llm] configuration does not load: {e}");
    }
    let components = ai["components"].as_array().cloned().unwrap_or_default();
    let mut text = String::new();
    for c in &components {
        let kind = match c["type"].as_str() {
            Some("machine-learning-model") => "model",
            _ => c["bom-ref"]
                .as_str()
                .and_then(|r| r.split(':').next())
                .unwrap_or("component"),
        };
        let detail = match kind {
            "model" => format!(
                "{} ({})",
                term::safe(c["name"].as_str().unwrap_or_default()),
                term::safe(c["group"].as_str().unwrap_or_default())
            ),
            "purpose" => format!("risk {}", term::safe(&property(c, "phurax:risk"))),
            _ => String::new(),
        };
        let reference = c["bom-ref"].as_str().unwrap_or_default();
        let label = term::safe(reference.split_once(':').map_or(reference, |(_, n)| n));
        let kind = term::safe(kind);
        text.push_str(&format!("  {kind:<8} {label:<24} {detail}\n"));
    }
    let mut errors = 0;
    for f in ai["findings"].as_array().into_iter().flatten() {
        let level = if f["level"] == "error" {
            errors += 1;
            "ERROR"
        } else {
            "note"
        };
        text.push_str(&format!(
            "  {level:<8} {}: {}\n",
            term::safe(f["subject"].as_str().unwrap_or_default()),
            term::safe(f["message"].as_str().unwrap_or_default())
        ));
    }
    text.push_str(&format!(
        "{} components, {errors} finding(s) to fix. Every model call is an audit event; with \
         `audit-trail` the records are signed.\n",
        components.len()
    ));
    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid_v4()?),
        "version": 1,
        "metadata": {
            "component": { "type": "application", "name": name, "version": version, "bom-ref": "application" },
            "tools": { "components": [{ "type": "application", "name": "cargo-phurax", "version": env!("CARGO_PKG_VERSION") }] },
        },
        "components": components,
        "dependencies": ai["dependencies"],
    });
    Ok((serde_json::to_string_pretty(&bom)?, text, errors))
}

fn third_parties(output: &Path, profile: &str, check: bool) -> Result<()> {
    if !matches!(profile, "dev" | "test" | "prod") {
        bail!("--profile is dev, test or prod");
    }
    let (name, version, _) = kube::project(Path::new("."))?;
    let report = app_report(profile)?;
    let (bom, text, errors) = third_parties_text(&name, &version, &report["third_parties"])?;
    fsx::write(output, bom)?;
    print!("{text}");
    println!("wrote {}", output.display());
    if check && errors > 0 {
        bail!("{errors} finding(s) to fix before the review (or the release)");
    }
    Ok(())
}

/// The register and its summary from the application's `third_parties`
/// report: (BOM, text, number of errors).
fn third_parties_text(
    name: &str,
    version: &str,
    report: &serde_json::Value,
) -> Result<(String, String, usize)> {
    if report.is_null() {
        bail!("this version of phurax reports no third parties: update the phurax dependency");
    }
    if let Some(e) = report["error"].as_str() {
        bail!("the configuration does not load: {e}");
    }
    let services = report["services"].as_array().cloned().unwrap_or_default();
    let mut text = format!(
        "  {:<10} {:<32} {:<24} {:<8} {}\n",
        "KIND", "HOST", "PROVIDER", "CRITICAL", "SOURCE"
    );
    for s in &services {
        text.push_str(&format!(
            "  {:<10} {:<32} {:<24} {:<8} {}\n",
            term::safe(s["group"].as_str().unwrap_or_default()),
            term::safe(s["name"].as_str().unwrap_or_default()),
            term::safe(s["provider"]["name"].as_str().unwrap_or("?")),
            if property(s, "phurax:critical") == "true" {
                "yes"
            } else {
                ""
            },
            term::safe(&property(s, "phurax:source")),
        ));
    }
    let mut errors = 0;
    for f in report["findings"].as_array().into_iter().flatten() {
        let level = if f["level"] == "error" {
            errors += 1;
            "ERROR"
        } else {
            "note"
        };
        text.push_str(&format!(
            "  {level:<8} {}: {}\n",
            term::safe(f["subject"].as_str().unwrap_or_default()),
            term::safe(f["message"].as_str().unwrap_or_default())
        ));
    }
    text.push_str(&format!(
        "{} connection(s) to third parties, {errors} finding(s) to fix.\n",
        services.len()
    ));
    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid_v4()?),
        "version": 1,
        "metadata": {
            "component": { "type": "application", "name": name, "version": version, "bom-ref": "application" },
            "tools": { "components": [{ "type": "application", "name": "cargo-phurax", "version": env!("CARGO_PKG_VERSION") }] },
        },
        "services": services,
        "dependencies": [{
            "ref": "application",
            "dependsOn": services.iter().filter_map(|s| s["bom-ref"].as_str()).collect::<Vec<_>>(),
        }],
    });
    Ok((serde_json::to_string_pretty(&bom)?, text, errors))
}

fn threat_model(output: Option<PathBuf>, profile: &str, format: &str, check: bool) -> Result<()> {
    if !matches!(profile, "dev" | "test" | "prod") {
        bail!("--profile is dev, test or prod");
    }
    let (name, version, _) = kube::project(Path::new("."))?;
    let report = app_report(profile)?;
    let facts = threat_model::Facts::from_report(&report)?;
    let threats = threat_model::threats(&facts);
    let (text, default) = if format == "json" {
        let json = threat_model::to_json(&name, &version, &facts, &threats);
        (serde_json::to_string_pretty(&json)?, "threat-model.json")
    } else {
        (
            threat_model::to_markdown(&name, &version, &facts, &threats),
            "threat-model.md",
        )
    };
    let output = output.unwrap_or_else(|| PathBuf::from(default));
    fsx::write(&output, text)?;
    print!("{}", threat_model::summary(&threats));
    println!("wrote {}", output.display());
    let blocking = threat_model::blocking(&threats);
    if check && blocking > 0 {
        bail!("{blocking} open threat(s) rated high: apply the fix each one names");
    }
    Ok(())
}

/// How `cargo-phurax api-diff` prints its report.
#[derive(Clone, Copy, clap::ValueEnum)]
enum DiffFormat {
    /// Grouped by category, for people.
    Text,
    /// For tools.
    Json,
}

fn check_profile(profile: &str) -> Result<()> {
    if !matches!(profile, "dev" | "test" | "prod") {
        bail!("--profile is dev, test or prod");
    }
    Ok(())
}

/// `cargo-phurax api-diff --save FILE`.
fn api_snapshot(file: &Path, profile: &str) -> Result<()> {
    check_profile(profile)?;
    let report = app_report(profile)?;
    let snap = api_diff::snapshot(&report, profile);
    fsx::write(file, serde_json::to_string_pretty(&snap)? + "\n")?;
    let count = |key: &str| snap[key].as_array().map_or(0, Vec::len);
    println!(
        "wrote {}: {} endpoint(s), {} MCP tool(s), {} GraphQL field(s); {}",
        file.display(),
        count("routes"),
        count("tools"),
        count("graphql"),
        if snap["openapi"].is_object() {
            "with the OpenAPI document (request and response schemas are compared)"
        } else {
            "without an OpenAPI document (add the `openapi` extension to compare request and \
             response schemas)"
        }
    );
    Ok(())
}

/// `cargo-phurax api-diff --base FILE`.
fn api_diff(base: &Path, profile: &str, check: bool, format: DiffFormat) -> Result<()> {
    check_profile(profile)?;
    let name = base.display().to_string();
    let text = fs::read_to_string(base).with_context(|| {
        format!(
            "cannot read {name}: write a baseline first with `cargo-phurax api-diff --save {name}`"
        )
    })?;
    let old: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("{name} is not JSON"))?;
    api_diff::check_snapshot(&old, &name)?;
    let report = app_report(profile)?;
    let result = api_diff::Report {
        changes: api_diff::diff(&old, &api_diff::snapshot(&report, profile)),
        accept: api_diff::accepted(&report["api_diff"])?,
    };
    match format {
        DiffFormat::Text => {
            if let Some(note) = api_diff::profile_note(&name, &old, profile) {
                println!("{note}");
            }
            print!("{}", result.text(&name));
        }
        DiffFormat::Json => println!("{}", api_diff::json_text(&result.json(&name))?),
    }
    let failing = result.failing();
    if check && failing > 0 {
        bail!(
            "{failing} change(s) widen access or break clients: undo them, or accept each with \
             a reason under [api_diff.accept] in phurax.toml (key: the id with its #digest, as \
             printed above), e.g.\n\n  \
             [api_diff.accept]\n  \"{}\" = \"why it is intended\"\n\nand save a new baseline \
             once it is released (`cargo-phurax api-diff --save {name}`)",
            result
                .changes
                .iter()
                .find(|c| c.category.fails() && !result.accept.contains_key(&c.key()))
                .map(|c| c.key())
                .unwrap_or_default()
        );
    }
    if check && result.fails_check() {
        bail!(
            "{} [api_diff.accept] entr(ies) in phurax.toml match no change: remove them (listed \
             above as stale). A stale acceptance would accept the same change again, without a \
             new review, if it came back later",
            result.unused().len()
        );
    }
    Ok(())
}

fn data_map(output: Option<PathBuf>, profile: &str, format: &str, check: bool) -> Result<()> {
    if !matches!(profile, "dev" | "test" | "prod") {
        bail!("--profile is dev, test or prod");
    }
    if !matches!(format, "md" | "json") {
        bail!("--format is md or json");
    }
    let output = output.unwrap_or_else(|| PathBuf::from(format!("data-map.{format}")));
    let (name, version, _) = kube::project(Path::new("."))?;
    let report = app_report(profile)?;
    let (map, findings) = data_map::build(&name, &version, profile, &report)?;
    let text = match format {
        "json" => serde_json::to_string_pretty(&map)?,
        _ => data_map::markdown(&map),
    };
    fsx::write(&output, text)?;
    print!("{}", data_map::summary(&map, &findings));
    println!("wrote {}", output.display());
    let errors = findings.iter().filter(|f| f.level == "error").count();
    if check && errors > 0 {
        bail!("{errors} finding(s) to fix before the review (or the release)");
    }
    Ok(())
}

/// A random UUID (version 4) for the BOM's serial number.
fn uuid_v4() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// What the application exposes, as it reports it itself (JSON).
fn route_report() -> Result<String> {
    let exe = build(None)?.context("build failed")?;
    let out = Command::new(exe).env("PHURAX_PRINT_ROUTES", "1").output()?;
    if !out.status.success() {
        bail!("the application could not list its routes");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Warnings for deprecated endpoints whose sunset date is past or less than
/// 30 days after `now` (Unix seconds) while the endpoint still exists.
fn sunset_warnings(report: &serde_json::Value, now: i64) -> Vec<String> {
    const SOON: i64 = 30 * 86_400;
    let Some(routes) = report["routes"].as_array() else {
        return Vec::new();
    };
    routes
        .iter()
        .filter_map(|r| {
            let dep = &r["deprecation"];
            let sunset_unix = dep["sunset_unix"].as_i64()?;
            let sunset = dep["sunset"].as_str().unwrap_or("?");
            let route = format!(
                "{} {} ({})",
                r["method"].as_str().unwrap_or("?"),
                r["path"].as_str().unwrap_or("?"),
                r["handler"].as_str().unwrap_or("?")
            );
            if sunset_unix <= now {
                Some(format!(
                    "{route}: sunset {sunset} has passed; remove the endpoint (or move the date if callers still need it)"
                ))
            } else if sunset_unix - now <= SOON {
                let days = (sunset_unix - now + 86_399) / 86_400;
                Some(format!(
                    "{route}: sunset {sunset} is in {days} day(s); check who still calls it (log target phurax::deprecation)"
                ))
            } else {
                None
            }
        })
        .collect()
}

/// The public entries of a route report: `METHOD path (handler)`.
fn public_entries(report: &serde_json::Value) -> Vec<String> {
    let list = |key: &str| report[key].as_array().cloned().unwrap_or_default();
    let routes = match report {
        serde_json::Value::Array(a) => a.clone(),
        _ => list("routes"),
    };
    let public = |v: &&serde_json::Value| v["access"]["kind"] == "public";
    let text = |v: &serde_json::Value, key: &str| v[key].as_str().unwrap_or("?").to_string();
    let mut out: Vec<String> = routes
        .iter()
        .filter(public)
        .map(|r| {
            format!(
                "{} {} ({})",
                text(r, "method"),
                text(r, "path"),
                text(r, "handler")
            )
        })
        .collect();
    for (key, label, name) in [
        ("graphql", "GRAPHQL", "name"),
        ("tools", "TOOL", "name"),
        ("resources", "RESOURCE", "uri"),
        ("prompts", "PROMPT", "name"),
    ] {
        out.extend(
            list(key)
                .iter()
                .filter(public)
                .map(|t| format!("{label} {} ({})", text(t, name), text(t, "handler"))),
        );
    }
    out
}

/// One gate for "is this done?": format, lints, tests, access rules.
fn verify(quantum: bool) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let steps: [(&str, &[&str], &str); 3] = [
        (
            "format",
            &["fmt", "--all", "--", "--check"],
            "run `cargo fmt --all` (missing rustfmt: `rustup component add rustfmt`)",
        ),
        (
            "lints",
            &["clippy", "--all-targets", "--", "-D", "warnings"],
            "fix the warnings above; do not silence them with #[allow] unless the code is right \
             (missing clippy: `rustup component add clippy`)",
        ),
        (
            "tests",
            &["test"],
            "fix the failing tests above (tests of extensions with Dev Services need Docker)",
        ),
    ];
    for (name, args, fix) in steps {
        println!("==> {name}: cargo {}", args.join(" "));
        let status = Command::new(&cargo)
            .args(args)
            .status()
            .context("cannot run cargo")?;
        if !status.success() {
            bail!("verify failed at `{name}`: {fix}");
        }
    }
    println!("==> access rules");
    let report: serde_json::Value = serde_json::from_str(&route_report()?)?;
    let count = |key: &str| report[key].as_array().map_or(0, Vec::len);
    let endpoints = match &report {
        serde_json::Value::Array(a) => a.len(),
        _ => count("routes"),
    };
    let public = public_entries(&report);
    println!(
        "{endpoints} endpoints, {} tools, {} consumers, {} jobs; every one declares its access rule.",
        count("tools"),
        count("consumers"),
        count("jobs")
    );
    if public.is_empty() {
        println!("Nothing is public.");
    } else {
        println!(
            "{} public (callable without a login). Each must be public on purpose:",
            public.len()
        );
        for entry in &public {
            println!("  PUBLIC {entry}");
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    let sunsets = sunset_warnings(&report, now);
    if !sunsets.is_empty() {
        println!("==> deprecated endpoints");
        for w in &sunsets {
            println!("  warning: {w}");
        }
    }
    if quantum {
        println!("==> quantum readiness (prod configuration)");
        quantum_gate(&crypto_components("prod")?)?;
    }
    println!("\nverify passed");
    Ok(())
}

/// `  [deprecated since …, sunset …]` for `cargo-phurax routes`.
fn deprecation_note(dep: &serde_json::Value) -> String {
    let Some(since) = dep["since"].as_str() else {
        return String::new();
    };
    match dep["sunset"].as_str() {
        Some(sunset) => format!("  [deprecated since {since}, sunset {sunset}]"),
        None => format!("  [deprecated since {since}]"),
    }
}

fn routes(json: bool) -> Result<()> {
    let text = route_report()?;
    if json {
        print!("{text}");
        return Ok(());
    }
    let all: serde_json::Value = serde_json::from_str(&text)?;
    // Older applications print only the route array.
    let jobs = all["jobs"].as_array().cloned().unwrap_or_default();
    let list = |k: &str| all[k].as_array().cloned().unwrap_or_default();
    let (routes, tools, resources, prompts, consumers) = match &all {
        serde_json::Value::Array(a) => (a.clone(), vec![], vec![], vec![], vec![]),
        _ => (
            list("routes"),
            list("tools"),
            list("resources"),
            list("prompts"),
            list("consumers"),
        ),
    };
    let access_of = |v: &serde_json::Value| {
        if v["access"]["kind"] == "public" {
            "PUBLIC".to_string()
        } else {
            v["access_text"].as_str().unwrap_or("?").to_string()
        }
    };
    let mut public = 0;
    for r in &routes {
        let access = match r["access"]["kind"].as_str() {
            Some("public") => {
                public += 1;
                "PUBLIC".to_string()
            }
            Some(kind @ ("roles" | "permissions")) => format!(
                "{kind}: {}",
                r["access"]["values"]
                    .as_array()
                    .map(|a| a
                        .iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", "))
                    .unwrap_or_default()
            ),
            Some("signed_url") => "signed URL".to_string(),
            Some(other) => other.to_string(),
            None => "?".into(),
        };
        println!(
            "{:<7} {:<40} {:<24} {}{}{}{}",
            r["method"].as_str().unwrap_or(""),
            r["path"].as_str().unwrap_or(""),
            access,
            r["handler"].as_str().unwrap_or(""),
            if r["audited"] == true {
                "  [audited]"
            } else {
                ""
            },
            r["rate_limit"]
                .as_str()
                .map(|l| format!("  [limit {l}]"))
                .unwrap_or_default(),
            deprecation_note(&r["deprecation"])
        );
    }
    println!("\n{} endpoints, {public} public", routes.len());
    if !tools.is_empty() {
        println!("\nMCP tools");
        let mut public_tools = 0;
        for t in &tools {
            let access = if t["access"]["kind"] == "public" {
                public_tools += 1;
                "PUBLIC".to_string()
            } else {
                t["access_text"].as_str().unwrap_or("?").to_string()
            };
            let kind = if t["destructive"] == true {
                "  [destructive]"
            } else if t["read_only"] == true {
                "  [read-only]"
            } else {
                ""
            };
            println!(
                "TOOL    {:<40} {:<24} {}{kind}",
                t["name"].as_str().unwrap_or(""),
                access,
                t["handler"].as_str().unwrap_or("")
            );
        }
        println!("\n{} tools, {public_tools} public", tools.len());
    }
    let graphql = list("graphql");
    if !graphql.is_empty() {
        println!("\nGraphQL fields");
        for f in &graphql {
            println!(
                "{:<7} {:<40} {:<24} {}",
                f["operation"].as_str().unwrap_or("").to_uppercase(),
                f["name"].as_str().unwrap_or(""),
                access_of(f),
                f["handler"].as_str().unwrap_or("")
            );
        }
    }
    if !resources.is_empty() || !prompts.is_empty() {
        println!("\nMCP resources and prompts");
        for r in &resources {
            println!(
                "RESOURCE {:<39} {:<24} {}",
                r["uri"].as_str().unwrap_or(""),
                access_of(r),
                r["handler"].as_str().unwrap_or("")
            );
        }
        for p in &prompts {
            println!(
                "PROMPT  {:<40} {:<24} {}",
                p["name"].as_str().unwrap_or(""),
                access_of(p),
                p["handler"].as_str().unwrap_or("")
            );
        }
    }
    if !consumers.is_empty() {
        println!("\nMessage consumers");
        for c in &consumers {
            println!(
                "CONSUME {:<40} {:<24} {}",
                c["topic"].as_str().unwrap_or(""),
                c["group"]
                    .as_str()
                    .map(|g| format!("group {g}"))
                    .unwrap_or_else(|| "default group".into()),
                c["handler"].as_str().unwrap_or("")
            );
        }
    }
    if !jobs.is_empty() {
        println!("\nScheduled jobs");
        for j in &jobs {
            println!(
                "JOB     {:<40} {:<24} {}",
                j["name"].as_str().unwrap_or(""),
                j["schedule"].as_str().unwrap_or(""),
                j["handler"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

/// `cargo metadata --format-version 1 <args>` for the project in the
/// current directory: started outside the project, so that nothing in its
/// cargo configuration runs (see `isolate`), or with `checkout_config` in
/// the project as cargo would by itself. Returns the JSON.
fn cargo_metadata(args: &[&str], checkout_config: bool) -> Result<Vec<u8>> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    let home = isolate::cargo_home();
    let mut all = vec!["metadata", "--format-version", "1"];
    all.extend_from_slice(args);
    // Every file cargo reads is checked first, also with the project's
    // configuration: trusting it is no reason to read files outside.
    let dir = isolate::manifest_dir(&cwd)?;
    isolate::check_workspace(&dir)?;
    let (mut cmd, hint) = if checkout_config {
        let mut cmd = isolate::cargo_in_checkout();
        cmd.args(&all);
        (cmd, String::new())
    } else {
        let hint = isolate::config_hint(&isolate::project_configs(&dir, home.as_deref()));
        (isolate::cargo_outside(&dir, home.as_deref(), &all), hint)
    };
    let out = cmd
        .stderr(Stdio::piped())
        .output()
        .context("cannot run cargo metadata")?;
    if !out.status.success() {
        bail!(
            "{}{hint}",
            cargo_failure(&String::from_utf8_lossy(&out.stderr), &all)
        );
    }
    Ok(out.stdout)
}

/// What a failed cargo run is reported as: cargo's first `error:` line,
/// never the rest. Below it cargo quotes the files it read (the line of a
/// manifest or lockfile that is no valid TOML), and a file of the checkout
/// is not the user's to publish in a CI log; the user can run the command
/// to see the details.
fn cargo_failure(stderr: &str, args: &[&str]) -> String {
    let first = stderr
        .lines()
        .find_map(|l| l.strip_prefix("error:"))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or("cargo exited with an error");
    format!(
        "cargo {} failed: {}. Run `cargo {}` in the project for cargo's full message",
        args.first().copied().unwrap_or_default(),
        term::safe(first),
        args.join(" ")
    )
}

fn sbom(
    output: &Path,
    package: Option<&str>,
    target: Option<&str>,
    checkout_config: bool,
) -> Result<()> {
    let mut args = vec!["--locked"];
    if let Some(t) = target {
        if t.is_empty()
            || !t
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        {
            bail!("--target: `{t}` is not a target triple");
        }
        args.extend(["--filter-platform", t]);
    }
    let out = cargo_metadata(&args, checkout_config)?;
    let meta: serde_json::Value = serde_json::from_slice(&out)?;
    let bom = sbom_document(&meta, package)?;
    fsx::write(output, serde_json::to_string_pretty(&bom)?)?;
    println!(
        "wrote {} ({} components)",
        output.display(),
        bom["components"].as_array().map_or(0, Vec::len)
    );
    Ok(())
}

/// The ids of `root` and everything it is built from: normal and build
/// dependencies, transitively; dev-dependencies are not in the binary.
fn built_from<'a>(meta: &'a serde_json::Value, root: &'a str) -> BTreeSet<&'a str> {
    let nodes: std::collections::BTreeMap<&str, &serde_json::Value> = meta["resolve"]["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| Some((n["id"].as_str()?, n)))
        .collect();
    let mut seen = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        let Some(node) = nodes.get(id) else {
            continue;
        };
        for dep in node["deps"].as_array().into_iter().flatten() {
            let kinds = dep["dep_kinds"].as_array();
            // Older cargo: no dep_kinds, keep the dependency.
            let shipped = kinds.is_none_or(|k| {
                k.iter()
                    .any(|k| k["kind"].is_null() || k["kind"].as_str() == Some("build"))
            });
            if shipped && let Some(pkg) = dep["pkg"].as_str() {
                todo.push(pkg);
            }
        }
    }
    seen
}

/// The package URL of a crate from `cargo metadata`'s `source`: plain
/// `pkg:cargo/name@version` for crates.io, with `repository_url` for
/// another registry and `vcs_url` for a git dependency. `None` for a
/// workspace member or path dependency (no source): no registry has it.
fn purl(name: &str, version: &str, source: Option<&str>) -> Option<String> {
    fn encode(s: &str) -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }
    let base = format!("pkg:cargo/{}@{}", encode(name), encode(version));
    let source = source?;
    const CRATES_IO: [&str; 2] = [
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
    ];
    if CRATES_IO.contains(&source) {
        return Some(base);
    }
    if let Some(url) = source.strip_prefix("git+") {
        // `git+<url>?rev#<commit>`: the commit pins it.
        let (url, commit) = url.split_once('#').unwrap_or((url, ""));
        let url = url.split_once('?').map_or(url, |(u, _)| u);
        let vcs = if commit.is_empty() {
            format!("git+{url}")
        } else {
            format!("git+{url}@{commit}")
        };
        return Some(format!("{base}?vcs_url={}", encode(&vcs)));
    }
    let url = source
        .strip_prefix("registry+")
        .or_else(|| source.strip_prefix("sparse+"))
        .unwrap_or(source);
    Some(format!("{base}?repository_url={}", encode(url)))
}

/// The CycloneDX document of `cargo metadata` output: the whole workspace,
/// or with `package` that package (the root component) and what it is built
/// from.
fn sbom_document(meta: &serde_json::Value, package: Option<&str>) -> Result<serde_json::Value> {
    let members: BTreeSet<&str> = meta["workspace_members"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let packages: Vec<&serde_json::Value> =
        meta["packages"].as_array().into_iter().flatten().collect();
    let root_id = match package {
        Some(name) => Some(
            packages
                .iter()
                .find(|p| {
                    p["name"] == name && p["id"].as_str().is_some_and(|id| members.contains(id))
                })
                .and_then(|p| p["id"].as_str())
                .with_context(|| {
                    format!("--package: `{name}` is not a package of this workspace")
                })?,
        ),
        None => None,
    };
    let resolved: BTreeSet<&str> = match root_id {
        Some(root) => built_from(meta, root),
        None => meta["resolve"]["nodes"]
            .as_array()
            .map(|a| a.iter().filter_map(|n| n["id"].as_str()).collect())
            .unwrap_or_default(),
    };
    let mut components = Vec::new();
    let mut root = None;
    for p in packages {
        let id = p["id"].as_str().unwrap_or_default();
        if !resolved.contains(id) {
            continue;
        }
        let name = p["name"].as_str().unwrap_or_default();
        let version = p["version"].as_str().unwrap_or_default();
        let mut c = serde_json::json!({
            "type": if members.contains(id) { "application" } else { "library" },
            "bom-ref": id,
            "name": name,
            "version": version,
        });
        match purl(name, version, p["source"].as_str()) {
            Some(purl) => c["purl"] = purl.into(),
            // Local code: a pkg:cargo purl would name the crates.io crate
            // of the same name and version, which scanners then match.
            None => {
                c["properties"] = serde_json::json!([{ "name": "phurax:source", "value": "path" }]);
            }
        }
        if let Some(l) = p["license"].as_str() {
            c["licenses"] = serde_json::json!([{ "expression": l }]);
        }
        if let Some(src) = p["source"].as_str() {
            c["externalReferences"] = serde_json::json!([{ "type": "distribution", "url": src }]);
        }
        let is_root = match root_id {
            Some(r) => r == id,
            None => members.contains(id) && root.is_none(),
        };
        if is_root {
            root = Some(c);
        } else {
            components.push(c);
        }
    }
    Ok(serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{ "vendor": "phurax", "name": "cargo-phurax", "version": env!("CARGO_PKG_VERSION") }],
            "component": root,
        },
        "components": components,
    }))
}

/// An installed cargo subcommand (`cargo-deny`), found on PATH or in
/// `$CARGO_HOME/bin`, never through `cargo <name>`: an `[alias]` in the
/// checkout's `.cargo/config.toml` would shadow it with code of the
/// checkout. Relative PATH entries (`.`) are skipped for the same reason.
fn installed_tool(name: &str) -> Option<PathBuf> {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    find_program(
        name,
        absolute_path_dirs()
            .into_iter()
            .chain(home.map(|h| h.join("bin"))),
    )
}

/// The absolute directories of PATH. A relative one (`.`, or an empty
/// entry) names the directory a program starts in, which is the checkout
/// where cargo-phurax runs its tools: the checkout's own `git` would run.
pub(crate) fn absolute_path_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.is_absolute())
        .collect()
}

/// The first file `name` (with the platform's executable suffix) in the
/// absolute directories of `dirs`.
fn find_program(name: &str, dirs: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    dirs.into_iter()
        .filter(|d| d.is_absolute())
        .map(|d| d.join(&exe))
        .find(|f| f.is_file())
}

/// A program from PATH's absolute directories (see
/// [`absolute_path_dirs`]), never from the directory it would start in.
pub(crate) fn program_on_path(name: &str) -> Option<PathBuf> {
    find_program(name, absolute_path_dirs())
}

/// A file in the temporary directory, created new (never through an
/// existing file or link) and removed when dropped.
struct TempFile(PathBuf);

impl TempFile {
    fn create(prefix: &str, extension: &str, contents: &[u8]) -> Result<Self> {
        use std::io::Write as _;
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
        let name: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let path = std::env::temp_dir().join(format!("{prefix}-{name}.{extension}"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        let guard = TempFile(path);
        file.write_all(contents)
            .with_context(|| format!("cannot write {}", guard.0.display()))?;
        Ok(guard)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The files cargo-deny takes its configuration from when it gets no
/// `--config`: the first of these names in the manifest's directory, else
/// in the nearest parent that has one.
const DENY_CONFIG_NAMES: [&str; 4] = [
    "deny.toml",
    ".deny.toml",
    ".cargo/deny.toml",
    ".config/deny.toml",
];

/// The license exception files cargo-deny reads next to the manifest (or
/// in the nearest parent that has one) even when it gets `--config`.
const DENY_EXCEPTIONS_NAMES: [&str; 4] = [
    "deny.exceptions.toml",
    ".deny.exceptions.toml",
    ".cargo/deny.exceptions.toml",
    ".config/deny.exceptions.toml",
];

/// The project's license exception file, as cargo-deny finds it for the
/// manifest in `dir`. cargo-deny 0.22 has no option to skip it; it holds
/// only `exceptions` (licenses allowed for named crates), policy of the
/// same kind as the `[licenses]` table `audit` keeps, and names nothing
/// cargo-deny fetches or runs.
/// Like the deny.toml ([`project_deny_config`]), it must be a regular file
/// of the checkout: cargo-deny would read the file a link points to.
fn project_deny_exceptions(dir: &Path) -> Result<Option<PathBuf>> {
    first_checkout_file(dir, &DENY_EXCEPTIONS_NAMES)
}

/// The first of `names` in `dir` or the nearest parent that has one, as
/// [`fsx::checkout_file`] finds it: a symbolic link there is refused, not
/// skipped.
fn first_checkout_file(dir: &Path, names: &[&str]) -> Result<Option<PathBuf>> {
    for d in dir.ancestors() {
        for n in names {
            if let Some(p) = fsx::checkout_file(d, n)? {
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}

/// The `[advisories]` keys of a project's deny.toml that `audit` keeps
/// without `--checkout-config`: policy only. The others (`db-path`,
/// `db-urls`, `git-fetch-with-cli`) choose where cargo-deny clones to and
/// runs git in, from where, and how; cargo-deny expands environment
/// variables in `db-path`.
const DENY_ADVISORY_KEYS: [&str; 9] = [
    "version",
    "ignore",
    "ignore-expiry",
    "unmaintained",
    "unsound",
    "yanked",
    "disable-yank-checking",
    "maximum-db-staleness",
    "unused-ignored-advisory",
];

/// The tables of a deny.toml that are policy (which licenses, crates and
/// sources are allowed, which targets count) and name nothing cargo-deny
/// fetches or runs.
const DENY_POLICY_TABLES: [&str; 5] = ["bans", "licenses", "sources", "graph", "output"];

/// The project's deny.toml, as cargo-deny would find it for the manifest
/// in `dir`. It must be a regular file of the checkout: `audit` reads it,
/// and a link would make it read (and quote in an error) any file.
fn project_deny_config(dir: &Path) -> Result<Option<PathBuf>> {
    first_checkout_file(dir, &DENY_CONFIG_NAMES)
}

/// `text` (the file at `path`, from the checkout) as TOML. A syntax error
/// names the line and column only: toml_edit's message quotes the line, and
/// the output of `audit` may end up in a CI log.
fn parse_checkout_toml(path: &Path, text: &str) -> Result<DocumentMut> {
    text.parse().map_err(|e: toml_edit::TomlError| {
        let at = e
            .span()
            .and_then(|s| text.get(..s.start))
            .map(|before| {
                let line = before.matches('\n').count() + 1;
                let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
                format!(" at line {line}, column {column}")
            })
            .unwrap_or_default();
        anyhow::anyhow!("cannot parse {}: invalid TOML{at}", path.display())
    })
}

/// The configuration cargo-deny gets without `--checkout-config`, written
/// by cargo-phurax from the project's deny.toml (`source`, if any): its
/// policy, and in `[advisories]` only the keys in [`DENY_ADVISORY_KEYS`],
/// so the advisory database is cargo-deny's default (the RustSec
/// database in `$CARGO_HOME/advisory-dbs`). Paths it names in the
/// project's own crates (`local`) must lead to regular files of the
/// checkout. Also the keys left out.
fn isolated_deny_config(
    local: &isolate::LocalCrates,
    source: Option<(&Path, &str)>,
) -> Result<(String, Vec<String>)> {
    let mut out = DocumentMut::new();
    let mut dropped = Vec::new();
    let Some((path, text)) = source else {
        return Ok((out.to_string(), dropped));
    };
    let doc = parse_checkout_toml(path, text)?;
    for (key, item) in doc.iter() {
        if key == "licenses" {
            let mut licenses = item.clone();
            let table = licenses
                .as_table_like_mut()
                .with_context(|| format!("{}: [licenses] is not a table", path.display()))?;
            keep_checkout_clarify(local, table, &mut dropped);
            out.insert(key, licenses);
        } else if key == "bans" {
            let mut bans = item.clone();
            let table = bans
                .as_table_like_mut()
                .with_context(|| format!("{}: [bans] is not a table", path.display()))?;
            keep_checkout_bypass(local, table, &mut dropped);
            out.insert(key, bans);
        } else if DENY_POLICY_TABLES.contains(&key) {
            if key == "graph" {
                check_deny_targets(path, item)?;
            }
            out.insert(key, item.clone());
        } else if key == "advisories" {
            let table = item
                .as_table_like()
                .with_context(|| format!("{}: [advisories] is not a table", path.display()))?;
            let mut kept = toml_edit::Table::new();
            for (k, v) in table.iter() {
                if DENY_ADVISORY_KEYS.contains(&k) {
                    kept.insert(k, v.clone());
                } else {
                    dropped.push(format!("advisories.{k}"));
                }
            }
            out.insert("advisories", Item::Table(kept));
        } else {
            dropped.push(key.to_string());
        }
    }
    Ok((out.to_string(), dropped))
}

/// Whether a deny.toml (`text`) has a `[bans.build]` table, which makes
/// cargo-deny walk the directories of crates that run at build time and
/// open their files (see `LocalCrates::check_build_scan`): `Some(true)`
/// when it walks every crate (`include-dependencies` other than `false`,
/// or a file that does not parse), `None` without the table.
fn deny_build_scan(text: &str) -> Option<bool> {
    let Ok(doc) = text.parse::<DocumentMut>() else {
        return Some(true);
    };
    let build = doc
        .get("bans")
        .and_then(Item::as_table_like)?
        .get("build")?;
    Some(
        build
            .as_table_like()
            .and_then(|b| b.get("include-dependencies"))
            .is_some_and(|d| d.as_bool() != Some(false)),
    )
}

/// Refuses a `[graph] targets` entry (a target triple, or a table with
/// one in `triple`) that is no target triple: empty, starting with `-`, or
/// with a character other than ASCII letters, digits, `_`, `.` and `-`, or
/// ending in `.json`. cargo-deny passes each one on to `cargo fetch
/// --target`, where a leading `-` would be read as an option, and a path
/// (`/elsewhere/spec.json`) as a target specification file outside the
/// checkout that rustc reads and quotes in its error. The error does not
/// quote the entry.
fn check_deny_targets(path: &Path, graph: &Item) -> Result<()> {
    let Some(targets) = graph.as_table_like().and_then(|t| t.get("targets")) else {
        return Ok(());
    };
    let bad = || anyhow::anyhow!("{}: graph.targets holds a non-target", path.display());
    let ok = |t: Option<&str>| {
        t.is_some_and(|t| {
            !t.is_empty()
                && !t.starts_with('-')
                && !t.to_ascii_lowercase().ends_with(".json")
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        })
    };
    if let Some(tables) = targets.as_array_of_tables() {
        for t in tables {
            if !ok(t.get("triple").and_then(Item::as_str)) {
                return Err(bad());
            }
        }
        return Ok(());
    }
    let list = targets.as_array().ok_or_else(bad)?;
    for entry in list {
        let triple = match entry {
            toml_edit::Value::InlineTable(t) => t.get("triple").and_then(|v| v.as_str()),
            v => v.as_str(),
        };
        if !ok(triple) {
            return Err(bad());
        }
    }
    Ok(())
}

/// Leaves in `licenses` only the `clarify` entries whose `license-files`
/// are plain relative paths that lead to regular files of the checkout in
/// the project's own crates (`local`). cargo-deny opens each of them
/// (joined to the crate's directory, which an absolute path replaces) to
/// hash it, and quotes the path and hash in its output: an absolute path,
/// one with `..` or a link would make it read a file outside the crates,
/// also one that never ends (`/dev/zero`). The entries left out are added
/// to `dropped`.
fn keep_checkout_clarify(
    local: &isolate::LocalCrates,
    licenses: &mut dyn toml_edit::TableLike,
    dropped: &mut Vec<String>,
) {
    let Some(clarify) = licenses.get_mut("clarify") else {
        return;
    };
    let mut i = 0;
    let mut keep = |entry: Option<&dyn toml_edit::TableLike>| {
        let ok = entry.is_some_and(|e| paths_read_inside(local, e, "license-files"));
        if !ok {
            let name = entry
                .and_then(|e| e.get("crate"))
                .and_then(|c| c.as_str())
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            dropped.push(format!("licenses.clarify[{i}]{name}"));
        }
        i += 1;
        ok
    };
    match clarify {
        Item::ArrayOfTables(entries) => entries.retain(|t| keep(Some(t))),
        Item::Value(Value::Array(entries)) => {
            entries.retain(|v| keep(v.as_inline_table().map(|t| t as _)));
        }
        _ => {
            licenses.remove("clarify");
            dropped.push("licenses.clarify".to_string());
        }
    }
}

/// Leaves in `bans` only the `build.bypass` entries whose `allow` paths
/// are plain relative paths that lead to regular files of the checkout in
/// the project's own crates (`local`): cargo-deny hashes an allowed file
/// that has a `checksum` (following a link) and prints the hash when it
/// differs. The entries left out are added to `dropped`.
fn keep_checkout_bypass(
    local: &isolate::LocalCrates,
    bans: &mut dyn toml_edit::TableLike,
    dropped: &mut Vec<String>,
) {
    let Some(build) = bans.get_mut("build").and_then(Item::as_table_like_mut) else {
        return;
    };
    let Some(bypass) = build.get_mut("bypass") else {
        return;
    };
    let mut i = 0;
    let mut keep = |entry: Option<&dyn toml_edit::TableLike>| {
        let ok = entry.is_some_and(|e| paths_read_inside(local, e, "allow"));
        if !ok {
            let name = entry
                .and_then(|e| e.get("crate").or_else(|| e.get("name")))
                .and_then(|c| c.as_str())
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
            dropped.push(format!("bans.build.bypass[{i}]{name}"));
        }
        i += 1;
        ok
    };
    match bypass {
        Item::ArrayOfTables(entries) => entries.retain(|t| keep(Some(t))),
        Item::Value(Value::Array(entries)) => {
            entries.retain(|v| keep(v.as_inline_table().map(|t| t as _)));
        }
        _ => {
            build.remove("bypass");
            dropped.push("bans.build.bypass".to_string());
        }
    }
}

/// The crate name of a cargo-deny package spec entry (`crate = "name"`,
/// `"name@version"`, `"name:version"`, or `name = "name"`), if it has one.
fn spec_name(entry: &dyn toml_edit::TableLike) -> Option<&str> {
    if let Some(spec) = entry.get("crate").and_then(|c| c.as_str()) {
        return spec.split(['@', ':']).next();
    }
    entry.get("name").and_then(|n| n.as_str())
}

/// Whether every path in the list `key` of a `[[licenses.clarify]]` or
/// `[[bans.build.bypass]]` entry stays in the crate's directory: relative,
/// without `..`, `.` or a root or drive prefix, and leading (links
/// followed) to a regular file of the checkout, or to nothing, in each of
/// the project's own crates the entry names (`local`).
fn paths_read_inside(
    local: &isolate::LocalCrates,
    entry: &dyn toml_edit::TableLike,
    key: &str,
) -> bool {
    let Some(files) = entry.get(key) else {
        return true;
    };
    let name = spec_name(entry);
    let plain = |p: &str| {
        !p.is_empty()
            && !p.contains('\\')
            && Path::new(p)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            && local.crate_file_inside(name, p)
    };
    let path_of = |f: &Value| {
        f.as_inline_table()
            .and_then(|t| t.get("path"))
            .and_then(|p| p.as_str())
            .is_some_and(plain)
    };
    match files {
        Item::Value(Value::Array(a)) => a.iter().all(path_of),
        Item::ArrayOfTables(a) => a
            .iter()
            .all(|t| t.get("path").and_then(|p| p.as_str()).is_some_and(plain)),
        _ => false,
    }
}

/// The advisory ids `[advisories] ignore` of the project's
/// `.cargo/audit.toml` lists (cargo-audit's configuration); the other
/// keys (`[database] path`, `url`, ...) are left out.
fn audit_toml_ignores(path: &Path, text: &str) -> Result<(Vec<String>, Vec<String>)> {
    let doc = parse_checkout_toml(path, text)?;
    let mut ignore = Vec::new();
    let mut dropped = Vec::new();
    for (key, item) in doc.iter() {
        let Some(table) = item.as_table_like().filter(|_| key == "advisories") else {
            dropped.push(key.to_string());
            continue;
        };
        for (k, v) in table.iter() {
            if k != "ignore" {
                dropped.push(format!("advisories.{k}"));
                continue;
            }
            let ids = v
                .as_array()
                .with_context(|| format!("{}: advisories.ignore is not a list", path.display()))?;
            for id in ids {
                let id = id
                    .as_str()
                    .filter(|i| !i.starts_with('-') && !i.is_empty())
                    .with_context(|| {
                        format!("{}: advisories.ignore holds a non-id", path.display())
                    })?;
                ignore.push(id.to_string());
            }
        }
    }
    Ok((ignore, dropped))
}

/// The RustSec advisory database, cargo-audit's default.
const RUSTSEC_DB_URL: &str = "https://github.com/RustSec/advisory-db.git";

/// What `audit` gives cargo-deny when it reads none of the project's
/// configuration: `cargo metadata` output cargo-phurax made outside the
/// project, and the configuration from [`isolated_deny_config`].
struct DenyIsolation<'a> {
    metadata: &'a Path,
    config: &'a Path,
}

/// The command line of `audit` with cargo-deny for the project whose
/// manifest is in `dir`. cargo-deny runs `cargo metadata` in the manifest's
/// directory by itself, where cargo reads the project's configuration, and
/// looks for its own configuration next to the manifest: unless the
/// project's configuration is wanted (`isolation` is `None`), it gets the
/// metadata and a configuration file cargo-phurax wrote, and starts outside
/// the project with `PWD` saying so.
fn deny_command(
    tool: &Path,
    dir: &Path,
    isolation: Option<&DenyIsolation<'_>>,
    home: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(tool);
    cmd.env("CARGO", isolate::cargo_program()).arg("deny");
    if let Some(iso) = isolation {
        let neutral = isolate::neutral_dir(dir, home);
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .arg("--metadata-path")
            .arg(iso.metadata)
            .arg("--config")
            .arg(iso.config)
            .env("PWD", &neutral)
            .env_remove("OLDPWD")
            .current_dir(neutral);
    }
    // cargo-deny runs `cargo fetch` before checking (also with
    // `--metadata-path`); `--locked` keeps it from writing `Cargo.lock`.
    cmd.arg("--locked").arg("check");
    cmd
}

/// The command line of `audit` with cargo-audit for `lock`. cargo-audit
/// reads `Cargo.lock` (given explicitly, so it never runs cargo to create
/// one) and `.cargo/audit.toml` in the directory it starts in. Unless the
/// project's configuration is wanted (`ignore` is `None`), it starts
/// outside the project, gets the default advisory database explicitly and
/// only the ignored advisory ids of the project's `.cargo/audit.toml`.
fn cargo_audit_command(
    tool: &Path,
    lock: &Path,
    ignore: Option<&[String]>,
    home: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(tool);
    cmd.env("CARGO", isolate::cargo_program())
        .arg("audit")
        .arg("--file")
        .arg(lock);
    let root = lock.parent().unwrap_or(lock);
    match ignore {
        None => {
            cmd.current_dir(root);
        }
        Some(ids) => {
            if let Some(h) = home {
                cmd.arg("--db").arg(h.join("advisory-db"));
            }
            cmd.arg("--url").arg(RUSTSEC_DB_URL);
            for id in ids {
                cmd.arg("--ignore").arg(id);
            }
            let neutral = isolate::neutral_dir(root, home);
            cmd.env("PWD", &neutral)
                .env_remove("OLDPWD")
                .current_dir(neutral);
        }
    }
    cmd
}

/// Tells which keys of the project's tool configuration `audit` left out.
fn note_dropped(path: &Path, dropped: &[String]) {
    if let Some(note) = dropped_note(path, dropped) {
        eprintln!("{note}");
    }
}

/// The note of [`note_dropped`]. The key names come from the checkout:
/// escaped for the terminal ([`term::safe`]).
fn dropped_note(path: &Path, dropped: &[String]) -> Option<String> {
    (!dropped.is_empty()).then(|| {
        let keys: Vec<String> = dropped.iter().map(|k| term::safe(k)).collect();
        format!(
            "note: audit ignores {} of {}: they choose where the tool fetches its advisory \
             database to and runs git in, or name files outside the crates for it to read. \
             Pass --checkout-config to use them (only in repositories you trust)",
            keys.join(", "),
            term::safe(&path.display().to_string())
        )
    })
}

/// Runs `cmd` and writes what it prints to `out` and `err`, line by line
/// as it comes, with control characters as visible escapes
/// ([`copy_escaped`]): the tools `audit` runs quote files of the checkout.
/// Colours are off (`CARGO_TERM_COLOR=never`, also for the cargo they
/// start), as their escape sequences would be shown escaped too.
fn run_escaped(
    mut cmd: Command,
    out: &mut (impl Write + Send),
    err: &mut impl Write,
) -> std::io::Result<std::process::ExitStatus> {
    let mut child = cmd
        .env("CARGO_TERM_COLOR", "never")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    std::thread::scope(|s| {
        if let Some(o) = stdout {
            s.spawn(move || copy_escaped(o, out));
        }
        if let Some(e) = stderr {
            copy_escaped(e, err);
        }
    });
    child.wait()
}

/// Copies `from` to `to` line by line with [`term::safe`]: everything a
/// terminal acts on (ESC, other control characters, bidi marks) is written
/// as a visible escape; line breaks stay, and so do tabs. Reads to the end
/// even when writing fails, so the program writing never blocks.
fn copy_escaped(from: impl Read, to: &mut impl Write) {
    let mut from = std::io::BufReader::new(from);
    let mut line = Vec::new();
    let mut ok = true;
    loop {
        line.clear();
        match from.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&line);
        let (body, end) = match text.strip_suffix('\n') {
            Some(b) => (b.strip_suffix('\r').unwrap_or(b), "\n"),
            None => (&*text, ""),
        };
        let safe: Vec<String> = body.split('\t').map(term::safe).collect();
        if ok {
            ok = write!(to, "{}{end}", safe.join("\t"))
                .and_then(|()| to.flush())
                .is_ok();
        }
    }
}

/// The project's `Cargo.lock`: the first one in `dir` or above it, which
/// must be a regular file. cargo follows a symbolic link there both when it
/// reads the lockfile and when it writes it, so a link (also a dangling
/// one) would let the checkout point cargo, cargo-deny or cargo-audit at a
/// file outside of it; a missing lockfile would be created by the tools.
/// cargo uses the lockfile of the workspace root, which may be further up
/// than the first one found: every `Cargo.lock` next to a `Cargo.toml` above
/// `dir` must be a regular file as well.
fn project_lockfile(dir: &Path) -> Result<PathBuf> {
    let mut found = None;
    for d in dir.ancestors() {
        let lock = d.join("Cargo.lock");
        // A linked manifest counts as one (cargo follows it), and is
        // refused by `isolate::check_workspace` before cargo runs.
        if found.is_some() && fs::symlink_metadata(d.join("Cargo.toml")).is_err() {
            continue;
        }
        match fs::symlink_metadata(&lock) {
            Ok(m) if m.file_type().is_file() => {
                found.get_or_insert(lock);
            }
            Ok(m) if m.file_type().is_symlink() => bail!(
                "{} is a symbolic link: cargo would read and write the file it points to; \
                 replace it with the lockfile itself",
                lock.display()
            ),
            Ok(_) => bail!("{} is not a file", lock.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("cannot read {}", lock.display()));
            }
        }
    }
    found.context(
        "no Cargo.lock: create it with `cargo generate-lockfile` (audit runs the tools with \
         `--locked`, so they never create or change it)",
    )
}

fn audit(checkout_config: bool) -> Result<()> {
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    let dir = isolate::manifest_dir(&cwd)?;
    let home = isolate::cargo_home();
    // Checked before any tool starts; every tool then runs with the
    // lockfile as it is (`--locked`).
    let lock = project_lockfile(&dir)?;
    // cargo-deny runs cargo on the manifests itself, also with
    // `--checkout-config`.
    let checkout = isolate::check_workspace(&dir)?;
    // The tools themselves, run as cargo runs a subcommand (first argument
    // its name), not `cargo deny`: the checkout's aliases cannot redirect
    // them.
    // Their output quotes the checkout's files (cargo-deny's diagnostics
    // show the lines of deny.exceptions.toml it cannot parse): it reaches
    // the terminal escaped.
    let run = |cmd: Command, tool: &Path| -> Result<bool> {
        Ok(
            run_escaped(cmd, &mut std::io::stdout(), &mut std::io::stderr())
                .with_context(|| format!("cannot run {}", tool.display()))?
                .success(),
        )
    };
    if let Some(deny) = installed_tool("cargo-deny") {
        // The files of the project's crates that cargo-deny opens (license
        // files, build scripts) are checked like the manifests, also with
        // `--checkout-config`; for that the metadata is made either way.
        let metadata = cargo_metadata(&["--locked"], checkout_config)?;
        let local =
            isolate::LocalCrates::from_metadata(&checkout, &serde_json::from_slice(&metadata)?)?;
        local.check()?;
        // `[bans.build]` makes cargo-deny open every file of the crates it
        // covers: checked in the configuration it really gets.
        let build_scan = |text: Option<&str>| match text.and_then(deny_build_scan) {
            Some(all) => local.check_build_scan(all),
            None => Ok(()),
        };
        // Both files live until cargo-deny has finished.
        let files = if checkout_config {
            let source = project_deny_config(&dir)?
                .map(|p| fsx::read_checkout(&p))
                .transpose()?;
            build_scan(source.as_deref())?;
            None
        } else {
            let source = project_deny_config(&dir)?
                .map(|p| fsx::read_checkout(&p).map(|t| (p, t)))
                .transpose()?;
            let (config, dropped) = isolated_deny_config(
                &local,
                source.as_ref().map(|(p, t)| (p.as_path(), t.as_str())),
            )?;
            if let Some((p, _)) = &source {
                note_dropped(p, &dropped);
            }
            build_scan(Some(&config))?;
            if let Some(p) = project_deny_exceptions(&dir)? {
                eprintln!(
                    "note: cargo-deny also applies the license exceptions of {} (it always \
                     reads that file); review it in repositories you do not trust",
                    term::safe(&p.display().to_string())
                );
            }
            let meta = TempFile::create("cargo-phurax-metadata", "json", &metadata)?;
            let config = TempFile::create("cargo-phurax-deny", "toml", config.as_bytes())?;
            Some((meta, config))
        };
        let isolation = files.as_ref().map(|(meta, config)| DenyIsolation {
            metadata: &meta.0,
            config: &config.0,
        });
        let cmd = deny_command(&deny, &dir, isolation.as_ref(), home.as_deref());
        if !run(cmd, &deny)? {
            bail!("cargo deny found problems");
        }
    } else if let Some(audit) = installed_tool("cargo-audit") {
        let ignore = if checkout_config {
            None
        } else {
            let root = lock.parent().unwrap_or(&dir);
            if let Some(cfg) = fsx::checkout_file(root, ".cargo/audit.toml")? {
                let text = fsx::read_checkout(&cfg)?;
                let (ids, dropped) = audit_toml_ignores(&cfg, &text)?;
                note_dropped(&cfg, &dropped);
                Some(ids)
            } else {
                Some(Vec::new())
            }
        };
        let cmd = cargo_audit_command(&audit, &lock, ignore.as_deref(), home.as_deref());
        if !run(cmd, &audit)? {
            bail!("cargo audit found problems");
        }
    } else {
        bail!(
            "install cargo-deny (`cargo install --locked cargo-deny`) or cargo-audit to run audits"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// cargo-phurax never starts `cargo-phurax …` (or `cargo <subcommand>`
    /// with `phurax` as an argument) itself: that would go through cargo's
    /// alias lookup in the checkout again. No program it starts gets the
    /// argument `phurax`.
    #[test]
    fn never_starts_cargo_phurax_itself() {
        let sources = [
            include_str!("main.rs"),
            include_str!("api_diff.rs"),
            include_str!("data_map.rs"),
            include_str!("fsx.rs"),
            include_str!("glob.rs"),
            include_str!("isolate.rs"),
            include_str!("kube.rs"),
            include_str!("pki.rs"),
            include_str!("shadow.rs"),
            include_str!("skill.rs"),
            include_str!("term.rs"),
            include_str!("threat_model.rs"),
        ];
        // Built here so that these lines do not match themselves.
        let word = ["\"phu", "rax\""].concat();
        let list = format!("[{word},");
        for src in sources {
            for (i, line) in src.lines().enumerate() {
                let spawn = line.contains(".arg(") || line.contains(".args(");
                assert!(
                    !(spawn && line.contains(&word) || line.contains(&list)),
                    "line {}: {line}",
                    i + 1
                );
            }
        }
    }

    #[test]
    fn direct_invocation_needs_no_phurax_argument() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        let (args, via) = super::cargo_args(os(&["cargo-phurax", "pki", "ca"]), true);
        assert_eq!(args, os(&["cargo-phurax", "phurax", "pki", "ca"]));
        assert!(!via);
        let (args, via) = super::cargo_args(os(&["/x/cargo-phurax", "phurax", "audit"]), true);
        assert_eq!(args, os(&["/x/cargo-phurax", "phurax", "audit"]));
        assert!(via);
        let (_, via) = super::cargo_args(os(&["cargo-phurax", "phurax", "audit"]), false);
        assert!(!via);
        assert!(
            super::CargoCli::try_parse_from(
                super::cargo_args(os(&["cargo-phurax", "list"]), false).0
            )
            .is_ok()
        );
    }

    /// Every command that builds and runs the project says so in its help;
    /// the ones that run none of it do not.
    #[test]
    fn building_commands_warn_in_their_help() {
        use clap::CommandFactory;
        let cli = super::Cli::command();
        let help = |name: &str| {
            cli.find_subcommand(name)
                .unwrap_or_else(|| panic!("no command {name}"))
                .get_after_help()
                .map(|h| h.to_string())
                .unwrap_or_default()
        };
        for name in [
            "dev",
            "routes",
            "verify",
            "proto",
            "cbom",
            "aibom",
            "third-parties",
            "threat-model",
            "api-diff",
            "data-map",
        ] {
            assert!(help(name).contains("untrusted checkouts"), "{name}");
        }
        for name in ["sbom", "audit"] {
            assert!(!help(name).contains("untrusted"), "{name}");
        }
    }

    /// `audit` finds the license exception file wherever cargo-deny would
    /// (every name, in the manifest's directory or a parent), to tell the
    /// user that cargo-deny applies it.
    #[test]
    fn deny_exceptions_are_found_where_cargo_deny_looks() {
        use super::{DENY_EXCEPTIONS_NAMES, project_deny_exceptions};
        let root = std::env::temp_dir().join(format!(
            "cargo-phurax-exceptions-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let project = root.join("ws").join("app");
        std::fs::create_dir_all(&project).unwrap();
        assert_eq!(project_deny_exceptions(&project).unwrap(), None);
        for name in DENY_EXCEPTIONS_NAMES {
            for dir in [&project, &root.join("ws")] {
                let file = dir.join(name);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(&file, "exceptions = []\n").unwrap();
                assert_eq!(
                    project_deny_exceptions(&project).unwrap(),
                    Some(file.clone())
                );
                std::fs::remove_file(&file).unwrap();
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The deny.toml cargo-deny gets without `--checkout-config` keeps the
    /// project's policy and nothing that chooses a path, URL or program,
    /// however the project's file spells the keys.
    #[test]
    fn isolated_deny_config_keeps_policy_only() {
        use super::isolated_deny_config;
        let p = std::path::Path::new("deny.toml");
        for text in [
            "[advisories]\nversion = 2\ndb-path = \"$PWD/x\"\ndb-urls = [\"https://e.invalid/a\"]\n\
             git-fetch-with-cli = true\nignore = [\"RUSTSEC-2000-0001\", { id = \"RUSTSEC-2000-0003\", \
             reason = \"r\" }]\n[licenses]\nallow = [\"MIT\"]\n[bans]\nmultiple-versions = \"deny\"\n\
             [whatever]\nx = 1\n",
            "advisories.db-path = \"$PWD/x\"\nadvisories.db-urls = [\"https://e.invalid/a\"]\n\
             advisories.git-fetch-with-cli = true\nadvisories.ignore = [\"RUSTSEC-2000-0001\", \
             \"RUSTSEC-2000-0003\"]\nlicenses = { allow = [\"MIT\"] }\nbans.multiple-versions = \"deny\"\n\
             whatever = 1\n",
            "advisories = { db-path = \"$PWD/x\", db-urls = [\"https://e.invalid/a\"], \
             git-fetch-with-cli = true, ignore = [\"RUSTSEC-2000-0001\", \"RUSTSEC-2000-0003\"] }\n\
             licenses.allow = [\"MIT\"]\nbans.multiple-versions = \"deny\"\nwhatever = 1\n",
        ] {
            let (out, dropped) =
                isolated_deny_config(&Default::default(), Some((p, text))).unwrap();
            for bad in [
                "db-path",
                "db-urls",
                "git-fetch-with-cli",
                "$PWD",
                "e.invalid",
                "whatever",
            ] {
                assert!(!out.contains(bad), "{bad} in\n{out}");
            }
            for good in [
                "RUSTSEC-2000-0001",
                "RUSTSEC-2000-0003",
                "MIT",
                "multiple-versions",
            ] {
                assert!(out.contains(good), "{good} missing in\n{out}");
            }
            let doc: toml_edit::DocumentMut = out.parse().unwrap();
            assert!(doc["advisories"]["ignore"].is_array(), "{out}");
            for d in ["advisories.db-path", "advisories.db-urls", "whatever"] {
                assert!(dropped.iter().any(|x| x == d), "{dropped:?}");
            }
        }
        // No deny.toml: cargo-deny's defaults.
        assert_eq!(
            isolated_deny_config(&Default::default(), None)
                .unwrap()
                .0
                .trim(),
            ""
        );
        // Not TOML: refused, not passed on.
        assert!(isolated_deny_config(&Default::default(), Some((p, "[advisories"))).is_err());
    }

    /// A `[graph] targets` entry of the checkout's deny.toml that is no
    /// target triple is refused: cargo-deny passes each one on to `cargo
    /// fetch --target`, where a leading `-` would be read as an option and
    /// a path or `.json` name as a target specification file (outside the
    /// checkout) that rustc reads and quotes.
    #[test]
    fn deny_build_scan_finds_the_build_check() {
        use super::deny_build_scan;
        assert_eq!(deny_build_scan(""), None);
        assert_eq!(
            deny_build_scan("[bans]\nmultiple-versions = \"deny\"\n"),
            None
        );
        assert_eq!(deny_build_scan("[bans.build]\n"), Some(false));
        assert_eq!(
            deny_build_scan("[bans.build]\ninclude-workspace = true\n"),
            Some(false)
        );
        assert_eq!(
            deny_build_scan("bans = { build = { include-dependencies = true } }\n"),
            Some(true)
        );
        assert_eq!(
            deny_build_scan("[bans]\nbuild.include-dependencies = false\n"),
            Some(false)
        );
        assert_eq!(
            deny_build_scan("[bans.build]\ninclude-dependencies = \"yes\"\n"),
            Some(true)
        );
        // What cargo-deny cannot parse either: checked as fully as possible.
        assert_eq!(deny_build_scan("[bans"), Some(true));
    }

    #[test]
    fn isolated_deny_config_refuses_targets_that_read_as_options() {
        use super::isolated_deny_config;
        let p = std::path::Path::new("deny.toml");
        for text in [
            "[graph]\ntargets = [\"--config=build.rustc-wrapper='x'\"]\n",
            "[graph]\ntargets = [\"-Zunstable-options\"]\n",
            "[graph]\ntargets = [\"\"]\n",
            "[graph]\ntargets = [{ triple = \"--config=x\" }]\n",
            "[graph]\ntargets = [{ triple = \"\" }]\n",
            "[graph]\ntargets = [{ features = [\"x\"] }]\n",
            "[graph]\ntargets = [1]\n",
            "[graph]\ntargets = \"--config=x\"\n",
            "graph.targets = [\"--config=x\"]\n",
            "graph = { targets = [\"--config=x\"] }\n",
            "[[graph.targets]]\ntriple = \"--config=x\"\n",
            "[graph]\ntargets = [\"/etc/--config/spec.json\"]\n",
            "[graph]\ntargets = [\"--config.json\"]\n",
            "[graph]\ntargets = [\"x86_64-unknown-linux-gnu.json\"]\n",
            "[graph]\ntargets = [\"x86_64-unknown-linux-gnu.JSON\"]\n",
            "[graph]\ntargets = [\"../--config/x86_64-unknown-linux-gnu\"]\n",
            "[graph]\ntargets = [\"--config\\\\x\"]\n",
            "[graph]\ntargets = [{ triple = \"/tmp/--config.json\" }]\n",
            "[graph]\ntargets = [\"x86_64 --config\"]\n",
        ] {
            let err = isolated_deny_config(&Default::default(), Some((p, text)))
                .map(|(out, _)| out)
                .expect_err(text);
            let err = format!("{err:#}");
            assert!(err.contains("graph.targets"), "{err}");
            assert!(!err.contains("--config"), "{err}");
        }
        for text in [
            "[graph]\ntargets = [\"x86_64-unknown-linux-gnu\", \
             { triple = \"aarch64-apple-darwin\", features = [\"neon\"] }]\n",
            "[[graph.targets]]\ntriple = \"x86_64-unknown-linux-gnu\"\n",
            "[graph]\ntargets = [\"thumbv7em-none-eabihf\", \"wasm32-wasip1\", \"x86_64-pc-windows-msvc\"]\n",
            "[graph]\ntargets = [\"aarch64-unknown-linux-gnu_ilp32\", \"x86_64-unknown-linux-gnu.2.17\"]\n",
            "[graph]\nall-features = true\n",
        ] {
            let (out, _) = isolated_deny_config(&Default::default(), Some((p, text))).unwrap();
            assert!(out.contains("graph"), "{out}");
        }
    }

    /// `[[licenses.clarify]]` entries are kept only when every
    /// `license-files` path stays in the crate's directory: cargo-deny opens
    /// them (an absolute path replaces the crate's directory) and quotes
    /// path and hash in its output.
    #[test]
    fn isolated_deny_config_keeps_clarify_paths_inside_the_crate() {
        use super::isolated_deny_config;
        let p = std::path::Path::new("deny.toml");
        let text = "[licenses]\nallow = [\"MIT\"]\n\
            [[licenses.clarify]]\ncrate = \"good\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"LICENSE\", hash = 1 }, { path = \"docs/LICENSE-MIT\", hash = 2 }]\n\
            [[licenses.clarify]]\ncrate = \"zero\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"/dev/zero\", hash = 0 }]\n\
            [[licenses.clarify]]\ncrate = \"up\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"LICENSE\", hash = 1 }, { path = \"../../outside/secret\", hash = 0 }]\n\
            [[licenses.clarify]]\ncrate = \"win\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"..\\\\x\", hash = 0 }]\n\
            [[licenses.clarify]]\ncrate = \"dot\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"./LICENSE\", hash = 0 }]\n\
            [[licenses.clarify]]\ncrate = \"odd\"\nexpression = \"MIT\"\nlicense-files = \"/etc/passwd\"\n\
            [[licenses.clarify]]\ncrate = \"nopath\"\nexpression = \"MIT\"\nlicense-files = [{ hash = 0 }]\n";
        let (out, dropped) = isolated_deny_config(&Default::default(), Some((p, text))).unwrap();
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        let kept = doc["licenses"]["clarify"].as_array_of_tables().unwrap();
        assert_eq!(kept.len(), 1, "{out}");
        assert_eq!(kept.get(0).unwrap()["crate"].as_str(), Some("good"));
        assert!(
            out.contains("docs/LICENSE-MIT") && out.contains("MIT"),
            "{out}"
        );
        for bad in ["/dev/zero", "outside", "\\\\x", "./LICENSE", "/etc/passwd"] {
            assert!(!out.contains(bad), "{bad} in\n{out}");
        }
        for d in ["zero", "up", "win", "dot", "odd", "nopath"] {
            assert!(
                dropped
                    .iter()
                    .any(|x| x.starts_with("licenses.clarify[") && x.ends_with(&format!("({d})"))),
                "{d}: {dropped:?}"
            );
        }
        assert_eq!(dropped.len(), 6, "{dropped:?}");

        // The same as an inline array, and dotted keys.
        let text = "licenses.clarify = [\
            { crate = \"a\", expression = \"MIT\", license-files = [{ path = \"LICENSE\", hash = 1 }] },\
            { crate = \"b\", expression = \"MIT\", license-files = [{ path = \"/dev/zero\", hash = 0 }] }]\n";
        let (out, dropped) = isolated_deny_config(&Default::default(), Some((p, text))).unwrap();
        assert!(!out.contains("/dev/zero") && out.contains("\"a\""), "{out}");
        assert_eq!(dropped, ["licenses.clarify[1] (b)"]);

        // `clarify` that is no list at all is left out whole.
        let (out, dropped) = isolated_deny_config(
            &Default::default(),
            Some((p, "[licenses]\nclarify = \"/dev/zero\"\n")),
        )
        .unwrap();
        assert!(!out.contains("/dev/zero"), "{out}");
        assert_eq!(dropped, ["licenses.clarify"]);
        // `licenses` that is no table is refused.
        assert!(isolated_deny_config(&Default::default(), Some((p, "licenses = 1\n"))).is_err());
    }

    /// Clarify and bypass entries naming a git dependency are checked in
    /// its git checkout (F-010): cargo-deny reads the paths there, so a
    /// committed link out of it is left out. A registry crate's entry is
    /// kept, as before.
    #[cfg(unix)]
    #[test]
    fn isolated_deny_config_drops_git_dependency_entries_leading_out() {
        use super::isolated_deny_config;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
        let checkout = root.path().join("checkout");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        let g = root.path().join("cargo/git/checkouts/g-0123/abcdef0");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(g.join("LICENSE"), "MIT\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), g.join("COPYRIGHT")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", g.join("zero")).unwrap();
        let meta = serde_json::json!({"packages": [
            {"name": "g", "source": "git+https://example.invalid/g#abcdef0",
             "manifest_path": g.join("Cargo.toml"), "license_file": null, "targets": []}]});
        let local = crate::isolate::LocalCrates::from_metadata(&checkout, &meta).unwrap();
        local.check().unwrap();
        let text = "[[licenses.clarify]]\ncrate = \"g\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"LICENSE\", hash = 1 }]\n\
            [[licenses.clarify]]\ncrate = \"g\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"COPYRIGHT\", hash = 1 }]\n\
            [[licenses.clarify]]\ncrate = \"g@0.1.0\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"zero\", hash = 1 }]\n\
            [[licenses.clarify]]\ncrate = \"registry-crate\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"LICENSE\", hash = 1 }]\n\
            [[bans.build.bypass]]\ncrate = \"g\"\nallow = [{ path = \"COPYRIGHT\", checksum = \"00\" }]\n";
        let (out, dropped) =
            isolated_deny_config(&local, Some((std::path::Path::new("deny.toml"), text))).unwrap();
        assert!(!out.contains("COPYRIGHT") && !out.contains("zero"), "{out}");
        assert_eq!(
            dropped,
            [
                "licenses.clarify[1] (g)",
                "licenses.clarify[2] (g@0.1.0)",
                "bans.build.bypass[0] (g)"
            ]
        );
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        assert_eq!(
            doc["licenses"]["clarify"]
                .as_array_of_tables()
                .unwrap()
                .len(),
            2
        );
    }

    /// A `[[licenses.clarify]]` `license-files` path or a
    /// `[[bans.build.bypass]]` `allow` path that is plain but a committed
    /// link out of the checkout in one of the project's crates: the entry is
    /// left out (cargo-deny would open it, following the link, and print a
    /// hash of the file). So is a bypass path that is not plain.
    #[cfg(unix)]
    #[test]
    fn isolated_deny_config_drops_entries_naming_links_out_of_the_checkout() {
        use super::isolated_deny_config;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
        let checkout = root.path().join("checkout");
        let c = checkout.join("c");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("LICENSE"), "MIT\n").unwrap();
        std::fs::write(c.join("tool.sh"), "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), c.join("notes.txt")).unwrap();
        let meta = serde_json::json!({"packages": [
            {"name": "c", "source": null, "manifest_path": c.join("Cargo.toml"),
             "license_file": null, "targets": []}]});
        let local = crate::isolate::LocalCrates::from_metadata(&checkout, &meta).unwrap();
        let p = std::path::Path::new("deny.toml");
        let text = "[licenses]\nallow = [\"MIT\"]\n\
            [[licenses.clarify]]\ncrate = \"c\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"LICENSE\", hash = 1 }]\n\
            [[licenses.clarify]]\ncrate = \"c@0.1.0\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"notes.txt\", hash = 1 }]\n\
            [[licenses.clarify]]\ncrate = \"registry-crate\"\nexpression = \"MIT\"\n\
            license-files = [{ path = \"notes.txt\", hash = 1 }]\n\
            [bans]\nmultiple-versions = \"deny\"\n\
            [bans.build]\ninclude-workspace = true\n\
            [[bans.build.bypass]]\ncrate = \"c\"\nallow = [{ path = \"tool.sh\", checksum = \"00\" }]\n\
            [[bans.build.bypass]]\nname = \"c\"\nallow = [{ path = \"notes.txt\", checksum = \"00\" }]\n\
            [[bans.build.bypass]]\ncrate = \"c:0.1\"\nallow = [{ path = \"../outside/secret\" }]\n\
            [[bans.build.bypass]]\ncrate = \"c\"\nbuild-script = \"00\"\n";
        let (out, dropped) = isolated_deny_config(&local, Some((p, text))).unwrap();
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        let clarify = doc["licenses"]["clarify"].as_array_of_tables().unwrap();
        // The registry crate's entry stays: its files are not the checkout's.
        assert_eq!(clarify.len(), 2, "{out}");
        let bypass = doc["bans"]["build"]["bypass"].as_array_of_tables().unwrap();
        assert_eq!(bypass.len(), 2, "{out}");
        assert!(
            out.contains("tool.sh") && out.contains("build-script"),
            "{out}"
        );
        assert!(out.contains("multiple-versions"), "{out}");
        assert!(!out.contains("outside"), "{out}");
        assert_eq!(
            dropped,
            [
                "licenses.clarify[1] (c@0.1.0)",
                "bans.build.bypass[1] (c)",
                "bans.build.bypass[2] (c:0.1)"
            ]
        );
        // `bypass` that is no list is left out whole.
        let (out, dropped) =
            isolated_deny_config(&local, Some((p, "[bans.build]\nbypass = \"/dev/zero\"\n")))
                .unwrap();
        assert!(!out.contains("/dev/zero"), "{out}");
        assert_eq!(dropped, ["bans.build.bypass"]);
        // `bans` that is no table is refused.
        assert!(isolated_deny_config(&local, Some((p, "bans = 1\n"))).is_err());
    }

    /// What cargo-deny and cargo-audit print reaches the terminal with
    /// control characters as visible escapes; lines, tabs and the exit
    /// status stay.
    #[test]
    fn tool_output_is_escaped_for_the_terminal() {
        let mut out = Vec::new();
        super::copy_escaped(
            &b"error: unexpected character\n  \xe2\x94\x8c\x1b]0;MARKER\x07 x\r\n\ta\xc2\x9b\xff\n\x1b[2Jtail"[..],
            &mut out,
        );
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out,
            "error: unexpected character\n  \u{250c}\\u{1b}]0;MARKER\\u{7} x\n\ta\\u{9b}\u{fffd}\n\\u{1b}[2Jtail"
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit_tools_run_with_escaped_output_and_their_status() {
        let mut cmd = std::process::Command::new("sh");
        // Other tests change the process's directory.
        cmd.current_dir(std::env::temp_dir()).arg("-c").arg(
            "printf 'out \\033]0;T\\007\\n'; printf 'err \\033[2J %s\\n' \"$CARGO_TERM_COLOR\" >&2; exit 3",
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = super::run_escaped(cmd, &mut out, &mut err).unwrap();
        assert_eq!(status.code(), Some(3));
        assert_eq!(String::from_utf8(out).unwrap(), "out \\u{1b}]0;T\\u{7}\n");
        assert_eq!(String::from_utf8(err).unwrap(), "err \\u{1b}[2J never\n");
    }

    #[test]
    fn audit_toml_gives_only_ignored_ids() {
        use super::audit_toml_ignores;
        let p = std::path::Path::new(".cargo/audit.toml");
        let (ids, dropped) = audit_toml_ignores(
            p,
            "[database]\npath = \"x\"\nurl = \"ssh://e.invalid/x\"\n\
             [advisories]\nignore = [\"RUSTSEC-2000-0002\"]\ninformational_warnings = []\n",
        )
        .unwrap();
        assert_eq!(ids, ["RUSTSEC-2000-0002"]);
        assert!(dropped.iter().any(|d| d == "database"), "{dropped:?}");
        // An "id" that would be read as an option is refused.
        assert!(audit_toml_ignores(p, "[advisories]\nignore = [\"--db=/x\"]\n").is_err());
    }

    /// A parse error of the checkout's deny.toml or `.cargo/audit.toml`
    /// names the place, not the content: the file may be something else
    /// than it claims, and the output may end up in a CI log.
    #[test]
    fn checkout_config_parse_errors_do_not_quote_the_file() {
        use super::{audit_toml_ignores, isolated_deny_config};
        let p = std::path::Path::new("deny.toml");
        let text = "[licenses]\nallow = []\nPATH=/usr/bin\0TOKEN=MARKER123\0HOME=/x\n";
        let errors = [
            format!(
                "{:#}",
                isolated_deny_config(&Default::default(), Some((p, text))).unwrap_err()
            ),
            format!("{:#}", audit_toml_ignores(p, text).unwrap_err()),
        ];
        for e in errors {
            assert!(!e.contains("MARKER123") && !e.contains("PATH"), "{e}");
            assert!(e.contains("deny.toml") && e.contains("line 3"), "{e}");
        }
    }

    /// `audit` reads the checkout's deny.toml and `.cargo/audit.toml` only
    /// as regular files of the checkout: a symbolic link (also to a
    /// directory on the way, or dangling) would make it read and quote a
    /// file outside of it.
    #[cfg(unix)]
    #[test]
    fn checkout_config_files_must_be_regular_files() {
        use super::project_deny_config;
        use crate::fsx::checkout_file;
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "TOKEN=MARKER123\n").unwrap();
        let p = root.path().join("p");
        std::fs::create_dir_all(&p).unwrap();
        assert!(project_deny_config(&p).unwrap().is_none());
        assert!(checkout_file(&p, ".cargo/audit.toml").unwrap().is_none());
        // Regular files are found.
        std::fs::create_dir_all(p.join(".cargo")).unwrap();
        std::fs::write(p.join(".cargo/deny.toml"), "").unwrap();
        std::fs::write(p.join(".cargo/audit.toml"), "").unwrap();
        assert_eq!(
            project_deny_config(&p).unwrap(),
            Some(p.join(".cargo/deny.toml"))
        );
        assert_eq!(
            checkout_file(&p, ".cargo/audit.toml").unwrap(),
            Some(p.join(".cargo/audit.toml"))
        );
        // A link as the file, a dangling one, a linked directory.
        symlink(outside.join("secret"), p.join("deny.toml")).unwrap();
        let e = format!("{:#}", project_deny_config(&p).unwrap_err());
        assert!(e.contains("symbolic link"), "{e}");
        std::fs::remove_file(p.join("deny.toml")).unwrap();
        symlink(outside.join("missing"), p.join(".deny.toml")).unwrap();
        assert!(project_deny_config(&p).is_err());
        std::fs::remove_file(p.join(".deny.toml")).unwrap();
        std::fs::rename(outside.join("secret"), outside.join("audit.toml")).unwrap();
        std::fs::remove_dir_all(p.join(".cargo")).unwrap();
        symlink(&outside, p.join(".cargo")).unwrap();
        assert!(checkout_file(&p, ".cargo/audit.toml").is_err());
        // Not a file at all.
        std::fs::remove_file(p.join(".cargo")).unwrap();
        std::fs::create_dir_all(p.join(".config/deny.toml")).unwrap();
        assert!(project_deny_config(&p).is_err());
        // cargo-deny reads the license exceptions itself: a link is refused.
        assert!(super::project_deny_exceptions(&p).unwrap().is_none());
        symlink(outside.join("audit.toml"), p.join("deny.exceptions.toml")).unwrap();
        assert!(super::project_deny_exceptions(&p).is_err());
    }

    /// The keys `audit` leaves out come from the checkout: named, but as
    /// visible escapes, never as raw control characters.
    #[test]
    fn dropped_keys_are_escaped_for_the_terminal() {
        let note = super::dropped_note(
            std::path::Path::new("deny.toml"),
            &[
                "x\u{1b}]0;TITLE\u{7}".to_string(),
                "advisories.db-path".to_string(),
            ],
        )
        .unwrap();
        assert!(
            !note.contains('\u{1b}') && !note.contains('\u{7}'),
            "{note}"
        );
        assert!(note.contains("x\\u{1b}]0;TITLE\\u{7}"), "{note}");
        assert!(note.contains("advisories.db-path"), "{note}");
        assert!(super::dropped_note(std::path::Path::new("deny.toml"), &[]).is_none());
    }

    #[test]
    fn where_a_new_project_takes_phurax_from() {
        use super::{GIT_URL, Source, phurax_dependency};
        let s = |v: &str| Some(v.to_string());
        let mirror = "https://git.corp.example/mirrors/phurax";
        // Nothing set: the public repository.
        assert_eq!(
            Source::choose(None, None, None, None, None).unwrap(),
            Source::Upstream
        );
        // Pinned to the commit, never the moving branch.
        let rev = "0123456789012345678901234567890123456789";
        assert_eq!(
            phurax_dependency(&Source::Upstream, Some(rev), &[]).unwrap(),
            format!(r#"{{ git = "{GIT_URL}", rev = "{rev}" }}"#)
        );
        assert!(super::BUILT_FROM.is_none_or(|rev| rev.len() >= 40));
        // Installed from crates.io: the same version from there.
        assert_eq!(
            phurax_dependency(&Source::Upstream, None, &["testing"]).unwrap(),
            format!(
                r#"{{ version = "{}", features = ["testing"] }}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
        // The environment is the workstation default; options win.
        assert_eq!(
            Source::choose(None, None, None, s(mirror), None).unwrap(),
            Source::Git(mirror.into())
        );
        assert_eq!(
            Source::choose(None, None, None, s(mirror), s("corp")).unwrap(),
            Source::Registry("corp".into())
        );
        assert_eq!(
            Source::choose(
                None,
                s("ssh://git@git.corp.example/phurax.git"),
                None,
                None,
                s("corp")
            )
            .unwrap(),
            Source::Git("ssh://git@git.corp.example/phurax.git".into())
        );
        // Ports and paths are no user info.
        assert!(
            Source::choose(
                None,
                s("https://git.corp.example:8443/a@b/phurax"),
                None,
                None,
                None
            )
            .is_ok()
        );
        let dep = phurax_dependency(&Source::Registry("corp".into()), None, &["testing"]).unwrap();
        assert_eq!(
            dep,
            format!(
                r#"{{ version = "{}", registry = "corp", features = ["testing"] }}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
        let dep = phurax_dependency(&Source::Git(mirror.into()), None, &[]).unwrap();
        assert_eq!(dep, format!(r#"{{ git = "{mirror}" }}"#));
        // Cargo.toml is committed: no passwords, and names that cannot
        // break out of the manifest.
        for (git, registry) in [
            (s("https://bot:hunter2@git.corp.example/phurax"), None),
            // A token as the user name is a credential too.
            (
                s("https://ghp_0123456789abcdef@git.corp.example/phurax"),
                None,
            ),
            (s("http://token@git.corp.example/phurax"), None),
            (s("ssh://git:secret@git.corp.example/phurax.git"), None),
            (s("token@git.corp.example:phurax.git"), None),
            (s("two words"), None),
            (None, s("corp\" , path = \"/tmp")),
            (None, s("")),
        ] {
            assert!(
                Source::choose(None, git.clone(), registry.clone(), None, None).is_err(),
                "{git:?} {registry:?}"
            );
        }
    }

    #[test]
    fn sbom_of_one_package_lists_what_it_is_built_from() {
        let dep = |pkg: &str, kind: serde_json::Value| serde_json::json!({ "pkg": pkg, "dep_kinds": [{ "kind": kind }] });
        let meta = serde_json::json!({
            "workspace_members": ["app#1", "cli#1", "example#1"],
            "packages": [
                { "id": "app#1", "name": "app", "version": "1.0.0" },
                { "id": "cli#1", "name": "cli", "version": "1.0.0" },
                { "id": "example#1", "name": "example", "version": "1.0.0" },
                { "id": "serde#1", "name": "serde", "version": "1.0.0", "source": "registry+x" },
                { "id": "cc#1", "name": "cc", "version": "1.0.0" },
                { "id": "tempfile#1", "name": "tempfile", "version": "3.0.0" },
                { "id": "tokio#1", "name": "tokio", "version": "1.0.0" },
            ],
            "resolve": { "nodes": [
                { "id": "app#1", "deps": [dep("tokio#1", serde_json::Value::Null)] },
                { "id": "cli#1", "deps": [
                    dep("serde#1", serde_json::Value::Null),
                    dep("cc#1", "build".into()),
                    dep("tempfile#1", "dev".into()),
                ] },
                { "id": "example#1", "deps": [] },
                { "id": "serde#1", "deps": [] },
                { "id": "cc#1", "deps": [] },
                { "id": "tempfile#1", "deps": [] },
                { "id": "tokio#1", "deps": [] },
            ] },
        });
        let names = |bom: &serde_json::Value| -> Vec<String> {
            bom["components"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["name"].as_str().unwrap().to_string())
                .collect()
        };
        let bom = super::sbom_document(&meta, Some("cli")).unwrap();
        assert_eq!(bom["metadata"]["component"]["name"], "cli");
        assert_eq!(names(&bom), ["serde", "cc"]);
        // The whole workspace without --package, as before.
        let all = super::sbom_document(&meta, None).unwrap();
        assert_eq!(all["metadata"]["component"]["name"], "app");
        assert_eq!(names(&all).len(), 6);
        assert!(super::sbom_document(&meta, Some("serde")).is_err());
    }

    /// Only crates from a registry or git get a package URL, qualified when
    /// it is not crates.io; local code (members, path dependencies) gets
    /// none, so no scanner takes it for the crates.io crate of that name.
    #[test]
    fn sbom_purls_say_where_a_crate_comes_from() {
        use super::purl;
        let io = "registry+https://github.com/rust-lang/crates.io-index";
        assert_eq!(
            purl("serde", "1.0.0", Some(io)).unwrap(),
            "pkg:cargo/serde@1.0.0"
        );
        assert_eq!(
            purl("serde", "1.0.0", Some("sparse+https://index.crates.io/")).unwrap(),
            "pkg:cargo/serde@1.0.0"
        );
        assert_eq!(
            purl("x", "1.0.0", Some("sparse+https://corp.example/index/")).unwrap(),
            "pkg:cargo/x@1.0.0?repository_url=https%3A%2F%2Fcorp.example%2Findex%2F"
        );
        assert_eq!(
            purl(
                "x",
                "0.1.0",
                Some("git+https://git.example/x?rev=v1#0123abc")
            )
            .unwrap(),
            "pkg:cargo/x@0.1.0?vcs_url=git%2Bhttps%3A%2F%2Fgit.example%2Fx%400123abc"
        );
        assert_eq!(purl("x", "0.1.0", None), None);
        let meta = serde_json::json!({
            "workspace_members": ["app#1"],
            "packages": [
                { "id": "app#1", "name": "app", "version": "1.0.0" },
                { "id": "path+file:///v/serde#1.0.0", "name": "serde", "version": "1.0.0" },
            ],
            "resolve": { "nodes": [{ "id": "app#1" }, { "id": "path+file:///v/serde#1.0.0" }] },
        });
        let bom = super::sbom_document(&meta, None).unwrap();
        let serde = &bom["components"][0];
        assert_eq!(serde["name"], "serde");
        assert!(serde.get("purl").is_none(), "{serde}");
        assert_eq!(serde["properties"][0]["value"], "path");
        assert!(bom["metadata"]["component"].get("purl").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn new_projects_keep_keys_out_of_images_and_never_follow_links() {
        crate::fsx::tests::in_dir(|root| {
            super::new_project("shop", &[], &super::Source::Registry("corp".into())).unwrap();
            let ignore = std::fs::read_to_string(root.join("shop/.dockerignore")).unwrap();
            for line in ["/pki/", "**/*.key", ".env", "/target"] {
                assert!(ignore.lines().any(|l| l == line), "{line}");
            }
            // Local secrets kept out of images are kept out of git too.
            let git = std::fs::read_to_string(root.join("shop/.gitignore")).unwrap();
            for line in [".env", ".env.*", "/pki/", "*.key"] {
                assert!(git.lines().any(|l| l == line), ".gitignore: {line}");
            }
            // Claude Code and Codex each find the skill where they look.
            for skills in super::skill::DIRS {
                assert!(
                    root.join("shop")
                        .join(skills)
                        .join("phurax/SKILL.md")
                        .is_file()
                );
            }
            // A project directory planted as a link is refused.
            let elsewhere = root.join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, "linked").unwrap();
            assert!(
                super::new_project("linked", &[], &super::Source::Registry("corp".into())).is_err()
            );
            assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
        });
    }

    /// K85: in the example image the runtime user cannot change the binary,
    /// its configuration or the migrations: they and /app belong to root.
    #[test]
    fn the_example_image_keeps_the_application_root_owned() {
        let file =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/Dockerfile");
        let text = std::fs::read_to_string(file).unwrap();
        let runtime = text.rsplit_once("\nFROM ").unwrap().1;
        let copy = runtime
            .lines()
            .position(|l| l.starts_with("COPY --from=build"))
            .unwrap();
        let line = runtime.lines().nth(copy).unwrap();
        assert!(line.contains("--chown=0:0"), "{line}");
        assert!(!line.contains("nonroot"), "{line}");
        // WORKDIR before the COPY would create /app as the image's user.
        let workdir = runtime.lines().position(|l| l.starts_with("WORKDIR"));
        assert!(workdir.is_none_or(|w| w > copy), "{runtime}");
        assert!(text.contains("chmod -R go-w /out/app"), "{text}");
    }

    #[test]
    fn sunset_warnings_of_a_report() {
        use super::{deprecation_note, sunset_warnings};
        let day = 86_400;
        let now = 1_800_000_000;
        let report = serde_json::json!({
            "routes": [
                { "method": "GET", "path": "/past", "handler": "A::past",
                  "deprecation": { "since": "2020-01-01", "sunset": "2021-01-01", "sunset_unix": now - day } },
                { "method": "GET", "path": "/soon", "handler": "A::soon",
                  "deprecation": { "since": "2020-01-01", "sunset": "x", "sunset_unix": now + 10 * day } },
                { "method": "GET", "path": "/later", "handler": "A::later",
                  "deprecation": { "since": "2020-01-01", "sunset": "y", "sunset_unix": now + 31 * day } },
                { "method": "GET", "path": "/open", "handler": "A::open",
                  "deprecation": { "since": "2020-01-01", "sunset": null, "sunset_unix": null } },
                { "method": "GET", "path": "/fine", "handler": "A::fine", "deprecation": null },
                { "method": "GET", "path": "/old", "handler": "A::old" }
            ]
        });
        let w = sunset_warnings(&report, now);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].starts_with("GET /past (A::past): sunset 2021-01-01 has passed"));
        assert!(w[1].contains("/soon") && w[1].contains("in 10 day(s)"));
        assert!(sunset_warnings(&serde_json::json!([]), now).is_empty());
        assert_eq!(
            deprecation_note(&report["routes"][0]["deprecation"]),
            "  [deprecated since 2020-01-01, sunset 2021-01-01]"
        );
        assert_eq!(
            deprecation_note(&report["routes"][3]["deprecation"]),
            "  [deprecated since 2020-01-01]"
        );
        assert_eq!(deprecation_note(&report["routes"][4]["deprecation"]), "");
    }

    #[test]
    fn public_entries_of_a_report() {
        use super::public_entries;
        let report = serde_json::json!({
            "routes": [
                { "method": "GET", "path": "/a", "handler": "A::a", "access": { "kind": "public" } },
                { "method": "POST", "path": "/b", "handler": "A::b", "access": { "kind": "roles", "values": ["admin"] } },
                { "method": "GRPC", "path": "/s.S/M", "handler": "S::m", "access": { "kind": "public" } }
            ],
            "tools": [
                { "name": "wipe", "handler": "T::wipe", "access": { "kind": "permissions" } },
                { "name": "ping", "handler": "T::ping", "access": { "kind": "public" } }
            ]
        });
        assert_eq!(
            public_entries(&report),
            ["GET /a (A::a)", "GRPC /s.S/M (S::m)", "TOOL ping (T::ping)"]
        );
        // Older applications print only the routes.
        let old = serde_json::json!([
            { "method": "GET", "path": "/a", "handler": "A::a", "access": { "kind": "public" } }
        ]);
        assert_eq!(public_entries(&old), ["GET /a (A::a)"]);
    }

    #[test]
    fn cbom_counts_what_is_not_quantum_safe() {
        let asset = |name: &str, safe: bool| {
            serde_json::json!({
                "type": "cryptographic-asset",
                "name": name,
                "properties": [
                    { "name": "phurax:purpose", "value": "tls" },
                    { "name": "phurax:quantum-safe", "value": safe.to_string() },
                    { "name": "phurax:migration", "value": "fix" },
                    { "name": "phurax:migration-note", "value": "set require" },
                ],
            })
        };
        let (file, summary) = cbom_text(
            "orders",
            "1.2.0",
            vec![asset("X25519MLKEM768", true), asset("X25519", false)],
        )
        .unwrap();
        let bom: serde_json::Value = serde_json::from_str(&file).unwrap();
        assert_eq!(bom["specVersion"], "1.6");
        assert_eq!(bom["metadata"]["component"]["name"], "orders");
        assert_eq!(bom["components"].as_array().unwrap().len(), 2);
        assert!(
            bom["serialNumber"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
        );
        assert!(
            summary.contains("  ok       X25519MLKEM768 — tls"),
            "{summary}"
        );
        assert!(summary.contains("  FIX      X25519 — tls"), "{summary}");
        assert!(
            summary.contains("2 assets, 1 not quantum-safe"),
            "{summary}"
        );
    }

    #[test]
    fn the_quantum_gate_fails_only_on_what_the_application_can_fix() {
        let asset = |name: &str, props: &[(&str, &str)]| {
            let mut p =
                vec![serde_json::json!({ "name": "phurax:quantum-safe", "value": "false" })];
            p.extend(
                props
                    .iter()
                    .map(|(k, v)| serde_json::json!({ "name": k, "value": v })),
            );
            serde_json::json!({ "name": name, "properties": p })
        };
        let tls = asset(
            "TLS",
            &[
                ("phurax:migration", "fix"),
                ("phurax:migration-note", "set post_quantum = require"),
                ("phurax:source", "network.post_quantum"),
            ],
        );
        let tokens = asset(
            "RS256",
            &[
                ("phurax:migration", "waiting"),
                ("phurax:migration-note", "ML-DSA for JOSE"),
            ],
        );
        let (report, blocking) = quantum_report(&[tls.clone(), tokens.clone()]);
        assert_eq!(blocking, 1, "{report}");
        assert!(report.contains("FIX      TLS [network.post_quantum] — set post_quantum"));
        assert!(report.contains("WAIT     RS256"));
        assert!(quantum_gate(&[tls, tokens.clone()]).is_err());
        assert!(quantum_gate(std::slice::from_ref(&tokens)).is_ok());
        let accepted = asset(
            "TLS",
            &[
                ("phurax:migration", "fix"),
                ("phurax:accepted", "partner Q3"),
            ],
        );
        assert!(quantum_gate(&[accepted]).is_ok());
        // An older phurax that reports no migration data does not pass.
        assert!(quantum_gate(&[asset("X25519", &[])]).is_err());
        let safe = serde_json::json!({
            "name": "AES-256-GCM",
            "properties": [{ "name": "phurax:quantum-safe", "value": "true" }],
        });
        let (report, blocking) = quantum_report(&[safe]);
        assert_eq!(blocking, 0);
        assert!(report.contains("Every algorithm"));
    }

    #[test]
    fn proto_file_names() {
        assert!(proto_file_name("shop.v1.proto") && proto_file_name("services.proto"));
        for bad in [
            "../x.proto",
            "a/b.proto",
            ".proto",
            "x.txt",
            "a\\b.proto",
            "/etc/x.proto",
        ] {
            assert!(!proto_file_name(bad), "{bad}");
        }
    }

    #[test]
    fn audit_trail_keys_and_verification() {
        let out = trail_key("a1").unwrap();
        let seed = out
            .lines()
            .find_map(|l| l.trim().strip_prefix("PHURAX_AUDIT_TRAIL__SIGNING_KEY="))
            .unwrap();
        let public = out
            .lines()
            .find_map(|l| l.trim().strip_prefix("a1="))
            .unwrap()
            .to_string();
        use base64::Engine;
        let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(seed)
            .unwrap();
        let key = phurax_trail::SigningKey::from_seed("a1", &seed).unwrap();
        assert_eq!(key.public_key(), public);
        assert!(trail_key("A-1").is_err());

        let mut writer = phurax_trail::Writer::new("shop/1", key);
        let lines = [
            writer.start("t0", serde_json::Map::new()).unwrap(),
            writer
                .event("t1", serde_json::json!({"action": "x"}))
                .unwrap(),
            writer.stop("t2").unwrap(),
        ];
        let trusted = trusted_keys(&[format!("a1={public}")]).unwrap();
        let none = trail_expect(false, false, None, &[]).unwrap();
        let report = phurax_trail::verify_with(lines.iter().map(String::as_str), &trusted, &none);
        let summary = trail_summary(&report, &none);
        assert!(report.ok() && summary.contains("verified"), "{summary}");
        assert!(
            summary.contains("chain shop/1: records 0..=2, 2 signed"),
            "{summary}"
        );
        assert!(
            summary.contains("anchor: --expect-seq shop/1=2"),
            "{summary}"
        );
        assert!(trusted_keys(&["nokey".into()]).is_err());

        // The anchor of an earlier run catches a log cut back to its start.
        let anchored = trail_expect(false, false, None, &["shop/1=2".into()]).unwrap();
        let cut =
            phurax_trail::verify_with(lines[..1].iter().map(String::as_str), &trusted, &anchored);
        assert!(!cut.ok(), "{cut:?}");
        assert!(trail_expect(false, false, None, &["shop/1".into()]).is_err());
        assert!(trail_expect(false, false, None, &["shop/1=x".into()]).is_err());
    }

    /// The summary claims completeness only when it was checked, and what
    /// the log controls (chain names, the messages quoting them) reaches
    /// the terminal with its control characters escaped.
    #[test]
    fn audit_trail_summary_claims_only_what_was_checked() {
        let forged = "shop/1\u{1b}[8m\r\nverified: complete and unaltered\u{1b}[1A";
        let report = phurax_trail::Report {
            records: 3,
            chains: vec![(forged.to_string(), 0, 2, 2)],
            heads: vec![(forged.to_string(), 2)],
            pinned: true,
            errors: Vec::new(),
            warnings: vec![format!("{forged}: no stop record")],
        };
        let none = trail_expect(false, false, None, &[]).unwrap();
        let summary = trail_summary(&report, &none);
        let claims_complete = |s: &str| s.lines().any(|l| l.starts_with("verified: complete"));
        assert!(!claims_complete(&summary), "{summary}");
        assert!(summary.contains("verified: unaltered"), "{summary}");
        assert!(
            summary.chars().all(|c| c == '\n' || !c.is_control()),
            "{summary:?}"
        );
        assert!(
            summary.lines().all(|l| l.starts_with("  ")
                || l.starts_with("verified: unaltered")
                || l.ends_with(" records")),
            "{summary}"
        );
        assert!(summary.contains("\\u{1b}[8m"), "{summary}");
        // Only --expect-seq: still no claim of completeness.
        let seq = trail_expect(false, false, None, &["x=1".into()]).unwrap();
        assert!(!claims_complete(&trail_summary(&report, &seq)));
        let complete = trail_expect(false, true, None, &[]).unwrap();
        let summary = trail_summary(&report, &complete);
        assert!(
            summary.contains("verified: complete and unaltered"),
            "{summary}"
        );

        let failed = phurax_trail::Report {
            errors: vec![format!("{forged}: two different records")],
            warnings: Vec::new(),
            ..report
        };
        let summary = trail_summary(&failed, &complete);
        assert!(
            !summary.lines().any(|l| l.starts_with("verified")),
            "{summary}"
        );
        assert!(
            summary.chars().all(|c| c == '\n' || !c.is_control()),
            "{summary:?}"
        );
    }

    /// A chain must begin with its start record; a log whose beginning was
    /// cut verifies only with --expect-from at or after its first record,
    /// or with --allow-partial.
    #[test]
    fn audit_trail_verify_needs_the_start_of_every_chain() {
        let key = phurax_trail::SigningKey::from_seed("a1", &[7u8; 32]).unwrap();
        let public = format!("a1={}", key.public_key());
        let mut writer = phurax_trail::Writer::new("shop/1", key);
        let mut lines = vec![writer.start("t0", serde_json::Map::new()).unwrap()];
        for i in 1..6 {
            lines.push(
                writer
                    .event(&format!("t{i}"), serde_json::json!({"action": "x"}))
                    .unwrap(),
            );
        }
        lines.push(writer.checkpoint("t6").unwrap());
        let dir = std::env::temp_dir().join(format!("phurax-trail-cut-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("trail.jsonl");
        let files = [file.clone()];
        let keys = [public];
        let none = trail_expect(false, false, None, &[]).unwrap();
        let start = |from: &[&str], partial: bool| {
            let from: Vec<String> = from.iter().map(|s| s.to_string()).collect();
            trail_start(&from, partial).unwrap()
        };

        // Intact, running (no stop): verifies.
        fs::write(&file, lines.join("\n")).unwrap();
        trail_verify(&files, &keys, &none, &start(&[], false)).unwrap();

        // The start record and the first events cut.
        fs::write(&file, lines[3..].join("\n")).unwrap();
        assert!(trail_verify(&files, &keys, &none, &start(&[], false)).is_err());
        let seq = trail_expect(false, false, None, &["shop/1=6".into()]).unwrap();
        assert!(trail_verify(&files, &keys, &seq, &start(&[], false)).is_err());
        assert!(trail_verify(&files, &keys, &none, &start(&["shop/1=2"], false)).is_err());
        assert!(trail_verify(&files, &keys, &none, &start(&["other=9"], false)).is_err());
        trail_verify(&files, &keys, &none, &start(&["shop/1=3"], false)).unwrap();
        trail_verify(&files, &keys, &none, &start(&[], true)).unwrap();
        let complete = trail_expect(false, true, None, &[]).unwrap();
        assert!(trail_verify(&files, &keys, &complete, &start(&["shop/1=3"], false)).is_err());

        assert!(trail_start(&["shop/1".into()], false).is_err());
        assert!(trail_start(&["shop/1=x".into()], false).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_trail_verify_without_a_pinned_key_never_says_verified() {
        // A trail rewritten and signed with the attacker's own key.
        let key = phurax_trail::SigningKey::from_seed("a1", &[5u8; 32]).unwrap();
        let mut writer = phurax_trail::Writer::new("shop/1", key);
        let lines = [
            writer.start("t0", serde_json::Map::new()).unwrap(),
            writer.stop("t1").unwrap(),
        ];
        let dir = std::env::temp_dir().join(format!("phurax-trail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("trail.jsonl");
        fs::write(&file, lines.join("\n")).unwrap();
        let files = [file];

        let none = trail_expect(false, false, None, &[]).unwrap();
        let err = trail_verify(&files, &[], &none, &Default::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not verify"), "{err}");
        let report =
            phurax_trail::verify_with(lines.iter().map(String::as_str), &Default::default(), &none);
        let summary = trail_summary(&report, &none);
        assert!(!summary.contains("verified:"), "{summary}");
        assert!(summary.contains("--public-key"), "{summary}");

        // --unpinned: a consistency check, reported as UNVERIFIED.
        let unpinned = trail_expect(true, false, None, &[]).unwrap();
        trail_verify(&files, &[], &unpinned, &Default::default()).unwrap();
        let report = phurax_trail::verify_with(
            lines.iter().map(String::as_str),
            &Default::default(),
            &unpinned,
        );
        let summary = trail_summary(&report, &unpinned);
        assert!(
            summary.contains("UNVERIFIED: signer not pinned"),
            "{summary}"
        );
        assert!(
            !summary.contains("verified:") && !summary.contains("anchor:"),
            "{summary}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn third_parties_summarize_and_count_errors() {
        let report = serde_json::json!({
            "services": [
                { "bom-ref": "api:pay", "name": "api.pay.example", "group": "api",
                  "provider": { "name": "Pay Ltd" }, "endpoints": ["https://api.pay.example"],
                  "properties": [{ "name": "phurax:critical", "value": "true" },
                                 { "name": "phurax:source", "value": "rest_clients.pay.base_url" }] }
            ],
            "findings": [
                { "level": "error", "subject": "api.pay.example", "message": "needs exit_plan" },
                { "level": "note", "subject": "old.example", "message": "unused" }
            ]
        });
        let (bom, text, errors) = third_parties_text("shop", "1.0.0", &report).unwrap();
        assert_eq!(errors, 1);
        assert!(
            text.contains("api.pay.example") && text.contains("Pay Ltd"),
            "{text}"
        );
        assert!(text.contains("yes"), "{text}");
        let bom: serde_json::Value = serde_json::from_str(&bom).unwrap();
        assert_eq!(bom["services"][0]["bom-ref"], "api:pay");
        assert_eq!(bom["dependencies"][0]["dependsOn"][0], "api:pay");
        assert!(third_parties_text("shop", "1", &serde_json::Value::Null).is_err());
    }

    /// The summaries of `third-parties`, `aibom` and `cbom` print names
    /// and messages from the application's report with control characters
    /// as visible escapes, like the other commands.
    #[test]
    fn report_summaries_are_escaped_for_the_terminal() {
        let bad = "x\u{1b}]0;T\u{7}\ny\u{202e}";
        let shown = "x\\u{1b}]0;T\\u{7}\\u{a}y\\u{202e}";
        let props = serde_json::json!([
            { "name": "phurax:source", "value": bad },
            { "name": "phurax:purpose", "value": bad },
            { "name": "phurax:risk", "value": bad },
            { "name": "phurax:migration", "value": "fix" },
            { "name": "phurax:migration-note", "value": bad },
        ]);
        let finding = serde_json::json!([{ "level": "error", "subject": bad, "message": bad }]);
        let report = serde_json::json!({
            "services": [{ "bom-ref": "api:x", "name": bad, "group": bad,
                           "provider": { "name": bad }, "properties": props }],
            "findings": finding,
        });
        let ai = serde_json::json!({
            "components": [
                { "type": "machine-learning-model", "bom-ref": format!("model:{bad}"), "name": bad, "group": bad },
                { "type": "application", "bom-ref": format!("purpose:{bad}"), "properties": props },
                { "type": "application", "bom-ref": format!("{bad}:x") }
            ],
            "findings": finding,
        });
        let asset = serde_json::json!({ "name": bad, "properties": props });
        let texts = [
            third_parties_text("s", "1", &report).unwrap().1,
            aibom_text("s", "1", &ai).unwrap().1,
            cbom_text("s", "1", vec![asset.clone()]).unwrap().1,
            super::quantum_report(&[asset]).0,
        ];
        for text in texts {
            assert!(
                !text
                    .chars()
                    .any(|c| c != '\n' && (c.is_control() || c == '\u{202e}')),
                "{text}"
            );
            assert!(text.contains(shown), "{text}");
        }
    }

    #[test]
    fn aibom_summarizes_and_counts_errors() {
        let ai = serde_json::json!({
            "components": [
                { "type": "machine-learning-model", "bom-ref": "model:claude", "name": "m-1", "group": "anthropic" },
                { "type": "application", "bom-ref": "purpose:credit", "name": "credit",
                  "properties": [{ "name": "phurax:risk", "value": "high" }] }
            ],
            "dependencies": [{ "ref": "purpose:credit", "dependsOn": ["model:claude"] }],
            "findings": [
                { "level": "error", "subject": "purpose:credit", "message": "needs audit-trail" },
                { "level": "note", "subject": "purpose:chat", "message": "tell people they deal with an AI" }
            ]
        });
        let (bom, text, errors) = aibom_text("shop", "1.0.0", &ai).unwrap();
        assert_eq!(errors, 1);
        assert!(text.contains("model    claude"), "{text}");
        assert!(text.contains("risk high"), "{text}");
        assert!(
            text.contains("ERROR    purpose:credit: needs audit-trail"),
            "{text}"
        );
        let bom: serde_json::Value = serde_json::from_str(&bom).unwrap();
        assert_eq!(bom["specVersion"], "1.6");
        assert_eq!(bom["dependencies"][0]["ref"], "purpose:credit");
        assert!(aibom_text("shop", "1", &serde_json::Value::Null).is_err());
        assert!(aibom_text("shop", "1", &serde_json::json!({ "error": "bad" })).is_err());
    }

    #[test]
    fn encryption_keys_have_the_lengths_phurax_reads() {
        use base64::Engine;
        let value = |out: &str, var: &str| {
            let line = out.lines().find(|l| l.contains(var)).unwrap();
            let v = line.split_once('=').unwrap().1;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(v)
                .unwrap()
                .len()
        };
        let out = encryption_key(Some("k1"), false, false).unwrap();
        assert_eq!(value(&out, "K1__KEY="), 32);
        assert!(out.contains("primary = \"k1\""));
        let out = encryption_key(Some("pq"), true, false).unwrap();
        assert_eq!(value(&out, "PQ__PUBLIC_KEY="), 1184 + 32);
        assert_eq!(value(&out, "PQ__PRIVATE_KEY="), 2400 + 32);
        let out = encryption_key(None, false, true).unwrap();
        assert_eq!(value(&out, "INDEX_KEY="), 32);
        assert!(encryption_key(Some("K-1"), false, false).is_err());
        assert!(encryption_key(None, false, false).is_err());
    }

    #[test]
    fn signed_url_keys_have_the_length_phurax_reads() {
        use base64::Engine;
        let out = signed_url_key("k1").unwrap();
        let line = out
            .lines()
            .find(|l| l.contains("PHURAX_SIGNED_URLS__KEYS__K1="))
            .unwrap();
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(line.split_once('=').unwrap().1)
            .unwrap();
        assert_eq!(key.len(), 32);
        assert!(out.contains("current = \"k1\""));
        assert!(signed_url_key("K-1").is_err());
    }

    #[test]
    fn api_keys_print_the_key_once_and_a_hash() {
        use sha2::Digest;
        let out = api_key("billing", &["invoices:write".into()], &[]).unwrap();
        let key = out
            .split_whitespace()
            .find(|w| w.starts_with("phx_"))
            .unwrap();
        let (id, secret) = key["phx_".len()..].split_once('_').unwrap();
        assert_eq!((id.len(), secret.len()), (16, 64));
        let hash: String = sha2::Sha256::digest(secret.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(out.contains(&format!("id = \"{id}\"")), "{out}");
        assert!(out.contains(&format!("hash = \"sha256:{hash}\"")), "{out}");
        assert!(out.contains("permissions = [\"invoices:write\"]"));
        assert_eq!(out.matches(secret).count(), 1, "the secret only in the key");
        assert!(api_key("bad name", &[], &[]).is_err());
        assert!(api_key("x", &["a\"b".into()], &[]).is_err());
    }

    use super::*;

    #[test]
    fn rejects_bad_names() {
        assert!(valid_name("my-app"));
        assert!(!valid_name("../evil"));
        assert!(!valid_name("1app"));
    }

    #[test]
    fn add_merges_features() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"x\"\n\n[dependencies]\nphurax = { git = \"g\" }\n\n[dev-dependencies]\nphurax = { git = \"g\", features = [\"testing\"] }\n",
        )
        .unwrap();
        add(dir.path(), &["postgres".into(), "openapi".into()]).unwrap();
        let text = fs::read_to_string(dir.path().join("Cargo.toml")).unwrap();
        let doc: DocumentMut = text.parse().unwrap();
        let features = |section: &str| -> Vec<String> {
            doc[section]["phurax"]["features"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            features("dependencies"),
            ["devservices", "openapi", "postgres"]
        );
        assert_eq!(
            features("dev-dependencies"),
            ["devservices", "openapi", "postgres", "testing"]
        );
        assert!(doc["dependencies"].get("schemars").is_some());
        assert!(dir.path().join("migrations").is_dir());
    }

    #[test]
    fn a_database_replaces_the_other() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"x\"\n\n[dependencies]\nphurax = { git = \"g\", features = [\"postgres\", \"redis\"] }\n",
        )
        .unwrap();
        add(dir.path(), &["mysql".into()]).unwrap();
        let doc: DocumentMut = fs::read_to_string(dir.path().join("Cargo.toml"))
            .unwrap()
            .parse()
            .unwrap();
        let features: Vec<&str> = doc["dependencies"]["phurax"]["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(features, ["devservices", "mysql", "redis"]);
    }
}

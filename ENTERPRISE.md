# Phurax in an enterprise

What a platform, security or architecture team needs to know before Phurax goes into a corporate
environment: how it fits the network, the identity provider and the internal mirrors, which
controls it covers, and what the project promises.

## Corporate networks

One section describes the network for every HTTP connection Phurax opens itself: to the identity
provider (discovery, signing keys, session tokens), to Vault and to the OpenTelemetry collector.

```toml
[network]
ca_certs = ["/etc/ssl/corp/root-ca.pem"]   # trusted in addition to the system roots
proxy = "http://proxy.corp.example:3128"   # egress proxy
no_proxy = ["vault.corp.example", ".svc.cluster.local", "10.0.0.0/8"]
post_quantum = "require"                   # default "prefer"
```

- A wrong path, a file without a certificate or a malformed proxy stops the start with the key to
  fix.
- A proxy with credentials (`http://user:password@proxy:3128`) belongs in the environment
  (`PHURAX_NETWORK__PROXY`), not in phurax.toml.
- REST clients trust `ca_certs` as well. They use the proxy only when they ask for it:

  ```toml
  [rest_clients.partner]
  base_url = "https://api.partner.example"
  proxy = true
  ```

  Directly connected clients check every resolved address against internal ranges (SSRF
  protection). A proxy resolves names itself, so behind it that check is the proxy's job; a proxied
  client therefore needs a `base_url` and reaches only that origin and its `allowed_hosts`.
  Environment proxies (`HTTP_PROXY` …) stay ignored by REST clients.
- Databases and brokers bring their own TLS settings: `sslrootcert` in the database URL,
  `[messaging.nats] root_ca`, `[messaging.kafka]`.
- **Post-quantum key exchange.** Every TLS connection Phurax opens offers the hybrid
  X25519MLKEM768 (X25519 combined with ML-KEM-768, FIPS 203) first. This protects against
  "harvest now, decrypt later": traffic recorded today stays secret even when a quantum computer
  can break X25519. Servers without it still connect over X25519 or ECDHE.

  | Connection | `prefer` (default) | `require` |
  |---|---|---|
  | Identity provider, Vault, LLM providers, REST clients, OpenTelemetry (HTTP) | hybrid first | hybrid only; other servers are refused |
  | Cassandra / ScyllaDB, Redis (`rediss://`) | hybrid first | hybrid only |
  | Kafka (librdkafka, OpenSSL 3.6) | hybrid first | hybrid only (`ssl.curves.list`, not overridable) |
  | PostgreSQL, MySQL, NATS, MongoDB | hybrid first | hybrid first (the drivers choose their own groups; MongoDB logs a warning) |
  | SQL Server, Oracle | the driver's defaults | the driver's defaults |

  `require` means TLS 1.3 with X25519MLKEM768 or SECP256R1MLKEM768. The policy is the TLS policy
  of the process, set at startup; a second application in the same process with another policy
  does not start.
- **Crypto inventory.** `cargo-phurax cbom` writes `cbom.cdx.json`, a CycloneDX 1.6 cryptography
  bill of materials. The built application reports it, so it lists what is really in use: the TLS
  key exchange groups and cipher suites under the configured policy, the token signature
  algorithms, session encryption, API key hashing, the random generator. Each entry has its
  purpose and NIST quantum security level (0 = broken by a quantum computer). The terminal summary
  marks those `WEAK`. Keep the file with each release for the post-quantum migration plan your
  regulator asks for (BSI TR-02102, NIST IR 8547). `--profile` picks the configuration (default
  `prod`). Cryptography in your own code and in drivers with their own TLS (Kafka, SQL Server,
  Oracle, MongoDB) is not part of it.
- Phurax serves plain HTTP; TLS towards clients ends at the ingress or the service mesh
  (`cargo-phurax kube` writes the Ingress). The generated Ingress does not publish `/q` (health,
  metrics, OpenAPI): probes and in-cluster scrapers reach the pod directly.
- Behind an ingress, list only the ingress controller in `[http.rate_limit] trusted_proxies` (its
  pod IPs, or a CIDR range only its pods use), never the whole pod network: every host in a listed
  range can set the client address in `X-Forwarded-For` or `Forwarded: for=`. Unlisted, all clients share the proxy's
  connection share (`http.max_connections_per_client`) and rate limit; the log names the proxy the
  first time it reaches the share.
- The NetworkPolicy of `cargo-phurax kube` blocks egress to the cloud credential endpoints
  (instance metadata, including the IPv6 addresses of AWS, GCP and OCI, GKE metadata server, ECS
  task credentials, EKS Pod Identity Agent). An application that uses Workload Identity or Pod
  Identity needs an explicit allow rule for its endpoint.

## Identity providers

Any OpenID Connect provider that signs access tokens with an asymmetric key works: Keycloak,
Microsoft Entra ID, Okta, AD FS, PingFederate and others.

```toml
[auth.oidc]
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
audience = "api://orders"
roles_claim = "groups"            # or "roles" for app roles
tenant_claim = "tid"

[auth.oidc.role_mapping]          # value in the token = role(s) in the application
"7c9e6679-7425-40de-944b-e07fc1f90ae7" = "admin"
"0b5a2f0e-1d0c-4c55-9a51-1f4a3c8e9d10" = ["reader", "auditor"]
```

- Directories name groups by id or by names nobody wants in code. `role_mapping` translates them;
  `#[roles_allowed("admin")]` stays readable. With a mapping, **only mapped values grant roles**: a
  group that happens to be called `admin` grants nothing unless it is listed.
- `issuer` must equal the token's `iss` claim exactly. For Entra ID that depends on the token
  version the API registration accepts (`…/v2.0` for version 2 tokens).
- A token that carries no group list (Entra ID leaves it out for members of very many groups)
  grants no roles. Prefer app roles (`roles_claim = "roles"`) or filter the groups assigned to the
  application.
- ID tokens are no bearer tokens. An untyped token whose `aud` names a client that receives ID
  tokens (`id_token_clients`, by default the `[auth.session] client_id`) must carry an access-token
  claim (`scope`, `scp`, `client_id`, `cid`, `azpacr`, `appidacr` or `token_use`). Give the API its
  own audience (an app registration of its own in Entra ID); set `id_token_clients = []` only if
  your provider issues access tokens without any of these claims for that client. Without
  `[auth.session]`, `id_token_clients` must be set outside dev/test (to the client ids, or `[]`),
  and always under each `[auth.oidc.issuers.<name>]`, which never inherits it.

Several providers, for example staff and partners:

```toml
[auth.oidc]
issuer = "https://login.corp.example/realms/staff"
audience = "orders"

[auth.oidc.issuers.partners]
issuer = "https://partners.example/oauth2/default"
audience = "api://orders"
roles_claim = "groups"

[auth.oidc.issuers.partners.role_mapping]
"Orders-Readers" = "reader"
```

Each provider has its own keys, audience, claims and mapping. The `iss` claim of a token only
selects whose rules apply; the signature decides. A further provider grants no roles and no
permissions of its own unless they are mapped with `role_mapping`; only when you trust its
administrators with this application's roles, set `trust_roles = true` under
`[auth.oidc.issuers.<name>]` (`permissions_claim` there needs it too). Tokens of `[auth.oidc]` whose
`sub` or tenant starts with `oidc:`, `mtls:` or `api-key:` are refused. A token signed by one
provider that names another is refused, as is any issuer that is not listed. Outside dev/test every
provider needs an `audience` and `https`. Cookie sessions (`[auth.session]`) log in at the provider
of `[auth.oidc]`.

## Internal mirrors and restricted build environments

Nothing in a build or a test run has to reach the public internet.

| What | Default | Internal source |
|---|---|---|
| Crates | crates.io | Cargo's own source replacement or registry in `.cargo/config.toml` |
| Phurax in a new project | the public git repository | `cargo-phurax new shop --phurax-git https://git.corp.example/mirrors/phurax`, or `--phurax-registry corp` for a Cargo registry; `PHURAX_GIT` / `PHURAX_REGISTRY` set the default per workstation or CI |
| Dev Service images | Docker Hub, Quay | `[devservices] registry = "registry.corp.example/mirror"`, or one image with `[devservices.postgres] image = "…"` |
| The CLI | release archives with SBOM, checksums and signed provenance | verify with `gh attestation verify`, then host it internally |

Pipelines call the CLI as the binary, `cargo-phurax <command>` (`cargo-phurax audit`,
`cargo-phurax sbom`), as all Phurax documentation does: typed inside a checkout, `cargo phurax`
runs an `[alias] phurax` from the checkout's `.cargo/config.toml` instead (pull requests, vendored
projects). `cargo-phurax --project DIR <command>` works on a checkout from a directory outside it.
`sbom` and `audit` start cargo outside the project, so the checkout's `.cargo/config.toml` and
`rust-toolchain.toml` are not read; a project that needs its own registry, source replacement or
`[patch]` configuration for them passes `--checkout-config` (trusted repositories only).

Below the mirror, images keep their upstream repository path without the host: `postgres:17-alpine`
is pulled as `<registry>/library/postgres:17-alpine`, `quay.io/keycloak/keycloak:26.4` as
`<registry>/keycloak/keycloak:26.4`, `mcr.microsoft.com/mssql/server:2022-latest` as
`<registry>/mssql/server:2022-latest`.

Oracle Database needs the Oracle Instant Client wherever the application runs (developer machines,
CI, the container image); its license allows redistribution in images, but check it against your
policy, and mirror the download like any other artifact.

## Controls

What the framework enforces, and what stays with the application team.

| Control | In Phurax | Yours |
|---|---|---|
| Access control | Every REST endpoint, RPC, MCP tool and WebSocket declares an access rule or the build fails. Roles, permissions, policies per resource. `cargo-phurax routes --json` lists every rule for review; `cargo-phurax verify` prints the public endpoints. | Choosing the rules; reviewing the public list. |
| Authentication | OIDC bearer tokens (asymmetric algorithms only, issuer, audience, expiry, token type), API keys for machines, cookie sessions with PKCE and CSRF protection. | The identity provider, MFA, user lifecycle. |
| Tenant separation | A `#[tenant]` column makes every repository access name a tenant; the type system refuses the rest. | Marking the column. |
| Audit trail | `#[audited]` records who called what with which outcome, including refused and aborted requests, on the tracing target `phurax::audit`; logs can be exported over OTLP. | Marking the endpoints; storing, protecting and retaining the log. |
| Encryption in transit | Outside dev/test the identity provider and Vault must be `https`; REST clients refuse plain `http` unless allowed; mTLS and internal authorities are configuration. Post-quantum key exchange (X25519MLKEM768) is offered first, and can be required. | TLS at the ingress or mesh; database and broker TLS settings. |
| Secrets | From the environment, mounted files or Vault, reloaded without a restart, masked in logs, `Debug` output and the Dev UI. | The secret store and rotation. |
| Input handling | Validation on REST, gRPC and MCP; SQL only through bound parameters; body, header and time limits by default. | Validation rules for your types. |
| Error handling | Problem-details responses without internal messages; details go to the log. | — |
| Availability | Rate limits per IP, principal, tenant and endpoint; timeouts, retries, circuit breakers; health and readiness endpoints. | Limits that fit your load. |
| Supply chain | `cargo deny` policy for licenses, advisories and sources; `cargo-phurax sbom` (CycloneDX); `cargo-phurax cbom` (crypto inventory with quantum security levels); `cargo-phurax audit`; signed provenance for released binaries and images. | Running them in your pipeline; your own dependencies. |
| Development tools | Dev Services, the Dev UI and test identities exist in the `dev` and `test` profiles only and bind to `127.0.0.1`; database and Keycloak admin passwords are random per container. | Running `prod` in production; switching Dev Services off on shared machines. |
| Outgoing calls | REST clients refuse internal addresses, foreign hosts and downgrade redirects by default. | Naming the destinations a service may reach. |

Phurax is not certified against any standard, and its cryptography (rustls with aws-lc-rs) is not
run in a FIPS-validated mode. The table is meant to shorten your own assessment, not to replace
it.

## Versions, support and licensing

- **Versioning.** Releases follow [SemVer](https://semver.org/). Before 1.0, a minor release may
  contain breaking changes; every one is listed in [CHANGELOG.md](CHANGELOG.md).
- **Security fixes** go into the latest release. Reports are handled privately, see
  [SECURITY.md](SECURITY.md).
- **Rust version.** The minimum supported Rust version is the `rust-version` in `Cargo.toml`.
- **Support.** Phurax is a community project: questions and bugs are handled in the GitHub issue
  tracker, without a service level agreement.
- **License.** MIT or Apache-2.0, at your option. The licenses of all dependencies are limited by
  the allow-list in `deny.toml`; `cargo-phurax sbom` lists them for your own review.

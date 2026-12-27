# Enterprise environments

Corporate networks, directories and mirrors are configuration, not patches.
[ENTERPRISE.md](../ENTERPRISE.md) is the guide for platform and security teams, with a table of the
controls Phurax covers.

```toml
[network]                                  # every connection Phurax opens itself
ca_certs = ["/etc/ssl/corp/root-ca.pem"]   # trusted in addition to the system roots
proxy = "http://proxy.corp.example:3128"   # identity provider, Vault, OpenTelemetry collector
no_proxy = ["vault.corp.example", ".svc.cluster.local"]
post_quantum = "require"                   # default "prefer": X25519MLKEM768 offered first

[auth.oidc]
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
audience = "api://orders"
roles_claim = "groups"

[auth.oidc.role_mapping]                   # directory group = role(s) in the application
"7c9e6679-7425-40de-944b-e07fc1f90ae7" = "admin"

[auth.oidc.issuers.partners]               # a second identity provider, with its own rules;
                                           # its subjects and tenants become `oidc:partners:…`
                                           # (`shared_subjects = true` keeps the raw values)
issuer = "https://partners.example/oauth2/default"
audience = "api://orders"

[auth.oidc.issuers.partners.role_mapping]  # a further provider grants only mapped roles
"partner-buyers" = "buyer"

[devservices]
registry = "registry.corp.example/mirror"  # Dev Service images from the internal mirror
```

- **Network:** REST clients trust `ca_certs` too and use the proxy when they ask for it
  (`[rest_clients.<name>] proxy = true`); such a client reaches only its `base_url` and
  `allowed_hosts`, because behind a proxy the address check is the proxy's job. The proxy's own
  host is reachable only on the proxy port: a request or redirect to another port of it is
  refused (`400`), also when `no_proxy` covers that host.
- **Post-quantum TLS:** outgoing TLS offers the hybrid key exchange X25519MLKEM768 (X25519 with
  ML-KEM-768, FIPS 203) first, so traffic recorded today cannot be decrypted later by a quantum
  computer; servers without it still connect over X25519. `post_quantum = "require"` refuses them
  on HTTP connections (identity provider, Vault, LLM providers, REST clients, OpenTelemetry),
  Cassandra, Redis (`rediss://`, which trusts `ca_certs` when set) and Kafka (only the hybrid
  groups in `ssl.curves.list`, which then cannot be overridden). PostgreSQL, MySQL, MongoDB and
  NATS offer the hybrid first too, but their drivers may fall back (MongoDB logs a warning under
  `require`). All of it runs on aws-lc-rs, Kafka on OpenSSL 3.6. The policy belongs to the
  process: one per process.
- **Identity providers:** with a `role_mapping` only mapped values grant roles. Each provider has
  its own keys, audience and mapping; a token signed by one provider that names another is refused.
  A further provider grants no roles and no permissions of its own: map its groups or roles with
  `[auth.oidc.issuers.<name>.role_mapping]`. Only when you trust that provider's administrators
  with this application's roles, set `trust_roles = true` under it; `permissions_claim` on a
  further provider needs it too (the start fails otherwise).
- **Mirrors:** `cargo-phurax new shop --phurax-git <mirror>` or `--phurax-registry <name>` (or
  `PHURAX_GIT` / `PHURAX_REGISTRY` once per workstation) keeps new projects off the public
  repository.

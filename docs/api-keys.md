# API keys

Services and scripts without an identity provider authenticate with `X-API-Key: phx_<id>_<secret>`.
The request runs as the key's principal, so `#[permissions_allowed]`, `#[roles_allowed]`, policies,
tenancy and rate limits apply as for tokens.

```bash
cargo-phurax api-key billing --permissions invoices:write   # prints the key once and the entry below
```

```toml
[auth.api_keys]
enabled = true
cache_secs = 30                       # a revoked key stops working within this time
                                      # (approval decisions check the store at once)

[auth.api_keys.keys.billing]          # holds only a hash: safe to commit
id = "3f9c0a7d5e2b4c18"
hash = "sha256:…"
permissions = ["invoices:write"]
```

With a database feature, keys can also be managed at runtime. Inject `phurax::api_keys::ApiKeys` and use
`issue(NewApiKey { name, permissions, roles, tenant, expires_in, .. })`, `revoke(id)` and `list()`.
They are stored in `phurax_api_keys`. Keys issued this way run as `api-key:<name>#<id>` unless you
set `subject`: names are labels and may repeat. To keep one identity across rotated keys, give
them the same `subject`. Configured key names may contain only letters, digits, `-`, `_` and `.`.

- **Hashed:** only a SHA-256 hash of the secret is stored, and the key is shown once. A secret
  carries 256 random bits, so there is nothing to guess and a fast hash suffices. Hashes are
  compared in constant time.
- **Uniform refusals:** unknown, wrong, expired and revoked keys all get the same `401`, and the
  key is never echoed. Refusals go to the `phurax::audit` log with the key id, never the secret.
- **Rotation without downtime:** a client can hold several valid keys. Issue a new one, deploy
  it, then revoke the old one.
- **Header only:** keys are only accepted in the header, never in URLs. An API key together with
  a bearer token is refused as ambiguous (`400`).

# Secrets

Secrets do not have to be environment variables. Mounted files (Kubernetes secret volumes, Docker
secrets) and HashiCorp Vault are read at startup and again while the application runs:

```toml
[secrets]
dir = "/run/secrets/orders"       # every file is one key: `db__password` → `db.password`
refresh_secs = 30

[secrets.files]                   # or single files
"db.password" = "/run/secrets/db/password"

[secrets.vault]                   # feature `vault`: one KV v2 secret, its fields are keys
address = "https://vault.internal:8200"
mount = "secret"
path = "orders"
auth = "kubernetes"               # or "token": VAULT_TOKEN, never in phurax.toml
role = "orders"
```

- **Startup:** the values become configuration (`db.password`, `auth.session.client_secret`, …)
  and win over `phurax.toml` and the environment; every extension sees them. A source that cannot
  be read stops the startup with the file or the HTTP status.
- **Rotation without a restart:** the sources are read again every `refresh_secs`. The database
  pool uses a rotated `db.password` (or `db.url`) for its new connections. Your own code reads the
  current value where it needs it:

  ```rust
  #[service]
  pub struct Payments {
      #[inject]
      secrets: phurax::Secrets,
  }

  let key = self.secrets.get("app.payment_key");   // Option<Secret>, the current value
  ```

  `secrets.subscribe()` wakes up on every change. Other startup settings (`#[config]` structs,
  OIDC and session client secrets) keep the value from startup until the next restart.
- **Never shown:** `Secret` prints `***` in `Debug` and `Display`; a change is logged to
  `phurax::audit` with the key name only; in the Dev UI every key from a secret source is masked.
  If a source fails while running, the last good values stay in use and one warning is logged.
- **Vault:** `https` is required outside dev/test (`ca_cert` for a private CA), redirects are not
  followed, and Vault's error texts are not passed on. With `auth = "kubernetes"` the pod's service
  account token logs in, and again before the Vault token expires or after it was revoked. Only
  string fields are accepted. `namespace`, `auth_mount` and `jwt_path` are optional.
- `log.*`, `metrics.*` and `otel.*` are read before the secrets and cannot come from them.

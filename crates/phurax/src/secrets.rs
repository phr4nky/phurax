//! Secrets from mounted files and HashiCorp Vault (KV v2, feature `vault`),
//! merged into the configuration at startup and reloaded while running.
//! See [`phurax_core::secrets`] for files and reloading.
//!
//! ```toml
//! [secrets.vault]
//! address = "https://vault.internal:8200"
//! mount = "secret"                # KV v2 mount (default "secret")
//! path = "orders"                 # its fields are configuration keys: "db.password" = "…"
//! auth = "kubernetes"             # or "token" (VAULT_TOKEN, never in phurax.toml)
//! role = "orders"                 # Kubernetes auth role
//! ```
//!
//! - Outside dev/test the address must be `https`; `ca_cert` names a PEM
//!   file for a private CA. Redirects are not followed and responses are
//!   limited to 1 MiB.
//! - With `auth = "kubernetes"` the pod's service account token logs in and
//!   the Vault token is renewed by logging in again before it expires.
//! - Only string fields are accepted; Vault's error messages are not passed
//!   on (they can contain request details), only the status.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
#[cfg(not(feature = "vault"))]
use phurax_core::Error;
use phurax_core::{Config, Container, Extension, Result, SecretSource, Secrets};

#[cfg(feature = "vault")]
pub use vault::VaultSecrets;

#[cfg(feature = "vault")]
mod vault {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use phurax_core::{BoxFuture, Error, Result, SecretSource};
    use serde::Deserialize;

    const MAX_RESPONSE: usize = 1024 * 1024;

    /// `[secrets.vault]`
    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct VaultConfig {
        address: String,
        #[serde(default = "default_mount")]
        mount: String,
        path: String,
        #[serde(default = "default_auth")]
        auth: String,
        role: Option<String>,
        #[serde(default = "default_auth_mount")]
        auth_mount: String,
        #[serde(default = "default_jwt_path")]
        jwt_path: PathBuf,
        namespace: Option<String>,
        ca_cert: Option<PathBuf>,
        #[serde(default = "default_timeout")]
        timeout_secs: u64,
    }

    fn default_mount() -> String {
        "secret".into()
    }
    fn default_auth() -> String {
        "token".into()
    }
    fn default_auth_mount() -> String {
        "kubernetes".into()
    }
    fn default_jwt_path() -> PathBuf {
        "/var/run/secrets/kubernetes.io/serviceaccount/token".into()
    }
    fn default_timeout() -> u64 {
        10
    }

    pub(super) fn valid_path(p: &str) -> bool {
        !p.is_empty()
            && p.len() <= 500
            && p.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
    }

    enum Auth {
        Token(String),
        Kubernetes { role: String, jwt_path: PathBuf },
    }

    /// Reads one KV v2 secret.
    pub struct VaultSecrets {
        http: reqwest::Client,
        address: String,
        mount: String,
        path: String,
        auth_mount: String,
        namespace: Option<String>,
        auth: Auth,
        token: Mutex<Option<(String, Instant)>>,
    }

    #[derive(Deserialize)]
    struct KvResponse {
        data: KvData,
    }

    #[derive(Deserialize)]
    struct KvData {
        data: BTreeMap<String, serde_json::Value>,
    }

    #[derive(Deserialize)]
    struct LoginResponse {
        auth: LoginAuth,
    }

    #[derive(Deserialize)]
    struct LoginAuth {
        client_token: String,
        #[serde(default)]
        lease_duration: u64,
    }

    impl VaultSecrets {
        pub(super) fn from_config(
            cfg: VaultConfig,
            dev_or_test: bool,
            network: &phurax_core::NetworkConfig,
        ) -> Result<Self> {
            let url = url::Url::parse(&cfg.address)
                .map_err(|_| Error::config("secrets.vault.address is not a URL"))?;
            match url.scheme() {
                "https" => {}
                "http" if dev_or_test => {}
                _ => {
                    return Err(Error::config(
                        "secrets.vault.address must be https (http only in dev and test)",
                    ));
                }
            }
            if !url.username().is_empty() || url.password().is_some() || url.query().is_some() {
                return Err(Error::config(
                    "secrets.vault.address must not contain credentials or a query",
                ));
            }
            for (name, value) in [
                ("mount", &cfg.mount),
                ("path", &cfg.path),
                ("auth_mount", &cfg.auth_mount),
            ] {
                if !valid_path(value) {
                    return Err(Error::config(format!(
                        "secrets.vault.{name}: `{value}` is not a Vault path"
                    )));
                }
            }
            let auth = match cfg.auth.as_str() {
                "token" => Auth::Token(
                    std::env::var("VAULT_TOKEN")
                        .ok()
                        .filter(|t| !t.trim().is_empty())
                        .ok_or_else(|| {
                            Error::config(
                                "secrets.vault: auth = \"token\" needs the VAULT_TOKEN environment variable",
                            )
                        })?,
                ),
                "kubernetes" => Auth::Kubernetes {
                    role: cfg.role.clone().filter(|r| !r.is_empty()).ok_or_else(|| {
                        Error::config("secrets.vault: auth = \"kubernetes\" needs a role")
                    })?,
                    jwt_path: cfg.jwt_path.clone(),
                },
                other => {
                    return Err(Error::config(format!(
                        "secrets.vault.auth: `{other}` is unknown (use \"token\" or \"kubernetes\")"
                    )));
                }
            };
            let mut http = network.apply(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(cfg.timeout_secs.max(1))),
            )?;
            if let Some(ca) = &cfg.ca_cert {
                let pem = std::fs::read(ca).map_err(|e| {
                    Error::config(format!("secrets.vault.ca_cert {}: {e}", ca.display()))
                })?;
                let cert = reqwest::Certificate::from_pem(&pem)
                    .map_err(|e| Error::config(format!("secrets.vault.ca_cert: {e}")))?;
                http = http.add_root_certificate(cert);
            }
            let http = http.build().map_err(Error::internal)?;
            Ok(Self {
                http,
                address: cfg.address.trim_end_matches('/').to_string(),
                mount: cfg.mount,
                path: cfg.path,
                auth_mount: cfg.auth_mount,
                namespace: cfg.namespace,
                auth,
                token: Mutex::new(None),
            })
        }

        fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
            let mut req = self
                .http
                .request(method, format!("{}/v1/{path}", self.address));
            if let Some(ns) = &self.namespace {
                req = req.header("X-Vault-Namespace", ns);
            }
            req
        }

        async fn body(res: reqwest::Response, what: &str) -> Result<Vec<u8>> {
            let status = res.status();
            if !status.is_success() {
                // Vault's error text is not passed on.
                return Err(Error::unavailable(format!(
                    "Vault {what}: HTTP {}",
                    status.as_u16()
                )));
            }
            if res
                .content_length()
                .is_some_and(|l| l > MAX_RESPONSE as u64)
            {
                return Err(Error::unavailable(format!(
                    "Vault {what}: response too large"
                )));
            }
            let mut res = res;
            let mut out = Vec::new();
            while let Some(chunk) = res
                .chunk()
                .await
                .map_err(|e| Error::unavailable(format!("Vault {what}: {}", e.without_url())))?
            {
                out.extend_from_slice(&chunk);
                if out.len() > MAX_RESPONSE {
                    return Err(Error::unavailable(format!(
                        "Vault {what}: response too large"
                    )));
                }
            }
            Ok(out)
        }

        async fn token(&self, renew: bool) -> Result<String> {
            let (role, jwt_path) = match &self.auth {
                Auth::Token(t) => return Ok(t.clone()),
                Auth::Kubernetes { role, jwt_path } => (role, jwt_path),
            };
            if !renew
                && let Some((token, until)) =
                    self.token.lock().unwrap_or_else(|e| e.into_inner()).clone()
                && Instant::now() < until
            {
                return Ok(token);
            }
            let jwt = std::fs::read_to_string(jwt_path).map_err(|e| {
                Error::unavailable(format!(
                    "Vault login: service account token {}: {e}",
                    jwt_path.display()
                ))
            })?;
            let res = self
                .request(
                    reqwest::Method::POST,
                    &format!("auth/{}/login", self.auth_mount),
                )
                .json(&serde_json::json!({ "role": role, "jwt": jwt.trim() }))
                .send()
                .await
                .map_err(|e| Error::unavailable(format!("Vault login: {}", e.without_url())))?;
            let body = Self::body(res, "login").await?;
            let login: LoginResponse = serde_json::from_slice(&body)
                .map_err(|_| Error::unavailable("Vault login: unexpected response"))?;
            // Log in again at half the lease, well before the token expires.
            let lease = Duration::from_secs(login.auth.lease_duration.max(60) / 2);
            *self.token.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((login.auth.client_token.clone(), Instant::now() + lease));
            Ok(login.auth.client_token)
        }

        async fn read(&self, token: &str) -> Result<reqwest::Response> {
            self.request(
                reqwest::Method::GET,
                &format!("{}/data/{}", self.mount, self.path),
            )
            .header("X-Vault-Token", token)
            .send()
            .await
            .map_err(|e| Error::unavailable(format!("Vault read: {}", e.without_url())))
        }

        async fn load_now(&self) -> Result<BTreeMap<String, String>> {
            let mut res = self.read(&self.token(false).await?).await?;
            // A revoked or expired login token: log in once more.
            if res.status() == reqwest::StatusCode::FORBIDDEN
                && matches!(self.auth, Auth::Kubernetes { .. })
            {
                res = self.read(&self.token(true).await?).await?;
            }
            let body = Self::body(res, "read").await?;
            let kv: KvResponse = serde_json::from_slice(&body)
                .map_err(|_| Error::unavailable("Vault read: not a KV v2 secret"))?;
            kv.data
                .data
                .into_iter()
                .map(|(k, v)| match v {
                    serde_json::Value::String(s) => Ok((k, s)),
                    _ => Err(Error::config(format!(
                        "Vault secret field `{k}` is not a string"
                    ))),
                })
                .collect()
        }
    }

    impl SecretSource for VaultSecrets {
        fn name(&self) -> &str {
            "vault"
        }

        fn load(&self) -> BoxFuture<'_, Result<BTreeMap<String, String>>> {
            Box::pin(self.load_now())
        }
    }
}

/// Loads `[secrets]` before the other extensions configure themselves and
/// registers [`Secrets`], refreshed in the background.
#[derive(Default)]
pub struct SecretsExtension {
    loaded: Mutex<Option<Secrets>>,
}

#[async_trait]
impl Extension for SecretsExtension {
    fn name(&self) -> &'static str {
        "secrets"
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        #[allow(unused_mut)]
        let mut extra: Vec<Arc<dyn SecretSource>> = Vec::new();
        #[cfg(feature = "vault")]
        if let Some(vault) = config.get_opt::<vault::VaultConfig>("secrets.vault")? {
            let dev_or_test = config.profile().is_dev_or_test();
            let network = phurax_core::NetworkConfig::load(config)?;
            extra.push(Arc::new(VaultSecrets::from_config(
                vault,
                dev_or_test,
                &network,
            )?));
        }
        #[cfg(not(feature = "vault"))]
        if config.contains("secrets.vault") {
            return Err(Error::config(
                "[secrets.vault] needs the `vault` feature of phurax",
            ));
        }
        let secrets = Secrets::load(config, extra).await?;
        *self.loaded.lock().unwrap_or_else(|e| e.into_inner()) = Some(secrets);
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let secrets = self
            .loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_else(|| Secrets::fixed([]));
        secrets.spawn_refresh();
        container.insert(secrets);
        Ok(())
    }
}

#[cfg(all(test, feature = "vault"))]
mod tests {
    use super::vault::*;

    #[test]
    fn vault_paths() {
        assert!(valid_path("secret"));
        assert!(valid_path("apps/orders-prod"));
        for bad in ["", "../x", "a//b", "a/./b", "a b", "a?x", "/a"] {
            assert!(!valid_path(bad), "{bad}");
        }
    }
}

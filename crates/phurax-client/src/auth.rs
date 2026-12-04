//! Outgoing authentication: OAuth2 client credentials and mTLS.
//!
//! ```toml
//! [rest_clients.payments]
//! base_url = "https://payments.internal:8443"
//!
//! [rest_clients.payments.oauth2]
//! token_url = "https://sso.example.com/realms/prod/protocol/openid-connect/token"
//! client_id = "orders"
//! client_secret = "…"                # better: PHURAX_REST_CLIENTS__PAYMENTS__OAUTH2__CLIENT_SECRET
//! scope = "payments:write"
//!
//! [rest_clients.payments.tls]
//! client_cert = "/var/run/secrets/tls/tls.crt"   # PEM, mTLS
//! client_key = "/var/run/secrets/tls/tls.key"
//! ca_cert = "/var/run/secrets/tls/ca.crt"        # extra trusted root
//! ```
//!
//! Tokens are fetched on first use, cached until shortly before they expire
//! (one fetch at a time, however many requests wait) and sent only to the
//! client's own origin: never to `allowed_hosts`, and reqwest drops the
//! header on redirects to other hosts. A `401` answer discards the token and
//! retries the request once with a fresh one. Neither the secret nor tokens
//! appear in logs, errors or `Debug` output.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use phurax_core::{Error, Result};
use reqwest::Url;
use serde::Deserialize;

use crate::ssrf::AddressPolicy;
use crate::{GuardedResolver, check_url};

/// `[rest_clients.<name>.oauth2]`: the client credentials grant (RFC 6749 §4.4).
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OAuth2Config {
    /// The token endpoint.
    pub token_url: String,
    /// The client id.
    pub client_id: String,
    /// The client secret (keep it out of `phurax.toml`: use the environment).
    pub client_secret: String,
    /// Requested scopes, space separated.
    pub scope: Option<String>,
    /// `audience` parameter (Auth0, some gateways).
    pub audience: Option<String>,
    /// `basic` (HTTP Basic, the default) or `post` (credentials in the form).
    pub auth_method: Option<String>,
    /// Renew this many seconds before the token expires (default 30).
    pub refresh_margin_secs: Option<u64>,
}

impl fmt::Debug for OAuth2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Config")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"***")
            .field("scope", &self.scope)
            .field("audience", &self.audience)
            .field("auth_method", &self.auth_method)
            .finish()
    }
}

/// `[rest_clients.<name>.tls]` (or `[rest_client.tls]` for all clients).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// Client certificate chain (PEM) for mTLS.
    pub client_cert: Option<String>,
    /// Its private key (PEM, PKCS#8, PKCS#1 or SEC1); may also be inside
    /// `client_cert`.
    pub client_key: Option<String>,
    /// Extra trusted root certificates (PEM bundle), e.g. an internal CA.
    pub ca_cert: Option<String>,
}

fn read(name: &str, what: &str, path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| {
        Error::config(format!(
            "REST client `{name}`: cannot read tls.{what} `{path}`: {e}"
        ))
    })
}

/// Applies `[tls]` to a client builder.
pub(crate) fn apply_tls(
    name: &str,
    tls: Option<&TlsConfig>,
    mut builder: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder> {
    let Some(tls) = tls else {
        return Ok(builder);
    };
    let err = |what: &str, e: reqwest::Error| {
        // reqwest's message names the PEM problem, never key material.
        Error::config(format!(
            "REST client `{name}`: tls.{what} is not usable: {e}"
        ))
    };
    if let Some(ca) = &tls.ca_cert {
        let pem = read(name, "ca_cert", ca)?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| err("ca_cert", e))?;
        if certs.is_empty() {
            return Err(Error::config(format!(
                "REST client `{name}`: tls.ca_cert `{ca}` holds no certificate"
            )));
        }
        builder = builder.tls_certs_merge(certs);
    }
    match (&tls.client_cert, &tls.client_key) {
        (Some(cert), key) => {
            let mut pem = read(name, "client_cert", cert)?;
            if let Some(key) = key {
                pem.push(b'\n');
                pem.extend(read(name, "client_key", key)?);
            }
            let identity = reqwest::Identity::from_pem(&pem).map_err(|e| err("client_cert", e))?;
            builder = builder.identity(identity);
        }
        (None, Some(_)) => {
            return Err(Error::config(format!(
                "REST client `{name}`: tls.client_key needs tls.client_cert"
            )));
        }
        (None, None) => {}
    }
    Ok(builder)
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: Option<u64>,
}

/// Fetches and caches access tokens for one client.
pub(crate) struct TokenSource {
    client: String,
    http: reqwest::Client,
    url: Url,
    cfg: OAuth2Config,
    basic: bool,
    margin: Duration,
    cached: tokio::sync::Mutex<Option<(Arc<str>, Instant)>>,
}

/// Lifetime assumed when the token response has no `expires_in`.
const DEFAULT_LIFETIME: Duration = Duration::from_secs(60);
const MAX_TOKEN_RESPONSE: usize = 64 << 10;

impl TokenSource {
    pub(crate) fn new(
        client: &str,
        cfg: &OAuth2Config,
        allow_http: bool,
        policy: &AddressPolicy,
        timeouts: (Duration, Duration),
        tls: Option<&TlsConfig>,
    ) -> Result<Self> {
        let err = |m: String| Error::config(format!("REST client `{client}`: oauth2.{m}"));
        for (field, value) in [
            ("token_url", &cfg.token_url),
            ("client_id", &cfg.client_id),
            ("client_secret", &cfg.client_secret),
        ] {
            if value.trim().is_empty() {
                return Err(err(format!("{field} is missing")));
            }
        }
        let url = Url::parse(&cfg.token_url).map_err(|e| err(format!("token_url: {e}")))?;
        let basic = match cfg.auth_method.as_deref().unwrap_or("basic") {
            "basic" => true,
            "post" => false,
            other => {
                return Err(err(format!(
                    "auth_method `{other}` is unknown (use `basic` or `post`)"
                )));
            }
        };
        // The token endpoint is operator configuration, like base_url: its
        // host is trusted, everything else keeps the client's address rules.
        let mut policy = policy.clone();
        policy.trusted_hosts = url
            .host_str()
            .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
            .into_iter()
            .collect();
        check_url(&url, &policy, allow_http).map_err(|e| err(format!("token_url: {e}")))?;
        if url.fragment().is_some() {
            return Err(err("token_url must not have a fragment".into()));
        }
        let builder = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(GuardedResolver {
                policy: Arc::new(policy),
            }))
            .connect_timeout(timeouts.0)
            .timeout(timeouts.1)
            .user_agent("phurax")
            // A redirect would carry the client secret elsewhere.
            .redirect(reqwest::redirect::Policy::none());
        // mTLS-bound tokens (RFC 8705) need the certificate here too.
        let http = apply_tls(client, tls, builder)?
            .build()
            .map_err(|e| err(e.to_string()))?;
        Ok(Self {
            client: client.to_string(),
            http,
            url,
            cfg: cfg.clone(),
            basic,
            margin: Duration::from_secs(cfg.refresh_margin_secs.unwrap_or(30)),
            cached: tokio::sync::Mutex::new(None),
        })
    }

    /// A valid token, from the cache or the token endpoint.
    pub(crate) async fn token(&self) -> Result<Arc<str>> {
        // Held across the fetch: concurrent callers wait for one request.
        let mut cached = self.cached.lock().await;
        if let Some((token, valid_until)) = cached.as_ref()
            && Instant::now() < *valid_until
        {
            return Ok(token.clone());
        }
        let (token, lifetime) = self.fetch().await?;
        let valid_for = lifetime.saturating_sub(self.margin).max(lifetime / 2);
        *cached = Some((token.clone(), Instant::now() + valid_for));
        Ok(token)
    }

    /// Drops `token` if it is still the cached one (it was refused).
    pub(crate) async fn invalidate(&self, token: &str) {
        let mut cached = self.cached.lock().await;
        if cached.as_ref().is_some_and(|(t, _)| &**t == token) {
            *cached = None;
        }
    }

    async fn fetch(&self) -> Result<(Arc<str>, Duration)> {
        let unavailable = |why: &str| {
            tracing::warn!(client = %self.client, token_url = %self.url, why, "OAuth2 token request failed");
            Error::unavailable(format!(
                "REST client `{}`: no access token ({why})",
                self.client
            ))
        };
        let mut form: Vec<(&str, &str)> = vec![("grant_type", "client_credentials")];
        if let Some(scope) = &self.cfg.scope {
            form.push(("scope", scope));
        }
        if let Some(audience) = &self.cfg.audience {
            form.push(("audience", audience));
        }
        let mut req = self
            .http
            .post(self.url.clone())
            .header("accept", "application/json");
        if self.basic {
            // RFC 6749 §2.3.1: form-encode id and secret before Basic.
            req = req.basic_auth(
                form_encode(&self.cfg.client_id),
                Some(form_encode(&self.cfg.client_secret)),
            );
        } else {
            form.push(("client_id", &self.cfg.client_id));
            form.push(("client_secret", &self.cfg.client_secret));
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut res = req
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| {
                unavailable(if e.is_timeout() {
                    "timeout"
                } else {
                    "connection failed"
                })
            })?;
        let status = res.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = res
            .chunk()
            .await
            .map_err(|_| unavailable("connection failed"))?
        {
            if bytes.len() + chunk.len() > MAX_TOKEN_RESPONSE {
                return Err(unavailable("token response too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            // The body may echo credentials: only the OAuth2 error code.
            let code = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_graphic()))
                .unwrap_or_default();
            return Err(unavailable(&format!(
                "token endpoint answered {}{}{code}",
                status.as_u16(),
                if code.is_empty() { "" } else { ": " }
            )));
        }
        let parsed: TokenResponse = serde_json::from_slice(&bytes)
            .map_err(|_| unavailable("the token response is not an OAuth2 token"))?;
        if !parsed.token_type.eq_ignore_ascii_case("bearer") {
            return Err(unavailable("token_type is not Bearer"));
        }
        let token = parsed.access_token;
        if token.is_empty()
            || token.len() > 16 << 10
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(unavailable("the access token is malformed"));
        }
        let lifetime = parsed
            .expires_in
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_LIFETIME)
            .min(Duration::from_secs(24 * 3600));
        tracing::debug!(client = %self.client, expires_in = lifetime.as_secs(), "OAuth2 token fetched");
        Ok((token.into(), lifetime))
    }
}

fn form_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_secret() {
        let cfg = OAuth2Config {
            client_secret: "hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{cfg:?}").contains("hunter2"));
    }

    #[test]
    fn form_encoding_for_basic() {
        assert_eq!(form_encode("a b:c%"), "a+b%3Ac%25");
    }
}

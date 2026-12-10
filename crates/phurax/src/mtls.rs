//! Service identities from client certificates (mTLS): a request over
//! `[server.tls]` whose verified certificate names a configured client runs
//! as that client's principal, so access rules (`#[roles_allowed]`,
//! permissions) apply to services as they do to users.
//!
//! ```toml
//! [server.tls]
//! cert_file = "/run/tls/tls.crt"
//! key_file = "/run/tls/tls.key"
//! client_ca_file = "/run/tls/ca.crt"
//! client_auth = "require"
//!
//! [auth.mtls.clients.billing]
//! name = "billing.shop.internal"      # a DNS name the certificate must carry
//! roles = ["service"]
//! permissions = ["invoices:read"]
//! ```
//!
//! - Only certificates from `client_ca_file` reach this point; the TLS
//!   handshake refuses others.
//! - A bearer token or API key in the request takes precedence: a service
//!   calling on behalf of a user sends the user's token.
//! - A valid certificate that names no configured client stays anonymous
//!   (deny by default) and is logged on `phurax::audit`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use phurax_core::{Container, Error, Principal, Result};
use phurax_web::tls::{ClientAuth, PeerCertificate, TlsConfig};
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MtlsConfig {
    clients: BTreeMap<String, ClientConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientConfig {
    name: String,
    subject: Option<String>,
    #[serde(default)]
    roles: BTreeSet<String>,
    #[serde(default)]
    permissions: BTreeSet<String>,
    tenant: Option<String>,
}

struct Client {
    name: String,
    principal: Principal,
}

/// Turns verified client certificates into principals.
#[derive(Default)]
pub(crate) struct MtlsExtension;

impl MtlsExtension {
    fn clients(container: &Container) -> Result<Option<Vec<Client>>> {
        let config = container.config();
        if !config.contains("auth.mtls") {
            return Ok(None);
        }
        let cfg: MtlsConfig = config.get_section("auth.mtls")?;
        let tls = TlsConfig::load(config)?;
        if tls.is_none_or(|t| t.client_auth == ClientAuth::None) {
            return Err(Error::config(
                "auth.mtls needs [server.tls] with client_ca_file and client_auth = \"require\" \
                 (or \"optional\"): without them no client certificate is checked",
            ));
        }
        let mut clients = Vec::new();
        for (key, c) in cfg.clients {
            let valid = !c.name.is_empty()
                && c.name.len() <= 253
                && !c.name.contains('*')
                && PeerCertificate::is_name(&c.name);
            if !valid {
                return Err(Error::config(format!(
                    "auth.mtls.clients.{key}.name: a DNS name or IP address from the client \
                     certificate's subject alternative names, e.g. \"billing.shop.internal\""
                )));
            }
            let principal = Principal {
                subject: c.subject.clone().unwrap_or_else(|| format!("mtls:{key}")),
                name: Some(key.clone()),
                roles: c.roles,
                tenant: c.tenant,
                permissions: c.permissions,
                claims: serde_json::json!({ "mtls": { "client": key, "name": c.name } }),
                access_token: None,
            };
            clients.push(Client {
                name: c.name,
                principal,
            });
        }
        Ok(Some(clients))
    }
}

async fn identify(
    clients: Arc<Vec<Client>>,
    api_key_header: Arc<str>,
    mut req: Request,
    next: Next,
) -> Response {
    let other_credentials = req.headers().contains_key(header::AUTHORIZATION)
        || req.headers().contains_key(&*api_key_header)
        || req.extensions().get::<Principal>().is_some();
    if !other_credentials && let Some(cert) = req.extensions().get::<PeerCertificate>().cloned() {
        match clients.iter().find(|c| cert.is_valid_for(&c.name)) {
            Some(client) => {
                req.extensions_mut().insert(client.principal.clone());
            }
            None => tracing::warn!(
                target: "phurax::audit",
                action = "mtls.unknown_client",
                path = %req.uri().path(),
                outcome = "anonymous",
                "client certificate names no [auth.mtls.clients] entry"
            ),
        }
    }
    next.run(req).await
}

#[async_trait::async_trait]
impl phurax_core::Extension for MtlsExtension {
    fn name(&self) -> &'static str {
        "mtls"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        // Configuration mistakes stop the start.
        Self::clients(container).map(|_| ())
    }

    fn provides_identity(&self) -> bool {
        true
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let Some(clients) = Self::clients(container)? else {
            return Ok(router);
        };
        let header: String = container
            .config()
            .get_or("auth.api_keys.header", "x-api-key".to_string())?;
        let header: Arc<str> = header.to_ascii_lowercase().into();
        let clients = Arc::new(clients);
        Ok(router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| identify(clients.clone(), header.clone(), req, next),
        )))
    }
}

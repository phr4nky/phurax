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
//! - Names match exactly: a wildcard certificate (`*.shop.internal`) names
//!   no client, and a certificate that names more than one configured
//!   client is ambiguous and stays anonymous too.
//! - A browser sends its client certificate with every request, also with
//!   one another site makes it send (CSRF). A changing request (`POST`,
//!   `PUT`, `PATCH`, `DELETE`, …) that a browser marks as not same-origin
//!   (`Sec-Fetch-Site` other than `same-origin` or `none`, or an `Origin`
//!   of another host) is refused with `403` when the certificate names a
//!   client. Services do not send these headers and are not affected.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderMap, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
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
        ensure_unique_names(&clients)?;
        Ok(Some(clients))
    }
}

/// How certificates compare a client name: DNS names without case or a
/// trailing dot, IP addresses by value.
fn name_key(name: &str) -> String {
    match name.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => name.trim_end_matches('.').to_ascii_lowercase(),
    }
}

/// Two entries with the same name would make every certificate for it
/// ambiguous (anonymous at runtime): refuse the start instead.
fn ensure_unique_names(clients: &[Client]) -> Result<()> {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for c in clients {
        let key = c.principal.name.as_deref().unwrap_or_default();
        if let Some(first) = seen.insert(name_key(&c.name), key) {
            return Err(Error::config(format!(
                "auth.mtls.clients.{first} and auth.mtls.clients.{key} both use name = \"{}\": \
                 a certificate for it could not tell them apart. Give each client its own \
                 certificate name, or merge the two entries into one",
                c.name
            )));
        }
    }
    Ok(())
}

/// A label no client certificate carries: a certificate valid for it
/// under a client's parent domain holds a wildcard.
const WILDCARD_PROBE: &str = "phurax-mtls-wildcard-probe";

/// Whether `cert` carries `name` itself, not through a wildcard.
fn names_exactly(cert: &PeerCertificate, name: &str) -> bool {
    if !cert.is_valid_for(name) {
        return false;
    }
    // IP addresses have no wildcards; DNS wildcards cover one label.
    if name.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    match name.trim_end_matches('.').split_once('.') {
        Some((_, parent)) => !cert.is_valid_for(&format!("{WILDCARD_PROBE}.{parent}")),
        None => true,
    }
}

/// Who a certificate identifies.
enum Identified<'a> {
    Client(&'a Client),
    Unknown,
    Ambiguous(Vec<&'a str>),
}

fn identify_client<'a>(clients: &'a [Client], cert: &PeerCertificate) -> Identified<'a> {
    let mut found = clients.iter().filter(|c| names_exactly(cert, &c.name));
    match (found.next(), found.next()) {
        (None, _) => Identified::Unknown,
        (Some(c), None) => Identified::Client(c),
        (Some(a), Some(b)) => Identified::Ambiguous(
            [a, b]
                .into_iter()
                .chain(found)
                .filter_map(|c| c.principal.name.as_deref())
                .collect(),
        ),
    }
}

/// Whether a browser says a changing request comes from another site.
fn cross_site_change(method: &Method, headers: &HeaderMap) -> bool {
    if matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) {
        return false;
    }
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(site) = text("sec-fetch-site") {
        return !(site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none"));
    }
    // Older browsers: an Origin header whose host is not this one.
    match text("origin") {
        None => false,
        Some(origin) => {
            let host = text("host").unwrap_or_default();
            let origin_host = origin
                .split_once("://")
                .map_or("", |(_, rest)| rest.split('/').next().unwrap_or_default());
            origin == "null" || !origin_host.eq_ignore_ascii_case(host)
        }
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
        match identify_client(&clients, &cert) {
            Identified::Client(client) => {
                if cross_site_change(req.method(), req.headers()) {
                    tracing::warn!(
                        target: "phurax::audit",
                        action = "mtls.cross_site",
                        subject = %client.principal.subject,
                        method = %req.method(),
                        path = %req.uri().path(),
                        outcome = "refused",
                        "cross-site request with a client certificate refused"
                    );
                    return phurax_core::error::Problem::new(
                        axum::http::StatusCode::FORBIDDEN,
                        Some("cross-site request refused".into()),
                    )
                    .into_response();
                }
                req.extensions_mut().insert(client.principal.clone());
            }
            Identified::Unknown => tracing::warn!(
                target: "phurax::audit",
                action = "mtls.unknown_client",
                path = %req.uri().path(),
                outcome = "anonymous",
                "client certificate names no [auth.mtls.clients] entry (wildcard names do not count)"
            ),
            Identified::Ambiguous(names) => tracing::warn!(
                target: "phurax::audit",
                action = "mtls.ambiguous_client",
                path = %req.uri().path(),
                clients = ?names,
                outcome = "anonymous",
                "client certificate names several [auth.mtls.clients] entries: issue one certificate per client"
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(names: &[&str]) -> PeerCertificate {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params =
            rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap();
        PeerCertificate::for_tests(params.self_signed(&key).unwrap().der().to_vec())
    }

    fn client(key: &str, name: &str) -> Client {
        Client {
            name: name.into(),
            principal: Principal {
                subject: format!("mtls:{key}"),
                name: Some(key.into()),
                roles: BTreeSet::new(),
                tenant: None,
                permissions: BTreeSet::new(),
                claims: serde_json::Value::Null,
                access_token: None,
            },
        }
    }

    fn who(clients: &[Client], cert: &PeerCertificate) -> String {
        match identify_client(clients, cert) {
            Identified::Client(c) => c.principal.subject.clone(),
            Identified::Unknown => "unknown".into(),
            Identified::Ambiguous(names) => format!("ambiguous {names:?}"),
        }
    }

    #[test]
    fn browsers_cannot_be_made_to_change_things_cross_site() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut h = HeaderMap::new();
            h.insert("host", "api.shop.internal".parse().unwrap());
            for (k, v) in pairs {
                h.insert(*k, v.parse().unwrap());
            }
            h
        };
        let refused =
            |m: Method, h: &[(&'static str, &'static str)]| cross_site_change(&m, &headers(h));
        // Cross-site and same-site (another subdomain) changes: refused.
        assert!(refused(Method::POST, &[("sec-fetch-site", "cross-site")]));
        assert!(refused(Method::DELETE, &[("sec-fetch-site", "same-site")]));
        assert!(refused(Method::POST, &[("origin", "https://evil.example")]));
        assert!(refused(Method::POST, &[("origin", "null")]));
        // Same origin, typed URLs and services without browser headers pass.
        assert!(!refused(Method::POST, &[("sec-fetch-site", "same-origin")]));
        assert!(!refused(Method::POST, &[("sec-fetch-site", "none")]));
        assert!(!refused(
            Method::POST,
            &[("origin", "https://api.shop.internal")]
        ));
        assert!(!refused(Method::POST, &[]));
        // Reading is not changing.
        assert!(!refused(Method::GET, &[("sec-fetch-site", "cross-site")]));
    }

    #[test]
    fn certificates_name_one_client_exactly() {
        // In key order `admin-svc` comes first.
        let clients = [
            client("admin-svc", "admin.shop.internal"),
            client("billing", "billing.shop.internal"),
            client("local", "10.0.0.7"),
        ];
        assert_eq!(
            who(&clients, &cert(&["billing.shop.internal"])),
            "mtls:billing"
        );
        assert_eq!(who(&clients, &cert(&["10.0.0.7"])), "mtls:local");
        // A wildcard names no client (before: the first, admin-svc).
        assert_eq!(who(&clients, &cert(&["*.shop.internal"])), "unknown");
        assert_eq!(
            who(
                &clients,
                &cert(&["billing.shop.internal", "*.shop.internal"])
            ),
            "unknown"
        );
        // Several clients in one certificate: refused, not the first.
        assert_eq!(
            who(
                &clients,
                &cert(&["billing.shop.internal", "admin.shop.internal"])
            ),
            "ambiguous [\"admin-svc\", \"billing\"]"
        );
        assert_eq!(who(&clients, &cert(&["reports.shop.internal"])), "unknown");
    }

    #[test]
    fn duplicate_client_names_stop_the_start() {
        let distinct = [
            client("admin-svc", "admin.shop.internal"),
            client("billing", "billing.shop.internal"),
        ];
        assert!(ensure_unique_names(&distinct).is_ok());
        for (a, b) in [
            ("billing.shop.internal", "billing.shop.internal"),
            ("billing.shop.internal", "Billing.Shop.Internal."),
            ("::1", "0:0::1"),
        ] {
            let clients = [client("billing", a), client("reports", b)];
            let err = ensure_unique_names(&clients).unwrap_err().to_string();
            assert!(
                err.contains("auth.mtls.clients.billing and auth.mtls.clients.reports"),
                "{err}"
            );
            assert!(err.contains("its own certificate name"), "{err}");
        }
    }
}

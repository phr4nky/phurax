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
//!   other than this server's own `https` origin, same host and port) is
//!   refused with `403` when the certificate names a client. So is a changing
//!   request with neither header that looks browser-made: it carries a
//!   `Cookie`, or a browser `User-Agent` (`Mozilla/…`, `Opera/…`), as an old
//!   browser that does not say where the request comes from sends. Services
//!   send none of these headers (their `User-Agent` names the client, such
//!   as `curl/…` or `Go-http-client/…`) and are not affected.
//! - The certificate is checked again on every request of an open
//!   connection: once it expires, or a reloaded revocation list revokes it,
//!   its requests are refused with `401`. WebSockets, streamed responses and
//!   WebSocket tickets opened with its principal end within 15 minutes (as
//!   for API keys) or at the certificate's `notAfter`, whichever comes
//!   first (`Principal::revalidate_at`); the client reconnects.
//! - The principal carries the certificate's thumbprint as
//!   `cnf.x5t#S256` (RFC 8705), like a certificate-bound token: a WebSocket
//!   ticket issued to it is redeemed only on a connection that presents the
//!   same certificate, so a leaked ticket does not stand in for the key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use phurax_core::{Container, Error, Principal, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderMap, Method, header};
use phurax_http::middleware::Next;
use phurax_http::response::{IntoResponse, Response};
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
/// `authority` is the request's `:authority` (HTTP/2 and HTTP/3 requests
/// may carry it instead of `Host`).
fn cross_site_change(method: &Method, headers: &HeaderMap, authority: Option<&str>) -> bool {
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
    // Older browsers: an Origin header that is not this server's own.
    match text("origin") {
        // Neither header: services send none, so the request passes, unless
        // it comes from a browser that says nothing about where the request
        // comes from: one that sends a cookie (services authenticate with
        // their certificate) or names itself as a browser in `User-Agent`
        // (every browser starts it with `Mozilla/`, old Opera with
        // `Opera/`). Refused rather than trusted.
        None => headers.contains_key(header::COOKIE) || browser(text("user-agent")),
        Some(origin) => {
            let host = text("host").or(authority).unwrap_or_default();
            !same_origin(origin, host)
        }
    }
}

/// Whether `user_agent` is a browser's: browsers start it with `Mozilla/`
/// (old Opera with `Opera/`), service clients with their own name.
fn browser(user_agent: Option<&str>) -> bool {
    user_agent.is_some_and(|ua| ua.starts_with("Mozilla/") || ua.starts_with("Opera/"))
}

/// Whether `origin` is the origin of this server at `host` (its `Host`). A
/// client certificate means the request came over TLS, so the origin must be
/// `https`, with the same host and port (443 when left out).
fn same_origin(origin: &str, host: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") || rest.contains(['/', '@', '?', '#', '\\']) {
        return false;
    }
    match (authority_key(rest), authority_key(host)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Host (lowercase) and port (443 when left out) of an authority.
fn authority_key(authority: &str) -> Option<(String, u16)> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, rest) = v6.split_once(']')?;
            let port = match rest {
                "" => None,
                r => Some(r.strip_prefix(':')?),
            };
            (host, port)
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        None => 443,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
    };
    Some((host.to_ascii_lowercase(), port))
}

/// How long open connections and streams of a client certificate's
/// principal last before it must authenticate again (its `revalidate_at`),
/// as for API keys: a revoked certificate does not keep a WebSocket, a
/// stream or a WebSocket ticket going for longer.
const CONNECTION_SECS: u64 = 15 * 60;

/// The principal a request with `cert` runs as: the client's, bound for
/// open connections to [`CONNECTION_SECS`] and the certificate's `notAfter`,
/// and confirmed by the certificate (`cnf.x5t#S256`, RFC 8705) as
/// certificate-bound tokens are: a WebSocket ticket issued to it works only
/// on a connection that presents the same certificate.
fn principal_for(client: &Client, cert: &PeerCertificate, now: std::time::SystemTime) -> Principal {
    let mut at = now + std::time::Duration::from_secs(CONNECTION_SECS);
    if let Some(not_after) = cert.not_after() {
        at = at.min(not_after);
    }
    let secs = at
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut p = client.principal.clone();
    if !p.claims.is_object() {
        p.claims = serde_json::json!({});
    }
    p.claims["revalidate_at"] = serde_json::json!(secs);
    p.claims["cnf"] = serde_json::json!({ "x5t#S256": cert.thumbprint().0 });
    p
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
        if !cert.is_current() {
            // The listeners refuse such requests already; this holds for
            // routers served otherwise too.
            tracing::warn!(
                target: "phurax::audit",
                action = "mtls.certificate_ended",
                path = %req.uri().path(),
                outcome = "refused",
                "client certificate expired or revoked since the connection was opened"
            );
            return phurax_core::error::Problem::new(
                phurax_http::http::StatusCode::UNAUTHORIZED,
                Some("client certificate no longer valid".into()),
            )
            .into_response();
        }
        match identify_client(&clients, &cert) {
            Identified::Client(client) => {
                let authority = req.uri().authority().map(|a| a.as_str().to_owned());
                if cross_site_change(req.method(), req.headers(), authority.as_deref()) {
                    tracing::warn!(
                        target: "phurax::audit",
                        action = "mtls.cross_site",
                        subject = %phurax_core::log::text(&client.principal.subject),
                        method = %req.method(),
                        path = %req.uri().path(),
                        outcome = "refused",
                        "cross-site request with a client certificate refused"
                    );
                    return phurax_core::error::Problem::new(
                        phurax_http::http::StatusCode::FORBIDDEN,
                        Some("cross-site request refused".into()),
                    )
                    .into_response();
                }
                let principal = principal_for(client, &cert, std::time::SystemTime::now());
                req.extensions_mut().insert(principal);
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
        Ok(router.layer(phurax_http::middleware::from_fn(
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
        let refused = |m: Method, h: &[(&'static str, &'static str)]| {
            cross_site_change(&m, &headers(h), None)
        };
        // Cross-site and same-site (another subdomain) changes: refused.
        assert!(refused(Method::POST, &[("sec-fetch-site", "cross-site")]));
        assert!(refused(Method::DELETE, &[("sec-fetch-site", "same-site")]));
        assert!(refused(Method::POST, &[("origin", "https://evil.example")]));
        assert!(refused(Method::POST, &[("origin", "null")]));
        assert!(refused(
            Method::POST,
            &[("origin", "http://api.shop.internal")]
        ));
        // Same origin, typed URLs and services without browser headers pass.
        assert!(!refused(Method::POST, &[("sec-fetch-site", "same-origin")]));
        assert!(!refused(Method::POST, &[("sec-fetch-site", "none")]));
        assert!(!refused(
            Method::POST,
            &[("origin", "https://api.shop.internal")]
        ));
        assert!(!refused(Method::POST, &[]));
        // A browser (it sends cookies) that says nothing about the site: refused.
        assert!(refused(Method::POST, &[("cookie", "session=x")]));
        assert!(!refused(
            Method::POST,
            &[("cookie", "session=x"), ("sec-fetch-site", "same-origin")]
        ));
        assert!(!refused(
            Method::POST,
            &[
                ("cookie", "session=x"),
                ("origin", "https://api.shop.internal")
            ]
        ));
        assert!(!refused(Method::GET, &[("cookie", "session=x")]));
        // An old browser (it names itself) that sends neither header, with
        // or without a cookie: refused, as a cross-site form post would be.
        const IE11: &str = "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko";
        assert!(refused(
            Method::POST,
            &[
                ("user-agent", IE11),
                ("content-type", "application/x-www-form-urlencoded")
            ]
        ));
        assert!(refused(Method::PUT, &[("user-agent", IE11)]));
        assert!(refused(
            Method::POST,
            &[("user-agent", "Opera/9.80 (Windows NT 6.1) Presto/2.12.388")]
        ));
        assert!(!refused(
            Method::POST,
            &[
                ("user-agent", IE11),
                ("origin", "https://api.shop.internal")
            ]
        ));
        assert!(!refused(Method::GET, &[("user-agent", IE11)]));
        // Service clients name themselves otherwise and still pass, form
        // bodies included.
        for ua in [
            "curl/8.5.0",
            "Go-http-client/2.0",
            "reqwest/0.12",
            "Java/21",
        ] {
            assert!(!refused(Method::POST, &[("user-agent", ua)]), "{ua}");
            assert!(
                !refused(
                    Method::POST,
                    &[
                        ("user-agent", ua),
                        ("content-type", "application/x-www-form-urlencoded")
                    ]
                ),
                "{ua}"
            );
        }
        // Reading is not changing.
        assert!(!refused(Method::GET, &[("sec-fetch-site", "cross-site")]));
    }

    /// Without `Sec-Fetch-Site`, the `Origin` must be this server's own:
    /// `https` (a client certificate means TLS) and the same port, with 443
    /// for one left out.
    #[test]
    fn the_origin_fallback_compares_scheme_and_port() {
        let refused = |host: &'static str, origin: &'static str| {
            let mut h = HeaderMap::new();
            h.insert("host", host.parse().unwrap());
            h.insert("origin", origin.parse().unwrap());
            cross_site_change(&Method::POST, &h, None)
        };
        // A plain-http page on the same host is another origin.
        assert!(refused("api.shop.internal", "http://api.shop.internal"));
        assert!(refused("api.shop.internal:443", "http://api.shop.internal"));
        assert!(refused(
            "api.shop.internal:8443",
            "http://api.shop.internal:8443"
        ));
        // Another port is another origin.
        assert!(refused(
            "api.shop.internal",
            "https://api.shop.internal:8443"
        ));
        assert!(refused(
            "api.shop.internal:8443",
            "https://api.shop.internal"
        ));
        // Malformed or partial origins.
        assert!(refused("api.shop.internal", "https://"));
        assert!(refused("api.shop.internal", "api.shop.internal"));
        assert!(refused(
            "api.shop.internal",
            "https://api.shop.internal.evil.example"
        ));
        assert!(refused(
            "api.shop.internal",
            "https://api.shop.internal@evil.example"
        ));
        // The same origin, written with or without the default port.
        assert!(!refused("api.shop.internal", "https://api.shop.internal"));
        assert!(!refused(
            "api.shop.internal",
            "https://API.shop.internal:443"
        ));
        assert!(!refused(
            "api.shop.internal:443",
            "https://api.shop.internal"
        ));
        assert!(!refused(
            "api.shop.internal:8443",
            "https://api.shop.internal:8443"
        ));
        assert!(!refused("[::1]:8443", "https://[::1]:8443"));
    }

    /// The principal of a client certificate ends on open connections
    /// (WebSockets, streams, tickets) within the bound API keys use, and no
    /// later than the certificate itself.
    #[test]
    fn the_principal_is_bound_by_the_certificate_and_a_short_window() {
        let client = client("billing", "billing.shop.internal");
        let now = std::time::SystemTime::now();
        let far = cert(&["billing.shop.internal"]);
        let p = principal_for(&client, &far, now);
        let at = p.revalidate_at().expect("a bound for open connections");
        let left = at.duration_since(now).unwrap_or_default();
        assert!(
            left <= std::time::Duration::from_secs(CONNECTION_SECS) && left.as_secs() >= 60,
            "{left:?}"
        );
        assert_eq!(p.subject, "mtls:billing");

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["billing.shop.internal".to_string()]).unwrap();
        let unix = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        params.not_after =
            rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_secs(unix + 120);
        let soon = PeerCertificate::for_tests(params.self_signed(&key).unwrap().der().to_vec());
        let p = principal_for(&client, &soon, now);
        assert_eq!(
            p.revalidate_at()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            unix + 120,
            "the certificate's notAfter comes first"
        );
    }

    /// A client certificate is a sender constraint: the principal carries
    /// its thumbprint, so a WebSocket ticket issued to it is no bearer
    /// credential. Redeemed without the certificate (or with another one)
    /// it opens nothing.
    #[cfg(feature = "websockets")]
    #[tokio::test]
    async fn tickets_of_a_certificate_principal_need_the_certificate() {
        use phurax_web::ws::{MemoryTicketStore, WsTickets};
        let client = client("billing", "billing.shop.internal");
        let cert = cert(&["billing.shop.internal"]);
        let p = principal_for(&client, &cert, std::time::SystemTime::now());
        assert_eq!(
            p.claims.pointer("/cnf/x5t#S256").and_then(|v| v.as_str()),
            Some(cert.thumbprint().0.as_str())
        );
        let tickets = WsTickets::new(
            Arc::new(MemoryTicketStore::new(10)),
            std::time::Duration::from_secs(30),
        );
        let ticket = tickets.issue(&p).await.unwrap();
        let id = ticket.protocol.strip_prefix("phurax.ticket.").unwrap();
        // Without a connection certificate (a stolen ticket): refused.
        assert!(tickets.redeem(id).await.unwrap().is_none());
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

//! REST client with SSRF protection.
//!
//! ```toml
//! [rest_client]                     # defaults for every client
//! timeout_secs = 30
//!
//! [rest_clients.payments]           # a named client: #[rest_client("payments")]
//! base_url = "https://payments.internal:8443"
//! ```
//!
//! ```ignore
//! #[rest_client("payments")]
//! pub struct PaymentsApi;
//!
//! let receipt: Receipt = self.payments.post("/charges").json(&charge).send_json().await?;
//! ```
//!
//! Protection, on by default:
//! - Addresses are checked where the connection is made (in the resolver),
//!   so names resolving to loopback, private, link-local (cloud metadata),
//!   CGNAT, multicast or reserved addresses are refused, also after DNS
//!   rebinding and for every redirect. IP literals (including IPv4 mapped
//!   into IPv6, NAT64, 6to4 and the decimal forms URLs allow) are checked
//!   before the request.
//! - A named client's `base_url` origin is trusted (an operator wrote it):
//!   its host skips the address check on that scheme and port only, other
//!   ports or schemes of the host are checked like any other host;
//!   paths cannot leave its origin and path (`//evil.example` and `.`/`..`
//!   segments, also percent-encoded or as `..;`, are refused), and absolute URLs and
//!   redirects to other hosts, or outside the base path, need
//!   `allowed_hosts`.
//! - Only `http`/`https`; plain `http` in `prod` needs `allow_http = true`.
//!   Redirects: at most 5 (configurable), never from `https` to `http`.
//!   A request carrying a body, the client's token or a header beyond the
//!   CORS-safelisted ones follows redirects only inside its own origin.
//! - Environment proxies (`HTTP_PROXY` …) are ignored: a proxy would resolve
//!   names itself and bypass the address check. Where egress must go
//!   through a proxy, a named client opts in with `proxy = true` and uses
//!   the proxy of `[network]`; it then reaches only its `base_url` and
//!   `allowed_hosts`, and the address check is the proxy's job.
//! - The certificate authorities of `[network] ca_certs` are trusted.
//! - Response bodies are limited (`max_response_bytes`, 10 MiB); timeouts
//!   for connecting (5 s) and the whole request (30 s).
//! - Failures map to Phurax errors without leaking upstream bodies:
//!   timeouts, connection errors, `408`, `429` and `5xx` answers are `503`
//!   (retryable with `#[retry]`), other `4xx` answers are `500` with an
//!   [`UpstreamRejected`] source: the upstream rejected the request, it is
//!   not down, so `#[retry]` does not repeat it and `#[circuit_breaker]`
//!   does not count it (a caller cannot open the breaker with bad input).
//!
//! Outgoing authentication (see [`auth`]): `[rest_clients.<name>.oauth2]`
//! fetches and caches client-credentials tokens,
//! `[rest_clients.<name>.token_exchange]` calls as the user
//! (`.on_behalf_of(&principal)`, RFC 8693), `[rest_clients.<name>.tls]`
//! presents a client certificate (mTLS) and trusts an internal CA.

pub mod auth;
pub mod ssrf;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Extension, Profile, Result};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Method, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;

pub use auth::{OAuth2Config, TlsConfig, TokenExchangeConfig};
pub use reqwest;
pub use ssrf::{AddressPolicy, Network};

/// Settings of a client: `[rest_client]` for all, `[rest_clients.<name>]`
/// per named client.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientConfig {
    /// Base URL of a named client; its origin (scheme, host, port) is
    /// trusted.
    pub base_url: Option<String>,
    /// Whole request, in seconds (default 30).
    pub timeout_secs: Option<u64>,
    /// Connection setup, in seconds (default 5).
    pub connect_timeout_secs: Option<u64>,
    /// Largest accepted response body (default 10 MiB).
    pub max_response_bytes: Option<usize>,
    /// Redirects followed (default 5, `0` = none).
    pub max_redirects: Option<usize>,
    /// Turns the address check off.
    pub allow_private_networks: Option<bool>,
    /// Internal ranges reachable nonetheless, e.g. `["10.20.0.0/16"]`.
    pub allowed_networks: Option<Vec<String>>,
    /// Hosts reachable with absolute URLs (`api.example.com`, `*.example.com`).
    pub allowed_hosts: Option<Vec<String>>,
    /// Allow plain `http` in `prod`.
    pub allow_http: Option<bool>,
    /// `User-Agent` header (default `phurax`).
    pub user_agent: Option<String>,
    /// Send the W3C trace context (`traceparent`) with requests (default
    /// `true`, needs the `otel` feature). Turn it off for third parties that
    /// should not see trace ids.
    pub propagate_trace: Option<bool>,
    /// OAuth2 client credentials (named clients only).
    pub oauth2: Option<OAuth2Config>,
    /// Token exchange: calls as the user (named clients only).
    pub token_exchange: Option<TokenExchangeConfig>,
    /// Client certificate (mTLS) and extra trusted roots.
    pub tls: Option<TlsConfig>,
    /// Send requests through the egress proxy of `[network]` (named clients
    /// only). The proxy then resolves names, so the address check is its
    /// job; the client still only reaches `base_url` and `allowed_hosts`.
    pub proxy: Option<bool>,
}

impl ClientConfig {
    fn merged(&self, defaults: &ClientConfig) -> ClientConfig {
        ClientConfig {
            base_url: self.base_url.clone(),
            timeout_secs: self.timeout_secs.or(defaults.timeout_secs),
            connect_timeout_secs: self.connect_timeout_secs.or(defaults.connect_timeout_secs),
            max_response_bytes: self.max_response_bytes.or(defaults.max_response_bytes),
            max_redirects: self.max_redirects.or(defaults.max_redirects),
            allow_private_networks: self
                .allow_private_networks
                .or(defaults.allow_private_networks),
            allowed_networks: self
                .allowed_networks
                .clone()
                .or_else(|| defaults.allowed_networks.clone()),
            allowed_hosts: self
                .allowed_hosts
                .clone()
                .or_else(|| defaults.allowed_hosts.clone()),
            allow_http: self.allow_http.or(defaults.allow_http),
            user_agent: self
                .user_agent
                .clone()
                .or_else(|| defaults.user_agent.clone()),
            propagate_trace: self.propagate_trace.or(defaults.propagate_trace),
            // Credentials belong to one client; never inherited.
            oauth2: self.oauth2.clone(),
            token_exchange: self.token_exchange.clone(),
            tls: self.tls.clone().or_else(|| defaults.tls.clone()),
            // A decision per destination; never inherited.
            proxy: self.proxy,
        }
    }
}

/// How a client leaves the host: directly, with the address check in the
/// resolver, or through the egress proxy of `[network]`.
#[derive(Clone, Copy)]
pub(crate) struct Egress<'a> {
    pub(crate) network: &'a phurax_core::NetworkConfig,
    pub(crate) proxied: bool,
}

impl Egress<'_> {
    /// A client builder that trusts the configured certificate authorities
    /// and connects as this egress says.
    pub(crate) fn builder(&self, policy: &AddressPolicy) -> Result<reqwest::ClientBuilder> {
        let mut policy = policy.clone();
        self.exempt_proxy(&mut policy);
        let builder = if self.proxied {
            self.network.route(reqwest::Client::builder())?
        } else {
            // Environment proxies are ignored: a proxy would resolve names
            // itself and bypass the address check.
            reqwest::Client::builder().no_proxy()
        };
        self.network
            .trust(builder.dns_resolver(Arc::new(GuardedResolver {
                policy: Arc::new(policy),
            })))
    }
}

impl Egress<'_> {
    /// The proxy is operator configuration, and usually internal: the
    /// connection to it is not subject to the address check. Only that
    /// connection: `policy.proxy` holds host and port, the resolver exempts
    /// the name (it sees no port), and [`check_url`] refuses request targets
    /// on the proxy's host but another port.
    pub(crate) fn exempt_proxy(&self, policy: &mut AddressPolicy) {
        if !self.proxied {
            return;
        }
        policy.proxy = self
            .network
            .proxy
            .as_deref()
            .and_then(|p| Url::parse(p).ok())
            .and_then(|u| {
                let host = u.host_str()?.trim_start_matches('[').trim_end_matches(']');
                // reqwest's default port for a SOCKS proxy is 1080.
                let port = u
                    .port_or_known_default()
                    .or_else(|| u.scheme().starts_with("socks").then_some(1080))?;
                Some((host.to_string(), port))
            });
    }
}

/// Resolves names and refuses internal addresses.
struct GuardedResolver {
    policy: Arc<AddressPolicy>,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if !policy.resolver_trusts(&host) {
                for a in &addrs {
                    if let Err(reason) = policy.check(a.ip()) {
                        tracing::warn!(host = %host, ip = %a.ip(), reason, "request refused (SSRF protection)");
                        return Err(format!("`{host}` resolves to a {reason} address").into());
                    }
                }
            }
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Matches `api.example.com` or `*.example.com` (subdomains only).
fn host_allowed(patterns: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    patterns.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        match p.strip_prefix("*.") {
            Some(suffix) => host.ends_with(&format!(".{suffix}")),
            None => host == p,
        }
    })
}

/// Checks scheme and IP literals of a URL; names are checked by the resolver.
fn check_url(
    url: &Url,
    policy: &AddressPolicy,
    allow_http: bool,
) -> std::result::Result<(), String> {
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        "http" => return Err("plain http is not allowed (set allow_http = true)".into()),
        other => return Err(format!("scheme `{other}` is not allowed")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("credentials in the URL are not allowed".into());
    }
    if let Some(why) =
        policy.proxy_refusal(url.host_str().unwrap_or(""), url.port_or_known_default())
    {
        return Err(why);
    }
    let ip = match url.host() {
        Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4),
        Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6),
        Some(url::Host::Domain(d)) => {
            let name = d.trim_end_matches('.').to_ascii_lowercase();
            return if d.is_empty() {
                Err("no host".into())
            } else if (name == "localhost" || name.ends_with(".localhost"))
                && !policy.allow_private_networks
                && !policy.is_trusted(d)
            {
                // RFC 6761: always loopback. Refused from the name alone,
                // before any lookup.
                Err("loopback (localhost) addresses are not reachable".into())
            } else {
                Ok(())
            };
        }
        None => return Err("no host".into()),
    };
    if policy.is_trusted(&ip.to_string()) || policy.is_trusted(url.host_str().unwrap_or("")) {
        return Ok(());
    }
    policy
        .check(ip)
        .map_err(|reason| format!("{reason} addresses are not reachable"))
}

/// The address rules for `url`: the base URL's host is exempt from the
/// address check on the base URL's origin (scheme, host and port) only;
/// anywhere else, also on another port or scheme of the same host, `open`
/// applies, the rules without that exemption.
fn policy_for<'a>(
    url: &Url,
    base: Option<&Url>,
    trusted: &'a AddressPolicy,
    open: &'a AddressPolicy,
) -> &'a AddressPolicy {
    if base.is_some_and(|b| b.origin() == url.origin()) {
        trusted
    } else {
        open
    }
}

/// Why a redirect must not be followed, or `None`. `policy` holds the
/// exemption of the base URL's host, `open` does not (see [`policy_for`]).
#[allow(clippy::too_many_arguments)]
fn redirect_refusal(
    url: &Url,
    previous: &[Url],
    max_redirects: usize,
    policy: &AddressPolicy,
    open: &AddressPolicy,
    allow_http: bool,
    base: Option<&Url>,
    allowed_hosts: &[String],
) -> Option<String> {
    if previous.len() > max_redirects {
        return Some("too many redirects".into());
    }
    if url.scheme() == "http" && previous.iter().any(|p| p.scheme() == "https") {
        return Some("redirect from https to http refused".into());
    }
    if let Err(e) = check_url(url, policy_for(url, base, policy, open), allow_http) {
        return Some(format!("redirect refused: {e}"));
    }
    if let Err(e) = target_allowed(url, base, allowed_hosts) {
        return Some(format!("redirect refused: {e}"));
    }
    None
}

/// Whether following a redirect to `url` would carry the exemption of the
/// base URL's host (which a client's resolver grants by name) onto another
/// origin of that host, another port or scheme, where it does not apply.
fn stretches_trust(url: &Url, base: Option<&Url>, policy: &AddressPolicy) -> bool {
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']');
    base.is_some_and(|b| b.origin() != url.origin()) && policy.is_trusted(host)
}

/// What a client's redirect policy checks.
#[derive(Clone)]
struct Redirects {
    max: usize,
    policy: Arc<AddressPolicy>,
    /// `policy` without the exemption of the base URL's host.
    open: Arc<AddressPolicy>,
    /// Whether the client's resolver exempts the base URL's host (the
    /// client for requests to the base URL's origin).
    trusts_base: bool,
    allow_http: bool,
    base: Option<Url>,
    allowed_hosts: Vec<String>,
}

impl Redirects {
    /// The policy; `strict` also refuses every redirect off the origin of
    /// the first request.
    fn policy(self, strict: bool) -> reqwest::redirect::Policy {
        reqwest::redirect::Policy::custom(move |attempt| {
            let refusal = redirect_refusal(
                attempt.url(),
                attempt.previous(),
                self.max,
                &self.policy,
                &self.open,
                self.allow_http,
                self.base.as_ref(),
                &self.allowed_hosts,
            )
            .or_else(|| {
                (self.trusts_base
                    && stretches_trust(attempt.url(), self.base.as_ref(), &self.policy))
                .then(|| {
                    format!(
                        "redirect to `{}` refused: only the origin of base_url skips the address \
                         check, not another port or scheme of its host (request that URL \
                         directly, or point base_url at it)",
                        attempt.url().origin().ascii_serialization()
                    )
                })
            })
            .or_else(|| {
                (strict && leaves_origin(attempt.url(), attempt.previous())).then(|| {
                    "redirect to another origin refused: the request carries headers, a token \
                     or a body meant for its own origin (send it to the new URL directly)"
                        .to_string()
                })
            });
            match refusal {
                Some(why) => attempt.error(why),
                None => attempt.follow(),
            }
        })
    }
}

/// Whether a redirect to `url` leaves the origin of the first request.
fn leaves_origin(url: &Url, previous: &[Url]) -> bool {
    previous
        .first()
        .is_some_and(|first| first.origin() != url.origin())
}

/// Request headers that may go to whatever origin a redirect names: the
/// CORS-safelisted ones (Fetch standard). reqwest itself drops
/// `Authorization` and `Cookie` only when the host changes and keeps every
/// other header, and resends the body on `307`/`308`.
const SAFELISTED_HEADERS: [&str; 5] = [
    "accept",
    "accept-language",
    "content-language",
    "content-type",
    "user-agent",
];

/// Whether an absolute URL (a request target or a redirect) may be
/// reached: with a base URL, inside its origin and path or on a host of
/// `allowed_hosts`; without one, on a host of `allowed_hosts` when the list
/// is set.
fn target_allowed(url: &Url, base: Option<&Url>, allowed_hosts: &[String]) -> Result<(), String> {
    let host = url.host_str().unwrap_or("");
    match base {
        Some(b) => {
            let inside = b.origin() == url.origin()
                && url.path().starts_with(b.path())
                && !url.path().split('/').any(decodes_to_dot_segment);
            if !inside && !host_allowed(allowed_hosts, host) {
                return Err(if b.origin() == url.origin() {
                    format!(
                        "`{}` is outside the base URL's path `{}` (add `{host}` to \
                         allowed_hosts to reach the whole host)",
                        url.path(),
                        b.path()
                    )
                } else {
                    format!("`{host}` is not in allowed_hosts")
                });
            }
        }
        None => {
            if !allowed_hosts.is_empty() && !host_allowed(allowed_hosts, host) {
                return Err(format!("`{host}` is not in allowed_hosts"));
            }
        }
    }
    Ok(())
}

/// Whether a segment (or a part of one between `/` or `\`) acts as `.` or
/// `..` for some server: exactly that, or that followed by `;` path
/// parameters (`..;`, which Tomcat, Jetty and Spring strip before they
/// resolve dot segments) and with spaces or control characters around it
/// (trimmed by others).
fn is_dot_like(part: &[u8]) -> bool {
    let name = part.split(|&c| c == b';').next().unwrap_or(part);
    let trimmable = |c: &u8| *c <= b' ' || *c == 0x7f;
    let start = name
        .iter()
        .position(|c| !trimmable(c))
        .unwrap_or(name.len());
    let end = name
        .iter()
        .rposition(|c| !trimmable(c))
        .map_or(start, |e| e + 1);
    matches!(&name[start..end], b"." | b"..")
}

/// Whether a relative path has a `.` or `..` segment, also percent-encoded
/// (`%2e`) or with path parameters (`..;`): URL parsing (or the backend)
/// removes them, so the request would go elsewhere than the path says.
fn has_dot_segment(path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.split('/').any(|seg| {
        let seg = seg.to_ascii_lowercase().replace("%2e", ".");
        is_dot_like(seg.as_bytes())
    })
}

/// Percent-decodes once; an invalid escape stays as written.
fn percent_decode(b: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            decoded.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        decoded.push(b[i]);
        i += 1;
    }
    decoded
}

/// Whether a part of a value acts as `.` or `..` (see [`is_dot_like`]) as
/// written or after one or two rounds of percent-decoding (`%2e%2e`,
/// `.%2E`, `%252e%252e`): each proxy hop that decodes once brings it
/// closer to a dot segment.
fn decodes_to_dot_like(part: &[u8]) -> bool {
    let once = percent_decode(part);
    is_dot_like(part) || is_dot_like(&once) || is_dot_like(&percent_decode(&once))
}

/// Whether one path segment, percent-decoded once, holds a `.` or `..`
/// step between `/` or `\` (also as `..;`, `..%00` …, see [`is_dot_like`],
/// and as `%2e`, which a dot-normalising backend behind the decoding hop
/// resolves): a backend or proxy that decodes `%2F` / `%5C` before routing
/// would move `..%2Fx` out of the base path, and `%252e%252e` becomes
/// `%2e%2e` there.
fn decodes_to_dot_segment(seg: &str) -> bool {
    percent_decode(seg.as_bytes())
        .split(|&c| c == b'/' || c == b'\\')
        .any(|part| {
            let part = String::from_utf8_lossy(part)
                .to_ascii_lowercase()
                .replace("%2e", ".");
            is_dot_like(part.as_bytes())
        })
}

/// Why a relative path cannot be sent as written, if so: control
/// characters (URL parsing drops tab, CR and LF, so `.<TAB>.` would become
/// `..`) and leading or trailing spaces (trimmed the same way).
fn unsendable(path: &str) -> Option<&'static str> {
    if path.chars().any(char::is_control) {
        return Some(
            "the path has a control character (tab, line break …), which URL parsing would drop",
        );
    }
    if path != path.trim_matches(' ') {
        return Some("the path starts or ends with a space, which URL parsing would drop");
    }
    None
}

/// Whether URL parsing removed a segment of `rel` (a dot segment it
/// recognised, however written): joined below a probe base, the path must
/// keep every segment.
fn loses_segments(rel: &str) -> bool {
    let Ok(base) = Url::parse("http://probe.invalid/p/") else {
        return true;
    };
    let Ok(probe) = base.join(rel) else {
        return true;
    };
    let path = rel.split(['?', '#']).next().unwrap_or("");
    let expected = 1 + path.split('/').count();
    probe.host_str() != Some("probe.invalid")
        || !probe.path().starts_with("/p/")
        || probe.path_segments().map_or(0, |s| s.count()) != expected
}

/// An HTTP client with SSRF protection. Cheap to clone.
#[derive(Clone)]
pub struct RestClient {
    inner: Arc<Inner>,
}

struct Inner {
    name: String,
    /// For the base URL's origin: its host is exempt from the address
    /// check. Without a base URL, for every request.
    http: reqwest::Client,
    /// Follows redirects inside the first request's origin only.
    http_strict: reqwest::Client,
    /// For every other origin (with a base URL): no exemption, also not on
    /// another port or scheme of the base URL's host.
    http_open: Option<(reqwest::Client, reqwest::Client)>,
    base: Option<Url>,
    policy: Arc<AddressPolicy>,
    /// `policy` without the exemption of the base URL's host.
    open_policy: Arc<AddressPolicy>,
    allowed_hosts: Vec<String>,
    allow_http: bool,
    max_response_bytes: usize,
    #[cfg_attr(not(feature = "otel"), allow(dead_code))]
    propagate_trace: bool,
    oauth2: Option<auth::TokenSource>,
    exchange: Option<auth::TokenExchange>,
}

impl RestClient {
    /// Builds a client from settings (normally done by the extension).
    pub fn new(name: &str, cfg: &ClientConfig, profile: Profile) -> Result<Self> {
        Self::with_network(name, cfg, profile, &phurax_core::NetworkConfig::default())
    }

    /// Like [`RestClient::new`], in a network described by `[network]`:
    /// its certificate authorities are trusted, and `proxy = true` sends
    /// the client's requests through its egress proxy.
    pub fn with_network(
        name: &str,
        cfg: &ClientConfig,
        profile: Profile,
        network: &phurax_core::NetworkConfig,
    ) -> Result<Self> {
        let err = |m: String| Error::config(format!("REST client `{name}`: {m}"));
        let proxied = cfg.proxy.unwrap_or(false);
        if proxied && network.proxy.is_none() {
            return Err(err(
                "proxy = true needs the egress proxy: set [network] proxy = \"http://host:port\""
                    .into(),
            ));
        }
        if proxied && cfg.base_url.is_none() {
            return Err(err(
                "proxy = true needs base_url: through a proxy the address check is the proxy's \
                 job, so the client must name where it goes (base_url, allowed_hosts)"
                    .into(),
            ));
        }
        let egress = Egress { network, proxied };
        let base = cfg
            .base_url
            .as_deref()
            .map(|b| {
                let mut u = Url::parse(b).map_err(|e| err(format!("invalid base_url: {e}")))?;
                if !u.path().ends_with('/') {
                    let p = format!("{}/", u.path());
                    u.set_path(&p);
                }
                if u.query().is_some() || u.fragment().is_some() {
                    return Err(err("base_url must not have a query or fragment".into()));
                }
                Ok(u)
            })
            .transpose()?;
        let allow_http = cfg.allow_http.unwrap_or(profile != Profile::Prod);
        let mut networks = Vec::new();
        for n in cfg.allowed_networks.iter().flatten() {
            networks.push(Network::parse(n).ok_or_else(|| {
                err(format!(
                    "allowed_networks: `{n}` is not an address range like 10.0.0.0/8"
                ))
            })?);
        }
        let mut policy = AddressPolicy {
            allow_private_networks: cfg.allow_private_networks.unwrap_or(false),
            allowed_networks: networks,
            trusted_hosts: Vec::new(),
            proxy: None,
        };
        egress.exempt_proxy(&mut policy);
        // The base URL is trusted by origin, not by host name: everything
        // else, also another port or scheme of its host, keeps the checks.
        let open_policy = Arc::new(policy.clone());
        if let Some(b) = &base {
            if b.scheme() == "http" && !allow_http {
                return Err(err(
                    "base_url uses plain http; use https or set allow_http = true".into(),
                ));
            }
            if !matches!(b.scheme(), "http" | "https") {
                return Err(err(format!("scheme `{}` is not allowed", b.scheme())));
            }
            if let Some(h) = b.host_str() {
                policy
                    .trusted_hosts
                    .push(h.trim_start_matches('[').trim_end_matches(']').to_string());
            }
        }
        let connect_timeout = Duration::from_secs(cfg.connect_timeout_secs.unwrap_or(5));
        let timeout = Duration::from_secs(cfg.timeout_secs.unwrap_or(30));
        let oauth2 = match &cfg.oauth2 {
            Some(_) if base.is_none() => {
                return Err(err(
                    "oauth2 needs base_url: tokens are only sent to the client's own origin".into(),
                ));
            }
            Some(o) => Some(auth::TokenSource::new(
                name,
                o,
                allow_http,
                &policy,
                (connect_timeout, timeout),
                cfg.tls.as_ref(),
                egress,
            )?),
            None => None,
        };
        let exchange = match &cfg.token_exchange {
            Some(_) if base.is_none() => {
                return Err(err(
                    "token_exchange needs base_url: tokens are only sent to the client's own origin"
                        .into(),
                ));
            }
            Some(t) => Some(auth::TokenExchange::new(
                name,
                t,
                allow_http,
                &policy,
                (connect_timeout, timeout),
                cfg.tls.as_ref(),
                egress,
            )?),
            None => None,
        };
        let policy = Arc::new(policy);
        let allowed_hosts = cfg.allowed_hosts.clone().unwrap_or_default();
        let redirects = Redirects {
            max: cfg.max_redirects.unwrap_or(5),
            policy: policy.clone(),
            open: open_policy.clone(),
            trusts_base: true,
            allow_http,
            base: base.clone(),
            allowed_hosts: allowed_hosts.clone(),
        };
        // Two clients, as a redirect policy cannot see the request: one for
        // requests that carry nothing meant for their target alone, one that
        // stays on the origin of the first request (see `Request::strict`).
        // The resolver sees host names only, not ports: requests to the base
        // URL's origin get clients whose resolver exempts its host, all
        // others clients whose resolver checks every host.
        let build = |strict: bool, trusted: bool| -> Result<reqwest::Client> {
            let mut redirects = redirects.clone();
            redirects.trusts_base = trusted;
            let builder = egress
                .builder(if trusted { &policy } else { &open_policy })?
                .connect_timeout(connect_timeout)
                .timeout(timeout)
                .user_agent(cfg.user_agent.clone().unwrap_or_else(|| "phurax".into()))
                .redirect(redirects.policy(strict));
            auth::apply_tls(name, cfg.tls.as_ref(), builder)?
                .build()
                .map_err(|e| err(e.to_string()))
        };
        let http = build(false, true)?;
        let http_strict = build(true, true)?;
        let http_open = match &base {
            Some(_) => Some((build(false, false)?, build(true, false)?)),
            None => None,
        };
        Ok(Self {
            inner: Arc::new(Inner {
                name: name.to_string(),
                http,
                http_strict,
                http_open,
                base,
                policy,
                open_policy,
                allowed_hosts,
                allow_http,
                max_response_bytes: cfg.max_response_bytes.unwrap_or(10 << 20),
                propagate_trace: cfg.propagate_trace.unwrap_or(true),
                oauth2,
                exchange,
            }),
        })
    }

    /// The client's name (`default` for the unnamed one).
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// The configured base URL.
    pub fn base_url(&self) -> Option<&Url> {
        self.inner.base.as_ref()
    }

    /// Resolves a path against the base URL, or checks an absolute URL.
    pub fn url(&self, path_or_url: &str) -> Result<Url> {
        let refuse = |why: String| {
            tracing::warn!(client = %self.inner.name, target = %phurax_core::log::text(path_or_url), why = %phurax_core::log::text(&why), "request refused (SSRF protection)");
            Error::bad_request(format!("the request target is not allowed: {why}"))
        };
        let url = match (&self.inner.base, Url::parse(path_or_url)) {
            (_, Ok(abs)) => {
                target_allowed(&abs, self.inner.base.as_ref(), &self.inner.allowed_hosts)
                    .map_err(refuse)?;
                abs
            }
            (Some(base), Err(_)) => {
                let rel = path_or_url.trim_start_matches('/');
                if path_or_url.starts_with("//") || path_or_url.contains('\\') {
                    return Err(refuse("the path would leave the base URL".into()));
                }
                if let Some(why) = unsendable(path_or_url) {
                    return Err(refuse(why.into()));
                }
                if has_dot_segment(rel)
                    || loses_segments(rel)
                    || rel
                        .split(['?', '#'])
                        .next()
                        .unwrap_or("")
                        .split('/')
                        .any(decodes_to_dot_segment)
                {
                    return Err(refuse(
                        "the path has a `.` or `..` segment, which would change where it goes \
                         (a value from a caller belongs in encode_segment, and a segment that \
                         is only dots cannot be sent)"
                            .into(),
                    ));
                }
                let joined = base.join(rel).map_err(|e| refuse(e.to_string()))?;
                if joined.origin() != base.origin() || !joined.path().starts_with(base.path()) {
                    return Err(refuse("the path would leave the base URL".into()));
                }
                joined
            }
            (None, Err(e)) => return Err(refuse(format!("not an absolute URL ({e})"))),
        };
        let policy = policy_for(
            &url,
            self.inner.base.as_ref(),
            &self.inner.policy,
            &self.inner.open_policy,
        );
        check_url(&url, policy, self.inner.allow_http).map_err(refuse)?;
        Ok(url)
    }

    /// A request; `path_or_url` is relative to the base URL.
    pub fn request(&self, method: Method, path_or_url: &str) -> Request {
        Request {
            client: self.clone(),
            method,
            url: self.url(path_or_url),
            headers: Vec::new(),
            query: Vec::new(),
            body: None,
            on_behalf_of: None,
        }
    }

    /// `GET`
    pub fn get(&self, path: &str) -> Request {
        self.request(Method::GET, path)
    }
    /// `POST`
    pub fn post(&self, path: &str) -> Request {
        self.request(Method::POST, path)
    }
    /// `PUT`
    pub fn put(&self, path: &str) -> Request {
        self.request(Method::PUT, path)
    }
    /// `PATCH`
    pub fn patch(&self, path: &str) -> Request {
        self.request(Method::PATCH, path)
    }
    /// `DELETE`
    pub fn delete(&self, path: &str) -> Request {
        self.request(Method::DELETE, path)
    }

    /// `GET` and decode JSON.
    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.get(path).send_json().await
    }

    /// `GET` and decode JSON; `None` for `404`.
    pub async fn get_json_opt<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        let res = self.get(path).send_raw().await?;
        if res.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        res.ok()?.json().map(Some)
    }
}

impl Component for RestClient {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<RestClients>()
                .map(|r| r.default.clone())
                .ok_or_else(|| {
                    Error::Injection(
                        "`RestClient` is provided by the rest-client extension (feature `rest-client`)"
                            .into(),
                    )
                })
        })
    }
}

/// Percent-encodes a value for use as one path segment:
/// `format!("/users/{}", encode_segment(id))`.
///
/// A value that is only `.` or `..` cannot be one segment: URLs remove such
/// segments, also percent-encoded. It comes out as `%2E` / `%2E%2E`, and
/// [`RestClient::url`] refuses a path with such a segment (`400`), so the
/// request never goes to another endpoint.
///
/// A value with a `.` or `..` part between `/` or `\` (`../x`) gets those
/// separators encoded twice (`..%252Fx`): a backend or proxy that decodes
/// `%2F` before routing sees `..%2Fx`, one segment, not a step out of the
/// base path. Other values keep the plain encoding (`a/b` → `a%2Fb`).
///
/// The same holds for parts that act as `.` or `..` on some servers: with
/// `;` path parameters (`..;`) or surrounding spaces or control
/// characters. Their `;`, spaces and control characters are encoded twice
/// as well (`..;` → `..%253B`).
///
/// A part counts as `.` or `..` also when it is one after one or two rounds
/// of percent-decoding (`%2e%2e/x` → `%252e%252e%252Fx`): a proxy that
/// decodes once would otherwise pass `%2e%2e/x` to a backend that resolves
/// `%2e%2e` as `..`. A value that is only such dots (`%2e%2e`) comes out as
/// `%252e%252e`, which [`RestClient::url`] refuses like `%2E%2E`.
pub fn encode_segment(s: &str) -> String {
    if s == "." || s == ".." {
        return "%2E".repeat(s.len());
    }
    let dot_part = s
        .split(['/', '\\'])
        .any(|p| decodes_to_dot_like(p.as_bytes()));
    let mut out = String::with_capacity(s.len());
    for part in s.split_inclusive(['/', '\\']) {
        let name = part.trim_end_matches(['/', '\\']);
        let twice = decodes_to_dot_like(name.as_bytes());
        for b in part.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                out.push(b as char);
            } else if (dot_part && (b == b'/' || b == b'\\'))
                || (twice && (b == b';' || b <= b' ' || b == 0x7f))
            {
                out.push_str(&format!("%25{b:02X}"));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// A request being built.
pub struct Request {
    client: RestClient,
    method: Method,
    url: Result<Url>,
    headers: Vec<(String, String)>,
    query: Vec<(String, String)>,
    body: Option<Result<Vec<u8>>>,
    /// The caller to act for: `Some(None)` when it has no access token.
    on_behalf_of: Option<Option<phurax_core::AccessToken>>,
}

/// How a request authenticates.
enum Auth<'a> {
    None,
    /// The client's own token (`oauth2`).
    Client(&'a auth::TokenSource),
    /// A token for the caller (`token_exchange`), from the caller's token.
    Exchange(&'a auth::TokenExchange, &'a str),
}

impl Auth<'_> {
    async fn token(&self) -> Result<Option<Arc<str>>> {
        Ok(match self {
            Auth::None => None,
            Auth::Client(source) => Some(source.token().await?),
            Auth::Exchange(exchange, subject) => Some(exchange.token(subject).await?),
        })
    }

    /// The token was refused: the next call fetches a new one.
    async fn invalidate(&self, token: &str) {
        match self {
            Auth::None => {}
            Auth::Client(source) => source.invalidate(token).await,
            Auth::Exchange(exchange, subject) => exchange.invalidate(subject, token),
        }
    }
}

impl Request {
    /// Adds a header.
    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    /// `Authorization: Bearer …`
    pub fn bearer_auth(self, token: &str) -> Self {
        self.header("authorization", format!("Bearer {token}"))
    }

    /// Calls as `principal`: its access token is exchanged for a token for
    /// this client's service (`[rest_clients.<name>.token_exchange]`, RFC
    /// 8693). The request fails if the client has no `token_exchange`, if the
    /// caller has no access token (API keys, test identities), or if it
    /// leaves the client's own origin.
    pub fn on_behalf_of(mut self, principal: &phurax_core::Principal) -> Self {
        self.on_behalf_of = Some(principal.access_token.clone());
        self
    }

    /// Adds a query parameter (encoded).
    pub fn query(mut self, key: &str, value: impl ToString) -> Self {
        self.query.push((key.to_string(), value.to_string()));
        self
    }

    /// A JSON body.
    pub fn json<B: serde::Serialize + ?Sized>(mut self, body: &B) -> Self {
        self.body = Some(serde_json::to_vec(body).map_err(Error::internal));
        self.headers
            .push(("content-type".into(), "application/json".into()));
        self
    }

    /// Sends the request; any status is returned (see [`Response::ok`]).
    pub async fn send_raw(self) -> Result<Response> {
        self.send_observed(None).await
    }

    /// Like [`send_raw`](Self::send_raw), and hands every chunk of a `2xx`
    /// body to `each` as it arrives (server-sent events, NDJSON). `each`
    /// returns `false` to stop reading: the response then holds the body
    /// read so far. The body is still bounded by `max_response_bytes`.
    pub async fn send_streamed(self, each: &mut OnChunk<'_>) -> Result<Response> {
        self.send_observed(Some(each)).await
    }

    async fn send_observed(self, each: Option<&mut OnChunk<'_>>) -> Result<Response> {
        // One span per call (OpenTelemetry HTTP client conventions). Spans
        // leave the process, so they carry the host but not the path or
        // query: paths often hold personal data (`/users/alice@…`) and
        // queries secrets. The path is in the local debug log only.
        let span = match &self.url {
            Ok(u) => tracing::info_span!(
                "rest.client",
                otel.name = %format_args!("{} {}", self.method, u.host_str().unwrap_or("")),
                otel.kind = "client",
                rest.client = %self.client.inner.name,
                http.request.method = %self.method,
                server.address = u.host_str().unwrap_or(""),
                http.response.status_code = tracing::field::Empty,
            ),
            Err(_) => tracing::Span::none(),
        };
        tracing::Instrument::instrument(self.send_in_span(span.clone(), each), span).await
    }

    async fn send_in_span(
        self,
        span: tracing::Span,
        mut each: Option<&mut OnChunk<'_>>,
    ) -> Result<Response> {
        let inner = &self.client.inner;
        let server_address = match &inner.base {
            // Named clients reach one host; the default client reaches any,
            // which would make the label unbounded.
            Some(base) => base.host_str().unwrap_or("other").to_string(),
            None => "other".to_string(),
        };
        let mut url = match self.url {
            Ok(url) => url,
            Err(e) => {
                // Refused before it is sent (SSRF protection): still measured.
                let labels = [
                    ("client", inner.name.clone()),
                    ("method", method_label(&self.method)),
                    ("server_address", server_address),
                    ("status", "none".to_string()),
                    ("error_type", "refused".to_string()),
                ];
                metrics::histogram!("http_client_request_duration_seconds", &labels).record(0.0);
                return Err(e);
            }
        };
        if !self.query.is_empty() {
            url.query_pairs_mut().extend_pairs(self.query.iter());
        }
        let auth = auth_for(inner, &self.headers, &self.on_behalf_of, &url)?;
        let body = self.body.transpose()?;
        // Custom headers (credentials, session ids), the client's token and
        // a body are meant for this origin: a redirect elsewhere is refused
        // rather than resending them there.
        let own_only = body.is_some()
            || !matches!(auth, Auth::None)
            || self.headers.iter().any(|(k, _)| {
                !SAFELISTED_HEADERS
                    .iter()
                    .any(|safe| k.eq_ignore_ascii_case(safe))
            });
        // The base URL's host is exempt from the address check on its
        // origin only (see `policy_for`).
        let (plain, strict) = match &inner.http_open {
            Some((plain, strict))
                if inner
                    .base
                    .as_ref()
                    .is_some_and(|b| b.origin() != url.origin()) =>
            {
                (plain, strict)
            }
            _ => (&inner.http, &inner.http_strict),
        };
        let http = if own_only { strict } else { plain };
        let build = |token: Option<&str>| {
            let mut req = http.request(self.method.clone(), url.clone());
            for (k, v) in &self.headers {
                req = req.header(k.as_str(), v.as_str());
            }
            #[cfg(feature = "otel")]
            if inner.propagate_trace
                && !self
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
            {
                for (k, v) in phurax_observability::otel::current_trace_headers() {
                    req = req.header(k, v);
                }
            }
            if let Some(token) = token {
                req = req.bearer_auth(token);
            }
            if let Some(body) = &body {
                req = req.body(body.clone());
            }
            req
        };
        let started = Instant::now();
        let target = format!(
            "{} {}{}",
            self.method,
            url.host_str().unwrap_or(""),
            url.path()
        );
        let record = |status: Option<u16>, error: &'static str| {
            let labels = [
                ("client", inner.name.clone()),
                ("method", method_label(&self.method)),
                ("server_address", server_address.clone()),
                (
                    "status",
                    status.map_or_else(|| "none".to_string(), |s| s.to_string()),
                ),
                ("error_type", error.to_string()),
            ];
            metrics::histogram!("http_client_request_duration_seconds", &labels)
                .record(started.elapsed().as_secs_f64());
        };
        let mut retried = false;
        let mut res = loop {
            let token = auth.token().await.inspect_err(|_| record(None, "auth"))?;
            let res = build(token.as_deref()).send().await.map_err(|e| {
                record(None, error_type(&e));
                transport_error(&inner.name, &target, &e)
            })?;
            match token {
                // Revoked or rotated early: one retry with a fresh token.
                Some(token) if res.status() == StatusCode::UNAUTHORIZED && !retried => {
                    record(Some(401), "none");
                    auth.invalidate(&token).await;
                    retried = true;
                    tracing::debug!(client = %inner.name, target = %target, "401 with a cached token, retrying with a new one");
                }
                _ => break res,
            }
        };
        let status = res.status();
        let headers = res.headers().clone();
        span.record("http.response.status_code", status.as_u16());
        let mut body = Vec::new();
        loop {
            let chunk = match res.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(e) => {
                    record(Some(status.as_u16()), error_type(&e));
                    return Err(transport_error(&inner.name, &target, &e));
                }
            };
            if body.len() + chunk.len() > inner.max_response_bytes {
                record(Some(status.as_u16()), "response_too_large");
                tracing::warn!(client = %inner.name, target = %target, limit = inner.max_response_bytes, "response too large");
                return Err(Error::internal(std::io::Error::other(format!(
                    "REST client `{}`: response of {target} exceeds {} bytes",
                    inner.name, inner.max_response_bytes
                ))));
            }
            body.extend_from_slice(&chunk);
            if status.is_success()
                && let Some(each) = each.as_mut()
                && !each(&chunk)
            {
                break;
            }
        }
        record(Some(status.as_u16()), "none");
        tracing::debug!(client = %inner.name, target = %target, status = status.as_u16(), elapsed_ms = started.elapsed().as_millis() as u64, "rest call");
        Ok(Response {
            client: inner.name.clone(),
            target,
            status,
            headers,
            body,
        })
    }

    /// Sends the request and fails on non-2xx answers.
    pub async fn send(self) -> Result<Response> {
        self.send_raw().await?.ok()
    }

    /// Sends the request and decodes a JSON answer.
    pub async fn send_json<T: DeserializeOwned>(self) -> Result<T> {
        self.send().await?.json()
    }
}

/// What [`Request::send_streamed`] calls with each chunk: `false` stops reading.
pub type OnChunk<'a> = dyn FnMut(&[u8]) -> bool + Send + 'a;

/// How a request with `headers`, for `on_behalf_of`, authenticates at `url`.
fn auth_for<'a>(
    inner: &'a Inner,
    headers: &[(String, String)],
    on_behalf_of: &'a Option<Option<phurax_core::AccessToken>>,
    url: &Url,
) -> Result<Auth<'a>> {
    let own_origin = inner
        .base
        .as_ref()
        .is_some_and(|b| b.origin() == url.origin());
    let explicit = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
    let refuse = |m: &str| Error::config(format!("REST client `{}`: {m}", inner.name));
    match on_behalf_of {
        Some(_) if inner.exchange.is_none() => Err(refuse(
            "on_behalf_of needs [rest_clients.<name>.token_exchange]: the caller's own token \
             is never passed on",
        )),
        Some(_) if !own_origin => Err(refuse(
            "on_behalf_of: tokens are only sent to the client's own origin (base_url)",
        )),
        Some(_) if explicit => Err(refuse("on_behalf_of and an Authorization header: use one")),
        Some(None) => Err(Error::forbidden(
            "this caller cannot be represented: it has no access token (API keys and test \
             identities cannot be exchanged)",
        )),
        Some(Some(subject)) => Ok(Auth::Exchange(
            inner.exchange.as_ref().expect("checked above"),
            subject.secret(),
        )),
        // The token goes to the client's own origin only, and not when
        // the caller set Authorization itself.
        None if !own_origin || explicit => Ok(Auth::None),
        None => match (&inner.oauth2, &inner.exchange) {
            (Some(source), _) => Ok(Auth::Client(source)),
            (None, Some(_)) => Err(refuse(
                "token_exchange calls as a user: add .on_behalf_of(&principal) (or configure \
                 oauth2 for calls as the application)",
            )),
            (None, None) => Ok(Auth::None),
        },
    }
}

/// A bounded label for the method (custom methods are `other`).
fn method_label(method: &reqwest::Method) -> String {
    use reqwest::Method;
    match *method {
        Method::GET
        | Method::HEAD
        | Method::POST
        | Method::PUT
        | Method::PATCH
        | Method::DELETE
        | Method::OPTIONS => method.as_str().to_string(),
        _ => "other".to_string(),
    }
}

/// The `error_type` label of a failed call.
fn error_type(e: &reqwest::Error) -> &'static str {
    // The same test as `transport_error`: the source chain carries the SSRF
    // refusal reason.
    let mut detail = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        detail = format!("{detail}: {s}");
        src = s.source();
    }
    if e.is_redirect() || detail.contains("resolves to a") {
        return "refused";
    }
    if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else {
        "transport"
    }
}

fn transport_error(client: &str, target: &str, e: &reqwest::Error) -> Error {
    // The source chain carries the SSRF refusal reason.
    let mut detail = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        detail = format!("{detail}: {s}");
        src = s.source();
    }
    // A name refused for the address it resolves to answers like a name
    // that does not resolve (or a host that does not answer): a different
    // answer would tell the caller which names exist inside the network.
    // The log keeps the reason.
    if detail.contains("resolves to a") {
        tracing::warn!(client, target, error = %phurax_core::log::text(&detail), "request refused (SSRF protection)");
        return unreachable_target(client, target);
    }
    // Redirects are refused by the policy from the Location URL alone.
    // (Matched by kind, not by text: the text holds the URL.)
    if e.is_redirect() {
        tracing::warn!(client, target, error = %phurax_core::log::text(&detail), "request refused");
        return Error::bad_request("the request target is not allowed");
    }
    tracing::warn!(client, target, error = %phurax_core::log::text(&detail), timeout = e.is_timeout(), "rest call failed");
    unreachable_target(client, target)
}

/// The error of a call that reached no answer: a failed connection or
/// lookup, a timeout, or a name refused for its internal address.
fn unreachable_target(client: &str, target: &str) -> Error {
    Error::unavailable(format!("REST client `{client}`: {target} failed"))
}

/// A complete response (the body is already read and size-limited).
#[derive(Debug)]
pub struct Response {
    client: String,
    target: String,
    /// The status code.
    pub status: StatusCode,
    /// The response headers.
    pub headers: reqwest::header::HeaderMap,
    /// The body.
    pub body: Vec<u8>,
}

/// The source of the `500` for a `4xx` answer of an upstream (other than
/// `408` and `429`): the upstream works and rejected the request, mostly
/// for its content. Phurax's fault tolerance treats it as caused by the
/// input: `#[retry]` does not repeat the call and
/// `#[circuit_breaker]` does not count it. Find it with
/// `anyhow::Error::downcast_ref` on the source of `Error::Internal`.
#[derive(Debug)]
pub struct UpstreamRejected {
    status: StatusCode,
    message: String,
}

impl UpstreamRejected {
    /// An upstream's rejection of a request with `status` (a hand-written
    /// client can mark its `4xx` answers the same way). `message` is shown
    /// in the log only, never to the caller.
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    /// The status the upstream answered.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Whether the status is a rejection of the request: a `4xx` other
    /// than `408 Request Timeout` and `429 Too Many Requests` (those say
    /// "try again later", and stay retryable).
    pub fn is_rejection(&self) -> bool {
        self.status.is_client_error()
            && self.status != StatusCode::REQUEST_TIMEOUT
            && self.status != StatusCode::TOO_MANY_REQUESTS
    }
}

impl std::fmt::Display for UpstreamRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpstreamRejected {}

impl Response {
    /// `Ok(self)` for 2xx; otherwise the matching error (`503` for
    /// 408/429/5xx, `500` with an [`UpstreamRejected`] source for other
    /// `4xx`, a plain `500` for `1xx`/`3xx`). The upstream body is logged at debug level only, never
    /// returned.
    pub fn ok(self) -> Result<Self> {
        if self.status.is_success() {
            return Ok(self);
        }
        let msg = format!(
            "REST client `{}`: {} answered {}",
            self.client, self.target, self.status
        );
        tracing::warn!(client = %self.client, target = %self.target, status = self.status.as_u16(), "unexpected answer");
        // The upstream chose the body: escaped, or a line break in it would
        // forge lines in a text log.
        tracing::debug!(client = %self.client, body = %phurax_core::log::text(String::from_utf8_lossy(&self.body[..self.body.len().min(2048)])), "unexpected answer body");
        let status = self.status;
        if status.is_server_error()
            || status == StatusCode::REQUEST_TIMEOUT
            || status == StatusCode::TOO_MANY_REQUESTS
        {
            return Err(Error::unavailable(msg));
        }
        let rejected = UpstreamRejected::new(status, msg);
        if rejected.is_rejection() {
            Err(Error::internal(rejected))
        } else {
            // 1xx/3xx answers: a plain `500`, as before.
            Err(Error::internal(std::io::Error::other(rejected.message)))
        }
    }

    /// Decodes the body as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(|e| {
            Error::internal(std::io::Error::other(format!(
                "REST client `{}`: {} returned JSON that does not fit: {e}",
                self.client, self.target
            )))
        })
    }

    /// A response header as text, if present and printable.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// All configured clients: the default one and `[rest_clients.<name>]`.
#[derive(Clone)]
pub struct RestClients {
    default: RestClient,
    named: BTreeMap<String, RestClient>,
}

impl RestClients {
    /// A named client.
    pub fn client(&self, name: &str) -> Result<RestClient> {
        self.named.get(name).cloned().ok_or_else(|| {
            Error::config(format!(
                "no REST client `{name}`: add [rest_clients.{name}] with base_url to phurax.toml"
            ))
        })
    }

    /// The names of the configured clients.
    pub fn names(&self) -> Vec<String> {
        self.named.keys().cloned().collect()
    }

    /// The default client (absolute URLs only).
    pub fn default_client(&self) -> &RestClient {
        &self.default
    }
}

impl Component for RestClients {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<RestClients>()
                .map(|r| (*r).clone())
                .ok_or_else(|| {
                    Error::Injection(
                    "`RestClients` is provided by the rest-client extension (feature `rest-client`)"
                        .into(),
                )
                })
        })
    }
}

/// Builds the clients from configuration at startup.
#[derive(Default)]
pub struct RestClientExtension;

/// Reads `[rest_client]` and `[rest_clients.*]`.
pub fn clients_from_config(config: &Config) -> Result<RestClients> {
    let defaults: ClientConfig = config.get_section("rest_client")?;
    if defaults.base_url.is_some() {
        return Err(Error::config(
            "[rest_client] holds defaults; put base_url under [rest_clients.<name>]",
        ));
    }
    if defaults.oauth2.is_some() || defaults.token_exchange.is_some() {
        return Err(Error::config(
            "[rest_client] holds defaults; put oauth2 and token_exchange under [rest_clients.<name>] (credentials belong to one client)",
        ));
    }
    let named: BTreeMap<String, ClientConfig> = config.get_section("rest_clients")?;
    let profile = config.profile();
    let network = phurax_core::NetworkConfig::load(config)?;
    if defaults.proxy.is_some() {
        return Err(Error::config(
            "[rest_client] holds defaults; put proxy under [rest_clients.<name>] (a decision per destination)",
        ));
    }
    let mut clients = BTreeMap::new();
    for (name, cfg) in named {
        let cfg = cfg.merged(&defaults);
        if cfg.base_url.is_none() {
            return Err(Error::config(format!(
                "REST client `{name}`: base_url is missing in [rest_clients.{name}]"
            )));
        }
        clients.insert(
            name.clone(),
            RestClient::with_network(&name, &cfg, profile, &network)?,
        );
    }
    // The default client reaches any host a caller names: it trusts the
    // `[rest_client.tls]` CA but presents no client certificate, which
    // would tell that host who this service is.
    let default_cfg = ClientConfig {
        tls: defaults.tls.as_ref().map(|t| TlsConfig {
            client_cert: None,
            client_key: None,
            ca_cert: t.ca_cert.clone(),
        }),
        ..defaults
    };
    Ok(RestClients {
        default: RestClient::with_network("default", &default_cfg, profile, &network)?,
        named: clients,
    })
}

#[async_trait]
impl Extension for RestClientExtension {
    fn name(&self) -> &'static str {
        "rest-client"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let clients = clients_from_config(container.config())?;
        container.insert(clients.default.clone());
        container.insert(clients);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(base: Option<&str>, profile: Profile) -> RestClient {
        let cfg = ClientConfig {
            base_url: base.map(String::from),
            allowed_hosts: Some(vec!["*.partner.example".into()]),
            ..Default::default()
        };
        RestClient::new("t", &cfg, profile).unwrap()
    }

    fn answer(status: u16) -> Response {
        Response {
            client: "t".into(),
            target: "GET https://api.partner.example/x".into(),
            status: StatusCode::from_u16(status).unwrap(),
            headers: Default::default(),
            body: b"upstream detail".to_vec(),
        }
    }

    /// F-016: an upstream `4xx` (but `408`/`429`) is a `500` marked as a
    /// rejection, so `#[retry]`/`#[circuit_breaker]` leave it alone; `408`,
    /// `429` and `5xx` stay `503` (retryable). No upstream body leaks.
    #[test]
    fn upstream_rejections_are_marked() {
        for status in [400, 401, 403, 404, 409, 422] {
            let e = answer(status).ok().unwrap_err();
            assert_eq!(e.status(), StatusCode::INTERNAL_SERVER_ERROR, "{status}");
            let Error::Internal(inner) = &e else {
                panic!("{status}: {e:?}")
            };
            let rejected = inner.downcast_ref::<UpstreamRejected>().unwrap();
            assert_eq!(rejected.status().as_u16(), status);
            assert!(rejected.is_rejection());
            assert!(!e.to_string().contains("upstream detail"));
        }
        for status in [408, 429, 500, 502, 503] {
            let e = answer(status).ok().unwrap_err();
            assert_eq!(e.status(), StatusCode::SERVICE_UNAVAILABLE, "{status}");
            assert!(!e.to_string().contains("upstream detail"));
        }
        for status in [300, 304, 307] {
            let e = answer(status).ok().unwrap_err();
            assert_eq!(e.status(), StatusCode::INTERNAL_SERVER_ERROR, "{status}");
            let Error::Internal(inner) = &e else {
                panic!("{status}: {e:?}")
            };
            assert!(inner.downcast_ref::<UpstreamRejected>().is_none());
        }
        assert!(answer(204).ok().is_ok());
    }

    /// A resolver that fails every lookup with `message`.
    struct FailingResolver(String);

    impl Resolve for FailingResolver {
        fn resolve(&self, _name: Name) -> Resolving {
            let message = self.0.clone();
            Box::pin(async move { Err(message.into()) })
        }
    }

    /// The error `transport_error` makes of a lookup failing with `message`.
    async fn lookup_failure(message: &str, host: &str) -> Error {
        let http = reqwest::Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(FailingResolver(message.to_string())))
            .build()
            .unwrap();
        let target = format!("http://{host}/x");
        let e = http.get(&target).send().await.unwrap_err();
        transport_error("t", &target, &e)
    }

    /// A name refused for resolving to an internal address answers exactly
    /// like a name that does not resolve: no oracle for internal DNS names,
    /// also when the name holds words the classifier looks for.
    #[tokio::test]
    async fn internal_names_and_unknown_names_answer_alike() {
        for host in ["intranet.corp.example", "redirect.corp.example"] {
            let refused = lookup_failure(
                &format!("`{host}` resolves to a private (10.0.0.0/8) address"),
                host,
            )
            .await;
            let unknown = lookup_failure(
                "failed to lookup address information: nodename nor servname provided",
                host,
            )
            .await;
            assert_eq!(
                refused.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{refused}"
            );
            assert_eq!(refused.status(), unknown.status());
            assert_eq!(refused.to_string(), unknown.to_string());
            assert!(!refused.to_string().contains("private"), "{refused}");
        }
    }

    /// Names that are loopback by definition (RFC 6761) are refused before
    /// any lookup; other names go to the guarded resolver.
    #[test]
    fn localhost_names_are_refused_up_front() {
        let policy = AddressPolicy::default();
        for url in [
            "http://localhost/",
            "http://LOCALHOST./x",
            "http://api.localhost:8080/",
        ] {
            let err = check_url(&Url::parse(url).unwrap(), &policy, true).unwrap_err();
            assert!(err.contains("not reachable"), "{url}: {err}");
        }
        assert!(
            check_url(
                &Url::parse("http://localhost.example/").unwrap(),
                &policy,
                true
            )
            .is_ok()
        );
        let open = AddressPolicy {
            allow_private_networks: true,
            ..Default::default()
        };
        assert!(check_url(&Url::parse("http://localhost/").unwrap(), &open, true).is_ok());
        let trusted = AddressPolicy {
            trusted_hosts: vec!["localhost".into()],
            ..Default::default()
        };
        assert!(check_url(&Url::parse("http://localhost/").unwrap(), &trusted, true).is_ok());
    }

    /// Records the fields of every event as the text formats write them
    /// (a `%` field arrives through `record_debug` as its Display text).
    #[derive(Clone, Default)]
    struct Fields(Arc<std::sync::Mutex<Vec<String>>>);

    impl Fields {
        /// Runs `f` with this subscriber. tracing caches per callsite
        /// whether anyone wants it; with a single dispatcher alive it asks
        /// only the registering thread's, so a test without a subscriber
        /// running at the same time could switch the callsite off. A second
        /// dispatcher that is never dropped makes it ask every one.
        fn capture(&self, f: impl FnOnce()) {
            static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
            KEEP.get_or_init(|| tracing::Dispatch::new(Fields::default()));
            tracing::subscriber::with_default(self.clone(), || {
                tracing::callsite::rebuild_interest_cache();
                f()
            });
        }
    }

    impl tracing::Subscriber for Fields {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }
        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::TRACE)
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct V<'a>(&'a mut Vec<String>);
            impl tracing::field::Visit for V<'_> {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    self.0.push(format!("{}={v:?}", f.name()));
                }
            }
            event.record(&mut V(&mut self.0.lock().unwrap()));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// F-009: an upstream's error body cannot forge a line in a text log:
    /// line breaks, ESC and bidirectional overrides are escaped.
    #[test]
    fn the_upstream_body_is_logged_escaped() {
        let fields = Fields::default();
        let mut res = answer(502);
        res.body =
            b"oops\n2026-12-21T00:00:00Z  INFO phurax::audit: MARKER\r\x1b[2K\xe2\x80\xae".to_vec();
        fields.capture(|| {
            let _ = res.ok();
        });
        let seen = fields.0.lock().unwrap().join("\n");
        let body = seen
            .lines()
            .find(|l| l.starts_with("body="))
            .unwrap_or_else(|| panic!("{seen}"));
        assert_eq!(
            body,
            "body=oops\\u{a}2026-12-21T00:00:00Z  INFO phurax::audit: MARKER\\u{d}\\u{1b}[2K\\u{202e}"
        );
    }

    /// F-009: a refused target (from a remote A2A card, say) is logged
    /// escaped, not as the raw input.
    #[test]
    fn a_refused_target_is_logged_escaped() {
        let fields = Fields::default();
        let c = client(Some("https://api.example.com/v1"), Profile::Prod);
        fields.capture(|| {
            assert!(
                c.url("https://attacker.example/\nINFO forged MARKER")
                    .is_err()
            );
        });
        let seen = fields.0.lock().unwrap().clone();
        let target = seen.iter().find(|l| l.starts_with("target=")).unwrap();
        assert_eq!(
            target,
            "target=https://attacker.example/\\u{a}INFO forged MARKER"
        );
    }

    fn behind_proxy(proxy: &str) -> RestClient {
        let network = phurax_core::NetworkConfig {
            proxy: Some(proxy.into()),
            no_proxy: vec![".corp.invalid".into(), "localhost".into()],
            ..Default::default()
        };
        let cfg = ClientConfig {
            base_url: Some("http://api.partner.invalid/v1".into()),
            allowed_hosts: Some(vec!["proxy.corp.invalid".into(), "localhost".into()]),
            allow_http: Some(true),
            proxy: Some(true),
            ..Default::default()
        };
        RestClient::with_network("t", &cfg, Profile::Test, &network).unwrap()
    }

    /// F-008: the egress proxy's host is exempt from the address check for
    /// the proxy connection only. Another port of it (sent directly when
    /// `no_proxy` covers the host) is refused, also through a redirect.
    #[test]
    fn the_proxy_host_is_exempt_on_the_proxy_port_only() {
        let c = behind_proxy("http://proxy.corp.invalid:3128");
        for target in [
            "http://proxy.corp.invalid:8080/marker",
            "http://proxy.corp.invalid/marker",
            "https://proxy.corp.invalid/marker",
            "http://PROXY.corp.invalid.:22/marker",
        ] {
            let err = c.url(target).unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{target}");
            assert!(err.to_string().contains("egress proxy"), "{target}: {err}");
        }
        // The proxy's own port is the proxy connection itself.
        assert!(c.url("http://proxy.corp.invalid:3128/").is_ok());
        let inner = &c.inner;
        let redirect = Url::parse("http://proxy.corp.invalid:8080/marker").unwrap();
        let refusal = redirect_refusal(
            &redirect,
            &[Url::parse("http://api.partner.invalid/v1/x").unwrap()],
            5,
            &inner.policy,
            &inner.open_policy,
            true,
            inner.base.as_ref(),
            &inner.allowed_hosts,
        );
        assert!(refusal.is_some_and(|r| r.contains("egress proxy")));
        // Without a proxy nothing changes.
        assert!(
            AddressPolicy::default()
                .proxy_refusal("proxy.corp.invalid", Some(1))
                .is_none()
        );
    }

    /// F-008: the resolver still skips the check for the proxy's name, so
    /// an internal proxy stays reachable.
    #[tokio::test]
    async fn the_proxy_connection_itself_still_works() {
        use std::str::FromStr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut read = 0;
                    while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        match tcp.read(&mut buf[read..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read += n,
                        }
                    }
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nvia proxy")
                        .await;
                });
            }
        });
        // The proxy by name: `localhost` resolves to loopback, refused for
        // any other name or port.
        let c = behind_proxy(&format!("http://localhost:{port}"));
        let res = c.get("/me").send().await.unwrap();
        assert_eq!(res.text(), "via proxy");
        assert!(c.url(&format!("http://localhost:{}/", port + 1)).is_err());
        let resolver = |proxy: Option<(String, u16)>| GuardedResolver {
            policy: Arc::new(AddressPolicy {
                proxy,
                ..Default::default()
            }),
        };
        let name = || Name::from_str("localhost").unwrap();
        assert!(
            resolver(Some(("localhost".into(), port)))
                .resolve(name())
                .await
                .is_ok()
        );
        assert!(resolver(None).resolve(name()).await.is_err());
    }

    #[test]
    fn urls_stay_inside_the_base() {
        let c = client(Some("https://api.example.com/v1"), Profile::Prod);
        assert_eq!(
            c.url("/users/1").unwrap().as_str(),
            "https://api.example.com/v1/users/1"
        );
        assert_eq!(
            c.url("users?x=1").unwrap().as_str(),
            "https://api.example.com/v1/users?x=1"
        );
        for bad in [
            "//evil.example/x",
            "\\\\evil.example",
            "../admin",
            "/../../admin",
            "https://evil.example/",
            "http://api.example.com/v1/x",
        ] {
            assert!(c.url(bad).is_err(), "{bad}");
        }
        assert!(c.url("https://api.example.com/v1/x").is_ok());
        assert!(c.url("https://a.partner.example/x").is_ok());
        assert!(c.url("https://partner.example/x").is_err());
    }

    #[test]
    fn literal_addresses_are_checked() {
        let c = client(None, Profile::Test);
        for bad in [
            "http://127.0.0.1/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00::1]/",
            "http://0/",
            "file:///etc/passwd",
            "gopher://x.example/",
            "https://user:pw@api.example.com/",
            "/relative",
        ] {
            assert!(c.url(bad).is_err(), "{bad}");
        }
        assert!(c.url("https://x.partner.example/x").is_ok());
        // With allowed_hosts, other hosts are refused even when public.
        assert!(c.url("https://api.example.com/x").is_err());
        let open = RestClient::new("o", &ClientConfig::default(), Profile::Prod).unwrap();
        assert!(open.url("https://api.example.com/x").is_ok());
        assert!(open.url("http://api.example.com/").is_err());
    }

    #[test]
    fn segments_are_encoded() {
        assert_eq!(encode_segment("a b/../c?d"), "a%20b%252F..%252Fc%3Fd");
        assert_eq!(encode_segment("a b/c?d"), "a%20b%2Fc%3Fd");
        assert_eq!(encode_segment("ok-1_2.3~"), "ok-1_2.3~");
        assert_eq!(encode_segment("..."), "...");
        assert_eq!(encode_segment(".a"), ".a");
    }

    /// F-022: an id of `..` or `.` must not move the request to another
    /// endpoint of the API (`/users/../orders` → `/orders`).
    #[test]
    fn dot_segment_ids_are_refused() {
        let c = client(Some("https://api.example.com/api/"), Profile::Prod);
        assert_eq!(encode_segment(".."), "%2E%2E");
        assert_eq!(encode_segment("."), "%2E");
        for id in ["..", "."] {
            let path = format!("/users/{}/orders", encode_segment(id));
            assert!(c.url(&path).is_err(), "{path}");
        }
        for bad in [
            "users/../orders",
            "users/./orders",
            "users/%2e%2e/orders",
            "users/%2E./orders",
            "users/.%2E",
            "users/..?x=1",
            "users/%2e#f",
        ] {
            assert!(c.url(bad).is_err(), "{bad}");
        }
        assert_eq!(
            c.url(&format!("/users/{}/orders", encode_segment("a.b..c")))
                .unwrap()
                .as_str(),
            "https://api.example.com/api/users/a.b..c/orders"
        );
        assert!(c.url("users/1?next=../x").is_ok());
        assert!(c.url("users/.../x").is_ok());
    }

    /// K05: a backend or proxy that decodes `%2F` / `%5C` before routing
    /// must not see a `..` step: `encode_segment` double-encodes the
    /// separators of a value with dot-only parts, and a path whose segment
    /// decodes to a dot segment is refused, also for absolute URLs.
    #[test]
    fn dot_segments_behind_encoded_separators_are_refused() {
        let c = client(Some("https://api.example.com/api/v1/"), Profile::Prod);
        for id in [
            "../../x",
            "..\\..\\x",
            "a/../b",
            "./x",
            "x/..",
            "..\\x",
            "../",
        ] {
            let seg = encode_segment(id);
            let url = c
                .url(&format!("/users/{seg}"))
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            let last = url.path_segments().unwrap().next_back().unwrap();
            assert!(!decodes_to_dot_segment(last), "{id} -> {url}");
            assert!(
                !seg.contains("%2F") && !seg.contains("%5C"),
                "{id} -> {seg}"
            );
        }
        assert_eq!(encode_segment("../x"), "..%252Fx");
        // Values without a dot-only part keep the plain encoding.
        assert_eq!(encode_segment("a/b"), "a%2Fb");
        assert_eq!(encode_segment("a.b/..c"), "a.b%2F..c");
        for bad in [
            "users/..%2F..%2Fx",
            "users/..%2f..%2fx",
            "users/..%5C..%5Cx",
            "users/x%2F..",
            "users/%2E%2E%2Fx",
            "users/%2e%2e%5cx",
            "users/.%2Fx",
            "https://api.example.com/api/v1/users/..%2F..%2Fx",
            "https://api.example.com/api/v1/..%5Cadmin",
        ] {
            assert!(c.url(bad).is_err(), "{bad}");
        }
        assert!(c.url("users/a%2Fb").is_ok());
        assert!(c.url("users/...%2Fx").is_ok());
        assert!(c.url("https://api.example.com/api/v1/users/a%2Fb").is_ok());
        // A redirect inside the base path is checked the same way.
        let base = Url::parse("https://api.example.com/api/v1/").unwrap();
        let hop = Url::parse("https://api.example.com/api/v1/..%2Fadmin").unwrap();
        assert!(target_allowed(&hop, Some(&base), &[]).is_err());
    }

    /// F-007 / K22: percent-encoded dots (`%2e%2e/x`, also double-encoded)
    /// are dot parts too: after one decode by a proxy the value must stay
    /// one segment, and a value of encoded dots alone is refused.
    #[test]
    fn encoded_dot_parts_stay_one_segment() {
        let c = client(Some("https://api.example.com/api/v1/"), Profile::Prod);
        for id in [
            "%2e%2e/x",
            "%2E%2E/x",
            "%2E%2e/x",
            ".%2e/x",
            "%2e./x",
            "%252e%252e/x",
            "%2e%2e\\x",
            "%2e%2e;/x",
            "a/%2e%2e/MARKER",
        ] {
            let seg = encode_segment(id);
            assert!(
                !seg.contains("%2F") && !seg.contains("%5C"),
                "{id} -> {seg}"
            );
            let url = c
                .url(&format!("/users/{seg}/orders"))
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            // One decode by a proxy leaves exactly users/<one segment>/orders.
            let once = String::from_utf8(percent_decode(url.path().as_bytes())).unwrap();
            assert_eq!(once.split('/').count(), 6, "{id} -> {once}");
            assert!(once.starts_with("/api/v1/users/"), "{id} -> {once}");
        }
        assert_eq!(encode_segment("%2e%2e/x"), "%252e%252e%252Fx");
        assert_eq!(encode_segment(".%2e/x"), ".%252e%252Fx");
        // Encoded dots alone are refused like `..`.
        for id in ["%2e%2e", "%2E", ".%2e"] {
            let path = format!("/users/{}/orders", encode_segment(id));
            assert!(c.url(&path).is_err(), "{id} -> {path}");
        }
        for bad in [
            "users/%252e%252e/orders",
            "users/%252E%252e/orders",
            "users/.%252e/orders",
            "https://api.example.com/api/v1/%252e%252e/admin",
        ] {
            assert!(c.url(bad).is_err(), "{bad}");
        }
        // Ordinary values keep their encoding.
        assert_eq!(encode_segment("a/b"), "a%2Fb");
        assert_eq!(encode_segment("100%/x"), "100%25%2Fx");
        assert_eq!(encode_segment("%2e%2ex/y"), "%252e%252ex%2Fy");
        assert_eq!(encode_segment("../x"), "..%252Fx");
        assert!(c.url("users/%2541/x").is_ok());
    }

    /// F-003 / K03: Tomcat, Jetty and Spring strip `;` path parameters (and
    /// some servers trailing spaces or NULs) before they resolve dot
    /// segments, so `..;` is a step out of the base path there.
    #[test]
    fn dot_segments_with_path_parameters_are_refused() {
        let c = client(Some("https://api.example.com/api/v1/"), Profile::Prod);
        for bad in [
            "users/..;/admin",
            "..;/admin",
            "users/..;jsessionid=x/admin",
            "users/.;/admin",
            "users/..%3B/admin",
            "users/..%3b/admin",
            "users/..%20/admin",
            "users/..%00/admin",
            "users/..%09/admin",
            "users/%2E%2E;/admin",
            "users/.. ;/admin",
            "users/..;",
            "https://api.example.com/api/v1/..;/admin",
            "https://api.example.com/api/v1/..%3B/admin",
            "https://api.example.com/api/v1/..%00/admin",
            "https://api.example.com/api/v1/..%20/admin",
        ] {
            assert!(c.url(bad).is_err(), "{bad}");
        }
        // The same spellings in a redirect target (checked by
        // target_allowed, which also runs for absolute URLs).
        let base = Url::parse("https://api.example.com/api/v1/").unwrap();
        for hop in [
            "https://api.example.com/api/v1/..;/admin",
            "https://api.example.com/api/v1/..;jsessionid=x/admin",
            "https://api.example.com/api/v1/..%3B/admin",
            "https://api.example.com/api/v1/..%20/admin",
            "https://api.example.com/api/v1/..%00/admin",
            "https://api.example.com/api/v1/..%09/admin",
            "https://api.example.com/api/v1/%2e%2e%20/admin",
            "https://api.example.com/api/v1/users/.;/admin",
        ] {
            let hop = Url::parse(hop).unwrap();
            assert!(target_allowed(&hop, Some(&base), &[]).is_err(), "{hop}");
        }
        let fine = Url::parse("https://api.example.com/api/v1/users/a;v=1/..a").unwrap();
        assert!(target_allowed(&fine, Some(&base), &[]).is_ok());
        // Path parameters on ordinary segments, and dots with more after
        // them, stay sendable.
        for ok in [
            "users/a;v=1/x",
            "users/..a/x",
            "users/...;/x",
            "users/a..;/x",
        ] {
            assert!(c.url(ok).is_ok(), "{ok}");
        }
        // encode_segment keeps such values one harmless segment.
        for id in ["..;", "..;/admin", ".. ", "..\u{0}", ".;x", "../..;"] {
            let seg = encode_segment(id);
            let url = c
                .url(&format!("/users/{seg}/x"))
                .unwrap_or_else(|e| panic!("{id:?}: {e}"));
            assert!(url.path().starts_with("/api/v1/users/"), "{id:?} -> {url}");
        }
        assert_eq!(encode_segment("..;"), "..%253B");
        assert_eq!(encode_segment("a;b"), "a%3Bb");
    }

    /// K11: tab, CR, LF (dropped by URL parsing) and leading or trailing
    /// spaces cannot hide a dot segment from the check.
    #[test]
    fn hidden_dot_segments_are_refused() {
        let c = client(Some("https://api.example.com/api/"), Profile::Prod);
        for bad in [
            "users/.\t./admin/profile",
            "users/.\n./admin",
            "users/.\r./admin",
            "x/.\t./.\t./admin/profile",
            "users/..\t",
            "users/\t..",
            "users/.. ",
            " ../admin",
            "users/a\u{0}b",
            "users/a\u{85}b",
        ] {
            let err = c.url(bad).unwrap_err();
            assert_eq!(err.status(), 400, "{bad:?}");
        }
        // Spaces inside a segment are encoded and stay.
        assert_eq!(
            c.url("users/a b/orders").unwrap().as_str(),
            "https://api.example.com/api/users/a%20b/orders"
        );
        assert!(!loses_segments("users/1/orders?x=../y"));
        assert!(!loses_segments("a//b/"));
        assert!(loses_segments("a/%2e%2e/b"));
    }

    /// F-022 variant: absolute same-origin URLs stay inside the base path.
    #[test]
    fn absolute_urls_stay_inside_the_base_path() {
        let c = client(Some("https://api.example.com/api/v1"), Profile::Prod);
        assert!(c.url("https://api.example.com/api/v1/x").is_ok());
        assert!(c.url("https://api.example.com/admin").is_err());
        assert!(c.url("https://api.example.com/api/v1/../../admin").is_err());
        assert!(c.url("https://api.example.com/api/v").is_err());
        // An operator who lists the host opens the whole host.
        let open = RestClient::new(
            "o",
            &ClientConfig {
                base_url: Some("https://api.example.com/api/v1".into()),
                allowed_hosts: Some(vec!["api.example.com".into()]),
                ..Default::default()
            },
            Profile::Prod,
        )
        .unwrap();
        assert!(open.url("https://api.example.com/admin").is_ok());
    }

    fn policy() -> AddressPolicy {
        AddressPolicy {
            allow_private_networks: false,
            allowed_networks: Vec::new(),
            trusted_hosts: Vec::new(),
            proxy: None,
        }
    }

    /// F-016: without base_url, redirects obey allowed_hosts like the first
    /// request.
    #[test]
    fn redirects_without_base_obey_allowed_hosts() {
        let hosts = vec!["*.partner.example".to_string()];
        let first = Url::parse("https://x.partner.example/r").unwrap();
        let prev = [first];
        let refusal = |to: &str, hosts: &[String]| {
            redirect_refusal(
                &Url::parse(to).unwrap(),
                &prev,
                5,
                &policy(),
                &policy(),
                false,
                None,
                hosts,
            )
        };
        assert!(refusal("https://other.example/marker", &hosts).is_some());
        assert!(refusal("https://y.partner.example/ok", &hosts).is_none());
        // No allowed_hosts: any public host, as for the first request.
        assert!(refusal("https://other.example/marker", &[]).is_none());
    }

    /// F-022 variant: same-origin redirects stay inside the base path.
    #[test]
    fn redirects_stay_inside_the_base_path() {
        let base = Url::parse("https://api.example.com/api/v1/").unwrap();
        let prev = [Url::parse("https://api.example.com/api/v1/x").unwrap()];
        let refusal = |to: &str, hosts: &[String]| {
            redirect_refusal(
                &Url::parse(to).unwrap(),
                &prev,
                5,
                &policy(),
                &policy(),
                false,
                Some(&base),
                hosts,
            )
        };
        assert!(refusal("https://api.example.com/api/v1/y", &[]).is_none());
        assert!(refusal("https://api.example.com/admin", &[]).is_some());
        assert!(refusal("https://evil.example/", &[]).is_some());
        assert!(refusal("https://api.example.com/admin", &["api.example.com".into()]).is_none());
    }

    /// F-001: the base URL's host is exempt from the address check on the
    /// base URL's origin only; a redirect that would carry the exemption to
    /// another port or scheme of the host is refused.
    #[test]
    fn the_base_host_is_trusted_on_its_origin_only() {
        let base = Url::parse("https://payments.internal:8443/api/").unwrap();
        let trusted = AddressPolicy {
            trusted_hosts: vec!["payments.internal".into()],
            ..policy()
        };
        let open = policy();
        let at = |u: &str| Url::parse(u).unwrap();
        for same in [
            "https://payments.internal:8443/api/x",
            "https://PAYMENTS.internal:8443/other",
        ] {
            assert!(std::ptr::eq(
                policy_for(&at(same), Some(&base), &trusted, &open),
                &trusted
            ));
            assert!(!stretches_trust(&at(same), Some(&base), &trusted));
        }
        for other in [
            "https://payments.internal/admin",
            "https://payments.internal:9000/admin",
            "http://payments.internal:8443/admin",
        ] {
            assert!(std::ptr::eq(
                policy_for(&at(other), Some(&base), &trusted, &open),
                &open
            ));
            assert!(
                stretches_trust(&at(other), Some(&base), &trusted),
                "{other}"
            );
        }
        assert!(!stretches_trust(
            &at("https://api.example.com/"),
            Some(&base),
            &trusted
        ));
        assert!(std::ptr::eq(
            policy_for(&at("https://api.example.com/"), None, &trusted, &open),
            &open
        ));
        // An IP literal base: another port of it is checked by check_url.
        let base = Url::parse("http://10.0.0.5:8080/").unwrap();
        let trusted = AddressPolicy {
            trusted_hosts: vec!["10.0.0.5".into()],
            ..policy()
        };
        let other = at("http://10.0.0.5:22/");
        assert!(
            check_url(
                &other,
                policy_for(&other, Some(&base), &trusted, &open),
                true
            )
            .is_err()
        );
        let same = at("http://10.0.0.5:8080/x");
        assert!(check_url(&same, policy_for(&same, Some(&base), &trusted, &open), true).is_ok());
    }

    #[test]
    fn hosts() {
        let p = vec!["api.example.com".to_string(), "*.example.org".to_string()];
        assert!(host_allowed(&p, "API.example.com"));
        assert!(host_allowed(&p, "a.b.example.org"));
        assert!(!host_allowed(&p, "example.org"));
        assert!(!host_allowed(&p, "evilexample.org"));
    }
}

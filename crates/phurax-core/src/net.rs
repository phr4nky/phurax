//! Outgoing HTTP in corporate networks: internal certificate authorities and
//! an egress proxy, configured once.
//!
//! ```toml
//! [network]
//! ca_certs = ["/etc/ssl/corp/root-ca.pem"]   # trusted in addition to the system roots
//! proxy = "http://proxy.corp.example:3128"   # egress proxy
//! no_proxy = ["vault.corp.example", ".svc.cluster.local", "10.0.0.0/8"]
//! post_quantum = "require"                   # default "prefer"
//! ```
//!
//! Applies to every HTTP connection Phurax opens itself: the identity
//! provider (OIDC discovery, keys, session tokens), Vault and the
//! OpenTelemetry collector. REST clients trust `ca_certs` too, and use the
//! proxy when they ask for it (`[rest_clients.<name>] proxy = true`).
//!
//! - A proxy with credentials (`http://user:password@proxy:3128`) belongs
//!   in the environment (`PHURAX_NETWORK__PROXY`) or a secret, not in
//!   phurax.toml. It is never logged with its credentials.
//! - Databases and brokers bring their own TLS settings (`sslrootcert` in
//!   the database URL, `[messaging.nats] root_ca`, `[messaging.kafka]`).
//!
//! **Post-quantum key exchange.** TLS connections offer the hybrid
//! X25519MLKEM768 (X25519 with ML-KEM-768, FIPS 203) first, so traffic
//! recorded today cannot be decrypted later with a quantum computer.
//! `post_quantum = "require"` allows only hybrid post-quantum groups on the
//! connections that take the process's TLS policy: HTTP (identity provider,
//! Vault, LLM providers, REST clients, OpenTelemetry), Cassandra, Redis and
//! Kafka. A server without them is refused. PostgreSQL, MySQL, MongoDB and
//! NATS offer the hybrid first but their drivers fall back to X25519.

use std::path::PathBuf;
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};

use serde::Deserialize;

use crate::{Config, Error, Result};

/// The `[network]` section. `Debug` shows the proxy without its
/// credentials.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// PEM files with certificate authorities to trust in addition to the
    /// system roots.
    pub ca_certs: Vec<PathBuf>,
    /// Egress proxy: `http://host:port` or `https://host:port`.
    pub proxy: Option<String>,
    /// Hosts reached without the proxy: names, `.suffix` domains, IP
    /// addresses and CIDR ranges.
    pub no_proxy: Vec<String>,
    /// Post-quantum key exchange in TLS: `prefer` (default) or `require`.
    pub post_quantum: PostQuantum,
}

impl std::fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("ca_certs", &self.ca_certs)
            .field("proxy", &self.proxy_for_logs())
            .field("no_proxy", &self.no_proxy)
            .field("post_quantum", &self.post_quantum)
            .finish()
    }
}

/// `[network] post_quantum`.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PostQuantum {
    /// Offer X25519MLKEM768 first; servers without it use X25519 or
    /// ECDHE.
    #[default]
    Prefer,
    /// Only hybrid post-quantum groups: X25519MLKEM768 and
    /// SECP256R1MLKEM768 (TLS 1.3).
    Require,
}

impl PostQuantum {
    /// The key exchange groups, most preferred first.
    pub fn kx_groups(self) -> Vec<&'static dyn SupportedKxGroup> {
        use aws_lc_rs::kx_group::*;
        match self {
            Self::Prefer => aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),
            Self::Require => vec![X25519MLKEM768, SECP256R1MLKEM768],
        }
    }

    /// The groups as names, for logs and the crypto inventory.
    pub fn group_names(self) -> Vec<String> {
        self.kx_groups()
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect()
    }
}

/// The TLS crypto provider of the process: the one [`NetworkConfig::install_tls`]
/// installed, else aws-lc-rs with post-quantum key exchange preferred.
/// For TLS clients Phurax builds itself.
pub fn tls_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()))
}

/// `true` when the process's TLS policy allows only hybrid post-quantum
/// key exchange (`[network] post_quantum = "require"`).
pub fn post_quantum_required() -> bool {
    CryptoProvider::get_default().is_some_and(|p| {
        !p.kx_groups.is_empty()
            && p.kx_groups
                .iter()
                .all(|g| format!("{:?}", g.name()).contains("MLKEM"))
    })
}

const CERT_MARKER: &str = "-----BEGIN CERTIFICATE-----";

impl NetworkConfig {
    /// Reads and checks `[network]`: a mistake stops the start with the key
    /// to fix, not the first connection in production.
    pub fn load(config: &Config) -> Result<Self> {
        let net: Self = config.get_section("network")?;
        net.ca_bundles()?;
        if let Some(proxy) = &net.proxy {
            let rest = proxy
                .strip_prefix("http://")
                .or_else(|| proxy.strip_prefix("https://"))
                .ok_or_else(|| {
                    Error::config("network.proxy must be `http://host:port` or `https://host:port`")
                })?;
            let host = rest.rsplit('@').next().unwrap_or(rest);
            if host.is_empty() || host.starts_with(['/', ':']) || host.contains(char::is_whitespace)
            {
                return Err(Error::config(
                    "network.proxy names no host: use `http://host:port`",
                ));
            }
        } else if !net.no_proxy.is_empty() {
            return Err(Error::config(
                "network.no_proxy is set without network.proxy: add the proxy or remove the list",
            ));
        }
        if let Some(bad) = net
            .no_proxy
            .iter()
            .find(|h| h.is_empty() || h.contains([',', ' ']))
        {
            return Err(Error::config(format!(
                "network.no_proxy: `{bad}` is not one host, `.domain`, address or CIDR range; \
                 write a list: [\"a\", \"b\"]"
            )));
        }
        Ok(net)
    }

    /// Makes `post_quantum` the TLS policy of the process (rustls' default
    /// crypto provider, which reqwest and Phurax's own TLS clients use).
    /// The application calls it at startup. A process holds one policy: a
    /// second application in it with another one is refused.
    pub fn install_tls(&self) -> Result<()> {
        let provider = CryptoProvider {
            kx_groups: self.post_quantum.kx_groups(),
            ..aws_lc_rs::default_provider()
        };
        if provider.clone().install_default().is_ok() {
            return Ok(());
        }
        let installed = CryptoProvider::get_default().map(|p| {
            p.kx_groups
                .iter()
                .map(|g| format!("{:?}", g.name()))
                .collect::<Vec<_>>()
        });
        if installed.as_ref() == Some(&self.post_quantum.group_names()) {
            return Ok(());
        }
        Err(Error::config(format!(
            "network.post_quantum = \"{}\": this process already uses another TLS policy \
             (key exchange {:?}), set by another application in it or by \
             rustls::crypto::CryptoProvider::install_default. Use one policy per process",
            match self.post_quantum {
                PostQuantum::Prefer => "prefer",
                PostQuantum::Require => "require",
            },
            installed.unwrap_or_default()
        )))
    }

    /// `true` if nothing is configured.
    pub fn is_default(&self) -> bool {
        self.ca_certs.is_empty() && self.proxy.is_none() && self.post_quantum == PostQuantum::Prefer
    }

    /// The content of every `ca_certs` file.
    pub fn ca_bundles(&self) -> Result<Vec<Vec<u8>>> {
        self.ca_certs
            .iter()
            .map(|path| {
                let pem = std::fs::read(path).map_err(|e| {
                    Error::config(format!(
                        "network.ca_certs: cannot read {}: {e}",
                        path.display()
                    ))
                })?;
                if !String::from_utf8_lossy(&pem).contains(CERT_MARKER) {
                    return Err(Error::config(format!(
                        "network.ca_certs: {} holds no PEM certificate (`{CERT_MARKER}`)",
                        path.display()
                    )));
                }
                Ok(pem)
            })
            .collect()
    }

    /// The proxy without credentials, for logs.
    pub fn proxy_for_logs(&self) -> Option<String> {
        let proxy = self.proxy.as_deref()?;
        let (scheme, rest) = proxy.split_once("://")?;
        let host = rest.rsplit('@').next().unwrap_or(rest);
        Some(format!("{scheme}://{host}"))
    }

    /// Trusts `ca_certs` in an HTTP client.
    #[cfg(feature = "http-client")]
    pub fn trust(&self, mut builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        for (pem, path) in self.ca_bundles()?.iter().zip(&self.ca_certs) {
            let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|e| {
                Error::config(format!(
                    "network.ca_certs: {} is not usable: {e}",
                    path.display()
                ))
            })?;
            builder = builder.tls_certs_merge(certs);
        }
        Ok(builder)
    }

    /// Sends the requests of an HTTP client through the proxy, if one is
    /// configured.
    #[cfg(feature = "http-client")]
    pub fn route(&self, builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        let Some(url) = &self.proxy else {
            return Ok(builder);
        };
        // reqwest's error could quote the URL with its credentials.
        let proxy = reqwest::Proxy::all(url)
            .map_err(|_| Error::config("network.proxy is not a usable proxy URL"))?
            .no_proxy(reqwest::NoProxy::from_string(&self.no_proxy.join(",")));
        Ok(builder.proxy(proxy))
    }

    /// [`trust`](Self::trust) and [`route`](Self::route): for the
    /// connections Phurax opens itself.
    #[cfg(feature = "http-client")]
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        self.route(self.trust(builder)?)
    }
}

/// One address or a network in CIDR notation (`10.0.0.1`, `10.0.0.0/8`,
/// `fd00::/8`), as `http.rate_limit.trusted_proxies` lists them. IPv4 in
/// IPv6 (`::ffff:10.0.0.0/104`) is the IPv4 network; bits past the prefix
/// are ignored (`10.0.0.1/8` is `10.0.0.0/8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpNet {
    addr: std::net::IpAddr,
    prefix: u8,
}

impl IpNet {
    /// The network of `addr` with `prefix` bits; `None` when the prefix is
    /// longer than the address.
    pub fn new(addr: std::net::IpAddr, prefix: u8) -> Option<Self> {
        use std::net::IpAddr;
        let (addr, prefix) = match addr {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() && prefix >= 96 => {
                (addr.to_canonical(), prefix - 96)
            }
            other => (other, prefix),
        };
        let net = match addr {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(v6) & mask).into())
            }
            _ => return None,
        };
        Some(Self { addr: net, prefix })
    }

    /// The network's first address.
    pub fn addr(&self) -> std::net::IpAddr {
        self.addr
    }

    /// The prefix length (32 or 128: a single address).
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `ip` (IPv4 in IPv6 counted as IPv4) is in the network.
    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        Self::new(ip.to_canonical(), self.prefix).is_some_and(|n| n.addr == self.addr)
    }
}

impl From<std::net::IpAddr> for IpNet {
    fn from(ip: std::net::IpAddr) -> Self {
        let ip = ip.to_canonical();
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        Self { addr: ip, prefix }
    }
}

impl std::str::FromStr for IpNet {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let bad = || format!("`{s}` is not an address or CIDR range (e.g. 10.0.0.1 or 10.0.0.0/8)");
        let s = s.trim();
        match s.split_once('/') {
            None => s
                .parse::<std::net::IpAddr>()
                .map(Self::from)
                .map_err(|_| bad()),
            Some((addr, prefix)) => {
                let addr = addr.parse::<std::net::IpAddr>().map_err(|_| bad())?;
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad());
                }
                let prefix: u8 = prefix.parse().map_err(|_| bad())?;
                Self::new(addr, prefix).ok_or_else(bad)
            }
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == host {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl serde::Serialize for IpNet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// `http.rate_limit.trusted_proxies`: the proxies whose `X-Forwarded-For`
/// (and `traceparent`) is believed and whose connections are not limited
/// per client. Addresses and CIDR ranges; a range of everything (`/0`) is
/// refused, as it would let any client name its own address.
pub fn trusted_proxies(config: &Config) -> Result<Vec<IpNet>> {
    let list: Vec<IpNet> = config
        .get_or("http.rate_limit.trusted_proxies", Vec::new())
        .map_err(|e| Error::config(format!("http.rate_limit.trusted_proxies: {e}")))?;
    if let Some(all) = list.iter().find(|n| n.prefix() == 0) {
        return Err(Error::config(format!(
            "http.rate_limit.trusted_proxies: `{all}` trusts every address, so any client could \
             name its own address in X-Forwarded-For: list the proxies' addresses or networks"
        )));
    }
    Ok(list)
}

/// Whether `ip` is one of `list` (see [`trusted_proxies`]).
pub fn is_trusted_proxy(list: &[IpNet], ip: std::net::IpAddr) -> bool {
    list.iter().any(|n| n.contains(ip))
}

/// Headers a reverse proxy or tunnel adds when it forwards a request: a
/// request that carries one was forwarded, so its peer address says nothing
/// about the client.
pub const FORWARDING_HEADERS: [&str; 9] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
    "via",
    "cf-connecting-ip",
    "true-client-ip",
    "x-client-ip",
];

/// The peer address of a request that came without a proxy in between, as
/// far as the server can tell: a known peer (`ConnectInfo`) that is not one
/// of `trusted` (`http.rate_limit.trusted_proxies`: a proxy there forwards
/// other clients' requests, with or without headers), none of
/// [`FORWARDING_HEADERS`], and not HTTP/1.0 (what nginx's `proxy_pass`
/// sends by default, which adds none of those headers; browsers, scrapers
/// and current tools send HTTP/1.1 or newer). `None` otherwise. Whether the
/// address itself is acceptable (loopback, private) is the caller's check.
///
/// A heuristic: a source-NAT hop that adds no header (a cloud load
/// balancer, a Kubernetes node port) makes an outside client look like a
/// direct private peer. Grant access on it only after an explicit opt-in.
pub fn direct_peer<B>(
    req: &phurax_http::http::Request<B>,
    trusted: &[IpNet],
) -> Option<std::net::IpAddr> {
    let ip = req
        .extensions()
        .get::<phurax_http::extract::ConnectInfo<std::net::SocketAddr>>()?
        .0
        .ip()
        .to_canonical();
    let forwarded = FORWARDING_HEADERS
        .iter()
        .any(|h| req.headers().contains_key(*h));
    let old_http = req.version() < phurax_http::http::Version::HTTP_11;
    (!is_trusted_proxy(trusted, ip) && !forwarded && !old_http).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;

    #[test]
    fn trusted_proxies_take_addresses_and_ranges() {
        let net = |s: &str| s.parse::<IpNet>();
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let n = net("10.0.0.0/8").unwrap();
        assert!(n.contains(ip("10.1.2.3")) && n.contains(ip("::ffff:10.1.2.3")));
        assert!(!n.contains(ip("11.0.0.1")) && !n.contains(ip("::1")));
        let one = net("10.0.0.1").unwrap();
        assert!(one.contains(ip("10.0.0.1")) && !one.contains(ip("10.0.0.2")));
        assert_eq!(one.to_string(), "10.0.0.1");
        assert_eq!(net("::ffff:10.0.0.1").unwrap(), one);
        assert_eq!(net("::ffff:10.0.0.0/104").unwrap(), n);
        assert_eq!(net("10.9.9.9/8").unwrap(), n, "host bits are ignored");
        let v6 = net("fd00:1::/32").unwrap();
        assert!(v6.contains(ip("fd00:1:ffff::1")) && !v6.contains(ip("fd00:2::1")));
        assert_eq!(v6.to_string(), "fd00:1::/32");
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "proxy",
            "10.0.0/8",
        ] {
            assert!(net(bad).is_err(), "{bad}");
        }

        let load =
            |toml: &str| trusted_proxies(&Config::from_toml_str(toml, Profile::Prod).unwrap());
        assert!(load("").unwrap().is_empty());
        let list = load("[http.rate_limit]\ntrusted_proxies = [\"10.0.0.1\", \"10.244.0.0/16\"]\n")
            .unwrap();
        assert!(is_trusted_proxy(&list, ip("10.244.3.4")));
        assert!(is_trusted_proxy(&list, ip("10.0.0.1")));
        assert!(!is_trusted_proxy(&list, ip("10.0.0.2")));
        let e = load("[http.rate_limit]\ntrusted_proxies = [\"0.0.0.0/0\"]\n").unwrap_err();
        assert!(e.to_string().contains("every address"), "{e}");
        let e = load("[http.rate_limit]\ntrusted_proxies = [\"nope\"]\n").unwrap_err();
        assert!(e.to_string().contains("trusted_proxies"), "{e}");
    }

    fn load(toml: &str) -> Result<NetworkConfig> {
        NetworkConfig::load(&Config::from_toml_str(toml, Profile::Test).unwrap())
    }

    #[test]
    fn post_quantum_policies() {
        assert_eq!(load("").unwrap().post_quantum, PostQuantum::Prefer);
        let net = load("[network]\npost_quantum = \"require\"").unwrap();
        assert_eq!(net.post_quantum, PostQuantum::Require);
        assert_eq!(
            net.post_quantum.group_names(),
            ["X25519MLKEM768", "secp256r1MLKEM768"]
        );
        assert_eq!(PostQuantum::Prefer.group_names()[0], "X25519MLKEM768");
        let err = load("[network]\npost_quantum = \"maybe\"").unwrap_err();
        assert!(err.to_string().contains("post_quantum"), "{err}");
    }

    #[test]
    fn nothing_configured_is_fine() {
        let net = load("").unwrap();
        assert!(net.is_default() && net.proxy_for_logs().is_none());
    }

    #[test]
    fn mistakes_stop_the_start_and_name_the_key() {
        for (toml, needle) in [
            ("[network]\nproxy = \"proxy:3128\"", "network.proxy must be"),
            (
                "[network]\nproxy = \"socks5://proxy:1080\"",
                "network.proxy must be",
            ),
            ("[network]\nproxy = \"http://\"", "names no host"),
            ("[network]\nno_proxy = [\"a\"]", "without network.proxy"),
            (
                "[network]\nproxy = \"http://p:1\"\nno_proxy = [\"a, b\"]",
                "is not one host",
            ),
            (
                "[network]\nca_certs = [\"/nonexistent/ca.pem\"]",
                "cannot read /nonexistent/ca.pem",
            ),
            ("[network]\nproxies = \"x\"", "proxies"),
        ] {
            let err = load(toml).unwrap_err().to_string();
            assert!(err.contains(needle), "{toml}: {err}");
        }
    }

    #[test]
    fn a_file_without_a_certificate_is_refused() {
        let path = std::env::temp_dir().join(format!("phurax-net-{}.pem", std::process::id()));
        std::fs::write(&path, "-----BEGIN PRIVATE KEY-----\nabc\n").unwrap();
        let err = load(&format!("[network]\nca_certs = [{path:?}]"))
            .unwrap_err()
            .to_string();
        std::fs::remove_file(&path).unwrap();
        assert!(err.contains("holds no PEM certificate"), "{err}");
    }

    #[test]
    fn credentials_never_reach_the_log() {
        let net = load("[network]\nproxy = \"http://svc:s3cr3t@proxy.corp:3128\"").unwrap();
        assert_eq!(
            net.proxy_for_logs().as_deref(),
            Some("http://proxy.corp:3128")
        );
        assert!(!format!("{:?}", net.proxy_for_logs()).contains("s3cr3t"));
        // Also when the whole section is printed with `{:?}`.
        let debug = format!("{net:?}");
        assert!(
            !debug.contains("s3cr3t") && !debug.contains("svc:"),
            "{debug}"
        );
        assert!(debug.contains("proxy.corp:3128"), "{debug}");
    }
}

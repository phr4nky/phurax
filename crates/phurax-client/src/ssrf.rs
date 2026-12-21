//! Which addresses a request may reach.
//!
//! The check runs on the addresses the connection actually uses (in the DNS
//! resolver), so a name that resolves to an internal address – also after
//! a rebinding – is refused, not just a URL that spells one out.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why an address is not reachable by default, or `None` for a public one.
pub fn forbidden_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => v4_reason(v4),
        IpAddr::V6(v6) => v6_reason(v6),
    }
}

fn v4_reason(ip: Ipv4Addr) -> Option<&'static str> {
    if ip == Ipv4Addr::new(168, 63, 129, 16) {
        return Some("Azure WireServer, host fabric metadata (168.63.129.16)");
    }
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        (0, _, _) => "unspecified (0.0.0.0/8)",
        (10, _, _) => "private (10.0.0.0/8)",
        (100, 64..=127, _) => "carrier-grade NAT (100.64.0.0/10)",
        (127, _, _) => "loopback (127.0.0.0/8)",
        (169, 254, _) => "link-local, cloud metadata (169.254.0.0/16)",
        (172, 16..=31, _) => "private (172.16.0.0/12)",
        (192, 0, 0) => "IETF protocol assignments (192.0.0.0/24)",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "documentation",
        (192, 88, 99) => "6to4 relay (192.88.99.0/24)",
        (192, 168, _) => "private (192.168.0.0/16)",
        (198, 18..=19, _) => "benchmarking (198.18.0.0/15)",
        (224..=239, _, _) => "multicast",
        (240..=255, _, _) => "reserved or broadcast",
        _ => return None,
    })
}

fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    match s {
        // ::ffff:a.b.c.d (mapped), ::ffff:0:a.b.c.d (translated, SIIT)
        // and ::a.b.c.d (compatible, deprecated)
        [0, 0, 0, 0, 0, 0xffff, _, _]
        | [0, 0, 0, 0, 0xffff, 0, _, _]
        | [0, 0, 0, 0, 0, 0, _, _] => Some(tail),
        // NAT64 64:ff9b::/96
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => Some(tail),
        // 6to4 2002:AABB:CCDD::/48
        [0x2002, hi, lo, ..] => Some(Ipv4Addr::new(
            (hi >> 8) as u8,
            hi as u8,
            (lo >> 8) as u8,
            lo as u8,
        )),
        _ => None,
    }
}

fn v6_reason(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_unspecified() {
        return Some("unspecified (::)");
    }
    if ip.is_loopback() {
        return Some("loopback (::1)");
    }
    if let Some(v4) = embedded_v4(ip) {
        return v4_reason(v4).map(|_| "IPv4 address embedded in IPv6 that is not public");
    }
    let s0 = ip.segments()[0];
    Some(match s0 {
        // Local-use NAT64 (RFC 8215): translated to IPv4 by a gateway of
        // the network itself, to any address including internal ones.
        0x0064 if ip.segments()[1..3] == [0xff9b, 0x0001] => "local-use NAT64 (64:ff9b:1::/48)",
        _ if s0 & 0xfe00 == 0xfc00 => "unique local (fc00::/7)",
        _ if s0 & 0xffc0 == 0xfe80 => "link-local (fe80::/10)",
        _ if s0 & 0xffc0 == 0xfec0 => "site-local (fec0::/10)",
        _ if s0 & 0xff00 == 0xff00 => "multicast (ff00::/8)",
        0x2001 if ip.segments()[1] == 0x0db8 => "documentation (2001:db8::/32)",
        0x2001 if ip.segments()[1] == 0 => "Teredo (2001::/32)",
        0x0100 if ip.segments()[1..4] == [0, 0, 0] => "discard (100::/64)",
        _ => return None,
    })
}

/// An address range from configuration, e.g. `10.20.0.0/16` or `fd00::/8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    /// Parses `addr/prefix` (or a single address).
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (
                a.trim().parse::<IpAddr>().ok()?,
                Some(p.trim().parse::<u8>().ok()?),
            ),
            None => (s.trim().parse::<IpAddr>().ok()?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        (prefix <= max).then_some(Self { addr, prefix })
    }

    /// `true` if `ip` lies in the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// What a client may reach.
#[derive(Clone, Debug, Default)]
pub struct AddressPolicy {
    /// Reach any address (turns the protection off).
    pub allow_private_networks: bool,
    /// Internal ranges that are reachable nonetheless.
    pub allowed_networks: Vec<Network>,
    /// Host names exempt from the address check (the configured base URL).
    /// By name only: the base URL's origin is enforced by the client, which
    /// uses this policy for that origin alone.
    pub trusted_hosts: Vec<String>,
    /// The egress proxy (host, port) of a client that goes through it. Its
    /// name is exempt in the resolver, which must reach it, but a request
    /// target on that host is allowed only on the proxy's own port (see
    /// [`AddressPolicy::proxy_refusal`]): no other service of an internal
    /// proxy host is reached past the check.
    pub proxy: Option<(String, u16)>,
}

impl AddressPolicy {
    /// `Err(reason)` if `ip` must not be reached.
    pub fn check(&self, ip: IpAddr) -> Result<(), &'static str> {
        if self.allow_private_networks || self.allowed_networks.iter().any(|n| n.contains(ip)) {
            return Ok(());
        }
        match forbidden_reason(ip) {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    /// `true` for a host name that was configured by the operator.
    pub fn is_trusted(&self, host: &str) -> bool {
        self.trusted_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Whether the resolver skips the address check for `host`: a trusted
    /// host, or the egress proxy's. The resolver sees no port, so request
    /// targets on the proxy's host are limited by [`proxy_refusal`]
    /// before they are sent.
    ///
    /// [`proxy_refusal`]: AddressPolicy::proxy_refusal
    pub fn resolver_trusts(&self, host: &str) -> bool {
        self.is_trusted(host) || self.is_proxy_host(host)
    }

    /// `Some(reason)` for a request target on the egress proxy's host but
    /// not on its port: the resolver exempts the proxy's name for every
    /// port, so such a target (sent directly when `[network] no_proxy`
    /// covers the host) would skip the address check.
    pub fn proxy_refusal(&self, host: &str, port: Option<u16>) -> Option<String> {
        let (_, proxy_port) = self.proxy.as_ref()?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        (self.is_proxy_host(host) && port != Some(*proxy_port) && !self.is_trusted(host)).then(
            || {
                format!(
                    "`{host}` is the egress proxy's host, reachable on the proxy port                      {proxy_port} only (name the other service by a host name of its own)"
                )
            },
        )
    }

    fn is_proxy_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        self.proxy
            .as_ref()
            .is_some_and(|(h, _)| h.trim_end_matches('.').eq_ignore_ascii_case(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(s: &str) -> bool {
        forbidden_reason(s.parse().unwrap()).is_some()
    }

    #[test]
    fn internal_addresses_are_blocked() {
        for ip in [
            "127.0.0.1",
            "127.255.0.9",
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1:a9fe:a9:fe00::",
            "64:ff9b:1:ffff::8.8.8.8",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:127.0.0.1",
            "2002:7f00:1::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            // K40: well-known cloud metadata and fabric addresses.
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "100.100.100.200",
            "192.0.0.192",
            "fd00:ec2::254",
        ] {
            assert!(blocked(ip), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "::ffff:0:8.8.8.8",
            "2002:0808:0808::",
            "64:ff9b:2::1",
            "168.63.129.15",
            "168.63.129.17",
        ] {
            assert!(!blocked(ip), "{ip}");
        }
    }

    #[test]
    fn networks() {
        let n = Network::parse("10.20.0.0/16").unwrap();
        assert!(n.contains("10.20.3.4".parse().unwrap()));
        assert!(n.contains("::ffff:10.20.3.4".parse().unwrap()));
        assert!(!n.contains("10.21.0.1".parse().unwrap()));
        assert!(
            Network::parse("fd00::/8")
                .unwrap()
                .contains("fd12::1".parse().unwrap())
        );
        assert!(
            Network::parse("0.0.0.0/0")
                .unwrap()
                .contains("1.2.3.4".parse().unwrap())
        );
        assert_eq!(Network::parse("10.0.0.0/33"), None);
        assert_eq!(Network::parse("nope"), None);
        let p = AddressPolicy {
            allowed_networks: vec![n],
            ..Default::default()
        };
        assert!(p.check("10.20.0.5".parse().unwrap()).is_ok());
        assert!(p.check("10.30.0.5".parse().unwrap()).is_err());
    }
}

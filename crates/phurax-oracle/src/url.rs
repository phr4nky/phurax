//! `db.url` → user, password and an Easy Connect string.

use std::fmt;

use phurax_core::{Error, Result};

const EXPECTED: &str = "db.url must look like oracle://user:password@host:1521/service_name \
     (or oracles://… for TLS; the password may also come from db.password)";

/// What the pool needs to connect.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ConnectParams {
    pub user: String,
    pub password: String,
    /// Easy Connect: `//host:port/service` or `tcps://host:port/service`.
    pub connect_string: String,
}

impl fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectParams")
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("connect_string", &self.connect_string)
            .finish()
    }
}

fn bad(detail: &str) -> Error {
    Error::config(format!("{EXPECTED}: {detail}"))
}

/// Why `params` connect without verified TLS, if so: `oracle://` (no TLS:
/// SQL and rows cross the network unencrypted unless the server enforces
/// native network encryption), or `oracles://` with `ssl_server_dn_match`
/// set to anything but true (the certificate may name any host).
fn plaintext(params: &ConnectParams) -> Option<&'static str> {
    let Some(rest) = params.connect_string.strip_prefix("tcps://") else {
        return Some("db.url uses oracle:// (no TLS); use oracles:// (TCPS)");
    };
    let query = rest.split_once('?').map_or("", |(_, q)| q);
    let unchecked = query.split('&').any(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        k.eq_ignore_ascii_case("ssl_server_dn_match")
            && !["true", "yes", "on"]
                .iter()
                .any(|t| v.eq_ignore_ascii_case(t))
    });
    unchecked.then_some(
        "ssl_server_dn_match=false checks no host name (use ssl_server_cert_dn=… for a server \
         whose certificate names another host)",
    )
}

/// The prod check of `params` (see [`plaintext`]): an error unless
/// `db.allow_plaintext` (the network already encrypts, or the server
/// enforces native network encryption), as for PostgreSQL and MySQL.
pub(crate) fn check_transport(
    params: &ConnectParams,
    prod: bool,
    allow_plaintext: bool,
) -> Result<()> {
    match plaintext(params) {
        Some(why) if prod && !allow_plaintext => Err(Error::config(format!(
            "Oracle connection without verified TLS in prod: {why}, or db.allow_plaintext = \
             true if the network already encrypts (service mesh, native network encryption)"
        ))),
        _ => Ok(()),
    }
}

/// Parses `oracle://user:password@host[:port]/service[?params]`. `password`
/// (from `db.password`) replaces the URL's password. Query parameters are
/// passed on to Easy Connect Plus (`?connect_timeout=10&wallet_location=…`).
pub(crate) fn parse(url: &str, password: Option<&str>) -> Result<ConnectParams> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| bad("the scheme oracle:// is missing"))?;
    let protocol = match scheme.to_ascii_lowercase().as_str() {
        "oracle" => "//",
        "oracles" => "tcps://",
        _ => return Err(bad("the scheme must be oracle:// or oracles://")),
    };
    let (userinfo, address) = rest
        .rsplit_once('@')
        .ok_or_else(|| bad("the user is missing (user@host)"))?;
    let (user, url_password) = match userinfo.split_once(':') {
        Some((u, p)) => (u, Some(p)),
        None => (userinfo, None),
    };
    let user = decode(user)?;
    if user.is_empty() {
        return Err(bad("the user is empty"));
    }
    let password = match (password, url_password) {
        (Some(p), _) => p.to_string(),
        (None, Some(p)) => decode(p)?,
        (None, None) => {
            return Err(Error::config(
                "the database password is missing: put it in db.url (oracle://user:password@…) \
                 or set db.password (PHURAX_DB__PASSWORD)",
            ));
        }
    };
    let (address, query) = match address.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (address, None),
    };
    let (hostport, service) = address
        .split_once('/')
        .ok_or_else(|| bad("the service name is missing (host:port/service_name)"))?;
    if service.is_empty()
        || !service
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-$#".contains(c))
    {
        return Err(bad(
            "the service name is empty or has characters other than letters, digits, `._-$#`",
        ));
    }
    let (host, port) = split_host_port(hostport)?;
    if let Some(q) = query
        && !q
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_=&.-/:~,".contains(c))
    {
        return Err(bad(
            "query parameters may only contain letters, digits and `_=&.-/:~,`",
        ));
    }
    let mut params: Vec<&str> = query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|p| !p.is_empty())
        .collect();
    // Over TLS, the server certificate's name must match the host: Instant
    // Client 19c/21c check only the chain by default.
    if protocol == "tcps://"
        && !params.iter().any(|p| {
            p.split_once('=')
                .map_or(*p, |(k, _)| k)
                .eq_ignore_ascii_case("ssl_server_dn_match")
        })
    {
        params.push("ssl_server_dn_match=true");
    }
    let mut connect_string = format!("{protocol}{host}:{port}/{service}");
    if !params.is_empty() {
        connect_string.push('?');
        connect_string.push_str(&params.join("&"));
    }
    Ok(ConnectParams {
        user,
        password,
        connect_string,
    })
}

fn split_host_port(s: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(v6) = s.strip_prefix('[') {
        let (h, rest) = v6
            .split_once(']')
            .ok_or_else(|| bad("an IPv6 address must be closed with `]`"))?;
        let port = match rest.strip_prefix(':') {
            Some(p) => Some(p),
            None if rest.is_empty() => None,
            None => return Err(bad("unexpected text after the IPv6 address")),
        };
        (format!("[{h}]"), port)
    } else {
        match s.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (s.to_string(), None),
        }
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty()
        || !bare
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c))
    {
        return Err(bad("the host is empty or invalid"));
    }
    let port = match port {
        None => 1521,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| bad("the port must be a number from 1 to 65535"))?,
    };
    Ok((host, port))
}

/// Percent-decoding of the user and password (`%40` for `@`).
fn decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| bad("invalid percent-encoding in the user or password"))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad("the user or password is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// K54: in prod, `oracle://` (no TLS) and `ssl_server_dn_match=false`
    /// stop the start unless `db.allow_plaintext`, as for PostgreSQL and
    /// MySQL.
    #[test]
    fn prod_refuses_plaintext_and_unchecked_tls() {
        for url in [
            "oracle://app:secret@db.example/ORCLPDB1",
            "ORACLE://app:secret@db.example/ORCLPDB1",
            "oracles://app:secret@db.example/ORCLPDB1?ssl_server_dn_match=false",
            "oracles://app:secret@db.example/ORCLPDB1?SSL_SERVER_DN_MATCH=no",
            "oracles://app:secret@db.example/ORCLPDB1?ssl_server_dn_match=off",
            "oracles://app:secret@db.example/ORCLPDB1?ssl_server_dn_match=",
            "oracles://app:secret@db.example/svc?ssl_server_dn_match=true&ssl_server_dn_match=false",
        ] {
            let p = parse(url, None).unwrap();
            let e = check_transport(&p, true, false).expect_err(url).to_string();
            assert!(e.contains("db.allow_plaintext"), "{e}");
            assert!(!e.contains("secret"), "{e}");
            assert!(check_transport(&p, true, true).is_ok(), "{url}");
            assert!(check_transport(&p, false, false).is_ok(), "{url}");
        }
        for url in [
            "oracles://app:secret@db.example/ORCLPDB1",
            "oracles://app:secret@db.example/ORCLPDB1?ssl_server_dn_match=TRUE",
            "oracles://app:secret@db.example/ORCLPDB1?ssl_server_dn_match=yes",
            "oracles://app:secret@db.example/svc?ssl_server_cert_dn=CN=db,O=corp",
        ] {
            let p = parse(url, None).unwrap();
            assert!(check_transport(&p, true, false).is_ok(), "{url}");
        }
    }

    #[test]
    fn parses_easy_connect() {
        let p = parse("oracle://app:s3cret@db.example:1522/ORCLPDB1", None).unwrap();
        assert_eq!(p.user, "app");
        assert_eq!(p.password, "s3cret");
        assert_eq!(p.connect_string, "//db.example:1522/ORCLPDB1");
    }

    #[test]
    fn default_port_tls_ipv6_and_params() {
        let p = parse("oracle://app:x@localhost/FREEPDB1", None).unwrap();
        assert_eq!(p.connect_string, "//localhost:1521/FREEPDB1");
        let p = parse(
            "oracles://app:x@[::1]:2484/svc?wallet_location=/etc/w&connect_timeout=10",
            None,
        )
        .unwrap();
        assert_eq!(
            p.connect_string,
            "tcps://[::1]:2484/svc?wallet_location=/etc/w&connect_timeout=10&ssl_server_dn_match=true"
        );
    }

    /// `oracles://` checks the server certificate's name against
    /// the host (Instant Client 19c/21c do not by default), unless the URL
    /// says otherwise.
    #[test]
    fn tls_matches_the_server_name() {
        let p = parse("oracles://app:x@db.example/svc", None).unwrap();
        assert_eq!(
            p.connect_string,
            "tcps://db.example:1521/svc?ssl_server_dn_match=true"
        );
        let p = parse("oracles://app:x@db.example/svc?connect_timeout=10", None).unwrap();
        assert_eq!(
            p.connect_string,
            "tcps://db.example:1521/svc?connect_timeout=10&ssl_server_dn_match=true"
        );
        // Set explicitly: kept as it is.
        for q in [
            "ssl_server_dn_match=false",
            "SSL_SERVER_DN_MATCH=on",
            "ssl_server_dn_match=true",
        ] {
            let p = parse(&format!("oracles://app:x@db.example/svc?{q}"), None).unwrap();
            assert_eq!(p.connect_string, format!("tcps://db.example:1521/svc?{q}"));
        }
        // Not for oracle:// (no TLS).
        let p = parse("oracle://app:x@db.example/svc", None).unwrap();
        assert_eq!(p.connect_string, "//db.example:1521/svc");
    }

    #[test]
    fn password_override_and_decoding() {
        let p = parse("oracle://app%40corp:p%3Aw%40d@h/s", None).unwrap();
        assert_eq!(
            (p.user.as_str(), p.password.as_str()),
            ("app@corp", "p:w@d")
        );
        let p = parse("oracle://app@h/s", Some("from-secret")).unwrap();
        assert_eq!(p.password, "from-secret");
        let p = parse("oracle://app:old@h/s", Some("new")).unwrap();
        assert_eq!(p.password, "new");
    }

    #[test]
    fn bad_urls_say_what_is_expected() {
        for url in [
            "postgres://a:b@h/s",
            "h:1521/s",
            "oracle://h:1521/s",
            "oracle://a:b@h:1521",
            "oracle://a:b@h:1521/",
            "oracle://a:b@h:port/s",
            "oracle://a:b@h:0/s",
            "oracle://a:b@h/s?x=1;drop",
            "oracle://a:b@h/s)(x",
            "oracle://a:b@ho st/s",
            "oracle://a:%zz@h/s",
        ] {
            let err = parse(url, None).unwrap_err().to_string();
            assert!(
                err.contains("oracle://user:password@host:1521/service_name"),
                "{url}: {err}"
            );
        }
        let err = parse("oracle://a@h/s", None).unwrap_err().to_string();
        assert!(err.contains("db.password"), "{err}");
    }

    #[test]
    fn debug_hides_the_password() {
        let p = parse("oracle://app:s3cret@h/s", None).unwrap();
        assert!(!format!("{p:?}").contains("s3cret"));
    }
}

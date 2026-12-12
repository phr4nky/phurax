//! `db.url` for SQL Server:
//! `mssql://user:password@host:port/database?encrypt=true&…`.

use std::time::Duration;

use phurax_core::{Error, Result};
use tiberius::{AuthMethod, Config, EncryptionLevel};

const FORM: &str = "db.url must look like mssql://user:password@host:1433/database \
     (or sqlserver://…; options: encrypt=true|strict|false, trust_server_certificate=true, \
     ca_cert=/path/ca.pem, hostname_in_certificate=name, application_name=name, \
     command_timeout=<seconds, 0 = none>)";

/// Parsed connection settings. The password never appears in `Debug` output
/// or in error messages.
#[derive(Clone)]
pub(crate) struct ConnectOptions {
    pub(crate) config: Config,
    /// `host:port/database`, for logs.
    pub(crate) target: String,
    /// Why the connection has no verified TLS, if so (see
    /// [`check_transport`]).
    pub(crate) plaintext: Option<&'static str>,
}

impl std::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl ConnectOptions {
    /// The same server and credentials, another database (`master` to
    /// create the Dev Service database).
    #[cfg(feature = "devservices")]
    pub(crate) fn with_database(&self, database: &str) -> Self {
        let mut c = self.clone();
        c.config.database(database);
        c
    }
}

fn bad(detail: &str) -> Error {
    Error::config(format!("{FORM}: {detail}"))
}

/// Decodes `%XX` escapes (user, password and database may contain them).
fn decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| bad("invalid %-escape"))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad("%-escapes must form UTF-8"))
}

fn flag(key: &str, value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(bad(&format!("`{key}` must be true or false"))),
    }
}

/// Parses `db.url`; `password` (from `db.password`) replaces the URL's.
pub(crate) fn parse(url: &str, password: Option<&str>) -> Result<ConnectOptions> {
    let rest = url
        .strip_prefix("mssql://")
        .or_else(|| url.strip_prefix("sqlserver://"))
        .ok_or_else(|| bad("the scheme must be mssql:// or sqlserver://"))?;
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .ok_or_else(|| bad("user and password are missing (SQL Server authentication)"))?;
    let (user, url_password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let user = decode(user)?;
    if user.is_empty() {
        return Err(bad("the user is missing"));
    }
    let password = match password {
        Some(p) => p.to_string(),
        None => decode(url_password)?,
    };

    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or_else(|| bad("unclosed [ in host"))?;
        (h, after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return Err(bad("the host is missing"));
    }
    let port: u16 = match port {
        Some(p) => p.parse().map_err(|_| bad("the port must be a number"))?,
        None => 1433,
    };
    let database = decode(path.trim_end_matches('/'))?;
    if database.contains('/') {
        return Err(bad("the path must be just the database name"));
    }

    let mut config = Config::new();
    config.host(host);
    config.port(port);
    config.authentication(AuthMethod::sql_server(&user, &password));
    config.encryption(EncryptionLevel::Required);
    config.application_name("phurax");
    let database = (!database.is_empty()).then_some(database);
    if let Some(db) = &database {
        config.database(db);
    }

    let mut trust_server_certificate = false;
    let mut unencrypted = false;
    let mut ca_cert = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = decode(value)?;
        match key {
            "encrypt" => match value.to_ascii_lowercase().as_str() {
                "true" | "yes" | "required" => {
                    unencrypted = false;
                    config.encryption(EncryptionLevel::Required);
                }
                "strict" => {
                    unencrypted = false;
                    config.encryption(EncryptionLevel::Strict);
                }
                "false" | "no" | "off" => {
                    unencrypted = true;
                    tracing::warn!(
                        "db.url has encrypt=false: only the login is encrypted, queries and data are not"
                    );
                    config.encryption(EncryptionLevel::Off);
                }
                _ => return Err(bad("`encrypt` must be true, strict or false")),
            },
            "trust_server_certificate" | "trustServerCertificate" => {
                trust_server_certificate = flag(key, &value)?;
            }
            "ca_cert" | "sslrootcert" => ca_cert = Some(value),
            "hostname_in_certificate" => config.hostname_in_certificate(value),
            "application_name" => config.application_name(value),
            "command_timeout" => {
                let secs: u64 = value
                    .parse()
                    .map_err(|_| bad("`command_timeout` must be a number of seconds"))?;
                config.command_timeout((secs > 0).then(|| Duration::from_secs(secs)));
            }
            other => return Err(bad(&format!("unknown option `{other}`"))),
        }
    }
    match (trust_server_certificate, ca_cert) {
        (true, Some(_)) => {
            return Err(bad(
                "use either trust_server_certificate=true or ca_cert, not both",
            ));
        }
        (true, None) => config.trust_cert(),
        (false, Some(path)) => config.trust_cert_ca(path),
        (false, None) => {}
    }

    let plaintext = if unencrypted {
        Some("encrypt=false (use encrypt=true)")
    } else if trust_server_certificate {
        Some("trust_server_certificate=true checks no certificate (use ca_cert= for a private CA)")
    } else {
        None
    };
    let target = format!(
        "{host}:{port}/{}",
        database.as_deref().unwrap_or("(default database)")
    );
    Ok(ConnectOptions {
        config,
        target,
        plaintext,
    })
}

/// The prod check of `options`: an error for a connection without verified
/// TLS (`encrypt=false`, `trust_server_certificate=true`) unless
/// `db.allow_plaintext` (the network already encrypts), as for PostgreSQL
/// and MySQL.
pub(crate) fn check_transport(
    options: &ConnectOptions,
    prod: bool,
    allow_plaintext: bool,
) -> Result<()> {
    match options.plaintext {
        Some(why) if prod && !allow_plaintext => Err(Error::config(format!(
            "SQL Server connection without verified TLS in prod: {why}, or \
             db.allow_plaintext = true if the network already encrypts (service mesh)"
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        let o = parse("mssql://sa:p%40ss@db.example:1444/app", None).unwrap();
        assert_eq!(o.target, "db.example:1444/app");
        assert_eq!(o.config.get_addr(), "db.example:1444");
        let o = parse(
            "sqlserver://sa:x@localhost/app?trust_server_certificate=true",
            None,
        )
        .unwrap();
        assert_eq!(o.config.get_addr(), "localhost:1433");
        let o = parse("mssql://sa:x@[::1]:1500", Some("other")).unwrap();
        assert_eq!(o.target, "::1:1500/(default database)");
    }

    #[test]
    fn rejects_bad_urls_without_leaking_the_password() {
        for url in [
            "postgres://sa:secret@localhost/app",
            "mssql://localhost/app",
            "mssql://sa:secret@localhost:x/app",
            "mssql://sa:secret@localhost/app?encrypt=maybe",
            "mssql://sa:secret@localhost/app?sslmode=disable",
            "mssql://sa:secret@localhost/app?trust_server_certificate=true&ca_cert=/x.pem",
            "mssql://sa:secret@localhost/a/b",
        ] {
            let e = parse(url, None).unwrap_err().to_string();
            assert!(e.contains("mssql://user:password@host"), "{url}: {e}");
            assert!(!e.contains("secret"), "{url}: {e}");
        }
    }

    /// K10 / r2-K03: in prod, `encrypt=false` and
    /// `trust_server_certificate=true` are refused unless
    /// `db.allow_plaintext`, as for PostgreSQL and MySQL.
    #[test]
    fn prod_refuses_unverified_tls() {
        for url in [
            "mssql://sa:secret@db.example/app?encrypt=false",
            "mssql://sa:secret@db.example/app?encrypt=OFF",
            "mssql://sa:secret@db.example/app?encrypt=n%6F",
            "mssql://sa:secret@db.example/app?trust_server_certificate=true",
            "mssql://sa:secret@db.example/app?trustServerCertificate=1",
            "mssql://sa:secret@db.example/app?encrypt=strict&trust_server_certificate=yes",
        ] {
            let o = parse(url, None).unwrap();
            let e = check_transport(&o, true, false).expect_err(url).to_string();
            assert!(e.contains("db.allow_plaintext"), "{e}");
            assert!(!e.contains("secret"), "{e}");
            assert!(check_transport(&o, true, true).is_ok(), "{url}");
            assert!(check_transport(&o, false, false).is_ok(), "{url}");
        }
        for url in [
            "mssql://sa:secret@db.example/app",
            "mssql://sa:secret@db.example/app?encrypt=true",
            "mssql://sa:secret@db.example/app?encrypt=strict",
            "mssql://sa:secret@db.example/app?ca_cert=/etc/ca.pem",
            "mssql://sa:secret@db.example/app?trust_server_certificate=false",
        ] {
            let o = parse(url, None).unwrap();
            assert!(check_transport(&o, true, false).is_ok(), "{url}");
        }
    }

    #[test]
    fn debug_hides_credentials() {
        let o = parse("mssql://sa:secret@localhost/app", None).unwrap();
        assert!(!format!("{o:?}").contains("secret"));
    }
}

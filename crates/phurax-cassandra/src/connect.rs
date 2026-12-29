//! `db.url` and the other `[db]` keys, and building a driver session.

use std::sync::Arc;
use std::time::Duration;

use phurax_core::{Config, Error, Result};
use scylla::client::caching_session::CachingSession;
use scylla::client::execution_profile::ExecutionProfile;
use scylla::client::session_builder::SessionBuilder;
use scylla::statement::{Consistency, SerialConsistency};

/// The form of `db.url`, for error messages.
pub(crate) const URL_FORM: &str =
    "cassandra://user:password@host1:9042,host2:9042/keyspace (or scylla://…)";

/// Prepared statements kept per session.
const STATEMENT_CACHE: usize = 512;

/// What `db.url` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    /// `host:port` of the contact points.
    pub hosts: Vec<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub keyspace: Option<String>,
}

/// Parses `cassandra://user:pass@host1:9042,host2/keyspace`.
pub(crate) fn parse_url(url: &str) -> Result<ParsedUrl> {
    let bad = |why: &str| Error::config(format!("db.url {why}: expected {URL_FORM}"));
    let rest = url
        .strip_prefix("cassandra://")
        .or_else(|| url.strip_prefix("scylla://"))
        .ok_or_else(|| bad("must start with cassandra:// or scylla://"))?;
    if rest.contains(['?', '#']) {
        return Err(bad(
            "takes no query parameters (set db.local_datacenter, db.tls, … in [db])",
        ));
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (userinfo, hosts) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (user, password) = match userinfo {
        None => (None, None),
        Some(u) => match u.split_once(':') {
            Some((name, pass)) => (Some(decode(name)?), Some(decode(pass)?)),
            None => (Some(decode(u)?), None),
        },
    };
    if user.as_deref() == Some("") {
        return Err(bad("has an empty user name"));
    }
    let hosts = hosts
        .split(',')
        .map(|h| {
            let h = h.trim();
            if h.is_empty() || h.contains(char::is_whitespace) {
                return Err(bad("names an empty or invalid host"));
            }
            // `[::1]:9042`, `[::1]`, `host:9042`, `host`.
            let has_port = if h.starts_with('[') {
                h.contains("]:")
            } else {
                h.contains(':')
            };
            if has_port {
                let port = h.rsplit(':').next().unwrap_or("");
                if port.parse::<u16>().is_err() {
                    return Err(bad("has an invalid port"));
                }
                Ok(h.to_string())
            } else {
                Ok(format!("{h}:9042"))
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let keyspace = match path.trim_end_matches('/') {
        "" => None,
        k => Some(decode(k)?),
    };
    Ok(ParsedUrl {
        hosts,
        user,
        password,
        keyspace,
    })
}

/// Percent-decoding for user names, passwords and keyspaces in the URL.
fn decode(s: &str) -> Result<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| {
                    Error::config(format!(
                        "db.url has an invalid percent escape: expected {URL_FORM}"
                    ))
                })?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::config("db.url: a percent-encoded part is not UTF-8"))
}

/// A keyspace name Cassandra accepts: letters, digits and `_`, at most 48.
pub(crate) fn check_keyspace(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 48
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(Error::config(format!(
            "keyspace `{name}` is not valid: use 1 to 48 letters, digits or `_` \
             (in the path of db.url or in db.keyspace)"
        )));
    }
    Ok(())
}

/// The `[db]` settings other than the URL and password, which may rotate.
#[derive(Clone)]
pub(crate) struct Connector {
    keyspace: Option<String>,
    local_datacenter: Option<String>,
    serial: SerialConsistency,
    tls: Option<Arc<rustls::ClientConfig>>,
}

/// Everything needed to open a session.
#[derive(Clone)]
pub(crate) struct Settings {
    pub hosts: Vec<String>,
    pub credentials: Option<(String, String)>,
    pub keyspace: String,
    local_datacenter: Option<String>,
    serial: SerialConsistency,
    tls: Option<Arc<rustls::ClientConfig>>,
}

/// The prod check of a connection without TLS (`db.tls` is off, the
/// default): an error unless `db.allow_plaintext` (the network already
/// encrypts), as `messaging.allow_plaintext` for Kafka and NATS. Nothing
/// with TLS and in dev/test.
pub(crate) fn check_plaintext(tls: bool, prod: bool, allow_plaintext: bool) -> Result<()> {
    if prod && !tls && !allow_plaintext {
        return Err(Error::config(
            "Cassandra connection without TLS in prod (db.tls is off): CQL statements, \
             credentials and rows would travel unencrypted; add `tls = true` (and `tls_ca` for a \
             private CA) to [db], or db.allow_plaintext = true if the network already encrypts \
             (service mesh)",
        ));
    }
    Ok(())
}

impl Connector {
    /// Reads `db.keyspace`, `db.local_datacenter`, `db.serial_consistency`,
    /// `db.tls`, `db.tls_ca` (and `network.ca_certs` for TLS).
    pub fn from_config(config: &Config) -> Result<Self> {
        let keyspace: Option<String> = config.get_opt("db.keyspace")?;
        if let Some(k) = &keyspace {
            check_keyspace(k)?;
        }
        let tls: bool = config.get_or("db.tls", false)?;
        let ca: Option<String> = config.get_opt("db.tls_ca")?;
        if ca.is_some() && !tls {
            return Err(Error::config(
                "db.tls_ca is set but db.tls is not: add `tls = true` to [db]",
            ));
        }
        let tls = if tls {
            Some(tls_config(config, ca.as_deref())?)
        } else {
            None
        };
        Ok(Self {
            keyspace,
            local_datacenter: config.get_opt("db.local_datacenter")?,
            serial: serial_consistency(
                config
                    .get_opt::<String>("db.serial_consistency")?
                    .as_deref(),
            )?,
            tls,
        })
    }

    /// Settings for `url`; `password` (from `db.password`) replaces the
    /// URL's password.
    pub fn settings(&self, url: &str, password: Option<&str>) -> Result<Settings> {
        let parsed = parse_url(url)?;
        let keyspace = self.keyspace.clone().or(parsed.keyspace).ok_or_else(|| {
            Error::config(format!(
                "db.url names no keyspace: expected {URL_FORM}, or set db.keyspace"
            ))
        })?;
        check_keyspace(&keyspace)?;
        let password = password.map(String::from).or(parsed.password);
        let credentials = match (parsed.user, password) {
            (Some(u), Some(p)) => Some((u, p)),
            (Some(u), None) => {
                return Err(Error::config(format!(
                    "db.url names the user `{u}` but no password: add it to the URL or set \
                     db.password (PHURAX_DB_PASSWORD)"
                )));
            }
            (None, Some(_)) => {
                return Err(Error::config(format!(
                    "db.password is set but db.url names no user: expected {URL_FORM}"
                )));
            }
            (None, None) => None,
        };
        Ok(Settings {
            hosts: parsed.hosts,
            credentials,
            keyspace,
            local_datacenter: self.local_datacenter.clone(),
            serial: self.serial,
            tls: self.tls.clone(),
        })
    }
}

/// `db.serial_consistency`: `"serial"` (the default) or `"local_serial"`.
/// The driver's default, `LOCAL_SERIAL`, runs the Paxos round of a
/// conditional write in the local datacenter only, so two datacenters may
/// both apply `IF NOT EXISTS` for the same key (two entities, two subject
/// keys, a cluster lock held twice). `SERIAL` agrees across all of them;
/// in a single datacenter both are the same.
fn serial_consistency(value: Option<&str>) -> Result<SerialConsistency> {
    match value {
        None | Some("serial") => Ok(SerialConsistency::Serial),
        Some("local_serial") => Ok(SerialConsistency::LocalSerial),
        Some(other) => Err(Error::config(format!(
            "db.serial_consistency: `{other}` is unknown (use \"serial\", the default, or \
             \"local_serial\" if each datacenter may decide conditional writes alone)"
        ))),
    }
}

/// Root certificates: the system's, `network.ca_certs` and `db.tls_ca`.
fn tls_config(config: &Config, ca: Option<&str>) -> Result<Arc<rustls::ClientConfig>> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        // Unusable system certificates are skipped, as browsers do.
        let _ = roots.add(cert);
    }
    let mut bundles = phurax_core::NetworkConfig::load(config)?.ca_bundles()?;
    if let Some(path) = ca {
        let pem = std::fs::read(path)
            .map_err(|e| Error::config(format!("db.tls_ca: cannot read {path}: {e}")))?;
        bundles.push(pem);
    }
    for pem in bundles {
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| {
                Error::config(format!("db.tls_ca / network.ca_certs: invalid PEM: {e}"))
            })?;
            roots.add(cert).map_err(|e| {
                Error::config(format!(
                    "db.tls_ca / network.ca_certs: unusable certificate: {e}"
                ))
            })?;
        }
    }
    if roots.is_empty() {
        return Err(Error::config(
            "db.tls is set but no trusted certificate was found: set db.tls_ca to the PEM \
             file of the cluster's certificate authority",
        ));
    }
    // The process's TLS policy (`[network] post_quantum`).
    let provider = phurax_core::tls_provider();
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::config(format!("db.tls: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(tls))
}

/// Opens a session (without a keyspace).
pub(crate) async fn open(settings: &Settings) -> Result<CachingSession> {
    // Reads and writes at LOCAL_QUORUM (the driver's default), conditional
    // writes agreed at `db.serial_consistency`.
    let profile = ExecutionProfile::builder()
        .consistency(Consistency::LocalQuorum)
        .serial_consistency(Some(settings.serial))
        .build();
    let mut builder = SessionBuilder::new()
        .known_nodes(&settings.hosts)
        .connection_timeout(Duration::from_secs(5))
        .default_execution_profile_handle(profile.into_handle());
    if let Some((user, password)) = &settings.credentials {
        builder = builder.user(user, password);
    }
    if let Some(dc) = &settings.local_datacenter {
        builder = builder.prefer_datacenter(dc.clone());
    }
    if let Some(tls) = &settings.tls {
        builder = builder.tls_context(Some(tls.clone()));
    }
    let session = builder.build().await.map_err(|e| {
        Error::config(format!(
            "cannot connect to Cassandra at {}: {e}",
            settings.hosts.join(",")
        ))
    })?;
    Ok(CachingSession::from(session, STATEMENT_CACHE))
}

/// Makes `keyspace` the session's keyspace. In dev and test (`create`) a
/// missing keyspace is created with `SimpleStrategy` and one replica.
pub(crate) async fn use_keyspace(
    session: &CachingSession,
    keyspace: &str,
    create: bool,
) -> Result<()> {
    let raw = session.get_session();
    let found = raw
        .query_unpaged(
            "SELECT keyspace_name FROM system_schema.keyspaces WHERE keyspace_name = ?",
            (keyspace,),
        )
        .await
        .map_err(Error::internal)?;
    let exists = !crate::rows_of(found)?.is_empty();
    if !exists {
        if !create {
            return Err(Error::config(format!(
                "the keyspace `{keyspace}` does not exist: create it, e.g. CREATE KEYSPACE \
                 \"{keyspace}\" WITH replication = {{'class': 'NetworkTopologyStrategy', \
                 'datacenter1': 3}}, or set db.keyspace (names are case-sensitive)"
            )));
        }
        // The name is checked (letters, digits, `_`), so it can be quoted.
        let cql = format!(
            "CREATE KEYSPACE IF NOT EXISTS \"{keyspace}\" WITH replication = \
             {{'class': 'SimpleStrategy', 'replication_factor': 1}}"
        );
        raw.query_unpaged(cql, ()).await.map_err(Error::internal)?;
        raw.await_schema_agreement()
            .await
            .map_err(Error::internal)?;
        tracing::info!(keyspace, "keyspace created");
    }
    raw.use_keyspace(keyspace, true)
        .await
        .map_err(Error::internal)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cassandra connects without TLS by default: refused in prod
    /// unless `db.allow_plaintext`.
    #[test]
    fn plaintext_is_refused_in_prod() {
        let e = check_plaintext(false, true, false).unwrap_err().to_string();
        assert!(
            e.contains("tls = true") && e.contains("db.allow_plaintext"),
            "{e}"
        );
        assert!(check_plaintext(true, true, false).is_ok());
        assert!(check_plaintext(false, true, true).is_ok());
        assert!(check_plaintext(false, false, false).is_ok());
    }

    #[test]
    fn parses_urls() {
        let u = parse_url("cassandra://app:p%40ss@db1:9142,db2/shop").unwrap();
        assert_eq!(u.hosts, vec!["db1:9142", "db2:9042"]);
        assert_eq!(u.user.as_deref(), Some("app"));
        assert_eq!(u.password.as_deref(), Some("p@ss"));
        assert_eq!(u.keyspace.as_deref(), Some("shop"));

        let u = parse_url("scylla://[::1]:9042,[::2]").unwrap();
        assert_eq!(u.hosts, vec!["[::1]:9042", "[::2]:9042"]);
        assert_eq!(u.user, None);
        assert_eq!(u.keyspace, None);
    }

    #[test]
    fn rejects_bad_urls_with_the_expected_form() {
        for url in [
            "postgres://h/k",
            "cassandra://h:x/k",
            "cassandra://h/k?tls=true",
            "cassandra:///k",
            "cassandra://h,,i/k",
            "cassandra://u%zz@h/k",
        ] {
            let e = parse_url(url).unwrap_err().to_string();
            assert!(e.contains("db.url"), "{url}: {e}");
        }
    }

    #[test]
    fn settings_need_a_keyspace_and_complete_credentials() {
        let c = Connector {
            keyspace: None,
            local_datacenter: None,
            serial: SerialConsistency::Serial,
            tls: None,
        };
        assert!(c.settings("cassandra://h", None).is_err());
        assert!(c.settings("cassandra://u@h/k", None).is_err());
        assert!(c.settings("cassandra://h/k", Some("p")).is_err());
        let s = c.settings("cassandra://u:old@h/k", Some("new")).unwrap();
        assert_eq!(s.credentials, Some(("u".into(), "new".into())));
        assert!(c.settings("cassandra://h/bad-name", None).is_err());
        let c = Connector {
            keyspace: Some("other".into()),
            ..c
        };
        assert_eq!(
            c.settings("cassandra://h/k", None).unwrap().keyspace,
            "other"
        );
    }

    /// F-023: conditional writes agree across datacenters unless
    /// `db.serial_consistency = "local_serial"` says each may decide alone.
    #[test]
    fn serial_consistency_is_serial_by_default() {
        assert_eq!(serial_consistency(None).unwrap(), SerialConsistency::Serial);
        assert_eq!(
            serial_consistency(Some("local_serial")).unwrap(),
            SerialConsistency::LocalSerial
        );
        let e = serial_consistency(Some("quorum")).unwrap_err().to_string();
        assert!(e.contains("db.serial_consistency"), "{e}");
    }

    #[test]
    fn keyspace_names() {
        assert!(check_keyspace("phurax_1").is_ok());
        assert!(check_keyspace("a\"b").is_err());
        assert!(check_keyspace(&"k".repeat(49)).is_err());
    }
}

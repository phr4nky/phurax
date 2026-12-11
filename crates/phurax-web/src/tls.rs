//! TLS for the HTTP server (HTTP/1.1 and HTTP/2), with optional client
//! certificates (mTLS).
//!
//! ```toml
//! [server.tls]
//! cert_file = "/run/tls/tls.crt"         # PEM chain; ML-DSA, ECDSA, Ed25519 or RSA
//! key_file = "/run/tls/tls.key"
//! client_ca_file = "/run/tls/ca.crt"     # roots for client certificates
//! client_auth = "require"                # "none" (default), "optional" or "require"
//! client_crl_files = ["/run/tls/ca.crl"] # revoked client certificates (PEM or DER CRLs)
//! ```
//!
//! - Key exchange follows the process's `[network] post_quantum` policy
//!   (X25519MLKEM768 first, or only). ML-DSA certificates need TLS 1.3, which
//!   is preferred anyway.
//! - The certificate and key are read again when their files change (every
//!   `reload_secs`, 60), so rotated Kubernetes secrets take effect without a
//!   restart; a broken pair keeps the old one and is logged.
//! - With `client_crl_files`, client certificates are checked against those
//!   certificate revocation lists: a revoked one fails the handshake. Only
//!   the client certificate itself is checked, and one whose issuer has no
//!   list among the files is refused too. An expired list (past its
//!   `nextUpdate`) refuses the client certificates of its issuer (those of
//!   other issuers with a current list still pass), and says so in the log:
//!   publish the next list in time. The files are read again when they
//!   change (every `reload_secs`), so a newly revoked certificate is refused
//!   without a restart; a list that does not load keeps the old one.
//! - A change is a change of a file's content: a file replaced with a copy
//!   that keeps an older modification time (`cp -p`, `rsync -t`, unpacked
//!   archives) is picked up too.
//! - The verified client certificate reaches handlers and middleware as the
//!   request extension [`PeerCertificate`]; only this server and HTTP/3
//!   (`[server.http3]`, which applies the same `client_auth`) set it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use phurax_core::{Config, Error, Result};
use rustls::DigitallySignedStruct;
use rustls::DistinguishedName;
use rustls::SignatureScheme;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::UnixTime;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use serde::Deserialize;

/// Whether clients must present a certificate.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuth {
    /// No client certificates.
    #[default]
    None,
    /// Clients may present one; requests without one are anonymous.
    Optional,
    /// The handshake fails without a certificate from `client_ca_file`.
    Require,
}

/// `[server.tls]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// The certificate chain (PEM).
    pub cert_file: Option<String>,
    /// The private key (PEM: PKCS#8, PKCS#1 or SEC1).
    pub key_file: Option<String>,
    /// Trusted roots for client certificates (PEM bundle).
    pub client_ca_file: Option<String>,
    /// See [`ClientAuth`].
    pub client_auth: ClientAuth,
    /// Certificate revocation lists for client certificates (PEM or DER).
    pub client_crl_files: Vec<String>,
    /// How often the certificate files are checked for changes.
    pub reload_secs: u64,
    /// How long a TLS handshake may take.
    pub handshake_timeout_secs: u64,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_file: None,
            key_file: None,
            client_ca_file: None,
            client_auth: ClientAuth::None,
            client_crl_files: Vec::new(),
            reload_secs: 60,
            handshake_timeout_secs: 10,
        }
    }
}

impl TlsConfig {
    /// `[server.tls]`, or `None` when the server speaks plain HTTP.
    pub fn load(config: &Config) -> Result<Option<Self>> {
        if !config.contains("server.tls") {
            return Ok(None);
        }
        let cfg: Self = config.get_section("server.tls")?;
        if cfg.cert_file.is_none() || cfg.key_file.is_none() {
            return Err(Error::config(
                "server.tls needs cert_file and key_file (PEM); create an internal certificate \
                 with `cargo-phurax pki issue <name>`",
            ));
        }
        if cfg.client_auth != ClientAuth::None && cfg.client_ca_file.is_none() {
            return Err(Error::config(
                "server.tls.client_auth needs client_ca_file: the roots that issue client \
                 certificates (`cargo-phurax pki ca` writes one)",
            ));
        }
        if !cfg.client_crl_files.is_empty() && cfg.client_auth == ClientAuth::None {
            return Err(Error::config(
                "server.tls.client_crl_files needs client_auth = \"require\" or \"optional\"",
            ));
        }
        if !(1..=3600).contains(&cfg.reload_secs) {
            return Err(Error::config("server.tls.reload_secs: use 1 to 3600"));
        }
        if !(1..=60).contains(&cfg.handshake_timeout_secs) {
            return Err(Error::config(
                "server.tls.handshake_timeout_secs: use 1 to 60",
            ));
        }
        Ok(Some(cfg))
    }

    /// The client certificate verifier for `client_auth` and
    /// `client_ca_file`, or `None` for `client_auth = "none"`. Every listener
    /// that serves the router (TCP here, QUIC in `http3`) uses it, so a
    /// certificate requirement holds on all of them.
    ///
    /// With `client_crl_files`, the lists are read again when their files
    /// change (checked every `reload_secs` while a Tokio runtime runs).
    pub(crate) fn client_verifier(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Option<Arc<dyn ClientCertVerifier>>> {
        let Some(inner) = self.build_client_verifier(provider.clone())? else {
            return Ok(None);
        };
        if self.client_crl_files.is_empty() {
            return Ok(Some(inner));
        }
        let reloading = Arc::new(CrlReloading::new(self.clone(), provider, inner));
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&reloading);
            let every = Duration::from_secs(self.reload_secs);
            runtime.spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    // Ends with the last listener that uses the verifier.
                    let Some(r) = weak.upgrade() else { break };
                    let _ = tokio::task::spawn_blocking(move || r.reload_if_changed()).await;
                }
            });
        }
        Ok(Some(reloading))
    }

    fn build_client_verifier(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Option<Arc<dyn ClientCertVerifier>>> {
        let auth = self.client_auth;
        if auth == ClientAuth::None {
            return Ok(None);
        }
        let path = self.client_ca_file.as_deref().unwrap_or_default();
        let pem = std::fs::read(path).map_err(|e| {
            Error::config(format!(
                "server.tls.client_ca_file: cannot read {path}: {e}"
            ))
        })?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|_| {
                Error::config("server.tls.client_ca_file is not a PEM certificate bundle")
            })?;
            roots
                .add(cert)
                .map_err(|e| Error::config(format!("server.tls.client_ca_file: {e}")))?;
        }
        if roots.is_empty() {
            return Err(Error::config(
                "server.tls.client_ca_file holds no certificate",
            ));
        }
        let mut crls = Vec::new();
        for path in &self.client_crl_files {
            let data = std::fs::read(path).map_err(|e| {
                Error::config(format!(
                    "server.tls.client_crl_files: cannot read {path}: {e}"
                ))
            })?;
            let pem: Vec<_> = CertificateRevocationListDer::pem_slice_iter(&data)
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| {
                    Error::config(format!(
                        "server.tls.client_crl_files: {path} is not a PEM or DER revocation list"
                    ))
                })?;
            if pem.is_empty() {
                crls.push(CertificateRevocationListDer::from(data));
            } else {
                crls.extend(pem);
            }
        }
        let mut verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        if !crls.is_empty() {
            // An expired list no longer says whether a certificate was
            // revoked since: refuse instead of trusting it forever.
            verifier = verifier
                .with_crls(crls)
                .only_check_end_entity_revocation()
                .enforce_revocation_expiration();
        }
        let verifier = if auth == ClientAuth::Optional {
            verifier.allow_unauthenticated()
        } else {
            verifier
        };
        verifier
            .build()
            .map(Some)
            .map_err(|e| Error::config(format!("server.tls.client_ca_file: {e}")))
    }

    fn rustls(&self) -> Result<(rustls::ServerConfig, Arc<Reloading>)> {
        let provider = phurax_core::tls_provider();
        let resolver = Arc::new(Reloading::new(
            self.cert_file.clone().unwrap_or_default().into(),
            self.key_file.clone().unwrap_or_default().into(),
            provider.clone(),
        )?);
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::config(format!("server.tls: {e}")))?;
        let verifier = self.client_verifier(provider)?;
        let client_auth = verifier.is_some();
        let builder = match verifier {
            None => builder.with_no_client_auth(),
            Some(verifier) => builder.with_client_cert_verifier(verifier),
        };
        let mut config = builder.with_cert_resolver(resolver.clone());
        if client_auth {
            without_resumption(&mut config);
        }
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok((config, resolver))
    }
}

/// Turns off session resumption (TLS 1.2 session ids and TLS 1.3 tickets)
/// for a server that checks client certificates.
///
/// A resumed session takes the client certificate from the stored session
/// without asking the verifier again, so a certificate revoked by a reloaded
/// revocation list, or one that expired, would keep authenticating for as
/// long as the client keeps resuming. Every listener that verifies client
/// certificates calls this, so each connection does a full handshake.
pub(crate) fn without_resumption(config: &mut rustls::ServerConfig) {
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
}

/// The signature algorithm of the first certificate in a PEM file:
/// `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, or `None` for a classical one (or
/// a file that cannot be read), for the crypto inventory.
pub fn ml_dsa_variant(path: &str) -> Option<&'static str> {
    let pem = std::fs::read(path).ok()?;
    let cert = CertificateDer::pem_slice_iter(&pem).next()?.ok()?;
    // id-ml-dsa-{44,65,87}: 2.16.840.1.101.3.4.3.{17,18,19}
    const PREFIX: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    cert.windows(PREFIX.len() + 1)
        .find(|w| w.starts_with(&PREFIX))
        .and_then(|w| match w[PREFIX.len()] {
            0x11 => Some("ML-DSA-44"),
            0x12 => Some("ML-DSA-65"),
            0x13 => Some("ML-DSA-87"),
            _ => None,
        })
}

/// The verified client certificate of the connection (its leaf, DER).
#[derive(Clone, Debug)]
pub struct PeerCertificate(
    Arc<CertificateDer<'static>>,
    phurax_core::ClientCertThumbprint,
);

impl PeerCertificate {
    /// The certificate, DER.
    pub fn der(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Its SHA-256 thumbprint (RFC 8705 `x5t#S256`).
    pub fn thumbprint(&self) -> &phurax_core::ClientCertThumbprint {
        &self.1
    }

    fn new(der: CertificateDer<'static>) -> Self {
        use base64::Engine;
        use sha2::Digest;
        let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(der.as_ref()));
        Self(Arc::new(der), phurax_core::ClientCertThumbprint(thumbprint))
    }

    /// Whether the certificate is valid for a DNS name or IP address (its
    /// subject alternative names).
    pub fn is_valid_for(&self, name: &str) -> bool {
        let Ok(server_name) = ServerName::try_from(name) else {
            return false;
        };
        webpki::EndEntityCert::try_from(&*self.0)
            .is_ok_and(|cert| cert.verify_is_valid_for_subject_name(&server_name).is_ok())
    }

    /// Whether `name` is a DNS name or IP address a certificate can carry.
    pub fn is_name(name: &str) -> bool {
        ServerName::try_from(name).is_ok()
    }

    /// The leaf of a verified peer chain.
    pub(crate) fn from_chain(chain: &[CertificateDer<'_>]) -> Option<Self> {
        chain.first().map(|c| Self::new(c.clone().into_owned()))
    }

    #[doc(hidden)]
    pub fn for_tests(der: Vec<u8>) -> Self {
        Self::new(CertificateDer::from(der))
    }
}

/// The client certificate verifier, built again when the revocation lists
/// (or the roots) change on disk.
#[derive(Debug)]
struct CrlReloading {
    cfg: TlsConfig,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// The roots' names offered to clients (from the first build).
    hints: Vec<DistinguishedName>,
    current: RwLock<(Arc<dyn ClientCertVerifier>, Stamp)>,
    /// Whether an expired list was logged since the last (re)load.
    expired_logged: AtomicBool,
}

impl CrlReloading {
    fn new(
        cfg: TlsConfig,
        provider: Arc<rustls::crypto::CryptoProvider>,
        inner: Arc<dyn ClientCertVerifier>,
    ) -> Self {
        let stamp = crl_stamp(&cfg);
        Self {
            hints: inner.root_hint_subjects().to_vec(),
            cfg,
            provider,
            current: RwLock::new((inner, stamp)),
            expired_logged: AtomicBool::new(false),
        }
    }

    fn inner(&self) -> Arc<dyn ClientCertVerifier> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .clone()
    }

    fn reload_if_changed(&self) {
        let stamp = crl_stamp(&self.cfg);
        if stamp == self.current.read().unwrap_or_else(|e| e.into_inner()).1 {
            return;
        }
        match self.cfg.build_client_verifier(self.provider.clone()) {
            Ok(Some(verifier)) => {
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = (verifier, stamp);
                self.expired_logged.store(false, Ordering::Relaxed);
                tracing::info!("server.tls: client certificate revocation lists reloaded");
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(
                error = %e,
                "server.tls: the changed client_crl_files do not load, keeping the old lists"
            ),
        }
    }
}

impl ClientCertVerifier for CrlReloading {
    fn offer_client_auth(&self) -> bool {
        self.inner().offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner().client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let result = self
            .inner()
            .verify_client_cert(end_entity, intermediates, now);
        if let Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ExpiredRevocationList
            | rustls::CertificateError::ExpiredRevocationListContext { .. },
        )) = &result
            && !self.expired_logged.swap(true, Ordering::Relaxed)
        {
            tracing::error!(
                files = ?self.cfg.client_crl_files,
                "server.tls: a client certificate revocation list has expired (past its \
                 nextUpdate), so client certificates of its issuer are refused: replace the \
                 file with the current list (it is read again within reload_secs)"
            );
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner().supported_verify_schemes()
    }
}

/// What the files hold, one digest per file (`None`: unreadable): a file
/// whose content changed is seen whatever its modification time says.
type Stamp = Vec<Option<[u8; 32]>>;

fn file_stamp<'a>(paths: impl IntoIterator<Item = &'a std::path::Path>) -> Stamp {
    use sha2::Digest;
    paths
        .into_iter()
        .map(|p| {
            std::fs::read(p)
                .ok()
                .map(|data| sha2::Sha256::digest(&data).into())
        })
        .collect()
}

/// The content of the revocation lists and the roots.
fn crl_stamp(cfg: &TlsConfig) -> Stamp {
    file_stamp(
        cfg.client_crl_files
            .iter()
            .chain(cfg.client_ca_file.as_ref())
            .map(std::path::Path::new),
    )
}

/// The server certificate, read again when its files change.
#[derive(Debug)]
struct Reloading {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<rustls::crypto::CryptoProvider>,
    current: RwLock<(Arc<CertifiedKey>, Stamp)>,
}

impl Reloading {
    fn new(
        cert: PathBuf,
        key: PathBuf,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self> {
        let loaded = load(&cert, &key, &provider)?;
        let stamp = stamp(&cert, &key);
        Ok(Self {
            cert,
            key,
            provider,
            current: RwLock::new((Arc::new(loaded), stamp)),
        })
    }

    fn reload_if_changed(&self) {
        let stamp = stamp(&self.cert, &self.key);
        if stamp == self.current.read().unwrap_or_else(|e| e.into_inner()).1 {
            return;
        }
        match load(&self.cert, &self.key, &self.provider) {
            Ok(key) => {
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = (Arc::new(key), stamp);
                tracing::info!(cert = %self.cert.display(), "server.tls: certificate reloaded");
            }
            Err(e) => tracing::warn!(
                error = %e,
                "server.tls: the changed certificate does not load, keeping the old one"
            ),
        }
    }
}

impl ResolvesServerCert for Reloading {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .0
                .clone(),
        )
    }
}

fn stamp(cert: &std::path::Path, key: &std::path::Path) -> Stamp {
    file_stamp([cert, key])
}

fn load(
    cert: &PathBuf,
    key: &PathBuf,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<CertifiedKey> {
    let read = |what: &str, p: &PathBuf| {
        std::fs::read(p).map_err(|e| {
            Error::config(format!(
                "server.tls.{what}: cannot read {}: {e}",
                p.display()
            ))
        })
    };
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&read("cert_file", cert)?)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| Error::config("server.tls.cert_file is not a PEM certificate chain"))?;
    if certs.is_empty() {
        return Err(Error::config("server.tls.cert_file holds no certificate"));
    }
    let key = PrivateKeyDer::from_pem_slice(&read("key_file", key)?)
        .map_err(|_| Error::config("server.tls.key_file is not a PEM private key"))?;
    CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| Error::config(format!("server.tls: certificate and key: {e}")))
}

/// Serves the router over TLS until SIGINT/SIGTERM with the default
/// [`ConnectionLimits`](crate::ConnectionLimits), then lets open connections
/// finish (up to 30 s).
pub async fn serve(
    router: Router,
    listener: tokio::net::TcpListener,
    cfg: TlsConfig,
) -> Result<()> {
    serve_with_limits(router, listener, cfg, crate::ConnectionLimits::default()).await
}

/// Serves the router over TLS until SIGINT/SIGTERM with these connection
/// limits (`[http]`), then lets open connections finish (up to 30 s).
pub async fn serve_with_limits(
    router: Router,
    listener: tokio::net::TcpListener,
    cfg: TlsConfig,
    limits: crate::ConnectionLimits,
) -> Result<()> {
    serve_tls(router, listener, cfg, limits, crate::shutdown_signal()).await
}

async fn serve_tls(
    router: Router,
    listener: tokio::net::TcpListener,
    cfg: TlsConfig,
    limits: crate::ConnectionLimits,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let (config, resolver) = cfg.rustls()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let reload = tokio::spawn({
        let resolver = resolver.clone();
        let every = Duration::from_secs(cfg.reload_secs);
        async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tick.tick().await;
                let r = resolver.clone();
                let _ = tokio::task::spawn_blocking(move || r.reload_if_changed()).await;
            }
        }
    });
    let handshake = Duration::from_secs(cfg.handshake_timeout_secs);
    let result = crate::server::accept_loop(listener, limits, shutdown, move |tcp, addr, slot| {
        let acceptor = acceptor.clone();
        let router = router.clone();
        async move {
            // Within the handshake timeout and the connection's header
            // deadline, whichever comes first.
            let deadline = slot
                .header_deadline()
                .min(tokio::time::Instant::now() + handshake);
            let tls = match tokio::time::timeout_at(deadline, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    tracing::debug!(%addr, error = %e, "TLS handshake failed");
                    return;
                }
                Err(_) => return,
            };
            let mut extensions = axum::http::Extensions::new();
            extensions.insert(crate::server::SecureTransport);
            if let Some(peer) = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(PeerCertificate::from_chain)
            {
                extensions.insert(peer.thumbprint().clone());
                extensions.insert(peer);
            }
            slot.serve(tls, addr, router, extensions).await;
        }
    })
    .await;
    reload.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    fn load_cfg(toml: &str) -> Result<Option<TlsConfig>> {
        TlsConfig::load(&Config::from_toml_str(toml, Profile::Prod).unwrap())
    }

    #[test]
    fn configuration() {
        assert!(load_cfg("").unwrap().is_none());
        assert!(load_cfg("[server.tls]\ncert_file = \"a\"\n").is_err());
        let err = load_cfg(
            "[server.tls]\ncert_file = \"a\"\nkey_file = \"b\"\nclient_auth = \"require\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("client_ca_file"), "{err}");
        let cfg = load_cfg("[server.tls]\ncert_file = \"a\"\nkey_file = \"b\"\n")
            .unwrap()
            .unwrap();
        assert_eq!(cfg.client_auth, ClientAuth::None);
        assert!(
            load_cfg(
                "[server.tls]\ncert_file = \"a\"\nkey_file = \"b\"\nclient_auth = \"maybe\"\n"
            )
            .is_err()
        );
        let crl_without_client_auth = load_cfg(
            "[server.tls]\ncert_file = \"a\"\nkey_file = \"b\"\nclient_crl_files = [\"c\"]\n",
        )
        .unwrap_err();
        assert!(
            crl_without_client_auth
                .to_string()
                .contains("client_crl_files"),
            "{crl_without_client_auth}"
        );
    }
}

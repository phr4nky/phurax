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
//!   certificate revocation lists: a revoked one fails the handshake. The
//!   client certificate needs a list of its issuer among the files (without
//!   one it is refused). The intermediates of its chain are checked too:
//!   one revoked by a list of its issuer among the files (the root's list,
//!   say) refuses every certificate under it; an intermediate whose issuer
//!   has no list among the files is not refused for that, so a setup with
//!   only the client certificates' issuer's list keeps working. Add the
//!   root's (and upper intermediates') lists to have intermediates checked.
//!   An expired list (past its `nextUpdate`) refuses the certificates of
//!   its issuer and those under them (those of other issuers with a current
//!   list still pass), and says so in the log: publish the next list in
//!   time. The files are read again when they
//!   change (every `reload_secs`), so a newly revoked certificate is refused
//!   without a restart; a list that does not load keeps the old one.
//! - `client_ca_file` is read again the same way, with or without
//!   `client_crl_files`: a root removed from the bundle no longer admits its
//!   client certificates, on new connections and (from their next request)
//!   on open ones. A bundle that does not load keeps the old one.
//! - The client certificate is checked again on open connections: a request
//!   on a connection whose certificate has expired since the handshake, or
//!   that a reloaded list revokes or a reloaded bundle no longer trusts, is
//!   refused with `401` (an HTTP/1.1
//!   connection is closed then). Sessions are not resumed when client
//!   certificates are checked, so every new connection does a full
//!   handshake. WebSockets and streams of an mTLS principal end at its
//!   `revalidate_at` (see `phurax::mtls`).
//! - A change is a change of a file's content: a file replaced with a copy
//!   that keeps an older modification time (`cp -p`, `rsync -t`, unpacked
//!   archives) is picked up too.
//! - The verified client certificate reaches handlers and middleware as the
//!   request extension [`PeerCertificate`]; only this server and HTTP/3
//!   (`[server.http3]`, which applies the same `client_auth`) set it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use phurax_core::{Config, Error, Result};
use phurax_http::Router;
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
    /// `client_ca_file` and the `client_crl_files` are read again when their
    /// files change (checked every `reload_secs` while a Tokio runtime runs),
    /// so a root removed from the bundle or a newly revoked certificate is
    /// refused without a restart.
    ///
    /// With it comes the [`Revocation`] that checks the certificates of open
    /// connections against the roots and lists loaded since their handshake.
    pub(crate) fn client_verifier_with_revocation(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<(Option<Arc<dyn ClientCertVerifier>>, Revocation)> {
        let Some(inner) = self.build_client_verifier(provider.clone())? else {
            return Ok((None, Revocation::default()));
        };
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
        let revocation = Revocation(Some(reloading.clone()));
        Ok((Some(reloading), revocation))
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
        let roots = Arc::new(roots);
        let builder = || {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone());
            if auth == ClientAuth::Optional {
                verifier.allow_unauthenticated()
            } else {
                verifier
            }
        };
        let build = |verifier: rustls::server::ClientCertVerifierBuilder| {
            verifier
                .build()
                .map_err(|e| Error::config(format!("server.tls.client_ca_file: {e}")))
        };
        if crls.is_empty() {
            return build(builder()).map(Some);
        }
        // An expired list no longer says whether a certificate was revoked
        // since: refuse instead of trusting it forever. The client
        // certificate needs a list of its issuer ...
        let end_entity = build(
            builder()
                .with_crls(crls.clone())
                .only_check_end_entity_revocation()
                .enforce_revocation_expiration(),
        )?;
        // ... and no certificate of the chain may be revoked by a list of
        // its issuer. An intermediate whose issuer has no list among the
        // files passes, so a setup with only the leaf issuer's list keeps
        // working (rustls applies one unknown-status policy to the whole
        // chain, hence two verifiers).
        let chain = build(
            builder()
                .with_crls(crls)
                .allow_unknown_revocation_status()
                .enforce_revocation_expiration(),
        )?;
        Ok(Some(Arc::new(LeafAndChain { end_entity, chain })))
    }

    fn rustls(&self) -> Result<(rustls::ServerConfig, Arc<Reloading>, Revocation)> {
        let provider = phurax_core::tls_provider();
        let resolver = Arc::new(Reloading::new(
            self.cert_file.clone().unwrap_or_default().into(),
            self.key_file.clone().unwrap_or_default().into(),
            provider.clone(),
            "server.tls",
        )?);
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::config(format!("server.tls: {e}")))?;
        let (verifier, revocation) = self.client_verifier_with_revocation(provider)?;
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
        Ok((config, resolver, revocation))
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

/// The ML-DSA variant of the certificates in a PEM file, for the crypto
/// inventory: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` when the first
/// certificate's key (its `subjectPublicKeyInfo`) is ML-DSA and every
/// certificate in the file is signed with ML-DSA; `None` otherwise (a
/// classical key, a classical key signed by an ML-DSA CA, an ML-DSA key
/// signed classically, a file that cannot be read).
pub fn ml_dsa_variant(path: &str) -> Option<&'static str> {
    let pem = std::fs::read(path).ok()?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    let (leaf, _) = certs.split_first()?;
    let variant = ml_dsa_name(der_algorithms(leaf)?.1)?;
    certs
        .iter()
        .all(|c| {
            der_algorithms(c)
                .and_then(|(signed, _)| ml_dsa_name(signed))
                .is_some()
        })
        .then_some(variant)
}

/// The ML-DSA variant an algorithm OID (its content bytes) names.
fn ml_dsa_name(oid: &[u8]) -> Option<&'static str> {
    // id-ml-dsa-{44,65,87}: 2.16.840.1.101.3.4.3.{17,18,19}
    const PREFIX: [u8; 8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    match oid.strip_prefix(&PREFIX)? {
        [0x11] => Some("ML-DSA-44"),
        [0x12] => Some("ML-DSA-65"),
        [0x13] => Some("ML-DSA-87"),
        _ => None,
    }
}

/// The algorithm OIDs (content bytes) of a DER X.509 certificate: the one
/// it is signed with (`signatureAlgorithm`) and the one of its key
/// (`subjectPublicKeyInfo`), `None` if they cannot be read.
fn der_algorithms(der: &[u8]) -> Option<(&[u8], &[u8])> {
    fn oid(identifier: &[u8]) -> Option<&[u8]> {
        match der_element(der_sequence(identifier)?.0)? {
            (0x06, oid, _) => Some(oid),
            _ => None,
        }
    }
    let (cert, _) = der_sequence(der)?;
    let (tbs, after_tbs) = der_sequence(cert)?;
    let signed = oid(after_tbs)?;
    let mut rest = tbs;
    // `version` is `[0] EXPLICIT`, left out for v1.
    let (tag, _, after) = der_element(rest)?;
    if tag == 0xa0 {
        rest = after;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        rest = der_element(rest)?.2;
    }
    let (spki, _) = der_sequence(rest)?;
    Some((signed, oid(spki)?))
}

/// The verified client certificate of the connection (its leaf, DER).
///
/// It was verified in the TLS handshake; [`is_current`](Self::is_current)
/// tells whether it still holds (not expired, not revoked by a revocation
/// list loaded since). The listeners refuse requests of a connection whose
/// certificate no longer holds.
#[derive(Clone, Debug)]
pub struct PeerCertificate {
    der: Arc<CertificateDer<'static>>,
    thumbprint: phurax_core::ClientCertThumbprint,
    not_after: Option<SystemTime>,
    recheck: Option<Arc<Recheck>>,
}

/// What a connection's certificate is checked against again: the reloading
/// verifier, and the revocation lists it was last verified with.
#[derive(Debug)]
struct Recheck {
    crls: Arc<CrlReloading>,
    intermediates: Vec<CertificateDer<'static>>,
    /// The generation of the lists the certificate was last verified with.
    verified: AtomicU64,
    /// The earliest `notAfter` (Unix seconds) of the chain's other
    /// certificates that were still valid when it was last verified: once
    /// past, the chain is verified again, so an intermediate that expires
    /// ends the connection as a new handshake would refuse it.
    next_expiry: AtomicU64,
    /// Set once a check failed: the connection's certificate stays refused.
    refused: AtomicBool,
}

impl Recheck {
    /// The earliest `notAfter` of the intermediates not yet past it at `now`
    /// (Unix seconds; `u64::MAX` for none). An expired one cannot be in a
    /// path that verified at `now`; one that is not in the path only causes
    /// a check that passes.
    fn next_expiry(intermediates: &[CertificateDer<'_>], now: u64) -> u64 {
        intermediates
            .iter()
            .filter_map(|c| not_after(c.as_ref()))
            .map(unix_secs)
            .filter(|t| *t >= now)
            .min()
            .unwrap_or(u64::MAX)
    }
}

/// Seconds since the Unix epoch (0 before it).
fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl PeerCertificate {
    /// The certificate, DER.
    pub fn der(&self) -> &[u8] {
        self.der.as_ref()
    }

    /// Its SHA-256 thumbprint (RFC 8705 `x5t#S256`).
    pub fn thumbprint(&self) -> &phurax_core::ClientCertThumbprint {
        &self.thumbprint
    }

    /// When the certificate expires (its `notAfter`).
    pub fn not_after(&self) -> Option<SystemTime> {
        self.not_after
    }

    /// Whether the certificate still holds: not past its `notAfter`, still
    /// issued by a root of the `client_ca_file` through intermediates that
    /// have not expired, and not revoked by the `client_crl_files` loaded
    /// since the connection was verified. Once `false`, it stays `false` for
    /// this connection.
    pub fn is_current(&self) -> bool {
        self.is_current_at(SystemTime::now())
    }

    fn is_current_at(&self, now: SystemTime) -> bool {
        if self.not_after.is_some_and(|t| t <= now) {
            return false;
        }
        let Some(r) = &self.recheck else {
            return true;
        };
        if r.refused.load(Ordering::Relaxed) {
            return false;
        }
        let secs = unix_secs(now);
        let generation = r.crls.generation();
        // webpki refuses a certificate once the time is past its `notAfter`.
        if r.verified.load(Ordering::Acquire) == generation
            && secs <= r.next_expiry.load(Ordering::Acquire)
        {
            return true;
        }
        let ok = r
            .crls
            .verify_client_cert(
                &self.der,
                &r.intermediates,
                UnixTime::since_unix_epoch(Duration::from_secs(secs)),
            )
            .is_ok();
        if ok {
            r.next_expiry.store(
                Recheck::next_expiry(&r.intermediates, secs),
                Ordering::Release,
            );
            r.verified.store(generation, Ordering::Release);
        } else {
            r.refused.store(true, Ordering::Relaxed);
        }
        ok
    }

    fn new(der: CertificateDer<'static>) -> Self {
        use base64::Engine;
        use sha2::Digest;
        let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(der.as_ref()));
        let not_after = not_after(der.as_ref());
        Self {
            der: Arc::new(der),
            thumbprint: phurax_core::ClientCertThumbprint(thumbprint),
            not_after,
            recheck: None,
        }
    }

    /// Whether the certificate is valid for a DNS name or IP address (its
    /// subject alternative names).
    pub fn is_valid_for(&self, name: &str) -> bool {
        let Ok(server_name) = ServerName::try_from(name) else {
            return false;
        };
        webpki::EndEntityCert::try_from(&*self.der)
            .is_ok_and(|cert| cert.verify_is_valid_for_subject_name(&server_name).is_ok())
    }

    /// Whether `name` is a DNS name or IP address a certificate can carry.
    pub fn is_name(name: &str) -> bool {
        ServerName::try_from(name).is_ok()
    }

    /// The leaf of a chain verified in a handshake that began at revocation
    /// list generation `verified_at` ([`Revocation::generation`]).
    pub(crate) fn from_chain(
        chain: &[CertificateDer<'_>],
        revocation: &Revocation,
        verified_at: u64,
    ) -> Option<Self> {
        let (leaf, intermediates) = chain.split_first()?;
        let mut peer = Self::new(leaf.clone().into_owned());
        peer.recheck = revocation.0.as_ref().map(|crls| {
            Arc::new(Recheck {
                crls: crls.clone(),
                next_expiry: AtomicU64::new(Recheck::next_expiry(
                    intermediates,
                    unix_secs(SystemTime::now()),
                )),
                intermediates: intermediates
                    .iter()
                    .map(|c| c.clone().into_owned())
                    .collect(),
                verified: AtomicU64::new(verified_at),
                refused: AtomicBool::new(false),
            })
        });
        Some(peer)
    }

    #[doc(hidden)]
    pub fn for_tests(der: Vec<u8>) -> Self {
        Self::new(CertificateDer::from(der))
    }
}

/// The roots and revocation lists a listener's handshakes check client
/// certificates against (none without client certificates): requests on open
/// connections check their certificate against newer ones.
#[derive(Clone, Debug, Default)]
pub(crate) struct Revocation(Option<Arc<CrlReloading>>);

impl Revocation {
    /// The generation of the loaded lists: take it before a handshake, so a
    /// reload during it is checked again on the first request.
    pub(crate) fn generation(&self) -> u64 {
        self.0.as_ref().map_or(0, |c| c.generation())
    }
}

/// Refuses (`401`) a request whose connection's client certificate no longer
/// holds ([`PeerCertificate::is_current`]: expired, or revoked by a list
/// loaded since the handshake), as a new handshake would. An HTTP/1.1
/// connection is closed after the answer.
pub(crate) async fn refuse_ended_certificate(
    req: phurax_http::extract::Request,
    next: phurax_http::middleware::Next,
) -> phurax_http::response::Response {
    use phurax_http::response::IntoResponse;
    let ended = req
        .extensions()
        .get::<PeerCertificate>()
        .is_some_and(|peer| !peer.is_current());
    if !ended {
        return next.run(req).await;
    }
    tracing::warn!(
        target: "phurax::audit",
        action = "tls.client_certificate_ended",
        path = %req.uri().path(),
        outcome = "refused",
        "request refused: the connection's client certificate expired or was revoked"
    );
    let mut res = Error::unauthorized("the client certificate is no longer valid").into_response();
    if req.version() <= phurax_http::http::Version::HTTP_11 {
        res.headers_mut().insert(
            phurax_http::http::header::CONNECTION,
            phurax_http::http::HeaderValue::from_static("close"),
        );
    }
    res
}

/// The `notAfter` of a DER X.509 certificate (RFC 5280: `Certificate` →
/// `TBSCertificate` → `validity`), `None` if it cannot be read.
fn not_after(der: &[u8]) -> Option<SystemTime> {
    let (cert, _) = der_sequence(der)?;
    let (tbs, _) = der_sequence(cert)?;
    let mut rest = tbs;
    // `version` is `[0] EXPLICIT`, left out for v1.
    let (tag, _, after) = der_element(rest)?;
    if tag == 0xa0 {
        rest = after;
    }
    // serialNumber, signature, issuer.
    for _ in 0..3 {
        rest = der_element(rest)?.2;
    }
    let (validity, _) = der_sequence(rest)?;
    let not_before = der_element(validity)?.2;
    let (tag, time, _) = der_element(not_before)?;
    der_time(tag, time)
}

/// One DER element: its tag, its content and what follows it.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |len, &b| (len << 8) | usize::from(b));
        rest = &rest[n..];
        len
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

fn der_sequence(input: &[u8]) -> Option<(&[u8], &[u8])> {
    match der_element(input)? {
        (0x30, content, rest) => Some((content, rest)),
        _ => None,
    }
}

/// `UTCTime` (`YYMMDDHHMMSSZ`) or `GeneralizedTime` (`YYYYMMDDHHMMSSZ`), the
/// forms RFC 5280 allows in certificates.
fn der_time(tag: u8, time: &[u8]) -> Option<SystemTime> {
    let digits = time.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let num = |s: &[u8]| s.iter().fold(0i64, |n, d| n * 10 + i64::from(d - b'0'));
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy = num(&digits[..2]);
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        (0x18, 14) => (num(&digits[..4]), &digits[4..]),
        _ => return None,
    };
    let [month, day, hour, minute, second] = [0, 2, 4, 6, 8].map(|i| num(&rest[i..i + 2]));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Days since 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    let secs = u64::try_from(secs).ok()?;
    std::time::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// The client certificate verifier, built again when the roots
/// (`client_ca_file`) or the revocation lists change on disk. The root names
/// offered to clients stay those of the first build (a hint only: every
/// handshake is verified against the current roots).
#[derive(Debug)]
struct CrlReloading {
    cfg: TlsConfig,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// The roots' names offered to clients (from the first build).
    hints: Vec<DistinguishedName>,
    current: RwLock<(Arc<dyn ClientCertVerifier>, Stamp)>,
    /// Whether an expired list was logged since the last (re)load.
    expired_logged: AtomicBool,
    /// Counts the reloads: open connections check their certificate again
    /// when it changed.
    generation: AtomicU64,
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
            generation: AtomicU64::new(0),
        }
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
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
                self.generation.fetch_add(1, Ordering::AcqRel);
                self.expired_logged.store(false, Ordering::Relaxed);
                tracing::info!(
                    "server.tls: client certificate roots and revocation lists reloaded"
                );
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(
                error = %e,
                "server.tls: the changed client_ca_file or client_crl_files do not load, keeping \
                 the old ones"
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

/// Client certificates checked against the revocation lists twice: the
/// leaf must have a list of its issuer and not be revoked (`end_entity`),
/// and no certificate of the chain may be revoked by a list of its issuer
/// that the files hold (`chain`). Both must accept.
#[derive(Debug)]
struct LeafAndChain {
    end_entity: Arc<dyn ClientCertVerifier>,
    chain: Arc<dyn ClientCertVerifier>,
}

impl ClientCertVerifier for LeafAndChain {
    fn offer_client_auth(&self) -> bool {
        self.end_entity.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.end_entity.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.end_entity.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.end_entity
            .verify_client_cert(end_entity, intermediates, now)?;
        self.chain
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.end_entity.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.end_entity.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.end_entity.supported_verify_schemes()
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
pub(crate) struct Reloading {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// The configuration section of the files, for errors and the log.
    section: &'static str,
    current: RwLock<(Arc<CertifiedKey>, Stamp)>,
}

impl Reloading {
    fn new(
        cert: PathBuf,
        key: PathBuf,
        provider: Arc<rustls::crypto::CryptoProvider>,
        section: &'static str,
    ) -> Result<Self> {
        let loaded = load(&cert, &key, &provider, section)?;
        let stamp = stamp(&cert, &key);
        Ok(Self {
            cert,
            key,
            provider,
            section,
            current: RwLock::new((Arc::new(loaded), stamp)),
        })
    }

    /// The certificate of another listener (`[server.http3]`), read again
    /// every `every` while a Tokio runtime runs and the resolver is in use.
    pub(crate) fn watched(
        cert: PathBuf,
        key: PathBuf,
        provider: Arc<rustls::crypto::CryptoProvider>,
        section: &'static str,
        every: Duration,
    ) -> Result<Arc<Self>> {
        let reloading = Arc::new(Self::new(cert, key, provider, section)?);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&reloading);
            runtime.spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    // Ends with the last listener that uses the resolver.
                    let Some(r) = weak.upgrade() else { break };
                    let _ = tokio::task::spawn_blocking(move || r.reload_if_changed()).await;
                }
            });
        }
        Ok(reloading)
    }

    fn reload_if_changed(&self) {
        let stamp = stamp(&self.cert, &self.key);
        if stamp == self.current.read().unwrap_or_else(|e| e.into_inner()).1 {
            return;
        }
        match load(&self.cert, &self.key, &self.provider, self.section) {
            Ok(key) => {
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = (Arc::new(key), stamp);
                tracing::info!(cert = %self.cert.display(), section = self.section, "certificate reloaded");
            }
            Err(e) => tracing::warn!(
                error = %e,
                section = self.section,
                "the changed certificate does not load, keeping the old one"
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
    section: &str,
) -> Result<CertifiedKey> {
    let read = |what: &str, p: &PathBuf| {
        std::fs::read(p).map_err(|e| {
            Error::config(format!(
                "{section}.{what}: cannot read {}: {e}",
                p.display()
            ))
        })
    };
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&read("cert_file", cert)?)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| {
                Error::config(format!(
                    "{section}.cert_file is not a PEM certificate chain"
                ))
            })?;
    if certs.is_empty() {
        return Err(Error::config(format!(
            "{section}.cert_file holds no certificate"
        )));
    }
    let key = PrivateKeyDer::from_pem_slice(&read("key_file", key)?)
        .map_err(|_| Error::config(format!("{section}.key_file is not a PEM private key")))?;
    CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| Error::config(format!("{section}: certificate and key: {e}")))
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
    let (config, resolver, revocation) = cfg.rustls()?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    // Every request checks its connection's certificate again: one that
    // expired or was revoked since the handshake is refused.
    let router = router.layer(phurax_http::middleware::from_fn(refuse_ended_certificate));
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
        let revocation = revocation.clone();
        async move {
            let verified_at = revocation.generation();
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
            let mut extensions = phurax_http::http::Extensions::new();
            extensions.insert(crate::server::SecureTransport);
            if let Some(peer) = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| PeerCertificate::from_chain(chain, &revocation, verified_at))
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

    /// A DER element with `content`.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..=0x7f => out.push(n as u8),
            n @ 0x80..=0xff => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend(content);
        out
    }

    /// The outline of a certificate up to its validity (what `not_after`
    /// reads), with a long issuer so lengths take the long form.
    fn outline(tag: u8, not_after: &str, version: bool) -> Vec<u8> {
        let mut tbs = Vec::new();
        if version {
            tbs.extend(tlv(0xa0, &tlv(0x02, &[2])));
        }
        tbs.extend(tlv(0x02, &[1]));
        tbs.extend(tlv(0x30, &tlv(0x06, &[1, 2, 3])));
        tbs.extend(tlv(0x30, &[0u8; 300]));
        let validity = [tlv(0x17, b"240101000000Z"), tlv(tag, not_after.as_bytes())].concat();
        tbs.extend(tlv(0x30, &validity));
        tbs.extend(tlv(0x30, &[]));
        tlv(
            0x30,
            &[tlv(0x30, &tbs), tlv(0x30, &[]), tlv(0x03, &[0])].concat(),
        )
    }

    fn secs(der: &[u8]) -> Option<u64> {
        not_after(der).map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())
    }

    #[test]
    fn not_after_is_read_from_certificates() {
        assert_eq!(
            secs(&outline(0x17, "491231235959Z", true)),
            Some(2_524_607_999)
        );
        assert_eq!(
            secs(&outline(0x17, "000229120000Z", false)),
            Some(951_825_600)
        );
        assert_eq!(
            secs(&outline(0x18, "20510101000000Z", true)),
            Some(2_556_144_000)
        );
        for bad in [
            outline(0x17, "4912312359Z", true),
            outline(0x17, "491231235959", true),
            outline(0x17, "4912312359a9Z", true),
            outline(0x18, "491231235959Z", true),
            outline(0x17, "491331235959Z", true),
            outline(0x04, "491231235959Z", true),
        ] {
            assert_eq!(secs(&bad), None);
        }
        let full = outline(0x17, "491231235959Z", true);
        for cut in [0, 1, 2, 10, full.len() / 2, full.len() - 1] {
            // Truncated input never panics.
            let _ = not_after(&full[..cut]);
        }
        assert_eq!(secs(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }

    /// A certificate with `key` (an algorithm OID, content bytes) signed
    /// with `signed`, DER.
    fn signed_cert(signed: &[u8], key: &[u8]) -> Vec<u8> {
        let algorithm = |oid: &[u8]| tlv(0x30, &tlv(0x06, oid));
        let mut tbs = tlv(0xa0, &tlv(0x02, &[2]));
        tbs.extend(tlv(0x02, &[1]));
        tbs.extend(algorithm(signed));
        tbs.extend(tlv(0x30, &[]));
        tbs.extend(tlv(
            0x30,
            &[tlv(0x17, b"240101000000Z"), tlv(0x17, b"491231235959Z")].concat(),
        ));
        tbs.extend(tlv(0x30, &[]));
        tbs.extend(tlv(0x30, &[algorithm(key), tlv(0x03, &[0, 1])].concat()));
        tlv(
            0x30,
            &[tlv(0x30, &tbs), algorithm(signed), tlv(0x03, &[0, 1])].concat(),
        )
    }

    /// The inventory names ML-DSA only for an ML-DSA key in a chain signed
    /// with ML-DSA throughout, not for an OID found anywhere in the DER.
    #[test]
    fn ml_dsa_comes_from_the_key_and_the_signatures() {
        use base64::Engine as _;
        const ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
        const ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
        const EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let variant = |certs: &[Vec<u8>]| {
            let pem: String = certs
                .iter()
                .map(|der| {
                    format!(
                        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                        base64::engine::general_purpose::STANDARD.encode(der)
                    )
                })
                .collect();
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("phurax-cbom-{}-{n}.pem", std::process::id()));
            std::fs::write(&path, pem).unwrap();
            let found = ml_dsa_variant(path.to_str().unwrap());
            std::fs::remove_file(&path).unwrap();
            found
        };
        assert_eq!(
            variant(&[signed_cert(ML_DSA_65, ML_DSA_65)]),
            Some("ML-DSA-65")
        );
        // The key decides the variant.
        assert_eq!(
            variant(&[signed_cert(ML_DSA_65, ML_DSA_87)]),
            Some("ML-DSA-87")
        );
        // A classical key signed by an ML-DSA CA is classical.
        assert_eq!(variant(&[signed_cert(ML_DSA_65, EC_KEY)]), None);
        // An ML-DSA key signed classically, or a classical CA in the file.
        assert_eq!(variant(&[signed_cert(ECDSA_SHA256, ML_DSA_65)]), None);
        assert_eq!(
            variant(&[
                signed_cert(ML_DSA_65, ML_DSA_65),
                signed_cert(ECDSA_SHA256, EC_KEY)
            ]),
            None
        );
        assert_eq!(variant(&[signed_cert(ECDSA_SHA256, EC_KEY)]), None);
        assert_eq!(variant(&[]), None);
    }

    /// A root (and its client certificate) for the reload tests.
    fn root_and_client(name: &str) -> (String, CertificateDer<'static>) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_pem = params.self_signed(&ca_key).unwrap().pem();
        let issuer = rcgen::Issuer::new(params, ca_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["svc.example".to_string()]).unwrap();
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        (ca_pem, cert.der().clone())
    }

    /// A root removed from `client_ca_file` stops admitting its client
    /// certificates without a restart, also without `client_crl_files`: on
    /// new handshakes and on open connections.
    #[test]
    fn a_removed_client_root_is_no_longer_trusted() {
        let (root_a, client_a) = root_and_client("MARKER root A");
        let (root_b, client_b) = root_and_client("MARKER root B");
        let dir = std::env::temp_dir().join(format!("phurax-tls-roots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, format!("{root_a}{root_b}")).unwrap();
        let cfg = TlsConfig {
            client_ca_file: Some(ca.to_str().unwrap().to_string()),
            client_auth: ClientAuth::Require,
            ..TlsConfig::default()
        };
        let (verifier, revocation) = cfg
            .client_verifier_with_revocation(phurax_core::tls_provider())
            .unwrap();
        let verifier = verifier.unwrap();
        let verify =
            |c: &CertificateDer<'_>| verifier.verify_client_cert(c, &[], UnixTime::now()).is_ok();
        assert!(verify(&client_a) && verify(&client_b));
        let open_b = PeerCertificate::from_chain(
            std::slice::from_ref(&client_b),
            &revocation,
            revocation.generation(),
        )
        .unwrap();
        assert!(open_b.is_current());

        // The operator removes root B; the reload task (every reload_secs)
        // reads the bundle again.
        std::fs::write(&ca, &root_a).unwrap();
        revocation
            .0
            .as_ref()
            .expect("roots are reloaded")
            .reload_if_changed();
        assert!(verify(&client_a), "root A still admits its clients");
        assert!(!verify(&client_b), "root B was removed");
        assert!(!open_b.is_current(), "an open connection of root B ends");

        // A bundle that does not load keeps the current roots.
        std::fs::write(&ca, "MARKER not a bundle").unwrap();
        revocation.0.as_ref().unwrap().reload_if_changed();
        assert!(verify(&client_a) && !verify(&client_b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An intermediate that expires while a connection is open ends it, as
    /// a new handshake would refuse the chain, also when the CA and
    /// revocation files never change. Another certificate the client sent
    /// that is not in the path does not end it when it expires.
    #[test]
    fn an_expired_intermediate_ends_the_connection() {
        let ca_params = |name: &str, not_after| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
            params.not_after = not_after;
            params
        };
        let far = rcgen::date_time_ymd(2090, 1, 1);
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root_params = ca_params("MARKER root", far);
        let root_pem = root_params.self_signed(&root_key).unwrap().pem();
        let root = rcgen::Issuer::new(root_params, root_key);
        // The intermediate ends in 2040, the leaf only in 2050.
        let mid_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mid_params = ca_params("MARKER intermediate", rcgen::date_time_ymd(2040, 1, 1));
        let mid = mid_params.signed_by(&mid_key, &root).unwrap().der().clone();
        let mid_issuer = rcgen::Issuer::new(mid_params, mid_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["svc.example".to_string()]).unwrap();
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        leaf.not_after = rcgen::date_time_ymd(2050, 1, 1);
        let leaf = leaf.signed_by(&key, &mid_issuer).unwrap().der().clone();
        // Not in the path: an unrelated CA certificate that ends in 2035.
        let extra_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let extra = ca_params("MARKER unrelated", rcgen::date_time_ymd(2035, 1, 1))
            .self_signed(&extra_key)
            .unwrap()
            .der()
            .clone();

        let dir = std::env::temp_dir().join(format!("phurax-tls-mid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, root_pem).unwrap();
        let cfg = TlsConfig {
            client_ca_file: Some(ca.to_str().unwrap().to_string()),
            client_auth: ClientAuth::Require,
            ..TlsConfig::default()
        };
        let (_, revocation) = cfg
            .client_verifier_with_revocation(phurax_core::tls_provider())
            .unwrap();
        let open =
            PeerCertificate::from_chain(&[leaf, extra, mid], &revocation, revocation.generation())
                .unwrap();
        let at = |y: u64| std::time::UNIX_EPOCH + Duration::from_secs((y - 1970) * 31_556_952);
        assert!(open.is_current_at(SystemTime::now()));
        assert!(
            open.is_current_at(at(2037)),
            "the unrelated certificate is not in the path"
        );
        assert!(
            !open.is_current_at(at(2041)),
            "the intermediate has expired"
        );
        assert!(
            !open.is_current_at(SystemTime::now()),
            "the connection stays refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-003: with `client_crl_files`, the whole chain is checked: a client
    /// certificate under an intermediate its root's list revokes is refused
    /// (in new handshakes and, after a reload, on open connections). The
    /// leaf rules stay: a revoked leaf is refused, and so is a leaf whose
    /// issuer has no list. A setup with only the leaf issuer's list keeps
    /// working: an intermediate without a list from its issuer passes.
    #[test]
    fn a_revoked_intermediate_is_refused() {
        let ca_params = |name: &str, serial: u64| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            params.serial_number = Some(rcgen::SerialNumber::from(serial));
            params
        };
        let crl = |issuer: &rcgen::Issuer<'_, rcgen::KeyPair>, revoked: &[u64]| {
            rcgen::CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2024, 1, 1),
                next_update: rcgen::date_time_ymd(2099, 1, 1),
                crl_number: rcgen::SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: revoked
                    .iter()
                    .map(|serial| rcgen::RevokedCertParams {
                        serial_number: rcgen::SerialNumber::from(*serial),
                        revocation_time: rcgen::date_time_ymd(2024, 1, 1),
                        reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                        invalidity_date: None,
                    })
                    .collect(),
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(issuer)
            .unwrap()
            .pem()
            .unwrap()
        };
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root_params = ca_params("MARKER root", 1);
        let root_pem = root_params.self_signed(&root_key).unwrap().pem();
        let root = rcgen::Issuer::new(root_params, root_key);
        let mid_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mid_params = ca_params("MARKER intermediate", 0x42);
        let mid = mid_params.signed_by(&mid_key, &root).unwrap().der().clone();
        let mid_issuer = rcgen::Issuer::new(mid_params, mid_key);
        let leaf = |serial: u64| {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut p = rcgen::CertificateParams::new(vec!["svc.example".to_string()]).unwrap();
            p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            p.serial_number = Some(rcgen::SerialNumber::from(serial));
            p.signed_by(&key, &mid_issuer).unwrap().der().clone()
        };
        let (valid, revoked) = (leaf(7), leaf(666));

        let dir = std::env::temp_dir().join(format!("phurax-tls-chain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, &root_pem).unwrap();
        let (mid_crl, root_crl) = (dir.join("mid.crl"), dir.join("root.crl"));
        std::fs::write(&mid_crl, crl(&mid_issuer, &[666])).unwrap();
        let setup = |files: &[&std::path::Path]| {
            let cfg = TlsConfig {
                client_ca_file: Some(ca.to_str().unwrap().to_string()),
                client_auth: ClientAuth::Require,
                client_crl_files: files
                    .iter()
                    .map(|f| f.to_str().unwrap().to_string())
                    .collect(),
                ..TlsConfig::default()
            };
            let (verifier, revocation) = cfg
                .client_verifier_with_revocation(phurax_core::tls_provider())
                .unwrap();
            (verifier.unwrap(), revocation)
        };
        let verify = |v: &Arc<dyn ClientCertVerifier>, leaf: &CertificateDer<'_>| {
            v.verify_client_cert(leaf, std::slice::from_ref(&mid), UnixTime::now())
                .is_ok()
        };

        // Only the leaf issuer's list (an existing setup): still works.
        let (v, _) = setup(&[&mid_crl]);
        assert!(verify(&v, &valid), "a leaf-only list setup broke");
        assert!(!verify(&v, &revoked), "a revoked leaf passed");

        // The root's list does not revoke the intermediate: valid chain.
        std::fs::write(&root_crl, crl(&root, &[])).unwrap();
        let (v, revocation) = setup(&[&mid_crl, &root_crl]);
        assert!(verify(&v, &valid), "a valid chain was refused");
        assert!(!verify(&v, &revoked), "a revoked leaf passed");
        let open = PeerCertificate::from_chain(
            &[valid.clone(), mid.clone()],
            &revocation,
            revocation.generation(),
        )
        .unwrap();
        assert!(open.is_current());

        // The root revokes the intermediate: refused, also on the open
        // connection once the list is read again.
        std::fs::write(&root_crl, crl(&root, &[0x42])).unwrap();
        revocation.0.as_ref().unwrap().reload_if_changed();
        assert!(
            !verify(&v, &valid),
            "a leaf under a revoked intermediate passed"
        );
        assert!(!open.is_current(), "the open connection kept going");
        let (v, _) = setup(&[&mid_crl, &root_crl]);
        assert!(
            !verify(&v, &valid),
            "a leaf under a revoked intermediate passed"
        );

        // No list for the leaf's issuer: refused as before, even though the
        // root's list vouches for the intermediate.
        std::fs::write(&root_crl, crl(&root, &[])).unwrap();
        let (v, _) = setup(&[&root_crl]);
        assert!(
            !verify(&v, &valid),
            "a leaf without a list for its issuer passed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The resolver of another listener (HTTP/3) reads a rotated pair
    /// again and keeps the old one when the new pair is broken; its errors
    /// name its own section.
    #[tokio::test]
    async fn a_watched_certificate_is_read_again() {
        let pair = || {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let params = rcgen::CertificateParams::new(vec!["svc.example".to_string()]).unwrap();
            let cert = params.self_signed(&key).unwrap();
            (cert.pem(), key.serialize_pem(), cert.der().clone())
        };
        let dir = std::env::temp_dir().join(format!("phurax-tls-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("tls.crt"), dir.join("tls.key"));
        let (a_pem, a_key, a_der) = pair();
        std::fs::write(&cert, a_pem).unwrap();
        std::fs::write(&key, a_key).unwrap();
        let r = Reloading::watched(
            cert.clone(),
            key.clone(),
            phurax_core::tls_provider(),
            "server.http3",
            Duration::from_secs(3600),
        )
        .unwrap();
        let leaf = || r.current.read().unwrap().0.cert[0].clone();
        assert_eq!(leaf(), a_der);
        let (b_pem, b_key, b_der) = pair();
        std::fs::write(&cert, b_pem).unwrap();
        std::fs::write(&key, b_key).unwrap();
        r.reload_if_changed();
        assert_eq!(leaf(), b_der, "the rotated pair is served");
        std::fs::write(&key, "MARKER not a key").unwrap();
        r.reload_if_changed();
        assert_eq!(leaf(), b_der, "a broken pair keeps the old one");
        let err = Reloading::new(cert, key, phurax_core::tls_provider(), "server.http3")
            .unwrap_err()
            .to_string();
        assert!(err.contains("server.http3.key_file"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expired_certificate_is_no_longer_current() {
        let expired = PeerCertificate::for_tests(outline(0x17, "200101000000Z", true));
        assert!(!expired.is_current());
        let valid = PeerCertificate::for_tests(outline(0x18, "20510101000000Z", true));
        assert!(valid.is_current());
        assert_eq!(
            valid.not_after(),
            std::time::UNIX_EPOCH.checked_add(Duration::from_secs(2_556_144_000))
        );
    }

    /// Requests of a connection whose certificate ended are refused, on
    /// every HTTP version; HTTP/1.1 connections are closed after the answer.
    #[tokio::test]
    async fn requests_with_an_ended_certificate_are_refused() {
        let router = Router::new()
            .route("/", phurax_http::routing::get(|| async { "ok" }))
            .layer(phurax_http::middleware::from_fn(refuse_ended_certificate));
        let send = |peer: Option<PeerCertificate>, version: phurax_http::http::Version| {
            let router = router.clone();
            async move {
                let mut req = phurax_http::http::Request::builder()
                    .uri("/")
                    .version(version)
                    .body(phurax_http::body::Body::empty())
                    .unwrap();
                if let Some(peer) = peer {
                    req.extensions_mut().insert(peer);
                }
                router.oneshot(req).await.unwrap()
            }
        };
        let expired = PeerCertificate::for_tests(outline(0x17, "200101000000Z", true));
        let valid = PeerCertificate::for_tests(outline(0x18, "20510101000000Z", true));
        let res = send(Some(expired.clone()), phurax_http::http::Version::HTTP_11).await;
        assert_eq!(res.status(), 401);
        assert_eq!(res.headers()["connection"], "close");
        for version in [
            phurax_http::http::Version::HTTP_2,
            phurax_http::http::Version::HTTP_3,
        ] {
            let res = send(Some(expired.clone()), version).await;
            assert_eq!(res.status(), 401);
            assert!(res.headers().get("connection").is_none());
        }
        assert_eq!(
            send(Some(valid), phurax_http::http::Version::HTTP_2)
                .await
                .status(),
            200
        );
        assert_eq!(
            send(None, phurax_http::http::Version::HTTP_11)
                .await
                .status(),
            200
        );
    }
}

//! TLS and mTLS end to end with ML-DSA-65 certificates: an internal CA,
//! a server certificate, client certificates that map to principals, and the
//! attacks that must fail (no certificate, a certificate from another CA, an
//! unknown client, a client certificate presented next to a bearer token).

use std::path::PathBuf;
use std::sync::Arc;

use phurax::prelude::*;
use phurax::testing::TestApp;
use rustls::pki_types::pem::PemObject;

#[service]
struct Invoices;

#[controller("/invoices")]
impl Invoices {
    #[get("/")]
    #[roles_allowed("service")]
    async fn list(&self, principal: Principal) -> Result<String> {
        Ok(principal.subject)
    }

    #[get("/health")]
    #[permit_all]
    async fn health(&self) -> Result<String> {
        Ok("ok".into())
    }

    #[post("/")]
    #[roles_allowed("service")]
    async fn create(&self, principal: Principal) -> Result<String> {
        Ok(format!("created by {}", principal.subject))
    }
}

struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

fn ca(name: &str) -> Ca {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let cert = params.self_signed(&key).unwrap();
    let pem = cert.pem();
    let issuer = rcgen::Issuer::new(params, key);
    Ca { issuer, pem }
}

/// A leaf certificate and its key (PEM) for `name`.
fn leaf(ca: &Ca, name: &str, client: bool) -> (String, String) {
    leaf_with_serial(ca, name, client, None)
}

fn leaf_with_serial(ca: &Ca, name: &str, client: bool, serial: Option<u64>) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.serial_number = serial.map(rcgen::SerialNumber::from);
    params.extended_key_usages = vec![if client {
        rcgen::ExtendedKeyUsagePurpose::ClientAuth
    } else {
        rcgen::ExtendedKeyUsagePurpose::ServerAuth
    }];
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn dir() -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("phurax-mtls-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Setup {
    app: TestApp,
    ca: Ca,
}

async fn start(client_auth: &str) -> Setup {
    start_with(client_auth, |_, _| Vec::new()).await
}

/// Like [`start`], with further settings made from the CA and a directory.
async fn start_with(
    client_auth: &str,
    extra: impl FnOnce(&Ca, &std::path::Path) -> Vec<(&'static str, String)>,
) -> Setup {
    let ca = ca("phurax test CA");
    let (cert, key) = leaf(&ca, "localhost", false);
    let dir = dir();
    let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
    std::fs::write(dir.join("tls.crt"), &cert).unwrap();
    std::fs::write(dir.join("tls.key"), &key).unwrap();
    std::fs::write(dir.join("ca.crt"), &ca.pem).unwrap();
    let mut b = Phurax::builder();
    for (k, v) in extra(&ca, &dir) {
        b = b.set(k, vec![v]);
    }
    let b = b
        .set("server.tls.cert_file", path("tls.crt"))
        .set("server.tls.key_file", path("tls.key"))
        .set("server.tls.client_ca_file", path("ca.crt"))
        .set("server.tls.client_auth", client_auth)
        .set("auth.mtls.clients.billing.name", "billing.shop.internal")
        .set("auth.mtls.clients.billing.roles", vec!["service"]);
    Setup {
        app: TestApp::start_with(b).await,
        ca,
    }
}

fn client(setup: &Setup, identity: Option<(String, String)>) -> reqwest::Client {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls::pki_types::CertificateDer::pem_slice_iter(setup.ca.pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots);
    let config = match identity {
        None => builder.with_no_client_auth(),
        Some((cert, key)) => {
            let chain = rustls::pki_types::CertificateDer::pem_slice_iter(cert.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        }
    };
    reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .build()
        .unwrap()
}

fn url(setup: &Setup, path: &str) -> String {
    format!("https://localhost:{}{path}", setup.app.addr().port())
}

#[tokio::test]
async fn ml_dsa_client_certificates_become_principals() {
    let s = start("require").await;
    let billing = client(&s, Some(leaf(&s.ca, "billing.shop.internal", true)));
    let res = billing.get(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "mtls:billing");

    // A valid certificate for a name that is not configured: anonymous, so
    // the access rule refuses it.
    let stranger = client(&s, Some(leaf(&s.ca, "reports.shop.internal", true)));
    let res = stranger.get(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.status(), 401);
    let res = stranger
        .get(url(&s, "/invoices/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // A bearer token next to the certificate: the certificate grants
    // nothing; the (invalid) token is judged on its own.
    let res = billing
        .get(url(&s, "/invoices"))
        .bearer_auth("not-a-token")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
}

#[tokio::test]
async fn the_handshake_refuses_missing_and_foreign_certificates() {
    let s = start("require").await;
    assert!(
        client(&s, None)
            .get(url(&s, "/invoices/health"))
            .send()
            .await
            .is_err()
    );

    // Same name, issued by another CA.
    let other = ca("attacker CA");
    let forged = client(&s, Some(leaf(&other, "billing.shop.internal", true)));
    assert!(forged.get(url(&s, "/invoices")).send().await.is_err());

    // Plain HTTP to the TLS port gets no response.
    assert!(reqwest::get(s.app.url("/invoices/health")).await.is_err());
}

#[tokio::test]
async fn optional_client_auth_lets_anonymous_callers_in() {
    let s = start("optional").await;
    let anonymous = client(&s, None);
    let res = anonymous
        .get(url(&s, "/invoices/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let res = anonymous.get(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.status(), 401);
    let billing = client(&s, Some(leaf(&s.ca, "billing.shop.internal", true)));
    let res = billing.get(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.status(), 200);
}

/// The path `[rest_clients.<name>.tls]` takes: reqwest's own PEM identity.
#[tokio::test]
async fn rest_client_identities_work_with_ml_dsa_keys() {
    let s = start("require").await;
    let (cert, key) = leaf(&s.ca, "billing.shop.internal", true);
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(s.ca.pem.as_bytes()).unwrap()])
        .identity(reqwest::Identity::from_pem(format!("{cert}{key}").as_bytes()).unwrap())
        .build()
        .unwrap();
    let res = client.get(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.text().await.unwrap(), "mtls:billing");
}

/// A revoked client certificate fails the handshake; others still work.
#[tokio::test]
async fn revoked_client_certificates_are_refused() {
    let s = start_with("require", |ca, dir| {
        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2024, 1, 1),
            next_update: rcgen::date_time_ymd(2099, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(666u64),
                revocation_time: rcgen::date_time_ymd(2024, 1, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&ca.issuer)
        .unwrap();
        std::fs::write(dir.join("ca.crl"), crl.pem().unwrap()).unwrap();
        vec![(
            "server.tls.client_crl_files",
            dir.join("ca.crl").to_str().unwrap().to_string(),
        )]
    })
    .await;
    let revoked = client(
        &s,
        Some(leaf_with_serial(
            &s.ca,
            "billing.shop.internal",
            true,
            Some(666),
        )),
    );
    assert!(revoked.get(url(&s, "/invoices")).send().await.is_err());
    let valid = client(
        &s,
        Some(leaf_with_serial(
            &s.ca,
            "billing.shop.internal",
            true,
            Some(7),
        )),
    );
    let res = valid.get(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.text().await.unwrap(), "mtls:billing");
}

fn crl_pem(ca: &Ca, next_update: (i32, u8, u8), revoked: &[u64]) -> String {
    rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2024, 1, 1),
        next_update: rcgen::date_time_ymd(next_update.0, next_update.1, next_update.2),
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
    .signed_by(&ca.issuer)
    .unwrap()
    .pem()
    .unwrap()
}

/// An expired revocation list no longer vouches for any certificate.
#[tokio::test]
async fn an_expired_revocation_list_refuses_client_certificates() {
    let s = start_with("require", |ca, dir| {
        std::fs::write(dir.join("ca.crl"), crl_pem(ca, (2024, 6, 1), &[666])).unwrap();
        vec![(
            "server.tls.client_crl_files",
            dir.join("ca.crl").to_str().unwrap().to_string(),
        )]
    })
    .await;
    let valid = client(
        &s,
        Some(leaf_with_serial(
            &s.ca,
            "billing.shop.internal",
            true,
            Some(7),
        )),
    );
    assert!(valid.get(url(&s, "/invoices")).send().await.is_err());
}

/// A certificate revoked after start is refused once the new list is on
/// disk, without a restart.
#[tokio::test]
async fn a_changed_revocation_list_is_read_again() {
    let ca = ca("phurax test CA");
    let (cert, key) = leaf(&ca, "localhost", false);
    let dir = dir();
    let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
    std::fs::write(dir.join("tls.crt"), &cert).unwrap();
    std::fs::write(dir.join("tls.key"), &key).unwrap();
    std::fs::write(dir.join("ca.crt"), &ca.pem).unwrap();
    std::fs::write(dir.join("ca.crl"), crl_pem(&ca, (2099, 1, 1), &[])).unwrap();
    let b = Phurax::builder()
        .set("server.tls.cert_file", path("tls.crt"))
        .set("server.tls.key_file", path("tls.key"))
        .set("server.tls.client_ca_file", path("ca.crt"))
        .set("server.tls.client_auth", "require")
        .set("server.tls.client_crl_files", vec![path("ca.crl")])
        .set("server.tls.reload_secs", 1)
        .set("auth.mtls.clients.billing.name", "billing.shop.internal")
        .set("auth.mtls.clients.billing.roles", vec!["service"]);
    let s = Setup {
        app: TestApp::start_with(b).await,
        ca,
    };
    let identity = leaf_with_serial(&s.ca, "billing.shop.internal", true, Some(666));
    let res = client(&s, Some(identity.clone()))
        .get(url(&s, "/invoices"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text().await.unwrap(), "mtls:billing");
    std::fs::write(dir.join("ca.crl"), crl_pem(&s.ca, (2099, 1, 1), &[666])).unwrap();
    let mut refused = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        if client(&s, Some(identity.clone()))
            .get(url(&s, "/invoices"))
            .send()
            .await
            .is_err()
        {
            refused = true;
            break;
        }
    }
    assert!(refused, "the new revocation list was not loaded");
}

/// A client that keeps its TLS session and reconnects does not keep a
/// certificate the reloaded revocation list revoked: the server does not
/// resume sessions when it checks client certificates, so every connection
/// is verified again.
#[tokio::test]
async fn a_resumed_session_does_not_outlive_a_revocation() {
    let ca = ca("phurax test CA");
    let (cert, key) = leaf(&ca, "localhost", false);
    let dir = dir();
    let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
    std::fs::write(dir.join("tls.crt"), &cert).unwrap();
    std::fs::write(dir.join("tls.key"), &key).unwrap();
    std::fs::write(dir.join("ca.crt"), &ca.pem).unwrap();
    std::fs::write(dir.join("ca.crl"), crl_pem(&ca, (2099, 1, 1), &[])).unwrap();
    let b = Phurax::builder()
        .set("server.tls.cert_file", path("tls.crt"))
        .set("server.tls.key_file", path("tls.key"))
        .set("server.tls.client_ca_file", path("ca.crt"))
        .set("server.tls.client_auth", "require")
        .set("server.tls.client_crl_files", vec![path("ca.crl")])
        .set("server.tls.reload_secs", 1)
        .set("auth.mtls.clients.billing.name", "billing.shop.internal")
        .set("auth.mtls.clients.billing.roles", vec!["service"]);
    let s = Setup {
        app: TestApp::start_with(b).await,
        ca,
    };
    let identity = leaf_with_serial(&s.ca, "billing.shop.internal", true, Some(666));
    // One client for the whole test (it keeps its session cache), but a new
    // connection per request.
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls::pki_types::CertificateDer::pem_slice_iter(s.ca.pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let chain = rustls::pki_types::CertificateDer::pem_slice_iter(identity.0.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(identity.1.as_bytes()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .unwrap();
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(config)
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    for _ in 0..2 {
        let res = client.get(url(&s, "/invoices")).send().await.unwrap();
        assert_eq!(res.text().await.unwrap(), "mtls:billing");
    }
    std::fs::write(dir.join("ca.crl"), crl_pem(&s.ca, (2099, 1, 1), &[666])).unwrap();
    // A fresh client sees the new list once it is loaded.
    let mut loaded = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        if client_fresh_refused(&s, &identity).await {
            loaded = true;
            break;
        }
    }
    assert!(loaded, "the new revocation list was not loaded");
    // The client with the old session must be refused too.
    for _ in 0..3 {
        let res = client.get(url(&s, "/invoices")).send().await;
        match res {
            Err(_) => {}
            Ok(res) => panic!(
                "a revoked certificate still authenticated through a resumed session: {}",
                res.text().await.unwrap_or_default()
            ),
        }
    }
}

async fn client_fresh_refused(s: &Setup, identity: &(String, String)) -> bool {
    client(s, Some(identity.clone()))
        .get(url(s, "/invoices"))
        .send()
        .await
        .is_err()
}

/// A list replaced with a copy that keeps an older modification time
/// (`cp -p`, `rsync -t`), next to a CA file with a newer one, is read again
/// too: changes are told by content, not by the newest mtime.
#[tokio::test]
async fn a_replaced_revocation_list_with_an_old_mtime_is_read_again() {
    let ca = ca("phurax test CA");
    let (cert, key) = leaf(&ca, "localhost", false);
    let dir = dir();
    let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
    let set_mtime = |f: &str, t: std::time::SystemTime| {
        std::fs::File::options()
            .write(true)
            .open(dir.join(f))
            .unwrap()
            .set_modified(t)
            .unwrap();
    };
    let now = std::time::SystemTime::now();
    std::fs::write(dir.join("tls.crt"), &cert).unwrap();
    std::fs::write(dir.join("tls.key"), &key).unwrap();
    std::fs::write(dir.join("ca.crt"), &ca.pem).unwrap();
    std::fs::write(dir.join("ca.crl"), crl_pem(&ca, (2099, 1, 1), &[])).unwrap();
    // The CA bundle was touched last (a later deploy step).
    set_mtime("ca.crt", now + std::time::Duration::from_secs(3600));
    set_mtime("ca.crl", now - std::time::Duration::from_secs(3600));
    let b = Phurax::builder()
        .set("server.tls.cert_file", path("tls.crt"))
        .set("server.tls.key_file", path("tls.key"))
        .set("server.tls.client_ca_file", path("ca.crt"))
        .set("server.tls.client_auth", "require")
        .set("server.tls.client_crl_files", vec![path("ca.crl")])
        .set("server.tls.reload_secs", 1)
        .set("auth.mtls.clients.billing.name", "billing.shop.internal")
        .set("auth.mtls.clients.billing.roles", vec!["service"]);
    let s = Setup {
        app: TestApp::start_with(b).await,
        ca,
    };
    let identity = leaf_with_serial(&s.ca, "billing.shop.internal", true, Some(666));
    let res = client(&s, Some(identity.clone()))
        .get(url(&s, "/invoices"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text().await.unwrap(), "mtls:billing");
    // The new list, its modification time kept from the source.
    std::fs::write(dir.join("ca.crl"), crl_pem(&s.ca, (2099, 1, 1), &[666])).unwrap();
    set_mtime("ca.crl", now - std::time::Duration::from_secs(1800));
    let mut refused = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        if client(&s, Some(identity.clone()))
            .get(url(&s, "/invoices"))
            .send()
            .await
            .is_err()
        {
            refused = true;
            break;
        }
    }
    assert!(refused, "the replaced revocation list was not loaded");
}

/// An expired list refuses the certificates of its issuer only: those of
/// another CA with a current list still pass.
#[tokio::test]
async fn an_expired_revocation_list_refuses_only_its_issuer() {
    let a = ca("phurax test CA");
    let b = ca("phurax second CA");
    let (cert, key) = leaf(&a, "localhost", false);
    let dir = dir();
    let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
    std::fs::write(dir.join("tls.crt"), &cert).unwrap();
    std::fs::write(dir.join("tls.key"), &key).unwrap();
    std::fs::write(dir.join("ca.crt"), format!("{}{}", a.pem, b.pem)).unwrap();
    std::fs::write(dir.join("a.crl"), crl_pem(&a, (2024, 6, 1), &[])).unwrap();
    std::fs::write(dir.join("b.crl"), crl_pem(&b, (2099, 1, 1), &[])).unwrap();
    let builder = Phurax::builder()
        .set("server.tls.cert_file", path("tls.crt"))
        .set("server.tls.key_file", path("tls.key"))
        .set("server.tls.client_ca_file", path("ca.crt"))
        .set("server.tls.client_auth", "require")
        .set(
            "server.tls.client_crl_files",
            vec![path("a.crl"), path("b.crl")],
        )
        .set("auth.mtls.clients.billing.name", "billing.shop.internal")
        .set("auth.mtls.clients.billing.roles", vec!["service"]);
    let s = Setup {
        app: TestApp::start_with(builder).await,
        ca: a,
    };
    let of_a = leaf_with_serial(&s.ca, "billing.shop.internal", true, Some(7));
    let of_b = leaf_with_serial(&b, "billing.shop.internal", true, Some(8));
    assert!(
        client(&s, Some(of_a))
            .get(url(&s, "/invoices"))
            .send()
            .await
            .is_err(),
        "the expired list's issuer is refused"
    );
    assert!(
        client(&s, Some(of_b))
            .get(url(&s, "/invoices"))
            .send()
            .await
            .is_ok(),
        "another issuer with a current list passes"
    );
}

/// A browser holding a client certificate cannot be made to change things
/// from another site; services (no browser headers) can.
#[tokio::test]
async fn cross_site_requests_with_a_client_certificate_are_refused() {
    let s = start("require").await;
    let billing = client(&s, Some(leaf(&s.ca, "billing.shop.internal", true)));
    let res = billing
        .post(url(&s, "/invoices"))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    let res = billing
        .post(url(&s, "/invoices"))
        .header("origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
    let res = billing.post(url(&s, "/invoices")).send().await.unwrap();
    assert_eq!(res.text().await.unwrap(), "created by mtls:billing");
    let res = billing
        .post(url(&s, "/invoices"))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
}

//! `rediss://` follows `[network] post_quantum`: with `"require"` a Redis
//! server without a hybrid post-quantum key exchange is refused, one with it
//! agrees on X25519MLKEM768. The policy belongs to the process, so this file
//! is its own test binary.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax_core::{Config, NetworkConfig, Profile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;
use tokio_rustls::rustls::crypto::SupportedKxGroup;
use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

struct Server {
    port: u16,
    ca: std::path::PathBuf,
    groups: Arc<Mutex<Vec<String>>>,
}

/// A TLS server that offers only `kx_groups`, records the agreed group and
/// answers every command with an error (enough for the handshake).
async fn server(kx_groups: Vec<&'static dyn SupportedKxGroup>) -> Server {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test root ca");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ca = std::env::temp_dir().join(format!("phurax-redis-pq-{nanos}.pem"));
    std::fs::write(&ca, ca_cert.pem()).unwrap();
    let provider = rustls::crypto::CryptoProvider {
        kx_groups,
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let groups = Arc::new(Mutex::new(Vec::new()));
    let seen = groups.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if let Some(g) = tls.get_ref().1.negotiated_key_exchange_group() {
                    seen.lock().unwrap().push(format!("{:?}", g.name()));
                }
                let mut buf = [0u8; 1024];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 || tls.write_all(b"-ERR test server\r\n").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server { port, ca, groups }
}

async fn try_connect(server: &Server, net: &NetworkConfig) {
    let net = NetworkConfig {
        ca_certs: vec![server.ca.clone()],
        ..net.clone()
    };
    let client =
        phurax_redis::open_client(&format!("rediss://localhost:{}", server.port), &net).unwrap();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        client.get_multiplexed_async_connection(),
    )
    .await;
}

#[tokio::test]
async fn rediss_follows_the_post_quantum_policy() {
    let config =
        Config::from_toml_str("[network]\npost_quantum = \"require\"", Profile::Prod).unwrap();
    let net = NetworkConfig::load(&config).unwrap();
    net.install_tls().unwrap();

    // A classical server: the downgrade to X25519 is refused.
    let classical = server(vec![kx_group::X25519, kx_group::SECP256R1]).await;
    try_connect(&classical, &net).await;
    assert!(classical.groups.lock().unwrap().is_empty());

    // A server with the hybrid group.
    let hybrid = server(vec![kx_group::X25519, kx_group::X25519MLKEM768]).await;
    try_connect(&hybrid, &net).await;
    let groups = hybrid.groups.lock().unwrap().clone();
    assert!(!groups.is_empty(), "no handshake");
    assert!(groups.iter().all(|g| g == "X25519MLKEM768"), "{groups:?}");
}

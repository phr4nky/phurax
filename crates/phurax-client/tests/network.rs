//! REST clients in a corporate network: an egress proxy and an internal
//! certificate authority from `[network]`.

mod support;

use std::sync::{Arc, Mutex};

use phurax_client::{ClientConfig, RestClient, clients_from_config};
use phurax_core::{Config, NetworkConfig, Profile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An HTTP proxy that answers every request itself with `via proxy` and
/// records the request lines it saw.
async fn proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let record = record.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut read = 0;
                while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                    match tcp.read(&mut buf[read..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read += n,
                    }
                }
                let head = String::from_utf8_lossy(&buf[..read]).to_string();
                record
                    .lock()
                    .unwrap()
                    .push(head.lines().next().unwrap_or_default().to_string());
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nvia proxy",
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

fn network(proxy_port: u16) -> NetworkConfig {
    NetworkConfig {
        proxy: Some(format!("http://127.0.0.1:{proxy_port}")),
        ..Default::default()
    }
}

fn partner(proxied: bool) -> ClientConfig {
    ClientConfig {
        // `.invalid` never resolves: an answer proves the proxy was asked.
        base_url: Some("http://api.partner.invalid/v1".into()),
        proxy: proxied.then_some(true),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_client_that_asks_for_it_goes_through_the_proxy() {
    let (port, seen) = proxy().await;
    let client =
        RestClient::with_network("partner", &partner(true), Profile::Test, &network(port)).unwrap();
    let res = client.get("/me").send().await.unwrap();
    assert_eq!(res.text(), "via proxy");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        ["GET http://api.partner.invalid/v1/me HTTP/1.1"]
    );
}

#[tokio::test]
async fn other_clients_never_use_the_proxy() {
    let (port, seen) = proxy().await;
    let client =
        RestClient::with_network("partner", &partner(false), Profile::Test, &network(port))
            .unwrap();
    // Direct, so the name must resolve here, and it does not.
    assert!(client.get("/me").send().await.is_err());
    assert!(seen.lock().unwrap().is_empty());
}

/// Behind a proxy the resolver no longer sees the target, so a proxied
/// client must not be steerable to other destinations.
#[tokio::test]
async fn a_proxied_client_cannot_be_sent_elsewhere() {
    let (port, seen) = proxy().await;
    let mut cfg = partner(true);
    cfg.allowed_hosts = Some(vec!["cdn.partner.invalid".into(), "10.0.0.5".into()]);
    let client = RestClient::with_network("partner", &cfg, Profile::Test, &network(port)).unwrap();
    for target in [
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8080/admin",
        "http://evil.example/",
        "//evil.example/x",
        // Listed, but an internal address literal stays refused.
        "http://10.0.0.5/",
    ] {
        let Err(err) = client.get(target).send().await else {
            panic!("{target} was not refused");
        };
        assert_eq!(err.status().as_u16(), 400, "{target}");
    }
    assert!(seen.lock().unwrap().is_empty(), "{seen:?}");
    // A listed host is fine.
    let res = client.get("http://cdn.partner.invalid/logo").send().await;
    assert_eq!(res.unwrap().text(), "via proxy");
}

#[test]
fn the_proxy_option_is_checked() {
    let net = network(3128);
    let direct = NetworkConfig::default();
    let no_base = ClientConfig {
        proxy: Some(true),
        ..Default::default()
    };
    for (cfg, net, needle) in [
        (partner(true), &direct, "set [network] proxy"),
        (no_base, &net, "proxy = true needs base_url"),
    ] {
        let msg = RestClient::with_network("partner", &cfg, Profile::Prod, net)
            .err()
            .expect(needle)
            .to_string();
        assert!(msg.contains(needle), "{msg}");
    }
    let config = Config::from_toml_str(
        "[network]\nproxy = \"http://proxy.corp:3128\"\n[rest_client]\nproxy = true",
        Profile::Test,
    )
    .unwrap();
    let msg = clients_from_config(&config).err().unwrap().to_string();
    assert!(
        msg.contains("put proxy under [rest_clients.<name>]"),
        "{msg}"
    );
}

// ------------------------------------------------------- internal authority

/// A TLS server with a certificate of a private authority; returns its port
/// and the authority's PEM file.
async fn internal_server() -> (u16, std::path::PathBuf) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use tokio_rustls::rustls;

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "corp root ca");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let path = std::env::temp_dir().join(format!("phurax-corp-ca-{}.pem", std::process::id()));
    std::fs::write(&path, ca_cert.pem()).unwrap();

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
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
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let mut read = 0;
                while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf[read..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read += n,
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\nconnection: close\r\n\r\ninternal",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, path)
}

#[tokio::test]
async fn the_internal_authority_is_trusted_only_when_configured() {
    let (port, ca) = internal_server().await;
    let cfg = ClientConfig {
        base_url: Some(format!("https://localhost:{port}/")),
        ..Default::default()
    };
    let unknown = RestClient::new("erp", &cfg, Profile::Prod).unwrap();
    assert!(unknown.get("/").send().await.is_err());

    let net = NetworkConfig {
        ca_certs: vec![ca],
        ..Default::default()
    };
    let trusted = RestClient::with_network("erp", &cfg, Profile::Prod, &net).unwrap();
    assert_eq!(trusted.get("/").send().await.unwrap().text(), "internal");
}

/// By default connections offer the hybrid post-quantum key exchange first
/// and still reach servers without it.
#[tokio::test]
async fn post_quantum_key_exchange_is_preferred() {
    use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;
    let get = async |server: &support::TlsServer| {
        let cfg = ClientConfig {
            base_url: Some(format!("https://localhost:{}/", server.port)),
            ..Default::default()
        };
        let net = NetworkConfig {
            ca_certs: vec![server.ca.clone()],
            ..Default::default()
        };
        let client = RestClient::with_network("partner", &cfg, Profile::Prod, &net).unwrap();
        client.get("/").send().await.unwrap().text()
    };
    let hybrid = support::tls_server(vec![kx_group::X25519, kx_group::X25519MLKEM768]).await;
    assert_eq!(get(&hybrid).await, "ok");
    assert_eq!(*hybrid.groups.lock().unwrap(), ["X25519MLKEM768"]);

    let classical = support::tls_server(vec![kx_group::X25519]).await;
    assert_eq!(get(&classical).await, "ok");
    assert_eq!(*classical.groups.lock().unwrap(), ["X25519"]);
}

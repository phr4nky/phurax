//! `[network] post_quantum = "require"`: HTTP clients agree only on a
//! hybrid post-quantum key exchange, and a server that offers none is
//! refused instead of silently falling back to X25519.
//!
//! The policy belongs to the process, so this file is its own test binary.

mod support;

use phurax_client::{ClientConfig, RestClient};
use phurax_core::{Config, NetworkConfig, PostQuantum, Profile};
use tokio_rustls::rustls::crypto::aws_lc_rs::kx_group;

fn client(server: &support::TlsServer, net: &NetworkConfig) -> RestClient {
    let cfg = ClientConfig {
        base_url: Some(format!("https://localhost:{}/", server.port)),
        ..Default::default()
    };
    let net = NetworkConfig {
        ca_certs: vec![server.ca.clone()],
        ..net.clone()
    };
    RestClient::with_network("partner", &cfg, Profile::Prod, &net).unwrap()
}

#[tokio::test]
async fn require_refuses_servers_without_post_quantum_key_exchange() {
    let config =
        Config::from_toml_str("[network]\npost_quantum = \"require\"", Profile::Prod).unwrap();
    let net = NetworkConfig::load(&config).unwrap();
    assert_eq!(net.post_quantum, PostQuantum::Require);
    net.install_tls().unwrap();
    // The same policy again (a second application in the process) is fine.
    net.install_tls().unwrap();

    // A classical server: X25519 and P-256 only. The attack this stops is a
    // downgrade to a key exchange that a quantum computer can break later.
    let classical = support::tls_server(vec![kx_group::X25519, kx_group::SECP256R1]).await;
    let err = client(&classical, &net).get("/").send().await.unwrap_err();
    assert!(classical.groups.lock().unwrap().is_empty());
    drop(err);

    // A server with the hybrid group.
    let hybrid = support::tls_server(vec![kx_group::X25519, kx_group::X25519MLKEM768]).await;
    let reply = client(&hybrid, &net).get("/").send().await.unwrap();
    assert_eq!(reply.text(), "ok");
    assert_eq!(*hybrid.groups.lock().unwrap(), ["X25519MLKEM768"]);

    // Another policy in the same process is refused at startup, with the key.
    let prefer = NetworkConfig::default();
    let err = prefer.install_tls().unwrap_err().to_string();
    assert!(err.contains("network.post_quantum = \"prefer\""), "{err}");
}

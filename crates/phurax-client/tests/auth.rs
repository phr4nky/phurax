//! Outgoing authentication against real servers: an OAuth2 token endpoint
//! with an API behind it, and a TLS server that requires client
//! certificates.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use phurax_client::{ClientConfig, OAuth2Config, RestClient, TlsConfig, clients_from_config};
use phurax_core::Profile;
use phurax_http::Router;
use phurax_http::http::{HeaderMap, StatusCode};
use phurax_http::routing::{get, post};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ------------------------------------------------------------------ OAuth2

/// base64("orders:s3cr%2Bt"): id and secret are form-encoded before Basic.
const BASIC: &str = "Basic b3JkZXJzOnMzY3IlMkJ0";

#[derive(Default)]
struct Calls {
    token: AtomicUsize,
}

async fn servers(calls: Arc<Calls>) -> SocketAddr {
    let token_calls = calls.clone();
    let router = Router::new()
        .route(
            "/token",
            post(move |headers: HeaderMap, body: String| {
                let calls = token_calls.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let post_ok = body.contains("client_id=orders")
                        && body.contains("client_secret=s3cr%2Bt");
                    if auth != BASIC && !post_ok {
                        return (
                            StatusCode::UNAUTHORIZED,
                            r#"{"error":"invalid_client","error_description":"secret s3cr+t is wrong"}"#
                                .to_string(),
                        );
                    }
                    assert!(body.contains("grant_type=client_credentials"), "{body}");
                    assert!(body.contains("scope=payments%3Awrite"), "{body}");
                    // Slow enough that concurrent callers overlap.
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let n = calls.token.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::OK,
                        format!(
                            r#"{{"access_token":"tok-{n}","token_type":"bearer","expires_in":3600}}"#
                        ),
                    )
                }
            }),
        )
        .route(
            "/v1/me",
            get(|headers: HeaderMap| async move {
                headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("none")
                    .to_string()
            }),
        )
        .route(
            // Refuses the first token, as after a key rotation.
            "/v1/rotated",
            get(|headers: HeaderMap| async move {
                match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                    Some("Bearer tok-1") => (StatusCode::UNAUTHORIZED, String::new()),
                    Some(other) => (StatusCode::OK, other.to_string()),
                    None => (StatusCode::UNAUTHORIZED, String::new()),
                }
            }),
        )
        .route(
            "/v1/never",
            get(|| async { StatusCode::UNAUTHORIZED }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    addr
}

fn oauth_client(addr: SocketAddr, auth_method: &str, secret: &str) -> RestClient {
    let cfg = ClientConfig {
        base_url: Some(format!("http://127.0.0.1:{}/v1", addr.port())),
        allowed_hosts: Some(vec!["localhost".into()]),
        allow_private_networks: Some(true),
        oauth2: Some(OAuth2Config {
            token_url: format!("http://127.0.0.1:{}/token", addr.port()),
            client_id: "orders".into(),
            client_secret: secret.into(),
            scope: Some("payments:write".into()),
            auth_method: Some(auth_method.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    RestClient::new("payments", &cfg, Profile::Test).unwrap()
}

#[tokio::test]
async fn tokens_are_fetched_once_cached_and_renewed_after_401() {
    let calls = Arc::new(Calls::default());
    let addr = servers(calls.clone()).await;
    let client = oauth_client(addr, "basic", "s3cr+t");

    // Twenty concurrent first calls share one token request.
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let c = client.clone();
        tasks.push(tokio::spawn(async move {
            c.get("/me").send().await.unwrap().text()
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), "Bearer tok-1");
    }
    assert_eq!(calls.token.load(Ordering::SeqCst), 1);

    // A 401 drops the token; the request is repeated once with a new one.
    let res = client.get("/rotated").send().await.unwrap();
    assert_eq!(res.text(), "Bearer tok-2");
    assert_eq!(calls.token.load(Ordering::SeqCst), 2);
    assert_eq!(
        client.get("/me").send().await.unwrap().text(),
        "Bearer tok-2"
    );

    // Only once: a second 401 is the answer.
    let res = client.get("/never").send_raw().await.unwrap();
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(calls.token.load(Ordering::SeqCst), 3);

    // A caller's own Authorization header wins.
    let res = client.get("/me").bearer_auth("mine").send().await.unwrap();
    assert_eq!(res.text(), "Bearer mine");

    // Other origins (allowed_hosts) never see the token.
    let res = client
        .get(&format!("http://localhost:{}/v1/me", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text(), "none");
}

#[tokio::test]
async fn post_credentials_and_token_errors() {
    let calls = Arc::new(Calls::default());
    let addr = servers(calls.clone()).await;

    let client = oauth_client(addr, "post", "s3cr+t");
    assert_eq!(
        client.get("/me").send().await.unwrap().text(),
        "Bearer tok-1"
    );

    // A refused secret: 503 with the OAuth2 error code, never the
    // endpoint's description (it may echo credentials) or the secret.
    let wrong = oauth_client(addr, "basic", "hunter2");
    let err = wrong.get("/me").send().await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("invalid_client"), "{msg}");
    assert!(!msg.contains("s3cr") && !msg.contains("hunter2"), "{msg}");
    assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn oauth2_configuration_is_checked() {
    let with = |base: Option<&str>, o: OAuth2Config| {
        RestClient::new(
            "p",
            &ClientConfig {
                base_url: base.map(String::from),
                oauth2: Some(o),
                ..Default::default()
            },
            Profile::Prod,
        )
    };
    let good = OAuth2Config {
        token_url: "https://sso.example.com/token".into(),
        client_id: "c".into(),
        client_secret: "s".into(),
        ..Default::default()
    };
    assert!(with(Some("https://api.example.com"), good.clone()).is_ok());
    let errors = [
        (None, good.clone(), "needs base_url"),
        (
            Some("https://api.example.com"),
            OAuth2Config {
                token_url: "http://sso.example.com/token".into(),
                ..good.clone()
            },
            "plain http",
        ),
        (
            Some("https://api.example.com"),
            OAuth2Config {
                client_secret: String::new(),
                ..good.clone()
            },
            "client_secret is missing",
        ),
        (
            Some("https://api.example.com"),
            OAuth2Config {
                auth_method: Some("jwt".into()),
                ..good.clone()
            },
            "auth_method",
        ),
    ];
    for (base, cfg, needle) in errors {
        let msg = with(base, cfg).err().expect(needle).to_string();
        assert!(msg.contains(needle), "{msg}");
    }
}

// --------------------------------------------------------------------- mTLS

struct Pki {
    dir: std::path::PathBuf,
    server: tokio_rustls::TlsAcceptor,
}

fn pki(tag: &str) -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use tokio_rustls::rustls;

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "phurax test ca");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate().unwrap();
    let server_cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &ca)
        .unwrap();

    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_params
        .distinguished_name
        .push(DnType::CommonName, "orders");
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params.signed_by(&client_key, &ca).unwrap();

    let dir = std::env::temp_dir().join(format!("phurax-mtls-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.crt"), ca_cert.pem()).unwrap();
    std::fs::write(dir.join("tls.crt"), client_cert.pem()).unwrap();
    std::fs::write(dir.join("tls.key"), client_key.serialize_pem()).unwrap();
    std::fs::write(
        dir.join("combined.pem"),
        format!("{}{}", client_cert.pem(), client_key.serialize_pem()),
    )
    .unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(client_key_der(&server_key)),
        )
        .unwrap();
    Pki {
        dir,
        server: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
    }
}

fn client_key_der(
    key: &rcgen::KeyPair,
) -> tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer<'static> {
    key.serialize_der().into()
}

/// Answers every request that completed the mTLS handshake with `mtls-ok`.
async fn mtls_server(acceptor: tokio_rustls::TlsAcceptor) -> u16 {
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
                assert!(tls.get_ref().1.peer_certificates().is_some());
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
                        b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nmtls-ok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

fn mtls_client(port: u16, tls: TlsConfig) -> phurax_core::Result<RestClient> {
    RestClient::new(
        "bank",
        &ClientConfig {
            base_url: Some(format!("https://localhost:{port}/")),
            tls: Some(tls),
            ..Default::default()
        },
        Profile::Prod,
    )
}

#[tokio::test]
async fn client_certificates_for_mtls() {
    let pki = pki("clients");
    let port = mtls_server(pki.server.clone()).await;
    let path = |f: &str| Some(pki.dir.join(f).display().to_string());

    // Certificate and key in separate files, the internal CA trusted.
    let client = mtls_client(
        port,
        TlsConfig {
            client_cert: path("tls.crt"),
            client_key: path("tls.key"),
            ca_cert: path("ca.crt"),
        },
    )
    .unwrap();
    assert_eq!(client.get("/").send().await.unwrap().text(), "mtls-ok");

    // Both in one file.
    let combined = mtls_client(
        port,
        TlsConfig {
            client_cert: path("combined.pem"),
            client_key: None,
            ca_cert: path("ca.crt"),
        },
    )
    .unwrap();
    assert_eq!(combined.get("/").send().await.unwrap().text(), "mtls-ok");

    // Without a client certificate the server ends the handshake.
    let anonymous = mtls_client(
        port,
        TlsConfig {
            ca_cert: path("ca.crt"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(anonymous.get("/").send().await.is_err());

    // Without the CA the server is not trusted.
    let untrusting = mtls_client(
        port,
        TlsConfig {
            client_cert: path("tls.crt"),
            client_key: path("tls.key"),
            ca_cert: None,
        },
    )
    .unwrap();
    assert!(untrusting.get("/").send().await.is_err());

    // Configuration errors name the setting, never the key material.
    let missing = mtls_client(
        port,
        TlsConfig {
            client_cert: Some("/nonexistent/tls.crt".into()),
            ..Default::default()
        },
    )
    .err()
    .unwrap()
    .to_string();
    assert!(missing.contains("tls.client_cert"), "{missing}");
    let key_only = mtls_client(
        port,
        TlsConfig {
            client_key: path("tls.key"),
            ..Default::default()
        },
    )
    .err()
    .unwrap()
    .to_string();
    assert!(key_only.contains("needs tls.client_cert"), "{key_only}");
    let no_key = mtls_client(
        port,
        TlsConfig {
            client_cert: path("tls.crt"),
            ..Default::default()
        },
    )
    .err()
    .unwrap()
    .to_string();
    assert!(no_key.contains("tls.client_cert is not usable"), "{no_key}");
    assert!(!no_key.contains("PRIVATE KEY"), "{no_key}");
    std::fs::remove_dir_all(&pki.dir).unwrap();
}

/// K40/K41: a client certificate under `[rest_client.tls]` is presented by
/// the named clients, never by the default client, which reaches any host
/// (a host the caller names would learn the certificate).
#[tokio::test]
async fn the_default_client_presents_no_client_certificate() {
    let pki = pki("default");
    let port = mtls_server(pki.server.clone()).await;
    let path = |f: &str| pki.dir.join(f).display().to_string();
    let toml = format!(
        "[rest_client]\nallow_private_networks = true\n\
         [rest_client.tls]\nclient_cert = \"{}\"\nclient_key = \"{}\"\nca_cert = \"{}\"\n\
         [rest_clients.bank]\nbase_url = \"https://localhost:{port}/\"\n",
        path("tls.crt"),
        path("tls.key"),
        path("ca.crt"),
    );
    let clients =
        clients_from_config(&phurax_core::Config::from_toml_str(&toml, Profile::Prod).unwrap())
            .unwrap();
    let bank = clients.client("bank").unwrap();
    assert_eq!(bank.get("/").send().await.unwrap().text(), "mtls-ok");
    let default = clients.default_client();
    assert!(
        default
            .get(&format!("https://localhost:{port}/"))
            .send()
            .await
            .is_err()
    );
    std::fs::remove_dir_all(&pki.dir).unwrap();
}

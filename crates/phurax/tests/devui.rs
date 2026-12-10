//! The Dev UI: pages and JSON twins in `dev`, absent otherwise, secrets masked.

use phurax::prelude::*;
use phurax::{Config, Profile};

#[service]
struct Hello;

#[controller("/hello")]
impl Hello {
    #[get("/")]
    #[permit_all]
    async fn hello(&self) -> Result<String> {
        Ok("hi".into())
    }
}

const CONFIG: &str = r#"
[app]
greeting = "hello"
[db]
url = "postgres://app:hunter2@localhost/app"
[auth.oidc]
client_secret = "hunter3"
[otel]
endpoint = "http://collector:hunter4@otel.internal:4318"
metric_names = "prometheus"
"#;

async fn serve(profile: Profile) -> String {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str(CONFIG, profile).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    format!("http://{addr}")
}

async fn get(url: String) -> (u16, String) {
    let r = reqwest::get(url).await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[phurax::test]
async fn dev_ui_pages_and_json() {
    let base = serve(Profile::Dev).await;
    for page in [
        "",
        "/config",
        "/components",
        "/devservices",
        "/health",
        "/messaging",
        "/tools",
        "/ai",
        "/jobs",
        "/caches",
        "/outbox",
        "/otel",
        "/security",
    ] {
        let (status, body) = get(format!("{base}/q/dev{page}")).await;
        assert_eq!(status, 200, "/q/dev{page}");
        assert!(body.contains("href=\"/q/dev\""), "nav on /q/dev{page}");
    }
    let (_, index) = get(format!("{base}/q/dev/index.json")).await;
    let index: serde_json::Value = serde_json::from_str(&index).unwrap();
    assert_eq!(index["profile"], "dev");
    assert_eq!(index["endpoints"], 1);

    let (_, config) = get(format!("{base}/q/dev/config.json")).await;
    assert!(
        !config.contains("hunter2") && !config.contains("hunter3"),
        "{config}"
    );
    let config: serde_json::Value = serde_json::from_str(&config).unwrap();
    let prop = |k: &str| {
        config["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["key"] == k)
            .cloned()
            .unwrap()
    };
    assert_eq!(prop("app.greeting")["value"], "hello");
    assert_eq!(prop("app.greeting")["env"], "PHURAX_APP__GREETING");
    assert_eq!(prop("db.url")["value"], "postgres://app:***@localhost/app");
    assert_eq!(prop("auth.oidc.client_secret")["value"], "***");

    let (_, html) = get(format!("{base}/q/dev/config")).await;
    assert!(!html.contains("hunter2") && !html.contains("hunter3"));

    // OpenTelemetry: effective settings, the collector password masked.
    let (_, otel) = get(format!("{base}/q/dev/otel.json")).await;
    assert!(!otel.contains("hunter4"), "{otel}");
    let otel: serde_json::Value = serde_json::from_str(&otel).unwrap();
    assert_eq!(otel["endpoint"], "http://collector:***@otel.internal:4318");
    assert_eq!(otel["traces"], true);
    assert_eq!(otel["metric_names"], "prometheus");
    let (_, html) = get(format!("{base}/q/dev/otel")).await;
    assert!(!html.contains("hunter4"));
    // Outbox: no database and broker in this application.
    let (_, outbox) = get(format!("{base}/q/dev/outbox.json")).await;
    let outbox: serde_json::Value = serde_json::from_str(&outbox).unwrap();
    assert_eq!(outbox["available"], false);

    let (_, components) = get(format!("{base}/q/dev/components.json")).await;
    assert!(components.contains("devui::Hello"), "{components}");
}

#[phurax::test]
async fn no_dev_ui_outside_dev() {
    for profile in [Profile::Test, Profile::Prod] {
        let base = serve(profile).await;
        for page in ["/q/dev", "/q/dev/config.json", "/q/dev/security"] {
            let (status, _) = get(format!("{base}{page}")).await;
            assert_eq!(status, 404, "{page} in {profile}");
        }
    }
}

/// Serves the dev application with every request rewritten to come from
/// `peer`, as if the client sat elsewhere on the network.
async fn serve_as_peer(extra: &str, peer: &str) -> String {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let config = format!(
        "{CONFIG}[server]\nhost = \"0.0.0.0\"\n{extra}\n\
         [signed_urls.keys]\nk1 = \"aHVudGVyNS1odW50ZXI1LWh1bnRlcjUtaHVudGVyNSE=\"\n\
         [pagination.keys]\np1 = \"aHVudGVyNi1odW50ZXI2LWh1bnRlcjYtaHVudGVyNiE=\"\n"
    );
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str(&config, Profile::Dev).unwrap())
        .build()
        .await
        .unwrap();
    let peer: SocketAddr = peer.parse().unwrap();
    let router = app.router().layer(axum::middleware::from_fn(
        move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            req.extensions_mut().insert(ConnectInfo(peer));
            next.run(req).await
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    format!("http://{addr}")
}

#[phurax::test]
async fn dev_ui_refuses_network_clients_on_a_public_bind() {
    // `server.host = "0.0.0.0"`: the dev server is reachable from the network,
    // the Dev UI is not, even with a spoofed `Host: localhost`.
    let base = serve_as_peer("", "192.0.2.7:40000").await;
    let client = reqwest::Client::new();
    for page in [
        "/q/dev",
        "/q/dev/config.json",
        "/q/dev/mail.json",
        "/q/dev/security.json",
    ] {
        let res = client
            .get(format!("{base}{page}"))
            .header("host", "localhost")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 403, "{page}");
        let body = res.text().await.unwrap();
        assert!(body.contains("allow_remote"), "says how to open it: {body}");
    }
    // The application's own endpoints still answer.
    let (status, _) = get(format!("{base}/hello")).await;
    assert_eq!(status, 200);

    // A client on this machine gets the Dev UI, with key rings masked.
    let base = serve_as_peer("", "127.0.0.1:40000").await;
    let (status, config) = get(format!("{base}/q/dev/config.json")).await;
    assert_eq!(status, 200);
    assert!(
        !config.contains("aHVudGVyNS1") && !config.contains("aHVudGVyNi1"),
        "{config}"
    );
    let config: serde_json::Value = serde_json::from_str(&config).unwrap();
    for key in ["signed_urls.keys.k1", "pagination.keys.p1"] {
        let p = config["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["key"] == key)
            .cloned()
            .unwrap();
        assert_eq!(p["value"], "***", "{key}");
        assert!(
            p["fingerprint"].as_str().unwrap().starts_with("sha256:"),
            "{key}"
        );
    }

    // The explicit opt-out opens it to the network.
    let base = serve_as_peer("[devui]\nallow_remote = true\n", "192.0.2.7:40000").await;
    let (status, _) = get(format!("{base}/q/dev/config.json")).await;
    assert_eq!(status, 200);
}

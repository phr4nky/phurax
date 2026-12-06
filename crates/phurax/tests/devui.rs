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

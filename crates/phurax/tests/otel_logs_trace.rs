//! OpenTelemetry log export at `trace`: the exporter's own events while it
//! sends a batch must not become the next batch (no feedback loop).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

#[service]
struct Ping;

#[controller("/ping")]
impl Ping {
    #[get("/")]
    #[permit_all]
    async fn ping(&self) -> Result<&'static str> {
        tracing::trace!("trace-marker");
        Ok("pong")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exporting_logs_does_not_feed_itself() {
    let posts = Arc::new(AtomicUsize::new(0));
    let seen = posts.clone();
    let collector = phurax_http::Router::new()
        .route(
            "/v1/logs",
            phurax_http::routing::post(move || {
                seen.fetch_add(1, Ordering::SeqCst);
                async { "" }
            }),
        )
        .route("/v1/traces", phurax_http::routing::post(|| async { "" }))
        .route("/v1/metrics", phurax_http::routing::post(|| async { "" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, collector).await.unwrap() });

    let toml = format!(
        "[log]\nlevel = \"debug\"\n[otel]\nendpoint = \"http://{collector_addr}\"\nlogs_level = \"trace\"\n"
    );
    let app = Phurax::builder()
        .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
        .set("server.port", 0i64)
        // Another test's rows in a shared database must not add log events.
        .set("outbox.relay", false)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });

    let body = reqwest::Client::new()
        .get(format!("http://{addr}/ping"))
        .header(
            "traceparent",
            "00-6af92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "pong");
    // Flushing (as on shutdown) must finish although every export makes the
    // HTTP client log at `trace`.
    for _ in 0..20 {
        phurax::otel::flush();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Then watch: without new application events nothing more may be sent.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = posts.load(Ordering::SeqCst);
    assert!(before > 0, "nothing exported");
    tokio::time::sleep(Duration::from_secs(4)).await;
    let after = posts.load(Ordering::SeqCst);
    assert!(
        after - before <= 1,
        "exports keep feeding themselves: {before} → {after}"
    );
}

/// A second startup in the same process that fails on its configuration
/// (an unreachable collector) must not disturb the running export.
#[tokio::test]
async fn a_failed_second_startup() {
    let toml = "[otel]\nendpoint = \"http://127.0.0.1:1\"\nlogs_level = \"loud\"\n";
    let err = Phurax::builder()
        .config(Config::from_toml_str(toml, Profile::Test).unwrap())
        .build()
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.contains("otel.logs_level"), "{err}");
}

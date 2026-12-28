//! OpenTelemetry log export: log events reach the collector with the
//! request's trace id, below `logs_level` they are dropped, audit events
//! always go out and the exporter's own HTTP stack is never exported.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

#[service]
struct Orders;

#[controller("/orders")]
impl Orders {
    #[post("/{id}/ship")]
    #[permit_all]
    async fn ship(&self, id: u32) -> Result<()> {
        tracing::info!(order = id, "order-shipped-marker");
        tracing::debug!("debug-marker");
        tracing::info!(target: "phurax::audit", order = id, "audit-marker");
        tracing::warn!(target: "hyper", "excluded-marker");
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_events_are_exported_with_the_trace() {
    let logs: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = logs.clone();
    let collector = phurax_http::Router::new()
        .route(
            "/v1/logs",
            phurax_http::routing::post(move |body: phurax_http::body::Bytes| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push(body.to_vec());
                    ""
                }
            }),
        )
        .route("/v1/traces", phurax_http::routing::post(|| async { "" }))
        .route("/v1/metrics", phurax_http::routing::post(|| async { "" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, collector).await.unwrap() });

    let toml = format!(
        "[log]\nlevel = \"debug\"\n[otel]\nendpoint = \"http://{collector_addr}\"\nservice_name = \"logs-test\"\nlogs_level = \"info\"\n\
         # The test client (127.0.0.1) is the trusted proxy whose trace is continued.\n\
         [http.rate_limit]\ntrusted_proxies = [\"127.0.0.1\"]\n"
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

    let trace_id = "5af92f3577b34da6a3ce929d0e0e4736";
    let res = reqwest::Client::new()
        .post(format!("http://{addr}/orders/7/ship"))
        .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
        // The proxy names its hops (here only itself): the request started inside.
        .header("x-forwarded-for", "127.0.0.1")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 204);

    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    let mut exported = Vec::new();
    for _ in 0..50 {
        phurax::otel::flush();
        exported = logs.lock().unwrap().concat();
        if contains(&exported, b"audit-marker") && contains(&exported, b"order-shipped-marker") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        contains(&exported, b"order-shipped-marker"),
        "info event exported"
    );
    assert!(contains(&exported, b"audit-marker"), "audit event exported");
    assert!(contains(&exported, b"logs-test"), "service name");
    let id_bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&trace_id[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert!(contains(&exported, &id_bytes), "records carry the trace id");
    assert!(!contains(&exported, b"debug-marker"), "below logs_level");
    assert!(
        !contains(&exported, b"excluded-marker"),
        "exporter stack excluded"
    );
}

#[tokio::test]
async fn invalid_log_level_stops_the_startup() {
    let err = phurax_observability_check(
        "[otel]\nendpoint = \"http://127.0.0.1:1\"\nlogs_level = \"loud\"\n",
    )
    .await;
    assert!(err.contains("otel.logs_level"), "{err}");
}

async fn phurax_observability_check(toml: &str) -> String {
    Phurax::builder()
        .config(Config::from_toml_str(toml, Profile::Test).unwrap())
        .build()
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
}

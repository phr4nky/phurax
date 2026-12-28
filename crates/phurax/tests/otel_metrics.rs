//! OpenTelemetry metrics: framework and application metrics are exported
//! via OTLP and still served by Prometheus under /q/metrics.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

#[service]
struct Orders;

#[controller("/orders")]
impl Orders {
    #[post("/")]
    #[permit_all]
    async fn place(&self) -> Result<()> {
        phurax::metrics::counter!("orders_placed_total", "channel" => "web").increment(1);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_go_to_otlp_and_prometheus() {
    let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = bodies.clone();
    let collector = phurax_http::Router::new()
        .route(
            "/v1/metrics",
            phurax_http::routing::post(move |body: phurax_http::body::Bytes| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push(body.to_vec());
                    ""
                }
            }),
        )
        .route("/v1/traces", phurax_http::routing::post(|| async { "" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, collector).await.unwrap() });

    let toml = format!(
        "[otel]\nendpoint = \"http://{collector_addr}\"\nservice_name = \"metrics-test\"\nmetrics_interval_secs = 1\n"
    );
    let app = Phurax::builder()
        .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    #[cfg(feature = "rest-client")]
    let app_client = app.container().get::<RestClient>().await.unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });

    let client = reqwest::Client::new();
    for _ in 0..3 {
        let r = client
            .post(format!("http://{addr}/orders"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 204);
    }

    // A REST call to an internal address is refused before it is sent and
    // still measured.
    #[cfg(feature = "rest-client")]
    {
        let rest = app_client.clone();
        let r: Result<serde_json::Value> = rest.get_json("http://localhost:9/latest").await;
        assert_eq!(r.unwrap_err().status().as_u16(), 400);
    }

    let mut exported = Vec::new();
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for _ in 0..50 {
        exported = bodies.lock().unwrap().concat();
        if contains(&exported, b"orders_placed_total")
            && contains(&exported, b"http.server.request.duration")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        contains(&exported, b"orders_placed_total"),
        "application metric exported"
    );
    assert!(
        contains(&exported, b"http.server.request.duration"),
        "framework metric exported under its semantic-convention name"
    );
    assert!(contains(&exported, b"http.route"), "route attribute");
    assert!(
        !contains(&exported, b"http_server_requests_total"),
        "the request count is part of the duration histogram"
    );
    assert!(contains(&exported, b"metrics-test"), "service name");
    assert!(contains(&exported, b"channel"), "labels become attributes");

    let prom = client
        .get(format!("http://{addr}/q/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        prom.contains("orders_placed_total{channel=\"web\"} 3"),
        "{prom}"
    );
    assert!(prom.contains("http_server_requests_total"), "{prom}");
    #[cfg(feature = "rest-client")]
    {
        assert!(
            prom.contains("http_client_request_duration_seconds_count{client=\"default\",method=\"GET\",server_address=\"other\",status=\"none\",error_type=\"refused\"} 1"),
            "{prom}"
        );
        assert!(contains(&exported, b"http.client.request.duration"));
    }
}

//! OpenTelemetry: request spans are exported via OTLP/HTTP, continue the
//! caller's trace and never carry the query string.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};

#[service]
struct Items;

#[controller("/items")]
impl Items {
    #[get("/{id}")]
    #[permit_all]
    async fn get(&self, id: u32) -> Result<String> {
        let headers = phurax::otel::current_trace_headers();
        Ok(format!(
            "{id} {}",
            headers.first().map(|h| h.1.as_str()).unwrap_or("-")
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spans_are_exported_and_continue_the_trace() {
    // A fake OTLP/HTTP collector that keeps the raw protobuf bodies.
    let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = bodies.clone();
    let collector = phurax_http::Router::new().route(
        "/v1/traces",
        phurax_http::routing::post(move |body: phurax_http::body::Bytes| {
            let sink = sink.clone();
            async move {
                sink.lock().unwrap().push(body.to_vec());
                ""
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, collector).await.unwrap() });

    let toml = format!(
        "[otel]\nendpoint = \"http://{collector_addr}\"\nservice_name = \"otel-test\"\n\
         # The test client (127.0.0.1) is the trusted proxy whose trace is continued.\n\
         [http.rate_limit]\ntrusted_proxies = [\"127.0.0.1\"]\n"
    );
    let app = Phurax::builder()
        .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });

    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/items/42?api_key=supersecret"))
        .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
        // The proxy names its hops (here only itself): the request started inside.
        .header("x-forwarded-for", "127.0.0.1")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    // The handler sees the continued trace and can pass it on.
    assert!(body.starts_with(&format!("42 00-{trace_id}-")), "{body}");
    // The same proxy without X-Forwarded-For may be passing on an outside
    // client's traceparent: not continued.
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/items/43"))
        .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.starts_with("43 00-"), "{body}");
    assert!(!body.contains(trace_id), "not continued: {body}");

    // A client that is not a trusted proxy names a trace and asks for it not
    // to be sampled: the request starts its own trace, sampled by the server.
    let untrusted =
        format!("[otel]\nendpoint = \"http://{collector_addr}\"\nservice_name = \"otel-test\"\n");
    let app = Phurax::builder()
        .config(Config::from_toml_str(&untrusted, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let edge = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    let forged = "5bf92f3577b34da6a3ce929d0e0e4737";
    let body = reqwest::Client::new()
        .get(format!("http://{edge}/items/7"))
        .header("traceparent", format!("00-{forged}-00f067aa0ba902b7-00"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.starts_with("7 00-"), "a trace of its own: {body}");
    assert!(
        !body.contains(forged),
        "the caller's trace id is not adopted: {body}"
    );
    assert!(
        body.ends_with("-01"),
        "the caller's sampling flag is not adopted: {body}"
    );

    // Picking up a trace from message headers.
    let span = tracing::info_span!("consume");
    let incoming = format!("00-{trace_id}-00f067aa0ba902b7-01");
    phurax::otel::continue_trace(&span, [("traceparent", incoming.as_str())]);
    let passed_on = span.in_scope(phurax::otel::current_trace_headers);
    assert!(passed_on[0].1.contains(trace_id), "{passed_on:?}");

    phurax::otel::flush();
    let mut exported = Vec::new();
    for _ in 0..50 {
        exported = bodies.lock().unwrap().concat();
        if !exported.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let contains = |needle: &[u8]| exported.windows(needle.len()).any(|w| w == needle);
    assert!(!exported.is_empty(), "no spans exported");
    assert!(contains(b"GET /items/{id}"), "span name is method + route");
    assert!(contains(b"otel-test"), "service name");
    let id_bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&trace_id[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert!(contains(&id_bytes), "the caller's trace id is kept");
    assert!(
        !contains(b"supersecret") && !contains(b"api_key"),
        "no query string"
    );
}

#[tokio::test]
async fn invalid_settings_stop_the_startup() {
    let err = Phurax::builder()
        .config(
            Config::from_toml_str("[otel]\nendpoint = \"localhost:4318\"\n", Profile::Test)
                .unwrap(),
        )
        .build()
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("otel.endpoint"), "{err}");
}

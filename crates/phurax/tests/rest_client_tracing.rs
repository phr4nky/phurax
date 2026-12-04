//! With `otel`, REST client calls carry the W3C trace context of the
//! current request, unless the client is configured not to.

use phurax::prelude::*;
use phurax::{Config, Profile};

#[rest_client("internal")]
pub struct InternalApi;

#[rest_client("partner")]
pub struct PartnerApi;

#[service]
struct Gateway {
    #[inject]
    internal: InternalApi,
    #[inject]
    partner: PartnerApi,
}

#[controller("/gw")]
impl Gateway {
    #[get("/both")]
    #[permit_all]
    async fn both(&self) -> Result<String> {
        let a = self.internal.get("/echo").send().await?.text();
        let b = self.partner.get("/echo").send().await?.text();
        Ok(format!("{a}|{b}"))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trace_context_reaches_upstream() {
    // Upstream echoes the traceparent it received.
    let upstream = axum::Router::new().route(
        "/echo",
        axum::routing::get(|h: axum::http::HeaderMap| async move {
            h.get("traceparent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

    // No collector: export failures are only logged.
    let toml = format!(
        "[otel]\nendpoint = \"http://127.0.0.1:9\"\n\n\
         [rest_clients.internal]\nbase_url = \"http://{up}\"\n\n\
         [rest_clients.partner]\nbase_url = \"http://{up}\"\npropagate_trace = false\n"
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
    let parent_span = "00f067aa0ba902b7";
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/gw/both"))
        .header("traceparent", format!("00-{trace_id}-{parent_span}-01"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let (internal, partner) = body.split_once('|').unwrap();
    // Same trace, new span (the client span), sampled.
    assert!(internal.starts_with(&format!("00-{trace_id}-")), "{body}");
    assert!(!internal.contains(parent_span), "{body}");
    assert!(internal.ends_with("-01"), "{body}");
    assert_eq!(partner, "-", "propagate_trace = false");
}

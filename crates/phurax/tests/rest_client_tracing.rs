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
        let a = self
            .internal
            .get("/people/alice-at-example/echo")
            .send()
            .await?
            .text();
        let b = self.partner.get("/people/bob/echo").send().await?.text();
        Ok(format!("{a}|{b}"))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trace_context_reaches_upstream() {
    // Upstream echoes the traceparent it received.
    let upstream = phurax_http::Router::new().route(
        "/people/{who}/echo",
        phurax_http::routing::get(|h: phurax_http::http::HeaderMap| async move {
            h.get("traceparent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, upstream).await.unwrap() });

    // A fake OTLP collector keeps the exported spans.
    let bodies: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Default::default();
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
    let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = cl.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(cl, collector).await.unwrap() });
    let toml = format!(
        "[otel]\nendpoint = \"http://{collector_addr}\"\n\n\
         [rest_clients.internal]\nbase_url = \"http://{up}\"\n\n\
         [rest_clients.partner]\nbase_url = \"http://{up}\"\npropagate_trace = false\n\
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
    let parent_span = "00f067aa0ba902b7";
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/gw/both"))
        .header("traceparent", format!("00-{trace_id}-{parent_span}-01"))
        // The proxy names its hops (here only itself): the request started inside.
        .header("x-forwarded-for", "127.0.0.1")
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

    // Exported client spans name the host, never the path.
    phurax::otel::flush();
    let mut exported = Vec::new();
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for _ in 0..50 {
        exported = bodies.lock().unwrap().concat();
        if contains(&exported, b"rest.client") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        contains(&exported, format!("GET {}", up.ip()).as_bytes()),
        "client span exported"
    );
    assert!(
        !contains(&exported, b"alice-at-example"),
        "no path in spans"
    );
}

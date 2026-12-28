//! Security events in an application: refused requests, `#[audited]`
//! endpoints and own audit events reach a collector as OCSF events, with the
//! client address and the bearer token. Refusals an endpoint reported are
//! not reported again; unreported ones are reported once per client.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::prelude::*;
use phurax::testing::TestApp;
use serde_json::Value;

#[service]
struct Orders;

#[controller("/orders")]
impl Orders {
    #[post("/{id}/ship")]
    #[permit_all]
    #[audited]
    async fn ship(&self, id: u32) -> Result<String> {
        Ok(format!("shipped {id}"))
    }

    #[post("/{id}/refund")]
    #[permit_all]
    async fn refund(&self, id: u32) -> Result<String> {
        tracing::warn!(target: "phurax::audit", action = "refund.manual", order = id, "manual refund");
        Ok("refunded".into())
    }

    #[get("/{id}/track")]
    #[permit_all]
    #[rate_limit(per_minute = 1)]
    async fn track(&self, id: u32) -> Result<String> {
        Ok(format!("on its way: {id}"))
    }

    #[get("/{id}")]
    #[permit_all]
    async fn show(&self, id: u32) -> Result<String> {
        Ok(format!("order {id}"))
    }
}

type Received = Arc<Mutex<Vec<(Option<String>, Value)>>>;

/// A collector that keeps what it receives.
async fn collector() -> (String, Received) {
    let received: Received = Arc::default();
    let keep = received.clone();
    let router = phurax_http::Router::new().route(
        "/ocsf",
        phurax_http::routing::post(
            move |headers: phurax_http::http::HeaderMap,
                  phurax_http::Json(batch): phurax_http::Json<Vec<Value>>| {
                let keep = keep.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(String::from);
                    let mut kept = keep.lock().unwrap();
                    for event in batch {
                        kept.push((auth.clone(), event));
                    }
                    phurax_http::http::StatusCode::NO_CONTENT
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ocsf", listener.local_addr().unwrap());
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    (url, received)
}

fn find<'a>(events: &'a [(Option<String>, Value)], op: &str) -> Vec<&'a Value> {
    events
        .iter()
        .map(|(_, e)| e)
        .filter(|e| {
            e["api"]["operation"] == op
                || e["unmapped"]["action"] == op
                || e["http_request"]["url"]["path"].as_str() == Some(op)
        })
        .collect()
}

#[phurax::test]
async fn security_events_reach_the_collector_as_ocsf() {
    let (url, received) = collector().await;
    let app = TestApp::start_with(
        Phurax::builder()
            .set("app.name", "shop")
            .set("security_events.sink", "http")
            .set("security_events.url", url)
            .set("security_events.token", "collector-token")
            .set("security_events.flush_secs", 1i64)
            .set("http.rate_limit.requests_per_minute", 6i64),
    )
    .await;
    let client = reqwest::Client::new();
    let ship = client.post(app.url("/orders/7/ship")).send().await.unwrap();
    assert_eq!(ship.status(), 200);
    let refund = client
        .post(app.url("/orders/7/refund"))
        .send()
        .await
        .unwrap();
    assert_eq!(refund.status(), 200);
    // The endpoint limit refuses the second call and reports it itself.
    let statuses = |path: &'static str, n: usize| {
        let (client, url) = (client.clone(), app.url(path));
        async move {
            let mut out = Vec::new();
            for _ in 0..n {
                out.push(client.get(&url).send().await.unwrap().status().as_u16());
            }
            out
        }
    };
    assert_eq!(statuses("/orders/7/track", 2).await, [200, 429]);
    // The global limit (6 a minute) refuses the last three; nobody else
    // reports them, so the HTTP layer does, once.
    assert_eq!(statuses("/orders/7", 5).await, [200, 200, 429, 429, 429]);

    let mut events = Vec::new();
    for _ in 0..100 {
        events = received.lock().unwrap().clone();
        if !find(&events, "/orders/7").is_empty() && !find(&events, "refund.manual").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        events
            .iter()
            .all(|(auth, _)| auth.as_deref() == Some("Bearer collector-token"))
    );

    let shipped = find(&events, "/orders/{id}/ship");
    assert_eq!(shipped.len(), 1, "{events:?}");
    let shipped = shipped[0];
    assert_eq!(shipped["class_uid"], 6003);
    assert_eq!(shipped["activity_id"], 1);
    assert_eq!(shipped["status_id"], 1);
    assert_eq!(shipped["src_endpoint"]["ip"], "127.0.0.1");
    assert_eq!(shipped["metadata"]["product"]["name"], "shop");

    // An own event inside a request carries the client address too.
    let refund = find(&events, "refund.manual");
    assert_eq!(refund.len(), 1);
    assert_eq!(refund[0]["src_endpoint"]["ip"], "127.0.0.1");
    assert_eq!(refund[0]["unmapped"]["order"], 7);
    assert_eq!(refund[0]["severity_id"], 3);

    // The endpoint limit: its own event, no second report.
    let limited: Vec<_> = events
        .iter()
        .map(|(_, e)| e)
        .filter(|e| e["api"]["operation"] == "rate_limit")
        .collect();
    assert_eq!(limited.len(), 1, "{events:?}");
    assert_eq!(limited[0]["status_id"], 2);
    assert_eq!(limited[0]["src_endpoint"]["ip"], "127.0.0.1");
    assert!(
        find(&events, "/orders/7/track")
            .iter()
            .all(|e| e["api"]["operation"] != "http.refused")
    );

    // Three refusals by the global limit, one report.
    let refused = find(&events, "/orders/7");
    assert_eq!(refused.len(), 1, "{events:?}");
    assert_eq!(refused[0]["api"]["operation"], "http.refused");
    assert_eq!(refused[0]["class_uid"], 6003);
    assert_eq!(refused[0]["status_id"], 2);
    assert_eq!(refused[0]["status_code"], "429");
    assert_eq!(refused[0]["src_endpoint"]["ip"], "127.0.0.1");
    assert_eq!(refused[0]["actor"]["user"]["name"], "anonymous");
}

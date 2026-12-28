//! Webhooks end to end on SQLite: deliveries leave with the transaction,
//! are signed, retried without holding up others, and verified on the way in.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::db::Db;
use phurax::prelude::*;
use phurax::testing::TestApp;
use phurax_http::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

#[service]
struct Billing {
    #[inject]
    db: Db,
    #[inject]
    webhooks: Webhooks,
}

impl Billing {
    async fn pay(&self, endpoint: &str, amount: i64, commit: bool) -> Result<String> {
        let mut tx = self.db.pool().begin().await.map_err(Error::internal)?;
        let id = self
            .webhooks
            .send(
                &mut tx,
                endpoint,
                "invoice.paid",
                &json!({ "amount": amount }),
            )
            .await?;
        if commit {
            tx.commit().await.map_err(Error::internal)?;
        } else {
            tx.rollback().await.map_err(Error::internal)?;
        }
        Ok(id)
    }
}

#[controller("/hooks")]
impl Billing {
    #[post("/in")]
    #[permit_all]
    async fn incoming(&self, hook: IncomingWebhook) -> Result<String> {
        self.webhooks
            .handle("loop", &hook, |hook| async move {
                let event: Value = hook.json()?;
                Ok(event["data"]["amount"].to_string())
            })
            .await
    }
}

#[derive(Default)]
struct Receiver {
    ok: Mutex<Vec<(HeaderMap, Vec<u8>)>>,
    down: Mutex<u32>,
}

async fn receiver() -> (String, Arc<Receiver>) {
    let seen = Arc::new(Receiver::default());
    let (ok, down) = (seen.clone(), seen.clone());
    let router = phurax_http::Router::new()
        .route(
            "/ok",
            phurax_http::routing::post(
                move |headers: HeaderMap, body: phurax_http::body::Bytes| {
                    let ok = ok.clone();
                    async move {
                        ok.ok.lock().unwrap().push((headers, body.to_vec()));
                        StatusCode::NO_CONTENT
                    }
                },
            ),
        )
        .route(
            "/down",
            phurax_http::routing::post(move || {
                let down = down.clone();
                async move {
                    *down.down.lock().unwrap() += 1;
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        )
        .route(
            "/redirect",
            phurax_http::routing::post(|| async {
                (StatusCode::TEMPORARY_REDIRECT, [("location", "/ok")])
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), seen)
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[phurax::test]
async fn deliveries_are_signed_retried_and_verified() {
    let (base, seen) = receiver().await;
    let app = TestApp::start_with(
        Phurax::builder()
            .set("outbox.poll_interval_ms", 50)
            .set("outbox.max_backoff_secs", 1)
            .set("webhooks.endpoints.ok.url", format!("{base}/ok"))
            .set("webhooks.endpoints.ok.secret", SECRET)
            .set("webhooks.endpoints.down.url", format!("{base}/down"))
            .set("webhooks.endpoints.down.secret", SECRET)
            .set("webhooks.endpoints.moved.url", format!("{base}/redirect"))
            .set("webhooks.endpoints.moved.secret", SECRET)
            .set("webhooks.incoming.loop.secrets", vec![SECRET]),
    )
    .await;
    let billing = app.container().get::<Billing>().await.unwrap();

    // A receiver that is down and one that redirects come first: neither
    // holds up the delivery behind them.
    billing.pay("down", 1, true).await.unwrap();
    billing.pay("moved", 2, true).await.unwrap();
    billing.pay("ok", 3, false).await.unwrap();
    let id = billing.pay("ok", 4, true).await.unwrap();
    eventually("the delivery", || !seen.ok.lock().unwrap().is_empty()).await;
    eventually("retries", || *seen.down.lock().unwrap() >= 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (headers, body) = {
        let ok = seen.ok.lock().unwrap();
        // The rolled-back one never left; the redirect was not followed.
        assert_eq!(ok.len(), 1, "{ok:?}");
        ok[0].clone()
    };
    assert_eq!(headers["webhook-id"], id.as_str());
    assert!(
        headers["webhook-signature"]
            .to_str()
            .unwrap()
            .starts_with("v1,")
    );
    let event: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["type"], "invoice.paid");
    assert_eq!(event["data"]["amount"], 4);

    // The delivery verifies on the way in, once.
    let post = |body: Vec<u8>, headers: HeaderMap| {
        let mut req = reqwest::Client::new().post(app.url("/hooks/in")).body(body);
        for name in ["webhook-id", "webhook-timestamp", "webhook-signature"] {
            if let Some(v) = headers.get(name) {
                req = req.header(name, v.to_str().unwrap());
            }
        }
        async move { req.send().await.unwrap().status().as_u16() }
    };
    let mut tampered = body.clone();
    tampered[body.len() - 3] = b'9';
    assert_eq!(post(tampered, headers.clone()).await, 401);
    let mut unsigned = headers.clone();
    unsigned.remove("webhook-signature");
    assert_eq!(post(body.clone(), unsigned).await, 401);
    assert_eq!(post(body.clone(), headers.clone()).await, 200);
    assert_eq!(post(body, headers).await, 401, "a replay");

    // Unknown endpoints are refused when recording.
    let err = billing.pay("nope", 5, true).await.unwrap_err();
    assert!(err.to_string().contains("webhooks.endpoints.nope"), "{err}");
}

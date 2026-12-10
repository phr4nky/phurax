//! Load shedding: over the concurrency limit, requests get 503 with
//! Retry-After instead of queueing; health checks still answer.

use phurax::prelude::*;
use phurax::testing::TestApp;
use tokio::sync::Notify;

static ENTERED: Notify = Notify::const_new();
static RELEASE: Notify = Notify::const_new();

#[service]
struct Work;

#[controller("/work")]
impl Work {
    #[get("/slow")]
    #[permit_all]
    async fn slow(&self) -> Result<&'static str> {
        ENTERED.notify_one();
        RELEASE.notified().await;
        Ok("done")
    }

    #[get("/fast")]
    #[permit_all]
    async fn fast(&self) -> Result<&'static str> {
        Ok("fast")
    }
}

#[phurax::test]
async fn over_the_limit_requests_are_shed_and_health_still_answers() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.load_shedding.mode", "fixed")
            .set("http.load_shedding.max_in_flight", 1i64)
            .set("http.load_shedding.queue_ms", 50i64),
    )
    .await;

    // Occupy the only slot.
    let slow = tokio::spawn(reqwest::get(app.url("/work/slow")));
    ENTERED.notified().await;

    let shed = reqwest::get(app.url("/work/fast")).await.unwrap();
    assert_eq!(shed.status(), 503);
    assert_eq!(shed.headers()["retry-after"], "1");
    assert_eq!(shed.headers()["content-type"], "application/problem+json");
    // The hardening headers are still set.
    assert_eq!(shed.headers()["x-content-type-options"], "nosniff");
    let body = shed.text().await.unwrap();
    assert!(body.contains("overloaded"), "{body}");

    // Probes and metrics are never shed.
    let live = reqwest::get(app.url("/q/health/live")).await.unwrap();
    assert_eq!(live.status(), 200);
    let ready = reqwest::get(app.url("/q/health/ready")).await.unwrap();
    assert_eq!(ready.status(), 200);
    let metrics = reqwest::get(app.url("/q/metrics")).await.unwrap();
    assert_eq!(metrics.status(), 200);

    // Once the slot is free, requests pass again.
    RELEASE.notify_one();
    let slow = slow.await.unwrap().unwrap();
    assert_eq!(slow.status(), 200);
    assert_eq!(slow.text().await.unwrap(), "done");
    let fast = reqwest::get(app.url("/work/fast")).await.unwrap();
    assert_eq!(fast.status(), 200);
}

#[phurax::test]
async fn adaptive_mode_serves_and_bad_settings_stop_the_start() {
    let app =
        TestApp::start_with(Phurax::builder().set("http.load_shedding.mode", "adaptive")).await;
    for _ in 0..30 {
        let r = reqwest::get(app.url("/work/fast")).await.unwrap();
        assert_eq!(r.status(), 200);
    }

    let err = match TestApp::try_start_with(
        Phurax::builder()
            .set("http.load_shedding.mode", "adaptive")
            .set("http.load_shedding.min_limit", 50i64)
            .set("http.load_shedding.max_in_flight", 10i64),
    )
    .await
    {
        Ok(_) => panic!("expected a startup error"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("http.load_shedding.max_in_flight"), "{err}");
}

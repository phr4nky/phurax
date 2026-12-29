//! The audit trail in an application: `phurax::audit` events become
//! hash-chained records with signed checkpoints that verify against the
//! trusted public key, and an altered or removed record is found.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use phurax::prelude::*;
use phurax::testing::TestApp;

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
}

#[phurax::test]
async fn audit_events_form_a_signed_chain() {
    let seed = [42u8; 32];
    let public = phurax_trail_key(&seed);
    let app = TestApp::start_with(
        Phurax::builder()
            .set("audit_trail.key_id", "a1")
            .set("audit_trail.signing_key", B64.encode(seed))
            .set("audit_trail.checkpoint_every", 2i64),
    )
    .await;
    let client = reqwest::Client::new();
    for id in 1..=3 {
        let res = client
            .post(app.url(&format!("/orders/{id}/ship")))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }
    tracing::warn!(target: "phurax::audit", action = "refund.manual", amount = 120, "manual refund");

    let mut records = Vec::new();
    for _ in 0..100 {
        records = phurax::audit_trail::recent();
        let events = records
            .iter()
            .filter(|r| r.contains("\"kind\":\"event\""))
            .count();
        if events >= 4 && records.last().is_some_and(|r| r.contains("checkpoint")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Only this application's chain.
    let chain = records
        .iter()
        .find(|r| r.contains("\"kind\":\"start\"") && r.contains("\"key\":\"a1\""))
        .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
        .map(|v| v["chain"].as_str().unwrap().to_string())
        .expect("a start record");
    let records: Vec<String> = records
        .into_iter()
        .filter(|r| r.contains(&format!("\"chain\":\"{chain}\"")))
        .collect();
    assert!(
        records.iter().any(|r| r.contains("/orders/{id}/ship")),
        "{records:?}"
    );
    assert!(records.iter().any(|r| r.contains("refund.manual")));

    let trusted = BTreeMap::from([("a1".to_string(), public)]);
    let report = phurax::audit_trail::verify(records.iter().map(String::as_str), &trusted);
    assert!(report.ok(), "{report:?}");
    assert!(report.chains[0].3 >= 2, "start and checkpoints are signed");

    // A removed event is found.
    let event = records
        .iter()
        .position(|r| r.contains("\"kind\":\"event\""))
        .unwrap();
    let mut cut = records.clone();
    cut.remove(event);
    assert!(!phurax::audit_trail::verify(cut.iter().map(String::as_str), &trusted).ok());
}

fn phurax_trail_key(seed: &[u8]) -> String {
    phurax::audit_trail::public_key("a1", seed).unwrap()
}

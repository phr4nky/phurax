//! `#[idempotent]` endpoints and the `Idempotency-Key` header: replays,
//! mismatches, concurrent requests, isolation between callers, key
//! validation, released keys after failures, shared keys through Redis.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use phurax::__private::axum::http::{StatusCode, header};
use phurax::__private::axum::response::IntoResponse;
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use serde::{Deserialize, Serialize};

static PAID: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);
/// Runs of `/payments/strict`, which only one test calls.
static STRICT: AtomicU32 = AtomicU32::new(0);

#[derive(Deserialize, Serialize, Clone, Debug)]
struct Payment {
    reference: String,
    cents: u64,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Receipt {
    run: u32,
    reference: String,
    payer: String,
}

#[service]
struct Payments;

#[controller("/payments")]
impl Payments {
    #[post("/")]
    #[authenticated]
    #[idempotent]
    async fn pay(&self, principal: Principal, payment: Json<Payment>) -> Result<Response> {
        let run = PAID.fetch_add(1, Ordering::SeqCst) + 1;
        if payment.reference.starts_with("slow") {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let r = Receipt {
            run,
            reference: payment.reference.clone(),
            payer: principal.subject.clone(),
        };
        let location = format!("/payments/{}", payment.reference);
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(r)).into_response())
    }

    #[post("/strict")]
    #[authenticated]
    #[idempotent(required, ttl_secs = 60)]
    async fn strict(&self, payment: Json<Payment>) -> Result<String> {
        Ok(format!(
            "{}:{}",
            payment.reference,
            STRICT.fetch_add(1, Ordering::SeqCst) + 1
        ))
    }

    #[post("/flaky")]
    #[authenticated]
    #[idempotent]
    async fn flaky(&self) -> Result<String> {
        let n = FAILED.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            return Err(Error::unavailable("down"));
        }
        Ok(format!("attempt {n}"))
    }

    #[post("/public")]
    #[permit_all]
    #[idempotent]
    async fn public(&self) -> Result<String> {
        Ok(format!("run {}", PAID.fetch_add(1, Ordering::SeqCst) + 1))
    }
}

async fn app() -> TestApp {
    TestApp::start_with(Phurax::builder().extension(TestIdentity)).await
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

async fn pay(
    app: &TestApp,
    path: &str,
    user: Option<&str>,
    key: Option<&str>,
    payment: &Payment,
) -> reqwest::Response {
    let mut req = reqwest::Client::new().post(app.url(path)).json(payment);
    if let Some(u) = user {
        req = req.header(TEST_USER_HEADER, u);
    }
    if let Some(k) = key {
        req = req.header("idempotency-key", k);
    }
    req.send().await.unwrap()
}

fn payment(reference: &str) -> Payment {
    Payment {
        reference: reference.into(),
        cents: 1200,
    }
}

#[phurax::test]
async fn a_retry_gets_the_stored_response_without_running_again() {
    let app = app().await;
    let (alice, key, p) = (unique("alice"), unique("key"), payment(&unique("order")));
    let first = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(first.status(), 201);
    assert!(first.headers().get("idempotent-replayed").is_none());
    let location = first.headers()["location"].clone();
    let first: Receipt = first.json().await.unwrap();

    let second = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(second.status(), 201);
    assert_eq!(second.headers()["idempotent-replayed"], "true");
    assert_eq!(second.headers()["location"], location);
    assert!(
        second.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    // The security headers are added again to the replay.
    assert_eq!(second.headers()["x-content-type-options"], "nosniff");
    let second: Receipt = second.json().await.unwrap();
    // Identical body: the handler did not run a second time.
    assert_eq!(first, second);

    // Without a key, or with a new one, it runs again.
    let other = pay(&app, "/payments", Some(&alice), Some(&unique("key")), &p).await;
    let other: Receipt = other.json().await.unwrap();
    assert_ne!(other.run, first.run);
    let none = pay(&app, "/payments", Some(&alice), None, &p).await;
    assert_eq!(none.status(), 201);
    assert!(none.headers().get("idempotent-replayed").is_none());
}

#[phurax::test]
async fn the_same_key_with_another_request_is_refused() {
    let app = app().await;
    let (alice, key) = (unique("alice"), unique("key"));
    let r = pay(&app, "/payments", Some(&alice), Some(&key), &payment("a")).await;
    assert_eq!(r.status(), 201);
    let r = pay(&app, "/payments", Some(&alice), Some(&key), &payment("b")).await;
    assert_eq!(r.status(), 422);
    assert_eq!(
        r.headers()["content-type"],
        "application/problem+json",
        "a problem response"
    );
    // A different query string is a different request too.
    let r = reqwest::Client::new()
        .post(app.url("/payments?to=mallory"))
        .header(TEST_USER_HEADER, &alice)
        .header("idempotency-key", &key)
        .json(&payment("a"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 422);
}

#[phurax::test]
async fn a_concurrent_request_with_the_same_key_gets_409() {
    let app = app().await;
    let (alice, key, p) = (unique("alice"), unique("key"), payment(&unique("slow")));
    let (a, b) = tokio::join!(
        pay(&app, "/payments", Some(&alice), Some(&key), &p),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            pay(&app, "/payments", Some(&alice), Some(&key), &p).await
        }
    );
    assert_eq!(a.status(), 201);
    assert_eq!(b.status(), 409);
    assert!(b.headers().contains_key("retry-after"));
    let a: Receipt = a.json().await.unwrap();
    // Afterwards the retry is a replay of the one run.
    let c = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(c.status(), 201);
    assert_eq!(c.headers()["idempotent-replayed"], "true");
    assert_eq!(c.json::<Receipt>().await.unwrap(), a);
}

/// Attack: Bob learns Alice's key and sends it. He must never get Alice's
/// response (her receipt); his request is his own.
#[phurax::test]
async fn another_caller_never_gets_the_stored_response() {
    let app = app().await;
    let (alice, bob, key, p) = (
        unique("alice"),
        unique("bob"),
        unique("key"),
        payment("shared"),
    );
    let a: Receipt = pay(&app, "/payments", Some(&alice), Some(&key), &p)
        .await
        .json()
        .await
        .unwrap();
    let b = pay(&app, "/payments", Some(&bob), Some(&key), &p).await;
    assert_eq!(b.status(), 201);
    assert!(b.headers().get("idempotent-replayed").is_none());
    let b: Receipt = b.json().await.unwrap();
    assert_eq!(b.payer, bob);
    assert_ne!(b.run, a.run);

    // The same subject in another tenant is another caller too.
    let in_acme = format!("{alice}@acme");
    let t = pay(&app, "/payments", Some(&in_acme), Some(&key), &p).await;
    assert!(t.headers().get("idempotent-replayed").is_none());

    // An anonymous caller cannot replay an authenticated one's response.
    let anon = pay(&app, "/payments/public", None, Some(&key), &p).await;
    assert_eq!(anon.status(), 200);
    assert!(anon.headers().get("idempotent-replayed").is_none());

    // Alice still gets her own.
    let again: Receipt = pay(&app, "/payments", Some(&alice), Some(&key), &p)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(again, a);
}

/// Attack: a known key without authentication does not get past the access
/// rule to a replay.
#[phurax::test]
async fn the_access_rule_runs_before_a_replay() {
    let app = app().await;
    let (alice, key, p) = (unique("alice"), unique("key"), payment("x"));
    assert_eq!(
        pay(&app, "/payments", Some(&alice), Some(&key), &p)
            .await
            .status(),
        201
    );
    let anon = pay(&app, "/payments", None, Some(&key), &p).await;
    assert_eq!(anon.status(), 401);
}

#[phurax::test]
async fn anonymous_callers_are_scoped_to_their_address() {
    let app = app().await;
    let key = unique("key");
    let first = pay(&app, "/payments/public", None, Some(&key), &payment("p")).await;
    let first_body = first.text().await.unwrap();
    let second = pay(&app, "/payments/public", None, Some(&key), &payment("p")).await;
    assert_eq!(second.headers()["idempotent-replayed"], "true");
    assert_eq!(second.text().await.unwrap(), first_body);
}

#[phurax::test]
async fn a_multipart_declaration_does_not_raise_the_buffered_body_limit() {
    // With the `uploads` feature a request that declares multipart gets the
    // (larger) upload limit; the idempotency layer, which buffers the body
    // before any extractor runs, keeps the endpoint's http.max_body_bytes.
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.max_body_bytes", 4096i64)
            .extension(TestIdentity),
    )
    .await;
    let res = reqwest::Client::new()
        .post(app.url("/payments/public"))
        .header("idempotency-key", unique("key"))
        .header("content-type", "multipart/form-data; boundary=marker")
        .body(vec![b'a'; 64 * 1024])
        .send()
        .await
        .unwrap();
    // Refused before the handler (which would answer 200).
    assert_eq!(res.status(), 413);
}

#[phurax::test]
async fn required_keys_and_invalid_keys_get_400() {
    let app = app().await;
    let alice = unique("alice");
    let before = STRICT.load(Ordering::SeqCst);
    let missing = pay(&app, "/payments/strict", Some(&alice), None, &payment("s")).await;
    assert_eq!(missing.status(), 400);
    let body = missing.text().await.unwrap();
    assert!(body.contains("Idempotency-Key"), "{body}");

    let long = "k".repeat(256);
    for bad in [long.as_str(), "\"\"", "a\tb"] {
        let r = reqwest::Client::new()
            .post(app.url("/payments/strict"))
            .header(TEST_USER_HEADER, &alice)
            .header(
                "idempotency-key",
                reqwest::header::HeaderValue::from_bytes(bad.as_bytes()).unwrap(),
            )
            .json(&payment("s"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bad:?}");
    }
    let two = reqwest::Client::new()
        .post(app.url("/payments/strict"))
        .header(TEST_USER_HEADER, &alice)
        .header("idempotency-key", "one")
        .header("idempotency-key", "two")
        .json(&payment("s"))
        .send()
        .await
        .unwrap();
    assert_eq!(two.status(), 400);
    // None of them ran the handler.
    assert_eq!(STRICT.load(Ordering::SeqCst), before);

    let ok = pay(
        &app,
        "/payments/strict",
        Some(&alice),
        Some("\"a-quoted-key\""),
        &payment("s"),
    )
    .await;
    assert_eq!(ok.status(), 200);
}

#[phurax::test]
async fn a_server_error_releases_the_key() {
    let app = app().await;
    let (alice, key) = (unique("alice"), unique("key"));
    let post = || {
        reqwest::Client::new()
            .post(app.url("/payments/flaky"))
            .header(TEST_USER_HEADER, &alice)
            .header("idempotency-key", &key)
            .send()
    };
    assert_eq!(post().await.unwrap().status(), 503);
    // Not kept: the retry runs and succeeds; the one after it is a replay.
    let ok = post().await.unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.text().await.unwrap(), "attempt 2");
    let replay = post().await.unwrap();
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.text().await.unwrap(), "attempt 2");
}

#[phurax::test]
async fn too_large_responses_are_sent_but_not_kept() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.idempotency.max_response_bytes", 16i64)
            .extension(TestIdentity),
    )
    .await;
    let (alice, key, p) = (unique("alice"), unique("key"), payment(&unique("big")));
    let first = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(first.status(), 201);
    let receipt: Receipt = first.json().await.unwrap();
    assert_eq!(receipt.payer, alice);
    // The key stays used: no second run, a 409 instead.
    let second = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(second.status(), 409);
}

/// r8: a caller's byte share is a fraction of the store, not raised to one
/// `max_response_bytes` response; a response larger than what is left of
/// it is sent but not kept, and a retry never runs it again.
#[phurax::test]
async fn responses_over_the_callers_share_are_sent_but_not_kept() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.idempotency.max_memory_bytes_per_caller", 450i64)
            .extension(TestIdentity),
    )
    .await;
    let (alice, key, p) = (unique("alice"), unique("key"), payment(&unique("big")));
    let first = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(first.status(), 201);
    // Kept as used without its response: 409, not a second run.
    let second = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(second.status(), 409);
}

#[phurax::test]
async fn a_full_memory_store_refuses_new_keys_and_never_drops_kept_ones() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.idempotency.max_entries", 4i64)
            .set("http.idempotency.max_entries_per_caller", 2i64)
            .extension(TestIdentity),
    )
    .await;
    let (alice, bob, carol) = (unique("alice"), unique("bob"), unique("carol"));
    let kept = unique("key");
    let p = payment(&unique("order"));
    let first = pay(&app, "/payments", Some(&alice), Some(&kept), &p).await;
    assert_eq!(first.status(), 201);
    let first: Receipt = first.json().await.unwrap();
    let k = unique("key");
    assert_eq!(
        pay(&app, "/payments", Some(&alice), Some(&k), &payment("a2"))
            .await
            .status(),
        201
    );
    // Alice is at her share: her new key waits (429), nothing is evicted.
    let over = pay(&app, "/payments", Some(&alice), Some(&unique("key")), &p).await;
    assert_eq!(over.status(), 429);
    let after: u64 = over.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=86_400).contains(&after), "{after}");
    // Past half of the store, a caller holding keys gets a smaller share,
    // one holding none still a key.
    let r = pay(
        &app,
        "/payments",
        Some(&bob),
        Some(&unique("key")),
        &payment("b"),
    )
    .await;
    assert_eq!(r.status(), 201);
    let r = pay(
        &app,
        "/payments",
        Some(&bob),
        Some(&unique("key")),
        &payment("b"),
    )
    .await;
    assert_eq!(r.status(), 429);
    let dave = unique("dave");
    let r = pay(
        &app,
        "/payments",
        Some(&dave),
        Some(&unique("key")),
        &payment("d"),
    )
    .await;
    assert_eq!(r.status(), 201);
    // The store is full: a new key of anyone gets 503 with Retry-After.
    let full = pay(&app, "/payments", Some(&carol), Some(&unique("key")), &p).await;
    assert_eq!(full.status(), 503);
    assert!(full.headers().contains_key("retry-after"));
    // Requests without a key are not affected.
    let plain = pay(&app, "/payments", Some(&carol), None, &payment("c")).await;
    assert_eq!(plain.status(), 201);
    // Alice's retry is replayed, not run again.
    let retry = pay(&app, "/payments", Some(&alice), Some(&kept), &p).await;
    assert_eq!(retry.headers()["idempotent-replayed"], "true");
    assert_eq!(retry.json::<Receipt>().await.unwrap(), first);
}

#[phurax::test]
async fn bad_configuration_is_refused() {
    let err = TestApp::try_start_with(Phurax::builder().set("http.idempotency.store", "disk"))
        .await
        .err()
        .expect("refused");
    assert!(err.to_string().contains("http.idempotency.store"), "{err}");
    let err = TestApp::try_start_with(Phurax::builder().set("http.idempotency.ttl", 5i64))
        .await
        .err()
        .expect("refused");
    assert!(err.to_string().contains("http.idempotency"), "{err}");
}

#[phurax::test]
async fn routes_and_openapi_show_the_key() {
    let routes = phurax::web::routes();
    let strict = routes
        .iter()
        .find(|r| r.path == "/payments/strict")
        .unwrap();
    let idem = strict.idempotency.unwrap();
    assert!(idem.required);
    assert_eq!(idem.ttl_secs, 60);
    let pay = routes
        .iter()
        .find(|r| r.path == "/payments" && r.method == "POST")
        .unwrap();
    assert_eq!(pay.idempotency.unwrap().ttl_secs, 86_400);
    #[cfg(feature = "openapi")]
    {
        let app = app().await;
        let doc: serde_json::Value = reqwest::get(app.url("/q/openapi"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let op = &doc["paths"]["/payments/strict"]["post"];
        let header = op["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "Idempotency-Key")
            .unwrap();
        assert_eq!(header["in"], "header");
        assert_eq!(header["required"], true);
        assert!(op["responses"]["422"].is_object(), "{op}");
    }
}

#[cfg(all(feature = "redis", feature = "devservices"))]
#[phurax::test]
async fn redis_keys_are_shared_between_instances() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let start = || {
        TestApp::start_with(
            Phurax::builder()
                .set("http.idempotency.store", "redis")
                .extension(TestIdentity),
        )
    };
    let (a, b) = (start().await, start().await);
    let (alice, key, p) = (unique("alice"), unique("key"), payment(&unique("r")));
    let first: Receipt = pay(&a, "/payments", Some(&alice), Some(&key), &p)
        .await
        .json()
        .await
        .unwrap();
    let replay = pay(&b, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.json::<Receipt>().await.unwrap(), first);
    let other = pay(&b, "/payments", Some(&unique("bob")), Some(&key), &p).await;
    assert!(other.headers().get("idempotent-replayed").is_none());
    let mismatch = pay(&b, "/payments", Some(&alice), Some(&key), &payment("x")).await;
    assert_eq!(mismatch.status(), 422);
}

/// F-008: with `app.store_secret` a record in Redis carries an HMAC. A
/// record someone wrote without the secret (here: the stored one with its
/// HMAC cut off, which a Redis writer who knows the namespace can build) is
/// never replayed: it counts as a free key and the request runs.
#[cfg(all(feature = "redis", feature = "devservices"))]
#[phurax::test]
async fn redis_records_without_the_store_secret_are_not_replayed() {
    use phurax::redis::AsyncCommands;
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let namespace = unique("idem-seal");
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.idempotency.store", "redis")
            .set("app.namespace", namespace.as_str())
            .set("app.store_secret", "MARKER-store-secret-0123456789abcdef")
            .extension(TestIdentity),
    )
    .await;
    let (alice, key, p) = (unique("alice"), unique("key"), payment(&unique("r")));
    let first: Receipt = pay(&app, "/payments", Some(&alice), Some(&key), &p)
        .await
        .json()
        .await
        .unwrap();
    let replay = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    let redis = app.container().get::<phurax::Redis>().await.unwrap();
    let mut c = redis.connection();
    let keys: Vec<String> = c.keys(format!("phurax:{namespace}:idem:*")).await.unwrap();
    assert_eq!(keys.len(), 1, "{keys:?}");
    let sealed: Vec<u8> = c.get(&keys[0]).await.unwrap();
    let unsigned = sealed[..sealed.len() - 32].to_vec();
    let _: () = c.set(&keys[0], unsigned).await.unwrap();
    let again = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert!(again.headers().get("idempotent-replayed").is_none());
    let second: Receipt = again.json().await.unwrap();
    assert_ne!(second.run, first.run, "the planted record was not replayed");
    // The fresh, sealed record is replayed again.
    let replay = pay(&app, "/payments", Some(&alice), Some(&key), &p).await;
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.json::<Receipt>().await.unwrap(), second);
}

/// The Redis store bounds the keys of one caller as the memory
/// store does: past its share its new keys get 429, other callers and the
/// caller's kept keys are not affected.
#[cfg(all(feature = "redis", feature = "devservices"))]
#[phurax::test]
async fn redis_keys_are_bounded_per_caller() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let app = TestApp::start_with(
        Phurax::builder()
            .set("http.idempotency.store", "redis")
            .set("http.idempotency.max_entries_per_caller", 2i64)
            .extension(TestIdentity),
    )
    .await;
    let alice = unique("alice");
    let (k1, p1) = (unique("key"), payment(&unique("r")));
    assert_eq!(
        pay(&app, "/payments", Some(&alice), Some(&k1), &p1)
            .await
            .status(),
        201
    );
    let (k2, p2) = (unique("key"), payment(&unique("r")));
    assert_eq!(
        pay(&app, "/payments", Some(&alice), Some(&k2), &p2)
            .await
            .status(),
        201
    );
    let refused = pay(
        &app,
        "/payments",
        Some(&alice),
        Some(&unique("key")),
        &payment("x"),
    )
    .await;
    assert_eq!(refused.status(), 429);
    // A kept key is still replayed, another caller still gets a key.
    let replay = pay(&app, "/payments", Some(&alice), Some(&k1), &p1).await;
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    let bob = pay(
        &app,
        "/payments",
        Some(&unique("bob")),
        Some(&unique("key")),
        &payment("y"),
    )
    .await;
    assert_eq!(bob.status(), 201);
}

/// The Redis store bounds bytes too: a response over what is left of the
/// caller's byte share is sent but not kept (a retry gets 409, never a
/// second run), and once the store holds `max_redis_bytes` new keys of
/// anyone get 503 while kept keys are still replayed.
#[cfg(all(feature = "redis", feature = "devservices"))]
#[phurax::test]
async fn redis_bytes_are_bounded_per_caller_and_in_total() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let start = |per_caller: i64, total: i64| {
        TestApp::start_with(
            Phurax::builder()
                .set("app.namespace", unique("idem-bytes").as_str())
                .set("http.idempotency.store", "redis")
                .set("http.idempotency.max_memory_bytes_per_caller", per_caller)
                .set("http.idempotency.max_redis_bytes", total)
                .extension(TestIdentity),
        )
    };
    // Sealed, a receipt counts about 650 bytes (with the key and the 256
    // bytes per key) and a running request about 470. A caller's share holds
    // a receipt and a running request, not two receipts.
    let app = start(1200, 1 << 20).await;
    let alice = unique("alice");
    let (k1, p1) = (unique("key"), payment(&unique("r")));
    let first = pay(&app, "/payments", Some(&alice), Some(&k1), &p1).await;
    assert_eq!(first.status(), 201);
    let (k2, p2) = (unique("key"), payment(&unique("r")));
    let second = pay(&app, "/payments", Some(&alice), Some(&k2), &p2).await;
    assert_eq!(second.status(), 201);
    let retry = pay(&app, "/payments", Some(&alice), Some(&k2), &p2).await;
    assert_eq!(retry.status(), 409, "not kept, never run again");
    let replay = pay(&app, "/payments", Some(&alice), Some(&k1), &p1).await;
    assert_eq!(replay.headers()["idempotent-replayed"], "true");

    // The whole store holds two receipts, and no running request next to
    // them: then new keys get 503.
    let app = start(1 << 20, 1500).await;
    let mut kept = Vec::new();
    let refused = loop {
        let (who, key, p) = (unique("u"), unique("key"), payment(&unique("r")));
        let res = pay(&app, "/payments", Some(&who), Some(&key), &p).await;
        if res.status() != 201 {
            break res.status();
        }
        kept.push((who, key, p));
        assert!(kept.len() < 10, "the total is not bounded");
    };
    assert_eq!(refused, 503);
    assert!(!kept.is_empty());
    for (who, key, p) in &kept {
        let replay = pay(&app, "/payments", Some(who), Some(key), p).await;
        assert_eq!(replay.headers()["idempotent-replayed"], "true");
    }
}

//! HTTP hardening: security headers, CORS, body and time limits, rate limits.

use phurax::prelude::*;
use phurax::{Config, Profile};

#[service]
struct Api;

#[controller("/h")]
impl Api {
    #[get("/ok")]
    #[permit_all]
    async fn ok(&self) -> Result<String> {
        Ok("ok".into())
    }

    #[post("/echo")]
    #[permit_all]
    async fn echo(&self, body: Json<serde_json::Value>) -> Result<serde_json::Value> {
        Ok(body.0)
    }

    #[get("/slow")]
    #[permit_all]
    async fn slow(&self) -> Result<String> {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        Ok("late".into())
    }
}

async fn serve(toml: &str, profile: Profile) -> String {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str(toml, profile).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let listener = app.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    format!("http://{addr}")
}

async fn build_err(toml: &str) -> String {
    match Phurax::builder_bare()
        .config(Config::from_toml_str(toml, Profile::Test).unwrap())
        .build()
        .await
    {
        Ok(_) => panic!("expected a startup error"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn security_headers_by_default() {
    let base = serve("", Profile::Prod).await;
    let res = reqwest::get(format!("{base}/h/ok")).await.unwrap();
    let h = res.headers();
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["cross-origin-opener-policy"], "same-origin");
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .starts_with("default-src 'none'")
    );
    assert!(
        h["strict-transport-security"]
            .to_str()
            .unwrap()
            .starts_with("max-age=")
    );
    assert!(h.get("cache-control").is_none());
    // No CORS unless configured.
    let res = reqwest::Client::new()
        .get(format!("{base}/h/ok"))
        .header("origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert!(res.headers().get("access-control-allow-origin").is_none());
    // Responses to authenticated requests are not cached.
    let res = reqwest::Client::new()
        .get(format!("{base}/h/ok"))
        .header("authorization", "Bearer x")
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["cache-control"], "no-store");
    // Also on errors (unknown routes).
    let res = reqwest::get(format!("{base}/nope")).await.unwrap();
    assert_eq!(res.status().as_u16(), 404);
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");

    let dev = serve("", Profile::Dev).await;
    let res = reqwest::get(format!("{dev}/h/ok")).await.unwrap();
    assert!(res.headers().get("strict-transport-security").is_none());
    // HTML pages (the Dev UI) get a CSP that allows their inline styles, no scripts.
    let res = reqwest::get(format!("{dev}/q/dev")).await.unwrap();
    let csp = res.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("style-src 'unsafe-inline'") && !csp.contains("script-src"),
        "{csp}"
    );
}

#[tokio::test]
async fn cors_only_for_configured_origins() {
    let base = serve(
        r#"
[http.cors]
allowed_origins = ["https://app.example"]
allow_credentials = true
"#,
        Profile::Test,
    )
    .await;
    let preflight = |origin: &'static str| {
        reqwest::Client::new()
            .request(reqwest::Method::OPTIONS, format!("{base}/h/echo"))
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .send()
    };
    let ok = preflight("https://app.example").await.unwrap();
    assert_eq!(
        ok.headers()["access-control-allow-origin"],
        "https://app.example"
    );
    assert_eq!(ok.headers()["access-control-allow-credentials"], "true");
    let evil = preflight("https://evil.example").await.unwrap();
    assert!(evil.headers().get("access-control-allow-origin").is_none());

    let err = build_err(
        r#"
[http.cors]
allowed_origins = ["*"]
allow_credentials = true
"#,
    )
    .await;
    assert!(err.contains("allow_credentials"), "{err}");
    let err = build_err("[http.cors]\nallowed_origins = [\"https://*.example\"]\n").await;
    assert!(err.contains("not an origin"), "{err}");
}

#[tokio::test]
async fn body_and_time_limits() {
    let base = serve(
        "[http]\nmax_body_bytes = 64\nrequest_timeout_secs = 1\n",
        Profile::Test,
    )
    .await;
    let client = reqwest::Client::new();
    let small = client
        .post(format!("{base}/h/echo"))
        .json(&serde_json::json!({ "a": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(small.status().as_u16(), 200);
    let big = client
        .post(format!("{base}/h/echo"))
        .json(&serde_json::json!({ "a": "x".repeat(200) }))
        .send()
        .await
        .unwrap();
    assert_eq!(big.status().as_u16(), 413);
    assert_eq!(big.headers()["content-type"], "application/problem+json");

    let slow = reqwest::get(format!("{base}/h/slow")).await.unwrap();
    assert_eq!(slow.status().as_u16(), 503);
    let body = slow.text().await.unwrap();
    assert!(body.contains("took too long"), "{body}");
}

#[tokio::test]
async fn rate_limits_per_client() {
    let base = serve(
        "[http.rate_limit]\nrequests_per_minute = 3\n",
        Profile::Test,
    )
    .await;
    for _ in 0..3 {
        let r = reqwest::get(format!("{base}/h/ok")).await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
    }
    let limited = reqwest::get(format!("{base}/h/ok")).await.unwrap();
    assert_eq!(limited.status().as_u16(), 429);
    let retry: u64 = limited.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry));
    // X-Forwarded-For is ignored unless the peer is a trusted proxy.
    let spoofed = reqwest::Client::new()
        .get(format!("{base}/h/ok"))
        .header("x-forwarded-for", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert_eq!(spoofed.status().as_u16(), 429);

    // Behind a trusted proxy (here: the loopback peer), the forwarded client counts.
    let proxied = serve(
        "[http.rate_limit]\nrequests_per_minute = 1\ntrusted_proxies = [\"127.0.0.1\"]\n",
        Profile::Test,
    )
    .await;
    let get = |ip: &'static str| {
        reqwest::Client::new()
            .get(format!("{proxied}/h/ok"))
            .header("x-forwarded-for", ip)
            .send()
    };
    assert_eq!(get("203.0.113.1").await.unwrap().status().as_u16(), 200);
    assert_eq!(get("203.0.113.1").await.unwrap().status().as_u16(), 429);
    assert_eq!(get("203.0.113.2").await.unwrap().status().as_u16(), 200);
}

/// K67: a dev or test server on localhost answers only requests addressed
/// to localhost, so a web page cannot reach it through DNS rebinding (in
/// test, `TestIdentity` trusts a header). In process, a request without
/// `Host` still works in test.
#[tokio::test]
async fn test_servers_on_localhost_refuse_other_hosts() {
    let base = serve("", Profile::Test).await;
    let client = reqwest::Client::new();
    let res = client
        .get(format!("{base}/h/ok"))
        .header("host", "rebind.example")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 403);
    let res = client.get(format!("{base}/h/ok")).send().await.unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let res = client
        .get(format!("{base}/h/ok"))
        .header("host", "localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .build()
        .await
        .unwrap();
    let res = phurax_http::Router::oneshot(
        app.router(),
        phurax::__private::http::http::Request::get("/h/ok")
            .body(phurax::__private::http::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(res.status().as_u16(), 200);
}

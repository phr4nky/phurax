//! REST client: named clients, error mapping, limits and SSRF protection
//! against a real upstream server.

use std::time::Duration;

use phurax::prelude::*;
use phurax::{Config, Profile};
use phurax_http::response::{IntoResponse, Redirect};
use phurax_http::routing::get;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, PartialEq)]
struct User {
    id: u32,
    name: String,
}

#[rest_client("upstream")]
pub struct UpstreamApi;

#[service]
struct Proxy {
    #[inject]
    upstream: UpstreamApi,
}

#[controller("/proxy")]
impl Proxy {
    #[get("/boom")]
    #[permit_all]
    async fn boom(&self) -> Result<User> {
        self.upstream.get_json("/boom").await
    }
}

async fn upstream() -> std::net::SocketAddr {
    let router = phurax_http::Router::new()
        .route(
            "/v1/users/{id}",
            get(
                |phurax_http::extract::Path(id): phurax_http::extract::Path<u32>| async move {
                    phurax_http::Json(User {
                        id,
                        name: format!("user {id}"),
                    })
                },
            ),
        )
        .route(
            "/v1/missing",
            get(|| async { phurax_http::http::StatusCode::NOT_FOUND }),
        )
        .route(
            "/v1/boom",
            get(|| async {
                (
                    phurax_http::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "stack trace: password=hunter2",
                )
            }),
        )
        .route(
            "/v1/teapot",
            get(|| async { phurax_http::http::StatusCode::IM_A_TEAPOT }),
        )
        .route("/v1/big", get(|| async { "x".repeat(2 << 20) }))
        .route(
            "/v1/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                "late"
            }),
        )
        .route(
            "/v1/echo",
            get(|q: phurax_http::extract::RawQuery| async move { q.0.unwrap_or_default() }),
        )
        .route(
            "/v1/hop",
            get(|| async { Redirect::temporary("/v1/users/2") }),
        )
        .route(
            "/v1/escape",
            get(|headers: phurax_http::http::HeaderMap| async move {
                let host = headers["host"].to_str().unwrap().to_string();
                let port = host.rsplit(':').next().unwrap().to_string();
                Redirect::temporary(&format!("http://localhost:{port}/v1/users/3")).into_response()
            }),
        )
        .route(
            "/v1/metadata",
            get(|| async { Redirect::temporary("http://169.254.169.254/latest/meta-data/") }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    addr
}

async fn app(addr: std::net::SocketAddr) -> phurax::App {
    let toml = format!(
        r#"
[rest_client]
timeout_secs = 1

[rest_clients.upstream]
base_url = "http://{addr}/v1"
max_response_bytes = 1048576
"#
    );
    Phurax::builder()
        .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap()
}

#[tokio::test]
async fn named_client_calls_its_upstream() {
    let addr = upstream().await;
    let app = app(addr).await;
    let api = app.container().get::<UpstreamApi>().await.unwrap();

    let u: User = api.get_json("/users/7").await.unwrap();
    assert_eq!(
        u,
        User {
            id: 7,
            name: "user 7".into()
        }
    );
    // Same-origin redirect is followed.
    let u: User = api.get_json("/hop").await.unwrap();
    assert_eq!(u.id, 2);
    assert_eq!(api.get_json_opt::<User>("/missing").await.unwrap(), None);
    // Query values are encoded, path segments with encode_segment.
    let echo = api
        .get("/echo")
        .query("q", "a b&c=d")
        .send()
        .await
        .unwrap()
        .text();
    assert_eq!(echo, "q=a+b%26c%3Dd");
    // A `..` part keeps its separator encoded once more, so a backend
    // that decodes `%2F` before routing still sees one segment.
    let seg = phurax::rest::encode_segment("../admin");
    assert_eq!(
        api.url(&format!("/users/{seg}")).unwrap().path(),
        "/v1/users/..%252Fadmin"
    );
    assert!(api.url("/users/..%2Fadmin").is_err());

    // Error mapping.
    let status = |r: Result<User>| r.unwrap_err().status().as_u16();
    assert_eq!(status(api.get_json("/boom").await), 503);
    assert_eq!(status(api.get_json("/teapot").await), 500);
    assert_eq!(status(api.get_json("/big").await), 500);
    let started = std::time::Instant::now();
    assert_eq!(status(api.get_json("/slow").await), 503);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn ssrf_is_refused() {
    let addr = upstream().await;
    let app = app(addr).await;
    let api = app.container().get::<UpstreamApi>().await.unwrap();
    let status = |r: Result<User>| r.unwrap_err().status().as_u16();

    // Paths cannot leave the base URL.
    assert_eq!(status(api.get_json("//evil.example/x").await), 400);
    assert_eq!(status(api.get_json("/../admin").await), 400);
    assert_eq!(status(api.get_json("http://169.254.169.254/").await), 400);
    // Redirects to other hosts and to internal addresses are refused.
    assert_eq!(status(api.get_json("/escape").await), 400);
    assert_eq!(status(api.get_json("/metadata").await), 400);

    // The default client reaches public hosts only: internal names and
    // literals are refused before a connection is made.
    let open = app.container().get::<RestClient>().await.unwrap();
    for url in [
        format!("http://{addr}/v1/users/1"),
        format!("http://localhost:{}/v1/users/1", addr.port()),
        format!("http://[::ffff:127.0.0.1]:{}/v1/users/1", addr.port()),
        format!("http://2130706433:{}/v1/users/1", addr.port()),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "file:///etc/passwd".to_string(),
    ] {
        assert_eq!(status(open.get_json(&url).await), 400, "{url}");
    }
}

#[tokio::test]
async fn upstream_details_do_not_leak() {
    let addr = upstream().await;
    let app = app(addr).await;
    let listener = app.bind().await.unwrap();
    let local = listener.local_addr().unwrap();
    tokio::spawn(async move { app.serve_on(listener).await.unwrap() });
    let res = reqwest::get(format!("http://{local}/proxy/boom"))
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body = res.text().await.unwrap();
    assert!(
        !body.contains("hunter2") && !body.contains(&addr.to_string()),
        "{body}"
    );
}

#[tokio::test]
async fn configuration_errors_stop_the_startup() {
    let cfg = |toml: &str, p| {
        phurax::rest::clients_from_config(&Config::from_toml_str(toml, p).unwrap())
            .err()
            .map(|e| e.to_string())
    };
    assert!(
        cfg(
            "[rest_clients.a]\nbase_url = \"http://a.internal\"\n",
            Profile::Prod
        )
        .unwrap()
        .contains("plain http")
    );
    assert!(
        cfg(
            "[rest_clients.a]\nbase_url = \"http://a.internal\"\nallow_http = true\n",
            Profile::Prod
        )
        .is_none()
    );
    assert!(
        cfg("[rest_clients.a]\ntimeout_secs = 3\n", Profile::Test)
            .unwrap()
            .contains("base_url is missing")
    );
    assert!(
        cfg(
            "[rest_clients.a]\nbase_url = \"https://a\"\nretries = 3\n",
            Profile::Test
        )
        .unwrap()
        .contains("retries")
    );
    assert!(
        cfg(
            "[rest_client]\nallowed_networks = [\"10.0.0.0/40\"]\n",
            Profile::Test
        )
        .unwrap()
        .contains("allowed_networks")
    );
    assert!(
        cfg("[rest_client]\nbase_url = \"https://a\"\n", Profile::Test)
            .unwrap()
            .contains("[rest_clients.<name>]")
    );
}

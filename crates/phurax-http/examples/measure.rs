//! What the HTTP layer costs: the same `GET /hello/{name}` answered by hyper
//! alone, axum, this crate, and a complete Phurax application.
//!
//! `cargo run --release -p phurax-http --example measure`
//!
//! First in process (time per request on one thread, without a socket), then
//! over loopback TCP (requests per second, keep-alive, two server threads).
//! The variants take turns, and the median of the rounds counts.
//!
//! With `-- phurax` it compares Phurax with parts of itself switched off.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use phurax::prelude::*;
use phurax_http::{Access, App, Body, BoxFuture, Middleware as OwnMiddleware, Next as OwnNext};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

/// As many as Phurax puts around a request by default.
const LAYERS: usize = 8;
const ROUNDS: usize = 9;
const CONNECTIONS: usize = 64;

#[derive(serde::Serialize)]
struct Greeting {
    message: String,
}

fn greeting(name: &str) -> Greeting {
    Greeting {
        message: format!("Hello, {name}!"),
    }
}

// Phurax as an application uses it.
#[service]
struct Greeter;

#[controller("/hello")]
impl Greeter {
    #[get("/{name}")]
    #[permit_all]
    async fn hello(&self, name: String) -> Result<String> {
        serde_json::to_string(&greeting(&name)).map_err(Error::from)
    }
}

/// A middleware does a little: it adds a header.
fn mark(headers: &mut http::HeaderMap, i: usize) {
    const NAMES: [&str; LAYERS] = ["x-0", "x-1", "x-2", "x-3", "x-4", "x-5", "x-6", "x-7"];
    headers.insert(NAMES[i], HeaderValue::from_static("nosniff"));
}

fn axum_app(layers: usize) -> axum::Router {
    let mut router = axum::Router::new().route(
        "/hello/{name}",
        axum::routing::get(
            |axum::extract::Path(name): axum::extract::Path<String>| async move {
                axum::Json(greeting(&name))
            },
        ),
    );
    for i in 0..layers {
        router = router.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| async move {
                let mut res = next.run(req).await;
                mark(res.headers_mut(), i);
                res
            },
        ));
    }
    router
}

struct Mark(usize);

impl OwnMiddleware for Mark {
    fn handle<'a>(
        &'a self,
        req: phurax_http::Request,
        next: OwnNext<'a>,
    ) -> BoxFuture<'a, phurax_http::Response> {
        Box::pin(async move {
            let mut res = next.run(req).await;
            mark(res.headers_mut(), self.0);
            res
        })
    }
}

fn own_app(layers: usize) -> Arc<App> {
    let app = App::builder()
        .route(
            Method::GET,
            "/hello/{name}",
            Access::Public,
            |req: phurax_http::Request| async move {
                phurax_http::json(
                    StatusCode::OK,
                    &greeting(req.param("name").unwrap_or_default()),
                )
            },
        )
        .unwrap();
    (0..layers)
        .fold(app, |app, i| app.middleware(Mark(i)))
        .build()
}

async fn phurax_app(bare: bool, toml: &str) -> axum::Router {
    // Bare: without the observability extension (log, spans, metrics).
    let builder = if bare {
        Phurax::builder_bare()
    } else {
        Phurax::builder()
    };
    let app = builder
        .config(phurax::Config::from_toml_str(toml, phurax::Profile::Prod).unwrap())
        .set("log.level", "error")
        .build()
        .await
        .unwrap();
    // The router holds what it needs of the application.
    app.router()
}

/// The answer without any HTTP layer: what every variant has to do anyway.
fn by_hand(path: &str) -> phurax_http::Response {
    let name = path.strip_prefix("/hello/").unwrap_or_default();
    phurax_http::json(StatusCode::OK, &greeting(name))
}

/// One request in process.
#[derive(Clone)]
enum Variant {
    Hyper,
    Axum(axum::Router),
    Own(Arc<App>),
}

impl Variant {
    /// The number of bytes of the answer.
    async fn once(&self) -> usize {
        let head = http::Request::get("/hello/world").header("host", "localhost");
        let read = match self {
            Self::Hyper => {
                let req = head.body(Body::empty()).unwrap();
                by_hand(req.uri().path()).into_body().collect().await.ok()
            }
            Self::Own(app) => {
                let req = head.body(Body::empty()).unwrap();
                app.handle(req).await.into_body().collect().await.ok()
            }
            Self::Axum(router) => {
                let req = head.body(axum::body::Body::empty()).unwrap();
                let res = router.clone().oneshot(req).await.unwrap();
                assert_eq!(res.status(), 200);
                return res.into_body().collect().await.unwrap().to_bytes().len();
            }
        };
        read.unwrap().to_bytes().len()
    }

    async fn serve(self, listener: tokio::net::TcpListener) {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = socket.set_nodelay(true);
            let this = self.clone();
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(socket);
                let server = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                match this {
                    Self::Hyper => {
                        let service = hyper::service::service_fn(
                            |req: http::Request<hyper::body::Incoming>| async move {
                                Ok::<_, Infallible>(by_hand(req.uri().path()))
                            },
                        );
                        let _ = server.serve_connection(io, service).await;
                    }
                    Self::Own(app) => {
                        let _ = server.serve_connection(io, app.service()).await;
                    }
                    Self::Axum(router) => {
                        let service = hyper_util::service::TowerToHyperService::new(router);
                        let _ = server.serve_connection(io, service).await;
                    }
                }
            });
        }
    }
}

/// Requests per second over loopback.
fn over_tcp(variant: Variant, duration: Duration) -> f64 {
    let runtime = |threads| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .enable_all()
            .build()
            .unwrap()
    };
    let (server, client) = (runtime(2), runtime(6));
    let listener = server
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    server.spawn(variant.serve(listener));
    let done = client.block_on(async move {
        let warm = Instant::now() + duration / 4;
        let end = warm + duration;
        let mut tasks = Vec::new();
        for _ in 0..CONNECTIONS {
            tasks.push(tokio::spawn(async move {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                s.set_nodelay(true).unwrap();
                let mut buf = [0u8; 4096];
                let mut count = 0u64;
                loop {
                    s.write_all(b"GET /hello/world HTTP/1.1\r\nhost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    let mut n = 0;
                    // The answer ends with the JSON object.
                    while n == 0 || buf[n - 1] != b'}' {
                        let got = s.read(&mut buf[n..]).await.unwrap();
                        assert!(got > 0, "closed");
                        n += got;
                    }
                    assert!(buf.starts_with(b"HTTP/1.1 200"));
                    let now = Instant::now();
                    if now >= end {
                        return count;
                    }
                    count += u64::from(now >= warm);
                }
            }));
        }
        let mut sum = 0;
        for t in tasks {
            sum += t.await.unwrap();
        }
        sum
    });
    server.shutdown_background();
    done as f64 / duration.as_secs_f64()
}

/// Median, lowest and highest.
fn spread(mut values: Vec<f64>) -> (f64, f64, f64) {
    values.sort_by(f64::total_cmp);
    (
        values[values.len() / 2],
        values[0],
        values[values.len() - 1],
    )
}

fn main() {
    let one = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let phurax = |bare, toml| Variant::Axum(one.block_on(phurax_app(bare, toml)));
    let variants = if std::env::args().any(|a| a == "phurax") {
        vec![
            ("Phurax today (prod)", phurax(false, "")),
            ("no metrics", phurax(false, "[metrics]\nenabled = false")),
            ("no observability", phurax(true, "")),
            ("no ETags", phurax(false, "[http.etags]\nenabled = false")),
            (
                "no headers",
                phurax(false, "[http.headers]\nenabled = false"),
            ),
            (
                "no timeout",
                phurax(false, "[http]\nrequest_timeout_secs = 0"),
            ),
            (
                "none of them",
                phurax(
                    true,
                    "[http]\nrequest_timeout_secs = 0\n[http.etags]\nenabled = false\n\
                     [http.headers]\nenabled = false",
                ),
            ),
        ]
    } else {
        vec![
            ("hyper alone", Variant::Hyper),
            ("axum", Variant::Axum(axum_app(0))),
            ("own", Variant::Own(own_app(0))),
            ("axum, 8 layers", Variant::Axum(axum_app(LAYERS))),
            ("own, 8 layers", Variant::Own(own_app(LAYERS))),
            ("Phurax today (prod)", phurax(false, "")),
        ]
    };
    for (name, v) in &variants {
        assert!(one.block_on(v.once()) > 10, "{name}");
    }

    let mut nanos = vec![Vec::new(); variants.len()];
    for round in 0..=ROUNDS {
        for (i, (_, v)) in variants.iter().enumerate() {
            const N: u32 = 50_000;
            let started = Instant::now();
            one.block_on(async {
                for _ in 0..N {
                    std::hint::black_box(v.once().await);
                }
            });
            // The first round warms up.
            if round > 0 {
                nanos[i].push(started.elapsed().as_nanos() as f64 / f64::from(N));
            }
        }
    }
    println!("In process, ns per request: median (lowest to highest)");
    for ((name, _), values) in variants.iter().zip(nanos) {
        let (median, low, high) = spread(values);
        println!("  {name:<22} {median:>7.0}  ({low:.0} to {high:.0})");
    }

    let mut rates = vec![Vec::new(); variants.len()];
    for _ in 0..5 {
        for (i, (_, v)) in variants.iter().enumerate() {
            rates[i].push(over_tcp(v.clone(), Duration::from_millis(1200)));
        }
    }
    println!("Loopback TCP, {CONNECTIONS} connections, requests/s: median (lowest to highest)");
    for ((name, _), values) in variants.iter().zip(rates) {
        let (median, low, high) = spread(values);
        println!("  {name:<22} {median:>7.0}  ({low:.0} to {high:.0})");
    }
}

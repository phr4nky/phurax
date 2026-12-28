use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn get(path: &str) -> http::Request<Body> {
    http::Request::get(path).body(Body::empty()).unwrap()
}

async fn text(res: Response) -> (u16, String) {
    let status = res.status().as_u16();
    let bytes = res.into_body().read(1 << 20).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// A handler that answers with its name and the parameter `p`.
fn named(name: &'static str) -> impl Handler {
    move |req: Request| async move {
        let p = req.param("p").unwrap_or("-");
        Response::new(Body::from(format!("{name} {p}").into_bytes()))
    }
}

fn routes(paths: &[(Method, &'static str)]) -> Arc<App> {
    paths
        .iter()
        .fold(App::builder(), |app, (method, path)| {
            app.route(method.clone(), path, Access::Public, named(path))
                .unwrap()
        })
        .build()
}

#[tokio::test]
async fn the_most_specific_path_wins() {
    let app = routes(&[
        (Method::GET, "/"),
        (Method::GET, "/users/me"),
        (Method::GET, "/users/{p}"),
        (Method::GET, "/users/{p}/orders"),
        (Method::GET, "/users/me/keys"),
        (Method::DELETE, "/users/{p}"),
        (Method::GET, "/files/{*p}"),
    ]);
    for (path, want) in [
        ("/", "/ -"),
        ("/users/me", "/users/me -"),
        ("/users/7?x=1", "/users/{p} 7"),
        ("/users/a%20b", "/users/{p} a b"),
        // An encoded slash stays inside its parameter.
        ("/users/a%2Fkeys", "/users/{p} a/keys"),
        // `me` leads nowhere here, the parameter does.
        ("/users/me/orders", "/users/{p}/orders me"),
        ("/users/me/keys", "/users/me/keys -"),
        ("/files/a/b.txt", "/files/{*p} a/b.txt"),
    ] {
        assert_eq!(text(app.handle(get(path)).await).await, (200, want.into()));
    }
    for path in [
        "/users",
        "/users/",
        "/users/7/",
        "/files/",
        "/files",
        "//",
        "/Users/me",
    ] {
        assert_eq!(app.handle(get(path)).await.status(), 404, "{path}");
    }
    assert_eq!(app.handle(get("/users/%ff")).await.status(), 400);
    // `DELETE /users/me`: the literal has no DELETE, the parameter has.
    let delete = |path: &str| http::Request::delete(path).body(Body::empty()).unwrap();
    assert_eq!(app.handle(delete("/users/me")).await.status(), 200);
    let refused = app.handle(delete("/users/7/orders")).await;
    assert_eq!(refused.status(), 405);
    assert_eq!(refused.headers()["allow"], "GET, HEAD");
}

#[test]
fn malformed_and_duplicate_routes_are_refused() {
    let add = |paths: &[&'static str]| {
        paths.iter().try_fold(App::builder(), |app, path| {
            app.route(Method::GET, path, Access::Public, named(path))
        })
    };
    assert!(add(&["/a/{x}", "/a/{y}/b"]).is_ok());
    for paths in [
        &["a"][..],
        &["/a", "/a"],
        &["/a/{x}", "/a/{y}"],
        &["/a/x{y}"],
        &["/a/{}"],
        &["/a/{*}"],
        &["/a/{*x}/b"],
        &["/{x}/{x}"],
    ] {
        assert!(add(paths).is_err(), "{paths:?}");
    }
}

/// Takes the caller from the header `user`.
struct Login;

impl Middleware for Login {
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a>) -> BoxFuture<'a, Response> {
        let user = req.head.headers.get("user").and_then(|v| v.to_str().ok());
        if let Some(role) = user {
            let principal = Principal::new("someone", [role]);
            req.head.extensions.insert(principal);
        }
        next.run(req)
    }
}

/// Fails the test when it is read.
struct Untouchable;

impl http_body::Body for Untouchable {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        panic!("the body of a refused request was read")
    }
}

#[tokio::test]
async fn refused_callers_reach_no_handler_and_no_body() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let handler = |req: Request| async move {
        CALLS.fetch_add(1, Ordering::Relaxed);
        req.bytes()
            .await
            .map_or_else(error, |_| Response::new(Body::empty()))
    };
    let app = App::builder()
        .middleware(Login)
        .route(Method::POST, "/admin", Access::Roles(&["admin"]), handler)
        .unwrap()
        .route(Method::POST, "/link", Access::SignedUrl, handler)
        .unwrap()
        .build();
    let post = |path: &str, user: Option<&str>, body: Body| {
        let mut req = http::Request::post(path);
        if let Some(user) = user {
            req = req.header("user", user);
        }
        req.body(body).unwrap()
    };
    let refused = || Body::stream(Untouchable);
    assert_eq!(
        app.handle(post("/admin", None, refused())).await.status(),
        401
    );
    assert_eq!(
        app.handle(post("/admin", Some("clerk"), refused()))
            .await
            .status(),
        403
    );
    // A grant that came with the request is not believed.
    let mut forged = post("/link", Some("admin"), refused());
    forged
        .extensions_mut()
        .insert(SignedUrlGrant::__verified(None, "k".into(), u64::MAX));
    assert_eq!(app.handle(forged).await.status(), 403);
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    let admin = post("/admin", Some("admin"), Body::empty());
    assert_eq!(app.handle(admin).await.status(), 200);
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn bodies_are_limited_and_errors_do_not_leak() {
    let app = App::builder()
        .max_body_bytes(20)
        .route(Method::POST, "/", Access::Public, |req: Request| async {
            match req.json::<serde_json::Value>().await {
                Ok(v) => json(StatusCode::OK, &v),
                Err(e) => error(e),
            }
        })
        .unwrap()
        .route(Method::GET, "/fail", Access::Public, |_| async {
            error(Error::internal(std::io::Error::other("MARKER password")))
        })
        .unwrap()
        .build();
    let post = |kind: &str, body: Body| {
        http::Request::post("/")
            .header("content-type", kind)
            .body(body)
            .unwrap()
    };
    let bytes = |s: &str| Body::from(s.as_bytes().to_vec());
    // The same bytes without a length known up front.
    let chunked = |s: &str| {
        let body = http_body_util::Full::new(Bytes::from(s.as_bytes().to_vec()));
        Body::stream(http_body_util::StreamBody::new(Chunks(body)))
    };
    let long = format!("[{}]", "1,".repeat(40));
    let json = "application/json; charset=utf-8";
    assert_eq!(
        text(app.handle(post(json, bytes("[1,2]"))).await).await,
        (200, "[1,2]".into())
    );
    assert_eq!(app.handle(post(json, chunked("[1,2]"))).await.status(), 200);
    assert_eq!(app.handle(post(json, bytes(&long))).await.status(), 413);
    assert_eq!(app.handle(post(json, chunked(&long))).await.status(), 413);
    assert_eq!(app.handle(post(json, bytes("[1,"))).await.status(), 400);
    assert_eq!(
        app.handle(post("text/plain", bytes("[1]"))).await.status(),
        415
    );
    let (status, body) = text(app.handle(get("/fail")).await).await;
    assert_eq!(status, 500);
    assert!(!body.contains("MARKER"), "{body}");
}

/// The frames of a body as a stream, so its length is unknown.
struct Chunks(http_body_util::Full<Bytes>);

impl futures_util::Stream for Chunks {
    type Item = Result<http_body::Frame<Bytes>, Infallible>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        http_body::Body::poll_frame(Pin::new(&mut self.0), cx)
    }
}

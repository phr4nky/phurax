use std::future::IntoFuture as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::{HeaderMap, Method, StatusCode};
use http_body::Body as _;

use crate::body::{Body, to_bytes};
use crate::extract::*;
use crate::middleware::{Next, from_fn, map_response};
use crate::response::sse::{Event, KeepAlive, Sse};
use crate::response::{Html, IntoResponse, Redirect, Response};
use crate::routing::{any, delete, get, post};
use crate::{Form, Json, Router};

fn request(method: Method, path: &str) -> Request {
    let req = Request::builder().method(method).uri(path);
    req.body(Body::empty()).unwrap()
}

async fn send(app: &Router, method: Method, path: &str) -> Response {
    let req = request(method, path);
    app.clone().oneshot(req).await.unwrap()
}

async fn text(res: Response) -> (u16, String) {
    let status = res.status().as_u16();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn fetch(app: &Router, path: &str) -> (u16, String) {
    text(send(app, Method::GET, path).await).await
}

/// Answers with the route's template and its parameters.
async fn show(path: MatchedPath, Path(params): Path<Vec<(String, String)>>) -> String {
    let values: Vec<String> = params
        .into_iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect();
    format!("{} {}", path.as_str(), values.join("&"))
}

async fn template(path: MatchedPath) -> String {
    path.as_str().to_string()
}

#[tokio::test]
async fn the_most_specific_path_wins() {
    let mut app = Router::new();
    for path in [
        "/",
        "/users/me",
        "/users/{id}",
        "/users/{user}/orders",
        "/users/me/keys",
        "/files/{*rest}",
    ] {
        app = app.route(path, get(template));
    }
    for (path, want) in [
        ("/", "/"),
        ("/users/me", "/users/me"),
        ("/users/7?x=1", "/users/{id}"),
        ("/users/a%2Fkeys", "/users/{id}"),
        // `me` leads nowhere here, the parameter does.
        ("/users/me/orders", "/users/{user}/orders"),
        ("/users/me/keys", "/users/me/keys"),
        // An encoded literal is not the literal.
        ("/users/%6de", "/users/{id}"),
        ("/files/a/b.txt", "/files/{*rest}"),
    ] {
        assert_eq!(fetch(&app, path).await, (200, want.into()), "{path}");
    }
    for path in [
        "/users",
        "/users/",
        "/users/7/",
        "/files",
        "/files/",
        "//",
        "/Users/me",
        "//users/me",
    ] {
        assert_eq!(fetch(&app, path).await.0, 404, "{path}");
    }
    let star = send(&app, Method::OPTIONS, "*").await;
    assert_eq!(star.status(), 404);
}

#[test]
fn malformed_and_duplicate_routes_are_refused() {
    let add = |paths: &'static [&'static str]| {
        std::panic::catch_unwind(|| {
            (paths.iter()).fold(Router::<()>::new(), |app, path| {
                app.route(path, get(template))
            })
        })
    };
    assert!(add(&["/a/{x}", "/a/{y}/b"]).is_ok());
    for paths in [
        &["a"][..],
        &["/a", "/a"],
        &["/a/{x}", "/a/{y}"],
        &["/a/x{y}"],
        &["/a/:y"],
        &["/a/*y"],
        &["/a/{}"],
        &["/a/{*}"],
        &["/a/{*x}/b"],
        &["/{x}/{x}"],
    ] {
        assert!(add(paths).is_err(), "{paths:?}");
    }
}

#[tokio::test]
async fn methods_of_a_path() {
    let app: Router = Router::new()
        .route("/x", get(|| async { "body" }))
        .route("/x", post(|| async { "posted" }))
        .route("/any", any(|m: Method| async move { m.to_string() }))
        .route("/x/{id}", delete(|| async { "deleted" }));
    assert_eq!(fetch(&app, "/x").await, (200, "body".into()));
    let head = send(&app, Method::HEAD, "/x").await;
    assert_eq!(head.headers()["content-length"], "4");
    assert_eq!(text(head).await, (200, String::new()));
    let refused = send(&app, Method::PUT, "/x").await;
    assert_eq!(refused.status(), 405);
    assert_eq!(refused.headers()["allow"], "GET,POST,HEAD");
    let refused = send(&app, Method::GET, "/x/1").await;
    assert_eq!(refused.headers()["allow"], "DELETE");
    let brew = Method::from_bytes(b"BREW").unwrap();
    assert_eq!(text(send(&app, brew, "/any").await).await.1, "BREW");
}

#[tokio::test]
async fn path_parameters() {
    #[derive(serde::Deserialize)]
    struct Order {
        user: String,
        order: Option<u32>,
    }
    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Color {
        Red,
    }
    let app: Router = Router::new()
        .route("/raw/{a}/{b}", get(show))
        .route(
            "/n/{id}",
            get(|Path(id): Path<u8>| async move { id.to_string() }),
        )
        .route(
            "/c/{c}",
            get(|Path(c): Path<Color>| async move { format!("{c:?}") }),
        )
        .route(
            "/two/{a}/{b}",
            get(|Path((a, b)): Path<(String, i64)>| async move { format!("{a} {b}") }),
        )
        .route(
            "/named/{order}/{user}",
            get(|Path(o): Path<Order>| async move { format!("{} {:?}", o.user, o.order) }),
        )
        .route("/wrong/{a}/{b}", get(|Path(_): Path<u8>| async { "" }));
    for (path, want) in [
        ("/raw/x/a%20b%2Fc+d", "/raw/{a}/{b} a=x&b=a b/c+d"),
        ("/n/255", "255"),
        ("/c/red", "Red"),
        ("/two/%C3%BC/-5", "ü -5"),
        ("/named/3/ann", "ann Some(3)"),
    ] {
        assert_eq!(fetch(&app, path).await, (200, want.into()), "{path}");
    }
    // The answer names the parameter, never what was sent.
    for path in [
        "/n/256",
        "/n/S3CR3T",
        "/c/S3CR3T",
        "/two/S3CR3T/x",
        "/n/%ff",
    ] {
        let (status, answer) = fetch(&app, path).await;
        assert_eq!(status, 400, "{path}");
        assert!(answer.contains("path parameter `"), "{answer}");
        assert!(
            !answer.contains("S3CR3T") && !answer.contains("256"),
            "{answer}"
        );
    }
    assert_eq!(fetch(&app, "/wrong/1/2").await.0, 500);
}

#[tokio::test]
async fn layers_wrap_what_was_added_before() {
    fn mark(name: &'static str) -> impl crate::middleware::Layer {
        from_fn(move |req: Request, next: Next| async move {
            let mut res = next.run(req).await;
            res.headers_mut().append("x", name.parse().unwrap());
            res
        })
    }
    let marks = |res: Response| -> Vec<String> {
        let all = res.headers().get_all("x").iter();
        all.map(|v| v.to_str().unwrap().to_string()).collect()
    };
    let inner: Router = Router::new()
        .route(
            "/a",
            get(|| async {})
                .route_layer(mark("route"))
                .post(|| async {}),
        )
        .layer(mark("inner"));
    let app = Router::new()
        .route("/b", get(|| async {}))
        .merge(inner)
        .fallback(|| async { (StatusCode::NOT_FOUND, "none") })
        .route_layer(mark("routes"))
        .layer(mark("outer"))
        .route("/late", get(|| async {}));
    for (method, path, want) in [
        (
            Method::GET,
            "/a",
            &["route", "inner", "routes", "outer"][..],
        ),
        (Method::POST, "/a", &["inner", "routes", "outer"]),
        // `405` and `404`: the layers around everything, not the routes'.
        (Method::PUT, "/a", &["inner", "outer"]),
        (Method::GET, "/b", &["routes", "outer"]),
        (Method::GET, "/none", &["outer"]),
        (Method::GET, "/late", &[]),
    ] {
        let res = send(&app, method.clone(), path).await;
        assert_eq!(marks(res), want, "{method} {path}");
    }
}

/// What the access guard of a controller relies on: a layer that answers
/// itself keeps the request from the extractors, the handler and the body.
#[tokio::test]
async fn a_refused_request_reaches_nothing_behind_the_layer() {
    static READ: AtomicUsize = AtomicUsize::new(0);
    static CALLED: AtomicUsize = AtomicUsize::new(0);
    let guarded = post(|_: Path<u8>, _: Bytes| async {
        CALLED.fetch_add(1, Ordering::Relaxed);
    })
    .route_layer(from_fn(|req: Request, next: Next| async move {
        if req.headers().contains_key("key") {
            return next.run(req).await;
        }
        StatusCode::UNAUTHORIZED.into_response()
    }));
    let app: Router = Router::new().route("/{id}", guarded);
    let body = || {
        Body::from_stream(stream::once(async {
            READ.fetch_add(1, Ordering::Relaxed);
            Ok::<_, std::io::Error>("data")
        }))
    };
    // Also when the parameter is not even valid.
    for path in ["/1", "/x", "/%ff"] {
        let req = Request::post(path).body(body()).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), 401, "{path}");
    }
    let count = || (READ.load(Ordering::Relaxed), CALLED.load(Ordering::Relaxed));
    assert_eq!(count(), (0, 0));
    let req = Request::post("/1").header("key", "k").body(body()).unwrap();
    assert_eq!(app.oneshot(req).await.unwrap().status(), 200);
    assert_eq!(count(), (1, 1));
}

#[tokio::test]
async fn what_the_caller_put_into_the_request_is_not_the_match() {
    let inner: Router = Router::new().route("/{id}", get(show));
    let app: Router = Router::new().route(
        "/{id}",
        get(move |mut req: Request| {
            let inner = inner.clone();
            async move {
                *req.uri_mut() = "/other".parse().unwrap();
                inner.oneshot(req).await
            }
        }),
    );
    assert_eq!(fetch(&app, "/first").await.1, "/{id} id=other");
}

#[tokio::test]
async fn bodies_are_limited_and_errors_do_not_echo() {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct Login {
        user: u32,
    }
    let app: Router = Router::new()
        .route("/json", post(|Json(l): Json<Login>| async move { Json(l) }))
        .route("/form", post(|Form(l): Form<Login>| async move { Json(l) }))
        .route("/text", post(|body: String| async move { body }))
        .layer(DefaultBodyLimit::max(30));
    let post = async |path: &str, kind: &str, body: Body| {
        let req = Request::post(path).header("content-type", kind);
        text(app.clone().oneshot(req.body(body).unwrap()).await.unwrap()).await
    };
    let json = "application/json; charset=utf-8";
    let form = "application/x-www-form-urlencoded";
    // Without a length known up front.
    let pieces = |s: String| {
        let pieces: Vec<_> = s
            .bytes()
            .map(|b| Ok::<_, std::io::Error>(vec![b]))
            .collect();
        Body::from_stream(stream::iter(pieces))
    };
    let ok = (200, r#"{"user":7}"#.to_string());
    assert_eq!(post("/json", json, r#"{"user":7}"#.into()).await, ok);
    assert_eq!(
        post("/json", "application/a+json", r#"{"user":7}"#.into()).await,
        ok
    );
    assert_eq!(post("/form", form, "user=7".into()).await, ok);
    let long = format!("{{\"user\":7{}}}", " ".repeat(30));
    for body in [long.clone().into(), pieces(long)] {
        assert_eq!(post("/json", json, body).await.0, 413);
    }
    assert_eq!(
        post("/json", json, pieces(r#"{"user":7}"#.into())).await,
        ok
    );
    assert_eq!(post("/text", "", vec![0xff].into()).await.0, 400);
    for (path, kind, body, status) in [
        ("/json", json, r#"{"user":"S3CR3T"}"#, 422),
        ("/json", json, r#"{"user":S3CR3T"#, 400),
        ("/json", "text/plain", r#"{"user":7}"#, 415),
        ("/form", form, "user=S3CR3T", 422),
        ("/form", "text/plain", "user=7", 415),
    ] {
        let (got, answer) = post(path, kind, body.into()).await;
        assert_eq!(got, status, "{body}");
        assert!(!answer.contains("S3CR3T"), "{answer}");
    }
}

#[tokio::test]
async fn state_extensions_and_options() {
    let app: Router =
        Router::new()
            .route(
                "/",
                get(
                    |State(n): State<Arc<u8>>, Extension(e): Extension<&'static str>| async move {
                        format!("{n} {e}")
                    },
                ),
            )
            .layer(Extension("ext"))
            .route(
                "/missing",
                get(|e: Option<Extension<u64>>, h: HeaderMap| async move {
                    format!("{} {}", e.is_none(), h.len())
                }),
            )
            .route("/required", get(|_: Extension<u64>| async {}))
            .route(
                "/query",
                get(
                    |q: Result<Query<Vec<(String, u8)>>, Rejection>| async move {
                        q.is_ok().to_string()
                    },
                ),
            )
            .with_state(Arc::new(5));
    assert_eq!(fetch(&app, "/").await, (200, "5 ext".into()));
    assert_eq!(fetch(&app, "/missing").await, (200, "true 0".into()));
    assert_eq!(fetch(&app, "/required").await.0, 500);
    assert_eq!(fetch(&app, "/query?a=1&b=2").await.1, "true");
    assert_eq!(fetch(&app, "/query?a=x").await.1, "false");
}

#[tokio::test]
async fn responses() {
    let res = (StatusCode::CREATED, [("x-id", "1")], "done").into_response();
    assert_eq!(res.headers()["x-id"], "1");
    assert_eq!(res.headers()["content-type"], "text/plain; charset=utf-8");
    assert_eq!(text(res).await, (201, "done".into()));
    let res = Html("<p>").into_response();
    assert_eq!(res.headers()["content-type"], "text/html; charset=utf-8");
    // A line break cannot become a second header.
    let split = "/a\r\nset-cookie: x=1";
    for res in [
        Redirect::to(split).into_response(),
        ([("x", split)], "").into_response(),
        (StatusCode::OK, [("x", split)], "").into_response(),
    ] {
        assert_eq!(res.status(), 500);
        assert_eq!(res.headers().len(), 0);
    }
    assert_eq!(
        Redirect::to("/b").into_response().headers()["location"],
        "/b"
    );
    let app: Router = Router::new()
        .route("/", get(|| async { "x" }))
        .layer(map_response(|res: Response| async move {
            (StatusCode::ACCEPTED, res)
        }));
    assert_eq!(fetch(&app, "/").await, (202, "x".into()));
}

#[tokio::test]
async fn bodies_are_not_wrapped_twice() {
    let body = Body::new(Body::new(Body::from("abc")));
    assert!(body.is_complete());
    assert_eq!(body.size_hint().exact(), Some(3));
    let streamed = Body::from_stream(stream::iter([Ok::<_, std::io::Error>("a"), Ok("b")]));
    assert!(!streamed.is_complete());
    assert_eq!(to_bytes(streamed, 2).await.unwrap(), "ab");
    assert!(to_bytes(Body::from("abc"), 2).await.is_err());
}

#[tokio::test]
async fn events_cannot_be_forged_through_a_field() {
    let forged = "a\r\ndata: x\n\ndata: y\rid: 1";
    let events = [
        Event::default().event("add").id("7").data("one\ntwo"),
        Event::default().event(forged).id(forged).comment(forged),
        Event::default().data(forged),
        Event::default().retry(Duration::from_millis(1500)),
        Event::default().json_data([1, 2]).unwrap(),
    ];
    let events = events.map(Ok::<_, std::io::Error>);
    let res = Sse::new(stream::iter(events)).into_response();
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    assert_eq!(res.headers()["cache-control"], "no-cache");
    let flat = "a  data: x  data: y id: 1";
    assert_eq!(
        text(res).await.1,
        format!(
            "event: add\nid: 7\ndata: one\ndata: two\n\n\
             : {flat}\nevent: {flat}\nid: {flat}\n\n\
             data: a\ndata: data: x\ndata: \ndata: data: y\ndata: id: 1\n\n\
             retry: 1500\n\ndata: [1,2]\n\n"
        )
    );
}

#[tokio::test(start_paused = true)]
async fn quiet_event_streams_are_kept_alive() {
    let events = stream::once(async {
        tokio::time::sleep(Duration::from_secs(25)).await;
        Ok::<_, std::io::Error>(Event::default().data("late"))
    });
    let keep_alive = KeepAlive::new()
        .interval(Duration::from_secs(10))
        .text("still");
    let res = Sse::new(events).keep_alive(keep_alive).into_response();
    assert_eq!(text(res).await.1, ": still\n\n: still\n\ndata: late\n\n");
}

#[tokio::test]
async fn serves_on_a_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = Router::new().route(
        "/",
        get(|ConnectInfo(a): ConnectInfo<std::net::SocketAddr>| async move { a.ip().to_string() }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(crate::serve(listener, app).connect_info().into_future());
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    tcp.write_all(req).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("\r\n\r\n127.0.0.1"),
        "{answer}"
    );
}

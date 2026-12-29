//! `#[middleware]`: global middleware in `order`, `#[with]` on controllers
//! and endpoints, answers without the endpoint, errors as problem responses.
//! Security: refused requests never reach middleware, and middleware cannot
//! change the caller's principal.

use std::sync::Mutex;

use phurax::RequestId;
use phurax::prelude::*;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};

/// What ran, in order.
#[derive(Default)]
#[service]
struct Trail {
    entries: Mutex<Vec<String>>,
}

impl Trail {
    fn push(&self, entry: &str) {
        self.entries.lock().unwrap().push(entry.to_string());
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.entries.lock().unwrap())
    }
}

#[derive(Default)]
#[service]
struct Outer {
    #[inject]
    trail: Trail,
}

#[middleware(global, order = -10)]
impl Middleware for Outer {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        self.trail.push("outer");
        let mut response = next.run(req).await;
        response
            .headers_mut()
            .insert("x-outer", "1".parse().expect("header"));
        Ok(response)
    }
}

#[derive(Default)]
#[service]
struct Inner {
    #[inject]
    trail: Trail,
}

#[middleware(global, order = 5)]
impl Middleware for Inner {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        // Sees the principal the access rule was checked against.
        let who = phurax::middleware::principal(&req)
            .map(|p| p.subject.clone())
            .unwrap_or_else(|| "anonymous".into());
        self.trail.push(&format!("inner:{who}"));
        Ok(next.run(req).await)
    }
}

#[derive(Default)]
#[service]
struct Named {
    #[inject]
    trail: Trail,
}

#[middleware]
impl Middleware for Named {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        self.trail.push("named");
        Ok(next.run(req).await)
    }
}

#[derive(Default)]
#[service]
struct ShowId {
    #[inject]
    trail: Trail,
}

#[middleware]
impl Middleware for ShowId {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        if let Some(id) = req.extensions().get::<RequestId>() {
            self.trail.push(&format!("id:{id}"));
        }
        Ok(next.run(req).await)
    }
}

/// Answers itself; the endpoint does not run.
#[derive(Default)]
#[service]
struct Maintenance;

#[middleware]
impl Middleware for Maintenance {
    async fn handle(&self, _req: Request, _next: Next) -> Result<Response> {
        Err(Error::unavailable("down for maintenance"))
    }
}

/// Tries to make every caller an admin.
#[derive(Default)]
#[service]
struct Escalate;

#[middleware]
impl Middleware for Escalate {
    async fn handle(&self, mut req: Request, next: Next) -> Result<Response> {
        req.extensions_mut()
            .insert(Principal::new("root", ["admin"]));
        Ok(next.run(req).await)
    }
}

#[derive(Default)]
#[service]
struct Api {
    #[inject]
    trail: Trail,
}

#[controller("/api")]
#[with(Named)]
impl Api {
    #[get("/open")]
    #[permit_all]
    async fn open(&self) -> Result<&'static str> {
        self.trail.push("endpoint");
        Ok("ok")
    }

    #[get("/me")]
    #[authenticated]
    async fn me(&self, principal: Principal) -> Result<String> {
        self.trail.push("endpoint");
        Ok(principal.subject)
    }

    #[get("/id")]
    #[permit_all]
    #[with(ShowId)]
    async fn id(&self) -> Result<&'static str> {
        Ok("ok")
    }

    #[get("/down")]
    #[permit_all]
    #[with(Maintenance)]
    async fn down(&self) -> Result<&'static str> {
        self.trail.push("endpoint");
        Ok("never")
    }

    #[get("/sneaky")]
    #[authenticated]
    #[with(Escalate)]
    async fn sneaky(&self, principal: Principal) -> Result<String> {
        Ok(format!(
            "{} admin={}",
            principal.subject,
            principal.has_role("admin")
        ))
    }
}

async fn get(app: &TestApp, path: &str, user: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new().get(app.url(path));
    if let Some(u) = user {
        req = req.header(TEST_USER_HEADER, u);
    }
    req.send().await.unwrap()
}

async fn trail(app: &TestApp) -> Vec<String> {
    app.container().get::<Trail>().await.unwrap().take()
}

#[phurax::test]
async fn global_then_controller_then_endpoint() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    trail(&app).await;

    let res = get(&app, "/api/open", None).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["x-outer"], "1");
    assert_eq!(
        trail(&app).await,
        ["outer", "inner:anonymous", "named", "endpoint"]
    );

    let res = get(&app, "/api/me", Some("alice; user")).await;
    assert_eq!(res.text().await.unwrap(), "alice");
    assert_eq!(
        trail(&app).await,
        ["outer", "inner:alice", "named", "endpoint"]
    );
}

#[phurax::test]
async fn refused_requests_never_reach_middleware() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    trail(&app).await;
    assert_eq!(get(&app, "/api/me", None).await.status(), 401);
    assert!(trail(&app).await.is_empty());
}

#[phurax::test]
async fn middleware_can_answer_without_the_endpoint() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    trail(&app).await;
    let res = get(&app, "/api/down", None).await;
    assert_eq!(res.status(), 503);
    // A problem response, like any error.
    assert_eq!(res.headers()["content-type"], "application/problem+json");
    assert_eq!(trail(&app).await, ["outer", "inner:anonymous", "named"]);
}

#[phurax::test]
async fn middleware_cannot_change_the_principal() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let res = get(&app, "/api/sneaky", Some("mallory; user")).await;
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "mallory admin=false");
}

#[phurax::test]
async fn global_middleware_can_be_switched_off() {
    let app = TestApp::start_with(
        Phurax::builder()
            .set("middleware.Outer.enabled", false)
            .extension(TestIdentity),
    )
    .await;
    trail(&app).await;
    let res = get(&app, "/api/open", None).await;
    assert!(res.headers().get("x-outer").is_none());
    assert_eq!(trail(&app).await, ["inner:anonymous", "named", "endpoint"]);
}

#[phurax::test]
async fn every_request_has_an_id() {
    let app = TestApp::start_with(Phurax::builder().extension(TestIdentity)).await;
    let res = get(&app, "/api/open", None).await;
    let made = res.headers()["x-request-id"].to_str().unwrap().to_string();
    assert_eq!(made.len(), 32);

    // A plain id of the caller is kept; anything else is replaced.
    let client = reqwest::Client::new();
    let kept = client
        .get(app.url("/api/open"))
        .header("x-request-id", "gw-4711")
        .send()
        .await
        .unwrap();
    assert_eq!(kept.headers()["x-request-id"], "gw-4711");
    let replaced = client
        .get(app.url("/api/open"))
        .header("x-request-id", "x level=error forged=1")
        .send()
        .await
        .unwrap();
    assert_ne!(replaced.headers()["x-request-id"], "x level=error forged=1");
    assert_eq!(replaced.headers()["x-request-id"].len(), 32);

    // Middleware and endpoints see it as a request extension.
    trail(&app).await;
    client
        .get(app.url("/api/id"))
        .header("x-request-id", "abc")
        .send()
        .await
        .unwrap();
    assert!(trail(&app).await.contains(&"id:abc".to_string()));
}

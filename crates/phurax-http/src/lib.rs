//! Experiment: routing and middleware directly on hyper.
//!
//! What it does differently from axum and tower:
//!
//! - **An access rule per route.** [`AppBuilder::route`] takes an [`Access`],
//!   so a route without a rule cannot be written down. The rule is checked
//!   after the middleware (which authenticates) and before the handler sees
//!   the request, so before its body is read.
//! - **A flat list of middleware** instead of services nested in services:
//!   one boxed future per middleware, and nothing is cloned per request.
//! - **Bodies that are complete stay unboxed** ([`Body`]).
//!
//! Tokio and hyper stay. Not a replacement for `phurax-web`: no WebSockets,
//! uploads, gRPC, `HEAD` for streamed bodies, timeouts or CORS.

mod body;
mod router;

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
pub use phurax_core::Access;
use phurax_core::error::Problem;
use phurax_core::{Error, Principal, SignedUrlGrant};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use body::Body;
use router::{Found, Router};

/// A boxed future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// A response.
pub type Response = http::Response<Body>;

/// The most bytes of a request body unless [`AppBuilder::max_body_bytes`]
/// says otherwise (Phurax's `http.max_body_bytes`).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// A request on its way to a handler.
pub struct Request {
    /// Method, URI, headers and extensions.
    pub head: http::request::Parts,
    body: Body,
    params: Vec<(Arc<str>, String)>,
    max_body: usize,
}

impl Request {
    /// The decoded path parameter `name`.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| **n == *name)
            .map(|(_, value)| value.as_str())
    }

    /// The whole body: `413` when it is larger than the limit, whatever its
    /// `Content-Length` says.
    pub async fn bytes(self) -> Result<Bytes, Error> {
        self.body.read(self.max_body).await
    }

    /// The JSON body: `415` for another content type, `400` when it does not
    /// parse.
    pub async fn json<T: DeserializeOwned>(self) -> Result<T, Error> {
        let json = self
            .head
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(Error::unsupported_media_type(
                "send Content-Type: application/json",
            ));
        }
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::bad_request("the body is no valid JSON"))
    }
}

/// `value` as a JSON response.
pub fn json<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => with_type(status, "application/json", bytes),
        Err(e) => error(Error::internal(e)),
    }
}

/// An error as Phurax's problem response; internal details stay out of it.
pub fn error(e: Error) -> Response {
    let status = e.status();
    problem(status, &e.into_problem())
}

fn problem(status: StatusCode, problem: &Problem) -> Response {
    let bytes = serde_json::to_vec(problem).unwrap_or_default();
    with_type(status, "application/problem+json", bytes)
}

fn with_type(status: StatusCode, content_type: &'static str, bytes: Vec<u8>) -> Response {
    let mut res = Response::new(Body::from(bytes));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res
}

/// Answers requests of a route: any `async fn(Request) -> Response`.
pub trait Handler: Send + Sync + 'static {
    /// Answers the request.
    fn call(&self, req: Request) -> BoxFuture<'static, Response>;
}

impl<F, Fut> Handler for F
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    fn call(&self, req: Request) -> BoxFuture<'static, Response> {
        Box::pin(self(req))
    }
}

/// Code around every request, also those no route takes.
pub trait Middleware: Send + Sync + 'static {
    /// Passes the request on with [`Next::run`], or answers it itself.
    fn handle<'a>(&'a self, req: Request, next: Next<'a>) -> BoxFuture<'a, Response>;
}

/// The rest of the way to the handler.
pub struct Next<'a> {
    app: &'a App,
    /// The index of the next middleware.
    at: usize,
}

impl<'a> Next<'a> {
    /// Runs the remaining middleware and the handler.
    pub fn run(self, req: Request) -> BoxFuture<'a, Response> {
        match self.app.middleware.get(self.at) {
            Some(middleware) => middleware.handle(
                req,
                Next {
                    app: self.app,
                    at: self.at + 1,
                },
            ),
            None => self.app.dispatch(req),
        }
    }
}

pub(crate) struct Route {
    access: Access,
    handler: Box<dyn Handler>,
}

/// Collects routes and middleware.
pub struct AppBuilder {
    router: Router,
    middleware: Vec<Box<dyn Middleware>>,
    max_body: usize,
}

impl AppBuilder {
    /// Adds a route. `path` has parameters as `{name}`, and as its last
    /// segment `{*rest}` for everything that follows. Fails for a path that
    /// is malformed or taken.
    pub fn route(
        mut self,
        method: Method,
        path: &str,
        access: Access,
        handler: impl Handler,
    ) -> Result<Self, Error> {
        let route = Route {
            access,
            handler: Box::new(handler),
        };
        self.router.add(method, path, route)?;
        Ok(self)
    }

    /// Adds middleware inside the ones added before.
    pub fn middleware(mut self, middleware: impl Middleware) -> Self {
        self.middleware.push(Box::new(middleware));
        self
    }

    /// The most bytes of a request body.
    pub fn max_body_bytes(mut self, max: usize) -> Self {
        self.max_body = max;
        self
    }

    /// The finished application.
    pub fn build(self) -> Arc<App> {
        Arc::new(App {
            router: self.router,
            middleware: self.middleware,
            max_body: self.max_body,
        })
    }
}

/// Routes and middleware, ready to answer requests.
pub struct App {
    router: Router,
    middleware: Vec<Box<dyn Middleware>>,
    max_body: usize,
}

impl App {
    /// An application without routes.
    pub fn builder() -> AppBuilder {
        AppBuilder {
            router: Router::default(),
            middleware: Vec::new(),
            max_body: MAX_BODY_BYTES,
        }
    }

    /// Answers one request.
    pub async fn handle(&self, req: http::Request<Body>) -> Response {
        let (mut head, body) = req.into_parts();
        // Only a verified signature may create a grant, and nothing here
        // verifies one.
        head.extensions.remove::<SignedUrlGrant>();
        let req = Request {
            head,
            body,
            params: Vec::new(),
            max_body: self.max_body,
        };
        Next { app: self, at: 0 }.run(req).await
    }

    /// hyper's service for a connection.
    pub fn service(
        self: Arc<Self>,
    ) -> impl hyper::service::Service<
        http::Request<hyper::body::Incoming>,
        Response = Response,
        Error = Infallible,
        Future: Send,
    > + Clone {
        hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
            let app = self.clone();
            async move { Ok(app.handle(req.map(Body::from)).await) }
        })
    }

    fn dispatch(&self, mut req: Request) -> BoxFuture<'static, Response> {
        let ready = |res: Response| -> BoxFuture<'static, Response> { Box::pin(async { res }) };
        match self.router.find(&req.head.method, req.head.uri.path()) {
            Found::Route(route, params) => {
                let principal = req.head.extensions.get::<Principal>();
                if let Err(e) = route.access.check(principal) {
                    return ready(error(e));
                }
                req.params = params;
                route.handler.call(req)
            }
            Found::BadPath => ready(error(Error::bad_request("the path is not valid UTF-8"))),
            Found::OtherMethods(allow) => {
                let status = StatusCode::METHOD_NOT_ALLOWED;
                let mut res = problem(status, &Problem::new(status, None));
                if let Ok(allow) = HeaderValue::from_str(&allow) {
                    res.headers_mut().insert(header::ALLOW, allow);
                }
                ready(res)
            }
            Found::Nothing => ready(error(Error::not_found("no such resource"))),
        }
    }
}

#[cfg(test)]
mod tests;

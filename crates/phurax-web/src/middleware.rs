//! Middleware of the application: code that runs around endpoints.
//!
//! ```ignore
//! use phurax::middleware::{Middleware, Next, Request};
//! use phurax::prelude::*;
//!
//! #[service]
//! struct Timing;
//!
//! #[middleware(global)]
//! impl Middleware for Timing {
//!     async fn handle(&self, req: Request, next: Next) -> Result<Response> {
//!         let started = std::time::Instant::now();
//!         let response = next.run(req).await;
//!         tracing::info!(ms = started.elapsed().as_millis() as u64, "timed");
//!         Ok(response)
//!     }
//! }
//! ```
//!
//! A middleware is a `#[service]` (so it can `#[inject]` what it needs) with
//! `#[middleware]` on its `impl Middleware`. It applies
//!
//! - to every endpoint with `#[middleware(global)]`: `#[controller]`
//!   endpoints, `#[grpc]` RPCs, the GraphQL endpoint, the MCP endpoint and
//!   the A2A (`POST /a2a/<Agent>`) and AG-UI (`POST /ag-ui/<Agent>`)
//!   endpoints (`order = N` sorts global middleware, lower runs first;
//!   `[middleware.<Type>] enabled = false` switches one off). Framework
//!   routes (`/q/…`: health, metrics, OpenAPI, Dev UI) and discovery
//!   metadata (A2A Agent Cards, MCP protected-resource metadata) do not
//!   run it,
//! - to the endpoints of a controller or one endpoint with `#[with(Type)]`
//!   after `#[controller]` or on the method.
//!
//! The chain runs global middleware first, then the controller's, then the
//! endpoint's, each in the order written.
//!
//! **Security.** Middleware runs after the rate limit and the access rule
//! of the endpoint and before its extractors: a request a rule refuses never
//! reaches it, and no middleware can let one through. It sees the caller's
//! [`Principal`] (`principal(&req)`), but cannot change it: the next step
//! always gets the principal the rule was checked against. An `Err` becomes
//! the usual problem response, without internal details. GraphQL and MCP
//! check their access rules per field, tool, resource and prompt, inside
//! one request: there global middleware runs around the whole request,
//! before those rules, which still apply afterwards and see the same
//! principal. A2A and AG-UI require a logged-in caller inside the
//! handler, so there global middleware also sees anonymous requests that
//! are then refused.

use std::sync::{Arc, OnceLock};

use phurax_core::{BoxFuture, Container, Principal, Result};
use phurax_http::response::{IntoResponse, Response};

/// The HTTP request a middleware gets.
pub type Request = phurax_http::extract::Request;

/// Code that runs around endpoints; implement it with `#[middleware]`.
///
/// `#[middleware]` lets you write `async fn handle(&self, req: Request,
/// next: Next) -> Result<Response>`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a middleware",
    label = "named in #[with(…)]",
    note = "add `#[middleware] impl Middleware for {Self} {{ async fn handle(&self, req: Request, next: Next) -> Result<Response> {{ … }} }}`"
)]
pub trait Middleware: Send + Sync + 'static {
    /// Handles a request: call `next.run(req)` to continue, or answer
    /// without it.
    fn handle<'a>(&'a self, req: Request, next: Next) -> BoxFuture<'a, Result<Response>>;
}

/// The rest of the chain: further middleware, then the endpoint.
pub struct Next {
    chain: Arc<[Arc<dyn Middleware>]>,
    index: usize,
    inner: phurax_http::middleware::Next,
    principal: Option<Principal>,
}

impl Next {
    /// Runs the rest of the chain. The request carries the principal the
    /// access rule was checked against, whatever a middleware set.
    pub async fn run(self, mut req: Request) -> Response {
        let extensions = req.extensions_mut();
        extensions.remove::<Principal>();
        if let Some(p) = &self.principal {
            extensions.insert(p.clone());
        }
        match self.chain.get(self.index).cloned() {
            Some(m) => {
                let next = Next {
                    chain: self.chain,
                    index: self.index + 1,
                    inner: self.inner,
                    principal: self.principal,
                };
                m.handle(req, next)
                    .await
                    .unwrap_or_else(IntoResponse::into_response)
            }
            None => self.inner.run(req).await,
        }
    }
}

/// The authenticated caller of a request, if any.
pub fn principal(req: &Request) -> Option<&Principal> {
    req.extensions().get::<Principal>()
}

/// A shared middleware.
pub type SharedMiddleware = Arc<dyn Middleware>;

/// A middleware with `#[middleware(global)]`, submitted by the macro.
#[doc(hidden)]
pub struct MiddlewareRegistration {
    /// Type name, the key of `[middleware.<name>]`.
    pub name: &'static str,
    /// Lower runs first.
    pub order: i32,
    /// Resolves the service.
    pub build: fn(&Container) -> BoxFuture<'_, Result<SharedMiddleware>>,
}

inventory::collect!(MiddlewareRegistration);

/// Names of the global middleware, in the order they run.
pub fn global_names() -> Vec<(&'static str, i32)> {
    let mut all: Vec<_> = inventory::iter::<MiddlewareRegistration>
        .into_iter()
        .map(|r| (r.name, r.order))
        .collect();
    all.sort_by(|a, b| (a.1, a.0).cmp(&(b.1, b.0)));
    all
}

/// The enabled global middleware, in order.
#[doc(hidden)]
pub async fn __global(container: &Container) -> Result<Vec<Arc<dyn Middleware>>> {
    let mut regs: Vec<&MiddlewareRegistration> = inventory::iter::<MiddlewareRegistration>
        .into_iter()
        .collect();
    regs.sort_by(|a, b| (a.order, a.name).cmp(&(b.order, b.name)));
    let mut out = Vec::new();
    for r in regs {
        let key = format!("middleware.{}.enabled", r.name);
        if container.config().get_or(&key, true)? {
            out.push((r.build)(container).await?);
        }
    }
    Ok(out)
}

/// Runs a chain around the endpoint; used by `#[controller]`.
#[doc(hidden)]
pub async fn __run(
    chain: Arc<[Arc<dyn Middleware>]>,
    req: Request,
    inner: phurax_http::middleware::Next,
) -> Response {
    if chain.is_empty() {
        return inner.run(req).await;
    }
    let principal = principal(&req).cloned();
    Next {
        chain,
        index: 0,
        inner,
        principal,
    }
    .run(req)
    .await
}

/// The global middleware for an endpoint `#[controller]` does not build
/// (GraphQL, MCP, A2A, AG-UI): resolved once at startup ([`resolve`](Self::resolve)),
/// run around every request ([`run`](Self::run)). Until it is resolved,
/// requests get 503: never a run without the chain.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct GlobalChain(Arc<OnceLock<Chain>>);

/// A middleware chain, in the order it runs.
type Chain = Arc<[Arc<dyn Middleware>]>;

impl GlobalChain {
    /// Resolves the enabled global middleware (see [`__global`]).
    pub async fn resolve(&self, container: &Container) -> Result<()> {
        let chain: Chain = __global(container).await?.into();
        let _ = self.0.set(chain);
        Ok(())
    }

    /// Runs the chain around the rest of the request.
    pub async fn run(self, req: Request, inner: phurax_http::middleware::Next) -> Response {
        match self.0.get() {
            Some(chain) => __run(chain.clone(), req, inner).await,
            None => phurax_core::Error::unavailable("the application is starting").into_response(),
        }
    }
}

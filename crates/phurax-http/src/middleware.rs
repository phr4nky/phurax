//! Code around handlers: [`from_fn`], [`map_response`].

use std::sync::Arc;

use crate::BoxFuture;
use crate::extract::Request;
use crate::response::{IntoResponse, Response};
use crate::router::Route;

/// Something [`Router::layer`](crate::Router::layer) puts around routes.
pub trait Layer: Send + Sync + 'static {
    /// Passes the request on with [`Next::run`], or answers it itself.
    fn call(&self, req: Request, next: Next) -> BoxFuture<Response>;
}

/// The rest of the way to the handler.
#[derive(Clone)]
pub struct Next {
    route: Arc<Route<()>>,
    /// How many of the route's layers are left; the last is the outermost.
    left: usize,
}

impl std::fmt::Debug for Next {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Next").finish_non_exhaustive()
    }
}

impl Next {
    pub(crate) fn new(route: Arc<Route<()>>) -> Self {
        let left = route.layers.len();
        Self { route, left }
    }

    /// Runs the remaining middleware and the handler.
    pub fn run(mut self, req: Request) -> BoxFuture<Response> {
        let Some(left) = self.left.checked_sub(1) else {
            return self.route.handler.call(req, &());
        };
        self.left = left;
        let layer = self.route.layers[left].clone();
        layer.call(req, self)
    }
}

/// Middleware from an `async` function that takes the request and [`Next`].
pub fn from_fn<F, Fut>(f: F) -> FromFn<F>
where
    F: Fn(Request, Next) -> Fut + Send + Sync + 'static,
    Fut: Future<Output: IntoResponse> + Send + 'static,
{
    FromFn(f)
}

/// See [`from_fn`].
#[derive(Clone, Copy, Debug)]
pub struct FromFn<F>(F);

impl<F, Fut> Layer for FromFn<F>
where
    F: Fn(Request, Next) -> Fut + Send + Sync + 'static,
    Fut: Future<Output: IntoResponse> + Send + 'static,
{
    fn call(&self, req: Request, next: Next) -> BoxFuture<Response> {
        let answer = (self.0)(req, next);
        Box::pin(async move { answer.await.into_response() })
    }
}

/// Middleware from an `async` function that changes the response.
pub fn map_response<F, Fut>(f: F) -> MapResponse<F>
where
    F: Fn(Response) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output: IntoResponse> + Send + 'static,
{
    MapResponse(f)
}

/// See [`map_response`].
#[derive(Clone, Copy, Debug)]
pub struct MapResponse<F>(F);

impl<F, Fut> Layer for MapResponse<F>
where
    F: Fn(Response) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output: IntoResponse> + Send + 'static,
{
    fn call(&self, req: Request, next: Next) -> BoxFuture<Response> {
        let f = self.0.clone();
        Box::pin(async move { f(next.run(req).await).await.into_response() })
    }
}

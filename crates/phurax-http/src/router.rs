use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use http_body::Body as HttpBody;

use crate::body::Body;
use crate::extract::MatchedPath;
use crate::handler::Handler;
use crate::middleware::{Layer, Next};
use crate::path::{Tree, UrlParams};
use crate::response::{IntoResponse, Response};
use crate::routing::MethodRouter;
use crate::{BoxError, BoxFuture};

/// A handler and the middleware around it.
pub(crate) struct Route<S> {
    pub(crate) handler: Arc<dyn Answer<S>>,
    /// The outermost last.
    pub(crate) layers: Vec<Arc<dyn Layer>>,
}

impl<S> Clone for Route<S> {
    fn clone(&self) -> Self {
        Self {
            handler: self.handler.clone(),
            layers: self.layers.clone(),
        }
    }
}

impl<S: Clone + Send + Sync + 'static> Route<S> {
    pub(crate) fn new<H: Handler<T, S>, T: 'static>(handler: H) -> Self {
        Self {
            handler: Arc::new(Typed(handler, std::marker::PhantomData)),
            layers: Vec::new(),
        }
    }

    fn with_state<S2>(&self, state: &S) -> Arc<Route<S2>> {
        Arc::new(Route {
            handler: Arc::new(WithState(self.handler.clone(), state.clone())),
            layers: self.layers.clone(),
        })
    }
}

impl<S> Route<S> {
    pub(crate) fn wrap(route: &mut Arc<Self>, layer: &Arc<dyn Layer>) {
        Arc::make_mut(route).layers.push(layer.clone());
    }
}

/// A handler without its parameter types.
pub(crate) trait Answer<S>: Send + Sync {
    fn call(&self, req: http::Request<Body>, state: &S) -> BoxFuture<Response>;
}

struct Typed<H, T>(H, std::marker::PhantomData<fn() -> T>);

impl<H: Handler<T, S>, T, S> Answer<S> for Typed<H, T> {
    fn call(&self, req: http::Request<Body>, state: &S) -> BoxFuture<Response> {
        self.0.clone().call(req, state)
    }
}

struct WithState<S>(Arc<dyn Answer<S>>, S);

impl<S: Send + Sync, S2> Answer<S2> for WithState<S> {
    fn call(&self, req: http::Request<Body>, _: &S2) -> BoxFuture<Response> {
        self.0.call(req, &self.1)
    }
}

/// A path without a route.
struct NotFound;

impl<S> Answer<S> for NotFound {
    fn call(&self, _: http::Request<Body>, _: &S) -> BoxFuture<Response> {
        Box::pin(async { StatusCode::NOT_FOUND.into_response() })
    }
}

/// A path without a handler for the method.
struct NotAllowed(HeaderValue);

impl<S> Answer<S> for NotAllowed {
    fn call(&self, _: http::Request<Body>, _: &S) -> BoxFuture<Response> {
        let allow = [(header::ALLOW, self.0.clone())];
        Box::pin(async { (StatusCode::METHOD_NOT_ALLOWED, allow).into_response() })
    }
}

struct Entry<S> {
    path: MatchedPath,
    methods: MethodRouter<S>,
    /// The `405`, made from `methods`.
    refused: Arc<Route<S>>,
}

impl<S> Clone for Entry<S> {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            methods: self.methods.clone(),
            refused: self.refused.clone(),
        }
    }
}

impl<S> Entry<S> {
    fn new(path: MatchedPath, methods: MethodRouter<S>) -> Self {
        let mut names: Vec<&str> = methods.methods.iter().map(|(m, _)| m.as_str()).collect();
        if names.contains(&"GET") && !names.contains(&"HEAD") {
            names.push("HEAD");
        }
        let allow = HeaderValue::from_str(&names.join(","))
            .unwrap_or_else(|_| HeaderValue::from_static(""));
        let refused = Arc::new(Route {
            handler: Arc::new(NotAllowed(allow)),
            layers: methods.refused.clone(),
        });
        Self {
            path,
            methods,
            refused,
        }
    }

    fn route(&self, method: &Method) -> &Arc<Route<S>> {
        let by = |method: &Method| {
            let mut methods = self.methods.methods.iter();
            methods.find(|(m, _)| m == method).map(|(_, route)| route)
        };
        by(method)
            .or_else(|| by(&Method::GET).filter(|_| *method == Method::HEAD))
            .or(self.methods.any.as_ref())
            .unwrap_or(&self.refused)
    }
}

/// Paths, their handlers and the middleware around them. `S` is a state the
/// handlers still need ([`Router::with_state`]). Cheap to clone.
///
/// A path has parameters as whole segments, `/users/{id}`, and as its last
/// segment `/files/{*path}` for everything that follows. A literal segment
/// goes before a parameter.
pub struct Router<S = ()>(Arc<Inner<S>>);

struct Inner<S> {
    entries: Vec<Entry<S>>,
    /// Paths to indexes of `entries`.
    tree: Tree,
    fallback: Arc<Route<S>>,
    own_fallback: bool,
}

impl<S> Clone for Inner<S> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            tree: self.tree.clone(),
            fallback: self.fallback.clone(),
            own_fallback: self.own_fallback,
        }
    }
}

impl<S> Clone for Router<S> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<S> std::fmt::Debug for Router<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let paths = self.0.entries.iter().map(|e| e.path.as_str());
        f.debug_set().entries(paths).finish()
    }
}

impl<S: Clone + Send + Sync + 'static> Default for Router<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Clone + Send + Sync + 'static> Router<S> {
    /// A router without routes: `404` for everything.
    pub fn new() -> Self {
        Self(Arc::new(Inner {
            entries: Vec::new(),
            tree: Tree::default(),
            fallback: Arc::new(Route {
                handler: Arc::new(NotFound),
                layers: Vec::new(),
            }),
            own_fallback: false,
        }))
    }

    fn inner(&mut self) -> &mut Inner<S> {
        Arc::make_mut(&mut self.0)
    }

    /// Adds the handlers of a path.
    ///
    /// # Panics
    /// When the path is malformed, or has a handler for one of the methods.
    pub fn route(mut self, path: &str, methods: MethodRouter<S>) -> Self {
        self.inner().add(MatchedPath(path.into()), methods);
        self
    }

    /// Adds the routes of `other`, with the middleware around them.
    ///
    /// # Panics
    /// When both have a handler for the same method and path, or a fallback.
    pub fn merge(mut self, other: Self) -> Self {
        let inner = self.inner();
        for entry in &other.0.entries {
            inner.add(entry.path.clone(), entry.methods.clone());
        }
        if other.0.own_fallback {
            assert!(!inner.own_fallback, "both routers have a fallback");
            inner.fallback = other.0.fallback.clone();
            inner.own_fallback = true;
        }
        self
    }

    /// Answers paths without a route.
    pub fn fallback<H: Handler<T, S>, T: 'static>(mut self, handler: H) -> Self {
        let inner = self.inner();
        inner.fallback = Arc::new(Route::new(handler));
        inner.own_fallback = true;
        self
    }

    /// Puts `layer` around everything added so far, `404` and `405`
    /// included. The layer added last sees a request first; it runs after
    /// the route was chosen.
    pub fn layer(self, layer: impl Layer) -> Self {
        self.wrap(Arc::new(layer), true)
    }

    /// Puts `layer` around the handlers added so far, not around `404` and
    /// `405`.
    pub fn route_layer(self, layer: impl Layer) -> Self {
        self.wrap(Arc::new(layer), false)
    }

    fn wrap(mut self, layer: Arc<dyn Layer>, refused: bool) -> Self {
        let inner = self.inner();
        for entry in &mut inner.entries {
            let methods = std::mem::take(&mut entry.methods).wrap(&layer, refused);
            *entry = Entry::new(entry.path.clone(), methods);
        }
        if refused {
            Route::wrap(&mut inner.fallback, &layer);
        }
        self
    }

    /// Gives the handlers the state they ask for with
    /// [`State`](crate::extract::State).
    pub fn with_state<S2: Clone + Send + Sync + 'static>(self, state: S) -> Router<S2> {
        let entries = self.0.entries.iter().map(|entry| {
            let methods = MethodRouter {
                methods: (entry.methods.methods.iter())
                    .map(|(m, route)| (m.clone(), route.with_state(&state)))
                    .collect(),
                any: entry.methods.any.as_ref().map(|r| r.with_state(&state)),
                refused: entry.methods.refused.clone(),
            };
            Entry::new(entry.path.clone(), methods)
        });
        Router(Arc::new(Inner {
            entries: entries.collect(),
            tree: self.0.tree.clone(),
            fallback: self.0.fallback.with_state(&state),
            own_fallback: self.0.own_fallback,
        }))
    }
}

impl<S> Inner<S> {
    fn add(&mut self, path: MatchedPath, methods: MethodRouter<S>) {
        let at = match self.tree.insert(path.as_str(), self.entries.len()) {
            Ok(at) => at,
            Err(why) => panic!("route `{}`: {why}", path.as_str()),
        };
        let Some(entry) = self.entries.get_mut(at) else {
            self.entries.push(Entry::new(path, methods));
            return;
        };
        assert!(
            entry.path == path,
            "the routes `{}` and `{}` are the same: name their parameters alike",
            entry.path.as_str(),
            path.as_str()
        );
        let mut all = std::mem::take(&mut entry.methods);
        all.merge(methods, path.as_str());
        *entry = Entry::new(path, all);
    }
}

impl Router {
    /// Answers one request.
    pub async fn oneshot<B>(self, req: http::Request<B>) -> Result<Response, Infallible>
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        Ok(self.answer(req.map(Body::new)).await)
    }

    async fn answer(&self, mut req: http::Request<Body>) -> Response {
        // What an earlier router found is not this one's.
        req.extensions_mut().remove::<UrlParams>();
        req.extensions_mut().remove::<MatchedPath>();
        let route = match self.0.tree.find(req.uri().path()) {
            Some((at, params)) => {
                let entry = &self.0.entries[at];
                if let Some(params) = params {
                    req.extensions_mut().insert(params);
                }
                req.extensions_mut().insert(entry.path.clone());
                entry.route(req.method())
            }
            None => &self.0.fallback,
        };
        let method = req.method().clone();
        let mut res = Next::new(route.clone()).run(req).await;
        if method == Method::CONNECT && res.status().is_success() {
            // The connection now carries something else (RFC 9110, 9.3.6).
            res.headers_mut().remove(header::CONTENT_LENGTH);
            res.headers_mut().remove(header::TRANSFER_ENCODING);
            if res.body().size_hint().lower() != 0 {
                *res.body_mut() = Body::empty();
            }
            return res;
        }
        if let Some(size) = res.body().size_hint().exact()
            && !res.headers().contains_key(header::CONTENT_LENGTH)
        {
            res.headers_mut()
                .insert(header::CONTENT_LENGTH, size.into());
        }
        if method == Method::HEAD {
            *res.body_mut() = Body::empty();
        }
        res
    }
}

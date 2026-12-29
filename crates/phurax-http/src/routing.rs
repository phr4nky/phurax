//! Handlers for the methods of a path: `get(show).post(create)`.

use std::sync::Arc;

use http::Method;

use crate::handler::Handler;
use crate::middleware::Layer;
use crate::router::Route;

/// The handlers of one path.
pub struct MethodRouter<S = ()> {
    pub(crate) methods: Vec<(Method, Arc<Route<S>>)>,
    /// For every method without a handler ([`any`]).
    pub(crate) any: Option<Arc<Route<S>>>,
    /// Around the `405` for other methods.
    pub(crate) refused: Vec<Arc<dyn Layer>>,
}

impl<S> Clone for MethodRouter<S> {
    fn clone(&self) -> Self {
        Self {
            methods: self.methods.clone(),
            any: self.any.clone(),
            refused: self.refused.clone(),
        }
    }
}

impl<S> Default for MethodRouter<S> {
    fn default() -> Self {
        Self {
            methods: Vec::new(),
            any: None,
            refused: Vec::new(),
        }
    }
}

macro_rules! verbs {
    ($($name:ident $method:ident)*) => {
        $(
            #[doc = concat!("Answers `", stringify!($method), "` with `handler`.")]
            pub fn $name<H, T, S>(handler: H) -> MethodRouter<S>
            where
                H: Handler<T, S>,
                T: 'static,
                S: Clone + Send + Sync + 'static,
            {
                MethodRouter::default().on(Method::$method, handler)
            }
        )*
        impl<S: Clone + Send + Sync + 'static> MethodRouter<S> {
            $(
                #[doc = concat!("Also answers `", stringify!($method), "` with `handler`.")]
                pub fn $name<H: Handler<T, S>, T: 'static>(self, handler: H) -> Self {
                    self.on(Method::$method, handler)
                }
            )*
        }
    };
}
verbs! {
    get GET
    post POST
    put PUT
    patch PATCH
    delete DELETE
    head HEAD
    options OPTIONS
    connect CONNECT
    trace TRACE
}

/// Answers every method with `handler`.
pub fn any<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter {
        any: Some(Arc::new(Route::new(handler))),
        ..MethodRouter::default()
    }
}

impl<S: Clone + Send + Sync + 'static> MethodRouter<S> {
    /// Answers `method` with `handler`. `GET` answers `HEAD` too, unless
    /// `HEAD` has its own handler.
    ///
    /// # Panics
    /// When the method has a handler already.
    pub fn on<H: Handler<T, S>, T: 'static>(mut self, method: Method, handler: H) -> Self {
        self.add(method, Arc::new(Route::new(handler)), "the path");
        self
    }

    /// Puts `layer` around the handlers added so far, and around the `405`
    /// for other methods.
    pub fn layer(self, layer: impl Layer) -> Self {
        self.wrap(&(Arc::new(layer) as Arc<dyn Layer>), true)
    }

    /// Puts `layer` around the handlers added so far only.
    pub fn route_layer(self, layer: impl Layer) -> Self {
        self.wrap(&(Arc::new(layer) as Arc<dyn Layer>), false)
    }
}

impl<S> MethodRouter<S> {
    fn add(&mut self, method: Method, route: Arc<Route<S>>, path: &str) {
        assert!(
            self.methods.iter().all(|(m, _)| *m != method),
            "{path} has two handlers for {method}: remove one or change its path"
        );
        self.methods.push((method, route));
    }

    /// Adds the handlers of `other`.
    pub(crate) fn merge(&mut self, other: Self, path: &str) {
        for (method, route) in other.methods {
            self.add(method, route, path);
        }
        if let Some(any) = other.any {
            assert!(self.any.is_none(), "{path} has two handlers for any method");
            self.any = Some(any);
        }
        // Both answer the same `405`: the one with more around it.
        if other.refused.len() > self.refused.len() {
            self.refused = other.refused;
        }
    }

    pub(crate) fn wrap(mut self, layer: &Arc<dyn Layer>, refused: bool) -> Self {
        for (_, route) in &mut self.methods {
            Route::wrap(route, layer);
        }
        if let Some(any) = &mut self.any {
            Route::wrap(any, layer);
        }
        if refused {
            self.refused.push(layer.clone());
        }
        self
    }
}

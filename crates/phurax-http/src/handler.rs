use crate::BoxFuture;
use crate::extract::{FromRequest, FromRequestParts, Request};
use crate::response::{IntoResponse, Response};

/// Answers requests: an `async` function or closure whose parameters are
/// extractors. All but the last implement [`FromRequestParts`]; the last may
/// take the body ([`FromRequest`]).
pub trait Handler<T, S>: Clone + Send + Sync + Sized + 'static {
    /// Answers the request.
    fn call(self, req: Request, state: &S) -> BoxFuture<Response>;
}

impl<F, Fut, S> Handler<((),), S> for F
where
    F: FnOnce() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output: IntoResponse> + Send + 'static,
{
    fn call(self, _: Request, _: &S) -> BoxFuture<Response> {
        Box::pin(async move { self().await.into_response() })
    }
}

macro_rules! handler {
    ($($ty:ident),*; $last:ident) => {
        #[allow(non_snake_case, unused_mut)]
        impl<F, Fut, S, M, $($ty,)* $last> Handler<(M, $($ty,)* $last,), S> for F
        where
            F: FnOnce($($ty,)* $last) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output: IntoResponse> + Send + 'static,
            S: Clone + Send + Sync + 'static,
            $($ty: FromRequestParts<S> + Send,)*
            $last: FromRequest<S, M> + Send,
        {
            fn call(self, req: Request, state: &S) -> BoxFuture<Response> {
                let state = state.clone();
                Box::pin(async move {
                    let (mut parts, body) = req.into_parts();
                    $(let $ty = match $ty::from_request_parts(&mut parts, &state).await {
                        Ok(value) => value,
                        Err(rejection) => return rejection.into_response(),
                    };)*
                    let req = Request::from_parts(parts, body);
                    let $last = match $last::from_request(req, &state).await {
                        Ok(value) => value,
                        Err(rejection) => return rejection.into_response(),
                    };
                    self($($ty,)* $last).await.into_response()
                })
            }
        }
    };
}
macro_rules! handlers {
    ($($last:ident)?) => { $(handler!(; $last);)? };
    ($first:ident $($ty:ident)+) => {
        handlers!(@ [] $first $($ty)+);
        handlers!($($ty)+);
    };
    (@ [$($done:ident)*] $last:ident) => { handler!($($done),*; $last); };
    (@ [$($done:ident)*] $next:ident $($ty:ident)+) => {
        handlers!(@ [$($done)* $next] $($ty)+);
    };
}
handlers!(T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 T16);

//! Handler parameters taken from the request.

use std::borrow::Cow;
use std::convert::Infallible;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use bytes::Bytes;
use http::request::Parts;
use http::{Extensions, HeaderMap, Method, StatusCode, Uri, Version, header};
use http_body_util::LengthLimitError;
use serde::de::DeserializeOwned;

use crate::BoxFuture;
use crate::body::{Body, to_bytes};
use crate::middleware::{Layer, Next};
use crate::path::{ParamError, Params, UrlParams};
use crate::response::{IntoResponse, IntoResponseParts, Response, ResponseParts};

#[cfg(feature = "ws")]
pub mod ws;

/// A request.
pub type Request<B = Body> = http::Request<B>;

/// Marks extractors of the request's head, see [`FromRequest`].
#[derive(Debug, Clone, Copy)]
pub enum ViaParts {}
/// Marks extractors that take the body, see [`FromRequest`].
#[derive(Debug, Clone, Copy)]
pub enum ViaRequest {}

/// A handler parameter made from the request's head: at any position.
#[diagnostic::on_unimplemented(
    note = "only the last parameter of a handler may take the request's body"
)]
pub trait FromRequestParts<S>: Sized {
    /// The answer when the request does not have it.
    type Rejection: IntoResponse;
    /// Takes the value from the request.
    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send;
}

/// A handler parameter made from the whole request: only as the last one.
pub trait FromRequest<S, M = ViaRequest>: Sized {
    /// The answer when the request does not have it.
    type Rejection: IntoResponse;
    /// Takes the value from the request.
    fn from_request(
        req: Request,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send;
}

impl<S: Send + Sync, T: FromRequestParts<S>> FromRequest<S, ViaParts> for T {
    type Rejection = T::Rejection;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        T::from_request_parts(&mut parts, state).await
    }
}

/// Makes `Option<Self>` a handler parameter.
pub trait OptionalFromRequestParts<S>: Sized {
    /// The answer when the request has it, but it is invalid.
    type Rejection: IntoResponse;
    /// Takes the value from the request, if it is there.
    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Option<Self>, Self::Rejection>> + Send;
}

impl<S: Send + Sync, T: OptionalFromRequestParts<S>> FromRequestParts<S> for Option<T> {
    type Rejection = T::Rejection;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        T::from_request_parts(parts, state).await
    }
}

/// `Result<T, _>` as a parameter: the handler decides what a rejection means.
impl<S: Send + Sync, T: FromRequestParts<S>> FromRequestParts<S> for Result<T, T::Rejection> {
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Infallible> {
        Ok(T::from_request_parts(parts, state).await)
    }
}

/// Why an extractor of this crate refused a request.
#[derive(Debug)]
pub struct Rejection {
    status: StatusCode,
    text: Cow<'static, str>,
}

impl Rejection {
    pub(crate) fn new(status: StatusCode, text: impl Into<Cow<'static, str>>) -> Self {
        let text = text.into();
        Self { status, text }
    }

    /// The status of the answer.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The text of the answer.
    pub fn body_text(&self) -> String {
        self.text.clone().into_owned()
    }
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Rejection {}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        (self.status, self.text).into_response()
    }
}

macro_rules! head {
    ($($ty:ty: |$parts:ident| $value:expr;)*) => {$(
        impl<S: Send + Sync> FromRequestParts<S> for $ty {
            type Rejection = Infallible;
            async fn from_request_parts($parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
                Ok($value)
            }
        }
    )*};
}
head! {
    Parts: |parts| parts.clone();
    Method: |parts| parts.method.clone();
    Uri: |parts| parts.uri.clone();
    Version: |parts| parts.version;
    HeaderMap: |parts| parts.headers.clone();
    Extensions: |parts| parts.extensions.clone();
    RawQuery: |parts| Self(parts.uri.query().map(str::to_string));
}

/// The query string as it was sent.
#[derive(Debug, Clone)]
pub struct RawQuery(pub Option<String>);

/// The template of the route that answers, `/users/{id}`; also a request
/// extension, for middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedPath(pub(crate) Arc<str>);

impl MatchedPath {
    /// The template.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for MatchedPath {
    type Rejection = Rejection;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Rejection> {
        extension(parts, "no route was matched")
    }
}

/// The client's address, when the server knows it: `ConnectInfo<SocketAddr>`.
#[derive(Debug, Clone, Copy)]
pub struct ConnectInfo<T>(pub T);

impl<S: Send + Sync, T: Clone + Send + Sync + 'static> FromRequestParts<S> for ConnectInfo<T> {
    type Rejection = Rejection;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Rejection> {
        extension(parts, "the server did not say who is connected")
    }
}

/// A request extension. As middleware it adds the value to every request,
/// in a response to the response.
#[derive(Debug, Clone, Copy, Default)]
pub struct Extension<T>(pub T);

impl<S: Send + Sync, T: Clone + Send + Sync + 'static> FromRequestParts<S> for Extension<T> {
    type Rejection = Rejection;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Rejection> {
        extension(parts, "a request extension is missing").map(Self)
    }
}

impl<S: Send + Sync, T: Clone + Send + Sync + 'static> OptionalFromRequestParts<S>
    for Extension<T>
{
    type Rejection = Infallible;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Option<Self>, Infallible> {
        Ok(parts.extensions.get::<T>().cloned().map(Self))
    }
}

impl<T: Clone + Send + Sync + 'static> Layer for Extension<T> {
    fn call(&self, mut req: Request, next: Next) -> BoxFuture<Response> {
        req.extensions_mut().insert(self.0.clone());
        next.run(req)
    }
}

impl<T: Clone + Send + Sync + 'static> IntoResponseParts for Extension<T> {
    type Error = Infallible;
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Infallible> {
        res.extensions_mut().insert(self.0);
        Ok(res)
    }
}

fn extension<T: Clone + Send + Sync + 'static>(
    parts: &Parts,
    missing: &'static str,
) -> Result<T, Rejection> {
    let value = parts.extensions.get::<T>().cloned();
    value.ok_or_else(|| Rejection::new(StatusCode::INTERNAL_SERVER_ERROR, missing))
}

/// The router's state, or a part of it ([`FromRef`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct State<T>(pub T);

/// A part of a router's state.
pub trait FromRef<S> {
    /// The part.
    fn from_ref(state: &S) -> Self;
}

impl<S: Clone> FromRef<S> for S {
    fn from_ref(state: &S) -> S {
        state.clone()
    }
}

impl<S: Send + Sync, T: FromRef<S>> FromRequestParts<S> for State<T> {
    type Rejection = Infallible;
    async fn from_request_parts(_: &mut Parts, state: &S) -> Result<Self, Infallible> {
        Ok(Self(T::from_ref(state)))
    }
}

/// The parameters of the path: one value, a tuple in their order, or a
/// struct or map by their names.
#[derive(Debug, Clone, Copy)]
pub struct Path<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for Path<T> {
    type Rejection = Rejection;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Rejection> {
        let bad = |text: String| Rejection::new(StatusCode::BAD_REQUEST, text);
        let mut pairs = Vec::new();
        if let Some(UrlParams(params)) = parts.extensions.get() {
            pairs.reserve_exact(params.len());
            for (name, value) in params {
                let value = value.clone().ok_or_else(|| {
                    bad(format!("invalid path parameter `{name}`: not valid UTF-8"))
                })?;
                pairs.push((name.clone(), value));
            }
        }
        T::deserialize(Params(&pairs))
            .map(Self)
            .map_err(|e| match e {
                ParamError::Value(text) => bad(text),
                ParamError::Type(text) => Rejection::new(StatusCode::INTERNAL_SERVER_ERROR, text),
            })
    }
}

/// The query string.
#[derive(Debug, Clone, Copy, Default)]
pub struct Query<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
    type Rejection = Rejection;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Rejection> {
        let query = parts.uri.query().unwrap_or_default();
        serde_urlencoded::from_str(query).map(Self).map_err(|e| {
            let text = format!("Failed to deserialize query string: {e}");
            Rejection::new(StatusCode::BAD_REQUEST, text)
        })
    }
}

/// A form: the query string of `GET` and `HEAD`, else the body
/// (`application/x-www-form-urlencoded`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Form<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Form<T> {
    type Rejection = Rejection;
    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let parsed = if matches!(*req.method(), Method::GET | Method::HEAD) {
            let query = req.uri().query().unwrap_or_default();
            serde_urlencoded::from_str(query)
        } else {
            let form = (req.headers().get(header::CONTENT_TYPE))
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|v| {
                    (v.trim()).eq_ignore_ascii_case("application/x-www-form-urlencoded")
                });
            if !form {
                return Err(Rejection::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected a form (Content-Type: application/x-www-form-urlencoded)",
                ));
            }
            serde_urlencoded::from_bytes(&Bytes::from_request(req, state).await?)
        };
        // A form may hold a password: nothing about its values.
        parsed.map(Self).map_err(|_| {
            Rejection::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "the form has missing or invalid fields",
            )
        })
    }
}

macro_rules! wrappers {
    ($($name:ident)*) => {$(
        impl<T> Deref for $name<T> {
            type Target = T;
            fn deref(&self) -> &T {
                &self.0
            }
        }
        impl<T> DerefMut for $name<T> {
            fn deref_mut(&mut self) -> &mut T {
                &mut self.0
            }
        }
    )*};
}
wrappers!(ConnectInfo Extension State Path Query Form);

/// Middleware that sets how many bytes of a body extractors read
/// ([`Bytes`], `String`, [`Json`](crate::Json), [`Form`]); 2 MB without it.
#[derive(Debug, Clone, Copy)]
pub struct DefaultBodyLimit(usize);

impl DefaultBodyLimit {
    /// At most `bytes`.
    pub const fn max(bytes: usize) -> Self {
        Self(bytes)
    }
}

impl Layer for DefaultBodyLimit {
    fn call(&self, mut req: Request, next: Next) -> BoxFuture<Response> {
        req.extensions_mut().insert(*self);
        next.run(req)
    }
}

impl<S: Send + Sync> FromRequest<S> for Request {
    type Rejection = Infallible;
    async fn from_request(req: Request, _: &S) -> Result<Self, Infallible> {
        Ok(req)
    }
}

impl<S: Send + Sync> FromRequest<S> for Body {
    type Rejection = Infallible;
    async fn from_request(req: Request, _: &S) -> Result<Self, Infallible> {
        Ok(req.into_body())
    }
}

impl<S: Send + Sync> FromRequest<S> for Bytes {
    type Rejection = Rejection;
    async fn from_request(req: Request, _: &S) -> Result<Self, Rejection> {
        let limit = req.extensions().get::<DefaultBodyLimit>();
        let limit = limit.map_or(2 * 1024 * 1024, |l| l.0);
        to_bytes(req.into_body(), limit).await.map_err(|e| {
            // Also when a body around this one has the limit.
            let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&e);
            while let Some(e) = cause {
                if e.is::<LengthLimitError>() {
                    let text = "the request body is too large";
                    return Rejection::new(StatusCode::PAYLOAD_TOO_LARGE, text);
                }
                cause = e.source();
            }
            Rejection::new(
                StatusCode::BAD_REQUEST,
                "the request body could not be read",
            )
        })
    }
}

impl<S: Send + Sync> FromRequest<S> for String {
    type Rejection = Rejection;
    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let bytes = Bytes::from_request(req, state).await?;
        String::from_utf8(bytes.into()).map_err(|_| {
            Rejection::new(
                StatusCode::BAD_REQUEST,
                "the request body is not valid UTF-8",
            )
        })
    }
}

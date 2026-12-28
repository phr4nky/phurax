//! What handlers return.

use std::borrow::Cow;
use std::convert::Infallible;

use bytes::Bytes;
use http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode, header};

use crate::body::Body;

pub mod sse;
pub use crate::Json;
pub use sse::Sse;

/// A response.
pub type Response<B = Body> = http::Response<B>;

/// Something a handler can return.
pub trait IntoResponse {
    /// The response.
    fn into_response(self) -> Response;
}

/// Something that adds to a response: headers, extensions. In a tuple before
/// the body: `(StatusCode::CREATED, [("x-id", "1")], "done")`.
pub trait IntoResponseParts {
    /// The answer instead, when it fails.
    type Error: IntoResponse;
    /// Adds to the response.
    fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error>;
}

/// The part of a response [`IntoResponseParts`] may change.
#[derive(Debug)]
pub struct ResponseParts(Response);

impl ResponseParts {
    /// The headers.
    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }
    /// The headers, to change them.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        self.0.headers_mut()
    }
    /// The extensions, to change them.
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        self.0.extensions_mut()
    }
}

impl IntoResponse for Response {
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for http::response::Parts {
    fn into_response(self) -> Response {
        Response::from_parts(self, Body::empty())
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Response {
        let mut res = Response::default();
        *res.status_mut() = self;
        res
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response {
        Response::default()
    }
}

impl IntoResponse for Infallible {
    fn into_response(self) -> Response {
        match self {}
    }
}

impl IntoResponse for Body {
    fn into_response(self) -> Response {
        Response::new(self)
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    fn into_response(self) -> Response {
        match self {
            Ok(value) => value.into_response(),
            Err(error) => error.into_response(),
        }
    }
}

macro_rules! with_type {
    ($($ty:ty: $content_type:expr;)*) => {$(
        impl IntoResponse for $ty {
            fn into_response(self) -> Response {
                typed($content_type, self)
            }
        }
    )*};
}
with_type! {
    &'static str: "text/plain; charset=utf-8";
    String: "text/plain; charset=utf-8";
    Cow<'static, str>: "text/plain; charset=utf-8";
    &'static [u8]: "application/octet-stream";
    Vec<u8>: "application/octet-stream";
    Bytes: "application/octet-stream";
}

fn typed(content_type: &'static str, body: impl Into<Body>) -> Response {
    let mut res = Response::new(body.into());
    let content_type = HeaderValue::from_static(content_type);
    res.headers_mut().insert(header::CONTENT_TYPE, content_type);
    res
}

/// HTML.
#[derive(Debug, Clone, Copy)]
pub struct Html<T>(pub T);

impl<T: Into<Body>> IntoResponse for Html<T> {
    fn into_response(self) -> Response {
        typed("text/html; charset=utf-8", self.0)
    }
}

/// Sends the client to another address.
#[derive(Debug, Clone)]
pub struct Redirect(StatusCode, String);

impl Redirect {
    /// `303`: the client fetches `uri` with `GET`.
    pub fn to(uri: &str) -> Self {
        Self(StatusCode::SEE_OTHER, uri.into())
    }
    /// `307`: the client repeats the request there.
    pub fn temporary(uri: &str) -> Self {
        Self(StatusCode::TEMPORARY_REDIRECT, uri.into())
    }
    /// `308`: like `307`, and from now on.
    pub fn permanent(uri: &str) -> Self {
        Self(StatusCode::PERMANENT_REDIRECT, uri.into())
    }
}

impl IntoResponse for Redirect {
    fn into_response(self) -> Response {
        match HeaderValue::from_str(&self.1) {
            Ok(uri) => (self.0, [(header::LOCATION, uri)]).into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

/// A header that cannot be sent (a line break in its value, say): `500`.
#[derive(Debug)]
pub struct InvalidHeader;

impl IntoResponse for InvalidHeader {
    fn into_response(self) -> Response {
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
}

/// Replaces headers of the same name.
impl<K, V, const N: usize> IntoResponseParts for [(K, V); N]
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
{
    type Error = InvalidHeader;
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, InvalidHeader> {
        for (name, value) in self {
            let name = name.try_into().map_err(|_| InvalidHeader)?;
            let value = value.try_into().map_err(|_| InvalidHeader)?;
            res.headers_mut().insert(name, value);
        }
        Ok(res)
    }
}

/// Replaces headers of the same names.
impl IntoResponseParts for HeaderMap {
    type Error = Infallible;
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Infallible> {
        res.headers_mut().extend(self);
        Ok(res)
    }
}

impl<T: IntoResponseParts> IntoResponseParts for Option<T> {
    type Error = T::Error;
    fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, T::Error> {
        match self {
            Some(parts) => parts.into_response_parts(res),
            None => Ok(res),
        }
    }
}

impl<K, V, const N: usize> IntoResponse for [(K, V); N]
where
    Self: IntoResponseParts,
{
    fn into_response(self) -> Response {
        (self, ()).into_response()
    }
}

impl IntoResponse for HeaderMap {
    fn into_response(self) -> Response {
        (self, ()).into_response()
    }
}

macro_rules! tuples {
    ($($part:ident),*) => {
        #[allow(non_snake_case, unused_mut)]
        impl<$($part: IntoResponseParts,)* R: IntoResponse> IntoResponse for ($($part,)* R,) {
            fn into_response(self) -> Response {
                let ($($part,)* body,) = self;
                let mut res = ResponseParts(body.into_response());
                $(res = match $part.into_response_parts(res) {
                    Ok(res) => res,
                    Err(error) => return error.into_response(),
                };)*
                res.0
            }
        }
        #[allow(non_snake_case)]
        impl<$($part: IntoResponseParts,)* R: IntoResponse> IntoResponse
            for (StatusCode, $($part,)* R)
        {
            fn into_response(self) -> Response {
                let (status, $($part,)* body) = self;
                // An error of a part keeps its own status.
                let mut res = ResponseParts(body.into_response());
                *res.0.status_mut() = status;
                ($($part,)* res.0,).into_response()
            }
        }
    };
}
tuples!();
tuples!(P1);
tuples!(P1, P2);
tuples!(P1, P2, P3);
tuples!(P1, P2, P3, P4);

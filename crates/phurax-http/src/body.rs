//! Request and response bodies.

use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

pub use bytes::Bytes;
use futures_util::stream::{Stream, TryStream, TryStreamExt};
pub use http_body::Body as HttpBody;
use http_body::{Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Limited, StreamBody};

use crate::{BoxError, Error};

/// A body: complete in memory, a request's as it arrives, or a stream. Only
/// the last is boxed.
pub struct Body(Kind);

enum Kind {
    Full(Option<Bytes>),
    Incoming(hyper::body::Incoming),
    Stream(UnsyncBoxBody<Bytes, Error>),
}

/// `value` as a `T`, if it is one.
fn cast<T: 'static, V: 'static>(value: V) -> Result<T, V> {
    let mut value = Some(value);
    let any: &mut dyn std::any::Any = &mut value;
    if let Some(same) = any.downcast_mut::<Option<T>>().and_then(Option::take) {
        return Ok(same);
    }
    match value {
        Some(value) => Err(value),
        None => unreachable!("only taken when the types are equal"),
    }
}

impl Body {
    /// Any body; a `Body` stays as it is.
    pub fn new<B>(body: B) -> Self
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let body = match cast::<Self, B>(body) {
            Ok(body) => return body,
            Err(body) => body,
        };
        match cast::<hyper::body::Incoming, B>(body) {
            Ok(body) => Self(Kind::Incoming(body)),
            Err(body) => Self(Kind::Stream(body.map_err(Error::new).boxed_unsync())),
        }
    }

    /// No bytes.
    pub const fn empty() -> Self {
        Self(Kind::Full(None))
    }

    /// A body produced piece by piece.
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: TryStream + Send + 'static,
        S::Ok: Into<Bytes>,
        S::Error: Into<BoxError>,
    {
        Self::new(StreamBody::new(
            stream
                .map_ok(|piece| Frame::data(piece.into()))
                .map_err(Error::new),
        ))
    }

    /// Whether all of it is in memory, so sending it runs no code.
    pub fn is_complete(&self) -> bool {
        matches!(self.0, Kind::Full(_))
    }

    /// The data as a stream; trailers are dropped.
    pub fn into_data_stream(self) -> BodyDataStream {
        BodyDataStream(self)
    }
}

/// The whole body; an error beyond `limit` bytes.
pub async fn to_bytes(mut body: Body, limit: usize) -> Result<Bytes, Error> {
    if let Kind::Full(bytes) = &mut body.0
        && bytes.as_ref().is_none_or(|b| b.len() <= limit)
    {
        return Ok(bytes.take().unwrap_or_default());
    }
    let all = Limited::new(body, limit).collect().await;
    all.map(|all| all.to_bytes()).map_err(Error::new)
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Body")
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<Bytes> for Body {
    fn from(bytes: Bytes) -> Self {
        Self(Kind::Full((!bytes.is_empty()).then_some(bytes)))
    }
}

impl From<()> for Body {
    fn from((): ()) -> Self {
        Self::empty()
    }
}

impl From<Cow<'static, str>> for Body {
    fn from(text: Cow<'static, str>) -> Self {
        match text {
            Cow::Borrowed(text) => text.into(),
            Cow::Owned(text) => text.into(),
        }
    }
}

macro_rules! from_bytes {
    ($($ty:ty),*) => {$(
        impl From<$ty> for Body {
            fn from(data: $ty) -> Self {
                Bytes::from(data).into()
            }
        }
    )*};
}
from_bytes!(&'static str, &'static [u8], String, Vec<u8>);

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        match &mut self.0 {
            Kind::Full(bytes) => Poll::Ready(bytes.take().map(|b| Ok(Frame::data(b)))),
            Kind::Incoming(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|frame| frame.map(|f| f.map_err(Error::new))),
            Kind::Stream(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.0 {
            Kind::Full(bytes) => bytes.is_none(),
            Kind::Incoming(body) => body.is_end_stream(),
            Kind::Stream(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.0 {
            Kind::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Kind::Incoming(body) => body.size_hint(),
            Kind::Stream(body) => body.size_hint(),
        }
    }
}

/// The data of a [`Body`], see [`Body::into_data_stream`].
#[derive(Debug)]
pub struct BodyDataStream(Body);

impl Stream for BodyDataStream {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match ready!(Pin::new(&mut self.0).poll_frame(cx)?) {
                Some(frame) => {
                    if let Ok(data) = frame.into_data() {
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
                None => return Poll::Ready(None),
            }
        }
    }
}

//! WebSockets (RFC 6455, over HTTP/2 RFC 8441).

use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version, header};
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
pub use tokio_tungstenite::tungstenite::Utf8Bytes;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{self, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self as ts};

use super::{FromRequestParts, Rejection};
use crate::Error;
use crate::response::{IntoResponse, Response};

/// A client's request to open a WebSocket. Does not check the `Origin`:
/// endpoints use Phurax's `WsUpgrade`, which does.
#[must_use]
pub struct WebSocketUpgrade {
    config: WebSocketConfig,
    /// `Sec-WebSocket-Key`; HTTP/2 has none.
    key: Option<HeaderValue>,
    offered: Vec<HeaderValue>,
    protocol: Option<HeaderValue>,
    upgrade: hyper::upgrade::OnUpgrade,
}

impl std::fmt::Debug for WebSocketUpgrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketUpgrade").finish_non_exhaustive()
    }
}

/// One of the comma-separated values of `name` is `token`.
fn has_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .any(|v| v.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

impl<S: Send + Sync> FromRequestParts<S> for WebSocketUpgrade {
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Rejection> {
        let bad = |text: &'static str| Rejection::new(StatusCode::BAD_REQUEST, text);
        let headers = &parts.headers;
        let key = if parts.version <= Version::HTTP_11 {
            if parts.method != Method::GET {
                let text = "a WebSocket is opened with GET";
                return Err(Rejection::new(StatusCode::METHOD_NOT_ALLOWED, text));
            }
            if !has_token(headers, header::CONNECTION, "upgrade")
                || !has_token(headers, header::UPGRADE, "websocket")
            {
                return Err(bad(
                    "expected `Connection: upgrade` and `Upgrade: websocket`",
                ));
            }
            let key = headers.get(header::SEC_WEBSOCKET_KEY).cloned();
            Some(key.ok_or(bad("`Sec-WebSocket-Key` is missing"))?)
        } else {
            let protocol = parts.extensions.get::<hyper::ext::Protocol>();
            if parts.method != Method::CONNECT || protocol.is_none_or(|p| p.as_str() != "websocket")
            {
                return Err(bad("expected `CONNECT` with `:protocol = websocket`"));
            }
            None
        };
        if (headers.get(header::SEC_WEBSOCKET_VERSION)).is_none_or(|v| v.as_bytes() != b"13") {
            return Err(bad("expected `Sec-WebSocket-Version: 13`"));
        }
        let offered = headers
            .get_all(header::SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .flat_map(|v| v.as_bytes().split(|b| *b == b','))
            .filter_map(|v| HeaderValue::from_bytes(v.trim_ascii()).ok())
            .collect();
        let upgrade = parts.extensions.remove::<hyper::upgrade::OnUpgrade>();
        let upgrade = upgrade.ok_or(Rejection::new(
            StatusCode::UPGRADE_REQUIRED,
            "the connection cannot be upgraded",
        ))?;
        Ok(Self {
            config: WebSocketConfig::default(),
            key,
            offered,
            protocol: None,
            upgrade,
        })
    }
}

impl WebSocketUpgrade {
    /// The largest message, in bytes (default 64 MiB).
    pub fn max_message_size(mut self, max: usize) -> Self {
        self.config.max_message_size = Some(max);
        self
    }

    /// The largest frame, in bytes (default 16 MiB).
    pub fn max_frame_size(mut self, max: usize) -> Self {
        self.config.max_frame_size = Some(max);
        self
    }

    /// Selects the first of `protocols` that the client offered.
    pub fn protocols<I>(mut self, protocols: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<Cow<'static, str>>,
    {
        self.protocol = protocols
            .into_iter()
            .filter_map(|p| HeaderValue::from_str(&p.into()).ok())
            .find(|p| self.offered.contains(p));
        self
    }

    /// Accepts, and runs `handler` with the socket on a task of its own.
    #[must_use = "the WebSocket opens when this response is returned"]
    pub fn on_upgrade<F, Fut>(self, handler: F) -> Response
    where
        F: FnOnce(WebSocket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let protocol = self.protocol.clone();
        tokio::spawn(async move {
            // Fails when the client left before it had the response.
            let Ok(io) = self.upgrade.await else { return };
            let config = Some(self.config);
            let inner =
                WebSocketStream::from_raw_socket(TokioIo::new(io), Role::Server, config).await;
            handler(WebSocket { inner, protocol }).await;
        });
        let mut res = ().into_response();
        if let Some(key) = &self.key {
            *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            let headers = res.headers_mut();
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            if let Ok(accept) = HeaderValue::from_str(&derive_accept_key(key.as_bytes())) {
                headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
            }
        }
        if let Some(protocol) = self.protocol {
            res.headers_mut()
                .insert(header::SEC_WEBSOCKET_PROTOCOL, protocol);
        }
        res
    }
}

/// An open WebSocket: a stream and a sink of [`Message`]s. Pings are
/// answered by themselves.
#[derive(Debug)]
pub struct WebSocket {
    inner: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    protocol: Option<HeaderValue>,
}

impl WebSocket {
    /// The next message; `None` when the socket is closed.
    pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
        self.next().await
    }

    /// Sends a message.
    pub async fn send(&mut self, message: Message) -> Result<(), Error> {
        SinkExt::send(self, message).await
    }

    /// The subprotocol that was selected.
    pub fn protocol(&self) -> Option<&HeaderValue> {
        self.protocol.as_ref()
    }
}

impl Stream for WebSocket {
    type Item = Result<Message, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match ready!(self.inner.poll_next_unpin(cx)) {
                Some(Ok(message)) => {
                    if let Some(message) = Message::from_wire(message) {
                        return Poll::Ready(Some(Ok(message)));
                    }
                }
                Some(Err(e)) => return Poll::Ready(Some(Err(Error::new(e)))),
                None => return Poll::Ready(None),
            }
        }
    }
}

impl Sink<Message> for WebSocket {
    type Error = Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.inner.poll_ready_unpin(cx).map_err(Error::new)
    }
    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
        let sent = self.inner.start_send_unpin(item.into_wire());
        sent.map_err(Error::new)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.inner.poll_flush_unpin(cx).map_err(Error::new)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.inner.poll_close_unpin(cx).map_err(Error::new)
    }
}

/// Why a socket is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseFrame {
    /// The code, e.g. `1000` for a normal end (RFC 6455, 7.4).
    pub code: u16,
    /// The reason as text.
    pub reason: Utf8Bytes,
}

/// A WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Text.
    Text(Utf8Bytes),
    /// Bytes.
    Binary(Bytes),
    /// A ping, answered already.
    Ping(Bytes),
    /// The answer to a ping.
    Pong(Bytes),
    /// The other side closes the socket.
    Close(Option<CloseFrame>),
}

impl Message {
    fn into_wire(self) -> ts::Message {
        match self {
            Self::Text(text) => ts::Message::Text(text),
            Self::Binary(bytes) => ts::Message::Binary(bytes),
            Self::Ping(bytes) => ts::Message::Ping(bytes),
            Self::Pong(bytes) => ts::Message::Pong(bytes),
            Self::Close(frame) => ts::Message::Close(frame.map(|f| protocol::CloseFrame {
                code: f.code.into(),
                reason: f.reason,
            })),
        }
    }

    fn from_wire(message: ts::Message) -> Option<Self> {
        Some(match message {
            ts::Message::Text(text) => Self::Text(text),
            ts::Message::Binary(bytes) => Self::Binary(bytes),
            ts::Message::Ping(bytes) => Self::Ping(bytes),
            ts::Message::Pong(bytes) => Self::Pong(bytes),
            ts::Message::Close(frame) => Self::Close(frame.map(|f| CloseFrame {
                code: f.code.into(),
                reason: f.reason,
            })),
            // Raw frames are only ever written.
            ts::Message::Frame(_) => return None,
        })
    }

    /// A text message.
    pub fn text(text: impl Into<Utf8Bytes>) -> Self {
        Self::Text(text.into())
    }

    /// A binary message.
    pub fn binary(bytes: impl Into<Bytes>) -> Self {
        Self::Binary(bytes.into())
    }

    /// The payload as text; an error when it is not UTF-8.
    pub fn to_text(&self) -> Result<&str, Error> {
        match self {
            Self::Text(text) => Ok(text.as_str()),
            Self::Binary(b) | Self::Ping(b) | Self::Pong(b) => {
                std::str::from_utf8(b).map_err(Error::new)
            }
            Self::Close(frame) => Ok(frame.as_ref().map_or("", |f| f.reason.as_str())),
        }
    }

    /// The payload.
    pub fn into_data(self) -> Bytes {
        match self {
            Self::Text(text) => text.into(),
            Self::Binary(b) | Self::Ping(b) | Self::Pong(b) => b,
            Self::Close(frame) => frame.map_or_else(Bytes::new, |f| f.reason.into()),
        }
    }
}

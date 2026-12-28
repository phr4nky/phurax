//! Server-sent events (`text/event-stream`).

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{Stream, StreamExt};
use http::header;
use pin_project_lite::pin_project;

use super::{IntoResponse, Response};
use crate::body::Body;
use crate::{BoxError, Error};

/// A stream of [`Event`]s as a response.
#[derive(Debug, Clone)]
#[must_use]
pub struct Sse<S>(S);

impl<S, E> Sse<S>
where
    S: Stream<Item = Result<Event, E>> + Send + 'static,
    E: Into<BoxError>,
{
    /// The response that sends `stream`.
    pub fn new(stream: S) -> Self {
        Self(stream)
    }

    /// Sends something when there was no event for a while, so proxies do
    /// not close the connection.
    pub fn keep_alive(self, keep_alive: KeepAlive) -> Sse<KeepAliveStream<S>> {
        Sse(KeepAliveStream {
            timer: tokio::time::sleep(keep_alive.interval),
            stream: self.0,
            keep_alive,
        })
    }
}

impl<S, E> IntoResponse for Sse<S>
where
    S: Stream<Item = Result<Event, E>> + Send + 'static,
    E: Into<BoxError>,
{
    fn into_response(self) -> Response {
        let headers = [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ];
        let lines = self.0.map(|event| event.map(Event::into_bytes));
        (headers, Body::from_stream(lines)).into_response()
    }
}

/// One event. A field is set once; setting it again replaces it.
///
/// No text can break out of its field: a line break in [`data`](Self::data)
/// starts another `data` line, in every other field it becomes a space.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct Event {
    comment: Option<String>,
    event: Option<String>,
    id: Option<String>,
    retry: Option<Duration>,
    data: Option<String>,
}

/// `text` on one line.
fn line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

impl Event {
    /// The data. No data and no line: an event without this field.
    pub fn data(mut self, data: impl AsRef<str>) -> Self {
        self.data = Some(data.as_ref().into()).filter(|d: &String| !d.is_empty());
        self
    }

    /// The data as JSON.
    pub fn json_data(self, data: impl serde::Serialize) -> Result<Self, Error> {
        let json = serde_json::to_string(&data).map_err(Error::new)?;
        Ok(self.data(json))
    }

    /// A comment, which clients ignore.
    pub fn comment(mut self, comment: impl AsRef<str>) -> Self {
        self.comment = Some(line(comment.as_ref()));
        self
    }

    /// The event's name.
    pub fn event(mut self, event: impl AsRef<str>) -> Self {
        self.event = Some(line(event.as_ref()));
        self
    }

    /// The event's id, which a client sends as `Last-Event-ID` when it
    /// reconnects. Clients ignore an id with a NUL, so it is left out.
    pub fn id(mut self, id: impl AsRef<str>) -> Self {
        self.id = Some(line(id.as_ref()).replace('\0', ""));
        self
    }

    /// How long the client waits before it reconnects.
    pub fn retry(mut self, duration: Duration) -> Self {
        self.retry = Some(duration);
        self
    }

    fn into_bytes(self) -> Bytes {
        let mut text = String::new();
        let mut field = |name: &str, value: &str| {
            for part in [name, ": ", value, "\n"] {
                text.push_str(part);
            }
        };
        if let Some(comment) = &self.comment {
            field("", comment);
        }
        if let Some(event) = &self.event {
            field("event", event);
        }
        if let Some(id) = &self.id {
            field("id", id);
        }
        if let Some(retry) = self.retry {
            field("retry", &retry.as_millis().to_string());
        }
        if let Some(data) = &self.data {
            // A line ends with "\r\n", "\n" or "\r".
            for line in data.replace("\r\n", "\n").split(['\r', '\n']) {
                field("data", line);
            }
        }
        text.push('\n');
        text.into()
    }
}

/// What [`Sse::keep_alive`] sends, and how often.
#[derive(Debug, Clone)]
#[must_use]
pub struct KeepAlive {
    bytes: Event,
    interval: Duration,
}

impl Default for KeepAlive {
    fn default() -> Self {
        Self::new()
    }
}

impl KeepAlive {
    /// An empty comment every 15 seconds.
    pub fn new() -> Self {
        Self {
            bytes: Event::default().comment(""),
            interval: Duration::from_secs(15),
        }
    }

    /// The time without events after which it is sent.
    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// The text of the comment.
    pub fn text(self, text: impl AsRef<str>) -> Self {
        self.event(Event::default().comment(text))
    }

    /// An event instead of a comment.
    pub fn event(mut self, event: Event) -> Self {
        self.bytes = event;
        self
    }
}

pin_project! {
    /// See [`Sse::keep_alive`].
    #[derive(Debug)]
    pub struct KeepAliveStream<S> {
        #[pin]
        timer: tokio::time::Sleep,
        #[pin]
        stream: S,
        keep_alive: KeepAlive,
    }
}

impl<S, E> Stream for KeepAliveStream<S>
where
    S: Stream<Item = Result<Event, E>>,
{
    type Item = S::Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        let item = match this.stream.poll_next(cx) {
            Poll::Ready(item) => item,
            Poll::Pending => {
                ready!(this.timer.as_mut().poll(cx));
                Some(Ok(this.keep_alive.bytes.clone()))
            }
        };
        let next = tokio::time::Instant::now() + this.keep_alive.interval;
        this.timer.reset(next);
        Poll::Ready(item)
    }
}

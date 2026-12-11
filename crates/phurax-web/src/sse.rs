//! Server-Sent Events end with the credential they were opened with.
//!
//! An SSE response (`Content-Type: text/event-stream`) of a request with a
//! principal whose credential expires or must be checked again
//! ([`Principal::revalidate_at`]: a token's `exp`, passkey sessions after 5
//! minutes, API keys after 15) ends at that time, as WebSockets and
//! WebTransport sessions close then. The stream (and everything it holds)
//! is dropped and the response ends normally; a browser's `EventSource`
//! reconnects, and the new request is authenticated again.
//!
//! The controller guard applies it to every endpoint, and the application
//! router to every route after authentication (MCP, AG-UI, own routes).

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use axum::body::{Body, Bytes};
use axum::http::header;
use axum::response::Response;
use phurax_core::Principal;

/// Ends `res` at `principal`'s [`Principal::revalidate_at`] if it is an
/// event stream; other responses are returned as they are.
pub fn end_at_expiry(res: Response, principal: Option<&Principal>) -> Response {
    end_at(res, principal.and_then(Principal::revalidate_at))
}

/// Ends `res` at `at` if it is an event stream.
pub fn end_at(res: Response, at: Option<SystemTime>) -> Response {
    let Some(at) = at else {
        return res;
    };
    if !is_event_stream(&res) {
        return res;
    }
    res.map(|inner| Body::new(UntilExpiry::new(inner, at)))
}

/// Middleware for a router whose requests are authenticated already: ends
/// their event streams when the credential expires.
#[doc(hidden)]
pub async fn __end_at_expiry(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let principal = req.extensions().get::<Principal>().cloned();
    let res = next.run(req).await;
    end_at_expiry(res, principal.as_ref())
}

fn is_event_stream(res: &Response) -> bool {
    res.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/event-stream"))
        })
}

/// A response body that ends at a point in time.
struct UntilExpiry {
    inner: Body,
    deadline: Pin<Box<tokio::time::Sleep>>,
    ended: bool,
}

impl UntilExpiry {
    fn new(inner: Body, at: SystemTime) -> Self {
        let left = at.duration_since(SystemTime::now()).unwrap_or_default();
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep(left)),
            ended: false,
        }
    }
}

impl http_body::Body for UntilExpiry {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Bytes>, axum::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if self.deadline.as_mut().poll(cx).is_ready() {
            self.ended = true;
            // The stream is dropped now, not when the connection goes.
            self.inner = Body::empty();
            tracing::info!(target: "phurax::audit", action = "sse.expired", "event stream ended: its credential expired");
            return Poll::Ready(None);
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.ended || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.ended {
            return http_body::SizeHint::with_exact(0);
        }
        // It may end early: no exact length.
        let mut hint = http_body::SizeHint::new();
        if let Some(upper) = self.inner.size_hint().upper() {
            hint.set_upper(upper);
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::response::IntoResponse;
    use axum::response::sse::{Event, KeepAlive, Sse};
    use futures_util::StreamExt;
    use http_body_util::BodyExt;

    use super::*;

    fn principal(claims: serde_json::Value) -> Principal {
        let mut p = Principal::new("alice", ["user"]);
        p.claims = claims;
        p
    }

    fn unix(after: Duration) -> u64 {
        (SystemTime::now() + after)
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// An endless event stream (one event every second).
    fn endless() -> Response {
        let events = futures_util::stream::unfold(0u64, |n| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Some((
                Ok::<_, std::convert::Infallible>(Event::default().data(n.to_string())),
                n + 1,
            ))
        });
        Sse::new(events)
            .keep_alive(KeepAlive::default())
            .into_response()
    }

    #[tokio::test(start_paused = true)]
    async fn event_streams_end_when_the_credential_expires() {
        // An API key's bound for open connections, 15 minutes ahead.
        let p = principal(serde_json::json!({"revalidate_at": unix(Duration::from_secs(900))}));
        let res = end_at_expiry(endless(), Some(&p));
        let mut body = res.into_body().into_data_stream();
        let ended = tokio::time::timeout(Duration::from_secs(902), async {
            let mut events = 0;
            while let Some(chunk) = body.next().await {
                chunk.unwrap();
                events += 1;
            }
            events
        })
        .await
        .expect("the stream ends at revalidate_at");
        assert!(ended > 100, "events flowed until then: {ended}");

        // A token's own `exp`.
        let p = principal(serde_json::json!({"exp": unix(Duration::from_secs(60))}));
        let body = end_at_expiry(endless(), Some(&p)).into_body();
        assert!(
            tokio::time::timeout(Duration::from_secs(62), body.collect())
                .await
                .is_ok()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn other_responses_and_credentials_without_expiry_are_left_alone() {
        // A client certificate or test identity: no expiry.
        let p = principal(serde_json::json!({}));
        let body = end_at_expiry(endless(), Some(&p)).into_body();
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), body.collect())
                .await
                .is_err(),
            "no bound"
        );
        // No principal (a public stream).
        let body = end_at_expiry(endless(), None).into_body();
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), body.collect())
                .await
                .is_err()
        );
        // Not an event stream: untouched (exact length kept).
        let p = principal(serde_json::json!({"exp": unix(Duration::from_secs(1))}));
        let res = end_at_expiry("plain".into_response(), Some(&p));
        assert_eq!(http_body::Body::size_hint(res.body()).exact(), Some(5));
        let mut res = endless();
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            "Text/Event-Stream; charset=utf-8".parse().unwrap(),
        );
        assert!(is_event_stream(&res));
    }

    #[tokio::test(start_paused = true)]
    async fn the_layer_reads_the_principal_of_the_request() {
        use tower::ServiceExt;
        let p = principal(serde_json::json!({"revalidate_at": unix(Duration::from_secs(300))}));
        let app = axum::Router::new()
            .route("/events", axum::routing::get(|| async { endless() }))
            .layer(axum::middleware::from_fn(__end_at_expiry))
            .layer(axum::Extension(p));
        let res = app
            .oneshot(
                axum::http::Request::get("/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(302), res.into_body().collect())
                .await
                .is_ok(),
            "ended at revalidate_at"
        );
    }
}

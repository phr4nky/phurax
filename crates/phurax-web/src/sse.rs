//! Streamed responses end with the credential they were opened with.
//!
//! A streamed response (one whose length is not known up front: Server-Sent
//! Events, NDJSON, chunked downloads, …) of a request with a principal whose
//! credential expires or must be checked again ([`Principal::revalidate_at`]:
//! a token's `exp`, browser sessions after 5 minutes, API keys after 15)
//! ends at that time, as WebSockets and WebTransport sessions close then.
//! The stream (and everything it holds) is dropped then.
//!
//! - An event stream (`Content-Type: text/event-stream`) ends normally; a
//!   browser's `EventSource` reconnects, and the new request is
//!   authenticated again.
//! - Any other streamed body ends with an error: the connection (HTTP/1.1)
//!   or the stream (HTTP/2, HTTP/3) is reset, so a client cannot take the
//!   cut body for a complete one.
//! - Responses of a known length are left as they are: they are complete
//!   when they are sent. So are responses that end at the credential on
//!   their own ([`CredentialBound`]: gRPC streams, which end with the status
//!   `UNAUTHENTICATED`).
//!
//! The controller guard applies it to every endpoint, and the application
//! router to every route after authentication (MCP, AG-UI, gRPC, own
//! routes).

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use phurax_core::Principal;
use phurax_http::body::{Body, Bytes};
use phurax_http::http::header;
use phurax_http::response::Response;

/// Response extension: the body itself ends when the credential of its
/// request ends (gRPC streams, with their own status), so [`end_at`] leaves
/// it alone. Set it only on bodies that really do.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct CredentialBound;

/// Ends `res` at `principal`'s [`Principal::revalidate_at`] if it is
/// streamed; other responses are returned as they are.
pub fn end_at_expiry(res: Response, principal: Option<&Principal>) -> Response {
    end_at(res, principal.and_then(Principal::revalidate_at))
}

/// When a long-lived connection or stream a request opens ends: the
/// [`Principal::revalidate_at`] of its principal, or the expiry of the
/// signed link it came with (a link without a subject leaves no principal),
/// whichever comes first. WebSockets and WebTransport sessions close then.
#[cfg(any(feature = "ws", feature = "webtransport"))]
pub(crate) fn credential_end(extensions: &phurax_http::http::Extensions) -> Option<SystemTime> {
    let principal = extensions
        .get::<Principal>()
        .and_then(Principal::revalidate_at);
    let link = extensions
        .get::<phurax_core::SignedUrlGrant>()
        .and_then(|g| {
            std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(g.expires_at))
        });
    match (principal, link) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Ends `res` at `at` if it is streamed (no known length).
pub fn end_at(res: Response, at: Option<SystemTime>) -> Response {
    let Some(at) = at else {
        return res;
    };
    if res.extensions().get::<CredentialBound>().is_some() {
        return res;
    }
    let event_stream = is_event_stream(&res);
    if !event_stream && http_body::Body::size_hint(res.body()).exact().is_some() {
        return res;
    }
    res.map(|inner| Body::new(UntilExpiry::new(inner, at, event_stream)))
}

/// Middleware for a router whose requests are authenticated already: ends
/// their streamed responses when the credential expires.
#[doc(hidden)]
pub async fn __end_at_expiry(
    req: phurax_http::extract::Request,
    next: phurax_http::middleware::Next,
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
    /// An event stream ends normally; other bodies with an error.
    event_stream: bool,
    ended: bool,
}

impl UntilExpiry {
    fn new(inner: Body, at: SystemTime, event_stream: bool) -> Self {
        let left = at.duration_since(SystemTime::now()).unwrap_or_default();
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep(left)),
            event_stream,
            ended: false,
        }
    }
}

impl http_body::Body for UntilExpiry {
    type Data = Bytes;
    type Error = phurax_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Bytes>, phurax_http::Error>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if self.deadline.as_mut().poll(cx).is_ready() {
            self.ended = true;
            // The stream is dropped now, not when the connection goes.
            self.inner = Body::empty();
            if self.event_stream {
                tracing::info!(target: "phurax::audit", action = "sse.expired", "event stream ended: its credential expired");
                return Poll::Ready(None);
            }
            tracing::info!(target: "phurax::audit", action = "stream.expired", "streamed response cut: its credential expired");
            // Not a normal end: the client must not take the cut body for a
            // complete one.
            return Poll::Ready(Some(Err(phurax_http::Error::new(std::io::Error::other(
                "the credential of the streamed response expired",
            )))));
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

    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    use phurax_http::response::IntoResponse;
    use phurax_http::response::sse::{Event, KeepAlive, Sse};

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

    /// An endless NDJSON stream (one line every second).
    fn endless_lines() -> Response {
        let lines = futures_util::stream::unfold(0u64, |n| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Some((
                Ok::<_, std::convert::Infallible>(Bytes::from(format!("{{\"marker\":{n}}}\n"))),
                n + 1,
            ))
        });
        let mut res = Body::from_stream(lines).into_response();
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            "application/x-ndjson".parse().unwrap(),
        );
        res
    }

    #[tokio::test(start_paused = true)]
    async fn other_streamed_bodies_are_cut_with_an_error() {
        let p = principal(serde_json::json!({"exp": unix(Duration::from_secs(60))}));
        let mut body = end_at_expiry(endless_lines(), Some(&p))
            .into_body()
            .into_data_stream();
        let (lines, last) = tokio::time::timeout(Duration::from_secs(62), async {
            let mut lines = 0;
            while let Some(chunk) = body.next().await {
                match chunk {
                    Ok(_) => lines += 1,
                    Err(e) => return (lines, Some(e)),
                }
            }
            (lines, None)
        })
        .await
        .expect("the stream ends at exp");
        assert!(lines > 50, "lines flowed until then: {lines}");
        assert!(last.is_some(), "cut with an error, not a normal end");

        // Control: without expiry it keeps streaming.
        let body =
            end_at_expiry(endless_lines(), Some(&principal(serde_json::json!({})))).into_body();
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), body.collect())
                .await
                .is_err()
        );

        // A body that ends at the credential on its own is left to it.
        let mut res = endless_lines();
        res.extensions_mut().insert(CredentialBound);
        let body = end_at_expiry(res, Some(&p)).into_body();
        assert!(
            tokio::time::timeout(Duration::from_secs(120), body.collect())
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_layer_reads_the_principal_of_the_request() {
        let p = principal(serde_json::json!({"revalidate_at": unix(Duration::from_secs(300))}));
        let app = phurax_http::Router::new()
            .route("/events", phurax_http::routing::get(|| async { endless() }))
            .layer(phurax_http::middleware::from_fn(__end_at_expiry))
            .layer(phurax_http::Extension(p));
        let res = app
            .oneshot(
                phurax_http::http::Request::get("/events")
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

    /// WebSockets and WebTransport sessions end with the principal's
    /// credential, or with a signed link's expiry when the link left no
    /// principal; the earlier of both when there are both.
    #[cfg(any(feature = "ws", feature = "webtransport"))]
    #[test]
    fn connections_end_with_the_credential_or_the_signed_link() {
        let at = |secs: u64| std::time::UNIX_EPOCH + Duration::from_secs(secs);
        let mut ext = phurax_http::http::Extensions::new();
        assert_eq!(super::credential_end(&ext), None);
        ext.insert(phurax_core::SignedUrlGrant::__verified(
            None,
            "k1".into(),
            2_000_000_000,
        ));
        assert_eq!(super::credential_end(&ext), Some(at(2_000_000_000)));
        let mut p = phurax_core::Principal::new("u", Vec::<String>::new());
        p.claims = serde_json::json!({"revalidate_at": 1_900_000_000u64});
        ext.insert(p.clone());
        assert_eq!(super::credential_end(&ext), Some(at(1_900_000_000)));
        p.claims = serde_json::json!({"revalidate_at": 2_100_000_000u64});
        ext.insert(p);
        assert_eq!(super::credential_end(&ext), Some(at(2_000_000_000)));
    }
}

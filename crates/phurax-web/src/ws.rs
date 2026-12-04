//! WebSockets for controller endpoints (feature `ws`, `websockets` in the
//! `phurax` crate).
//!
//! ```ignore
//! #[controller("/live")]
//! impl Live {
//!     #[get("/prices")]
//!     #[roles_allowed("trader")]
//!     async fn prices(&self, ws: WsUpgrade, principal: Principal) -> Response {
//!         ws.on_upgrade(move |mut socket| async move {
//!             let _ = socket.send(Message::text(format!("hello {}", principal.subject))).await;
//!         })
//!     }
//! }
//! ```
//!
//! - The endpoint's access rule is checked on the handshake, before the
//!   upgrade: `401`/`403` like any other request.
//! - **Cross-site WebSocket hijacking** is refused: a browser handshake (one
//!   with an `Origin` header) must come from the same origin as the `Host` or
//!   from `[http.websockets] allowed_origins`, otherwise `403`. Clients that
//!   send no `Origin` (servers, CLI tools) are not browsers and pass.
//! - Messages larger than `max_message_bytes` (default 64 KiB) close the
//!   connection; at most `max_connections` (default 10 000) are open at once,
//!   further handshakes get `503`.
//!
//! ```toml
//! [http.websockets]
//! allowed_origins = ["https://app.example.com"]
//! max_message_bytes = 65536
//! max_connections = 10000
//! ```

use std::future::Future;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::extract::ws::WebSocketUpgrade;
use axum::http::header;
use axum::http::request::Parts;
use axum::response::IntoResponse;
use phurax_core::Error;
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
/// The handshake answer returned by [`WsUpgrade::on_upgrade`].
pub use axum::response::Response;

/// `[http.websockets]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WsConfig {
    pub(crate) allowed_origins: Vec<String>,
    pub(crate) max_message_bytes: usize,
    pub(crate) max_connections: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            max_message_bytes: 64 * 1024,
            max_connections: 10_000,
        }
    }
}

/// Limits and origins for WebSocket handshakes; put into every request by
/// the hardening layer.
#[derive(Clone, Debug)]
pub struct WsPolicy {
    allowed_origins: Arc<[String]>,
    max_message_bytes: usize,
    connections: Arc<Semaphore>,
}

impl Default for WsPolicy {
    fn default() -> Self {
        Self::from_config(&WsConfig::default())
    }
}

impl WsPolicy {
    pub(crate) fn from_config(cfg: &WsConfig) -> Self {
        Self {
            allowed_origins: cfg
                .allowed_origins
                .iter()
                .map(|o| o.trim_end_matches('/').to_ascii_lowercase())
                .collect(),
            max_message_bytes: cfg.max_message_bytes,
            connections: Arc::new(Semaphore::new(cfg.max_connections)),
        }
    }

    /// `None` if the handshake may proceed, otherwise why not.
    fn refuse_origin(&self, parts: &Parts) -> Option<&'static str> {
        let origin = parts.headers.get(header::ORIGIN)?;
        let Ok(origin) = origin.to_str() else {
            return Some("unreadable Origin");
        };
        let origin = origin.trim_end_matches('/').to_ascii_lowercase();
        if self.allowed_origins.contains(&origin) {
            return None;
        }
        let Some((scheme, authority)) = origin.split_once("://") else {
            return Some("opaque Origin");
        };
        // HTTP/1.1 sends `Host`; HTTP/2 (RFC 8441) carries `:authority` in
        // the URI instead.
        let host = parts
            .headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| parts.uri.authority().map(|a| a.as_str()))
            .map(str::to_ascii_lowercase);
        match host {
            Some(host) if same_authority(scheme, authority, &host) => None,
            _ => Some("cross-origin handshake"),
        }
    }
}

/// `example.com` == `example.com:443` for https, `:80` for http.
fn same_authority(scheme: &str, origin: &str, host: &str) -> bool {
    let default = match scheme {
        "https" | "wss" => ":443",
        "http" | "ws" => ":80",
        _ => return false,
    };
    origin.strip_suffix(default).unwrap_or(origin) == host.strip_suffix(default).unwrap_or(host)
}

/// A WebSocket handshake that passed the origin check and the connection
/// limit. Use it as an endpoint parameter and answer with
/// [`on_upgrade`](Self::on_upgrade).
pub struct WsUpgrade {
    inner: WebSocketUpgrade,
    permit: OwnedSemaphorePermit,
}

impl WsUpgrade {
    /// Finishes the handshake and runs `handler` with the socket; the
    /// connection counts against `max_connections` until it returns.
    pub fn on_upgrade<F, Fut>(self, handler: F) -> Response
    where
        F: FnOnce(WebSocket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let permit = self.permit;
        self.inner.on_upgrade(move |socket| async move {
            handler(socket).await;
            drop(permit);
        })
    }

    /// Selects one of the subprotocols the client offered (in the client's
    /// `Sec-WebSocket-Protocol` header) that the server supports.
    pub fn protocols<I>(mut self, protocols: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<std::borrow::Cow<'static, str>>,
    {
        self.inner = self.inner.protocols(protocols);
        self
    }
}

impl<S: Send + Sync> FromRequestParts<S> for WsUpgrade {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Response> {
        let policy = parts
            .extensions
            .get::<WsPolicy>()
            .cloned()
            .unwrap_or_default();
        if let Some(reason) = policy.refuse_origin(parts) {
            tracing::warn!(target: "phurax::audit", reason, "WebSocket handshake refused");
            return Err(Error::forbidden("WebSocket handshake from another origin").into_response());
        }
        let inner = WebSocketUpgrade::from_request_parts(parts, state)
            .await
            .map_err(|_| Error::bad_request("expected a WebSocket handshake").into_response())?;
        let permit = policy
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::unavailable("too many WebSocket connections").into_response())?;
        let max = policy.max_message_bytes;
        Ok(Self {
            inner: inner.max_message_size(max).max_frame_size(max),
            permit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    fn parts(origin: Option<&str>, host: &str) -> Parts {
        let mut b = Request::builder().uri("/ws").header(header::HOST, host);
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        b.body(()).unwrap().into_parts().0
    }

    #[test]
    fn origins() {
        let p = WsPolicy::from_config(&WsConfig {
            allowed_origins: vec!["https://app.example.com".into()],
            ..Default::default()
        });
        assert_eq!(p.refuse_origin(&parts(None, "api.example.com")), None);
        assert_eq!(
            p.refuse_origin(&parts(Some("https://api.example.com"), "api.example.com")),
            None
        );
        assert_eq!(
            p.refuse_origin(&parts(
                Some("https://API.example.com"),
                "api.example.com:443"
            )),
            None
        );
        assert_eq!(
            p.refuse_origin(&parts(Some("http://localhost:8080"), "localhost:8080")),
            None
        );
        assert_eq!(
            p.refuse_origin(&parts(Some("https://app.example.com/"), "api.example.com")),
            None
        );
        // HTTP/2: no Host header, the authority is in the URI.
        let h2 = Request::builder()
            .uri("https://api.example.com/ws")
            .header(header::ORIGIN, "https://api.example.com")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert_eq!(p.refuse_origin(&h2), None);
        let h2_evil = Request::builder()
            .uri("https://api.example.com/ws")
            .header(header::ORIGIN, "https://evil.test")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(p.refuse_origin(&h2_evil).is_some());
        for evil in [
            "https://evil.test",
            "null",
            "http://api.example.com:8443",
            "https://api.example.com.evil.test",
        ] {
            assert!(
                p.refuse_origin(&parts(Some(evil), "api.example.com"))
                    .is_some(),
                "{evil}"
            );
        }
    }
}

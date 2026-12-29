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
//!   further handshakes get `503`, and at most `max_connections_per_client`
//!   (default 50) from one client address (IPv6 per
//!   `http.rate_limit.ipv6_prefix` network, behind `trusted_proxies` the
//!   forwarded address), further ones get `429`.
//! - A socket on which nothing was sent or received for `idle_timeout_secs`
//!   (default 300, `0` = never) is closed: send pings to keep a quiet one
//!   open. A socket opened with a credential that expires (a token's `exp`,
//!   also through a ticket, or a signed link's expiry) is closed when it
//!   expires, one opened with a browser session (passkey or identity-provider
//!   login), an API key or a client certificate after 5 or 15 minutes (see
//!   `Principal::revalidate_at`); the client reconnects with a fresh one.
//! - Closing the connection on idle or expiry needs phurax's listener
//!   (`App::serve`, `phurax_web::serve`) and HTTP/1.1. Under another server
//!   (plain `phurax_http::serve`) or over HTTP/2 only the handler is stopped: tasks
//!   it gave the socket to keep it, and the idle timeout does not apply. A
//!   warning is logged once when that happens.
//! - When the server terminates TLS itself (`[server.tls]`), or a proxy in
//!   `http.rate_limit.trusted_proxies` says the client used https
//!   (`X-Forwarded-Proto` / `Forwarded: proto=`), a browser handshake from
//!   the `http://` origin of the same host is refused.
//!
//! - **Browsers** cannot send an `Authorization` header on a WebSocket
//!   handshake. They fetch a short-lived, single-use ticket from an
//!   authenticated endpoint ([`WsTickets::issue`]) and offer it as a
//!   subprotocol; the ticket never appears in a URL (and so not in access
//!   logs, proxies or the browser history). See [`WsTickets`].
//!
//! ```toml
//! [http.websockets]
//! allowed_origins = ["https://app.example.com"]
//! max_message_bytes = 65536
//! max_connections = 10000
//! max_connections_per_client = 50
//! idle_timeout_secs = 300     # 0 = never
//! ticket_ttl_secs = 30        # how long an unused ticket stays valid (1..=300)
//! max_tickets = 10000         # unused tickets held at once (memory store)
//! max_tickets_per_subject = 20  # unused tickets one principal may hold (429 beyond)
//! ticket_store = "memory"     # or "redis" (feature `redis`) for several instances
//! ```

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use phurax_core::error::Problem;
use phurax_core::{BoxFuture, Component, Container, Error, Principal, Result};
use phurax_http::extract::ws::WebSocketUpgrade;
use phurax_http::extract::{FromRequestParts, Request};
use phurax_http::http::request::Parts;
use phurax_http::http::{HeaderValue, header};
use phurax_http::middleware::Next;
use phurax_http::response::IntoResponse;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub use phurax_http::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
/// The handshake answer returned by [`WsUpgrade::on_upgrade`].
pub use phurax_http::response::Response;

/// `[http.websockets]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WsConfig {
    pub(crate) allowed_origins: Vec<String>,
    pub(crate) max_message_bytes: usize,
    pub(crate) max_connections: usize,
    pub(crate) max_connections_per_client: usize,
    pub(crate) idle_timeout_secs: u64,
    pub(crate) ticket_ttl_secs: u64,
    pub(crate) max_tickets: usize,
    pub(crate) max_tickets_per_subject: u64,
    pub(crate) ticket_store: String,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            max_message_bytes: 64 * 1024,
            max_connections: 10_000,
            max_connections_per_client: 50,
            idle_timeout_secs: 300,
            ticket_ttl_secs: 30,
            max_tickets: 10_000,
            max_tickets_per_subject: 20,
            ticket_store: "memory".into(),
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
    per_client: usize,
    clients: Arc<Mutex<HashMap<ClientKey, usize>>>,
    ipv6_prefix: u8,
    idle: Option<Duration>,
}

impl Default for WsPolicy {
    fn default() -> Self {
        Self::from_config(&WsConfig::default(), 64)
    }
}

/// One client's place among its open sockets; given back on drop.
struct ClientSlot {
    clients: Arc<Mutex<HashMap<ClientKey, usize>>>,
    key: ClientKey,
}

/// A client's address (network) and whether its forwarding headers
/// disagreed: such requests are counted apart from the proxy's own address
/// they are attributed to (see `hardening::client_addr`).
type ClientKey = (IpAddr, bool);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = clients.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                clients.remove(&self.key);
            }
        }
    }
}

impl WsPolicy {
    /// A slot for one more socket of the request's client, `None` when it
    /// has `max_connections_per_client` open. Requests without a known
    /// client address are counted by the global limit only.
    fn client_slot(&self, parts: &Parts) -> std::result::Result<Option<ClientSlot>, ()> {
        let Some(ip) = parts
            .extensions
            .get::<crate::hardening::ClientIp>()
            .map(|c| c.0)
        else {
            return Ok(None);
        };
        let conflict = parts
            .extensions
            .get::<crate::hardening::ForwardedConflict>()
            .is_some();
        let key = (crate::hardening::rate_key(ip, self.ipv6_prefix), conflict);
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let n = clients.entry(key).or_insert(0);
        if *n >= self.per_client {
            return Err(());
        }
        *n += 1;
        Ok(Some(ClientSlot {
            clients: self.clients.clone(),
            key,
        }))
    }

    pub(crate) fn from_config(cfg: &WsConfig, ipv6_prefix: u8) -> Self {
        Self {
            allowed_origins: cfg
                .allowed_origins
                .iter()
                .map(|o| o.trim_end_matches('/').to_ascii_lowercase())
                .collect(),
            max_message_bytes: cfg.max_message_bytes,
            connections: Arc::new(Semaphore::new(cfg.max_connections)),
            per_client: cfg.max_connections_per_client,
            clients: Arc::new(Mutex::new(HashMap::new())),
            ipv6_prefix,
            idle: (cfg.idle_timeout_secs > 0).then(|| Duration::from_secs(cfg.idle_timeout_secs)),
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
        // Over TLS the page must be https as well: a script on the plain
        // http origin of the same host (which a network attacker can write)
        // is another origin.
        let secure = parts
            .extensions
            .get::<crate::server::SecureTransport>()
            .is_some();
        if secure && !matches!(scheme, "https" | "wss") {
            return Some("insecure origin for a TLS endpoint");
        }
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
    client: Option<ClientSlot>,
    idle: Option<Duration>,
    /// The upgraded HTTP/1.1 connection, to close it under every task
    /// that holds the socket.
    connection: Option<crate::server::ConnectionActivity>,
    expires_at: Option<std::time::SystemTime>,
}

impl WsUpgrade {
    /// Finishes the handshake and runs `handler` with the socket; the
    /// connection counts against `max_connections` (and the client's
    /// `max_connections_per_client`) until it returns. The handler is
    /// stopped and the socket closed when it was idle for
    /// `idle_timeout_secs` or the credential it was opened with expires.
    /// Over HTTP/1.1 on phurax's listener the connection itself is closed
    /// then, so tasks the handler gave the socket (or its halves) to cannot
    /// go on using it; elsewhere only the handler is stopped (logged once).
    pub fn on_upgrade<F, Fut>(self, handler: F) -> Response
    where
        F: FnOnce(WebSocket) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let permit = self.permit;
        let client = self.client;
        let idle = self.idle;
        let connection = self.connection;
        let expires_at = self.expires_at;
        // The socket runs on a task of its own, outside the request's
        // audit scope: carry it over, so the handler's audit events (and
        // `websocket.expired`) still name the client.
        let scope = phurax_core::audit::Scope::current();
        self.inner.on_upgrade(move |socket| async move {
            let run = supervise(handler(socket), idle, connection, expires_at);
            match scope {
                Some(scope) => scope.enter(run).await,
                None => run.await,
            }
            drop(permit);
            drop(client);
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

/// Runs a socket's handler until it returns, the socket was idle too long,
/// or the credential it was opened with expired. In the last two cases the
/// connection is closed as well (when the server's listener serves it).
async fn supervise(
    handler: impl Future<Output = ()>,
    idle: Option<Duration>,
    connection: Option<crate::server::ConnectionActivity>,
    expires_at: Option<std::time::SystemTime>,
) {
    let idle = async {
        match idle.zip(connection.as_ref()) {
            Some((limit, activity)) => activity.idle(limit).await,
            None => std::future::pending().await,
        }
    };
    let expired = async {
        match expires_at {
            Some(at) => {
                let left = at
                    .duration_since(std::time::SystemTime::now())
                    .unwrap_or_default();
                tokio::time::sleep(left).await;
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = handler => return,
        () = idle => {
            tracing::debug!("WebSocket closed: idle for http.websockets.idle_timeout_secs");
        }
        () = expired => {
            tracing::info!(target: "phurax::audit", action = "websocket.expired", "WebSocket closed: its credential expired");
        }
    }
    // Dropping the handler does not reach tasks it gave the socket to.
    if let Some(connection) = connection {
        connection.close();
    }
}

/// Why the idle timeout and credential expiry cannot close a socket's
/// connection: they stop the handler only, so tasks it gave the socket to
/// keep it, and the idle timeout does not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unenforced {
    /// Not served by phurax's listener (e.g. plain `phurax_http::serve`).
    OtherServer,
    /// A WebSocket over HTTP/2 (RFC 8441): closing the connection would
    /// close its other requests too.
    Http2,
}

fn unenforced_close(version: phurax_http::http::Version, built_in_listener: bool) -> Unenforced {
    if built_in_listener && version != phurax_http::http::Version::HTTP_11 {
        Unenforced::Http2
    } else {
        Unenforced::OtherServer
    }
}

/// Logs once per process and reason that limits are not fully enforced.
fn warn_unenforced(why: Unenforced) {
    static OTHER: std::sync::Once = std::sync::Once::new();
    static HTTP2: std::sync::Once = std::sync::Once::new();
    match why {
        Unenforced::OtherServer => OTHER.call_once(|| {
            tracing::warn!(
                "WebSocket served without phurax's listener (e.g. plain phurax_http::serve): on idle \
                 timeout or credential expiry only the handler is stopped; tasks it gave the \
                 socket to keep it open, and http.websockets.idle_timeout_secs does not apply. \
                 Serve the application with App::serve or phurax_web::serve"
            );
        }),
        Unenforced::Http2 => HTTP2.call_once(|| {
            tracing::warn!(
                "WebSocket over HTTP/2: on credential expiry only the handler is stopped; tasks \
                 it gave the socket to keep it open, and http.websockets.idle_timeout_secs does \
                 not apply. Keep the socket inside the handler"
            );
        }),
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
            tracing::warn!(target: "phurax::audit", action = "websocket.refused", reason, "WebSocket handshake refused");
            return Err(Error::forbidden("WebSocket handshake from another origin").into_response());
        }
        let inner = WebSocketUpgrade::from_request_parts(parts, state)
            .await
            .map_err(|_| Error::bad_request("expected a WebSocket handshake").into_response())?;
        // The principal's credential, or a signed link's own expiry (a link
        // without a subject leaves no principal).
        let expires_at = crate::sse::credential_end(&parts.extensions);
        if expires_at.is_some_and(|at| at <= std::time::SystemTime::now()) {
            return Err(Error::unauthorized("the credential has expired").into_response());
        }
        let client = policy.client_slot(parts).map_err(|()| {
            tracing::warn!(target: "phurax::audit", action = "websocket.refused", limit = policy.per_client, "WebSocket handshake refused: too many connections from this client");
            Error::too_many_requests("too many WebSocket connections from this client")
                .into_response()
        })?;
        let permit = policy
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::unavailable("too many WebSocket connections").into_response())?;
        // An HTTP/1.1 connection carries only this socket after the
        // upgrade, so closing it closes nothing else.
        let connection = (parts.version == phurax_http::http::Version::HTTP_11)
            .then(|| {
                parts
                    .extensions
                    .get::<crate::server::ConnectionActivity>()
                    .cloned()
            })
            .flatten();
        let idle = policy.idle;
        if connection.is_none() && (idle.is_some() || expires_at.is_some()) {
            warn_unenforced(unenforced_close(
                parts.version,
                parts
                    .extensions
                    .get::<crate::server::ConnectionActivity>()
                    .is_some(),
            ));
        }
        let max = policy.max_message_bytes;
        Ok(Self {
            inner: inner.max_message_size(max).max_frame_size(max),
            permit,
            client,
            idle,
            connection,
            expires_at,
        })
    }
}

impl WsConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.max_message_bytes == 0
            || self.max_connections == 0
            || self.max_connections_per_client == 0
            || self.max_tickets == 0
            || self.max_tickets_per_subject == 0
        {
            return Err(Error::config(
                "http.websockets: max_message_bytes, max_connections, max_connections_per_client, max_tickets and max_tickets_per_subject must be at least 1",
            ));
        }
        if !(1..=300).contains(&self.ticket_ttl_secs) {
            return Err(Error::config(
                "http.websockets.ticket_ttl_secs must be between 1 and 300: a ticket is a \
                 credential and should only live until the browser opens the socket",
            ));
        }
        if !matches!(self.ticket_store.as_str(), "memory" | "redis") {
            return Err(Error::config(format!(
                "http.websockets.ticket_store: `{}` is not a ticket store (memory, redis)",
                self.ticket_store
            )));
        }
        Ok(())
    }
}

/// Subprotocol prefix that carries a ticket on the handshake.
pub const TICKET_PROTOCOL_PREFIX: &str = "phurax.ticket.";

/// Where unused tickets are kept until they are redeemed or expire. The
/// value is opaque to the store; `take` must remove and return it atomically,
/// so that a ticket works exactly once even with several instances.
pub trait TicketStore: Send + Sync + 'static {
    /// Stores `value` under `ticket` for `ttl`.
    fn put<'a>(
        &'a self,
        ticket: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>>;
    /// Removes and returns the value, `None` if unknown or expired.
    fn take<'a>(&'a self, ticket: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>>;

    /// Stores a ticket of `subject` (counted by [`hold`](Self::hold)). A
    /// bounded store uses the subject to share its room fairly: when full,
    /// the account holding the most gives up its oldest ticket. The default
    /// stores it like [`put`](Self::put).
    fn put_for<'a>(
        &'a self,
        subject: &'a str,
        ticket: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        let _ = subject;
        self.put(ticket, value, ttl)
    }

    /// Counts one more unused ticket for `subject` and returns how many it
    /// now holds. The count expires `ttl` after the last ticket was issued
    /// (by then every one of them has expired). The default counts nothing:
    /// a store without it has no per-subject limit.
    fn hold<'a>(&'a self, _subject: &'a str, _ttl: Duration) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async { Ok(0) })
    }

    /// One of `subject`'s tickets was redeemed or not issued after all.
    fn release<'a>(&'a self, _subject: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Tickets in the memory of this instance: enough for a single instance or
/// sticky sessions. Holds at most `max` unused tickets. When full, a ticket
/// of an account ends the oldest unused ticket of the account holding the
/// most (if that holds at least two more), so accounts that together fill
/// the store at their per-subject share cannot lock others out. An account
/// without an unused ticket gets one even when `max` accounts hold one
/// each: the ticket that expires first ends (and the per-account counts,
/// also at most `max`, give up the one that expires first among those
/// holding the fewest), so many accounts cannot lock out a new one.
pub struct MemoryTicketStore {
    max: usize,
    tickets: Mutex<Tickets>,
    held: Mutex<HashMap<String, (Instant, u64)>>,
}

#[derive(Default)]
struct Tickets {
    /// Expiry, value and subject (`""`: stored without one).
    entries: HashMap<String, (Instant, Vec<u8>, String)>,
    /// Ticket keys per subject, oldest first (may hold used ones).
    by_subject: HashMap<String, VecDeque<String>>,
}

impl Tickets {
    /// Drops keys of tickets used or expired from the per-subject lists.
    fn prune(&mut self) {
        let entries = &self.entries;
        self.by_subject.retain(|_, keys| {
            keys.retain(|k| entries.contains_key(k));
            !keys.is_empty()
        });
    }

    /// Ends the oldest ticket of the subject holding the most, if it holds
    /// at least two more than `held`; its subject, or `None`.
    fn drop_from_largest(&mut self, held: usize) -> Option<String> {
        self.prune();
        let (n, subject) = self
            .by_subject
            .iter()
            .map(|(s, keys)| (keys.len(), s))
            .max_by_key(|(n, _)| *n)?;
        if n < held.saturating_add(2) {
            return None;
        }
        let subject = subject.clone();
        let old = self.by_subject.get_mut(&subject)?.pop_front()?;
        self.entries.remove(&old);
        Some(subject)
    }

    /// Ends the ticket that expires first (of any subject); its subject
    /// (`""`: stored without one), or `None` if there is none.
    fn drop_first_expiring(&mut self) -> Option<String> {
        let first = self
            .entries
            .iter()
            .min_by_key(|(_, (expires, ..))| *expires)
            .map(|(k, _)| k.clone())?;
        let (_, _, subject) = self.entries.remove(&first)?;
        if let Some(keys) = self.by_subject.get_mut(&subject) {
            keys.retain(|k| *k != first);
            if keys.is_empty() {
                self.by_subject.remove(&subject);
            }
        }
        Some(subject)
    }
}

impl MemoryTicketStore {
    /// A store for at most `max` unused tickets.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            tickets: Mutex::new(Tickets::default()),
            held: Mutex::new(HashMap::new()),
        }
    }
}

impl TicketStore for MemoryTicketStore {
    fn put<'a>(
        &'a self,
        ticket: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        self.put_for("", ticket, value, ttl)
    }

    fn put_for<'a>(
        &'a self,
        subject: &'a str,
        ticket: &'a str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut guard = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
            let tickets = &mut *guard;
            if tickets.entries.len() >= self.max {
                tickets.entries.retain(|_, (expires, ..)| *expires > now);
            }
            // The subject's list loses its used tickets (and stays short).
            let held = if subject.is_empty() {
                usize::MAX
            } else {
                let entries = &tickets.entries;
                tickets.by_subject.get_mut(subject).map_or(0, |keys| {
                    keys.retain(|k| entries.contains_key(k));
                    keys.len()
                })
            };
            if tickets.entries.len() >= self.max {
                // A subject without an unused ticket always gets one: when
                // every subject holds one, the first to expire ends.
                let evicted = match tickets.drop_from_largest(held) {
                    Some(evicted) => evicted,
                    None if held == 0 => match tickets.drop_first_expiring() {
                        Some(evicted) => evicted,
                        None => {
                            return Err(Error::unavailable("too many unused WebSocket tickets"));
                        }
                    },
                    None => {
                        return Err(Error::unavailable("too many unused WebSocket tickets"));
                    }
                };
                // Its count gives the ended ticket back.
                let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = held.get_mut(&evicted) {
                    entry.1 = entry.1.saturating_sub(1);
                }
            }
            tickets
                .entries
                .insert(ticket.to_string(), (now + ttl, value, subject.to_string()));
            if !subject.is_empty() {
                tickets
                    .by_subject
                    .entry(subject.to_string())
                    .or_default()
                    .push_back(ticket.to_string());
                if tickets.by_subject.len() > 2 * self.max + 16 {
                    tickets.prune();
                }
            }
            Ok(())
        })
    }

    fn take<'a>(&'a self, ticket: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let mut tickets = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
            Ok(tickets
                .entries
                .remove(ticket)
                .filter(|(expires, ..)| *expires > Instant::now())
                .map(|(_, v, _)| v))
        })
    }

    fn hold<'a>(&'a self, subject: &'a str, ttl: Duration) -> BoxFuture<'a, Result<u64>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            // At most `max` subjects, like the tickets: those whose count
            // expired or whose tickets were all used make room first, then
            // the count that expires first among those holding the fewest
            // (a new subject is never locked out by many others).
            if held.len() >= self.max && !held.contains_key(subject) {
                held.retain(|_, (expires, count)| *expires > now && *count > 0);
                if held.len() >= self.max {
                    let first = held
                        .iter()
                        .min_by_key(|(_, (expires, count))| (*count, *expires))
                        .map(|(s, _)| s.clone());
                    if let Some(first) = first {
                        held.remove(&first);
                    }
                }
            }
            let entry = held.entry(subject.to_string()).or_insert((now, 0));
            if entry.0 <= now {
                entry.1 = 0;
            }
            entry.0 = now + ttl;
            entry.1 += 1;
            Ok(entry.1)
        })
    }

    fn release<'a>(&'a self, subject: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = held.get_mut(subject) {
                entry.1 = entry.1.saturating_sub(1);
            }
            Ok(())
        })
    }
}

/// A ticket handed to a browser: offer [`protocol`](Self::protocol) as a
/// WebSocket subprotocol within [`expires_in_secs`](Self::expires_in_secs).
///
/// ```js
/// const { protocol } = await (await fetch("/api/ws-ticket", { method: "POST",
///     headers: { Authorization: `Bearer ${token}` } })).json();
/// const socket = new WebSocket("wss://api.example.com/live/prices", [protocol]);
/// ```
#[derive(Clone, Debug, Serialize)]
pub struct WsTicket {
    /// `phurax.ticket.<ticket>`: the subprotocol to offer on the handshake.
    pub protocol: String,
    /// Seconds until an unused ticket expires.
    pub expires_in_secs: u64,
}

/// The principal as a ticket carries it (claims included).
#[derive(Serialize, Deserialize)]
struct Carried {
    subject: String,
    name: Option<String>,
    roles: BTreeSet<String>,
    tenant: Option<String>,
    permissions: BTreeSet<String>,
    claims: serde_json::Value,
}

impl From<&Principal> for Carried {
    fn from(p: &Principal) -> Self {
        Self {
            subject: p.subject.clone(),
            name: p.name.clone(),
            roles: p.roles.clone(),
            tenant: p.tenant.clone(),
            permissions: p.permissions.clone(),
            claims: p.claims.clone(),
        }
    }
}

impl From<Carried> for Principal {
    fn from(c: Carried) -> Self {
        let mut p = Principal::new(c.subject, c.roles);
        p.name = c.name;
        p.tenant = c.tenant;
        p.permissions = c.permissions;
        p.claims = c.claims;
        p
    }
}

/// Short-lived, single-use tickets that authenticate browser WebSocket
/// handshakes. Inject it into the endpoint that hands out tickets:
///
/// ```ignore
/// #[controller("/api")]
/// impl Tickets {
///     #[post("/ws-ticket")]
///     #[authenticated]
///     async fn ticket(&self, principal: Principal) -> Result<WsTicket> {
///         self.tickets.issue(&principal).await
///     }
/// }
/// ```
///
/// A handshake that offers `phurax.ticket.<ticket>` as a subprotocol to an
/// endpoint that takes a [`WsUpgrade`] runs as the principal the ticket was
/// issued to: the endpoint's access rule and the origin check apply as usual.
/// On any other endpoint (and in gRPC, GraphQL, MCP, A2A or AG-UI) the
/// ticket authenticates nothing: the request is anonymous. The ticket is removed from the handshake
/// before the endpoint sees it and is never selected as the subprotocol. An
/// unknown, expired or already used ticket is answered with `401`, and so is
/// one whose credential has ended since it was issued (logged out, API key
/// revoked: the application's [`CredentialChecks`](phurax_core::CredentialChecks)).
pub struct WsTickets {
    store: Arc<dyn TicketStore>,
    ttl: Duration,
    max_per_subject: u64,
    checks: Option<Arc<phurax_core::CredentialChecks>>,
    permissions: Option<Arc<phurax_core::PermissionMap>>,
}

impl WsTickets {
    /// Tickets in `store` that stay valid for `ttl`, at most 20 unused ones
    /// per principal.
    pub fn new(store: Arc<dyn TicketStore>, ttl: Duration) -> Self {
        Self {
            store,
            ttl,
            max_per_subject: 20,
            checks: None,
            permissions: None,
        }
    }

    /// The application's `[auth.permissions]` mapping: a ticket carries the
    /// principal's permissions without those the mapping added, and the
    /// mapping in force on redemption adds them again, so a reduced mapping
    /// also reduces tickets issued before it (with a store that outlives a
    /// restart). `phurax` wires it in.
    pub fn permission_map(mut self, map: Arc<phurax_core::PermissionMap>) -> Self {
        self.permissions = Some(map);
        self
    }

    /// Asks `checks` on redemption whether the credential the ticket was
    /// issued for still holds: a ticket issued before a logout or a revoked
    /// API key opens nothing (`401`). `phurax` wires the application's
    /// checks in; an error of a check refuses the ticket (fail closed).
    pub fn credential_checks(mut self, checks: Arc<phurax_core::CredentialChecks>) -> Self {
        self.checks = Some(checks);
        self
    }

    /// At most `max` unused tickets per principal (`http.websockets.
    /// max_tickets_per_subject`): beyond, [`issue`](Self::issue) answers
    /// `429`. One account cannot fill the store and lock others out.
    pub fn max_per_subject(mut self, max: u64) -> Self {
        self.max_per_subject = max.max(1);
        self
    }

    /// Issues a ticket for `principal` (`429` when it holds too many unused
    /// ones). A ticket for a certificate-bound token (`cnf.x5t#S256`) works
    /// only on a connection with that client certificate; a token bound to a
    /// DPoP key (`cnf.jkt`) gets none (`403`), as a browser cannot prove the
    /// key on the handshake.
    pub async fn issue(&self, principal: &Principal) -> Result<WsTicket> {
        if certificate_binding(&principal.claims).is_err() {
            tracing::warn!(target: "phurax::audit", action = "websocket.refused", subject = %phurax_core::log::text(&principal.subject), "WebSocket ticket refused: the token is bound to a key (cnf)");
            return Err(Error::forbidden(
                "a token bound to a key (DPoP, cnf.jkt) gets no WebSocket ticket: the ticket \
                 could not keep the binding. Open the WebSocket with the token and a DPoP proof \
                 instead",
            ));
        }
        let held = self.store.hold(&principal.subject, self.ttl).await?;
        if held > self.max_per_subject {
            self.store.release(&principal.subject).await?;
            tracing::warn!(target: "phurax::audit", action = "websocket.refused", subject = %phurax_core::log::text(&principal.subject), limit = self.max_per_subject, "WebSocket ticket refused: too many unused tickets");
            return Err(Error::too_many_requests(
                "too many unused WebSocket tickets: use or let them expire first",
            ));
        }
        match self.issue_unchecked(principal).await {
            Ok(t) => Ok(t),
            Err(e) => {
                self.store.release(&principal.subject).await?;
                Err(e)
            }
        }
    }

    async fn issue_unchecked(&self, principal: &Principal) -> Result<WsTicket> {
        let ticket = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut carried = Carried::from(principal);
        if let Some(map) = &self.permissions {
            // Without the mapped permissions: redemption maps again. One the
            // principal also has of its own is dropped too and comes back
            // only while the mapping still grants it (fewer, never more).
            let mut mapped = Principal::new(principal.subject.clone(), principal.roles.clone());
            map.apply(&mut mapped);
            carried
                .permissions
                .retain(|perm| !mapped.permissions.contains(perm));
        }
        let value = serde_json::to_vec(&carried).map_err(Error::internal)?;
        self.store
            .put_for(&principal.subject, &ticket, value, self.ttl)
            .await?;
        Ok(WsTicket {
            protocol: format!("{TICKET_PROTOCOL_PREFIX}{ticket}"),
            expires_in_secs: self.ttl.as_secs(),
        })
    }

    /// Redeems a ticket (without the prefix): the principal it was issued
    /// to, `None` if it is unknown, expired or used. A ticket issued for a
    /// certificate-bound token (`cnf.x5t#S256`) is only redeemed by the
    /// middleware on a connection that presents that certificate; here it is
    /// used up and `None`.
    pub async fn redeem(&self, ticket: &str) -> Result<Option<Principal>> {
        self.redeem_on(ticket, None).await
    }

    /// [`redeem`](Self::redeem) on a connection that presented the client
    /// certificate `presented`.
    async fn redeem_on(
        &self,
        ticket: &str,
        presented: Option<&phurax_core::ClientCertThumbprint>,
    ) -> Result<Option<Principal>> {
        if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let Some(value) = self.store.take(ticket).await? else {
            return Ok(None);
        };
        let carried: Carried = serde_json::from_slice(&value).map_err(Error::internal)?;
        // The count is a limit, not a ledger: a lost release only delays
        // the next ticket until the count expires.
        if let Err(e) = self.store.release(&carried.subject).await {
            tracing::warn!(error = %phurax_core::log::text(&e), "WebSocket ticket count not released");
        }
        let bound = match certificate_binding(&carried.claims) {
            Ok(None) => true,
            Ok(Some(x5t)) => presented.is_some_and(|p| same_secret(x5t, &p.0)),
            Err(()) => false,
        };
        if !bound {
            tracing::warn!(target: "phurax::audit", action = "websocket.refused", subject = %phurax_core::log::text(&carried.subject), with_certificate = presented.is_some(), "WebSocket ticket refused: the token's client certificate (cnf.x5t#S256) is not the connection's");
            return Ok(None);
        }
        let mut principal: Principal = carried.into();
        // The mapping in force now, as on every other request (the ticket's
        // principal is set after the mapping layer has run).
        if let Some(map) = &self.permissions {
            map.apply(&mut principal);
        }
        if let Some(checks) = &self.checks {
            let ended = match checks.still_valid(&principal).await {
                Ok(valid) => valid == Some(false),
                Err(e) => {
                    tracing::warn!(error = %phurax_core::log::text(&e), "WebSocket ticket: the credential could not be checked");
                    true
                }
            };
            if ended {
                tracing::warn!(target: "phurax::audit", action = "websocket.refused", subject = %phurax_core::log::text(&principal.subject), "WebSocket ticket refused: its credential ended since it was issued (logout, revoked key)");
                return Ok(None);
            }
        }
        Ok(Some(principal))
    }
}

/// The client certificate a token is bound to (`cnf.x5t#S256`, RFC 8705),
/// which a ticket keeps and checks on the handshake. `Err` for a binding a
/// ticket cannot keep: a DPoP key (`cnf.jkt`; a browser cannot send a proof
/// on a WebSocket handshake) or any other confirmation method.
fn certificate_binding(claims: &serde_json::Value) -> std::result::Result<Option<&str>, ()> {
    let Some(cnf) = claims.get("cnf") else {
        return Ok(None);
    };
    let methods = cnf.as_object().ok_or(())?;
    match methods.get("x5t#S256") {
        _ if methods.is_empty() => Ok(None),
        Some(serde_json::Value::String(x5t)) if methods.len() == 1 => Ok(Some(x5t)),
        _ => Err(()),
    }
}

/// Compares two strings in time independent of where they differ.
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

impl Component for WsTickets {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let t = c.try_get::<WsTickets>().ok_or_else(|| {
                Error::Injection(
                    "`WsTickets` is provided by the `websockets` feature of `phurax`".into(),
                )
            })?;
            Ok(Self {
                store: t.store.clone(),
                ttl: t.ttl,
                max_per_subject: t.max_per_subject,
                checks: t.checks.clone(),
                permissions: t.permissions.clone(),
            })
        })
    }
}

/// Splits `Sec-WebSocket-Protocol` into the ticket (if any) and the other
/// offered subprotocols.
fn split_protocols(req: &Request) -> (Option<String>, Vec<String>) {
    let mut ticket = None;
    let mut rest = Vec::new();
    for value in req.headers().get_all(header::SEC_WEBSOCKET_PROTOCOL) {
        let Ok(value) = value.to_str() else { continue };
        for p in value.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            match p.strip_prefix(TICKET_PROTOCOL_PREFIX) {
                Some(t) if ticket.is_none() => ticket = Some(t.to_string()),
                Some(_) => {}
                None => rest.push(p.to_string()),
            }
        }
    }
    (ticket, rest)
}

/// Whether `req` is a WebSocket opening handshake, the only request a ticket
/// may authenticate: an HTTP/1.1 `GET` with `Connection: upgrade`,
/// `Upgrade: websocket`, `Sec-WebSocket-Key` and version 13 (RFC 6455), or
/// an HTTP/2 extended `CONNECT` with version 13 (RFC 8441). Other methods
/// (`POST`, `PUT`, `DELETE`, …) never are, whatever headers they carry, so a
/// ticket cannot run a state-changing endpoint as its owner.
fn is_handshake(req: &Request) -> bool {
    use phurax_http::http::{Method, Version};
    let h = req.headers();
    let has_token = |name: header::HeaderName, token: &str| {
        h.get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case(token))
    };
    let version_13 = h
        .get(header::SEC_WEBSOCKET_VERSION)
        .is_some_and(|v| v.as_bytes() == b"13");
    match *req.method() {
        Method::GET => {
            req.version() <= Version::HTTP_11
                && version_13
                && has_token(header::CONNECTION, "upgrade")
                && has_token(header::UPGRADE, "websocket")
                && h.contains_key(header::SEC_WEBSOCKET_KEY)
        }
        // HTTP/2 has no Upgrade header: `:protocol = websocket` on CONNECT.
        Method::CONNECT => req.version() >= Version::HTTP_2 && version_13,
        _ => false,
    }
}

/// The principal a redeemed ticket was issued to, set aside until the
/// request reaches a WebSocket endpoint. It is not a [`Principal`] in the
/// request: every other endpoint, router and layer (gRPC, GraphQL, MCP, A2A,
/// AG-UI, `/q`, plain controller endpoints) sees an anonymous request.
#[derive(Clone)]
struct TicketPrincipal(Principal);

/// Route layer of endpoints that take a [`WsUpgrade`] (generated by
/// `#[controller]`, outside the access guard): the only place a ticket's
/// principal becomes the request's [`Principal`]. A handshake with a ticket
/// sent to any other endpoint stays anonymous, so a ticket cannot run a
/// plain `GET` endpoint as its owner. `true` when it set the principal.
pub(crate) fn admit_ticket(mut req: Request) -> (Request, bool) {
    if let Some(TicketPrincipal(principal)) = req.extensions_mut().remove::<TicketPrincipal>()
        && req.extensions().get::<Principal>().is_none()
    {
        req.extensions_mut().insert(principal);
        return (req, true);
    }
    (req, false)
}

/// Middleware: redeems a ticket offered on a WebSocket handshake. Only
/// handshakes are considered; a request that already carries a principal
/// (bearer token) keeps it and its ticket is not used. The ticket's principal
/// only authenticates the request on an endpoint that takes a [`WsUpgrade`]
/// (see `admit_ticket`); everywhere else the request stays anonymous.
pub async fn redeem_tickets(tickets: Arc<WsTickets>, mut req: Request, next: Next) -> Response {
    if !is_handshake(&req) {
        return next.run(req).await;
    }
    let (ticket, rest) = split_protocols(&req);
    let Some(ticket) = ticket else {
        return next.run(req).await;
    };
    let headers = req.headers_mut();
    headers.remove(header::SEC_WEBSOCKET_PROTOCOL);
    if !rest.is_empty()
        && let Ok(v) = HeaderValue::from_str(&rest.join(", "))
    {
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, v);
    }
    if req.extensions().get::<Principal>().is_some() {
        return next.run(req).await;
    }
    let presented = req
        .extensions()
        .get::<phurax_core::ClientCertThumbprint>()
        .cloned();
    match tickets.redeem_on(&ticket, presented.as_ref()).await {
        Ok(Some(principal)) => {
            req.extensions_mut().insert(TicketPrincipal(principal));
            next.run(req).await
        }
        Ok(None) => {
            tracing::warn!(target: "phurax::audit", action = "websocket.refused", "WebSocket ticket refused: unknown, expired or used");
            Problem::new(
                phurax_http::http::StatusCode::UNAUTHORIZED,
                Some("invalid or expired WebSocket ticket".into()),
            )
            .into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_http::http::Request;

    fn handshake(
        method: &str,
        version: phurax_http::http::Version,
        headers: &[(&str, &str)],
    ) -> bool {
        let mut b = Request::builder().method(method).version(version).uri("/x");
        for (n, v) in headers {
            b = b.header(*n, *v);
        }
        is_handshake(&b.body(phurax_http::body::Body::empty()).unwrap())
    }

    /// The per-subject counts of the memory store stay within its size: a
    /// flood of distinct subjects within the ticket lifetime does not grow
    /// them, nor lock out a new subject. When full, the count that expires
    /// first among the subjects holding the fewest makes room.
    #[tokio::test]
    async fn the_memory_store_counts_at_most_max_subjects() {
        let store = MemoryTicketStore::new(3);
        let ttl = |i: u64| Duration::from_secs(300 + i);
        for i in 0..3 {
            assert_eq!(store.hold(&format!("user-{i}"), ttl(i)).await.unwrap(), 1);
        }
        // Known subjects still count on (and keep their count).
        assert_eq!(store.hold("user-0", ttl(0)).await.unwrap(), 2);
        for i in 3..100 {
            assert_eq!(
                store.hold(&format!("user-{i}"), ttl(i)).await.unwrap(),
                1,
                "{i}"
            );
            assert!(store.held.lock().unwrap().len() <= 3);
        }
        assert_eq!(store.held.lock().unwrap()["user-0"].1, 2);
        // A subject whose tickets were all used makes room first.
        store.release("user-0").await.unwrap();
        store.release("user-0").await.unwrap();
        assert_eq!(store.hold("user-new", ttl(0)).await.unwrap(), 1);
        let held = store.held.lock().unwrap();
        assert!(held.len() <= 3);
        assert!(held.contains_key("user-99") && held.contains_key("user-98"));
    }

    /// Distinct subjects that each hold one ticket fill the store, yet a new
    /// subject still gets one: the ticket that expires first makes room. A
    /// subject that already holds one gets no second ticket that way.
    #[tokio::test]
    async fn a_full_memory_store_admits_a_new_subject() {
        let store = MemoryTicketStore::new(3);
        let ttl = |i: u64| Duration::from_secs(300 + i);
        for i in 0..3 {
            let subject = format!("sybil-{i}");
            assert_eq!(store.hold(&subject, ttl(i)).await.unwrap(), 1);
            store
                .put_for(&subject, &format!("t{i}"), vec![], ttl(i))
                .await
                .unwrap();
        }
        // Fair share: a subject holding one gets no second while others
        // hold one each.
        assert!(
            store
                .put_for("sybil-1", "t1b", vec![], ttl(9))
                .await
                .is_err()
        );
        assert_eq!(store.hold("alice", ttl(9)).await.unwrap(), 1);
        store.put_for("alice", "ta", vec![], ttl(9)).await.unwrap();
        assert_eq!(store.take("ta").await.unwrap(), Some(vec![]));
        // The one that expired first made room; its count gave it back.
        assert_eq!(store.take("t0").await.unwrap(), None);
        assert_eq!(store.take("t2").await.unwrap(), Some(vec![]));
        assert!(store.tickets.lock().unwrap().entries.len() <= 3);
        assert_eq!(
            store.held.lock().unwrap().get("sybil-0").map_or(0, |e| e.1),
            0
        );
    }

    #[test]
    fn tickets_are_redeemed_on_websocket_handshakes_only() {
        use phurax_http::http::Version;
        let ws = [
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ];
        assert!(handshake("GET", Version::HTTP_11, &ws));
        assert!(handshake(
            "CONNECT",
            Version::HTTP_2,
            &[("sec-websocket-version", "13")]
        ));
        // State-changing methods with the same headers: never.
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert!(!handshake(m, Version::HTTP_11, &ws), "{m}");
        }
        // Only an Upgrade header, as in the reported attack.
        assert!(!handshake(
            "GET",
            Version::HTTP_11,
            &[("upgrade", "websocket")]
        ));
        assert!(!handshake(
            "POST",
            Version::HTTP_11,
            &[("upgrade", "websocket")]
        ));
        // CONNECT over HTTP/1.1 is a proxy tunnel, not a WebSocket.
        assert!(!handshake(
            "CONNECT",
            Version::HTTP_11,
            &[("sec-websocket-version", "13")]
        ));
    }

    #[test]
    fn a_ticket_principal_is_only_admitted_on_websocket_routes() {
        let mut req = Request::builder()
            .uri("/x")
            .body(phurax_http::body::Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(TicketPrincipal(Principal::new("alice", ["trader"])));
        // Before a WebSocket route admits it, the request has no principal.
        assert!(req.extensions().get::<Principal>().is_none());
        let (req, admitted) = admit_ticket(req);
        assert!(admitted);
        assert_eq!(
            req.extensions().get::<Principal>().unwrap().subject,
            "alice"
        );
        assert!(req.extensions().get::<TicketPrincipal>().is_none());
        // A principal that is already there (bearer token) is kept.
        let mut req = Request::builder()
            .uri("/x")
            .body(phurax_http::body::Body::empty())
            .unwrap();
        req.extensions_mut().insert(Principal::new("bob", ["user"]));
        req.extensions_mut()
            .insert(TicketPrincipal(Principal::new("alice", ["trader"])));
        let (req, admitted) = admit_ticket(req);
        assert!(!admitted);
        assert_eq!(req.extensions().get::<Principal>().unwrap().subject, "bob");
    }

    fn parts(origin: Option<&str>, host: &str) -> Parts {
        let mut b = Request::builder().uri("/ws").header(header::HOST, host);
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        b.body(()).unwrap().into_parts().0
    }

    #[test]
    fn origins() {
        let p = WsPolicy::from_config(
            &WsConfig {
                allowed_origins: vec!["https://app.example.com".into()],
                ..Default::default()
            },
            64,
        );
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

    #[test]
    fn an_http_origin_is_refused_over_tls() {
        let p = WsPolicy::default();
        let mut tls = parts(Some("http://api.example.com"), "api.example.com");
        tls.extensions.insert(crate::server::SecureTransport);
        assert!(p.refuse_origin(&tls).is_some());
        let mut ok = parts(Some("https://api.example.com"), "api.example.com");
        ok.extensions.insert(crate::server::SecureTransport);
        assert_eq!(p.refuse_origin(&ok), None);
        // Plain HTTP (e.g. behind a TLS proxy): the scheme is unknown here.
        assert_eq!(
            p.refuse_origin(&parts(Some("http://api.example.com"), "api.example.com")),
            None
        );
    }

    #[test]
    fn one_client_cannot_take_every_socket() {
        let p = WsPolicy::from_config(
            &WsConfig {
                max_connections_per_client: 2,
                ..Default::default()
            },
            64,
        );
        let from = |ip: &str| {
            let mut parts = parts(None, "api.example.com");
            parts
                .extensions
                .insert(crate::hardening::ClientIp(ip.parse().unwrap()));
            parts
        };
        let a = p.client_slot(&from("2001:db8:1:2::1")).unwrap();
        // Another address of the same /64 is the same client.
        let b = p.client_slot(&from("2001:db8:1:2::ffff")).unwrap();
        assert!(p.client_slot(&from("2001:db8:1:2::7")).is_err());
        // Others are not affected.
        assert!(p.client_slot(&from("198.51.100.1")).unwrap().is_some());
        // A closed socket gives its place back.
        drop(a);
        assert!(p.client_slot(&from("2001:db8:1:2::7")).is_ok());
        drop(b);
        // Without a known address only the global limit counts.
        assert!(p.client_slot(&parts(None, "x")).unwrap().is_none());
    }

    /// Sockets whose forwarding headers disagreed are attributed to the
    /// proxy but counted apart from the proxy's own (F-005).
    #[test]
    fn conflicting_forwarding_headers_do_not_take_the_proxys_slots() {
        let p = WsPolicy::from_config(
            &WsConfig {
                max_connections_per_client: 1,
                ..Default::default()
            },
            64,
        );
        let from = |conflict: bool| {
            let mut parts = parts(None, "api.example.com");
            parts
                .extensions
                .insert(crate::hardening::ClientIp("10.0.0.1".parse().unwrap()));
            if conflict {
                parts
                    .extensions
                    .insert(crate::hardening::ForwardedConflict {
                        x_forwarded_for: "198.51.100.66".parse().unwrap(),
                        forwarded: "192.0.2.1".parse().unwrap(),
                    });
            }
            parts
        };
        let _conflicting = p.client_slot(&from(true)).unwrap();
        assert!(p.client_slot(&from(true)).is_err());
        assert!(p.client_slot(&from(false)).unwrap().is_some());
    }

    /// The socket's handler runs on a task of its own: it still sees the
    /// request's audit scope, so its audit events name the client (F-007).
    #[tokio::test]
    async fn socket_handlers_run_in_the_request_scope() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let seen_tx = Arc::new(Mutex::new(Some(seen_tx)));
        let router = phurax_http::Router::new().route(
            "/ws",
            phurax_http::routing::get(move |ws: WsUpgrade| {
                let seen_tx = seen_tx.clone();
                async move {
                    ws.on_upgrade(move |_socket| async move {
                        if let Some(tx) = seen_tx.lock().unwrap().take() {
                            let _ = tx.send(phurax_core::audit::client_ip());
                        }
                    })
                }
            }),
        );
        let config = phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap();
        let router = crate::hardening::harden(router, &config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server =
            tokio::spawn(async move { phurax_http::serve(listener, router).connect_info().await });
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 12];
        tcp.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"HTTP/1.1 101");
        let seen = tokio::time::timeout(Duration::from_secs(10), seen_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(seen, Some("127.0.0.1".parse().unwrap()));
        server.abort();
    }

    #[test]
    fn unenforced_closes_are_told_apart() {
        use phurax_http::http::Version;
        assert_eq!(
            unenforced_close(Version::HTTP_11, false),
            Unenforced::OtherServer,
            "plain phurax_http::serve"
        );
        assert_eq!(
            unenforced_close(Version::HTTP_2, false),
            Unenforced::OtherServer
        );
        assert_eq!(unenforced_close(Version::HTTP_2, true), Unenforced::Http2);
        // Logged once per reason; repeated handshakes do not log again.
        for _ in 0..3 {
            warn_unenforced(Unenforced::OtherServer);
            warn_unenforced(Unenforced::Http2);
        }
    }
    #[tokio::test(start_paused = true)]
    async fn idle_and_expired_sockets_are_closed() {
        let forever = std::future::pending::<()>();
        // Idle: nothing moved for the limit.
        let activity = crate::server::ConnectionActivity::for_tests();
        tokio::time::timeout(
            Duration::from_secs(301),
            supervise(
                forever,
                Some(Duration::from_secs(300)),
                Some(activity.clone()),
                None,
            ),
        )
        .await
        .expect("an idle socket is closed");
        assert!(activity.is_closed(), "the connection itself is closed");
        // The credential expires in 5 s.
        let activity = crate::server::ConnectionActivity::for_tests();
        let at = std::time::SystemTime::now() + Duration::from_secs(5);
        tokio::time::timeout(
            Duration::from_secs(6),
            supervise(
                std::future::pending::<()>(),
                None,
                Some(activity.clone()),
                Some(at),
            ),
        )
        .await
        .expect("a socket is closed when its credential expires");
        assert!(
            activity.is_closed(),
            "tasks holding the socket's halves lose it too"
        );
        // A handler that returns leaves the connection to whoever holds it.
        let activity = crate::server::ConnectionActivity::for_tests();
        supervise(async {}, None, Some(activity.clone()), Some(at)).await;
        assert!(!activity.is_closed());
        // Neither: it runs as long as the handler.
        assert!(
            tokio::time::timeout(
                Duration::from_secs(3600),
                supervise(std::future::pending::<()>(), None, None, None)
            )
            .await
            .is_err()
        );
    }

    fn tickets() -> WsTickets {
        WsTickets::new(
            Arc::new(MemoryTicketStore::new(100)),
            Duration::from_secs(30),
        )
    }

    /// Accounts that together fill the memory store at their per-subject
    /// share cannot lock others out: a new user's ticket ends the oldest
    /// unused ticket of the account holding the most.
    #[tokio::test]
    async fn many_accounts_at_their_share_cannot_lock_out_others() {
        let tickets = WsTickets::new(Arc::new(MemoryTicketStore::new(6)), Duration::from_secs(30))
            .max_per_subject(3);
        let user = |s: &str| Principal::new(s, BTreeSet::<String>::new());
        let mut flood = Vec::new();
        for who in ["TEST-mallory", "TEST-trudy"] {
            for _ in 0..3 {
                flood.push(tickets.issue(&user(who)).await.unwrap());
            }
        }
        let alice = tickets.issue(&user("alice")).await.unwrap();
        let bob = tickets.issue(&user("bob")).await.unwrap();
        // The floods lost their own oldest tickets, and cannot take the
        // places back.
        assert!(tickets.issue(&user("TEST-mallory")).await.is_err());
        assert!(
            tickets
                .redeem(ticket_of(&flood[0]))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            tickets
                .redeem(ticket_of(&flood[3]))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            tickets
                .redeem(ticket_of(&alice))
                .await
                .unwrap()
                .unwrap()
                .subject,
            "alice"
        );
        assert_eq!(
            tickets
                .redeem(ticket_of(&bob))
                .await
                .unwrap()
                .unwrap()
                .subject,
            "bob"
        );
        // An ended ticket gave its place back to its account.
        assert!(
            tickets
                .redeem(ticket_of(&flood[1]))
                .await
                .unwrap()
                .is_some()
        );
        assert!(tickets.issue(&user("TEST-mallory")).await.is_ok());
        // Accounts holding one ticket each cannot lock out a new one: the
        // ticket that expires first ends for its first. An account that
        // holds one gets no second that way.
        let full = WsTickets::new(Arc::new(MemoryTicketStore::new(2)), Duration::from_secs(30));
        let a = full.issue(&user("a")).await.unwrap();
        let b = full.issue(&user("b")).await.unwrap();
        assert!(full.issue(&user("b")).await.is_err());
        let c = full.issue(&user("c")).await.unwrap();
        assert!(full.redeem(ticket_of(&a)).await.unwrap().is_none());
        assert!(full.redeem(ticket_of(&b)).await.unwrap().is_some());
        assert!(full.redeem(ticket_of(&c)).await.unwrap().is_some());
    }

    fn bound(cnf: serde_json::Value) -> Principal {
        let mut p = Principal::new("alice", BTreeSet::<String>::new());
        p.claims = serde_json::json!({ "sub": "alice", "cnf": cnf });
        p
    }

    fn ticket_of(t: &WsTicket) -> &str {
        t.protocol.strip_prefix(TICKET_PROTOCOL_PREFIX).unwrap()
    }

    /// A ticket of a certificate-bound token keeps the binding: it is
    /// redeemed only on a connection that presents the same certificate.
    #[tokio::test]
    async fn a_ticket_keeps_the_certificate_binding_of_its_token() {
        let tickets = tickets();
        let cert = phurax_core::ClientCertThumbprint("thumbprint-a".into());
        let other = phurax_core::ClientCertThumbprint("thumbprint-b".into());
        let p = bound(serde_json::json!({ "x5t#S256": "thumbprint-a" }));
        for presented in [None, Some(&other)] {
            let t = tickets.issue(&p).await.unwrap();
            let redeemed = tickets.redeem_on(ticket_of(&t), presented).await.unwrap();
            assert!(redeemed.is_none(), "redeemed with {presented:?}");
        }
        // Without a connection to compare, the public redeem refuses it.
        let t = tickets.issue(&p).await.unwrap();
        assert!(tickets.redeem(ticket_of(&t)).await.unwrap().is_none());
        // The same certificate: redeemed as the token's principal.
        let t = tickets.issue(&p).await.unwrap();
        let redeemed = tickets.redeem_on(ticket_of(&t), Some(&cert)).await.unwrap();
        assert_eq!(redeemed.unwrap().subject, "alice");
    }

    /// The middleware compares the ticket's certificate with the one the
    /// connection presented.
    #[tokio::test]
    async fn the_middleware_checks_the_connection_certificate() {
        let tickets = Arc::new(tickets());
        let p = bound(serde_json::json!({ "x5t#S256": "thumbprint-a" }));
        let open = |cert: Option<&'static str>| {
            let tickets = tickets.clone();
            let p = p.clone();
            async move {
                let t = tickets.issue(&p).await.unwrap();
                let app = phurax_http::Router::new()
                    .route(
                        "/x",
                        phurax_http::routing::get(
                            |req: phurax_http::extract::Request| async move {
                                let who = req.extensions().get::<TicketPrincipal>();
                                who.map_or("anonymous".to_string(), |p| p.0.subject.clone())
                            },
                        ),
                    )
                    .layer(phurax_http::middleware::from_fn(
                        move |req: phurax_http::extract::Request, next: Next| {
                            redeem_tickets(tickets.clone(), req, next)
                        },
                    ));
                let mut req = Request::builder()
                    .uri("/x")
                    .header("connection", "upgrade")
                    .header("upgrade", "websocket")
                    .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                    .header("sec-websocket-version", "13")
                    .header("sec-websocket-protocol", &t.protocol)
                    .body(phurax_http::body::Body::empty())
                    .unwrap();
                if let Some(c) = cert {
                    req.extensions_mut()
                        .insert(phurax_core::ClientCertThumbprint(c.into()));
                }
                app.oneshot(req).await.unwrap().status()
            }
        };
        assert_eq!(open(Some("thumbprint-a")).await, 200);
        assert_eq!(open(Some("thumbprint-b")).await, 401);
        assert_eq!(open(None).await, 401);
    }

    /// A DPoP-bound token (or a binding not understood) gets no ticket: the
    /// browser could not prove the key on the handshake, so the ticket would
    /// be an unbound bearer credential.
    #[tokio::test]
    async fn a_dpop_bound_token_gets_no_ticket() {
        let tickets = tickets();
        for cnf in [
            serde_json::json!({ "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" }),
            serde_json::json!({ "x5t#S256": "a", "jkt": "b" }),
            serde_json::json!({ "jwk": { "kty": "EC" } }),
            serde_json::json!({ "x5t#S256": 1 }),
            serde_json::json!("x"),
        ] {
            let err = tickets.issue(&bound(cnf.clone())).await.err();
            assert_eq!(
                err.map(|e| e.status()),
                Some(phurax_http::http::StatusCode::FORBIDDEN),
                "{cnf}"
            );
        }
        // Unbound tokens and other logins still get tickets.
        let p = Principal::new("bob", BTreeSet::<String>::new());
        let t = tickets.issue(&p).await.unwrap();
        assert_eq!(
            tickets
                .redeem(ticket_of(&t))
                .await
                .unwrap()
                .unwrap()
                .subject,
            "bob"
        );
    }

    /// A ticket issued before its credential ended (logout, revoked API
    /// key) is refused on redemption; a check that fails refuses it too.
    /// A ticket carries the principal without the permissions
    /// `[auth.permissions]` added: the mapping in force on redemption adds
    /// them, so one reduced after the ticket was issued (a restart with a
    /// store that keeps tickets) no longer grants them.
    #[tokio::test]
    async fn a_ticket_takes_the_permission_mapping_of_its_redemption() {
        let map = |v: serde_json::Value| -> Arc<phurax_core::PermissionMap> {
            Arc::new(serde_json::from_value(v).unwrap())
        };
        let store: Arc<dyn TicketStore> = Arc::new(MemoryTicketStore::new(100));
        let ttl = Duration::from_secs(30);
        let before = map(serde_json::json!({ "user": ["reports:approve", "reports:read"] }));
        let issuing = WsTickets::new(store.clone(), ttl).permission_map(before.clone());
        // The principal as a request sees it: its own permission, plus the
        // mapped ones.
        let mut p = Principal::new("alice", ["user".to_string()]);
        p.permissions.insert("own:write".into());
        before.apply(&mut p);
        let perms = |p: &Principal| p.permissions.iter().cloned().collect::<Vec<_>>();

        // Redeemed after the mapping lost `reports:approve`.
        let after = WsTickets::new(store.clone(), ttl)
            .permission_map(map(serde_json::json!({ "user": ["reports:read"] })));
        let t = issuing.issue(&p).await.unwrap();
        let redeemed = after.redeem(ticket_of(&t)).await.unwrap().unwrap();
        assert_eq!(perms(&redeemed), ["own:write", "reports:read"]);
        // ... and with no mapping at all: only its own permission.
        let t = issuing.issue(&p).await.unwrap();
        let redeemed = WsTickets::new(store.clone(), ttl)
            .redeem(ticket_of(&t))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(perms(&redeemed), ["own:write"]);
        // The same mapping: the same permissions as on the issuing request.
        let t = issuing.issue(&p).await.unwrap();
        let redeemed = issuing.redeem(ticket_of(&t)).await.unwrap().unwrap();
        assert_eq!(
            perms(&redeemed),
            ["own:write", "reports:approve", "reports:read"]
        );
    }

    #[tokio::test]
    async fn a_ticket_of_an_ended_credential_is_refused() {
        struct Ended(Option<bool>);
        impl phurax_core::CredentialCheck for Ended {
            fn still_valid<'a>(&'a self, p: &'a Principal) -> BoxFuture<'a, Result<Option<bool>>> {
                let answer = self.0;
                Box::pin(async move {
                    match p.subject.as_str() {
                        "broken" => Err(Error::unavailable("store down")),
                        "alice" => Ok(answer),
                        _ => Ok(None),
                    }
                })
            }
        }
        for (answer, opens) in [(Some(false), false), (Some(true), true), (None, true)] {
            let checks = Arc::new(phurax_core::CredentialChecks::default());
            checks.add(Arc::new(Ended(answer)));
            let tickets = tickets().credential_checks(checks);
            let t = tickets
                .issue(&Principal::new("alice", BTreeSet::<String>::new()))
                .await
                .unwrap();
            let redeemed = tickets.redeem(ticket_of(&t)).await.unwrap();
            assert_eq!(redeemed.is_some(), opens, "{answer:?}");
            let t = tickets
                .issue(&Principal::new("broken", BTreeSet::<String>::new()))
                .await
                .unwrap();
            assert!(tickets.redeem(ticket_of(&t)).await.unwrap().is_none());
        }
    }
}

# WebSockets and server-sent events

Both are ordinary endpoints, so the same access rules apply, and they are checked before the
handshake or the first event:

```rust
use phurax::sse::{Event, Sse};
use phurax::ws::{Message, Response, WsUpgrade}; // feature `websockets`

#[controller("/live")]
impl Live {
    #[get("/prices")]
    #[roles_allowed("trader")]
    async fn prices(&self, ws: WsUpgrade, principal: Principal) -> Response {
        ws.on_upgrade(move |mut socket| async move {
            let _ = socket.send(Message::text(format!("hello {}", principal.subject))).await;
        })
    }

    #[get("/ticks")]
    #[authenticated]
    async fn ticks(&self) -> Sse<impl Stream<Item = Result<Event, Infallible>> + use<>> { … }
}
```

- **Cross-site WebSocket hijacking** is refused. A handshake with an `Origin` header (that is, from a
  browser) must come from the same origin as the request's `Host` or from
  `[http.websockets] allowed_origins`; otherwise it gets `403`, even with valid credentials.
- `max_message_bytes` (default 64 KiB) closes connections that send larger messages, and
  `max_connections` (default 10 000) answers further handshakes with `503`. At most
  `max_connections_per_client` (default 50) sockets per client address (IPv6 per `/64`, the
  forwarded address behind `trusted_proxies`; `429` beyond).
- A socket without traffic for `idle_timeout_secs` (default 300, `0`: never) is closed, so send
  pings to keep a quiet one open. A socket closes at `principal.revalidate_at()`: when the
  credential it was opened with expires (a token's `exp`, also through a ticket), for browser
  sessions (passkey or identity-provider login) after at most 5 minutes, API keys and client
  certificates after at most 15 (a certificate at its `notAfter` if earlier), so a logout, a
  removed passkey, a revoked key or certificate reaches open sockets; the client reconnects.
  `principal.expires_at()` is the credential's own end.
- When the token expires or the socket goes idle, the connection itself is closed, so tasks you
  gave the socket (or its halves) see it end too. This needs phurax's listener (`App::serve`) and
  HTTP/1.1. Under another server (plain `phurax::http::serve`) or over HTTP/2, only the handler is stopped
  and the idle timeout does not apply; a warning is logged once.
- When the server terminates TLS itself, or a proxy in `http.rate_limit.trusted_proxies` reports
  https (its own last `X-Forwarded-Proto` value or `Forwarded: proto=`), a handshake from the
  `http://` origin of the same host is refused. Behind a proxy that is not listed, the scheme is
  unknown: list your origins in `allowed_origins`.
- `request_timeout_secs` covers the time until the response headers, so it does not cut off streams.
  A streamed MCP tool call is the exception: the call behind the stream is held to it, apart from
  time spent waiting for the client's answers.
  Server-sent event streams end when the caller's credential expires or must be checked again
  (`principal.revalidate_at()`: a token's `exp`, browser sessions after 5 minutes, API keys and
  client certificates after 15), on every route (controllers, MCP progress streams, AG-UI,
  `into_sse()`, your own routers); `EventSource` reconnects, other clients must reconnect
  themselves. A signed link's stream ends when the link expires. `phurax_web::sse::end_at_expiry` /
  `end_at` do the same for event streams served outside the application. The same bound applies to
  every other streamed response of an authenticated request (a body of unknown length, e.g. a long
  download): it is cut with a connection or stream reset at that time, and the client requests
  again. gRPC server-streaming and bidirectional calls end with `UNAUTHENTICATED`, and a streamed
  MCP tool call stops. Audit actions `stream.expired`, `grpc.expired`, `mcp.call_expired`.

**Browsers** cannot set an `Authorization` header on a WebSocket handshake, and a token in the URL
ends up in access logs, proxies and the browser history. Instead, the page fetches a ticket from an
authenticated endpoint and offers it as a subprotocol:

```rust
#[service]
struct Tickets {
    #[inject]
    tickets: WsTickets, // phurax::ws::WsTickets
}

#[controller("/api")]
impl Tickets {
    #[post("/ws-ticket")]
    #[authenticated]
    async fn ticket(&self, principal: Principal) -> Result<WsTicket> {
        self.tickets.issue(&principal).await
    }
}
```

```js
const { protocol } = await (await fetch("/api/ws-ticket", { method: "POST",
    headers: { Authorization: `Bearer ${token}` } })).json();
const socket = new WebSocket("wss://api.example.com/live/prices", [protocol]);
```

The handshake then runs as the principal the ticket was issued to, with the endpoint's access rule
and the origin check as usual. Only endpoints that take a `WsUpgrade` accept the ticket: on any
other endpoint (and on gRPC, GraphQL, MCP, A2A, AG-UI and `/q`) the request is anonymous, and the
ticket is used up. A ticket works once and expires after `ticket_ttl_secs` (default 30);
unknown, used or expired tickets get `401`, and so do tickets whose credential ended since they were
issued (logout, revoked API key). The ticket is removed from the handshake before the
endpoint sees it and is never echoed as the selected subprotocol. With several instances, set
`ticket_store = "redis"` (feature `redis`): a ticket issued by one instance works on any other, still
only once, and Redis holds only SHA-256 hashes of the tickets. A ticket carries the principal
without the permissions `[auth.permissions]` added; the mapping in force on redemption adds them, so
a mapping reduced since the ticket was issued (a restart with the Redis store) applies to it too.
A ticket keeps the sender constraint of the token it was issued for: for a certificate-bound token
(`cnf.x5t#S256`) it is redeemed only on a connection that presents the same client certificate
(otherwise `401`), and a DPoP-bound token (`cnf.jkt`) gets no ticket (`403`), because a browser cannot
send a DPoP proof on the handshake; a non-browser client sends the token and a proof on the handshake
instead.

```toml
[http.websockets]
max_connections_per_client = 50
idle_timeout_secs = 300  # 0 = never
ticket_ttl_secs = 30
max_tickets = 10000      # unused tickets held at once (memory store)
max_tickets_per_subject = 20  # unused tickets one principal may hold: 429 beyond
ticket_store = "memory"  # or "redis"
```

**Per-principal limit:**
- A principal can hold at most `max_tickets_per_subject` unused tickets. Beyond that, `issue`
  answers `429`, so one account cannot fill the store and lock out everyone else.
- A redeemed ticket frees its place again, and the count expires one TTL after the last ticket.
- When the memory store holds `max_tickets`, a new ticket ends the oldest unused ticket of the
  principal holding the most (if it holds at least two more than the one asking), so accounts
  that together fill the store at their share cannot lock others out. A principal without an
  unused ticket always gets one: when every principal holds about the same, the ticket that
  expires first ends. `503` only for a principal that already holds one then. The Redis store has
  no total cap: each ticket expires after `ticket_ttl_secs`.
- With Redis the count is shared between instances, under a SHA-256 hash of the subject.
- Custom `TicketStore`s count through `hold`/`release`. The default implementations count
  nothing.

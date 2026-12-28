# HTTP/3 and WebTransport

`cargo-phurax add http3`. Without the feature, `[server.http3] enabled = true` is a start error.
The same router is also served over QUIC on a UDP port:

```toml
[server.http3]
enabled = true
port = 8443                      # UDP; default: server.port
cert_file = "/run/tls/tls.crt"   # PEM chain (a Kubernetes TLS secret, cert-manager)
key_file = "/run/tls/tls.key"
advertise_port = 443             # the port clients see, if a load balancer maps it
```

Responses over HTTP/1.1 and HTTP/2 announce HTTP/3 with `Alt-Svc: h3=":443"; ma=86400`
(`advertise = false` turns that off). Browsers switch to it on their next request. Endpoints,
access rules, middleware and security headers are the same on both transports, and response
trailers are forwarded.

- **TLS:** TLS 1.3 only, as QUIC requires, terminated in the application. Key exchange follows
  `[network] post_quantum`: X25519MLKEM768 first, or only. 0-RTT is off, so no replayable early
  data reaches an endpoint. `cert_file` and `key_file` are read again when they change (every
  `[server.tls] reload_secs`, 60), as over TCP.
- **Limits:**
  - `max_connections` (10 000), `max_streams` per connection (100), `max_header_bytes` (64 KiB),
    `idle_timeout_secs` (30, 1 to 600), `handshake_timeout_secs` (10, 1 to 60: a QUIC handshake
    not done by then is dropped, also if the client keeps sending PINGs).
  - A `HEADERS` frame (or any other frame but `DATA`, on a request or the control stream) that
    declares more than `max_header_bytes` is refused as soon as its length arrives, before any of
    it is buffered: the stream is stopped and reset with `H3_EXCESSIVE_LOAD`.
  - Flow control: a client may send at most 1 MiB per stream and 2 MiB per connection ahead of
    what the server has read, as over HTTP/2. The server keeps at most 2 MiB of response data per
    connection that the client has not acknowledged (one connection moves at most 2 MiB per round
    trip). QUIC `DATAGRAM` frames are refused unless WebTransport is on; with it, at most 64 KiB of
    datagrams a session has not read are kept per connection, the oldest dropped first.
  - One client address (IPv6 per `http.rate_limit.ipv6_prefix` network) holds at most
    `http.max_connections_per_client` connections over TCP and HTTP/3 together; `trusted_proxies`
    are exempt. Phurax terminates QUIC itself, so on HTTP/3 the client address is always the QUIC
    peer: `X-Forwarded-For` and `Forwarded` are ignored there, even from a `trusted_proxies` peer. A QUIC connection counts once its address is proven: from its first packet after a
    QUIC retry, otherwise once its handshake is done (a client then over its share is closed with
    `H3_EXCESSIVE_LOAD`).
  - Each address may have one unproven handshake under way. It takes no place, so a spoofed packet
    cannot keep the real client off TCP; further connections from that address must prove it
    (QUIC retry) first.
  - New addresses must also prove it once a quarter of the connections are in use or many
    handshakes are under way, so spoofed floods cannot fill the server.
  - A connection without an open request closes after `idle_timeout_secs`, even if the client
    sends QUIC PINGs. A stream counts as a request only once its headers arrived; one without
    complete headers within `http.header_read_timeout_secs` is reset.
  - A request whose body sends nothing, or whose response the client takes nothing of, for
    `idle_timeout_secs` is ended (stream stopped or reset). Slow clients that pause longer need a
    larger `idle_timeout_secs`.
- **Deployment:** open the UDP port in the Service and the load balancer. Many L7 ingresses only
  speak HTTP/3 to clients themselves; in that case leave this off and let them do it.

## WebTransport

`cargo-phurax add webtransport` (includes `http3`). Browsers open a session with
`new WebTransport("https://app.example.com/live")`:

```toml
[server.http3.webtransport]
enabled = true
allowed_origins = ["https://app.example.com"]   # besides the server's own origin
```

```rust
use phurax::webtransport::WebTransport;

#[get("/live")]
#[authenticated]
async fn live(&self, wt: WebTransport, principal: Principal) -> Result<phurax::http::response::Response> {
    Ok(wt.on_session(move |session| async move {
        loop {
            tokio::select! {
                Some(stream) = session.accept_bi() => { /* AsyncRead + AsyncWrite */ }
                Some(datagram) = session.read_datagram() => { let _ = session.send_datagram(datagram); }
                else => break,
            }
        }
    }))
}
```

`Session` has `accept_bi`, `accept_uni`, `open_bi`, `open_uni`, `read_datagram` and
`send_datagram`, all on `&self`. The session ends when the closure returns.

- **Access rules:** the session request reaches the router as a `GET` of its path, so the
  endpoint's access rule, middleware and rate limits decide before a session exists.
  `WebTransport` is only available on HTTP/3 session requests. Anything else, over TCP
  included, gets `400`, and a plain endpoint cannot be turned into a session.
- **Origins:** a request with an `Origin` from another site gets `403`, unless the origin is in
  `allowed_origins`.
- **Limits:**
  - One session per connection; other HTTP/3 requests on the connection are served as usual.
  - At most `max_pending_streams` (32) streams wait for the endpoint; further ones are reset.
  - Stream counts, the idle timeout and connection limits come from `[server.http3]`.
  - A session ends at `principal.revalidate_at()`: when the credential it was opened with expires
    (a token's `exp`, a signed link's expiry), and for browser sessions (passkey or identity-provider login) after at most 5 minutes,
    API keys and client certificates after at most 15.
    The session's QUIC connection is closed then, including streams held by spawned tasks, also
    after the handler returned; a session handed to spawned tasks counts against the connection
    limits until it is closed.
  - A session that moved no data for `idle_timeout_secs` (no stream opened, no byte on its
    streams, no datagram, no other request open) is closed, even if the client sends QUIC PINGs
    and the handler never returns. Send a datagram now and then to keep a quiet session open.

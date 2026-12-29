# gRPC services

Feature `grpc` (`cargo-phurax add grpc`). A gRPC method is a method of a service, with the same
attributes as a REST endpoint. Messages are Rust structs; there is no build script and no `protoc`:

```rust
#[grpc_message]
#[derive(Validate)]
pub struct NewOrder {
    #[tag(1)]
    #[validate(length(min = 1, max = 20))]
    pub sku: String,
    #[tag(2)]
    #[validate(range(min = 1, max = 100))]
    pub quantity: u32,
    #[tag(3)]
    pub note: Option<String>,
}

#[grpc_message]
pub struct Order {
    #[tag(1)]
    pub id: String,
    #[tag(2)]
    pub owner: String,
}

#[grpc("shop.v1.Orders")]
impl OrderService {
    /// Places an order.
    #[rpc]
    #[permissions_allowed("orders:write")]
    #[audited]
    async fn create_order(&self, request: NewOrder, principal: Principal) -> Result<Order> {
        self.place(request, &principal).await
    }
}
```

`create_order` is the method `shop.v1.Orders/CreateOrder` (`#[rpc("Name")]` picks another name).
It is served on the application's port over HTTP/2, next to the REST endpoints.

At most one of several fields is a `oneof`: an enum whose variants hold one value each, with their
field numbers. The `.proto` file declares `oneof payment { Card card = 3; string iban = 4; }`:

```rust
#[grpc_oneof]
pub enum Payment {
    #[tag(3)]
    Card(Card),
    #[tag(4)]
    Iban(String),
}

#[grpc_message]
pub struct Checkout {
    #[tag(1)]
    pub id: String,
    #[oneof]
    pub payment: Option<Payment>, // None: no variant set
}
```

A set variant survives with its default value (`Iban(String::new())`), the last variant on the wire
wins, and a number used by both the message and its oneof does not compile.

- **Deny by default:** an `#[rpc]` without an access rule does not build. The rule runs before the
  request message is read, so callers who may not call a method learn nothing from broken or
  invalid messages. Bearer tokens and API keys authenticate as for REST (`authorization` and
  `x-api-key` metadata).
- **The same guards:** `#[derive(Validate)]` rules, `#[audited]`, `#[rate_limit]`, the global rate
  limits, `http.max_body_bytes` and the request timeout apply. `grpc-timeout` is honoured.
- **Errors that do not leak:** `Error::not_found` becomes `NOT_FOUND`, `forbidden`
  `PERMISSION_DENIED`, validation `INVALID_ARGUMENT`, a limit `RESOURCE_EXHAUSTED`. Internal
  errors answer `INTERNAL` with an error id; their message stays in the log. A message that
  cannot be decoded is refused without echoing it.
- **Only gRPC:** other content types get `415`, `application/grpc` over HTTP/1.1 gets `505`.
- **Compression:** requests may be gzip-compressed (`grpc-encoding: gzip`; other encodings are
  `UNIMPLEMENTED`). Every message is limited to `http.max_body_bytes` *after* decompression, so a
  small compressed message cannot expand without bound (`RESOURCE_EXHAUSTED`). Once decoded, the
  elements of its repeated and map fields may take at most 32 times that limit in memory (at least
  1 MiB; an empty sub-message is two bytes on the wire but a whole struct in memory); a message
  past it is `INVALID_ARGUMENT`. Responses are not
  compressed: compressing secrets together with what a caller sent can reveal them through the
  size (as in BREACH).
- **gRPC-Web:** browsers call the same methods with `application/grpc-web` (binary, any HTTP
  version; `grpc-web-text` is refused) through `@grpc/grpc-web` or Connect clients; the status
  travels as the last frame. Same access rules, limits and errors. For another origin allow it in
  `[http.cors]` with `allowed_headers = ["content-type", "x-grpc-web", "x-user-agent",
  "grpc-timeout"]` and `exposed_headers = ["grpc-status", "grpc-message"]`; with cookie sessions
  send the `X-CSRF-Token` header as for other changing requests.
- **Health:** `grpc.health.v1.Health` (`Check`, `Watch`) reports the readiness checks of
  `/q/health/ready`, for Kubernetes `grpc` probes, load balancers and meshes. It is public like
  `/q/health` and never returns a check's error text. An unknown service name is `NOT_FOUND`
  (`SERVICE_UNKNOWN` in `Watch`). While reflection is off (the default in prod), every named
  service is unknown and only the whole server (`""`) has a status, so Health does not list the
  services either; `health_by_service = true` answers for named services too. `[grpc] health = false` turns it off. Readiness results are
  shared by all probes for one second (`/q/health/ready`, `/q/health` and gRPC Health), so a flood
  of probes runs the checks once. The checks run in one task at a time that every probe waits for,
  so a probe whose client disconnects leaves nothing behind and does not make the next probe run
  them again; a check that panics fails readiness, and the next probe runs the checks again. At
  most `max_health_watchers` (100) `Watch` streams are open at once, and one client (address, IPv6
  /64) holds at most `max_health_watchers_per_client` (a tenth) of them; a client over its share
  ends its own oldest stream. When all are taken, only a stream of a network over its share (more
  than the average network; IPv6 `/48`, IPv4 `/24`) that has been open for a minute may end for a
  new client: the oldest stream of the client holding the most, if it holds at least two more than
  the new one; else that of the network holding the most, if it holds at least two more than the
  new stream's network. Else the new client's own oldest stream ends if it has one. Otherwise the
  new stream gets `RESOURCE_EXHAUSTED` (counted in `grpc_health_watch_refused_total`) and
  established streams keep running; a stream of a network within its share never ends for another
  client. An ended stream gets `UNAVAILABLE`, and its client watches again. `max_health_watchers =
  0` is a configuration error; turn Health off with `health = false`.
- **Reflection:** `grpc.reflection.v1.ServerReflection` (and `v1alpha`) lets grpcurl, Postman and
  other tools discover the services and messages without `.proto` files (`grpcurl -plaintext
  localhost:8080 list`). Because the schema tells a caller what to try, it is `public` in dev and
  test and `off` in prod. `[grpc] reflection = "authenticated"` serves it to logged-in callers.

  ```toml
  [grpc]
  health = true                 # default
  max_health_watchers = 100     # default: open Health/Watch streams at most
  max_health_watchers_per_client = 10  # default: a tenth of max_health_watchers
  reflection = "authenticated"  # "off" | "public" | "authenticated"
  health_by_service = true      # default: as long as reflection is on
  ```
- **Messages:** every field needs its number, `#[tag(N)]`: it is the wire contract, so it is
  never guessed. Field types are `String`, `bool`, `i32`, `i64`, `u32`, `u64`, `f32`, `f64`,
  `Vec<u8>`, another `#[grpc_message]`, a `#[grpc_enum]`, `Option<…>` or `Vec<…>` of these, and
  maps: `HashMap<K, V>` or `BTreeMap<K, V>` with `String`, `bool` or integer keys. Put
  `#[grpc_message]` above `#[derive(…)]`; it implements `Debug` and `Default` itself.
- **Enums:** `#[grpc_enum]` on an enum whose variants have numbers. One must be `= 0`: it is the
  value of a field that is not set, and of numbers a newer client sends that this version does
  not know. In the `.proto` file the values get the enum's name as prefix
  (`ORDER_STATE_SHIPPED = 2`), as protobuf's style guide asks.

  ```rust
  #[grpc_enum]
  #[derive(Clone, Copy, PartialEq, Eq)]
  pub enum OrderState {
      Unspecified = 0,
      Placed = 1,
      Shipped = 2,
  }
  ```

  The bytes on the wire are the same as those of code that `protoc` generates, so clients in any
  language read and write them.
- **Clients in any language:** `cargo-phurax proto` writes `proto/shop.v1.proto` from the code,
  with doc comments and the access rule of every method. `cargo-phurax routes` and the Security
  Dev UI list gRPC methods with the REST endpoints.
- **Observability:** every call runs in a `grpc.request` span (`rpc.service`, `rpc.method`,
  `rpc.grpc.status_code`) inside the request span, and counts in `rpc_server_requests_total` and
  `rpc_server_duration_seconds`.

In tests:

```rust
let order: Order = app
    .grpc("shop.v1.Orders/CreateOrder")
    .header("x-phurax-test-user", "alice; admin")
    .call(&NewOrder { sku: "sku-1".into(), quantity: 2, note: None })
    .await?;
```

## Streaming

`Streaming<Message>` as the request and `ResponseStream<Message>` as the response make a method
streaming, in one direction or both:

```rust
#[grpc("shop.v1.Orders")]
impl OrderService {
    /// Server streaming: the orders after a cursor.
    #[rpc]
    #[permissions_allowed("orders:read")]
    async fn watch(&self, request: Watch, principal: Principal) -> Result<ResponseStream<Order>> {
        let orders = self.orders.clone();
        Ok(ResponseStream::new(move |out| async move {
            for order in orders.since(&request.cursor, &principal).await? {
                out.send(order).await?;
            }
            Ok(())
        }))
    }

    /// Client streaming: many orders, one answer.
    #[rpc]
    #[permissions_allowed("orders:write")]
    async fn import(&self, mut request: Streaming<NewOrder>) -> Result<Imported> {
        let mut count = 0;
        while let Some(order) = request.message().await? {
            self.place(order).await?;
            count += 1;
        }
        Ok(Imported { count })
    }
}
```

A bidirectional method takes `Streaming<…>` and returns `ResponseStream<…>`; move the request
stream into the closure of `ResponseStream::new`.

- **The access rule comes first:** it runs before the first message of a request stream is read.
- **Every message is guarded:** each message of a request stream is limited to
  `http.max_body_bytes` (refused at its header, before it is buffered) and checked against its
  `#[derive(Validate)]` rules. The first bad message ends the call with its status. A whole
  request stream carries at most 1024 times `http.max_body_bytes` (1 GiB by default, counted
  both as received and after gzip decompression) and 1,048,576 messages; beyond that it ends
  with `RESOURCE_EXHAUSTED`.
- **No background work:** the closure of `ResponseStream::new` runs while the caller reads.
  `out.send` waits for a slow caller, so the server does not buffer, and the closure is dropped
  when the caller goes away or its `grpc-timeout` passes.
- **Errors in a stream** end it with their status, with the same rules as unary calls: internal
  errors show an error id only.
- **Limits in time:** the request timeout (`http.request_timeout_secs`) covers a call until its
  response starts, so a client stream must finish within it. A response stream runs until the
  method ends it, the caller goes away or the caller's `grpc-timeout` passes.
- **Audit and metrics:** `#[audited]` records who started a stream and whether it was allowed;
  for server-streaming and bidirectional methods the event is written when the stream ends, with
  the status it ended with (`499` when the caller went away). The span and the metrics of a
  response stream carry the status it ended with (`CANCELLED` when the caller went away).
- `ResponseStream::from_messages` answers with messages that are already there,
  `ResponseStream::from_stream` with any `Stream` of `Result<Message>`.

In tests, `.stream` sends request messages and returns the answers with the final status:

```rust
let (orders, status) = app
    .grpc("shop.v1.Orders/Watch")
    .header("x-phurax-test-user", "alice; user")
    .stream::<_, Order>(&[Watch { cursor: "".into() }])
    .await;
assert_eq!(status.code, Code::Ok);
```

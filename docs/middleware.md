# Middleware

Code that runs around endpoints is a `#[service]` with `#[middleware]`, so it can inject what it
needs:

```rust
#[service]
struct ReadOnly {
    #[inject] config: ShopConfig,
}

#[middleware]
impl Middleware for ReadOnly {
    async fn handle(&self, req: Request, next: Next) -> Result<Response> {
        if self.config.read_only && req.method() != "GET" {
            return Err(Error::unavailable("read-only right now")); // a problem response
        }
        Ok(next.run(req).await)
    }
}

#[controller("/api/orders")]
#[with(ReadOnly)]               // every endpoint of the controller; also on single endpoints
impl Orders { /* … */ }
```

- `#[middleware(global)]` applies it to every endpoint (controllers, `#[grpc]` RPCs after their
  access rule, the GraphQL, MCP, A2A `POST /a2a/<Agent>` and AG-UI `POST /ag-ui/<Agent>`
  endpoints, where it runs before the per-field, per-tool and login checks; not to framework
  routes under `/q/`, gRPC health and reflection, A2A Agent Cards and the MCP protected-resource
  metadata); `order = N` sorts global middleware (lower
  runs first); `[middleware.<Type>] enabled = false` switches one off. Global middleware runs
  first, then the controller's `#[with]`, then the endpoint's, each in the order written.
- **It cannot weaken the access rules.** Middleware runs after the rate limit and the endpoint's
  access rule, before the extractors: a refused request never reaches it. It sees the caller with
  `phurax::middleware::principal(&req)` but cannot replace it; the endpoint always gets the
  principal the rule was checked against.
- Every request has an id: the caller's `X-Request-Id` if it is a plain token (at most 64 letters,
  digits, `-_.:`), otherwise a random one. It is in the request's log span (`request.id`), in the
  response header and, as `RequestId`, in the request extensions.
- `cargo-phurax routes --json` lists the middleware of each endpoint and the global ones.

# Load shedding

Under overload a service should answer "not now" quickly instead of queueing requests until all of
them time out. Load shedding limits how many requests run at once; the rest wait briefly for a slot
and then get `503` with `Retry-After: 1`, so clients and load balancers back off or try another
instance.

```toml
[http.load_shedding]
mode = "adaptive"          # "off" (default), "fixed" or "adaptive"
max_in_flight = 100        # fixed: the limit; adaptive: where the limit starts
queue_ms = 50              # how long a request may wait for a slot (at most 10000)
min_limit = 10             # adaptive: the limit stays between these
max_limit = 1000
exempt = ["/internal/"]    # path prefixes that are never shed
```

- **`fixed`:** at most `max_in_flight` requests at once. Use it when you know what the service
  (or its database pool) can take.
- **`adaptive`:** the limit follows latency, in the style of Netflix's concurrency-limits
  (Gradient2). While latency stays near its long-term baseline and the limit is used, the limit
  grows; when latency rises, it shrinks, never below `min_limit` or above `max_limit`. Time spent
  waiting for a client's request body does not count as latency, so slow uploads cannot shrink it.
- **Off by default:** a limit that is too low refuses traffic a service could have handled, so you
  turn it on after you know your service's capacity.
- **Never shed:** `/q/health*`, `/q/metrics` and the Dev UI, plus the `exempt` prefixes (whole path
  segments: `/internal` covers `/internal/x`, not `/internals`). Both are compared with the route
  the request matched, not the raw path: `/q/health/x` that reaches an application route
  `/{a}/{b}/{c}` or the fallback is shed (and rate limited) like any other request.
- **Order:** the per-client rate limit runs first, so refused clients take no slot. Authentication
  and the handlers run inside the limit. The request timeout starts after a slot is taken.
- **The answer:** a `503` problem response (`the service is overloaded`). It is not a security
  refusal and is not written to the audit log.
- **Visible:** gauges `http_server_requests_in_flight` and `http_server_concurrency_limit`, counter
  `http_server_requests_shed_total`, and one warning a minute at most while requests are shed.
- **Per instance:** each instance has its own limit. The queue holds at most as many requests as
  the limit.

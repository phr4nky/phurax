# Idempotent requests

A client that lost the answer to a payment or an order sends it again. With `#[idempotent]` and
an `Idempotency-Key` header (draft-ietf-httpapi-idempotency-key-header) the endpoint runs once and
the retry gets the first response:

```rust
#[post("/payments")]
#[authenticated]
#[idempotent(required)]          // 400 without the header; ttl_secs = 86400 by default
async fn pay(&self, Json(payment): Json<Payment>) -> Result<Created<Receipt>> { … }
```

```toml
[http.idempotency]
store = "redis"                  # share keys between instances ("memory" by default)
max_response_bytes = 1048576     # larger responses are sent, not kept
max_request_bytes = 1048576      # read to fingerprint a request (default http.max_body_bytes)
```

- **Replay:** the first request with a key runs. Its status, body and the headers `Content-Type`,
  `Content-Language`, `Content-Location`, `Location`, `ETag`, `Last-Modified`,
  `Content-Disposition`, `Content-Security-Policy` and `Cache-Control` are kept for
  `ttl_secs` (at most 7 days). A retry with the same key gets them with
  `Idempotent-Replayed: true`, and the handler does not run again. `Set-Cookie` is never replayed.
- **Per caller:** a key belongs to the principal (identity source: the API key authenticator, the
  token issuer or a client certificate; subject and tenant), or to the client address
  for anonymous requests. The endpoint and its route template are part of the scope too. Another
  user who sends the same key starts their own request and never gets someone else's response.
  Anonymous clients should use unguessable keys (a fresh UUID). Anonymous clients behind one
  address (a NAT, a proxy that is not trusted) share that scope: require authentication where that
  matters. Their quotas count per network (`http.rate_limit.ipv6_prefix`, default `/64`). On a
  custom server that does not know the client address (no `ConnectInfo`), an anonymous request
  with a key gets `503` instead of running without idempotency.
- **Conflicts:** the same key with a different request (SHA-256 of path, query and body) gets
  `422`. A retry while the first request still runs gets `409` with `Retry-After`.
- **Failures are not kept:** `5xx`, `408`, `409`, `425` and `429` release the key, and so does a
  request that was cancelled or panicked, so the retry runs again. Make such handlers
  transactional. Other client errors (`4xx`) are kept like successes, but those of anonymous
  callers for 5 minutes at most: any request gets one, so they would let anonymous clients fill
  the store for `ttl_secs`. A later retry runs again.
- **Large responses:** a response over `max_response_bytes`, or over what is left of the caller's
  `max_memory_bytes_per_caller` in the memory store (655 KiB by default), is sent but not kept. The
  key stays used and a retry gets `409` instead of a second run, so return an id and let the client
  `GET` the rest.
- **Keys:** 1 to 255 visible ASCII characters, bare or as a quoted string (`"…"`). Longer keys,
  control characters and repeated headers get `400`.
- **Order:** the key is checked after the rate limit, the access rule and middleware. A caller
  who may no longer call the endpoint gets no replay.
- **Body size:** the request body is read to fingerprint it up to `max_request_bytes` (default
  `http.max_body_bytes`), also when it declares `multipart/form-data`; larger bodies get `413`.
  Raise it for an idempotent upload endpoint.
- **Store:** `memory` (per instance, bounded by `max_entries = 100000` and `max_memory_bytes =
  67108864`; each key counts its response plus 256 bytes). One caller holds at most
  `max_entries_per_caller` keys and `max_memory_bytes_per_caller` bytes (with `redis` too; there
  the whole store holds at most `max_redis_bytes = 1073741824`, anonymous callers half of it, and
  a full Redis store answers new keys with `503`; `max_redis_bytes = 0` leaves only Redis'
  own memory as the bound): a hundredth of each by
  default, at least 100 keys and 64 KiB (1000 keys and 671088 bytes with the defaults). The
  anonymous callers of one network (IPv6 `/48`, IPv4 `/24`) hold at most a tenth together, and all
  anonymous callers at most half (the other half stays for authenticated callers). A kept
  key is never evicted before its `ttl_secs` ends, because an evicted key would let a retry run the
  request again. When there is no room, new keys are refused as narrowly as possible: a caller or
  network over its share gets `429`, a full store `503`, both with `Retry-After` (when the next key
  of that caller, network or store expires). Retries of kept keys are still answered, and requests
  without an `Idempotency-Key` are never affected. Past half of the memory store, the shares of
  callers that hold keys shrink with the room left (networks' likewise past half of the anonymous
  half), so callers that together would fill it at their share get `429` first and a caller
  holding nothing still gets a key. Refusals are counted
  (`http_server_idempotency_store_full_total`, `reason` = `caller_share`, `network_share`,
  `anonymous_share`, `store_full`) and logged. A few hundred accounts still fill the memory store
  until their keys expire, anonymous clients from a few dozen networks the anonymous half (with
  successful answers, or with client errors for as long as they keep sending), and an integration
  that sends more than its share of keys per `ttl_secs` gets `429`, so in prod the memory store logs
  a warning at startup. Use `redis`
  (shared; key names are SHA-256 hashes, the values hold the kept responses; Redis 5+) for endpoints with
  side effects, with many clients or with more than one instance. Redis records are sealed like
  sessions (namespace, key, and with `app.store_secret` an HMAC); a record this application did not
  seal is never replayed (the key counts as free). In prod the Redis store needs
  `app.store_secret` or `app.allow_store_without_secret = true`. The store fails closed: while it
  is unreachable, requests with a key get `503`. A running request holds its key for the request
  timeout plus 30 seconds (10 minutes without a timeout).
- Only `POST`, `PUT`, `PATCH` and `DELETE` endpoints may be idempotent. On a `GET` the attribute
  is a compile error. OpenAPI documents the header and the `409`/`422` answers, and
  `cargo-phurax routes --json` shows `idempotent`. Outcomes are counted in
  `http_server_idempotency_total{outcome}`.

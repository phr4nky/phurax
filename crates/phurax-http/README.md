# phurax-http (experiment)

Routing and middleware directly on hyper, without axum and tower, to find out whether replacing
them pays off. Tokio, hyper and SQLx stay. Not published, and no part of Phurax uses it.

```sh
cargo run --release -p phurax-http --example measure             # hyper, axum, own, Phurax
cargo run --release -p phurax-http --example measure -- phurax   # Phurax, parts switched off
```

## Result (2026-12-28, 18-core Mac, `GET /hello/{name}`, log level `error`)

| Variant | In process, ns per request | Loopback TCP, requests/s |
|---|---:|---:|
| hyper alone | 206 | 248,000 |
| axum | 550 | 252,000 |
| own | 297 | 244,000 |
| axum, 8 middleware layers | 2,687 | 208,000 |
| own, 8 middleware layers | 834 | 254,000 |
| Phurax, prod profile | 6,957 | 100,000 |

Up to about 250,000 requests/s the variants do not differ: something other than the HTTP layer is
the limit there, so the gain at 8 layers may be larger than the table shows.

| Phurax without … | In process, ns per request | Loopback TCP, requests/s |
|---|---:|---:|
| (nothing switched off) | 6,930 | 102,000 |
| metrics | 6,129 | 110,000 |
| observability (request spans, metrics, request id) | 3,747 | 145,000 |
| ETags | 6,249 | 106,000 |
| security headers | 6,144 | 108,000 |
| the request timeout | 6,440 | 107,000 |
| all of them | 2,298 | 187,000 |

## What follows

- axum's nested layers cost about 1.9 µs of Phurax's 6.9 µs. Over TCP a replacement would save
  about 1.8 of 20 µs per request, so roughly 10 % more requests per second.
- Phurax's own observability costs about 3.2 µs in process, and without it Phurax answers 43 %
  more requests per second. Part of that can be won without replacing anything.
- A database query takes far longer than either.

A replacement would also have to bring what this experiment leaves out: WebSockets, SSE, uploads,
gRPC, HTTP/3, timeouts, CORS, load shedding, rate limits, and the extension API, whose
`Extension::routes` and `wrap` take an `axum::Router`.

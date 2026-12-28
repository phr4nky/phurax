# phurax-http

The HTTP layer of [Phurax](https://github.com/phr4nky/phurax) on hyper: routing, extractors,
responses, server-sent events, WebSockets and middleware. Applications reach it as `phurax::http`.

Its interface follows axum, which it replaced, and is limited to what Phurax needs. The difference
is inside: middleware is a flat list per route instead of services nested in services, the router is
never copied for a request, and a body that is complete in memory is not boxed.

## Measured (2026-12-28, 18-core Mac, `GET /hello/{name}`, prod profile, log level `error`)

| Phurax with | in process, per request | loopback TCP, 64 connections, 2 server threads |
|---|---:|---:|
| axum 0.8 and tower-http | 7.0 µs | 91,000 requests/s |
| phurax-http | 2.8 µs | 128,000 requests/s |

Medians; over TCP both took turns for six rounds. A handler that queries a database takes far
longer than either.

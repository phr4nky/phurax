# OpenTelemetry

Feature `otel`. Every request gets a span named after its route (`GET /items/{id}`) with method,
route and status; spans from `tracing` in your code become children. Export goes to any OTLP/HTTP
collector (Jaeger, Tempo, Honeycomb, the OpenTelemetry Collector):

```toml
[otel]
endpoint = "http://otel-collector:4318"
service_name = "orders"   # or OTEL_SERVICE_NAME
sample_ratio = 0.25       # of new traces; a trusted caller's sampling decision is kept
trust_incoming_context = "trusted_proxies"   # or "always" / "never"
allow_plaintext = false   # prod: allow an http:// collector off this host
```

- Incoming W3C `traceparent`/`tracestate` continue the caller's trace only from peers in
  `http.rate_limit.trusted_proxies` (`"always"` for services reached only by your own services,
  `"never"`); other requests start their own trace with a link to the caller's. A trusted proxy's
  request is continued only if it names its hops (`X-Forwarded-For` or `Forwarded: for=`) and every
  hop is a trusted proxy, so a request forwarded for an outside client starts its own trace. A
  proxy that adds neither header could be passing on any client's `traceparent`, so its requests
  start their own trace too. This relies on the proxy writing those headers itself (appending the
  address it received the request from). A proxy that passes a client's `X-Forwarded-For`/
  `Forwarded` and `traceparent` on unchanged lets that client continue its own trace; fix it at the
  proxy (append or overwrite `X-Forwarded-For`, or drop `traceparent`/`tracestate` from outside
  requests) or use `"never"`. Baggage is not read, so callers cannot add attributes to your spans.
- Spans never contain the URL with its query string or request bodies, only the route template.
- Pass the trace on: `phurax::otel::current_trace_headers()` gives the `traceparent` header for
  outgoing calls and messages; `phurax::otel::continue_trace(&span, headers)` picks it up on the
  other side from a sender you trust, `continue_trace_from(&span, headers, trusted)` continues it
  only when `trusted` and otherwise starts a new trace with a link (`link_trace`).
- In prod the collector needs `https://` unless it runs on this host (`localhost`, `127.0.0.1`,
  `[::1]`); this covers `otel.endpoint` and the `OTEL_EXPORTER_OTLP_*ENDPOINT` variables.
  `allow_plaintext = true` allows a collector on a private network.
- Collector credentials belong in `OTEL_EXPORTER_OTLP_HEADERS`, not in `phurax.toml`. The
  exporter follows no redirects, so neither they nor the exported data reach another host.
- Buffered spans are flushed on shutdown. Invalid settings stop the startup.

**Logs** go the same way, so audit events and application logs reach the collector next to
traces and metrics:

```toml
[otel]
logs = true            # default: on whenever export is on
logs_level = "info"    # least severe level exported (default: log.level)
```

- **Correlated:** every `tracing` event becomes an OpenTelemetry log record with its fields as
  attributes. A record written during a request carries that request's trace and span id, so
  the collector links it to the trace.
- **No forged lines:** text that comes from clients, peers, upstream services or models
  (subjects, tenants, document ids, error messages) is written with control, bidi and invisible
  characters as `\u{..}`, so a value cannot start a new line or hide part of one in the text
  formats. Do the same in your own fields: `error = %phurax::core::log::text(&e)`.
- **Spawned tasks:** a task a request starts keeps the request's client address and id in its
  audit events when started with `phurax::core::audit::spawn(fut)` (or
  `audit::Scope::current()` and `.enter(fut)`); the framework's own streams (MCP, AG-UI, LLM
  streams and batches, WebSockets, WebTransport) do this.
- **Audit events:** `phurax::audit` and `phurax::security_events` events are always exported at
  `info`, whatever `logs_level` or `RUST_LOG` says (unless `RUST_LOG` names such a target itself).
- **No feedback loop:** events of the exporter's own HTTP stack and of the OpenTelemetry SDK are
  never exported, and every export runs with telemetry suppressed. Without this, a log line
  about sending logs would be sent again, at `debug` or `trace` endlessly.
- **Console unchanged:** the console output is unchanged, and buffered records are flushed on
  shutdown.

**Metrics** go the same way. Every metric recorded with the `metrics` facade is exported via OTLP
(every `metrics_interval_secs`, default 60) and is still served under `/q/metrics`. That covers
Phurax's own metrics such as `http_server_requests_total` and your own, recorded with
`phurax::metrics::counter!("orders_placed_total", "channel" => "web").increment(1)`. Your names
are kept, and labels become attributes. Set `metrics = false` under `[otel]` to export traces only.

Phurax's HTTP metrics go to OpenTelemetry under the semantic-convention names, so dashboards and
alerts made for any OpenTelemetry service work unchanged. `/q/metrics` keeps the Prometheus names:

| Prometheus (`/q/metrics`)              | OpenTelemetry                                                   |
|----------------------------------------|-----------------------------------------------------------------|
| `http_server_request_duration_seconds` | `http.server.request.duration` (s)                              |
| `http_server_requests_total`           | not sent: it is the count of `http.server.request.duration`     |
| `http_client_request_duration_seconds` | `http.client.request.duration` (s), REST client calls           |
| `messaging_client_operation_duration_seconds` | `messaging.client.operation.duration` (s), publishing    |
| `messaging_client_sent_messages_total` | `messaging.client.sent.messages`                                |
| `messaging_process_duration_seconds`   | `messaging.process.duration` (s), consumer handlers             |
| `messaging_client_consumed_messages_total` | `messaging.client.consumed.messages`                        |
| `messaging_dead_letters_total`         | as recorded: messages moved to `<topic>.dlq`                    |
| `gen_ai_client_operation_duration_seconds` | `gen_ai.client.operation.duration` (s), language model calls |
| `gen_ai_client_token_usage`            | `gen_ai.client.token.usage` ({token}), input and output         |

**GenAI labels:** `operation`, `provider`, `model`, `token_type` and `error_type` become
`gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.token.type` and
`error.type`.

**Messaging labels:**
- `system`, `operation`, `destination`, `handler` and `error_type`. The error types are
  `publish_failed`, `decode`, `handler` and `too_large`.
- In OpenTelemetry they become `messaging.system`, `messaging.operation.name`,
  `messaging.destination.name`, `phurax.messaging.handler` and `error.type`.
- Topics count as labels up to 200; any further topics are reported as `other`, so topics built
  from data cannot grow the metrics without bound.

The labels become `http.request.method`, `http.route`, `http.response.status_code`,
`server.address` and `error.type` (5xx on the server; 4xx, 5xx, `timeout`, `connect`, `refused`
and `response_too_large` on the client), and the histograms use the conventions' bucket boundaries.
The REST client's `server_address` is the host of a named client's `base_url`. The default client
reaches any host and reports `other`, so the label stays bounded. `metric_names = "prometheus"`
under `[otel]` exports every metric as recorded.

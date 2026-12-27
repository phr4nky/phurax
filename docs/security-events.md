# Security events

`cargo-phurax add security-events` streams security events to a SIEM in
[OCSF](https://schema.ocsf.io) 1.3, an open schema for security events (AWS Security Lake stores
it as it is; collectors map it for other SIEMs). Every `phurax::audit` event becomes one OCSF event, with the client
address when it came from a request:

| Event                                                            | OCSF class                      |
|------------------------------------------------------------------|---------------------------------|
| logins, logouts, refused logins, passkeys, API keys, refused signed URLs, client certificates, unreported `401` | Authentication (3002) |
| passkeys registered or removed, API keys issued or revoked       | Account Change (3001)           |
| `#[audited]` endpoints, rate limits, policy denials, CSRF, agent tool approvals, LLM calls, your own events | API Activity (6003) |

```toml
[security_events]
sink = "http"                              # "log" (default): one line per event
url = "https://collector.internal:8088/ocsf"
# token from PHURAX_SECURITY_EVENTS__TOKEN, sent as `Authorization: Bearer`
exclude = ["llm"]                          # leave out actions (`llm` covers `llm.embed`)
```

```json
{"class_uid":3002,"activity_id":1,"activity_name":"Logon","status":"Failure","severity":"Medium",
 "status_detail":"state does not match this browser","src_endpoint":{"ip":"203.0.113.9"},
 "user":{"name":"anonymous"},"metadata":{"version":"1.3.0","product":{"name":"shop", …}}, …}
```

- `401`, `403` and `429` responses no endpoint or layer reported (a missing token, the global rate
  limit; gRPC answers with `UNAUTHENTICATED` or `PERMISSION_DENIED` count as 401 and 403) become
  `http.refused` events: one per client and status a minute, the next one counting what was left
  out (`left_out`), so a flood cannot flood the SIEM. A client is an IPv4 address or an IPv6
  network (`http.rate_limit.ipv6_prefix`, default `/64`). Past 10,000 clients a minute, the
  refusals of further clients share one event a minute (`overflow = true`) that counts them all.
- `sink = "http"` posts batches (JSON arrays, `batch_size` 100, at least every `flush_secs` 5) to a
  collector such as Vector, Fluent Bit, Logstash or the OpenTelemetry Collector. HTTPS only outside
  dev and test, no redirects, no credentials in the URL, the egress proxy and CAs of `[network]`.
  A failed delivery is kept and retried with backoff; past `queue` (10000) events, events are
  dropped fairly. Failures below High severity (refused requests and logins, rate limits) hold at
  most half of the queue, and all other events at most the other half. Each half only makes room
  within itself, so successes, account changes and audited actions never push out queued failures
  and never take the room later failures need. Within each half every network gets a fair share: a
  source is the client address (an IPv6 client by its /64; without one the user; without either the
  action), and the sources of one IPv6 /48 or IPv4 /24 share one network. The heaviest source of a
  network holding at least two more events than the new event's network (and more than 8) loses its
  oldest one, else the heaviest source of the new event's own network, and a new network when all
  hold about as many is dropped itself. So a flood from one network, however many addresses it uses,
  pushes out only its own events, and a flood from many networks leaves every network queued before
  it at least 8 of its events. The drops are counted
  (`security_events_dropped_total`), and a `security_events.dropped` event (severity High, the
  count under `unmapped`) follows as soon as there is room.
- `sink = "log"` writes each event as field `ocsf` on the log target `phurax::security_events`,
  for log shippers that already read the application's logs. `RUST_LOG` does not silence that
  target unless it names it.
- Fields OCSF has no place for stay under `unmapped`. Strings longer than 2048 bytes (a request
  path, a message) are cut and end with `…`, so the queue's limit also bounds its memory. Your own
  events take part as they are; give them an `action` (`tracing::warn!(target: "phurax::audit", action = "refund.manual", …)`).
- With the [audit trail](audit-trail.md) both run side by side: the SIEM gets the events at once, the
  trail proves later that none was altered or removed. Audit trail records carry `client_ip` too.

# REST client

Feature `rest-client`. Named clients come from configuration:

```toml
[rest_clients.payments]
base_url = "https://payments.internal:8443/v1"
```

```rust
#[rest_client("payments")]
pub struct PaymentsApi;

#[service]
struct Checkout {
    #[inject]
    payments: PaymentsApi,
}

// in a method:
let receipt: Receipt = self.payments.post("/charges").json(&charge).send_json().await?;
let user: Option<User> = self.payments.get_json_opt(&format!("/users/{}", encode_segment(&id))).await?;
```

Server-side request forgery is refused by default:

- Addresses are checked where the connection is made: a name that resolves to loopback, private,
  link-local (cloud metadata `169.254.169.254`), the Azure WireServer `168.63.129.16`, CGNAT
  (also Alibaba's metadata `100.100.100.200`), multicast or reserved ranges is refused,
  also after DNS rebinding. IP literals are checked before the request, including IPv4 mapped
  into IPv6, NAT64 (also the local-use `64:ff9b:1::/48`), SIIT (`::ffff:0:a.b.c.d`), 6to4 and
  decimal forms like `http://2130706433/`, and so are `localhost` and `*.localhost` (`400`).
  A name refused for what it resolves to fails exactly like an unreachable host (`503`, same
  message; the reason is logged), so answers do not reveal which internal names exist.
- The `base_url` origin of a named client (scheme, host and port) is trusted (an operator wrote
  it); another port or scheme of its host is checked like any other host, and a redirect from the
  base origin to one is refused (`400`). Paths cannot leave
  it (`//evil.example`, `../`, `.` and `..` segments also as `%2e`; `encode_segment` encodes
  them), and absolute URLs to other hosts, or outside the base path, need `allowed_hosts`.
  A segment that holds a `.` or `..` step once percent-decoded (`..%2F`, `..%5C`) is refused
  too, in case the backend decodes `%2F` before routing; `encode_segment` encodes the `/` and
  `\` of a value with such a step twice (`../x` → `..%252Fx`), also when the step is written
  percent-encoded (`%2e%2e/x` → `%252e%252e%252Fx`); a segment that is `%2e%2e` once decoded
  (`%252e%252e`) is refused. Segments that servers treat as
  `.` or `..` are refused the same way: with `;` path parameters (`..;`, stripped by Tomcat,
  Jetty and Spring) or surrounding spaces or control characters (`..%20`, `..%00`);
  `encode_segment` encodes their `;` twice (`..;` → `..%253B`).
  Relative paths with control characters or leading or trailing spaces are refused (`400`), and
  so is any path that loses a segment when the URL parser normalises it.
- Redirects: at most 5, each checked like the first request (base path and `allowed_hosts`, also
  without `base_url`), never from `https` to `http`. A request that carries a body, the client's
  token or a header other than `Accept`, `Accept-Language`, `Content-Language`, `Content-Type`
  and `User-Agent` (an API key, a session id) follows redirects only inside its own origin; a
  redirect to another origin is refused (`400`) instead of resending them there.
- Only `http` and `https`, no credentials in URLs; plain `http` in `prod` needs `allow_http`.
- Environment proxies are ignored (a proxy would resolve names and bypass the check).
- Internal ranges a client may reach go in `allowed_networks = ["10.20.0.0/16"]`;
  `allow_private_networks = true` switches the check off.
- Response bodies are limited (`max_response_bytes`, 10 MiB) and requests time out (connect
  5 s, total 30 s). Upstream answers never reach your callers: timeouts, connection errors,
  `408`, `429` and `5xx` become `503` (retryable with `#[retry]`), other `4xx` become `500`
  that `#[retry]` and `#[circuit_breaker]` leave alone (the upstream rejected the input); the
  upstream body is logged at debug level only.

Defaults for all clients go in `[rest_client]`; the default `RestClient` (absolute URLs only) is
injectable as well.

Every call runs in a `rest.client` span with the method, host and status. The path and query are
left out, because paths often carry personal data and queries carry secrets. With the
`otel` feature the request carries the W3C `traceparent` of the current trace, so the callee's
spans join it. Set `propagate_trace = false` on clients for third parties that should not see
trace ids.

## Authenticating outgoing calls: OAuth2 client credentials and mTLS

```toml
[rest_clients.payments.oauth2]
token_url = "https://sso.example.com/realms/prod/protocol/openid-connect/token"
client_id = "orders"
scope = "payments:write"
# client_secret from PHURAX_REST_CLIENTS__PAYMENTS__OAUTH2__CLIENT_SECRET

[rest_clients.payments.tls]
client_cert = "/var/run/secrets/tls/tls.crt"   # PEM; the key may be in the same file
client_key = "/var/run/secrets/tls/tls.key"
ca_cert = "/var/run/secrets/tls/ca.crt"        # an internal CA, added to the system roots
```

- Tokens are fetched on the first call and cached until shortly before `expires_in`
  (`refresh_margin_secs`, 30 s). Concurrent calls wait for a single token request.
- **Token scope:** the token goes only to the client's own `base_url` origin. Absolute URLs to
  `allowed_hosts` don't get it, and a request with the token follows no redirect to another
  origin.
- **Retry on `401`:** a `401` discards the token and repeats the request once with a new one, for
  example after a key rotation. A header the caller sets with `.bearer_auth(…)` wins.
- **Token endpoint checks:** the endpoint follows the client's address and `allow_http` rules
  and never follows redirects, which would carry the secret elsewhere. Its error description is
  never passed on, only the OAuth2 error code (`503 … invalid_client`).
- **Credentials:** `basic` (default, RFC 6749 form-encoded) or `auth_method = "post"`. `oauth2`
  is per client; `[rest_client]` refuses it. The secret is masked in the Dev UI and in `Debug`.
- **mTLS:** the client certificate is presented to the API and to the token endpoint
  (certificate-bound tokens, RFC 8705). `tls` set under `[rest_client]` applies to every named
  client; the default `RestClient`, which reaches any host, takes only its `ca_cert` and presents
  no client certificate.

## Calling another service as the user: token exchange (RFC 8693)

When a service (or an agent's tool) calls another service on behalf of the logged-in user, the
other service should see the user, not a technical account. `token_exchange` asks the identity
provider for a token meant for that service, in exchange for the caller's own token:

```toml
[rest_clients.inventory]
base_url = "https://inventory.internal"

[rest_clients.inventory.token_exchange]
token_url = "https://sso.example.com/realms/prod/protocol/openid-connect/token"
client_id = "orders"
audience = "inventory"   # or resource = "https://inventory.internal"; scope = "…"
actor = true             # also send this application's own token as actor_token
# client_secret from PHURAX_REST_CLIENTS__INVENTORY__TOKEN_EXCHANGE__CLIENT_SECRET
```

```rust
let stock: Stock = self.inventory.get("/stock/42").on_behalf_of(&principal).send_json().await?;
```

- **The caller's token is never passed on.** It goes only to the token endpoint. A client without
  `token_exchange` refuses `.on_behalf_of(…)` instead of forwarding it, and the exchanged token
  is sent only to the client's own `base_url` origin.
- **One token per user.** Exchanged tokens are cached per caller (under a hash of the caller's
  token) until shortly before they expire; one user never gets another's. A `401` exchanges once
  more.
- **The acting application is named.** The identity provider knows the client that asked
  (`azp`); with `actor = true` the application's client-credentials token is sent as
  `actor_token`, so providers that support it add an `act` claim.
- **Explicit.** A client with only `token_exchange` refuses requests without `.on_behalf_of(…)`;
  callers without an access token (API keys, test identities) get `403`. An exchange refused for
  the caller's token (`invalid_grant` …) is `500` and is neither retried nor counted by
  `#[circuit_breaker]`; a refusal of the application's own credentials (`invalid_client` …) is
  `503`. The log names the OAuth2 error code; the provider's description, which may echo the
  token, is not passed on.
- `Principal::access_token` holds the caller's token for this; it is never serialized and
  `Debug` prints `AccessToken(***)`.

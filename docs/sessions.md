# Cookie sessions and passkeys

A single-page app does not need to handle tokens. With `[auth.session]` the server signs the browser
in through the OpenID Connect authorization code flow with PKCE and keeps the tokens itself. The
browser only holds an `HttpOnly` cookie:

```toml
[auth.session]
enabled = true
client_id = "web"                       # dev/test default: the Dev Service's `phurax-app`
redirect_uri = "https://app.example.com/auth/callback"   # a path like /auth/callback in dev/test
post_logout_redirect_uri = "https://app.example.com/"  # absolute https URL outside dev/test
max_age_secs = 28800                    # absolute lifetime
idle_timeout_secs = 1800
store = "redis"                         # "memory" by default; Redis for several instances
max_pending_per_client = 1000           # pending logins and passkey challenges per client address
max_sessions_per_subject = 100          # a subject's oldest session ends beyond (memory and Redis)
logout_id_token_hint = false            # true: logout_url carries the ID token as id_token_hint
# client_secret from PHURAX_AUTH__SESSION__CLIENT_SECRET (required outside dev/test)
```

```js
location.href = "/auth/login?return_to=/orders";                // log in
const s = await (await fetch("/auth/session")).json();          // {authenticated, subject, roles, csrf_token, …}
await fetch("/api/orders", { method: "POST", headers: { "X-CSRF-Token": s.csrf_token }, body });
const { logout_url } = await (await fetch("/auth/logout", { method: "POST",
    headers: { "X-CSRF-Token": s.csrf_token } })).json();
location.href = logout_url;                                     // also ends the IdP session
```

A request with the session cookie runs as the session's principal, so `#[authenticated]`,
`#[roles_allowed]`, policies and rate limits apply exactly as for bearer tokens. A bearer token,
if present, wins over the cookie.

- **Cookie:** `__Host-phurax-session` is `Secure`, `HttpOnly` and `SameSite=Lax` and holds 256
  random bits. Every login creates a new id, so a planted session cookie cannot be upgraded
  (no session fixation).
- **Storage:** the server stores a hash of the id, never the id itself. The session data is
  encrypted with AES-256-GCM under a key derived from the cookie value, so a dump of the store
  (Redis) contains no usable token.
- **CSRF:** `POST`, `PUT`, `PATCH` and `DELETE` need the `X-CSRF-Token` header from
  `/auth/session`. Requests the browser marks as cross-site (`Sec-Fetch-Site`) are refused.
  Bearer-token requests are not affected.
- **Login:** it is bound to the browser by a second cookie that holds the `state`. The PKCE
  verifier never leaves the server, and a login completes once, within 10 minutes.
  `return_to` only accepts local paths, so there is no open redirect.
- **Token checks:** the access token is verified like a bearer token: issuer, audience,
  signature. Shortly before it expires, it is renewed with the refresh token. A refused
  refresh, a token the current keys refuse, the idle timeout or the absolute lifetime ends the
  session. An identity-provider outage does not: while its keys cannot be fetched or its token
  endpoint answers `5xx`, `429` or no token response, requests with the session get `503` and
  the session stays.
- **Errors:** the identity provider's error descriptions never reach the browser. Logins,
  logouts (only of a session that existed, with its subject) and CSRF refusals go to the
  `phurax::audit` log.
- **Logout:** `logout_url` does not carry the ID token. Set `logout_id_token_hint = true` if your
  identity provider needs `id_token_hint` (it then passes through the browser); without it, the
  identity provider may ask the user to confirm the logout.
- **Bounded per client and account:** `max_pending_per_client` caps pending logins and passkey
  challenges per client address (IPv6 per `/64`); a client over its share drops only its own
  oldest entries. When all clients together reach `max_sessions`, the oldest entry of the client
  holding the most is dropped, so a flood from fewer than `max_sessions` addresses cannot drop
  another client's single login. Configure `http.rate_limit.trusted_proxies` so the real client
  address is used.
  `max_sessions_per_subject` ends a subject's oldest session when it logs in again over the
  limit, in the memory and the Redis store (in Redis atomically, with a per-subject index whose
  key holds a hash of the subject, not the subject itself). When the memory store holds
  `max_sessions` sessions, a login ends the oldest session of the subject holding the most (if it
  holds at least two more than the one logging in), so accounts that fill the store at their
  per-subject share cannot lock other users out; `503` only when every subject holds about the
  same.
- **Middleware:** `#[middleware(global)]` also runs around the `/auth/*` endpoints.

## Passkeys

With `[auth.passkeys]`, users who logged in once at the identity provider register a passkey and
then log in with it alone: no password, no round trip to the identity provider.

```toml
[auth.passkeys]
enabled = true
rp_id = "example.com"                    # the domain the passkeys belong to
origins = ["https://app.example.com"]    # pages that run the ceremonies
rp_name = "Example"
user_verification = "required"           # or "preferred"
snapshot_max_age_secs = 604800           # refuse passkey logins and end passkey sessions once
                                         # the last identity-provider login is older (7 days);
                                         # passkey logins do not renew it
register_max_auth_age_secs = 300         # adding a passkey needs a login this recent (30..=86400)
```

```js
const post = (path, body, csrf) => fetch(path, { method: "POST", body: JSON.stringify(body),
  headers: { "content-type": "application/json", ...(csrf && { "x-csrf-token": csrf }) } })
  .then(r => r.json());
// Register (in a session from the identity provider):
const options = PublicKeyCredential.parseCreationOptionsFromJSON(
  (await post("/auth/passkeys/register/options", {}, csrf)).publicKey);
await post("/auth/passkeys/register", (await navigator.credentials.create({ publicKey: options })).toJSON(), csrf);
// Log in:
const login = PublicKeyCredential.parseRequestOptionsFromJSON(
  (await post("/auth/passkeys/login/options", {})).publicKey);
await post("/auth/passkeys/login", (await navigator.credentials.get({ publicKey: login })).toJSON());
```

`GET /auth/passkeys` lists the user's passkeys, and `DELETE /auth/passkeys/{id}` removes one; the
sessions started with that passkey end with it.

- **The session:** a passkey login starts a normal session with a new id and CSRF token. It
  runs as the principal of the user's last identity-provider login (roles, tenant,
  permissions as the identity provider gave them; `[auth.permissions]` is applied on every
  request, so a reduced mapping takes effect at once), which is refreshed at every such login.
  Running passkey sessions read it again on every request: a newer identity-provider login (after
  a demotion or a tenant move) reaches them at once, and work paused as the earlier principal (an
  agent approval) no longer runs. The session's `Principal` has no access
  token, so `token_exchange` is not available in it.
- **Checks on every ceremony:** origin, ceremony type, relying party (the hash of `rp_id`), user
  presence, and user verification by default. Challenges are 256 random bits, usable once,
  within `timeout_secs`. The login challenge is bound to the browser by
  `__Host-phurax-passkey`, so a login cannot be pushed into another browser. A signature
  counter that does not grow (a cloned authenticator) is refused and logged.
- **Limits:**
  - Only a session that started at the identity provider can add passkeys, so a stolen passkey
    session does not become a permanent login.
  - Adding a passkey needs an authentication at the identity provider at most
    `register_max_auth_age_secs` (default 300 s) old, taken from the `auth_time` claim of the
    access token or of the login's verified ID token; removing one (`DELETE /auth/passkeys/{id}`)
    needs the same. A session whose tokens carry no `auth_time` never counts as recent. Otherwise
    the endpoints answer `403`: send the user to `/auth/login?reauth=true&return_to=…`, which asks
    the identity provider for `max_age=0` and `prompt=login` (OIDC then requires `auth_time` in
    the ID token).
  - Attestation is not requested, so any authenticator is accepted.
  - Supported algorithms are ES256, Ed25519 and RS256 (2048 bits or more).
- **Storage:** passkeys are kept in the session store. In prod that must be Redis
  (`auth.session.store = "redis"`), because the memory store would lose them at a restart. The
  memory store counts them apart from sessions (at most `max_sessions` passkey records, a user
  takes one per passkey plus one), so registered passkeys never refuse a login; past that bound a
  new registration gets `503`.

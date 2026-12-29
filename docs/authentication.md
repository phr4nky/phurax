# Authentication

The `oidc` extension verifies bearer tokens against your identity provider's JWKS:

- only asymmetric algorithms (RS\*, PS\*, ES\*, EdDSA, ML-DSA) – `HS*` and `none` are rejected, which
  rules out algorithm-confusion attacks;
- post-quantum signatures: tokens signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964, `AKP`
  keys in the JWKS) are accepted without configuration. Once your identity provider signs with
  ML-DSA, set `auth.oidc.post_quantum = "require"` (and the same for each
  `[auth.oidc.issuers.<name>]`): classical signatures are then refused, even with a key the
  provider still publishes. The tokens are larger (an ML-DSA-65 signature adds about 4.4 KB to
  every request); check the header limits of proxies in front of the application. DPoP proofs
  have [their own setting](#tokens-bound-to-the-clients-key-dpop); passkeys still use classical
  signatures;
- issuer, expiry and not-before always checked;
- outside dev/test `auth.oidc.audience` is mandatory and tokens must carry a matching `aud`, so
  tokens issued to other clients of the same identity provider are rejected;
- ID tokens and other non-access tokens are rejected: by the `typ` header or Keycloak's `typ`
  claim, by Amazon Cognito's `token_use` (anything but `access`), and for untyped tokens by the
  claims only ID tokens carry (`nonce`, `at_hash`, `c_hash`, `s_hash`). An untyped token issued to a
  client that receives ID tokens (`auth.oidc.id_token_clients`, by default the `[auth.session]
  client_id` when sessions are on) must also carry an access-token claim (`scope`, `scp`,
  `client_id`, `cid`, `azpacr`, `appidacr` or `token_use`), so an ID token without `nonce` is no
  bearer token. Set `id_token_clients = []` if your identity provider issues such minimal access
  tokens for that client, or better, set `audience` to the API's own audience, not to a frontend's
  client id. Without `[auth.session]`, set `id_token_clients` to the client ids of single-page or
  mobile apps whose ID tokens carry the API's audience (`id_token_clients = ["my-spa"]`); it is
  not on by default there because providers whose access tokens carry none of these claims would
  be refused. Further providers (`[auth.oidc.issuers.<name>]`) have their own list, empty by
  default. Outside dev/test, the application does not start while a provider's check is off only
  because the key is unset; set it to the client ids, or to `[]` to accept the risk (dev/test only
  warn);
- tokens bound to a client certificate (`cnf.x5t#S256`, RFC 8705) are accepted only over a TLS
  connection presenting that certificate;
- tokens of `[auth.oidc]` whose `sub` or tenant starts with `oidc:`, `mtls:` or `api-key:` are
  refused, so they cannot act as another authenticator's principal;
- outside dev/test the issuer and JWKS URLs must be `https`, redirects are not followed and the
  discovery document must name the configured issuer;
- the access rule is checked before the request body or parameters are parsed;
- an invalid token is rejected even on public endpoints (no silent downgrade to anonymous);
- key rotation handled with a rate-limited, coalesced JWKS refresh; while the JWKS endpoint is
  unreachable, keys of the last successful fetch stay usable for at most 1 hour after it, then
  token logins fail;
- roles and tenant read from configurable claims (Keycloak defaults).

The handler receives the caller as a typed `Principal` parameter.

## Tokens bound to the client's key (DPoP)

A bearer token works for whoever holds it. With DPoP (RFC 9449) the identity provider binds the
token to the client's key (`cnf.jkt`), and the client signs a short proof for every request:

```toml
[auth.dpop]
mode = "allow"                          # default; "require": only bound tokens are accepted
public_url = "https://api.example.com"  # how clients reach this API (required outside dev/test)
max_age_secs = 60
replay_store = "auto"                   # "memory" | "session"; see below
post_quantum = "allow"                  # "require": only proofs signed with ML-DSA
```

- A bound token is accepted only as `Authorization: DPoP <token>` with exactly one `DPoP` proof:
  type `dpop+jwt`, an asymmetric signature by the public key in its header (private and symmetric
  keys refused), for this method and URL (`htm`, `htu` against `public_url`, never the request's
  `Host` outside dev/test), at most `max_age_secs` old, never seen before (`jti`), for this token
  (`ath`), by the key the token is bound to. A bound token sent as `Bearer` is refused, so a
  stolen one is useless without the key.
- `mode = "require"` refuses every token that is not bound. Failures answer `401` with
  `WWW-Authenticate: DPoP error="invalid_dpop_proof"`.
- Post-quantum proofs, signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964, an `AKP` key in the
  proof's header), are accepted without configuration. Once every client uses such a key, set
  `post_quantum = "require"`: classical proofs are then refused. The identity provider must be able
  to bind tokens to `AKP` keys. A proof grows from under 1 KB to about 8.5 KB with ML-DSA-65 and
  11.5 KB with ML-DSA-87, on every request: raise the header limits of proxies in front of the
  application (nginx: `large_client_header_buffers`). Phurax takes proofs up to 16 KB and, over
  HTTP/2, 64 KB of headers.
- With `replay_store = "auto"` (default) seen proofs go to the Redis session store when
  `[auth.session] store = "redis"` (one `SET NX` per proof), so a proof is accepted once across
  all instances; while Redis is unreachable DPoP requests are refused. `"session"` requires the
  Redis session store (startup error without it); `"memory"`, and `"auto"` without Redis, keep
  them per instance as below.
- In memory, seen proofs are remembered per instance and per token subject (up to 20,000 per subject over all
  its keys and 500,000 in all). Beyond that the oldest proofs of that subject, or of the subject
  holding the most, are forgotten early, and that subject's proofs older than the forgotten ones
  are refused from then on, so a forgotten proof can never be replayed and a flood only delays the
  flooder's own proofs, never other subjects. Keep `max_age_secs` short with several instances.
- A request path with `.` or `..` segments (also `%2e` or split by a backslash) is refused, so the
  `htu` a proof names is always the path the router serves. Characters that URLs percent-encode
  (`"`, `{`, `}`, `^`, non-ASCII) are fine.

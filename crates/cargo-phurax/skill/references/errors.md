# Phurax errors and their fixes

Every Phurax error says what to add. This page adds the judgement: which fix is right, and which
one only silences the message.

## Compile errors

| Message (start) | Right fix | Wrong fix |
|---|---|---|
| `only tools ask the client (\`Ask\`)` | Take `ask: Ask` in a `#[tool]`; prompts and resources answer right away. | Calling a tool from the prompt to get at `Ask`. |
| `endpoint … declares no access rule` (also `RPC …`, `tool …`, `query …`, `mutation …`) | Add the rule the feature needs: `#[permissions_allowed("res:action")]`, `#[roles_allowed("role")]` or `#[authenticated]`. Ask the user if it is unclear. | `#[permit_all]` to get past the compiler. |
| `unknown data class or option` / `#[data] needs a class` | Pick the class: `personal` (identifies a person), `sensitive` (health, biometrics, beliefs, financial accounts …), `secret` (credentials); options `subject`, `encrypted`, `purpose`, `retention`. | Removing `#[data]` from the field. |
| `#[tenant] takes no arguments` / `#[id] takes no arguments` / `#[tenant] goes on a field, not on the struct` / `#[entity(...)] goes on the struct, not on a field` | Write the plain marker on the field (`#[tenant] org_id: String`); the table name goes in `#[entity(table = "…")]` on the struct. | — |
| `retention \`…\` is not a period` | A number with `d`, `w`, `m` or `y`: `retention = "30d"`, `"7y"`; ask the owner how long the data is needed. | A huge period to pass. |
| `#[derive(Classified)] without classified fields` | Mark the fields that hold such data, or drop the derive if the struct holds none. | — |
| `conflicting implementations of trait \`Debug\`` (with `Classified`) | Remove `Debug` from the derive list: `Classified` writes a `Debug` that redacts classified fields. | Removing `Classified`. |
| `only one of #[permit_all], #[authenticated], …` | Keep one rule. Two conditions: use a permission that both roles are granted, or check the resource with a `Policy`. | — |
| `#[signed_url] works on #[get] endpoints only` | Let the link open a page or a `GET` that shows what will happen; the change itself is a `POST` with `#[authenticated]` (or a permission). | Making the change on `GET` so a link can trigger it. |
| `#[signed_url] is for #[get] endpoints of a #[controller]` | Tools, GraphQL fields and RPCs need a caller identity: use `#[authenticated]`, `#[roles_allowed]` or `#[permissions_allowed]`. | — |
| `#[authenticated], #[roles_allowed] and #[permissions_allowed] need an authentication mechanism` | `cargo-phurax add oidc`, once per project. Tests then leave it out with `.without("oidc")` and use `TestIdentity` (recipe `api_test.rs`). | Changing the rule to `#[permit_all]`. |
| `a required permission is a concrete name` | Require `documents:read`; grant `documents:*` in `[auth.permissions]`. | — |
| `` `X` cannot be injected `` | Put `#[service]` (or `#[config("section")]`) on `X`, or remove `#[inject]` so the field uses `Default`. | — |
| `path … has the placeholder {id}, but … has no parameter named id` | Name the parameter like the placeholder. | — |
| `since = "…" is not a date` / `sunset = "…" is not a date` (`#[api_deprecated]`) | Write the day as `YYYY-MM-DD`, a day that exists (UTC). | A time of day or a timezone: the attribute takes days only. |
| `sunset = "…" must be after since = "…"` | Deprecate first, remove later: move `sunset` after `since`, or leave `sunset` out until it is decided. | Setting both to the same day. |
| `link = "…" must be an https:// URL or a path starting with /` | Point to the migration notes over `https://`, or a path of this API (`/docs/migrate-v2`). | `http://` links or a `//host` link. |
| `#[api_deprecated] needs since = "YYYY-MM-DD"` | Add the day the endpoint is (or will be) deprecated. | — |
| `endpoint methods take &self` | Keep state in an injected service behind a lock, or in the database. | — |
| `… needs the X feature of phurax (cargo-phurax add X)` | Run the command it names. | Adding the crate behind the feature as a dependency of your own. |
| `#[consumer] needs a message broker` | `cargo-phurax add nats` (or `kafka`). | — |
| `invalid topic` | Letters, digits, `.`, `_`, `-`; one topic per `#[incoming]`. No wildcards. | — |
| `#[agent] needs a doc comment` / `#[agent] goes on a unit struct` | Write the instructions as the doc comment. Inject what the tools need into their `#[tools]` service, not into the agent. | — |
| `#[agent] needs the llm feature` | `cargo-phurax add llm`. | — |
| `approve lists \`x\`, which is not in tools` | Add the tool to `tools = [...]`: only an agent's own tools can wait for approval. | — |
| `approvers without approve` | List the tools whose calls are reviewed (`approve = ["cancel_order"]`); approvers only decide what the reviewer leaves to a person. | — |
| `mode = "human" needs approvers` / `reviewer = "x" is not a key of [llm.models]` | Name approver roles, or use `[llm.approvals] mode = "auto"`; set `reviewer` to a configured model. | Giving the caller's own role as approver: the caller can never approve its own call. |
| `field … has no field number: add #[tag(N)]` | Give every field of a `#[grpc_message]` its number. Never change or reuse a number once clients exist. | — |
| `protobuf has no such integer` | `i32`, `i64`, `u32` or `u64`. | — |
| `this version of phurax reports no crypto inventory` (`cargo-phurax cbom`) | Update the `phurax` dependency of the application to the version of `cargo-phurax`. | — |
| `network.post_quantum = "…": this process already uses another TLS policy` | Use the same `[network] post_quantum` for every application started in one process (tests included), or start them in separate processes. | Calling `rustls::crypto::CryptoProvider::install_default` yourself. |
| A TLS handshake fails with `post_quantum = "require"` | The server offers no hybrid post-quantum group (X25519MLKEM768, SECP256R1MLKEM768): upgrade it (OpenSSL 3.5+, BoringSSL, rustls, Go 1.24+) or use `"prefer"` for now. | Turning off certificate checks. |
| `` `X` is not a gRPC message `` | `#[grpc_message]` on the struct, above `#[derive(…)]`. | — |
| `` `X` cannot be a field of a #[grpc_message] `` / `` `X` is not a gRPC enum `` | `#[grpc_message]` on a struct or `#[grpc_enum]` on an enum used as a field; other types need converting into one of the supported field types. | Wrapping the value in `Vec<u8>` with your own encoding. |
| `the #[oneof] field … takes no #[tag]` / `a #[oneof] field is Option<YourOneof>` | Put the numbers on the variants of the `#[grpc_oneof]` enum and declare the field as `#[oneof] name: Option<YourOneof>`. | Giving the field a number of its own. |
| `a oneof variant holds one value: no Option, Vec … or map` | Wrap repeated or optional data in a `#[grpc_message]` and use that as the variant's value. | — |
| `a #[grpc_oneof] in … reuses a field number of the message` / `two #[grpc_oneof] fields … share a field number` | Give the variant or the field a number that is not used elsewhere in the message. | Renumbering fields clients already use. |
| `a #[grpc_enum] needs a variant numbered 0` / `variant … has no number` | Number every variant (`Placed = 1`) and add `Unspecified = 0`. Never change or reuse a number once clients exist. | Renumbering variants. |
| `map keys are String, bool, i32, i64, u32 or u64` | Use one of these key types (e.g. a price in cents as `i64`, not `f64`). | — |
| `#[cached] does not key by Principal` | Pass what the result depends on: the subject as `String`, a `Tenant`. | — |
| `#[idempotent] is for endpoints that change state` | Remove it: a `GET` repeats without side effects already. Put it on the `#[post]`, `#[put]`, `#[patch]` or `#[delete]` that creates or charges something. | Turning the read into a `POST` to keep the attribute. |
| `ttl_secs must be between 1 and 604800` (`#[idempotent]`) | Keep responses as long as clients retry: the default (`86400`, one day) suits most; at most 7 days. | — |
| `#[retry] needs a function returning Result<T>` | Return `Result<T>`; only failures are retried. | — |
| `not a duration` | `500ms`, `30s`, `5m`, `1h30m`, `1d`. | — |
| `unknown validation rule` | Use one of the rules the message lists. | — |
| `` `X` is not a middleware `` | Add `#[middleware] impl Middleware for X { async fn handle(&self, req: Request, next: Next) -> Result<Response> { … } }`; `X` must be a `#[service]`. | — |
| `` `order` sorts global middleware `` | Add `global`, or drop `order` and list the middleware in the wanted order in `#[with(A, B)]`. | — |
| `` `handle` must be `async fn handle(&self, req: Request, next: Next) -> Result<Response>` `` | Use exactly that signature; to answer without the endpoint return a response or an `Err` without calling `next.run`. | — |
| A middleware sets a different `Principal` and the endpoint does not see it | On purpose: the endpoint gets the principal its access rule checked. Put derived data in a request extension of your own type instead. | — |
| A method of `repo` does not exist on an entity with `#[tenant]` | Call it on `repo.tenant(&tenant)`. | Removing `#[tenant]`. |
| `#[incoming(…, idempotent)] records handled messages in a database` | Enable the project's database feature (`cargo-phurax add postgres`, or `mysql`, `sqlite`, `mssql`, `oracle`, `mongodb`). | Dropping `idempotent` when duplicates matter. |
| `#[incoming(…, idempotent)] needs a database with transactions; Cassandra has none` | Keep Cassandra for the data and make the handler idempotent itself (an upsert keyed by the message id), or move the data that must change exactly once to a database with transactions. | Recording the id in a second statement after the handler: a crash in between handles the message twice. |
| `find clause … is refused` / `order_by … is refused` (500, in the log) | Write a plain condition with placeholders: no `;`, comments, backslashes, unbalanced parentheses or quotes. Put values in `bind`, LIKE patterns too. | Splitting the clause to get past the check. |
| `` cannot find `Outbox` in `outbox` `` / `phurax::outbox` missing | The outbox needs a database with transactions and a broker; on Cassandra it does not exist. | Publishing directly after the write (the message is lost or sent for data that was rolled back). |
| `no function or associated item named find` with a `&str` on MongoDB / mismatched types in `find` | MongoDB filters are BSON documents: `find(doc! { "email": email })`; SQL databases take a literal clause with placeholders (`$1`, `?`, `@P1`, `:1`). | Building the clause with `format!`. |
| `audit_trail: set key_id and signing_key` | `cargo-phurax audit-trail key a1`, secret into `PHURAX_AUDIT_TRAIL__SIGNING_KEY`, `[audit_trail] key_id = "a1"`. | A key in `phurax.toml`; removing the feature in prod. |
| `security_events: sink = "http" needs url` / `url is set but sink = "log"` | Set both: `[security_events] sink = "http"`, `url = "https://…"` of the collector. | Dropping the feature to start. |
| `security_events: url must use https` | An HTTPS endpoint of the collector (plain `http` only in dev and test). | `http://` in prod. |
| `security_events: url must not carry credentials` | `token` from `PHURAX_SECURITY_EVENTS__TOKEN` (sent as Bearer). | `https://user:pass@…`. |
| `the audit trail does not verify` (`audit-trail verify`) | Read the ERROR lines: missing or altered records, or a key that is not trusted. Pass every rotated key with `--public-key`. | Verifying without `--public-key`. |
| `N quantum-vulnerable asset(s) this application can replace` (`verify --quantum`, `cbom --check`) | Do what each `FIX` line says (usually `[network] post_quantum = "require"`), or keep it with a reason: `[crypto.accept] "<source>" = "why, until when"`. | An empty reason; turning the check off. |
| `encryption: no keys: run \`cargo-phurax encryption-key k1\`` | Create a key, put it in the environment (`PHURAX_ENCRYPTION__KEYS__K1__KEY`), set `[encryption] primary`. | A key in `phurax.toml`; turning the feature off in prod. |
| `signed_urls: no keys: run \`cargo-phurax signed-url-key k1\`` | Create a key, put it in the environment (`PHURAX_SIGNED_URLS__KEYS__K1`), set `[signed_urls] current`. | A key in `phurax.toml`; turning the feature off in prod. |
| `signed_urls: … is not at least 32 bytes of base64url` / `several keys: set [signed_urls] current` | The value was cut or is not from `cargo-phurax signed-url-key`; with several keys name the one that signs. | — |
| `encryption: … is not base64url` / `has N bytes, not 32` | The value was cut or is not from `cargo-phurax encryption-key`; create it again. | — |
| `encryption: … private_key does not belong to its public_key` | Both halves come from one `cargo-phurax encryption-key <id> --hybrid` run. | — |
| `encryption: encryption.keys.x opens values anyone with its public key can seal (no verify_key)…` | Give the key the sender's `verify_key`, or set `[encryption.keys.x] allow_unsigned = true` while its values are moved (`reseal_unverified`), then retire it. | Making the hybrid key the primary to silence it. |
| `encryption: key \`x\` has no private_key on this instance` | This instance only seals (public key only): open on an instance with `…__PRIVATE_KEY`. | Copying the private key to every instance. |
| `pagination: endpoints take a \`PageRequest\`, but no key seals their cursors` | `openssl rand -base64 32` into `PHURAX_PAGINATION__KEYS__P1` (secret store), the same value on every instance. | A key in `phurax.toml`; one key per instance (cursors then fail on the others). |
| `pagination: pagination.keys.<id> … is not 32 bytes of base64` | Create the key again with `openssl rand -base64 32`; the value was cut or is a password. | Padding a short password to 32 characters. |
| `pagination: several keys: set [pagination] current` / `current = "x" has no key` | Set `current` to the newest key and keep the older ones until `ttl_secs` passed. | Deleting the old key at once: every open cursor turns into a 400. |
| `invalid or expired cursor` (400) | The client starts again without `cursor`. Cursors only work on the endpoint and for the user and tenant that got them, until `ttl_secs`. | Raising `ttl_secs` to hours or days to hide it; building cursors yourself. |
| `a sealed value does not open` (500, reason in the log) | Open with the same context as `seal`; keep old keys configured until values are resealed. | — |
| `#[tasks] needs the \`tasks\` feature of phurax and a database with transactions` | `cargo-phurax add tasks` and a database feature other than `cassandra`. | `tokio::spawn` after the commit (lost on a restart, never retried). |
| `a #[task] takes one argument` / `only traits defined in the current crate can be implemented` for a `#[task]` | Wrap the data in a struct of your crate with `#[derive(Serialize, Deserialize)]`; it names the task. | — |
| `the trait bound \`X: Task\` is not satisfied` on `enqueue` | `X` has no `#[task]` method: add one in a `#[tasks]` block, or enqueue the right type. | — |
| `#[graphql] needs the \`graphql\` feature` | `cargo-phurax add graphql`. | Removing `#[graphql]` and writing a hand-made `/graphql` endpoint. |

## Start errors

A start error is a `configuration error:` line that names the key or environment variable.

| Situation | Fix |
|---|---|
| `ag_ui.agents: there is no #[agent] named \`X\`` | List agents by their type name (`agents = ["OrderAgent"]`), as for `[a2a.agents]`. |
| `a2a: url is missing` | Set `[a2a] url` to the public base URL of the application (behind the ingress), so the cards name the right endpoints. |
| `a2a: agents.<Agent>.description is missing` | Write what the agent does for other agents. Don't paste its instructions: they are the system prompt and stay private. |
| `mcp_clients.<name>: tools is empty` | List exactly the tools the agents need (`tools = ["search_tickets"]`). Don't list every tool the server has: each one is something a manipulated model can call. |
| `#[agent] …: the MCP server \`x\` is not configured` | Add `[mcp_clients.x]` with `client` (a `[rest_clients]` entry) and `tools`. |
| `mcp_clients.<name>: neither roles nor as_user is set … (callers have tenants: …)` (prod; same for `a2a_clients`) | Give the server `roles = ["…"]`, or `as_user = true` so each user calls it with an exchanged token. `any_caller = true` only if every caller of every tenant may use it with the application's identity. |
| `http.load_shedding.max_in_flight = … is where the adaptive limit starts` / `set min_limit …` / `queue_ms … at most 10000` | Keep `min_limit <= max_in_flight <= max_limit` and a short `queue_ms` (50). A long queue is the overload load shedding avoids. |
| A key is missing | Add it to `phurax.toml`, or set `PHURAX_SECTION__KEY`. Secrets only by environment or `[secrets]`. |
| `prod` refuses to start (issuer not https, no audience, plaintext broker, …) | Set the value it asks for. These checks exist so that an unsafe configuration cannot reach production; do not switch profiles to avoid them. |
| No Docker in `dev` or `test` | Dev Services need Docker. Start it, or set the URL of an existing database (`PHURAX_DB__URL`, …). Tests of services with `oidc` need no Keycloak: `Phurax::builder().without("oidc").extension(TestIdentity)`. |
| A test starts without the values of phurax.toml | `.config(…)` replaces phurax.toml. Use `.set("section.key", value)` to change single keys instead. |
| A job is named in `[scheduler.jobs.<name>]` but does not exist | The key must be the job's name (method name unless `name = "…"`). |
| A certificate error towards the identity provider, Vault or an internal API | Name the internal authority once: `[network] ca_certs = ["/path/root-ca.pem"]`. Never turn certificate checks off. |
| The identity provider or a partner API is only reachable through a proxy | `[network] proxy = "http://host:port"`; a REST client also needs `proxy = true` and a `base_url`. Setting `HTTP_PROXY` does nothing for REST clients, on purpose. |
| Users have the right directory groups but get `403` | The token carries group ids, not role names: map them in `[auth.oidc.role_mapping]`. With a mapping only mapped values grant roles. |
| Users of a further identity provider get `403` | `[auth.oidc.issuers.<name>]` grants no roles or permissions of its own: map them in `[auth.oidc.issuers.<name>.role_mapping]`. `trust_roles = true` only when that provider's admins may hand out this application's roles. |
| `` `auth.oidc.issuers.<name>.permissions_claim` would take permissions from another identity provider's tokens `` | Remove `permissions_claim` there, or set `trust_roles = true` under the issuer if its admins are trusted with this application's permissions. |
| `app.name (or app.namespace) must be set in prod when Redis is used` | Set `[app] name = "orders"` (or `PHURAX_APP__NAME`); staging and prod on one Redis need two values. |
| `app.store_secret must be at least 32 bytes` | `PHURAX_APP__STORE_SECRET=$(openssl rand -base64 48)`, the same on every instance. |
| `app.store_secret is not set: sessions, passkeys and WebSocket tickets in Redis …` (prod) | Set `PHURAX_APP__STORE_SECRET` (32+ bytes, the same on every instance), or `app.allow_store_without_secret = true` for a Redis only this application can write. |
| `app.store_secret is not set: idempotency records (http.idempotency.store = "redis") …` (prod) | Set `PHURAX_APP__STORE_SECRET` (32+ bytes, the same on every instance), or `app.allow_store_without_secret = true` for a Redis only this application can write. Without the secret, `#[cached(store = "redis")]` caches stay off and log an error. |
| `app.store_secret is not set: llm.approvals.store = "redis" …` (prod) | Set `PHURAX_APP__STORE_SECRET` (32+ bytes, the same on every instance), or keep paused runs in `[llm.approvals] store = "memory"`. |
| `mcp.resource is missing` (prod with OIDC) | Set `[mcp] resource` to the public URL of the MCP endpoint, e.g. `"https://api.example.com/mcp"`. |
| `grpc.max_health_watchers and max_health_watchers_per_client must be at least 1` | Use a positive number (defaults 100 and a tenth of it). To turn gRPC Health off, set `[grpc] health = false`. |
| Dev Service images cannot be pulled | `[devservices] registry = "registry.corp/mirror"`, or one image with `[devservices.<name>] image`. |
| `db.url is not a valid … URL` | Use the form the message names for the enabled database (`postgres://`, `mysql://`, `sqlite://`, `mssql://`, `oracle://`, `mongodb://`, `cassandra://`). The feature chooses the driver, not the URL. |
| `cannot load the Oracle Instant Client` (DPI-1047) | Install the Oracle Instant Client on the machine and in the container image, then set `db.oracle.lib_dir` (`PHURAX_DB__ORACLE__LIB_DIR`) or `LD_LIBRARY_PATH`. |
| Cassandra: the primary key of a table is not supported | Use `PRIMARY KEY (id)` or `PRIMARY KEY ((tenant), id)`, as the message says. |
| `llm.purposes.<name>: description is missing` / `risk = "high" needs an owner` | Write what the model is used for and who answers for it: it is the AI register. Do not pick a lower risk class to skip the owner. |
| `every LLM request must name its use` / `the AI use … is not declared` (500 at the call) | Add `.purpose("name")` to the `Chat` and declare `[llm.purposes.name]` with a description, the models, roles and `personal_data` it needs. |
| `#[agent] X: the tool … does not exist` / `name its use` | The tool name is the `#[tool]` method name (or its `name = "…"`); the use is a key of `[llm.purposes]`. | Removing the purpose, or `require_purpose = false`, to start. |
| `knowledge needs an embedding model` / `llm.embedding: … is an Anthropic model` | Add an embedding model (`provider = "voyage"` or `"openai"`; `"mock"` in tests) and `[llm] embedding = "<name>"`. | — |
| `knowledge.index = "hnsw" needs pgvector 0.8 or later` | `ALTER EXTENSION vector UPDATE` on a server with pgvector 0.8+ (dev: `pgvector/pgvector:pg17`). | `index = "exact"` on a large corpus: every search compares every candidate. |
| `knowledge.index = "hnsw" indexes vectors of up to 2000 dimensions` | `[llm.models.<name>] dimensions = 1024` (or another size the model offers). | `index = "exact"` only because of this, on a large corpus. |
| `knowledge.store = "postgres" needs the pgvector extension` | Use a PostgreSQL with pgvector; in dev `devservices.postgres.image = "pgvector/pgvector:pg17"`. | `store = "memory"` in production: it is lost on restart. |
| `tasks: … are both named \`x\`` | Two `#[task]` methods share a name: `#[task(name = "…")]` on one. Renaming a task strands its pending rows: keep the old name with `name = "…"`. | — |
| `graphql: two different types are named \`X\`` | Two Rust types share a name across modules: `#[schemars(rename = "OrderLine")]` on one. | Merging the two types into one. |
| `graphql: field \`a-b\` of \`X\` is not a GraphQL name` / `the type name … is not allowed` | `#[serde(rename = "aB")]` on the field (letters, digits, `_`); rename types called `Query`, `Mutation`, `String`, `Int`, `Long`, `JSON`. | — |
| `graphql: a schema needs at least one #[query]` | Add a `#[query]` (GraphQL has no schema with mutations only). | A dummy query that returns internal data. |
| `migration … was previously applied but is missing` / checksum changed | Never edit or delete an applied migration; add a new one. In dev, remove the Dev Service container to start over. |

## Responses that surprise

| Response | Reason |
|---|---|
| Tool result `this tool asks the client (elicitation/create): call it with Accept: …text/event-stream` | The client must accept `text/event-stream` for tools that take `Ask`. |
| `Ask::user: \`password\` looks like a secret` (in the log, error id to the agent) | Don't ask for credentials through elicitation. Use OAuth (token exchange) or the client's own settings. |
| `on_behalf_of needs [rest_clients.<name>.token_exchange]` | The client has no `token_exchange`, and the caller's own token is never forwarded. Configure `token_exchange` (the identity provider must allow token exchange for your client id); don't send the caller's token with `.bearer_auth(…)`: it was issued for your service, not that one. |
| `token_exchange calls as a user: add .on_behalf_of(&principal)` | A client with only `token_exchange` does not call anonymously. Pass `.on_behalf_of(&principal)`, or add `oauth2` for calls as the application. |
| `403 … this caller cannot be represented` | The caller logged in with an API key or a test identity and has no token to exchange. Call as the application (`oauth2`) if the target allows it. |
| `401` on an endpoint you expected to be open | It has an access rule other than `#[permit_all]`; send a token (tests: the `x-phurax-test-user` header). |
| `403` with a valid login | The role or permission is missing. Permissions come from `[auth.permissions]` (role → permissions) and the token. |
| `422` with `errors: [{field, code, message}]` | Validation refused the input. The fields name what to change. |
| `422 invalid JSON body`, `400 malformed JSON body` | The body has the wrong shape (a missing or mistyped field), or is not JSON. |
| `403` from `principal.authorize(…)` | The `Policy` said no; the audit log has a `policy denied` line with its name. |
| `403 the link is invalid or has expired` | A `#[signed_url]` link was changed, expired, made with a key no longer configured, or used on another path; the audit log line `signed_url.refused` has the reason. Make a new link; a proxy that re-encodes the path or query breaks links too. |
| `500` with only an `error_id` | An internal error. The message is in the server log under that id, on purpose. |
| `503 the request took too long` | The handler exceeded `http.request_timeout_secs`. |
| `403 log in again to add a passkey` | The last identity-provider login is older than `[auth.passkeys] register_max_auth_age_secs`. Send the user to `/auth/login?reauth=true&return_to=…`, then register. |
| `400 the query has N root fields (aliases included)` (GraphQL) | The request runs more root fields than `[graphql] max_root_fields` (20) or `max_root_mutations` (10); aliases and fragments count. Split the request. |
| `413` from an `#[idempotent]` upload endpoint | The body is read up to `[http.idempotency] max_request_bytes` (default `http.max_body_bytes`) to fingerprint it: raise it for that endpoint's size. |
| `503 the idempotency store is full` (memory store, with `Retry-After`) | Every place is held by a kept key (completed or running); kept keys are never evicted before their ttl, so new keys wait until one expires. Requests without a key and retries of kept keys still work. Use `store = "redis"` (shared), or raise `max_entries`/`max_memory_bytes` (each key counts its response plus 256 bytes). |
| `429` with `Retry-After` for a new `Idempotency-Key` (memory store) | This caller (subject and tenant, or client address / IPv6 network) holds `max_entries_per_caller` keys or `max_memory_bytes_per_caller` bytes (a hundredth of the store each, at least 100 keys and 64 KiB) within their ttl, or the anonymous clients of its network (IPv6 `/48`, IPv4 `/24`) hold a tenth together; its new keys wait until one expires. Raise the per-caller limits (an integration with many idempotent requests a day), shorten `ttl_secs`, or use `store = "redis"`. |
| `401` for a token issued to the application's own login client (no `nonce`) | The token's `aud` is in `[auth.oidc] id_token_clients` (default the `[auth.session] client_id`) and it carries no access-token claim (`scope`, `scp`, `client_id`, …), so it is taken as an ID token. Send the access token, or give the API its own audience; `id_token_clients = []` only if the identity provider issues such minimal access tokens. |
| `401`, debug log `algorithm RS256 is not accepted: post_quantum = "require" takes only ML-DSA signatures` | The identity provider still signs with a classical algorithm. Switch its signing key to ML-DSA, or set `post_quantum = "allow"` for that provider until it can. |
| `401`, debug log `DPoP proof: algorithm ES256 is not accepted: auth.dpop.post_quantum = "require" takes only ML-DSA signatures` | This client still has a classical key. Give it an ML-DSA key and get its tokens bound to it, or set `[auth.dpop] post_quantum = "allow"` until every client has one. | `[auth.dpop] mode = "allow"` with unbound tokens: a stolen one then works for anyone. |
| `` `auth.oidc.id_token_clients` must be set outside dev/test `` | List the client ids of apps whose ID tokens carry the API's audience, or set `id_token_clients = []` if there are none (per provider, also under `[auth.oidc.issuers.<name>]`). Better: give the API its own audience. |
| WebSockets, WebTransport sessions or SSE streams close every few minutes | They end at `principal.revalidate_at()`: with a browser session (passkey or identity-provider login) within 5 minutes, with an API key within 15 minutes (and any token at its `exp`), so a logout or revocation takes effect. Reconnect in the client (`EventSource` does it itself). |
| A quiet WebTransport session or an HTTP/3 upload/download closes after 30 s | `[server.http3] idle_timeout_secs` (30) also closes a session that moves no data and ends a request whose body or response makes no progress, PINGs or not. Send a datagram as a heartbeat, or raise `idle_timeout_secs` (at most 600) for slow clients. |
| `409 … its response could not be kept (too large, or no room in the store)` (`#[idempotent]`) | The first request ran, but its response was larger than `max_response_bytes` or than what was left of the caller's `max_memory_bytes_per_caller` (a hundredth of the memory store), so it was sent once and not kept. Return an id and let the client `GET` the rest, or raise the limits. |
| `403 the Dev UI only answers clients on this machine (… HTTP/1.1 or newer, not through a proxy)` | Open it from this machine over HTTP/1.1 or newer, without a proxy: HTTP/1.0 (nginx's default towards upstreams), forwarding headers and peers in `http.rate_limit.trusted_proxies` are refused. `[devui] allow_remote = true` for a dev container. |
| Messaging health check: `` consumer stopped: the failed message at … could not be published to `<topic>.dlq` `` | Kafka could not write the dead letter `messaging.dead_letter_retries` (12) times and stopped the consumer without committing. Make the dead-letter topic writable (ACLs, topic exists), then restart. |
| `503 the service is overloaded` (with `Retry-After`) | More requests were in flight than `[http.load_shedding]` allows. Make the handlers faster or raise `max_in_flight`/`max_limit` after measuring; don't switch `mode = "off"` to hide an overload. |
| `428 this request must be conditional` | The endpoint checks `IfMatch`: GET the resource first and send its `ETag` as `If-Match`. Use `check_if_present` only if blind overwrites are acceptable. |
| `412 the resource has changed since it was read` | Another client updated it (or `If-Match` was weak or malformed). GET it again, reapply the change, retry with the new ETag. |
| `304` with an empty body | The client sent `If-None-Match` with the current ETag: reuse its cached copy. `[http.etags] enabled = false` turns this off. |
| `403 not allowed to use the AI use …` | The caller lacks the purpose's `roles` or `permissions`, or the `Chat` has no `.on_behalf_of(&principal)`. |
| `400 the text contains personal data …` | The purpose has `personal_data = "block"`. Ask the user to remove it; `allow` only with a processing agreement. |
| `429` from an LLM call | The tenant's daily token budget (`[llm.budget]`) or the purpose's `tokens_per_day` is used up. |
| An agent answers "unknown tool" or never calls a tool | The caller does not pass the tool's access rule, so it was not offered. Give the caller the role, do not loosen the tool's rule. |
| `500` from an agent: `found no answer within N steps` | The model kept calling tools. Sharpen the instructions or raise `max_steps`. |
| `403` from `approve`: `cannot be approved by the caller` / `needs one of the roles` | Another person with an `approvers` role, in the caller's tenant, decides; don't give the caller the approver role. |
| `409` from `approve`/`reject`: `the login of … has ended (credential revoked or logged out)` | The caller's token expired, its API key was revoked or expired, or its session was logged out, timed out or lost its passkey since the call was paused; the run is discarded. With `auth.session.store = "memory"` and several instances a session from another instance counts as ended: use a shared session store. The caller asks again. |
| `409` from `approve`/`reject`: `cannot check whether the API key (or session) of … still holds` | The `Llm` was built outside the application, or without the API-key or session extension, so nothing can check the caller's credential; the call keeps waiting. Build it through the application with those extensions. |
| `404` from `approve`/`reject`: `no tool call waits for approval` | It was decided already, expired (`[llm.approvals] ttl_secs`), or another agent's; with several instances use `[llm.approvals] store = "redis"`. |
| `approve`/`reject` return an empty `text`; `404` from `approval_reply`: `no answer of an approved run waits under this id` | The answer belongs to the caller, never the approver: fetch it with `agent.approval_reply(&principal, &id)` as the caller (same subject and tenant), once, after the decision and within `ttl_secs`. |
| Agent says `an automatic review refused this call` | The reviewer found the call does not follow from the request or breaks the policy. Sharpen `[llm.approvals.policies]`, or name `approvers` so unclear cases go to a person; check the audit event `agent.auto_approval`. |
| `llm.approvals.store = "redis" needs …` | `cargo-phurax add redis` and `[redis] url`, or `store = "memory"` on a single instance. |
| `document … says nobody may read it` | Say who may: `.roles([..])`, `.permissions([..])` or `.public()`, and `.tenant(&t)` for tenant documents. | `.public()` for internal documents. |
| `eval: … unknown field` / `eval: case … no checks, so it would always pass` | Use the check names of the test set (`contains`, `not_contains`, `matches`, `tools`, `not_tools`, `max_tool_calls`, `cites`, `not_cites`, `status`, `judge`); give every case at least one. | A check that is always true, such as `not_contains = ["zzz"]`. |
| `PHURAX_EVAL_BASELINE: eval: … is not a report written by PHURAX_EVAL_DIR` | Point `PHURAX_EVAL_BASELINE` at a directory of reports from an earlier run (`<set>.json`, unchanged), or restore them again. | Deleting the variable to hide the failure. |
| `eval …: case … has a judge rubric: pass the gateway with EvalSet::judge(llm)` | `.judge(llm)` on the set, and `[judge] model` and `purpose` (declared under `[llm.purposes]`) in the test set. | Removing the rubric. |
| `FAILED <case>` … `judge: the answer contains text aimed at a model` | The answer carries prompt-injection phrases: find where they come from (a tool result, a document, the prompt). | Loosening the rubric or `min_score`. |
| `400 document … looks like a prompt injection` | Check the document; it may try to steer answers. `[knowledge] injection = "allow"` only for trusted sources. | — |
| `Knowledge` answers "I found nothing …" | No passage the caller may read is similar enough: check the document's readers and tenant, or lower `min_score`. | Making documents public. |
| `503 calls to language models are switched off` / `… is out of service` | The kill switch (`Llm::set_enabled`, `[llm] enabled`) or every allowed model is off. |
| `grpc.reflection = "authenticated" needs authentication` | Enable `oidc` (or `security` with API keys), or set `reflection = "off"`. | `reflection = "public"` in prod. |
| grpcurl: `server does not support the reflection API` | Reflection is off in prod by default: `[grpc] reflection = "authenticated"` (send a token with `-H "authorization: Bearer …"`), or use the `.proto` files from `cargo-phurax proto`. | `reflection = "public"` in prod. |
| `415` or `505` on a gRPC method | The call was not `application/grpc` over HTTP/2. |
| `server.tls needs cert_file and key_file (PEM)` | Point both at the PEM files (a Kubernetes TLS secret, or `cargo-phurax pki issue <name>`). | — |
| `server.tls.client_auth needs client_ca_file` / `auth.mtls needs [server.tls] with client_ca_file and client_auth` | Add the CA that issues client certificates (`pki/ca.crt` from `cargo-phurax pki ca`) and `client_auth = "require"`. | `client_auth = "none"` with `[auth.mtls]`. |
| `auth.mtls.clients.<key>.name: a DNS name or IP address …` | Use the DNS name in the client certificate's subject alternative names, no wildcard. | — |
| `401` for a service calling with a client certificate | The certificate names no `[auth.mtls.clients]` entry (see the `phurax::audit` warning), or the request also carries a token or API key, which wins. Add the client with its roles. | `#[permit_all]` on the endpoint. |
| TLS handshake fails: `certificate unknown` / `UnknownIssuer` | The client certificate is not from `client_ca_file`, or the client does not trust the server's CA (`[rest_clients.<name>.tls] ca_cert`). | Turning off certificate verification. |
| `Erasure keeps subject keys in the database` | Enable a database feature and configure `db.url`. | — |
| `erasure: the [encryption] primary key cannot open values on this instance` | Give this instance the `private_key` (or use an AES `key`): subject keys are opened to seal. | — |
| `erasure: the subject id has 1 to 200 bytes …` | Use an opaque id (customer number, UUID). | E-mail addresses as subject ids. |
| `Erasure::open` returns `None` | The subject was erased; show the data as deleted. | Recreating the old data. |
| `aibom`: `no risk class: set [llm.purposes.<name>] risk = …` | Classify the use: `minimal`, `limited` (people talk to it or see its output) or `high` (decisions about people: credit, hiring, education, essential services …); ask the owner when unsure. | Setting `minimal` to pass the check. |
| `aibom`: `a high-risk use needs records that cannot be altered unnoticed` | `cargo-phurax add audit-trail` and keep the logs at least six months. | Lowering the risk class. |
| `aibom`: `calls may name no declared use` | Declare every use in `[llm.purposes]` and pass `.purpose("…")` on each call. | `require_purpose = false`. |
| `aibom`: `an agent with tools runs under no declared use` | `#[agent(purpose = "…", …)]`. | — |
| `third-parties`: `who provides it? add [third_parties."host"]` | Describe the host: `provider`, and `critical = true` with `contract` and `exit_plan` if the application cannot work without it. | Leaving it out of the configuration to pass the check. |
| `data-map`: `returns <Type>.<field>, classified secret` | Return a view type without the credential (`UserView` without `password_hash`). | Reclassifying the field as `personal`. |
| `data-map`: `personal data without a retention period` | Ask how long it is needed; `#[data(retention = "…")]` on the struct or field, and delete or anonymize after it (`#[every]` job). | — |
| `data-map`: `is sensitive and stored in plain text` | Seal it with `Encryption::seal` (or `Erasure` per person) and mark it `#[data(sensitive, encrypted)]`. | Marking `encrypted` without sealing. |
| `third-parties`: `connects without encryption` | Use the TLS scheme of the URL (`https`, `rediss`, `tls`, `smtps`). | — |
| `threat-model`: `N open threat(s) rated high` | Apply the fix the threat names (`#[rate_limit(per_minute = …)]` or `[http.rate_limit] requests_per_minute`, an access rule on the tool, `#[agent(approve = ["…"])]`, a TLS scheme, removing active content from `[http.uploads] allowed_types`). | `#[permit_all]` removed by making the endpoint `#[authenticated]` only to pass the check when it must stay public; editing the generated file. |
| `threat-model`: `this version of phurax reports no hardening settings` | Update the `phurax` dependency to the version of `cargo-phurax`. | — |
| `api-diff`: `N change(s) widen access or break clients` | Undo what was not intended (a `#[permit_all]`, an added role, a dropped `#[rate_limit]` or `#[audited]`, a new required field). If it is intended, ask the owner and add `[api_diff.accept] "<id>#<digest>" = "reason"` (the key exactly as the report prints it). | Accepting a `security:` change without the owner; saving a new baseline to make the check pass. |
| `api-diff`: `[api_diff.accept] "…" has the short 32-bit digest of an older cargo-phurax` | Review the change again, then accept it under the 32-digit key the message prints. | Copying the new key without looking at the change. |
| `` an [alias] phurax in … shadows `cargo phurax` `` | The checkout's `.cargo/config.toml` redirects `cargo phurax`. Run the installed binary directly (`cargo-phurax audit`, `cargo-phurax pki ca`) and remove the alias if it is not yours. | Running `cargo phurax …` in that checkout anyway. |
| `api-diff`: `… is not an api-diff snapshot` / `cannot read …` | `cargo-phurax api-diff --save api-baseline.json` on the released version, commit the file. | — |

# Phurax errors and their fixes

Every Phurax error says what to add. This page adds the judgement: which fix is right, and which
one only silences the message.

## Compile errors

| Message (start) | Right fix | Wrong fix |
|---|---|---|
| `endpoint … declares no access rule` (also `RPC …`, `tool …`) | Add the rule the feature needs: `#[permissions_allowed("res:action")]`, `#[roles_allowed("role")]` or `#[authenticated]`. Ask the user if it is unclear. | `#[permit_all]` to get past the compiler. |
| `only one of #[permit_all], #[authenticated], …` | Keep one rule. Two conditions: use a permission that both roles are granted, or check the resource with a `Policy`. | — |
| `#[authenticated], #[roles_allowed] and #[permissions_allowed] need an authentication mechanism` | `cargo phurax add oidc`, once per project. Tests then leave it out with `.without("oidc")` and use `TestIdentity` (recipe `api_test.rs`). | Changing the rule to `#[permit_all]`. |
| `a required permission is a concrete name` | Require `documents:read`; grant `documents:*` in `[auth.permissions]`. | — |
| `` `X` cannot be injected `` | Put `#[service]` (or `#[config("section")]`) on `X`, or remove `#[inject]` so the field uses `Default`. | — |
| `path … has the placeholder {id}, but … has no parameter named id` | Name the parameter like the placeholder. | — |
| `endpoint methods take &self` | Keep state in an injected service behind a lock, or in the database. | — |
| `… needs the X feature of phurax (cargo phurax add X)` | Run the command it names. | Adding the crate behind the feature as a dependency of your own. |
| `#[consumer] needs a message broker` | `cargo phurax add nats` (or `kafka`). | — |
| `invalid topic` | Letters, digits, `.`, `_`, `-`; one topic per `#[incoming]`. No wildcards. | — |
| `field … has no field number: add #[tag(N)]` | Give every field of a `#[grpc_message]` its number. Never change or reuse a number once clients exist. | — |
| `protobuf has no such integer` | `i32`, `i64`, `u32` or `u64`. | — |
| `` `X` is not a gRPC message `` | `#[grpc_message]` on the struct, above `#[derive(…)]`. | — |
| `#[cached] does not key by Principal` | Pass what the result depends on: the subject as `String`, a `Tenant`. | — |
| `#[retry] needs a function returning Result<T>` | Return `Result<T>`; only failures are retried. | — |
| `not a duration` | `500ms`, `30s`, `5m`, `1h30m`, `1d`. | — |
| `unknown validation rule` | Use one of the rules the message lists. | — |
| A method of `repo` does not exist on an entity with `#[tenant]` | Call it on `repo.tenant(&tenant)`. | Removing `#[tenant]`. |

## Start errors

A start error is a `configuration error:` line that names the key or environment variable.

| Situation | Fix |
|---|---|
| A key is missing | Add it to `phurax.toml`, or set `PHURAX_SECTION__KEY`. Secrets only by environment or `[secrets]`. |
| `prod` refuses to start (issuer not https, no audience, plaintext broker, …) | Set the value it asks for. These checks exist so that an unsafe configuration cannot reach production; do not switch profiles to avoid them. |
| No Docker in `dev` or `test` | Dev Services need Docker. Start it, or set the URL of an existing database (`PHURAX_DB__URL`, …). Tests of services with `oidc` need no Keycloak: `Phurax::builder().without("oidc").extension(TestIdentity)`. |
| A test starts without the values of phurax.toml | `.config(…)` replaces phurax.toml. Use `.set("section.key", value)` to change single keys instead. |
| A job is named in `[scheduler.jobs.<name>]` but does not exist | The key must be the job's name (method name unless `name = "…"`). |
| A certificate error towards the identity provider, Vault or an internal API | Name the internal authority once: `[network] ca_certs = ["/path/root-ca.pem"]`. Never turn certificate checks off. |
| The identity provider or a partner API is only reachable through a proxy | `[network] proxy = "http://host:port"`; a REST client also needs `proxy = true` and a `base_url`. Setting `HTTP_PROXY` does nothing for REST clients, on purpose. |
| Users have the right directory groups but get `403` | The token carries group ids, not role names: map them in `[auth.oidc.role_mapping]`. With a mapping only mapped values grant roles. |
| Dev Service images cannot be pulled | `[devservices] registry = "registry.corp/mirror"`, or one image with `[devservices.<name>] image`. |

## Responses that surprise

| Response | Reason |
|---|---|
| `401` on an endpoint you expected to be open | It has an access rule other than `#[permit_all]`; send a token (tests: the `x-phurax-test-user` header). |
| `403` with a valid login | The role or permission is missing. Permissions come from `[auth.permissions]` (role → permissions) and the token. |
| `422` with `errors: [{field, code, message}]` | Validation refused the input. The fields name what to change. |
| `422 invalid JSON body`, `400 malformed JSON body` | The body has the wrong shape (a missing or mistyped field), or is not JSON. |
| `403` from `principal.authorize(…)` | The `Policy` said no; the audit log has a `policy denied` line with its name. |
| `500` with only an `error_id` | An internal error. The message is in the server log under that id, on purpose. |
| `503 the request took too long` | The handler exceeded `http.request_timeout_secs`. |
| `415` or `505` on a gRPC method | The call was not `application/grpc` over HTTP/2. |

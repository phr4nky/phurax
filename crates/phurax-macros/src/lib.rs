//! Procedural macros of Phurax. Use them through the `phurax` crate
//! (`use phurax::prelude::*;`); the generated code refers to `::phurax`.

use proc_macro::TokenStream;

// REST clients: #[rest_client("name")].
mod rest_client;

mod agent;
mod application;
mod cached;
mod classified;
mod consumer;
mod controller;
mod deprecation;
mod entity;
mod graphql;
mod middleware;
mod scheduled;
mod service;
mod tasks;
mod tools;
mod util;
mod validate;

// Fault tolerance: #[retry], #[timeout], #[circuit_breaker].
mod fault;

// gRPC: #[grpc("package.Service")], #[rpc], #[grpc_message], #[grpc_enum], #[grpc_oneof].
mod grpc;

/// Turns `async fn main()` into a Phurax application entry point with a
/// multi-threaded Tokio runtime.
#[proc_macro_attribute]
pub fn application(attr: TokenStream, item: TokenStream) -> TokenStream {
    application::expand(attr.into(), item.into(), false)
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Like `#[tokio::test]`, for tests of Phurax applications.
#[proc_macro_attribute]
pub fn test(attr: TokenStream, item: TokenStream) -> TokenStream {
    application::expand(attr.into(), item.into(), true)
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Makes a struct an injectable singleton. Fields marked `#[inject]` are
/// resolved from the container, fields marked `#[config("key")]` from the
/// configuration, all others use `Default`.
#[proc_macro_attribute]
pub fn service(attr: TokenStream, item: TokenStream) -> TokenStream {
    service::expand_service(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Binds a configuration section to a struct: `#[config("app.mail")]`.
#[proc_macro_attribute]
pub fn config(attr: TokenStream, item: TokenStream) -> TokenStream {
    service::expand_config(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Exposes the methods of a `#[service]` as REST endpoints:
/// `#[controller("/api/users")] impl UserService { … }`.
#[proc_macro_attribute]
pub fn controller(attr: TokenStream, item: TokenStream) -> TokenStream {
    controller::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Marks an impl block whose `#[every("30s")]` / `#[cron("0 3 * * *")]`
/// methods run on a schedule. Methods: `async fn job(&self) -> Result<()>`.
/// Options: `#[every("1h", delay = "10s", name = "…")]`, `#[cron("…", name = "…")]`.
#[proc_macro_attribute]
pub fn scheduled(attr: TokenStream, item: TokenStream) -> TokenStream {
    scheduled::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Marks an impl block whose `#[incoming("topic")]` methods consume
/// messages (features `nats` / `kafka`).
#[proc_macro_attribute]
pub fn consumer(attr: TokenStream, item: TokenStream) -> TokenStream {
    consumer::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Consumes a topic: `#[incoming("orders.placed")]` or
/// `#[incoming("orders.placed", group = "billing")]`. Only inside `#[consumer]`.
#[proc_macro_attribute]
pub fn incoming(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item2: proc_macro2::TokenStream = item.into();
    let err = syn::Error::new(
        proc_macro2::Span::call_site(),
        "#[incoming] can only be used on methods inside a #[consumer] impl block",
    )
    .to_compile_error();
    quote::quote!(#err #item2).into()
}

macro_rules! marker_attribute {
    ($($(#[$m:meta])* $name:ident),* $(,)?) => {$(
        $(#[$m])*
        #[proc_macro_attribute]
        pub fn $name(_attr: TokenStream, item: TokenStream) -> TokenStream {
            let msg = concat!("#[", stringify!($name), "] can only be used on methods inside a #[controller] impl block");
            let item2: proc_macro2::TokenStream = item.into();
            let err = syn::Error::new(proc_macro2::Span::call_site(), msg).to_compile_error();
            quote::quote!(#err #item2).into()
        }
    )*};
}

marker_attribute!(
    /// `GET` endpoint inside a `#[controller]`.
    get,
    /// `POST` endpoint inside a `#[controller]`.
    post,
    /// `PUT` endpoint inside a `#[controller]`.
    put,
    /// `PATCH` endpoint inside a `#[controller]`.
    patch,
    /// `DELETE` endpoint inside a `#[controller]`.
    delete,
    /// Endpoint is public (no authentication).
    permit_all,
    /// Endpoint requires an authenticated caller.
    authenticated,
    /// Endpoint requires one of the roles.
    roles_allowed,
    /// Endpoint requires one of the permissions (e.g. `"documents:write"`).
    permissions_allowed,
    /// `GET` endpoint reachable only through a valid signed URL
    /// (`SignedUrls::sign`, feature `signed-urls`): a time-limited link that
    /// needs no token.
    signed_url,
    /// Endpoint emits an audit event per request.
    audited,
    /// Endpoint limit per principal (or client address):
    /// `#[rate_limit(per_minute = 10)]`, also `per_second` and `per_hour`.
    rate_limit,
    /// Idempotent `POST`/`PUT`/`PATCH`/`DELETE` endpoint: a retry with the
    /// same `Idempotency-Key` header gets the stored response instead of
    /// running again. `#[idempotent(required)]` refuses requests without the
    /// header; `ttl_secs = N` (default 86400) keeps responses that long.
    idempotent,
    /// Endpoint (or, after `#[controller]`, every endpoint of the controller)
    /// is deprecated: `#[api_deprecated(since = "2026-12-01", sunset =
    /// "2027-06-30", link = "https://example.com/migrate")]`. Responses carry
    /// the `Deprecation`, `Sunset` and `Link` headers; OpenAPI marks the
    /// operation deprecated.
    api_deprecated,
    /// Middleware for the endpoints of a controller (after `#[controller]`)
    /// or one endpoint: `#[with(Timing, Audit)]`, run in that order.
    with,
);

/// Makes `impl Middleware for Type` (a `#[service]`) middleware around
/// endpoints: `async fn handle(&self, req: Request, next: Next) ->
/// Result<Response>`. `#[middleware(global)]` applies it to every endpoint
/// (`order = N`: lower runs first); otherwise endpoints name it with
/// `#[with(Type)]`. It runs after the access rule and cannot change the
/// caller's principal.
#[proc_macro_attribute]
pub fn middleware(attr: TokenStream, item: TokenStream) -> TokenStream {
    middleware::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Validation rules for request data: `#[validate(length(min = 1, max = 100))]`,
/// `range(min, max)`, `email`, `url`, `pattern = "regex"` (matches anywhere
/// in the value, unanchored: write `^…$` to match the whole value),
/// `not_blank`, `required` (Option), `nested`, `custom = "path::to::fn"`.
/// `Json<T>` and `Query<T>` endpoint parameters are validated before the
/// handler runs.
#[proc_macro_derive(Validate, attributes(validate))]
pub fn derive_validate(item: TokenStream) -> TokenStream {
    validate::expand(item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Classifies the fields of a struct that hold personal, sensitive or secret
/// data: `#[data(personal)]`, `#[data(sensitive)]`, `#[data(secret)]`, with
/// optional `subject` (identifies the person), `encrypted` (stored sealed),
/// `purpose = "…"` and `retention = "30d"` (`d`, `w`, `m`, `y`; on the struct
/// as defaults for its fields). Generates `Debug` (do not derive it too),
/// which prints `[personal]` (…) instead of these values, the OpenAPI
/// extension `x-data-classification` and the entries of `cargo-phurax
/// data-map`.
#[proc_macro_derive(Classified, attributes(data))]
pub fn derive_classified(item: TokenStream) -> TokenStream {
    classified::expand(item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Derives `Entity` (table mapping) and the row mapping for a struct, giving
/// it a ready-made `Repository<T>` with CRUD operations. Mark the primary key
/// with `#[id]` (default: the field `id`) and, for multi-tenant data, the
/// tenant column with `#[tenant]`. Works on every database backend.
#[proc_macro_derive(Entity, attributes(entity, id, tenant))]
pub fn derive_entity(item: TokenStream) -> TokenStream {
    entity::expand(item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Marks an impl block whose `#[tool]`, `#[resource("uri")]` and `#[prompt]`
/// methods are offered to AI agents over MCP (feature `ai`). Each needs an
/// access rule.
#[proc_macro_attribute]
pub fn tools(attr: TokenStream, item: TokenStream) -> TokenStream {
    tools::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Marks an impl block whose `#[task]` methods are durable background tasks
/// (feature `tasks`): `Tasks::enqueue(&mut tx, &arg)` records one in a
/// transaction, run after the commit and retried until it succeeds. Each
/// `#[task]` takes one argument, a struct of this crate, which names it.
#[proc_macro_attribute]
pub fn tasks(attr: TokenStream, item: TokenStream) -> TokenStream {
    tasks::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Marks an impl block whose `#[query]` and `#[mutation]` methods are
/// GraphQL root fields (feature `graphql`). Each needs an access rule;
/// parameters become arguments, `Result<T>` the field type
/// (`T: Serialize + JsonSchema`).
#[proc_macro_attribute]
pub fn graphql(attr: TokenStream, item: TokenStream) -> TokenStream {
    graphql::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// An agent (feature `llm`): a model that calls the named `#[tool]`s, with
/// the caller's rights, until it can answer. The doc comment is its
/// instructions. `#[agent(purpose = "order-support", tools = ["find_order"])]
/// pub struct OrderAgent;` – then `#[inject] agent: OrderAgent` and
/// `self.agent.run(&principal, question)`. Options: `model = "…"`,
/// `max_steps = N` (default 10).
#[proc_macro_attribute]
pub fn agent(attr: TokenStream, item: TokenStream) -> TokenStream {
    agent::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// An injectable REST client configured under `[rest_clients.<name>]`:
/// `#[rest_client("payments")] pub struct PaymentsApi;` – then
/// `#[inject] payments: PaymentsApi` and `self.payments.get_json("/x")`.
#[proc_macro_attribute]
pub fn rest_client(attr: TokenStream, item: TokenStream) -> TokenStream {
    rest_client::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// An MCP tool: `#[tool]`, `#[tool(read_only)]`, `#[tool(destructive)]`,
/// `#[tool(outbound)]` (it sends its arguments out of the application:
/// agents keep personal data a placeholder in them and check them with
/// `[llm] answer_guard`), `#[tool(name = "search")]`. Only inside `#[tools]`.
#[proc_macro_attribute]
pub fn tool(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item2: proc_macro2::TokenStream = item.into();
    let err = syn::Error::new(
        proc_macro2::Span::call_site(),
        "#[tool] can only be used on methods inside a #[tools] impl block",
    )
    .to_compile_error();
    quote::quote!(#err #item2).into()
}

/// Exposes the `#[rpc]` methods of a `#[service]` as a gRPC service (feature
/// `grpc`): `#[grpc("shop.v1.Orders")] impl OrderService { … }`. An RPC is
/// `async fn name(&self, request: Message) -> Result<Message>` with an access
/// rule; its name is the method name in PascalCase.
#[proc_macro_attribute]
pub fn grpc(attr: TokenStream, item: TokenStream) -> TokenStream {
    grpc::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Makes a struct a protobuf message for `#[grpc]` services. Every field
/// needs its field number: `#[tag(1)] pub id: String`. Field types: `String`,
/// `bool`, `i32`, `i64`, `u32`, `u64`, `f32`, `f64`, `Vec<u8>`, another
/// `#[grpc_message]`, a `#[grpc_enum]`, `Option<…>` / `Vec<…>` of these, and
/// `HashMap<K, V>` / `BTreeMap<K, V>` with `String`, `bool` or integer keys.
#[proc_macro_attribute]
pub fn grpc_message(attr: TokenStream, item: TokenStream) -> TokenStream {
    grpc::expand_message(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Makes an enum a protobuf enum for `#[grpc_message]` fields. Every variant
/// has its number, and one is `= 0`: the value of a field that is not set,
/// and of numbers this version does not know.
#[proc_macro_attribute]
pub fn grpc_enum(attr: TokenStream, item: TokenStream) -> TokenStream {
    grpc::expand_enum(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Makes an enum a protobuf `oneof`: at most one of several fields is set.
/// Every variant holds one value and has its field number, `#[tag(N)]`. Use
/// it in a `#[grpc_message]` as `#[oneof] payment: Option<Payment>`.
#[proc_macro_attribute]
pub fn grpc_oneof(attr: TokenStream, item: TokenStream) -> TokenStream {
    grpc::expand_oneof(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// A gRPC method: `#[rpc]` or `#[rpc("MethodName")]`. Only inside `#[grpc]`.
/// `Streaming<Message>` as the request and `Result<ResponseStream<Message>>`
/// as the return type make it a streaming method.
#[proc_macro_attribute]
pub fn rpc(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let item2: proc_macro2::TokenStream = item.into();
    let err = syn::Error::new(
        proc_macro2::Span::call_site(),
        "#[rpc] can only be used on methods inside a #[grpc] impl block",
    )
    .to_compile_error();
    quote::quote!(#err #item2).into()
}

/// Retries a failing `async fn … -> Result<T>` on server errors:
/// `#[retry]`, `#[retry(max = 3, delay = "100ms", backoff = 2.0, max_delay = "10s", jitter = true)]`.
/// Arguments are cloned for every attempt.
#[proc_macro_attribute]
pub fn retry(attr: TokenStream, item: TokenStream) -> TokenStream {
    fault::expand("retry", attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Limits an `async fn … -> Result<T>`: `#[timeout("2s")]`; too slow → `503`.
/// With `#[retry]`, per attempt.
#[proc_macro_attribute]
pub fn timeout(attr: TokenStream, item: TokenStream) -> TokenStream {
    fault::expand("timeout", attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Fails fast with `503` after repeated server errors:
/// `#[circuit_breaker(failures = 5, open_for = "30s")]`.
#[proc_macro_attribute]
pub fn circuit_breaker(attr: TokenStream, item: TokenStream) -> TokenStream {
    fault::expand("circuit_breaker", attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

/// Caches the `Ok` results of an `async fn … -> Result<T>` in memory, keyed
/// by all parameters: `#[cached(ttl = "5m", max = 10_000)]`. See
/// `phurax::cache`.
#[proc_macro_attribute]
pub fn cached(attr: TokenStream, item: TokenStream) -> TokenStream {
    cached::expand(attr.into(), item.into())
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

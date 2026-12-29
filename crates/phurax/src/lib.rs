//! # Phurax
//!
//! A secure-by-design application framework for Rust, inspired by Quarkus.
//!
//! ```no_run
//! use phurax::prelude::*;
//!
//! #[service]
//! struct Greeter;
//!
//! #[controller("/hello")]
//! impl Greeter {
//!     /// Says hello.
//!     #[get("/{name}")]
//!     #[permit_all]
//!     async fn hello(&self, name: String) -> Result<String> {
//!         Ok(format!("Hello, {name}!"))
//!     }
//! }
//!
//! #[application]
//! async fn main() {
//!     Phurax::run().await;
//! }
//! ```
//!
//! See `docs/` in the repository for the full guide.

// The standard gRPC services use the crate's own macros, which name `::phurax`.
extern crate self as phurax;

mod app;
#[cfg(phurax_has_db)]
pub mod cluster_lock;
pub mod crypto;
pub mod data;
mod devui;
pub mod fault;
#[cfg(feature = "grpc")]
pub mod grpc_std;
mod introspect;
mod namespace;
#[cfg(feature = "testing")]
pub mod testing;
pub mod third_parties;

pub use app::{App, Phurax, PhuraxBuilder};

pub use phurax_core as core;
pub use phurax_core::{
    Config, Error, Policy, Principal, Profile, RequestId, Result, Secret, Secrets, SignedUrlGrant,
    Tenant,
};
/// In-memory caching of results: `#[cached(ttl = "5m")]`.
pub use phurax_macros::cached;

pub mod cache;
pub use phurax_macros::{
    api_deprecated, application, audited, authenticated, config, controller, delete, get,
    idempotent, patch, permissions_allowed, permit_all, post, put, rate_limit, roles_allowed,
    service, signed_url, test,
};
/// Fault tolerance: `#[retry]`, `#[timeout]`, `#[circuit_breaker]`.
pub use phurax_macros::{circuit_breaker, retry, timeout};
pub use phurax_web as web;
/// Disclosure of AI-generated content: [`AiGenerated`] responses carry the
/// `AI-Disclosure` header (see [`web::disclosure`]).
pub use phurax_web::{AiGenerated, AiMode, Disclosure};
pub use phurax_web::{Created, ETag, IfMatch, NoContent, Tagged};

/// Middleware around endpoints: `#[middleware]` on `impl Middleware for
/// Type`, `#[with(Type)]` on a controller or endpoint.
pub mod middleware {
    pub use phurax_core::RequestId;
    pub use phurax_http::response::{IntoResponse, Response};
    #[doc(hidden)]
    pub use phurax_web::middleware::{__global, __run, GlobalChain, MiddlewareRegistration};
    pub use phurax_web::middleware::{Middleware, Next, Request, global_names, principal};
}
pub use phurax_macros::{middleware, with};

/// AI security: MCP tools, prompt-injection guards (feature `ai`).
#[cfg(feature = "ai")]
pub use phurax_ai as ai;
/// Knowledge (feature `knowledge`): [`knowledge::Knowledge`],
/// [`knowledge::Document`].
#[cfg(feature = "knowledge")]
pub use phurax_knowledge as knowledge;
/// The LLM gateway (feature `llm`): [`llm::Llm`], [`llm::Chat`], agents
/// ([`llm::Agent`], `#[agent]`).
#[cfg(feature = "llm")]
pub use phurax_llm as llm;
pub use phurax_macros::{agent, tool, tools};

/// Data classification: `#[derive(Classified)]` with `#[data(personal)]`,
/// `#[data(sensitive)]`, `#[data(secret)]` on fields (see [`data`]).
pub use phurax_core::data::Classified;
pub use phurax_core::validate::{FieldError, Validate};
/// The HTTP layer, for what `#[controller]` does not cover: own routes and
/// middleware of an [`Extension`](crate::core::Extension), extractors, responses.
pub use phurax_http as http;
/// Request extractors and response types.
pub use phurax_http::{Json, extract::Query};
pub use phurax_macros::Classified;
pub use phurax_macros::Validate;

/// Persistence: `Db`, `Entity`, `Repository<T>` on Cassandra/ScyllaDB.
#[cfg(phurax_db = "cassandra")]
pub use phurax_cassandra as db;
#[cfg(phurax_has_db)]
pub use phurax_macros::Entity;
/// Persistence: `Db`, `Entity`, `Repository<T>` on MongoDB.
#[cfg(phurax_db = "mongodb")]
pub use phurax_mongodb as db;
/// Persistence: `Db`, `Entity`, `Repository<T>` on SQL Server.
#[cfg(phurax_db = "mssql")]
pub use phurax_mssql as db;
/// Persistence: `Db`, `Entity`, `Repository<T>` on Oracle Database.
#[cfg(phurax_db = "oracle")]
pub use phurax_oracle as db;

// With several database features (`--all-features`) only the first is
// `phurax::db`; the others are still built, so that they are checked.
#[cfg(feature = "cassandra")]
use phurax_cassandra as _;
#[cfg(feature = "mongodb")]
use phurax_mongodb as _;
#[cfg(feature = "mssql")]
use phurax_mssql as _;
#[cfg(feature = "oracle")]
use phurax_oracle as _;

/// Persistence: `Db`, `Entity`, `Repository<T>` on MySQL/MariaDB.
#[cfg(phurax_db = "mysql")]
pub use phurax_sqlx::mysql as db;
/// Persistence: `Db`, `Entity`, `Repository<T>` on the database whose
/// feature is enabled (`postgres`, `mysql`, `sqlite`, `mssql`, `oracle`,
/// `mongodb` or `cassandra`).
#[cfg(phurax_db = "postgres")]
pub use phurax_sqlx::postgres as db;
/// Persistence: `Db`, `Entity`, `Repository<T>` on SQLite.
#[cfg(phurax_db = "sqlite")]
pub use phurax_sqlx::sqlite as db;

/// Application metrics (feature `observability`), served under `/q/metrics`
/// and, with `otel`, exported via OTLP: `phurax::metrics::counter!("…")`.
#[cfg(feature = "observability")]
pub use phurax_observability::metrics;
/// OpenTelemetry tracing (feature `otel`): trace context for outgoing calls
/// and messages.
#[cfg(feature = "otel")]
pub use phurax_observability::otel;

/// Redis client (feature `redis`).
#[cfg(feature = "redis")]
pub use phurax_redis::{Redis, redis};

/// Idempotent consumers (a database with transactions and `nats`/`kafka`).
/// Feature flags from configuration (`[flags.<name>]`), changed without
/// a restart.
pub mod flags;
#[cfg(all(phurax_db_tx, feature = "messaging"))]
pub mod idempotency;
/// Transactional outbox (a database with transactions and `nats`/`kafka`).
#[cfg(all(
    phurax_db_tx,
    any(
        feature = "messaging",
        feature = "webhooks",
        feature = "mailer",
        feature = "tasks"
    )
))]
pub mod outbox;

/// Webhooks (Standard Webhooks): signed outgoing deliveries through the
/// outbox, verified incoming ones.
#[cfg(feature = "webhooks")]
pub mod webhooks;

/// Mail over SMTP with TLS, sent after the commit through the outbox.
#[cfg(feature = "mailer")]
pub mod mail;

/// Field encryption: values sealed before they reach the database, with
/// AES-256 or hybrid post-quantum keys (ML-KEM-768 + X25519).
#[cfg(feature = "encryption")]
pub mod encryption;

/// Keyset pagination: `PageRequest<K>` in, `Page<T>` out, with sealed
/// cursors and `Link` headers.
#[cfg(feature = "pagination")]
pub mod pagination;
/// Signed URLs: time-limited links to `#[signed_url]` endpoints that need
/// no token (`[signed_urls]`).
#[cfg(feature = "signed-urls")]
pub mod signed_urls;
#[cfg(feature = "pagination")]
pub use pagination::{Page, PageRequest};

/// Erasure by deleting a key (crypto-shredding): personal data sealed per
/// data subject, unreadable everywhere once the subject's key is deleted.
#[cfg(feature = "encryption")]
pub mod erasure;

/// The audit trail: `phurax::audit` events as hash-chained records with
/// post-quantum (ML-DSA-65) signed checkpoints.
#[cfg(feature = "audit-trail")]
pub mod audit_trail;
#[cfg(feature = "security-events")]
pub mod security_events;

#[cfg(feature = "tls")]
mod mtls;

/// GraphQL: queries and mutations from `#[graphql]` impl blocks, with
/// access rules on every root field.
#[cfg(feature = "graphql")]
pub mod graphql;
pub use phurax_macros::graphql;

/// Durable background tasks: `#[tasks]`/`#[task]`, recorded in a
/// transaction and run after the commit (a database with transactions).
#[cfg(all(feature = "tasks", phurax_db_tx))]
pub mod tasks;
pub use phurax_macros::tasks;

#[cfg(feature = "rest-client")]
pub use phurax_client as rest;
#[cfg(feature = "rest-client")]
pub use phurax_client::{RestClient, RestClients};
/// REST client with SSRF protection (feature `rest-client`).
#[cfg(feature = "rest-client")]
pub use phurax_macros::rest_client;

/// OpenID Connect authentication (feature `oidc`).
#[cfg(feature = "oidc")]
pub use phurax_security as security;

/// Scheduled jobs: `#[scheduled]` with `#[every]` / `#[cron]` methods.
pub use phurax_macros::scheduled;
pub use phurax_macros::{consumer, incoming};
/// Messaging: `Messaging`, `#[consumer]`, `#[incoming]` (features `nats`, `kafka`).
#[cfg(feature = "messaging")]
pub use phurax_messaging as messaging;
#[cfg(feature = "messaging")]
pub use phurax_messaging::Messaging;
pub use phurax_scheduler as scheduler;
pub use phurax_scheduler::Scheduler;

/// Dev Services (feature `devservices`).
#[cfg(feature = "devservices")]
pub use phurax_devservices as devservices;

/// OpenAPI support (feature `openapi`).
#[cfg(feature = "openapi")]
pub use phurax_openapi as openapi;

/// WebSocket endpoints (feature `websockets`): take a [`ws::WsUpgrade`]
/// parameter and answer with `ws.on_upgrade(…)`; browsers authenticate with
/// [`ws::WsTickets`].
#[cfg(feature = "websockets")]
pub use phurax_web::ws;

/// TLS in the application (`[server.tls]`) and the verified client
/// certificate of a request ([`tls::PeerCertificate`]).
#[cfg(feature = "tls")]
pub use phurax_web::tls;

/// WebTransport sessions over HTTP/3 (`[server.http3.webtransport]`).
#[cfg(feature = "webtransport")]
pub use phurax_web::webtransport;

/// File uploads (feature `uploads`): take an [`upload::Uploads`] parameter
/// and read the files with `uploads.next()`.
#[cfg(feature = "uploads")]
pub use phurax_web::upload;
#[cfg(feature = "websockets")]
mod ws_tickets;

pub use phurax_macros::{grpc, grpc_enum, grpc_message, grpc_oneof, rpc};
/// gRPC services under the access rules of REST endpoints (feature `grpc`):
/// `#[grpc("package.Service")]`, `#[rpc]`, `#[grpc_message]`, `#[grpc_enum]`,
/// `#[grpc_oneof]`.
#[cfg(feature = "grpc")]
pub use phurax_web::grpc;

/// Idempotent HTTP requests: `#[idempotent]` endpoints replay the stored
/// response to a retry with the same `Idempotency-Key` header
/// (`[http.idempotency]`).
pub mod idempotency_key;

/// Rate limits per principal and per tenant (`[http.rate_limit]
/// per_principal`, `per_tenant`, `store`).
pub mod rate_limit;

/// Deprecated endpoints (`#[api_deprecated]`): `Deprecation`, `Sunset` and
/// `Link` headers, `[http.deprecation] enforce_sunset`, and who still calls.
pub mod deprecation;

/// API keys for machine clients (`[auth.api_keys]`, feature `security`).
#[cfg(feature = "security")]
pub mod api_keys;

/// Secrets from files and Vault, reloaded while running (`[secrets]`).
pub mod secrets;

/// Cookie sessions for browser frontends (`[auth.session]`, feature `oidc`).
#[cfg(feature = "oidc")]
pub mod session;

/// Server-sent events: an endpoint returns
/// `Sse<impl Stream<Item = Result<Event, Infallible>>>`; its access rule is
/// checked before the stream starts. The stream ends when the caller's
/// credential expires or must be checked again
/// (`Principal::revalidate_at`: a token's `exp`, browser sessions after 5
/// minutes, API keys after 15); a browser's `EventSource` reconnects.
pub mod sse {
    pub use phurax_http::response::sse::{Event, KeepAlive, Sse};
}

/// Everything an application usually needs: `use phurax::prelude::*;`
pub mod prelude {
    pub use crate::Classified;
    #[cfg(feature = "signed-urls")]
    pub use crate::SignedUrlGrant;
    pub use crate::Validate;
    pub use crate::cached;
    #[cfg(feature = "encryption")]
    pub use crate::encryption::Encryption;
    #[cfg(feature = "encryption")]
    pub use crate::erasure::Erasure;
    pub use crate::graphql;
    #[cfg(feature = "mailer")]
    pub use crate::mail::{Mail, Mailer};
    pub use crate::middleware::{Middleware, Next, Request, Response};
    #[cfg(feature = "pagination")]
    pub use crate::pagination::{Page, PageRequest};
    #[cfg(feature = "rest-client")]
    pub use crate::rest::{RestClient, RestClients};
    #[cfg(feature = "rest-client")]
    pub use crate::rest_client;
    #[cfg(feature = "signed-urls")]
    pub use crate::signed_urls::SignedUrls;
    pub use crate::tasks;
    #[cfg(all(feature = "tasks", phurax_db_tx))]
    pub use crate::tasks::Tasks;
    #[cfg(feature = "uploads")]
    pub use crate::upload::{Saved, Upload, Uploads};
    #[cfg(feature = "webhooks")]
    pub use crate::webhooks::{IncomingWebhook, VerifiedWebhook, Webhooks};
    pub use crate::{
        AiGenerated, Created, ETag, Error, IfMatch, Json, NoContent, Phurax, Policy, Principal,
        Query, Result, Tagged, Tenant, api_deprecated, application, audited, authenticated,
        circuit_breaker, config, controller, delete, get, idempotent, patch, permissions_allowed,
        permit_all, post, put, rate_limit, retry, roles_allowed, service, signed_url, timeout,
    };
    pub use crate::{agent, tool, tools};
    pub use crate::{grpc, grpc_enum, grpc_message, grpc_oneof, rpc};
    pub use crate::{middleware, with};
    #[cfg(feature = "grpc")]
    pub use phurax_web::grpc::{ResponseStream, Streaming};
    pub use std::sync::Arc;

    #[cfg(phurax_has_db)]
    pub use crate::Entity;
    #[cfg(feature = "messaging")]
    pub use crate::Messaging;
    #[cfg(feature = "redis")]
    pub use crate::Redis;
    #[cfg(feature = "ai")]
    pub use crate::ai::{Ask, Elicited, Progress, PromptMessage};
    #[cfg(phurax_has_db)]
    pub use crate::db::{Db, Repository};
    #[cfg(feature = "knowledge")]
    pub use crate::knowledge::{Document, Knowledge};
    #[cfg(feature = "llm")]
    pub use crate::llm::{AgentReply, Chat, Llm};
    #[cfg(feature = "messaging")]
    pub use crate::messaging::MessageId;
    pub use crate::{Scheduler, scheduled};
    pub use crate::{consumer, incoming};
}

#[doc(hidden)]
pub mod __private {
    pub use inventory;
    pub use phurax_http as http;
    #[cfg(feature = "grpc")]
    pub use phurax_web::grpc::__prost as prost;
    pub use serde;
    pub use tokio;
}

#[cfg(feature = "ai")]
#[doc(hidden)]
#[macro_export]
macro_rules! __ai_required {
    () => {};
}

#[cfg(not(feature = "ai"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __ai_required {
    () => {
        ::core::compile_error!("#[tools] needs the `ai` feature of phurax (`cargo-phurax add ai`)");
    };
}

#[cfg(all(feature = "tasks", phurax_db_tx))]
#[doc(hidden)]
#[macro_export]
macro_rules! __tasks_required {
    () => {};
}

#[cfg(not(all(feature = "tasks", phurax_db_tx)))]
#[doc(hidden)]
#[macro_export]
macro_rules! __tasks_required {
    () => {
        ::core::compile_error!(
            "#[tasks] needs the `tasks` feature of phurax and a database with transactions \
             (`cargo-phurax add tasks` and postgres, mysql, sqlite, mssql, oracle or mongodb)"
        );
    };
}

#[cfg(feature = "graphql")]
#[doc(hidden)]
#[macro_export]
macro_rules! __graphql_required {
    () => {};
}

#[cfg(not(feature = "graphql"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __graphql_required {
    () => {
        ::core::compile_error!(
            "#[graphql] needs the `graphql` feature of phurax (`cargo-phurax add graphql`)"
        );
    };
}

#[cfg(feature = "llm")]
#[doc(hidden)]
#[macro_export]
macro_rules! __llm_required {
    () => {};
}

#[cfg(not(feature = "llm"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __llm_required {
    () => {
        ::core::compile_error!(
            "#[agent] needs the `llm` feature of phurax (`cargo-phurax add llm`)"
        );
    };
}

#[cfg(feature = "grpc")]
#[doc(hidden)]
#[macro_export]
macro_rules! __grpc_item {
    ($what:literal; $($item:tt)*) => { $($item)* };
}

// Without the feature the generated code is left out, so this is the only
// error.
#[cfg(not(feature = "grpc"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __grpc_item {
    ($what:literal; $($item:tt)*) => {
        ::core::compile_error!(::core::concat!(
            $what,
            " needs the `grpc` feature of phurax (`cargo-phurax add grpc`)"
        ));
    };
}

#[cfg(feature = "security")]
#[doc(hidden)]
#[macro_export]
macro_rules! __security_required {
    () => {};
}

#[cfg(not(feature = "security"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __security_required {
    () => {
        ::core::compile_error!(
            "#[authenticated], #[roles_allowed] and #[permissions_allowed] need an authentication mechanism: \
             enable the `oidc` feature of phurax (`cargo-phurax add oidc`)"
        );
    };
}

#[cfg(feature = "signed-urls")]
#[doc(hidden)]
#[macro_export]
macro_rules! __signed_urls_required {
    () => {};
}

#[cfg(not(feature = "signed-urls"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __signed_urls_required {
    () => {
        ::core::compile_error!(
            "#[signed_url] needs the `signed-urls` feature of phurax (`cargo-phurax add signed-urls`)"
        );
    };
}

#[cfg(feature = "messaging")]
#[doc(hidden)]
#[macro_export]
macro_rules! __messaging_required {
    () => {};
}

#[cfg(not(feature = "messaging"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __messaging_required {
    () => {
        ::core::compile_error!(
            "#[consumer] needs a message broker: enable the `nats` or `kafka` feature of phurax \
             (`cargo-phurax add nats`)"
        );
    };
}

#[cfg(all(phurax_db_tx, feature = "messaging"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __idempotency_required {
    ($($handler:tt)*) => { $($handler)* };
}

#[cfg(all(not(phurax_has_db), feature = "messaging"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __idempotency_required {
    ($($handler:tt)*) => {{
        ::core::compile_error!(
            "#[incoming(…, idempotent)] records handled messages in a database: enable a \
             database feature of phurax (`postgres`, `mysql`, `sqlite`, `mssql`, `oracle` or \
             `mongodb`)"
        );
        ::core::unreachable!()
    }};
}

#[cfg(all(phurax_has_db, not(phurax_db_tx), feature = "messaging"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __idempotency_required {
    ($($handler:tt)*) => {{
        ::core::compile_error!(
            "#[incoming(…, idempotent)] needs a database with transactions; Cassandra has none, \
             so a handled message cannot be recorded together with the handler's work. Use \
             another database for this, or make the handler idempotent itself"
        );
        ::core::unreachable!()
    }};
}

// Without a broker `#[consumer]` already fails with its own error.
#[cfg(not(feature = "messaging"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __idempotency_required {
    ($($handler:tt)*) => {
        ::core::unreachable!()
    };
}

#[cfg(feature = "openapi")]
#[doc(hidden)]
#[macro_export]
macro_rules! __schema_of {
    ($t:ty) => {
        ::core::option::Option::Some(
            (|| {
                #[allow(unused_imports)]
                use $crate::openapi::probe::{NoSchema as _, ViaJsonSchema as _};
                (&$crate::openapi::probe::Probe::<$t>::new()).schema()
            }) as $crate::web::SchemaFn,
        )
    };
}

#[cfg(not(feature = "openapi"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __schema_of {
    ($t:ty) => {
        ::core::option::Option::None
    };
}

/// The schema of `Page<T>`: `items` with the schema of `T`, and `next`.
#[cfg(feature = "openapi")]
#[doc(hidden)]
#[macro_export]
macro_rules! __page_schema_of {
    ($t:ty) => {
        ::core::option::Option::Some(
            (|| {
                #[allow(unused_imports)]
                use $crate::openapi::probe::{NoSchema as _, ViaJsonSchema as _};
                $crate::openapi::probe::page_schema(
                    (&$crate::openapi::probe::Probe::<$t>::new()).schema(),
                )
            }) as $crate::web::SchemaFn,
        )
    };
}

#[cfg(not(feature = "openapi"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __page_schema_of {
    ($t:ty) => {
        ::core::option::Option::None
    };
}

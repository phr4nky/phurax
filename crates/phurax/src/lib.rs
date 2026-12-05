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
//! See the README for the full guide.

mod app;
#[cfg(feature = "postgres")]
pub mod cluster_lock;
mod devui;
pub mod fault;
mod introspect;
#[cfg(feature = "testing")]
pub mod testing;

pub use app::{App, Phurax, PhuraxBuilder};

pub use phurax_core as core;
pub use phurax_core::{Config, Error, Policy, Principal, Profile, Result, Secret, Secrets, Tenant};
/// In-memory caching of results: `#[cached(ttl = "5m")]`.
pub use phurax_macros::cached;

pub mod cache;
pub use phurax_macros::{
    application, audited, authenticated, config, controller, delete, get, patch,
    permissions_allowed, permit_all, post, put, rate_limit, roles_allowed, service, test,
};
/// Fault tolerance: `#[retry]`, `#[timeout]`, `#[circuit_breaker]`.
pub use phurax_macros::{circuit_breaker, retry, timeout};
pub use phurax_web as web;
pub use phurax_web::{Created, NoContent};

/// AI security: MCP tools, prompt-injection guards (feature `ai`).
#[cfg(feature = "ai")]
pub use phurax_ai as ai;
pub use phurax_macros::{tool, tools};

/// Request extractors and response types from axum.
pub use axum::{Json, extract::Query};
pub use phurax_core::validate::{FieldError, Validate};
pub use phurax_macros::Validate;

#[cfg(feature = "postgres")]
pub use phurax_macros::Entity;
/// Persistence: `Db`, `Entity`, `Repository<T>` (feature `postgres`).
#[cfg(feature = "postgres")]
pub use phurax_sqlx as db;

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

/// Idempotent consumers (features `postgres` and `nats`/`kafka`).
#[cfg(all(feature = "postgres", feature = "messaging"))]
pub mod idempotency;
/// Transactional outbox (features `postgres` and `nats`/`kafka`).
#[cfg(all(feature = "postgres", feature = "messaging"))]
pub mod outbox;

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
#[cfg(feature = "websockets")]
mod ws_tickets;

pub use phurax_macros::{grpc, grpc_message, rpc};
/// gRPC services under the access rules of REST endpoints (feature `grpc`):
/// `#[grpc("package.Service")]`, `#[rpc]`, `#[grpc_message]`.
#[cfg(feature = "grpc")]
pub use phurax_web::grpc;

/// Rate limits per principal and per tenant (`[http.rate_limit]
/// per_principal`, `per_tenant`, `store`).
pub mod rate_limit;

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
/// checked before the stream starts.
pub mod sse {
    pub use axum::response::sse::{Event, KeepAlive, Sse};
}

/// Everything an application usually needs: `use phurax::prelude::*;`
pub mod prelude {
    pub use crate::Validate;
    pub use crate::cached;
    #[cfg(feature = "rest-client")]
    pub use crate::rest::{RestClient, RestClients};
    #[cfg(feature = "rest-client")]
    pub use crate::rest_client;
    pub use crate::{
        Created, Error, Json, NoContent, Phurax, Policy, Principal, Query, Result, Tenant,
        application, audited, authenticated, circuit_breaker, config, controller, delete, get,
        patch, permissions_allowed, permit_all, post, put, rate_limit, retry, roles_allowed,
        service, timeout,
    };
    pub use crate::{grpc, grpc_message, rpc};
    pub use crate::{tool, tools};
    #[cfg(feature = "grpc")]
    pub use phurax_web::grpc::{ResponseStream, Streaming};
    pub use std::sync::Arc;

    #[cfg(feature = "postgres")]
    pub use crate::Entity;
    #[cfg(feature = "messaging")]
    pub use crate::Messaging;
    #[cfg(feature = "redis")]
    pub use crate::Redis;
    #[cfg(feature = "ai")]
    pub use crate::ai::{Progress, PromptMessage};
    #[cfg(feature = "postgres")]
    pub use crate::db::{Db, Repository};
    #[cfg(feature = "messaging")]
    pub use crate::messaging::MessageId;
    pub use crate::{Scheduler, scheduled};
    pub use crate::{consumer, incoming};
}

#[doc(hidden)]
pub mod __private {
    pub use axum;
    pub use inventory;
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
        ::core::compile_error!("#[tools] needs the `ai` feature of phurax (`cargo phurax add ai`)");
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
            " needs the `grpc` feature of phurax (`cargo phurax add grpc`)"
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
             enable the `oidc` feature of phurax (`cargo phurax add oidc`)"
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
             (`cargo phurax add nats`)"
        );
    };
}

#[cfg(all(feature = "postgres", feature = "messaging"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __idempotency_required {
    () => {};
}

#[cfg(not(all(feature = "postgres", feature = "messaging")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __idempotency_required {
    () => {
        ::core::compile_error!(
            "#[incoming(…, idempotent)] records handled messages in Postgres: enable the \
             `postgres` feature of phurax"
        );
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

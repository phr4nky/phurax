//! Core building blocks of Phurax.
//!
//! Application code normally uses the `phurax` facade crate; this crate holds
//! the pieces every extension needs: [`Config`], the [`Container`] for
//! dependency injection, the [`Error`] type, the security model
//! ([`Principal`], [`Access`]) and the [`Extension`] API.

pub mod audit;
pub mod config;
pub mod container;
pub mod data;
pub mod db;
pub mod error;
pub mod extension;
pub mod log;
pub mod namespace;
pub mod net;
pub mod request;
pub mod secrets;
pub mod security;
pub mod validate;

pub use config::{Config, Profile};
pub use container::{
    BoxFuture, CHECK_TIMEOUT, CheckOutcome, Component, ComponentRegistration, Container,
    READINESS_CACHE,
};
pub use error::{Error, Result};
pub use extension::{Extension, HealthCheck, HealthStatus};
pub use net::{IpNet, NetworkConfig, PostQuantum, tls_provider};
pub use request::RequestId;
pub use secrets::{Secret, SecretSource, Secrets};
pub use security::{
    Access, AccessToken, ClientCertThumbprint, CredentialCheck, CredentialChecks, PermissionMap,
    Policy, Principal, SignedUrlGrant, Tenant,
};

#[doc(hidden)]
pub use inventory;

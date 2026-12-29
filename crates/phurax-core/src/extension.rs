//! The extension API.
//!
//! An extension (a database, OIDC, OpenAPI, …) plugs into the application
//! lifecycle:
//!
//! 1. [`Extension::configure`] – adjust the configuration, start Dev Services
//! 2. [`Extension::register`] – put components (pools, clients) into the container
//! 3. [`Extension::routes`] – contribute routes (e.g. `/q/health`)
//! 4. [`Extension::wrap`] – add middleware around the whole router
//! 5. [`Extension::on_start`] – start background work (message consumers)
//! 6. [`Extension::on_stop`] – clean up on shutdown

use std::sync::Arc;

use async_trait::async_trait;
use phurax_http::Router;
use serde::Serialize;

use crate::{Config, Container, Result};

/// A pluggable part of the framework. See the module documentation.
#[async_trait]
pub trait Extension: Send + Sync + 'static {
    /// A short name, shown in the startup log.
    fn name(&self) -> &'static str;

    /// Adjusts the configuration before any component is built.
    async fn configure(&self, _config: &mut Config) -> Result<()> {
        Ok(())
    }

    /// Registers components and health checks.
    async fn register(&self, _container: &Arc<Container>) -> Result<()> {
        Ok(())
    }

    /// Contributes routes.
    fn routes(&self, _container: &Arc<Container>) -> Result<Option<Router>> {
        Ok(None)
    }

    /// `true` for extensions that authenticate requests (put a
    /// [`Principal`](crate::Principal) into them). Added with
    /// `PhuraxBuilder::extension`, they are wrapped outside the others, so
    /// layers such as per-principal rate limits see the identity.
    fn provides_identity(&self) -> bool {
        false
    }

    /// Wraps the complete router, e.g. with a middleware layer.
    fn wrap(&self, router: Router, _container: &Arc<Container>) -> Result<Router> {
        Ok(router)
    }

    /// Called once all components are built, before the server accepts
    /// requests. Starts background work such as message consumers.
    async fn on_start(&self, _container: &Arc<Container>) -> Result<()> {
        Ok(())
    }

    /// Called after the server stopped.
    async fn on_stop(&self) {}
}

/// Result of a readiness check.
#[derive(Clone, Debug, Serialize)]
pub struct HealthStatus {
    /// The check's name.
    pub name: String,
    /// `"UP"` or `"DOWN"`.
    pub status: &'static str,
    /// Error text when down.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A readiness check, shown under `/q/health/ready`.
#[async_trait]
pub trait HealthCheck: Send + Sync + 'static {
    /// The check's name.
    fn name(&self) -> &str;
    /// Runs the check.
    async fn check(&self) -> std::result::Result<(), String>;
}

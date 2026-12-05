//! Helpers for integration tests (feature `testing`).
//!
//! ```ignore
//! #[phurax::test]
//! async fn hello_works() {
//!     let app = phurax::testing::TestApp::start().await;
//!     let body = reqwest::get(app.url("/hello/world")).await.unwrap().text().await.unwrap();
//!     assert_eq!(body, "Hello, world!");
//! }
//! ```

use std::net::SocketAddr;

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use phurax_core::{Config, Container, Error, Extension, Principal, Profile, Result};

use crate::PhuraxBuilder;

/// A running application on a random local port, in the `test` profile.
pub struct TestApp {
    addr: SocketAddr,
    container: std::sync::Arc<phurax_core::Container>,
    handle: tokio::task::JoinHandle<()>,
}

impl TestApp {
    /// Starts the application with the default builder.
    ///
    /// # Panics
    /// If the application fails to start.
    pub async fn start() -> Self {
        Self::start_with(crate::Phurax::builder()).await
    }

    /// Starts the application from a builder (the profile is forced to `test`
    /// and the port to a random one).
    pub async fn start_with(builder: PhuraxBuilder) -> Self {
        match Self::try_start_with(builder).await {
            Ok(app) => app,
            Err(e) => panic!("the application could not start: {e}"),
        }
    }

    /// Like [`TestApp::start_with`], returning errors.
    pub async fn try_start_with(builder: PhuraxBuilder) -> Result<Self> {
        let app = builder
            .profile(Profile::Test)
            .set("server.port", 0i64)
            .build()
            .await?;
        let container = app.container().clone();
        let listener = app.bind().await?;
        let addr = listener.local_addr().map_err(Error::internal)?;
        let handle = tokio::spawn(async move {
            if let Err(e) = app.serve_on(listener).await {
                tracing::error!(error = %e, "test server stopped");
            }
        });
        Ok(Self {
            addr,
            container,
            handle,
        })
    }

    /// The server address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The application's container, e.g. to get a component in a test.
    pub fn container(&self) -> &std::sync::Arc<phurax_core::Container> {
        &self.container
    }

    /// Absolute URL for a path: `app.url("/api/users")`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Test-only authentication: the header `x-phurax-test-user: alice; admin, user`
/// logs in `alice` with the roles `admin` and `user`; `alice@acme; admin`
/// additionally assigns the tenant `acme`.
///
/// Refuses to start outside the `test` profile, so it can never weaken a
/// production deployment.
#[derive(Default)]
pub struct TestIdentity;

/// The header read by [`TestIdentity`].
pub const TEST_USER_HEADER: &str = "x-phurax-test-user";

#[async_trait]
impl Extension for TestIdentity {
    fn name(&self) -> &'static str {
        "test-identity"
    }

    fn provides_identity(&self) -> bool {
        true
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        if config.profile() != Profile::Test {
            return Err(Error::config(
                "TestIdentity may only be used in the `test` profile",
            ));
        }
        // Defense in depth: the profile is only an environment variable. A
        // release build or a server reachable from other hosts is never a test.
        if !cfg!(debug_assertions) {
            return Err(Error::config(
                "TestIdentity may only be used in debug builds (`cargo test`, not `--release`)",
            ));
        }
        let host: String = config.get_or("server.host", "127.0.0.1".to_string())?;
        let loopback = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(Error::config(format!(
                "TestIdentity only listens on loopback addresses, but server.host is `{host}`"
            )));
        }
        Ok(())
    }

    fn wrap(&self, router: Router, _: &std::sync::Arc<Container>) -> Result<Router> {
        Ok(router.layer(axum::middleware::from_fn(
            |mut req: Request, next: Next| async move {
                let principal = req
                    .headers()
                    .get(TEST_USER_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| {
                        let (user, roles) = v.split_once(';').unwrap_or((v, ""));
                        let (user, tenant) = match user.trim().split_once('@') {
                            Some((u, t)) => (u, Some(t.trim().to_string())),
                            None => (user.trim(), None),
                        };
                        let mut p = Principal::new(
                            user,
                            roles.split(',').map(str::trim).filter(|r| !r.is_empty()),
                        );
                        p.tenant = tenant;
                        p
                    });
                if let Some(p) = principal {
                    req.extensions_mut().insert(p);
                }
                next.run(req).await
            },
        )))
    }
}

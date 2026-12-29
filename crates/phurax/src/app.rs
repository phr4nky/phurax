//! Application lifecycle.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use phurax_core::{Access, Config, Container, Error, Extension, Profile, Result};
use phurax_http::Router;

/// Entry point of a Phurax application.
pub struct Phurax;

impl Phurax {
    /// Starts the application with the default extensions (selected through
    /// Cargo features) and serves until Ctrl+C / SIGTERM. Startup errors are
    /// printed and end the process with exit code 1.
    pub async fn run() {
        if std::env::var_os("PHURAX_PRINT_ROUTES").is_some() {
            print_routes();
            return;
        }
        if let Err(e) = Self::builder().run().await {
            eprintln!("\nphurax: the application could not start\n\n  {e}\n");
            std::process::exit(1);
        }
    }

    /// A builder for customising the startup.
    pub fn builder() -> PhuraxBuilder {
        PhuraxBuilder::new()
    }

    /// A builder without the default extensions.
    pub fn builder_bare() -> PhuraxBuilder {
        PhuraxBuilder::bare()
    }
}

/// Customises the startup: profile, configuration overrides, extra extensions.
pub struct PhuraxBuilder {
    extensions: Vec<Box<dyn Extension>>,
    profile: Option<Profile>,
    config: Option<Config>,
    overrides: Vec<(String, toml::Value)>,
}

mod toml {
    pub use phurax_core::config::Value;
}

impl Default for PhuraxBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PhuraxBuilder {
    /// A builder with the extensions enabled by Cargo features.
    #[allow(unused_mut, clippy::vec_init_then_push)]
    pub fn new() -> Self {
        let mut extensions: Vec<Box<dyn Extension>> = Vec::new();
        #[cfg(feature = "observability")]
        extensions.push(Box::new(phurax_observability::ObservabilityExtension));
        // Before every extension that reads configuration it may hold; after
        // logging, which reads only `log.*`, `metrics.*` and `otel.*`.
        extensions.push(Box::new(crate::secrets::SecretsExtension::default()));
        #[cfg(phurax_has_db)]
        extensions.push(Box::new(crate::db::DbExtension::default()));
        #[cfg(phurax_has_db)]
        extensions.push(Box::new(crate::cluster_lock::ClusterLockExtension));
        #[cfg(feature = "redis")]
        extensions.push(Box::new(phurax_redis::RedisExtension));
        #[cfg(feature = "rest-client")]
        extensions.push(Box::new(phurax_client::RestClientExtension));
        #[cfg(feature = "oidc")]
        extensions.push(Box::new(phurax_security::OidcExtension));
        // Inside bearer authentication (a token wins over the cookie) and
        // outside the layers that need the principal.
        #[cfg(feature = "oidc")]
        extensions.push(Box::new(crate::session::SessionExtension));
        // After the database (its table) and with the other identity layers.
        #[cfg(feature = "security")]
        extensions.push(Box::new(crate::api_keys::ApiKeyExtension));
        #[cfg(feature = "tls")]
        extensions.push(Box::new(crate::mtls::MtlsExtension));
        // After `oidc` and `redis`: its layer runs inside authentication and
        // its store may use Redis.
        #[cfg(feature = "websockets")]
        extensions.push(Box::new(crate::ws_tickets::WsTicketsExtension));
        // Inside authentication and ticket redemption: counts verified
        // principals.
        extensions.push(Box::new(crate::rate_limit::RateLimitExtension));
        // After Redis (its store); its endpoint layers read the store from
        // the request.
        extensions.push(Box::new(crate::idempotency_key::IdempotencyKeyExtension));
        extensions.push(Box::new(crate::deprecation::DeprecationExtension));
        extensions.push(Box::new(crate::flags::FlagsExtension));
        #[cfg(feature = "ai")]
        extensions.push(Box::new(phurax_ai::McpExtension::default()));
        // After secrets (rotated API keys) and Redis (shared budgets).
        #[cfg(feature = "llm")]
        extensions.push(Box::new(phurax_llm::LlmExtension));
        // After the gateway: publishes agents over A2A.
        #[cfg(feature = "llm")]
        extensions.push(Box::new(phurax_llm::A2aExtension::default()));
        #[cfg(feature = "llm")]
        extensions.push(Box::new(phurax_llm::AgUiExtension::default()));
        #[cfg(feature = "knowledge")]
        extensions.push(Box::new(phurax_knowledge::KnowledgeExtension));
        #[cfg(feature = "openapi")]
        extensions.push(Box::new(phurax_openapi::OpenApiExtension));
        #[cfg(feature = "messaging")]
        extensions.push(Box::new(phurax_messaging::MessagingExtension::default()));
        #[cfg(feature = "mailer")]
        extensions.push(Box::new(crate::mail::MailerExtension));
        #[cfg(feature = "encryption")]
        extensions.push(Box::new(crate::encryption::EncryptionExtension));
        #[cfg(feature = "signed-urls")]
        extensions.push(Box::new(crate::signed_urls::SignedUrlsExtension));
        #[cfg(feature = "pagination")]
        extensions.push(Box::new(crate::pagination::PaginationExtension));
        #[cfg(feature = "audit-trail")]
        extensions.push(Box::new(crate::audit_trail::AuditTrailExtension::default()));
        #[cfg(feature = "security-events")]
        extensions.push(Box::new(
            crate::security_events::SecurityEventsExtension::default(),
        ));
        #[cfg(feature = "graphql")]
        extensions.push(Box::new(crate::graphql::GraphqlExtension::default()));
        #[cfg(all(
            phurax_db_tx,
            any(
                feature = "messaging",
                feature = "webhooks",
                feature = "mailer",
                feature = "tasks"
            )
        ))]
        extensions.push(Box::new(crate::outbox::OutboxExtension::default()));
        #[cfg(all(phurax_db_tx, feature = "messaging"))]
        extensions.push(Box::new(crate::idempotency::IdempotencyExtension::default()));
        extensions.push(Box::new(phurax_scheduler::SchedulerExtension::default()));
        Self {
            extensions,
            profile: None,
            config: None,
            overrides: Vec::new(),
        }
    }

    /// A builder without any extension (add them with [`PhuraxBuilder::extension`]).
    pub fn bare() -> Self {
        Self {
            extensions: Vec::new(),
            profile: None,
            config: None,
            overrides: Vec::new(),
        }
    }

    /// Removes a default extension by name (e.g. `"oidc"` in tests that use
    /// `TestIdentity`).
    pub fn without(mut self, name: &str) -> Self {
        self.extensions.retain(|e| e.name() != name);
        self
    }

    /// Forces a profile instead of reading `PHURAX_PROFILE`.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Uses this configuration instead of loading `phurax.toml`.
    pub fn config(mut self, config: Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Overrides one configuration property.
    pub fn set(mut self, key: &str, value: impl Into<toml::Value>) -> Self {
        self.overrides.push((key.to_string(), value.into()));
        self
    }

    /// Adds an extension.
    pub fn extension(mut self, extension: impl Extension) -> Self {
        if extension.provides_identity() {
            // First in the list = outermost layer: every other layer sees
            // the principal. Behind identity extensions added before, so
            // they keep their order (a session needs OIDC registered).
            let at = self
                .extensions
                .iter()
                .take_while(|e| e.provides_identity())
                .count();
            self.extensions.insert(at, Box::new(extension));
        } else {
            self.extensions.push(Box::new(extension));
        }
        self
    }

    /// Runs the lifecycle up to a ready router, without binding a port.
    pub async fn build(self) -> Result<App> {
        let started = Instant::now();
        let mut config = match self.config {
            Some(c) => c,
            None => Config::load(match self.profile {
                Some(p) => p,
                None => Profile::from_env()?,
            })?,
        };
        for (k, v) in self.overrides {
            config.set(&k, v);
        }
        for ext in &self.extensions {
            ext.configure(&mut config).await?;
        }
        transport_features(&config)?;
        // Before any extension opens a connection: the TLS policy of the
        // process (post-quantum key exchange).
        let network = phurax_core::NetworkConfig::load(&config)?;
        network.install_tls()?;
        tracing::debug!(
            key_exchange = ?network.post_quantum.group_names(),
            "TLS key exchange groups"
        );
        let profile = config.profile();
        let container = Arc::new(Container::new(config));
        for ext in &self.extensions {
            ext.register(&container).await?;
        }
        #[cfg(feature = "redis")]
        crate::cache::connect(&container)?;
        container.init_all().await?;

        let mut router = phurax_web::controllers_router(&container).await?;
        // grpc.health.v1 and server reflection, by `[grpc]`.
        #[cfg(feature = "grpc")]
        {
            router = router.merge(crate::grpc_std::router(&container, container.config())?);
        }
        for ext in &self.extensions {
            if let Some(r) = ext.routes(&container)? {
                router = router.merge(r);
            }
        }
        if profile == Profile::Dev {
            let mut framework = vec![(
                "GET".to_string(),
                "/q/dev/*".to_string(),
                "dev only".to_string(),
            )];
            if cfg!(feature = "observability") {
                framework.push(("GET".into(), "/q/health/*".into(), "public".into()));
                framework.push(("GET".into(), "/q/metrics".into(), "public".into()));
            }
            if cfg!(feature = "openapi") {
                framework.push(("GET".into(), "/q/openapi".into(), "public".into()));
            }
            if cfg!(feature = "grpc") {
                framework.push((
                    "GRPC".into(),
                    "/grpc.health.v1.Health/*".into(),
                    "public ([grpc] health)".into(),
                ));
                framework.push((
                    "GRPC".into(),
                    "/grpc.reflection.v1.ServerReflection/*".into(),
                    "[grpc] reflection (off in prod)".into(),
                ));
            }
            #[cfg(feature = "ai")]
            for tool in phurax_ai::tools() {
                let flags = match (tool.read_only, tool.destructive) {
                    (true, _) => " (read-only)",
                    (_, true) => " (destructive)",
                    _ => "",
                };
                framework.push((
                    "MCP".into(),
                    format!("tool {}", tool.name),
                    format!("{}{flags}", tool.access.describe()),
                ));
            }
            #[cfg(feature = "ai")]
            for r in phurax_ai::resources() {
                framework.push((
                    "MCP".into(),
                    format!("resource {}", r.uri),
                    r.access.describe(),
                ));
            }
            #[cfg(feature = "ai")]
            for p in phurax_ai::prompts() {
                framework.push((
                    "MCP".into(),
                    format!("prompt {}", p.name),
                    p.access.describe(),
                ));
            }
            let dev_ui = phurax_web::security_dev_ui(framework).merge(crate::devui::router(
                crate::devui::DevInfo {
                    container: container.clone(),
                    extensions: self.extensions.iter().map(|e| e.name()).collect(),
                    startup: started.elapsed(),
                },
            ));
            // The Dev UI shows configuration, mails and the access overview:
            // it answers only a client on this machine (loopback peer *and*
            // a localhost Host), whatever `server.host` binds.
            let allow_remote: bool = container.config().get_or("devui.allow_remote", false)?;
            if allow_remote {
                tracing::warn!(
                    "[devui] allow_remote = true: the Dev UI (/q/dev) answers every client \
                     that reaches this server, without authentication"
                );
                router = router.merge(dev_ui);
            } else {
                // A proxy listed in trusted_proxies forwards other clients,
                // also when it adds no forwarding header.
                let trusted: Arc<[phurax_core::IpNet]> =
                    phurax_core::net::trusted_proxies(container.config())?.into();
                router = router.merge(dev_ui.layer(phurax_http::middleware::from_fn(
                    move |req: phurax_http::extract::Request,
                          next: phurax_http::middleware::Next| {
                        local_peer_only(trusted.clone(), req, next)
                    },
                )));
            }
        }
        router = router.fallback(phurax_web::not_found);
        // Inside authentication: streamed responses of every route (event
        // streams, MCP, AG-UI, gRPC, own routers) end when the caller's
        // credential expires or must be checked again, as WebSockets do.
        router = router.layer(phurax_http::middleware::from_fn(
            phurax_web::sse::__end_at_expiry,
        ));
        // Role → permission mapping. Added before the extensions' layers, so it
        // runs after authentication and before the endpoints' access checks.
        let permissions: phurax_core::PermissionMap =
            container.config().get_section("auth.permissions")?;
        if !permissions.is_empty() {
            let permissions = Arc::new(permissions);
            router = router.layer(phurax_http::middleware::from_fn(
                move |mut req: phurax_http::extract::Request,
                      next: phurax_http::middleware::Next| {
                    let permissions = permissions.clone();
                    async move {
                        if let Some(p) = req.extensions_mut().get_mut::<phurax_core::Principal>() {
                            permissions.apply(p);
                        }
                        next.run(req).await
                    }
                },
            ));
        }
        for ext in self.extensions.iter().rev() {
            router = ext.wrap(router, &container)?;
        }
        router = phurax_web::hardening::harden(router, container.config())?;
        if profile.is_dev_or_test() && binds_loopback(container.config())? {
            // A dev or test server on localhost must only answer requests
            // addressed to localhost: otherwise a web page the developer
            // visits can reach it (the Dev UI, or `TestIdentity`, which
            // trusts a header) through DNS rebinding. A test may send a
            // request without `Host` in process (`App::router`); a browser
            // always sends one.
            let missing_ok = profile == Profile::Test;
            router = router.layer(phurax_http::middleware::from_fn(
                move |req: phurax_http::extract::Request, next: phurax_http::middleware::Next| {
                    local_host_only(missing_ok, req, next)
                },
            ));
        }

        for ext in &self.extensions {
            ext.on_start(&container).await?;
        }

        let routes = phurax_web::routes();
        let public = routes.iter().filter(|r| r.access == Access::Public).count();
        tracing::info!(
            profile = %profile,
            endpoints = routes.len(),
            public_endpoints = public,
            extensions = %self.extensions.iter().map(|e| e.name()).collect::<Vec<_>>().join(", "),
            "application built in {:?}",
            started.elapsed()
        );
        Ok(App {
            router,
            container,
            extensions: self.extensions,
            started,
        })
    }

    /// Builds and serves the application.
    pub async fn run(self) -> Result<()> {
        self.build().await?.serve().await
    }
}

/// A built application, ready to serve.
pub struct App {
    router: Router,
    container: Arc<Container>,
    extensions: Vec<Box<dyn Extension>>,
    started: Instant,
}

impl App {
    /// The complete router (for in-process tests: `app.router().oneshot(request)`).
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// The dependency-injection container.
    pub fn container(&self) -> &Arc<Container> {
        &self.container
    }

    /// The address from `server.host` / `server.port`. Defaults: port 8080
    /// (0 = random in `test`), host 127.0.0.1 in dev/test and 0.0.0.0 in prod.
    pub fn address(&self) -> Result<SocketAddr> {
        let config = self.container.config();
        let profile = config.profile();
        let default_host = if profile.is_dev_or_test() {
            "127.0.0.1"
        } else {
            "0.0.0.0"
        };
        let host: String = config.get_or("server.host", default_host.to_string())?;
        let port: u16 = config.get_or(
            "server.port",
            if profile == Profile::Test { 0 } else { 8080 },
        )?;
        format!("{host}:{port}")
            .parse()
            .or_else(|_| {
                use std::net::ToSocketAddrs;
                format!("{host}:{port}")
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut a| a.next())
                    .ok_or(())
            })
            .map_err(|_| Error::config(format!("invalid server address {host}:{port}")))
    }

    /// Binds the configured address.
    pub async fn bind(&self) -> Result<tokio::net::TcpListener> {
        let addr = self.address()?;
        tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| Error::config(format!("cannot listen on {addr}: {e}")))
    }

    /// Serves until Ctrl+C / SIGTERM, then runs the extensions' stop hooks.
    pub async fn serve(self) -> Result<()> {
        let listener = self.bind().await?;
        self.serve_on(listener).await
    }

    /// Serves on an existing listener.
    pub async fn serve_on(self, listener: tokio::net::TcpListener) -> Result<()> {
        let addr = listener.local_addr().map_err(Error::internal)?;
        let profile = self.container.config().profile();
        #[cfg(feature = "tls")]
        let tls = phurax_web::tls::TlsConfig::load(self.container.config())?;
        #[cfg(feature = "tls")]
        let scheme = if tls.is_some() { "https" } else { "http" };
        #[cfg(not(feature = "tls"))]
        let scheme = "http";
        tracing::info!(
            "phurax {} started in {:?}, listening on {scheme}://{addr}",
            env!("CARGO_PKG_VERSION"),
            self.started.elapsed()
        );
        // Connection cap and time limits for slow or silent clients.
        let limits = phurax_web::ConnectionLimits::load(self.container.config())?;
        // HTTP/3 counts against the same per-client share as TCP.
        #[cfg(feature = "http3")]
        let shared_limits = limits.clone();
        #[cfg(feature = "tls")]
        let serve_tcp = |router: phurax_http::Router, listener: tokio::net::TcpListener| {
            let tls = tls.clone();
            async move {
                match tls {
                    Some(cfg) => {
                        phurax_web::tls::serve_with_limits(router, listener, cfg, limits).await
                    }
                    None => phurax_web::serve_with_limits(router, listener, limits).await,
                }
            }
        };
        #[cfg(not(feature = "tls"))]
        let serve_tcp = |router: phurax_http::Router, listener: tokio::net::TcpListener| {
            phurax_web::serve_with_limits(router, listener, limits)
        };
        if profile == Profile::Dev {
            tracing::info!("security overview: {scheme}://{addr}/q/dev/security");
        }
        #[cfg(feature = "http3")]
        let result = {
            let config = self.container.config();
            match phurax_web::http3::Http3Config::load(config)? {
                None => serve_tcp(self.router, listener).await,
                Some(cfg) => {
                    let cfg = cfg.with_connection_limits(shared_limits);
                    let endpoint = cfg.bind(addr)?;
                    let udp = endpoint.local_addr().map_err(Error::internal)?;
                    tracing::info!("HTTP/3 on udp {udp}");
                    let mut tcp = self.router.clone();
                    if let Some(alt_svc) = cfg.alt_svc(udp.port()) {
                        tcp = tcp.layer(phurax_http::middleware::map_response(
                            move |mut res: phurax_http::response::Response| {
                                let alt_svc = alt_svc.clone();
                                async move {
                                    res.headers_mut()
                                        .entry(phurax_http::http::header::ALT_SVC)
                                        .or_insert(alt_svc);
                                    res
                                }
                            },
                        ));
                    }
                    let (tcp, quic) = tokio::join!(
                        serve_tcp(tcp, listener),
                        phurax_web::http3::serve(
                            self.router,
                            endpoint,
                            cfg,
                            phurax_web::shutdown_signal()
                        ),
                    );
                    tcp.and(quic)
                }
            }
        };
        #[cfg(not(feature = "http3"))]
        let result = serve_tcp(self.router, listener).await;
        // Reverse start order: what started last (and may depend on the
        // others, e.g. the scheduler on the database) stops first, and
        // observability flushes its spans and metrics at the very end.
        for ext in self.extensions.iter().rev() {
            ext.on_stop().await;
        }
        result
    }
}

/// Refuses `[server.tls]`, `[auth.mtls]` and an enabled `[server.http3]`
/// when the feature that reads them is not compiled in: without it the
/// server would answer plain HTTP, without client certificates, in every
/// profile.
#[allow(unused_variables)]
fn transport_features(config: &Config) -> Result<()> {
    #[cfg(not(feature = "tls"))]
    for section in ["server.tls", "auth.mtls"] {
        if config.contains(section) {
            return Err(Error::config(format!(
                "[{section}] needs the `tls` feature of phurax (`cargo-phurax add tls`): \
                 without it the server would answer plain HTTP"
            )));
        }
    }
    #[cfg(not(feature = "http3"))]
    if config.contains("server.http3") && config.get_or("server.http3.enabled", false)? {
        return Err(Error::config(
            "[server.http3] needs the `http3` feature of phurax (`cargo-phurax add http3`), \
             or set server.http3.enabled = false",
        ));
    }
    Ok(())
}

fn binds_loopback(config: &Config) -> Result<bool> {
    let host: String = config.get_or("server.host", "127.0.0.1".to_string())?;
    Ok(host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()))
}

/// `true` if a `Host` header names this machine (any port).
fn is_local_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name == "localhost"
        || name.ends_with(".localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

async fn local_host_only(
    missing_ok: bool,
    req: phurax_http::extract::Request,
    next: phurax_http::middleware::Next,
) -> phurax_http::response::Response {
    let host = req
        .headers()
        .get(phurax_http::http::header::HOST)
        .map(|v| v.to_str().unwrap_or("-"))
        .or_else(|| req.uri().authority().map(|a| a.as_str()));
    if host.map_or(missing_ok, is_local_host) {
        next.run(req).await
    } else {
        phurax_http::response::IntoResponse::into_response(Error::forbidden(
            "the dev or test server only answers requests for localhost",
        ))
    }
}

/// `true` if the request comes from this machine: a loopback peer address
/// that is not one of `trusted` (`http.rate_limit.trusted_proxies`: a
/// proxy there forwards other clients' requests, with or without headers),
/// a `Host` naming localhost, no header a proxy adds when it forwards a
/// request, not HTTP/1.0 (what nginx's `proxy_pass` sends by default, which
/// adds none of those headers; browsers and current tools send HTTP/1.1 or
/// newer), and, from a browser, an `Origin` on this machine (another site
/// cannot read the Dev UI through the developer's browser). Without a known
/// peer (no `ConnectInfo`) the answer is `false`.
fn is_local_request(req: &phurax_http::extract::Request, trusted: &[phurax_core::IpNet]) -> bool {
    // Not a trusted proxy, no forwarding header, not HTTP/1.0.
    let direct_loopback =
        phurax_core::net::direct_peer(req, trusted).is_some_and(|ip| ip.is_loopback());
    let host = req
        .headers()
        .get(phurax_http::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("");
    let foreign_origin = req
        .headers()
        .get(phurax_http::http::header::ORIGIN)
        .is_some_and(|o| {
            o.to_str()
                .ok()
                .and_then(|o| o.split_once("://"))
                .is_none_or(|(_, authority)| !is_local_host(authority))
        });
    direct_loopback && is_local_host(host) && !foreign_origin
}

/// Guards the Dev UI (`/q/dev/*`) in every profile and on every bind address.
async fn local_peer_only(
    trusted: Arc<[phurax_core::IpNet]>,
    req: phurax_http::extract::Request,
    next: phurax_http::middleware::Next,
) -> phurax_http::response::Response {
    if is_local_request(&req, &trusted) {
        next.run(req).await
    } else {
        phurax_http::response::IntoResponse::into_response(Error::forbidden(
            "the Dev UI only answers clients on this machine (http://localhost:<port>/q/dev, \
             HTTP/1.1 or newer, not through a proxy); to reach it from elsewhere, e.g. from outside a dev container, set \
             [devui] allow_remote = true (dev profile only, no authentication)",
        ))
    }
}

/// The `.proto` files of the `#[grpc]` services (`cargo-phurax proto`).
fn proto_files() -> std::collections::BTreeMap<String, String> {
    #[cfg(feature = "grpc")]
    return phurax_web::grpc::proto_files();
    #[cfg(not(feature = "grpc"))]
    Default::default()
}

/// Prints all endpoints as JSON and exits (used by `cargo-phurax routes`).
fn print_routes() {
    let profile_config = phurax_core::Profile::from_env().and_then(Config::load).ok();
    let all = self_report(profile_config.as_ref());
    println!("{}", serde_json::to_string_pretty(&all).unwrap_or_default());
}

/// What the application reports about itself: endpoints with their access
/// rules, MCP tools, the crypto inventory, … (`cargo-phurax routes`, `cbom`,
/// `api-diff`, …). `config` is the configuration of the profile in
/// PHURAX_PROFILE (default prod); without a readable one the defaults apply.
fn self_report(profile_config: Option<&Config>) -> serde_json::Value {
    let routes: Vec<serde_json::Value> = phurax_web::routes()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "method": r.method,
                "path": r.path,
                "handler": r.handler,
                "access": r.access,
                "audited": r.audited,
                "rate_limit": r.rate_limit.map(|l| l.to_string()),
                "idempotent": r.idempotency.map(|i| serde_json::json!({
                    "required": i.required,
                    "ttl_secs": i.ttl_secs,
                })),
                "middleware": r.middleware,
                "deprecation": r.deprecation.map(|d| serde_json::json!({
                    "since": d.since,
                    "sunset": d.sunset,
                    "sunset_unix": d.sunset_unix(),
                    "link": d.link,
                })),
                "summary": r.summary,
                "status": r.status,
                "body": r.body.is_some(),
                "inputs": r.inputs,
                "validated": r.validated,
            })
        })
        .collect();
    #[allow(unused_mut)]
    let mut all = serde_json::json!({
        "routes": routes,
        "global_middleware": phurax_web::middleware::global_names()
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        "tools": crate::introspect::tools(),
        "graphql": crate::introspect::graphql(),
        "resources": crate::introspect::resources(),
        "prompts": crate::introspect::prompts(),
        "consumers": crate::introspect::consumers(None),
        "jobs": crate::introspect::jobs(),
        "proto": proto_files(),
        // The configuration of the profile in PHURAX_PROFILE (default prod);
        // without a readable one the defaults apply.
        "crypto": crate::crypto::inventory(profile_config)
        .iter()
        .map(crate::crypto::CryptoAsset::to_cyclonedx)
        .collect::<Vec<_>>(),
        "third_parties": crate::third_parties::report(profile_config),
        // What `cargo-phurax threat-model` reads besides the entry points.
        "features": crate::introspect::features(),
        "hardening": crate::introspect::hardening(profile_config),
        "api_diff": api_diff_report(profile_config),
        // Classified types and the endpoints that receive or return them
        // (`cargo-phurax data-map`): names and classes, never values.
        "data": crate::data::report(),
    });
    #[cfg(feature = "openapi")]
    {
        all["openapi"] = openapi_report(profile_config);
    }
    #[cfg(feature = "llm")]
    {
        all["ai"] = ai_report();
    }
    all
}

/// The changes `cargo-phurax api-diff --check` lets pass: `[api_diff.accept]`
/// maps a change id to the reason; an empty reason accepts nothing.
fn api_diff_report(config: Option<&Config>) -> serde_json::Value {
    let Some(config) = config else {
        return serde_json::json!({ "accept": {} });
    };
    match config.get_section::<std::collections::BTreeMap<String, String>>("api_diff.accept") {
        Ok(accept) => {
            let accept: std::collections::BTreeMap<_, _> = accept
                .into_iter()
                .filter(|(_, reason)| !reason.trim().is_empty())
                .collect();
            serde_json::json!({ "accept": accept })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

/// The OpenAPI document `/q/openapi` serves, built without a server.
#[cfg(feature = "openapi")]
fn openapi_report(config: Option<&Config>) -> serde_json::Value {
    let fallback;
    let config = match config {
        Some(c) => c,
        None => {
            fallback = Config::empty(phurax_core::Profile::Prod);
            &fallback
        }
    };
    phurax_openapi::build_document(config, &phurax_web::routes())
        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }))
}

/// The AI register of the profile in PHURAX_PROFILE as CycloneDX components
/// with the review findings, for `cargo-phurax aibom`.
#[cfg(feature = "llm")]
fn ai_report() -> serde_json::Value {
    let config = match phurax_core::Profile::from_env().and_then(Config::load) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({ "error": e.to_string() }),
    };
    match phurax_llm::Llm::from_config(&config) {
        Ok(llm) => {
            let register = llm.register();
            let (components, dependencies) = register.to_cyclonedx();
            let findings = register.findings(phurax_llm::aibom::Controls {
                audit_trail: cfg!(feature = "audit-trail"),
            });
            serde_json::json!({
                "components": components,
                "dependencies": dependencies,
                "findings": findings,
            })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    fn config(text: &str) -> Config {
        Config::from_toml_str(text, Profile::Prod).unwrap()
    }

    #[test]
    fn api_diff_accept_is_reported_without_blank_reasons() {
        let c = config(
            "[api_diff.accept]\n\"security:public:GET /api/status\" = \"status page for the \
             load balancer\"\n\"breaking:removed:GET /old\" = \"  \"\n",
        );
        let report = self_report(Some(&c));
        let accept = report["api_diff"]["accept"].as_object().unwrap();
        assert_eq!(accept.len(), 1, "{accept:?}");
        assert!(accept.contains_key("security:public:GET /api/status"));
        // A value that is not a reason is an error, not an empty list.
        let bad = config("[api_diff.accept]\n\"x\" = 1\n");
        assert!(api_diff_report(Some(&bad))["error"].is_string());
        assert_eq!(api_diff_report(None)["accept"], serde_json::json!({}));
    }

    #[cfg(feature = "openapi")]
    #[test]
    fn openapi_document_is_reported_without_a_server() {
        let report = self_report(Some(&config("[openapi]\ntitle = \"Shop\"\n")));
        assert_eq!(report["openapi"]["info"]["title"], "Shop");
        assert!(report["openapi"]["paths"].is_object());
        assert!(openapi_report(None)["openapi"].is_string());
    }
}

#[cfg(test)]
mod host_tests {
    use super::{is_local_host, is_local_request};
    use phurax_http::extract::ConnectInfo;
    use std::net::SocketAddr;

    fn local(req: &phurax_http::extract::Request) -> bool {
        is_local_request(req, &[])
    }

    fn request(peer: Option<&str>, host: &str) -> phurax_http::extract::Request {
        let mut req = phurax_http::http::Request::get("/q/dev/config.json")
            .header("host", host)
            .body(phurax_http::body::Body::empty())
            .unwrap();
        if let Some(peer) = peer {
            req.extensions_mut()
                .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        }
        req
    }

    #[test]
    fn dev_ui_needs_a_loopback_peer_and_a_local_host() {
        assert!(local(&request(Some("127.0.0.1:5000"), "localhost:8080")));
        assert!(local(&request(Some("[::1]:5000"), "[::1]:8080")));
        assert!(local(&request(
            Some("[::ffff:127.0.0.1]:5000"),
            "127.0.0.1:8080"
        )));
        // A client on the network, even one that sends `Host: localhost`.
        assert!(!local(&request(Some("192.0.2.7:5000"), "localhost:8080")));
        assert!(!local(&request(Some("[2001:db8::1]:5000"), "localhost")));
        // DNS rebinding: a local peer, a foreign Host.
        assert!(!local(&request(Some("127.0.0.1:5000"), "evil.test:8080")));
        // Unknown peer: refused.
        assert!(!local(&request(None, "localhost:8080")));
    }

    #[test]
    fn dev_ui_refuses_forwarded_and_cross_site_requests() {
        // A reverse proxy or tunnel on this machine: loopback peer and a
        // localhost Host, but it says that it forwarded the request.
        for (name, value) in [
            ("x-forwarded-for", "203.0.113.9"),
            ("forwarded", "for=203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
            ("via", "1.1 proxy"),
            ("x-forwarded-host", "dev.example.com"),
            ("cf-connecting-ip", "203.0.113.9"),
        ] {
            let mut req = request(Some("127.0.0.1:5000"), "localhost:8080");
            req.headers_mut().insert(name, value.parse().unwrap());
            assert!(!local(&req), "{name}");
        }
        // A page of another site read through the developer's browser.
        for origin in ["https://evil.test", "null"] {
            let mut req = request(Some("127.0.0.1:5000"), "localhost:8080");
            req.headers_mut().insert("origin", origin.parse().unwrap());
            assert!(!local(&req), "{origin}");
        }
        // A proxy that adds no forwarding header and rewrites Host to
        // localhost: nginx's bare `proxy_pass` speaks HTTP/1.0 upstream.
        let mut req = request(Some("127.0.0.1:5000"), "127.0.0.1:8080");
        *req.version_mut() = phurax_http::http::Version::HTTP_10;
        assert!(!local(&req), "HTTP/1.0 from a proxy");
        // One listed in trusted_proxies is never a local client, whatever
        // it sends.
        let trusted: Vec<phurax_core::IpNet> = vec!["127.0.0.1".parse().unwrap()];
        let req = request(Some("127.0.0.1:5000"), "localhost:8080");
        assert!(!is_local_request(&req, &trusted), "a trusted proxy");
        let req = request(Some("[::ffff:127.0.0.1]:5000"), "localhost:8080");
        assert!(
            !is_local_request(&req, &trusted),
            "a trusted proxy (mapped)"
        );
        let req = request(Some("[::1]:5000"), "localhost:8080");
        assert!(is_local_request(&req, &trusted), "another local peer");
        // The Dev UI's own pages (same origin) still work.
        let mut req = request(Some("127.0.0.1:5000"), "localhost:8080");
        req.headers_mut()
            .insert("origin", "http://localhost:8080".parse().unwrap());
        assert!(local(&req));
    }

    #[test]
    fn only_local_hosts_pass() {
        for ok in [
            "localhost",
            "localhost:8080",
            "127.0.0.1:8080",
            "[::1]:8080",
            "app.localhost:1",
        ] {
            assert!(is_local_host(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.test",
            "evil.test:8080",
            "127.0.0.1.evil.test",
            "localhost.evil.test",
        ] {
            assert!(!is_local_host(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod feature_tests {
    use super::*;

    /// Builds a bare application from `text` in `profile`.
    async fn build(text: &str, profile: Profile) -> Result<App> {
        Phurax::builder_bare()
            .config(Config::from_toml_str(text, profile).unwrap())
            .build()
            .await
    }

    /// `[server.tls]` (with or without client certificates) and
    /// `[auth.mtls]` without the `tls` feature: refused in every profile,
    /// never served as plain HTTP without client authentication.
    #[cfg(not(feature = "tls"))]
    #[tokio::test]
    async fn tls_settings_without_the_tls_feature_are_refused() {
        for profile in [Profile::Dev, Profile::Test, Profile::Prod] {
            for (text, section) in [
                (
                    "[server.tls]\ncert_file = \"a.pem\"\nkey_file = \"b.pem\"\n\
                     client_auth = \"require\"\nclient_ca_file = \"ca.pem\"\n",
                    "[server.tls]",
                ),
                ("[server.tls]\n", "[server.tls]"),
                (
                    "[auth.mtls.clients.billing]\nsubject = \"billing\"\n",
                    "[auth.mtls]",
                ),
            ] {
                let err = build(text, profile).await.err().expect(text).to_string();
                assert!(err.contains(section), "{profile:?} {text}: {err}");
                assert!(err.contains("`tls` feature"), "{profile:?} {text}: {err}");
            }
        }
    }

    /// An enabled `[server.http3]` without the `http3` feature: refused in
    /// every profile. Switched off, it changes nothing and is accepted.
    #[cfg(not(feature = "http3"))]
    #[tokio::test]
    async fn http3_settings_without_the_http3_feature_are_refused() {
        for profile in [Profile::Dev, Profile::Test, Profile::Prod] {
            let text = "[server.http3]\nenabled = true\ncert_file = \"a\"\nkey_file = \"b\"\n";
            let err = build(text, profile).await.err().expect(text).to_string();
            assert!(err.contains("[server.http3]"), "{profile:?}: {err}");
            assert!(err.contains("`http3` feature"), "{profile:?}: {err}");
            let off = build("[server.http3]\nenabled = false\n", profile).await;
            assert!(off.is_ok(), "{profile:?}: {:?}", off.err());
        }
    }

    #[tokio::test]
    async fn no_transport_settings_build() {
        assert!(build("", Profile::Test).await.is_ok());
    }
}

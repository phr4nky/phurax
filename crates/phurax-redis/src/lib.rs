//! Redis client, injectable with `#[inject] redis: Redis`.
//!
//! ```toml
//! [redis]
//! url = "redis://localhost:6379"   # omitted in dev/test: a Dev Service starts
//! ```
//!
//! TLS: `rediss://host:6380`. The connection follows the process's TLS
//! policy (`[network] post_quantum`: the hybrid X25519MLKEM768 is offered
//! first, and with `"require"` a server without it is refused) and trusts
//! the system roots, or `[network] ca_certs` when set.
//!
//! In prod a connection without verified TLS (`redis://`, or `rediss://`
//! with `#insecure`) is refused, unless `redis.allow_plaintext = true`
//! (the network already encrypts, e.g. a service mesh), as
//! `messaging.allow_plaintext` for Kafka and NATS. Unix sockets
//! (`redis+unix://`, `unix://`) are not on the network.
//!
//! ```ignore
//! use phurax::redis::AsyncCommands;
//! let mut conn = self.redis.connection();
//! let _: () = conn.set("key", "value").await?;
//! ```

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{BoxFuture, Component, Config, Container, Error, Extension, HealthCheck, Result};
use redis::aio::ConnectionManager;

pub use redis;
pub use redis::AsyncCommands;

/// A Redis client for `url`. `rediss://` URLs use TLS under the process's
/// TLS policy (post-quantum key exchange, see `[network]`) and trust
/// `network.ca_certs` when set, else the system roots. Credentials in the
/// URL never appear in the error.
pub fn open_client(url: &str, network: &phurax_core::NetworkConfig) -> Result<redis::Client> {
    let invalid = |e: redis::RedisError| {
        Error::config(format!(
            "invalid redis.url: {:?} (redis://host:6379 or rediss://host:6380)",
            e.kind()
        ))
    };
    if !url.starts_with("rediss://") || network.ca_certs.is_empty() {
        return redis::Client::open(url).map_err(invalid);
    }
    let root_cert = network.ca_bundles()?.concat();
    redis::Client::build_with_tls(
        url,
        redis::TlsCertificates {
            client_tls: None,
            root_cert: Some(root_cert),
        },
    )
    .map_err(invalid)
}

/// Why `url` travels without verified TLS, if it does: `redis://` sends
/// commands and the password in clear text, `#insecure` skips the
/// certificate check. `None` for `rediss://` (`valkeys://`) and Unix
/// sockets.
pub fn plaintext(url: &str) -> Option<&'static str> {
    let lower = url.trim().to_ascii_lowercase();
    let scheme = lower.split_once("://").map_or("", |(s, _)| s);
    match scheme {
        "redis+unix" | "valkey+unix" | "unix" => None,
        "rediss" | "valkeys" => lower
            .split_once('#')
            .is_some_and(|(_, f)| f == "insecure")
            .then_some("rediss:// with #insecure does not check the certificate"),
        _ => Some("redis:// is not encrypted"),
    }
}

/// The prod check of `url`: an error without verified TLS unless
/// `allow_plaintext`. Nothing in dev and test.
pub fn check_transport(url: &str, prod: bool, allow_plaintext: bool) -> Result<()> {
    match plaintext(url) {
        Some(why) if prod && !allow_plaintext => Err(Error::config(format!(
            "Redis connection without verified TLS in prod ({why}): use a rediss:// URL, or \
             redis.allow_plaintext = true if the network already encrypts (service mesh)"
        ))),
        _ => Ok(()),
    }
}

/// A multiplexed, auto-reconnecting Redis connection. Cheap to clone.
#[derive(Clone)]
pub struct Redis(ConnectionManager);

impl Redis {
    /// A connection handle for commands.
    pub fn connection(&self) -> ConnectionManager {
        self.0.clone()
    }
}

impl Component for Redis {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Redis>().map(|r| (*r).clone()).ok_or_else(|| {
                Error::Injection(
                    "`Redis` is provided by the redis extension, which did not start".into(),
                )
            })
        })
    }
}

struct RedisHealth(ConnectionManager);

#[async_trait]
impl HealthCheck for RedisHealth {
    fn name(&self) -> &str {
        "redis"
    }
    async fn check(&self) -> std::result::Result<(), String> {
        let mut c = self.0.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut c)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Connects to Redis and registers [`Redis`] and a health check.
#[derive(Default)]
pub struct RedisExtension;

#[async_trait]
impl Extension for RedisExtension {
    fn name(&self) -> &'static str {
        "redis"
    }

    #[allow(unused_variables)]
    async fn configure(&self, config: &mut Config) -> Result<()> {
        #[cfg(feature = "devservices")]
        if !config.contains("redis.url") && phurax_devservices::enabled(config) {
            let image = phurax_devservices::image(config, "redis", "redis:7-alpine")?;
            let spec = phurax_devservices::DevService::new("redis", image, 6379);
            let running = phurax_devservices::start(config, &spec).await?;
            config.set(
                "redis.url",
                format!("redis://{}:{}", running.host, running.port),
            );
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let url: String = container.config().get("redis.url")?;
        check_transport(
            &url,
            container.config().profile() == phurax_core::Profile::Prod,
            container.config().get_or("redis.allow_plaintext", false)?,
        )?;
        let network = phurax_core::NetworkConfig::load(container.config())?;
        let client = open_client(&url, &network)?;
        let start = std::time::Instant::now();
        let manager = loop {
            match ConnectionManager::new(client.clone()).await {
                Ok(m) => break m,
                Err(e) if start.elapsed() > Duration::from_secs(30) => {
                    return Err(Error::config(format!("cannot connect to Redis: {e}")));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        };
        container.add_health_check(Arc::new(RedisHealth(manager.clone())));
        container.insert(Redis(manager));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plaintext and unverified Redis connections are refused in
    /// prod unless `redis.allow_plaintext`.
    #[test]
    fn prod_refuses_plaintext_redis() {
        for url in [
            "redis://cache.internal:6379",
            "REDIS://cache.internal:6379/0",
            "rediss://cache.internal:6380/#insecure",
            "rediss://cache.internal:6380#insecure",
            "valkey://cache.internal:6379",
            "valkeys://cache.internal:6380#insecure",
        ] {
            let e = check_transport(url, true, false)
                .expect_err(url)
                .to_string();
            assert!(e.contains("redis.allow_plaintext"), "{e}");
            assert!(check_transport(url, true, true).is_ok(), "{url}");
            assert!(check_transport(url, false, false).is_ok(), "{url}");
        }
        for url in [
            "rediss://cache.internal:6380",
            "rediss://user:pw@cache.internal:6380/2",
            "rediss://cache.internal:6380/#notinsecure",
            "redis+unix:///run/redis.sock",
            "unix:///run/redis.sock",
            "valkeys://cache.internal:6380",
            "valkey+unix:///run/valkey.sock",
        ] {
            assert!(check_transport(url, true, false).is_ok(), "{url}");
        }
    }
}

//! Redis client, injectable with `#[inject] redis: Redis`.
//!
//! ```toml
//! [redis]
//! url = "redis://localhost:6379"   # omitted in dev/test: a Dev Service starts
//! ```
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
            let image: String =
                config.get_or("devservices.redis.image", "redis:7-alpine".to_string())?;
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
        let client = redis::Client::open(url.as_str())
            .map_err(|e| Error::config(format!("invalid redis.url: {e}")))?;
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

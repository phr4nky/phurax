//! NATS backend: core NATS with queue groups (one member of a group gets
//! each message).

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use phurax_core::{Error, Result};

use crate::{Broker, Dispatch};

pub(crate) struct NatsBroker {
    client: async_nats::Client,
}

impl NatsBroker {
    pub(crate) async fn connect(url: &str) -> Result<Self> {
        let start = Instant::now();
        loop {
            match async_nats::connect(url).await {
                Ok(client) => return Ok(Self { client }),
                Err(e) if start.elapsed() > Duration::from_secs(30) => {
                    return Err(Error::config(format!("cannot connect to NATS: {e}")));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
    }
}

#[async_trait]
impl Broker for NatsBroker {
    async fn publish(&self, topic: &str, _key: Option<&[u8]>, payload: Vec<u8>) -> Result<()> {
        self.client
            .publish(topic.to_string(), payload.into())
            .await
            .map_err(Error::internal)?;
        // Wait until the server has the message, so a returned Ok means sent.
        self.client.flush().await.map_err(Error::internal)
    }

    async fn consume(
        &self,
        topic: &str,
        group: &str,
        dispatch: Arc<Dispatch>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let mut sub = self
            .client
            .queue_subscribe(topic.to_string(), group.to_string())
            .await
            .map_err(Error::internal)?;
        // Make sure the subscription is registered before publishers run.
        self.client.flush().await.map_err(Error::internal)?;
        Ok(tokio::spawn(async move {
            while let Some(msg) = sub.next().await {
                dispatch.handle(None, msg.payload.to_vec()).await;
            }
        }))
    }

    async fn health(&self) -> std::result::Result<(), String> {
        match self.client.connection_state() {
            async_nats::connection::State::Connected => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }
}

#[cfg(feature = "devservices")]
pub(crate) async fn dev_service(config: &phurax_core::Config) -> Result<String> {
    let image: String = config.get_or("devservices.nats.image", "nats:2.15-alpine".to_string())?;
    let spec = phurax_devservices::DevService::new("nats", image, 4222);
    let running = phurax_devservices::start(config, &spec).await?;
    Ok(format!("nats://{}:{}", running.host, running.port))
}

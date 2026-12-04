//! Wires [`WsTickets`](phurax_web::ws::WsTickets) into the application: the
//! ticket store from `[http.websockets] ticket_store` and the middleware that
//! redeems tickets on handshakes.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use phurax_core::{Container, Error, Extension, Result};
use phurax_web::ws::{MemoryTicketStore, TicketStore, WsTickets, redeem_tickets};

/// Registers [`WsTickets`] and redeems tickets on WebSocket handshakes.
#[derive(Default)]
pub(crate) struct WsTicketsExtension;

#[async_trait]
impl Extension for WsTicketsExtension {
    fn name(&self) -> &'static str {
        "websocket-tickets"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let ttl: u64 = config.get_or("http.websockets.ticket_ttl_secs", 30u64)?;
        let max: i64 = config.get_or("http.websockets.max_tickets", 10_000i64)?;
        let store: String = config.get_or("http.websockets.ticket_store", "memory".to_string())?;
        let store: Arc<dyn TicketStore> = match store.as_str() {
            "redis" => redis_store(container)?,
            // Other values are refused by the HTTP hardening with a clear message.
            _ => Arc::new(MemoryTicketStore::new(max.max(1) as usize)),
        };
        container.insert(WsTickets::new(store, Duration::from_secs(ttl.max(1))));
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let tickets = container
            .try_get::<WsTickets>()
            .ok_or_else(|| Error::Injection("WebSocket tickets missing".into()))?;
        Ok(router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| redeem_tickets(tickets.clone(), req, next),
        )))
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn TicketStore>> {
    Err(Error::config(
        "http.websockets.ticket_store = \"redis\" needs the `redis` feature of phurax",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container) -> Result<Arc<dyn TicketStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config(
            "http.websockets.ticket_store = \"redis\" needs the redis extension (`[redis] url`)",
        )
    })?;
    Ok(Arc::new(redis_store::RedisTicketStore(redis.connection())))
}

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use phurax_web::ws::TicketStore;
    use sha2::{Digest, Sha256};

    /// Tickets in Redis, shared by all instances. Keys are SHA-256 hashes, so
    /// a copy of the Redis data contains no usable tickets.
    pub(super) struct RedisTicketStore(pub(super) ConnectionManager);

    fn key(ticket: &str) -> String {
        let hash = Sha256::digest(ticket.as_bytes());
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        format!("phurax:ws-ticket:{hex}")
    }

    fn unavailable(e: redis::RedisError) -> Error {
        tracing::warn!(error = %e, "WebSocket ticket store unavailable");
        Error::unavailable("the WebSocket ticket store is unavailable")
    }

    impl TicketStore for RedisTicketStore {
        fn put<'a>(
            &'a self,
            ticket: &'a str,
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.0.clone();
                redis::cmd("SET")
                    .arg(key(ticket))
                    .arg(value)
                    .arg("PX")
                    .arg(ttl.as_millis() as u64)
                    .arg("NX")
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }

        fn take<'a>(&'a self, ticket: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let mut c = self.0.clone();
                // GETDEL: read and remove in one step, so a ticket works once
                // even if two instances redeem it at the same moment.
                redis::cmd("GETDEL")
                    .arg(key(ticket))
                    .query_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }
    }
}

//! Wires [`WsTickets`](phurax_web::ws::WsTickets) into the application: the
//! ticket store from `[http.websockets] ticket_store` and the middleware that
//! redeems tickets on handshakes.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use phurax_core::{Container, Error, Extension, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::middleware::Next;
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
        let per_subject: u64 = config.get_or("http.websockets.max_tickets_per_subject", 20u64)?;
        let store: String = config.get_or("http.websockets.ticket_store", "memory".to_string())?;
        let store: Arc<dyn TicketStore> = match store.as_str() {
            "redis" => redis_store(container)?,
            // Other values are refused by the HTTP hardening with a clear message.
            _ => Arc::new(MemoryTicketStore::new(max.max(1) as usize)),
        };
        // Extensions that issue credentials add their checks to the same
        // list (sessions, API keys), so a ticket of an ended one is refused.
        let checks = phurax_core::CredentialChecks::of(container);
        let mut tickets = WsTickets::new(store, Duration::from_secs(ttl.max(1)))
            .max_per_subject(per_subject)
            .credential_checks(checks);
        // Tickets carry the principal without the mapped permissions and
        // get the mapping in force when redeemed, as every request does.
        let permissions: phurax_core::PermissionMap = config.get_section("auth.permissions")?;
        if !permissions.is_empty() {
            tickets = tickets.permission_map(Arc::new(permissions));
        }
        container.insert(tickets);
        Ok(())
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let tickets = container
            .try_get::<WsTickets>()
            .ok_or_else(|| Error::Injection("WebSocket tickets missing".into()))?;
        Ok(router.layer(phurax_http::middleware::from_fn(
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
    Ok(Arc::new(redis_store::RedisTicketStore {
        conn: redis.connection(),
        binding: crate::namespace::Binding::load(container.config())?,
    }))
}

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use phurax_web::ws::TicketStore;
    use sha2::{Digest, Sha256};

    use crate::namespace::Binding;

    /// Tickets in Redis, shared by all instances. Keys are SHA-256 hashes, so
    /// a copy of the Redis data contains no usable tickets. Keys and values
    /// carry the application's namespace: another application on the same
    /// Redis neither finds nor accepts this one's tickets.
    pub(super) struct RedisTicketStore {
        pub(super) conn: ConnectionManager,
        pub(super) binding: Binding,
    }

    fn hex(value: &str) -> String {
        Sha256::digest(value.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub(super) fn key(namespace: &str, ticket: &str) -> String {
        format!("phurax:{namespace}:ws-ticket:{}", hex(ticket))
    }

    /// The unused-ticket count of a subject (hashed: no ids in Redis).
    pub(super) fn held_key(namespace: &str, subject: &str) -> String {
        format!("phurax:{namespace}:ws-ticket-held:{}", hex(subject))
    }

    /// A ticket's value stored under `key` if this application sealed it.
    pub(super) fn unseal(binding: &Binding, key: &str, stored: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let value = binding.open(key, &stored?);
        if value.is_none() {
            tracing::warn!(target: "phurax::audit", action = "ws_ticket.foreign", "WebSocket ticket of another application refused");
        }
        value
    }

    /// Decrements only an existing count: a DECR on an expired key would
    /// create one without expiry.
    const RELEASE: &str = "if redis.call('EXISTS', KEYS[1]) == 1 and tonumber(redis.call('GET', KEYS[1])) > 0 then return redis.call('DECR', KEYS[1]) end return 0";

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
                let mut c = self.conn.clone();
                let k = key(&self.binding.namespace, ticket);
                redis::cmd("SET")
                    .arg(&k)
                    .arg(self.binding.seal(&k, &value))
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
                let mut c = self.conn.clone();
                // GETDEL: read and remove in one step, so a ticket works once
                // even if two instances redeem it at the same moment.
                let k = key(&self.binding.namespace, ticket);
                let stored = redis::cmd("GETDEL")
                    .arg(&k)
                    .query_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(unseal(&self.binding, &k, stored))
            })
        }

        fn hold<'a>(&'a self, subject: &'a str, ttl: Duration) -> BoxFuture<'a, Result<u64>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = held_key(&self.binding.namespace, subject);
                let (n,): (u64,) = redis::pipe()
                    .atomic()
                    .incr(&k, 1u64)
                    .pexpire(&k, ttl.as_millis() as i64)
                    .ignore()
                    .query_async(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(n)
            })
        }

        fn release<'a>(&'a self, subject: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::Script::new(RELEASE)
                    .key(held_key(&self.binding.namespace, subject))
                    .invoke_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(())
            })
        }
    }
}

#[cfg(all(test, feature = "redis"))]
mod tests {
    use super::redis_store::{held_key, key, unseal};
    use crate::namespace::{Binding, seal};

    #[test]
    fn applications_do_not_share_tickets() {
        // Different keys: app B never finds app A's ticket.
        assert_ne!(key("shop", "t"), key("admin", "t"));
        assert!(key("shop", "t").starts_with("phurax:shop:ws-ticket:"));
        assert!(!key("shop", "t").contains(":t"));
        assert_ne!(held_key("shop", "alice"), held_key("admin", "alice"));
        // And a value of app A under app B's key is refused.
        let shop = Binding::new("shop".into(), None);
        let admin = Binding::new("admin".into(), None);
        let stored = seal("shop", b"{\"subject\":\"alice\"}");
        assert_eq!(unseal(&admin, "k", Some(stored.clone())), None);
        assert_eq!(
            unseal(&shop, "k", Some(stored)).as_deref(),
            Some(&b"{\"subject\":\"alice\"}"[..])
        );
        assert_eq!(unseal(&shop, "k", Some(b"{}".to_vec())), None);
        assert_eq!(unseal(&shop, "k", None), None);
        // With app.store_secret a Redis writer cannot plant a ticket.
        let secret = Binding::new("shop".into(), Some("0123456789abcdef0123456789abcdef"));
        let k = key("shop", "t");
        let forged = shop.seal(&k, b"{\"subject\":\"admin\",\"roles\":[\"admin\"]}");
        assert_eq!(unseal(&secret, &k, Some(forged)), None);
    }
}

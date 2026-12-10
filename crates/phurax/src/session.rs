//! Wires [`Sessions`](phurax_security::session::Sessions) into the
//! application: `[auth.session]`, the store (memory or Redis), the login
//! endpoints and the session middleware.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use phurax_core::{Container, Error, Extension, Result};
use phurax_security::session::{
    MemorySessionStore, SessionConfig, SessionStore, Sessions, authenticate_session,
};
use phurax_security::{OidcConfig, Verifier};

/// Cookie sessions for browser frontends (`[auth.session] enabled = true`).
#[derive(Default)]
pub struct SessionExtension;

#[async_trait]
impl Extension for SessionExtension {
    fn name(&self) -> &'static str {
        "session"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let mut cfg: SessionConfig = config.get_section("auth.session")?;
        if !cfg.enabled {
            return Ok(());
        }
        let dev_or_test = config.profile().is_dev_or_test();
        // The Keycloak Dev Service's realm has a public client for this.
        if cfg.client_id.is_none() && dev_or_test {
            cfg.client_id = Some("phurax-app".into());
        }
        cfg.validate(dev_or_test)?;
        let verifier = container.try_get::<Verifier>().ok_or_else(|| {
            Error::config("auth.session needs the oidc extension (`[auth.oidc] issuer`)")
        })?;
        let oidc: OidcConfig = config.get_section("auth.oidc")?;
        let store: Arc<dyn SessionStore> = match cfg.store.as_str() {
            "redis" => redis_store(container)?,
            _ => Arc::new(MemorySessionStore::new(cfg.max_sessions.max(1))),
        };
        let passkeys: phurax_security::passkeys::PasskeyConfig =
            config.get_section("auth.passkeys")?;
        if passkeys.enabled && cfg.store != "redis" && !dev_or_test {
            return Err(Error::config(
                "auth.passkeys needs auth.session.store = \"redis\" in prod: the memory store \
                 loses registered passkeys at every restart",
            ));
        }
        let network = phurax_core::NetworkConfig::load(config)?;
        container.insert(
            Sessions::new(cfg, &oidc.issuer, verifier, store, dev_or_test)
                .with_network(&network)?
                .with_passkeys(passkeys)?,
        );
        Ok(())
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        Ok(container.try_get::<Sessions>().map(|s| s.routes()))
    }

    fn provides_identity(&self) -> bool {
        true
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let Some(sessions) = container.try_get::<Sessions>() else {
            return Ok(router);
        };
        Ok(router.layer(axum::middleware::from_fn(
            move |req: Request, next: Next| authenticate_session(sessions.clone(), req, next),
        )))
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn SessionStore>> {
    Err(Error::config(
        "auth.session.store = \"redis\" needs the `redis` feature of phurax (`cargo phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container) -> Result<Arc<dyn SessionStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config("auth.session.store = \"redis\" needs the redis extension (`[redis] url`)")
    })?;
    Ok(Arc::new(redis_store::RedisSessionStore {
        conn: redis.connection(),
        namespace: crate::namespace::app_namespace(container.config())?,
    }))
}

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use phurax_security::session::SessionStore;

    use crate::namespace::{open, seal};

    /// Sessions in Redis, shared by all instances. Keys are hashes and
    /// values are encrypted (see `phurax_security::session`). Keys and
    /// values carry the application's namespace: another application on
    /// the same Redis neither finds nor accepts this one's sessions and
    /// passkeys.
    pub(super) struct RedisSessionStore {
        pub(super) conn: ConnectionManager,
        pub(super) namespace: String,
    }

    pub(super) fn key(namespace: &str, k: &str) -> String {
        format!("phurax:{namespace}:{k}")
    }

    /// A stored value if it belongs to `namespace`.
    pub(super) fn unseal(namespace: &str, stored: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let value = open(namespace, &stored?);
        if value.is_none() {
            tracing::warn!(target: "phurax::audit", action = "session.foreign", "session record of another application refused");
        }
        value
    }

    fn unavailable(e: redis::RedisError) -> Error {
        tracing::warn!(error = %e, "session store unavailable");
        Error::unavailable("the session store is unavailable")
    }

    impl SessionStore for RedisSessionStore {
        fn put<'a>(
            &'a self,
            k: &'a str,
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::cmd("SET")
                    .arg(key(&self.namespace, k))
                    .arg(seal(&self.namespace, &value))
                    .arg("PX")
                    .arg(ttl.as_millis() as u64)
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }

        fn get<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let stored = redis::cmd("GET")
                    .arg(key(&self.namespace, k))
                    .query_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(unseal(&self.namespace, stored))
            })
        }

        fn take<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let stored = redis::cmd("GETDEL")
                    .arg(key(&self.namespace, k))
                    .query_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(unseal(&self.namespace, stored))
            })
        }

        fn delete<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::cmd("DEL")
                    .arg(key(&self.namespace, k))
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }
    }
}

#[cfg(all(test, feature = "redis"))]
mod tests {
    use super::redis_store::{key, unseal};
    use crate::namespace::seal;

    #[test]
    fn applications_do_not_share_sessions_or_passkeys() {
        for k in ["session:abc", "passkey-user:abc", "passkey-cred:abc"] {
            assert_ne!(key("shop", k), key("admin", k));
            assert_eq!(key("shop", k), format!("phurax:shop:{k}"));
        }
        let record = seal("shop", b"sealed-session");
        assert_eq!(unseal("admin", Some(record.clone())), None);
        assert_eq!(
            unseal("shop", Some(record)).as_deref(),
            Some(&b"sealed-session"[..])
        );
        // A record written before namespaces (no binding) is not honoured.
        assert_eq!(unseal("shop", Some(b"sealed-session".to_vec())), None);
    }
}

//! Wires [`Sessions`](phurax_security::session::Sessions) into the
//! application: `[auth.session]`, the store (memory or Redis), the login
//! endpoints and the session middleware.

use std::sync::Arc;

use async_trait::async_trait;
use phurax_core::{Container, Error, Extension, Result};
use phurax_http::Router;
use phurax_http::extract::Request;
use phurax_http::middleware::Next;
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
            "redis" => redis_store(container, &cfg)?,
            _ => Arc::new(
                MemorySessionStore::new(cfg.max_sessions.max(1))
                    .with_limits(cfg.max_pending_per_client, cfg.max_sessions_per_subject),
            ),
        };
        let passkeys: phurax_security::passkeys::PasskeyConfig =
            config.get_section("auth.passkeys")?;
        if passkeys.enabled && cfg.store != "redis" && !dev_or_test {
            return Err(Error::config(
                "auth.passkeys needs auth.session.store = \"redis\" in prod: the memory store \
                 loses registered passkeys at every restart",
            ));
        }
        // Seen DPoP proofs are shared through the Redis session store
        // (`[auth.dpop] replay_store`), so a replay to another instance is
        // refused.
        if cfg.store == "redis"
            && let Some(dpop) = container.try_get::<phurax_security::Dpop>()
        {
            dpop.connect_replay_store(store.clone());
        }
        let network = phurax_core::NetworkConfig::load(config)?;
        // `#[middleware(global)]` runs around the login and passkey
        // endpoints too (resolved in `on_start`).
        container.insert(SessionMiddleware::default());
        let sessions = container.insert(
            Sessions::new(cfg, &oidc.issuer, verifier, store, dev_or_test)
                .with_network(&network)?
                .with_passkeys(passkeys)?,
        );
        // Work that runs as a session's principal later (an approved agent
        // tool call) asks whether the session still holds.
        phurax_core::CredentialChecks::of(container).add(sessions);
        Ok(())
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        let Some(sessions) = container.try_get::<Sessions>() else {
            return Ok(None);
        };
        let chain = container
            .try_get::<SessionMiddleware>()
            .map(|m| m.0.clone())
            .unwrap_or_default();
        Ok(Some(sessions.routes().layer(
            phurax_http::middleware::from_fn(move |req: Request, next: Next| {
                chain.clone().run(req, next)
            }),
        )))
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        if let Some(m) = container.try_get::<SessionMiddleware>() {
            m.0.resolve(container).await?;
        }
        Ok(())
    }

    fn provides_identity(&self) -> bool {
        true
    }

    fn wrap(&self, router: Router, container: &Arc<Container>) -> Result<Router> {
        let Some(sessions) = container.try_get::<Sessions>() else {
            return Ok(router);
        };
        Ok(router.layer(phurax_http::middleware::from_fn(
            move |req: Request, next: Next| authenticate_session(sessions.clone(), req, next),
        )))
    }
}

/// The global middleware around the session endpoints.
#[derive(Default)]
struct SessionMiddleware(phurax_web::middleware::GlobalChain);

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container, _: &SessionConfig) -> Result<Arc<dyn SessionStore>> {
    Err(Error::config(
        "auth.session.store = \"redis\" needs the `redis` feature of phurax (`cargo-phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container, cfg: &SessionConfig) -> Result<Arc<dyn SessionStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config("auth.session.store = \"redis\" needs the redis extension (`[redis] url`)")
    })?;
    Ok(Arc::new(redis_store::RedisSessionStore {
        conn: redis.connection(),
        binding: crate::namespace::Binding::load(container.config())?,
        max_pending: cfg.max_sessions.max(1),
        max_pending_per_client: cfg.max_pending_per_client,
        max_per_subject: cfg.max_sessions_per_subject.max(1),
        max_age: std::time::Duration::from_secs(cfg.max_age_secs),
    }))
}

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use phurax_core::{BoxFuture, Error, Result};
    use phurax_redis::redis::{self, aio::ConnectionManager};
    use phurax_security::session::SessionStore;

    use crate::namespace::Binding;

    /// Sessions in Redis, shared by all instances. Keys are hashes and
    /// values are encrypted (see `phurax_security::session`). Keys and
    /// values carry the application's namespace: another application on
    /// the same Redis neither finds nor accepts this one's sessions and
    /// passkeys. Pending logins and passkey challenges, which anyone can
    /// create without logging in, are indexed in a sorted set and capped at
    /// `max_pending` (`auth.session.max_sessions`): the oldest of the client
    /// holding the most is dropped first, so a flood of them neither grows
    /// Redis without bound, nor stops new logins, nor drops another
    /// client's single login. One subject holds at most `max_per_subject`
    /// sessions (`auth.session.max_sessions_per_subject`, as in the memory
    /// store): a new login over it ends that subject's oldest session.
    /// Sessions as a whole are bounded by Redis' memory, not by
    /// `max_sessions`.
    pub(super) struct RedisSessionStore {
        pub(super) conn: ConnectionManager,
        pub(super) binding: Binding,
        pub(super) max_pending: usize,
        pub(super) max_pending_per_client: usize,
        pub(super) max_per_subject: usize,
        /// The longest a session lives (`auth.session.max_age_secs`): how
        /// long a subject's index has to outlive its newest session.
        pub(super) max_age: Duration,
    }

    pub(super) fn key(namespace: &str, k: &str) -> String {
        format!("phurax:{namespace}:{k}")
    }

    /// The sorted set of pending keys, scored by their expiry (ms).
    pub(super) fn pending_index(namespace: &str) -> String {
        key(namespace, "pending-index")
    }

    /// The sorted set of one client's pending keys (`client` is a hash of
    /// its address, see `phurax_security::session::client_bucket`).
    pub(super) fn client_index(namespace: &str, client: &str) -> String {
        key(namespace, &format!("pending-client:{client}"))
    }

    /// The sorted set of the clients holding pending entries, scored by how
    /// many their index holds (an upper bound: keys taken since still count
    /// until they expire).
    pub(super) fn clients_index(namespace: &str) -> String {
        key(namespace, "pending-clients")
    }

    /// Stores a pending entry and keeps at most `ARGV[3]` of them: drops
    /// expired index entries, then, over the limit, the oldest pending
    /// entry (and its value) of the client holding the most, so a flood
    /// from many addresses drops its own entries before another client's
    /// single login. Atomic, so instances sharing the Redis cannot
    /// overshoot the cap together. Uses the server's clock.
    /// A client over `ARGV[4]` pending entries (0: no client known, not
    /// capped) drops its own oldest first, never another client's.
    /// KEYS[1] index, KEYS[2] entry, KEYS[3] client index (`ARGV[6]` ..
    /// `ARGV[5]`), KEYS[4] clients; ARGV[1] value, ARGV[2] ttl ms, ARGV[3]
    /// max, ARGV[4] max per client, ARGV[5] client, ARGV[6] the prefix of
    /// the client indexes (the script reaches other clients' indexes by it).
    pub(super) const PUT_PENDING: &str = r"
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local ttl = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
redis.call('SET', KEYS[2], ARGV[1], 'PX', ttl)
redis.call('ZADD', KEYS[1], now + ttl, KEYS[2])
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
redis.call('ZADD', KEYS[3], now + ttl, KEYS[2])
if tonumber(ARGV[4]) > 0 then
  local own = redis.call('ZCARD', KEYS[3]) - tonumber(ARGV[4])
  if own > 0 then
    local old = redis.call('ZPOPMIN', KEYS[3], own)
    for i = 1, #old, 2 do
      redis.call('DEL', old[i])
      redis.call('ZREM', KEYS[1], old[i])
    end
  end
end
if redis.call('PTTL', KEYS[3]) < ttl then redis.call('PEXPIRE', KEYS[3], ttl) end
redis.call('ZADD', KEYS[4], redis.call('ZCARD', KEYS[3]), ARGV[5])
for _, c in ipairs(redis.call('ZRANDMEMBER', KEYS[4], 2)) do
  if redis.call('EXISTS', ARGV[6] .. c) == 0 then redis.call('ZREM', KEYS[4], c) end
end
local over = redis.call('ZCARD', KEYS[1]) - tonumber(ARGV[3])
local steps = 0
while over > 0 and steps < 1000 do
  steps = steps + 1
  local top = redis.call('ZREVRANGE', KEYS[4], 0, 0)[1]
  if not top then break end
  local list = ARGV[6] .. top
  redis.call('ZREMRANGEBYSCORE', list, '-inf', now)
  local old = redis.call('ZPOPMIN', list)
  if old[1] then
    redis.call('DEL', old[1])
    if redis.call('ZREM', KEYS[1], old[1]) == 1 then over = over - 1 end
  end
  local left = redis.call('ZCARD', list)
  if left > 0 then redis.call('ZADD', KEYS[4], left, top) else redis.call('ZREM', KEYS[4], top) end
end
if over > 0 then
  local old = redis.call('ZPOPMIN', KEYS[1], over)
  for i = 1, #old, 2 do redis.call('DEL', old[i]) end
end
if redis.call('PTTL', KEYS[1]) < ttl then redis.call('PEXPIRE', KEYS[1], ttl) end
if redis.call('PTTL', KEYS[4]) < ttl then redis.call('PEXPIRE', KEYS[4], ttl) end
return 0
";

    /// The sorted set of one subject's session keys, scored by when they
    /// were created (ms). The subject is hashed: Redis key names do not
    /// show who is logged in.
    pub(super) fn subject_index(namespace: &str, subject: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"phurax-session-subject:");
        h.update(subject.as_bytes());
        let hash: String = h.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        key(namespace, &format!("session-subject:{hash}"))
    }

    /// Stores a new session and keeps at most `ARGV[3]` per subject:
    /// forgets index entries of sessions that ended (logged out, expired),
    /// then ends the subject's oldest sessions to make room. Atomic, so
    /// logins on several instances cannot overshoot the cap together.
    /// Uses the server's clock. KEYS[1] session, KEYS[2] subject index;
    /// ARGV[1] value, ARGV[2] ttl ms, ARGV[3] max per subject, ARGV[4] the
    /// longest a session lives (ms).
    pub(super) const PUT_SESSION: &str = r"
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
for _, k in ipairs(redis.call('ZRANGE', KEYS[2], 0, -1)) do
  if k ~= KEYS[1] and redis.call('EXISTS', k) == 0 then redis.call('ZREM', KEYS[2], k) end
end
redis.call('ZREM', KEYS[2], KEYS[1])
local over = redis.call('ZCARD', KEYS[2]) - tonumber(ARGV[3]) + 1
if over > 0 then
  local old = redis.call('ZPOPMIN', KEYS[2], over)
  for i = 1, #old, 2 do redis.call('DEL', old[i]) end
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('ZADD', KEYS[2], now, KEYS[1])
local keep = math.max(tonumber(ARGV[2]), tonumber(ARGV[4]))
if redis.call('PTTL', KEYS[2]) < keep then redis.call('PEXPIRE', KEYS[2], keep) end
return 0
";

    /// Compare-and-set: replaces KEYS[1] with ARGV[2] for ARGV[3] ms only
    /// if it still holds ARGV[1]; 1 if replaced. Sealing is deterministic
    /// (see `Binding::seal`), so the sealed form of the value read compares.
    pub(super) const REPLACE: &str = r"
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
  return 1
end
return 0
";

    /// A value stored under `key` if this application sealed it there.
    pub(super) fn unseal(binding: &Binding, key: &str, stored: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let value = binding.open(key, &stored?);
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
                let k = key(&self.binding.namespace, k);
                redis::cmd("SET")
                    .arg(&k)
                    .arg(self.binding.seal(&k, &value))
                    .arg("PX")
                    .arg(ttl.as_millis() as u64)
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }

        /// `SET … XX`: a session logged out meanwhile is not stored again.
        fn put_if_exists<'a>(
            &'a self,
            k: &'a str,
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = key(&self.binding.namespace, k);
                let set = redis::cmd("SET")
                    .arg(&k)
                    .arg(self.binding.seal(&k, &value))
                    .arg("XX")
                    .arg("PX")
                    .arg((ttl.as_millis() as u64).max(1))
                    .query_async::<Option<String>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(set.is_some())
            })
        }

        /// `SET … NX`: of instances recording the same DPoP proof, one wins.
        fn put_if_absent<'a>(
            &'a self,
            k: &'a str,
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = key(&self.binding.namespace, k);
                let set = redis::cmd("SET")
                    .arg(&k)
                    .arg(self.binding.seal(&k, &value))
                    .arg("NX")
                    .arg("PX")
                    .arg((ttl.as_millis() as u64).max(1))
                    .query_async::<Option<String>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(set.is_some())
            })
        }

        fn replace<'a>(
            &'a self,
            k: &'a str,
            current: &'a [u8],
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<bool>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = key(&self.binding.namespace, k);
                let replaced = redis::cmd("EVAL")
                    .arg(REPLACE)
                    .arg(1)
                    .arg(&k)
                    .arg(self.binding.seal(&k, current))
                    .arg(self.binding.seal(&k, &value))
                    .arg((ttl.as_millis() as u64).max(1))
                    .query_async::<i64>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(replaced == 1)
            })
        }

        fn put_pending<'a>(
            &'a self,
            k: &'a str,
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let client = phurax_security::session::client_bucket();
                let per_client = if client.is_some() {
                    self.max_pending_per_client.max(1)
                } else {
                    0
                };
                let ns = &self.binding.namespace;
                let k = key(ns, k);
                let client = client.as_deref().unwrap_or("none");
                redis::cmd("EVAL")
                    .arg(PUT_PENDING)
                    .arg(4)
                    .arg(pending_index(ns))
                    .arg(&k)
                    .arg(client_index(ns, client))
                    .arg(clients_index(ns))
                    .arg(self.binding.seal(&k, &value))
                    .arg((ttl.as_millis() as u64).max(1))
                    .arg(self.max_pending.max(1))
                    .arg(per_client)
                    .arg(client)
                    .arg(client_index(ns, ""))
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }

        fn put_new_session<'a>(
            &'a self,
            k: &'a str,
            subject: &'a str,
            value: Vec<u8>,
            ttl: Duration,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let ns = &self.binding.namespace;
                let k = key(ns, k);
                redis::cmd("EVAL")
                    .arg(PUT_SESSION)
                    .arg(2)
                    .arg(&k)
                    .arg(subject_index(ns, subject))
                    .arg(self.binding.seal(&k, &value))
                    .arg((ttl.as_millis() as u64).max(1))
                    .arg(self.max_per_subject.max(1))
                    .arg((self.max_age.as_millis() as u64).max(1))
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }

        fn get<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = key(&self.binding.namespace, k);
                let stored = redis::cmd("GET")
                    .arg(&k)
                    .query_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(unseal(&self.binding, &k, stored))
            })
        }

        fn take<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                let k = key(&self.binding.namespace, k);
                let stored = redis::cmd("GETDEL")
                    .arg(&k)
                    .query_async::<Option<Vec<u8>>>(&mut c)
                    .await
                    .map_err(unavailable)?;
                Ok(unseal(&self.binding, &k, stored))
            })
        }

        fn delete<'a>(&'a self, k: &'a str) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let mut c = self.conn.clone();
                redis::cmd("DEL")
                    .arg(key(&self.binding.namespace, k))
                    .query_async::<()>(&mut c)
                    .await
                    .map_err(unavailable)
            })
        }
    }
}

#[cfg(all(test, feature = "redis"))]
mod tests {
    use super::redis_store::{
        PUT_PENDING, PUT_SESSION, REPLACE, client_index, clients_index, key, pending_index,
        subject_index, unseal,
    };
    use crate::namespace::{Binding, seal};

    #[test]
    fn applications_do_not_share_sessions_or_passkeys() {
        for k in ["session:abc", "passkey-user:abc", "passkey-cred:abc"] {
            assert_ne!(key("shop", k), key("admin", k));
            assert_eq!(key("shop", k), format!("phurax:shop:{k}"));
        }
        let shop = Binding::new("shop".into(), None);
        let admin = Binding::new("admin".into(), None);
        let record = seal("shop", b"sealed-session");
        assert_eq!(unseal(&admin, "k", Some(record.clone())), None);
        assert_eq!(
            unseal(&shop, "k", Some(record)).as_deref(),
            Some(&b"sealed-session"[..])
        );
        // A record written before namespaces (no binding) is not honoured.
        assert_eq!(unseal(&shop, "k", Some(b"sealed-session".to_vec())), None);
        // With app.store_secret, a record planted by a Redis writer who
        // knows the namespace is refused too.
        let secret = Binding::new("shop".into(), Some("0123456789abcdef0123456789abcdef"));
        let k = key("shop", "passkey-cred:abc");
        assert_eq!(unseal(&secret, &k, Some(shop.seal(&k, b"forged"))), None);
        assert_eq!(
            unseal(&secret, &k, Some(secret.seal(&k, b"real"))).as_deref(),
            Some(&b"real"[..])
        );
    }

    #[test]
    fn pending_entries_are_indexed_per_application() {
        assert_eq!(pending_index("shop"), "phurax:shop:pending-index");
        assert_ne!(pending_index("shop"), pending_index("admin"));
        assert_ne!(client_index("shop", "a"), client_index("shop", "b"));
        assert!(PUT_PENDING.contains("KEYS[3]"));
        // Other clients' indexes are reached by the prefix of `client_index`.
        assert_eq!(
            format!("{}a", client_index("shop", "")),
            client_index("shop", "a")
        );
        assert_ne!(clients_index("shop"), client_index("shop", "s"));
        // Every pending entry is capped, expired ones are pruned and dropped
        // entries lose their value too.
        for part in ["ZREMRANGEBYSCORE", "ZPOPMIN", "'DEL'", "'PX'", "PEXPIRE"] {
            assert!(PUT_PENDING.contains(part), "{part}");
        }
    }

    #[test]
    fn sessions_are_indexed_per_subject_and_application() {
        assert_ne!(subject_index("shop", "alice"), subject_index("shop", "bob"));
        assert_ne!(
            subject_index("shop", "alice"),
            subject_index("admin", "alice")
        );
        // The key name does not show the subject.
        assert!(!subject_index("shop", "alice@example.com").contains("alice"));
        assert!(subject_index("shop", "alice").starts_with("phurax:shop:session-subject:"));
        // Ended sessions are forgotten, the oldest over the cap is ended
        // with its value, and the index outlives the newest session.
        for part in [
            "'EXISTS', k) == 0",
            "'ZPOPMIN', KEYS[2], over",
            "'DEL', old[i]",
            "'SET', KEYS[1], ARGV[1], 'PX', ARGV[2]",
            "'ZADD', KEYS[2], now, KEYS[1]",
            "'PEXPIRE', KEYS[2], keep",
        ] {
            assert!(PUT_SESSION.contains(part), "{part}");
        }
    }

    #[test]
    fn write_backs_never_recreate_a_record() {
        // Compare-and-set in one script: no other client runs in between.
        for part in [
            "'GET', KEYS[1]) == ARGV[1]",
            "'SET', KEYS[1], ARGV[2], 'PX', ARGV[3]",
        ] {
            assert!(REPLACE.contains(part), "{part}");
        }
        // The value read compares in its sealed form.
        let b = Binding::new("shop".into(), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(b.seal("k", b"v"), b.seal("k", b"v"));
    }

    /// A write-back after a removal (logout, removed passkey) does not
    /// store the record again; with the record unchanged it does.
    #[cfg(feature = "devservices")]
    #[tokio::test]
    async fn conditional_writes_in_redis() {
        use std::time::Duration;

        use phurax_security::session::SessionStore;

        use super::redis_store::RedisSessionStore;

        let app = crate::Phurax::builder()
            .config(phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap())
            .set("server.port", 0i64)
            .build()
            .await
            .unwrap();
        let redis = app.container().get::<phurax_redis::Redis>().await.unwrap();
        let namespace = format!("conditional-{}", std::process::id());
        let store = RedisSessionStore {
            conn: redis.connection(),
            binding: Binding::new(namespace, None),
            max_pending: 5,
            max_pending_per_client: 5,
            max_per_subject: 100,
            max_age: Duration::from_secs(3600),
        };
        let ttl = Duration::from_secs(60);
        store.put("session:a", b"1".to_vec(), ttl).await.unwrap();
        assert!(
            store
                .put_if_exists("session:a", b"2".to_vec(), ttl)
                .await
                .unwrap()
        );
        assert!(
            store
                .replace("session:a", b"2", b"3".to_vec(), ttl)
                .await
                .unwrap()
        );
        assert!(
            !store
                .replace("session:a", b"2", b"4".to_vec(), ttl)
                .await
                .unwrap()
        );
        store.delete("session:a").await.unwrap();
        assert!(
            !store
                .put_if_exists("session:a", b"5".to_vec(), ttl)
                .await
                .unwrap()
        );
        assert!(
            !store
                .replace("session:a", b"3", b"6".to_vec(), ttl)
                .await
                .unwrap()
        );
        assert_eq!(store.get("session:a").await.unwrap(), None);
        // A DPoP proof recorded by one instance is refused to the next.
        let jti = "dpop-jti:TEST-proof";
        assert!(store.put_if_absent(jti, vec![1], ttl).await.unwrap());
        assert!(!store.put_if_absent(jti, vec![1], ttl).await.unwrap());
    }

    /// One subject logging in again and again ends its own oldest sessions
    /// in Redis too; other subjects' sessions and ended sessions do not
    /// count.
    #[cfg(feature = "devservices")]
    #[tokio::test]
    async fn sessions_per_subject_in_redis_are_bounded() {
        use std::time::Duration;

        use phurax_security::session::SessionStore;

        use super::redis_store::RedisSessionStore;

        let app = crate::Phurax::builder()
            .config(phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap())
            .set("server.port", 0i64)
            .build()
            .await
            .unwrap();
        let redis = app.container().get::<phurax_redis::Redis>().await.unwrap();
        let namespace = format!("per-subject-{}", std::process::id());
        let store = RedisSessionStore {
            conn: redis.connection(),
            binding: Binding::new(namespace.clone(), None),
            max_pending: 5,
            max_pending_per_client: 5,
            max_per_subject: 3,
            max_age: Duration::from_secs(3600),
        };
        let ttl = Duration::from_secs(600);
        store
            .put_new_session("session:bob", "bob", b"b".to_vec(), ttl)
            .await
            .unwrap();
        for i in 0..20 {
            store
                .put_new_session(&format!("session:alice-{i}"), "alice", b"a".to_vec(), ttl)
                .await
                .unwrap();
        }
        let mut c = redis.connection();
        let alive: Vec<String> = phurax_redis::redis::cmd("KEYS")
            .arg(format!("phurax:{namespace}:session:alice-*"))
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(alive.len(), 3, "{alive:?}");
        // The newest stay, the oldest went; another subject is untouched.
        for i in 17..20 {
            assert!(
                store
                    .get(&format!("session:alice-{i}"))
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(store.get("session:alice-16").await.unwrap(), None);
        assert!(store.get("session:bob").await.unwrap().is_some());
        // A logout frees its place: the next login ends no other session.
        store.delete("session:alice-19").await.unwrap();
        store
            .put_new_session("session:alice-20", "alice", b"a".to_vec(), ttl)
            .await
            .unwrap();
        assert!(store.get("session:alice-17").await.unwrap().is_some());
        let indexed: usize = phurax_redis::redis::cmd("ZCARD")
            .arg(subject_index(&namespace, "alice"))
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(indexed, 3);
        let ttl_ms: i64 = phurax_redis::redis::cmd("PTTL")
            .arg(subject_index(&namespace, "alice"))
            .query_async(&mut c)
            .await
            .unwrap();
        assert!(
            ttl_ms > 600_000,
            "the index outlives the sessions: {ttl_ms}"
        );
        let mut keys: Vec<String> = phurax_redis::redis::cmd("KEYS")
            .arg(format!("phurax:{namespace}:*"))
            .query_async(&mut c)
            .await
            .unwrap();
        keys.push(subject_index(&namespace, "alice"));
        let _: () = phurax_redis::redis::cmd("DEL")
            .arg(&keys)
            .query_async(&mut c)
            .await
            .unwrap();
    }

    /// An anonymous flood of login options keeps at most `max_pending`
    /// challenges in Redis and never touches sessions.
    #[cfg(feature = "devservices")]
    #[tokio::test]
    async fn pending_logins_in_redis_are_bounded() {
        use std::time::Duration;

        use phurax_security::session::SessionStore;

        use super::redis_store::RedisSessionStore;

        let app = crate::Phurax::builder()
            .config(phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap())
            .set("server.port", 0i64)
            .build()
            .await
            .unwrap();
        let redis = app.container().get::<phurax_redis::Redis>().await.unwrap();
        let namespace = format!("bounded-{}", std::process::id());
        let store = RedisSessionStore {
            conn: redis.connection(),
            binding: Binding::new(namespace.clone(), None),
            max_pending: 5,
            max_pending_per_client: 1000,
            max_per_subject: 100,
            max_age: Duration::from_secs(3600),
        };
        let ttl = Duration::from_secs(60);
        store.put("session:a", b"a".to_vec(), ttl).await.unwrap();
        store
            .put_pending("login:victim", b"v".to_vec(), ttl)
            .await
            .unwrap();
        for i in 0..50 {
            store
                .put_pending(&format!("login:flood-{i}"), b"x".to_vec(), ttl)
                .await
                .unwrap();
        }
        let mut c = redis.connection();
        let keys: Vec<String> = phurax_redis::redis::cmd("KEYS")
            .arg(format!("phurax:{namespace}:login:*"))
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(keys.len(), 5, "{keys:?}");
        let indexed: usize = phurax_redis::redis::cmd("ZCARD")
            .arg(pending_index(&namespace))
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(indexed, 5);
        // The oldest went first; the newest and the session stay.
        assert_eq!(store.get("login:victim").await.unwrap(), None);
        assert_eq!(
            store.take("login:flood-49").await.unwrap().as_deref(),
            Some(&b"x"[..])
        );
        assert_eq!(
            store.get("session:a").await.unwrap().as_deref(),
            Some(&b"a"[..])
        );
        let _: () = phurax_redis::redis::cmd("DEL")
            .arg(key(&namespace, "session:a"))
            .arg(pending_index(&namespace))
            .arg(clients_index(&namespace))
            .arg(client_index(&namespace, "none"))
            .arg(&keys)
            .query_async(&mut c)
            .await
            .unwrap();
    }

    /// A flood from many client addresses, together over the cap, drops
    /// the pending logins of the clients holding the most in Redis too: a
    /// victim's single login survives.
    #[cfg(feature = "devservices")]
    #[tokio::test]
    async fn many_clients_cannot_evict_another_clients_pending_login_in_redis() {
        use std::time::Duration;

        use phurax_security::session::SessionStore;

        use super::redis_store::RedisSessionStore;

        let app = crate::Phurax::builder()
            .config(phurax_core::Config::from_toml_str("", phurax_core::Profile::Test).unwrap())
            .set("server.port", 0i64)
            .build()
            .await
            .unwrap();
        let redis = app.container().get::<phurax_redis::Redis>().await.unwrap();
        let namespace = format!("fair-{}", std::process::id());
        let store = RedisSessionStore {
            conn: redis.connection(),
            binding: Binding::new(namespace.clone(), None),
            max_pending: 20,
            max_pending_per_client: 5,
            max_per_subject: 100,
            max_age: Duration::from_secs(3600),
        };
        let ttl = Duration::from_secs(60);
        let scope = |ip: String| Some(ip.parse::<std::net::IpAddr>().unwrap());
        phurax_core::audit::request_scope(scope("192.0.2.1".into()), async {
            store
                .put_pending("login:victim", b"v".to_vec(), ttl)
                .await
                .unwrap();
        })
        .await;
        // 10 addresses with 5 pending logins each: 50, over the cap of 20.
        for round in 0..4 {
            for client in 0..10 {
                phurax_core::audit::request_scope(scope(format!("198.51.100.{client}")), async {
                    for i in 0..5 {
                        store
                            .put_pending(
                                &format!("login:flood-{round}-{client}-{i}"),
                                b"x".to_vec(),
                                ttl,
                            )
                            .await
                            .unwrap();
                    }
                })
                .await;
            }
        }
        let mut c = redis.connection();
        let keys: Vec<String> = phurax_redis::redis::cmd("KEYS")
            .arg(format!("phurax:{namespace}:login:*"))
            .query_async(&mut c)
            .await
            .unwrap();
        assert!(keys.len() <= 20, "{keys:?}");
        assert_eq!(
            store.take("login:victim").await.unwrap().as_deref(),
            Some(&b"v"[..])
        );
        assert!(store.get("login:flood-3-9-4").await.unwrap().is_some());
        let mut all: Vec<String> = phurax_redis::redis::cmd("KEYS")
            .arg(format!("phurax:{namespace}:*"))
            .query_async(&mut c)
            .await
            .unwrap();
        all.push(pending_index(&namespace));
        all.push(clients_index(&namespace));
        let _: () = phurax_redis::redis::cmd("DEL")
            .arg(&all)
            .query_async(&mut c)
            .await
            .unwrap();
    }
}

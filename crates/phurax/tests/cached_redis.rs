//! #[cached(store = "redis")]: shared entries, hashed keys, tenants, stale
//! values, errors and invalidation against a real Redis.

use std::sync::atomic::{AtomicU32, Ordering};

use phurax::prelude::*;
use phurax::redis::AsyncCommands;
use phurax::{Config, Profile, Redis, Tenant};
use serde::{Deserialize, Serialize};

static LOADS: AtomicU32 = AtomicU32::new(0);
/// The slow load has read the database and waits for `GATE`.
static STARTED: tokio::sync::Notify = tokio::sync::Notify::const_new();
static GATE: tokio::sync::Notify = tokio::sync::Notify::const_new();

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Card {
    email: String,
    tenant: String,
}

#[derive(Default)]
#[service]
struct Cards;

impl Cards {
    #[cached(ttl = "1m", store = "redis", name = "test.card")]
    async fn card(&self, email: &str, tenant: Tenant) -> Result<Card> {
        LOADS.fetch_add(1, Ordering::SeqCst);
        if email == "slow@example.com" {
            STARTED.notify_one();
            GATE.notified().await;
        }
        if email == "missing@example.com" {
            return Err(Error::not_found("no such card"));
        }
        Ok(Card {
            email: email.into(),
            tenant: tenant.id().into(),
        })
    }
}

/// The caches of a process share one Redis connection, that of the application
/// started last, and it ends with the runtime of the test that started it.
/// Each test holds this to its end, so none loses its connection to another.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn keys(redis: &Redis) -> Vec<String> {
    let mut c = redis.connection();
    let mut keys: Vec<String> = c.keys("phurax:*:cache:9:test.card:*").await.unwrap();
    keys.sort();
    keys
}

#[tokio::test]
async fn redis_cache() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let app = Phurax::builder()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let redis = app.container().get::<Redis>().await.unwrap();
    let cards = app.container().get::<Cards>().await.unwrap();
    // The Dev Service container is reused between runs.
    phurax::cache::invalidate_all().await;
    cards
        .card("warmup@example.com", Tenant::new_unchecked("acme"))
        .await
        .unwrap();
    assert!(phurax::cache::invalidate("test.card").await);
    assert!(keys(&redis).await.is_empty());
    LOADS.store(0, Ordering::SeqCst);

    let acme = Tenant::new_unchecked("acme");
    let globex = Tenant::new_unchecked("globex");
    let alice = cards.card("alice@example.com", acme.clone()).await.unwrap();
    assert_eq!(alice.tenant, "acme");
    assert_eq!(
        cards.card("alice@example.com", acme.clone()).await.unwrap(),
        alice
    );
    assert_eq!(LOADS.load(Ordering::SeqCst), 1);
    // Another tenant never sees acme's entry.
    let other = cards
        .card("alice@example.com", globex.clone())
        .await
        .unwrap();
    assert_eq!(other.tenant, "globex");
    assert_eq!(LOADS.load(Ordering::SeqCst), 2);

    // Keys are hashes: no e-mail address or tenant in Redis key names, and
    // entries expire.
    let stored = keys(&redis).await;
    assert_eq!(stored.len(), 2, "{stored:?}");
    let mut c = redis.connection();
    for k in &stored {
        assert!(!k.contains("alice") && !k.contains("acme"), "{k}");
        let ttl: i64 = c.pttl(k).await.unwrap();
        assert!(ttl > 0 && ttl <= 60_000, "{ttl}");
    }

    // An entry that no longer decodes (e.g. after a type change) is a miss
    // and gets replaced.
    for k in &stored {
        let _: () = c.set(k, "{\"old\": true}").await.unwrap();
    }
    assert_eq!(
        cards.card("alice@example.com", acme.clone()).await.unwrap(),
        alice
    );
    assert_eq!(LOADS.load(Ordering::SeqCst), 3);
    assert_eq!(
        cards.card("alice@example.com", acme.clone()).await.unwrap(),
        alice
    );
    assert_eq!(LOADS.load(Ordering::SeqCst), 3);

    // F-008: an entry someone wrote to Redis (plain JSON under a key
    // computed from public inputs) is never served: the values carry the
    // namespace and, with app.store_secret, an HMAC.
    for k in &stored {
        let _: () = c
            .set(k, "{\"email\":\"mallory@example.com\",\"tenant\":\"acme\"}")
            .await
            .unwrap();
    }
    assert_eq!(
        cards.card("alice@example.com", acme.clone()).await.unwrap(),
        alice
    );
    assert_eq!(LOADS.load(Ordering::SeqCst), 4);

    // Errors are not cached.
    assert!(
        cards
            .card("missing@example.com", acme.clone())
            .await
            .is_err()
    );
    assert!(
        cards
            .card("missing@example.com", acme.clone())
            .await
            .is_err()
    );
    assert_eq!(LOADS.load(Ordering::SeqCst), 6);

    // Invalidation removes the entries of every instance.
    assert!(phurax::cache::invalidate("test.card").await);
    assert!(keys(&redis).await.is_empty());
    cards.card("alice@example.com", acme).await.unwrap();
    assert_eq!(LOADS.load(Ordering::SeqCst), 7);

    // A load that read the old data before an invalidation does not store
    // it after the invalidation (it would be served for the whole ttl).
    phurax::cache::invalidate("test.card").await;
    let slow = {
        let cards = cards.clone();
        tokio::spawn(async move {
            cards
                .card("slow@example.com", Tenant::new_unchecked("acme"))
                .await
        })
    };
    STARTED.notified().await;
    assert!(phurax::cache::invalidate("test.card").await);
    GATE.notify_one();
    slow.await.unwrap().unwrap();
    assert!(keys(&redis).await.is_empty(), "{:?}", keys(&redis).await);
    // The next load stores again.
    cards
        .card("slow2@example.com", Tenant::new_unchecked("acme"))
        .await
        .unwrap();
    assert_eq!(keys(&redis).await.len(), 1);

    let stats = phurax::cache::stats();
    let s = stats.iter().find(|s| s.name == "test.card").unwrap();
    assert_eq!(s.store, "redis");
    assert!(s.hits >= 2, "{s:?}");
}

/// An instance that has never used a Redis cache (it only writes, e.g.
/// revokes a role) still invalidates the entries other instances stored.
#[tokio::test]
async fn invalidation_reaches_redis_from_an_instance_that_never_used_the_cache() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let app = Phurax::builder()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .set("server.port", 0i64)
        .build()
        .await
        .unwrap();
    let redis = app.container().get::<Redis>().await.unwrap();
    let mut c = redis.connection();
    let ns = format!("unused{}", std::process::id());
    // What another instance stored for caches this process never calls.
    let name = format!("test.{ns}.roles");
    let other = format!("test.{ns}.other");
    // The application's default prefix, `phurax:<namespace>:cache`.
    let app_ns = phurax::core::namespace::app_namespace(app.container().config()).unwrap();
    let prefix = format!("phurax:{app_ns}:cache");
    let entry = |name: &str| format!("{prefix}:{}:{name}:00ff", name.len());
    let generation = |name: &str| format!("{prefix}:{}:{name}#generation", name.len());
    let _: () = c.set(entry(&name), "\"stale-admin\"").await.unwrap();
    let _: () = c.set(entry(&other), "\"stale\"").await.unwrap();

    assert!(phurax::cache::invalidate(&name).await, "reached Redis");
    let left: Option<String> = c.get(entry(&name)).await.unwrap();
    assert_eq!(left, None, "the stale entry is gone");
    let g: Option<i64> = c.get(generation(&name)).await.unwrap();
    assert!(g.is_some_and(|g| g >= 1), "the generation was bumped");
    // Another cache is untouched by it. (`invalidate_all` would reach it
    // too, but would race the other test of this file.)
    let kept: Option<String> = c.get(entry(&other)).await.unwrap();
    assert_eq!(kept.as_deref(), Some("\"stale\""));
    let _: () = c.del(&[entry(&other), generation(&name)]).await.unwrap();
}

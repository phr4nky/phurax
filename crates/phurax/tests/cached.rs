//! #[cached] on service methods: keys, tenants, errors, invalidation.

use std::sync::atomic::{AtomicU32, Ordering};

use phurax::prelude::*;
use phurax::{Config, Profile};

static LOADS: AtomicU32 = AtomicU32::new(0);

#[derive(Default)]
#[service]
struct Catalog;

impl Catalog {
    #[cached(ttl = "1m")]
    async fn price(&self, sku: &str, tenant: String) -> Result<String> {
        LOADS.fetch_add(1, Ordering::SeqCst);
        if sku == "missing" {
            return Err(Error::not_found("no such product"));
        }
        Ok(format!("{tenant}:{sku}"))
    }

    #[cached(ttl = "1m", name = "catalog.count")]
    async fn count(&self) -> Result<u32> {
        Ok(LOADS.fetch_add(1, Ordering::SeqCst))
    }
}

#[tokio::test]
async fn cached_methods() {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .build()
        .await
        .unwrap();
    let c = app.container().get::<Catalog>().await.unwrap();

    assert_eq!(c.price("a", "acme".into()).await.unwrap(), "acme:a");
    assert_eq!(c.price("a", "acme".into()).await.unwrap(), "acme:a");
    assert_eq!(LOADS.load(Ordering::SeqCst), 1);
    // Another tenant never sees acme's entry.
    assert_eq!(c.price("a", "globex".into()).await.unwrap(), "globex:a");
    assert_eq!(LOADS.load(Ordering::SeqCst), 2);
    // Errors are not cached.
    assert!(c.price("missing", "acme".into()).await.is_err());
    assert!(c.price("missing", "acme".into()).await.is_err());
    assert_eq!(LOADS.load(Ordering::SeqCst), 4);

    let first = c.count().await.unwrap();
    assert_eq!(c.count().await.unwrap(), first);
    assert!(phurax::cache::invalidate("catalog.count").await);
    assert_ne!(c.count().await.unwrap(), first);

    let stats = phurax::cache::stats();
    let price = stats.iter().find(|s| s.name.ends_with("::price")).unwrap();
    assert_eq!((price.hits, price.entries), (1, 2));
}

#[derive(Default)]
#[service]
struct Orders;

#[derive(Default)]
#[service]
struct Invoices;

impl Orders {
    #[cached(ttl = "1m")]
    async fn label(&self, id: u32) -> Result<String> {
        Ok(format!("order {id}"))
    }
}

impl Invoices {
    #[cached(ttl = "1m")]
    async fn label(&self, id: u32) -> Result<String> {
        Ok(format!("invoice {id}"))
    }
}

/// Same-named methods of two types in one module get two cache names (a
/// Redis cache keys by name: one name would serve one type's values to the
/// other).
#[tokio::test]
async fn same_named_methods_of_two_types_have_their_own_cache_names() {
    let app = Phurax::builder_bare()
        .config(Config::from_toml_str("", Profile::Test).unwrap())
        .build()
        .await
        .unwrap();
    let orders = app.container().get::<Orders>().await.unwrap();
    let invoices = app.container().get::<Invoices>().await.unwrap();
    assert_eq!(orders.label(5).await.unwrap(), "order 5");
    assert_eq!(invoices.label(5).await.unwrap(), "invoice 5");
    let names: Vec<&str> = phurax::cache::stats()
        .into_iter()
        .map(|s| s.name)
        .filter(|n| n.ends_with("::label"))
        .collect();
    assert_eq!(
        names,
        ["cached::Invoices::label", "cached::Orders::label"],
        "{names:?}"
    );
    assert!(!phurax::cache::invalidate("cached::label").await);
    assert!(phurax::cache::invalidate("cached::Orders::label").await);
}

trait Source: Send + Sync + 'static {
    const NAME: &'static str;
}
struct Primary;
impl Source for Primary {
    const NAME: &'static str = "primary";
}
struct Replica;
impl Source for Replica {
    const NAME: &'static str = "replica";
}

struct Repo<S>(std::marker::PhantomData<S>);

impl<S: Source> Repo<S> {
    #[cached(ttl = "1m")]
    async fn find(&self, id: u32) -> Result<String> {
        Ok(format!("{} {id}", S::NAME))
    }
}

/// F-006: the cache of a method in a generic `impl<S>` is one per `Self`
/// type – `Repo<Replica>` never gets `Repo<Primary>`'s values – and each
/// is named after its type (in Redis, its own keys).
#[tokio::test]
async fn each_instantiation_of_a_generic_impl_has_its_own_cache() {
    let primary = Repo::<Primary>(std::marker::PhantomData);
    let replica = Repo::<Replica>(std::marker::PhantomData);
    assert_eq!(primary.find(1).await.unwrap(), "primary 1");
    assert_eq!(replica.find(1).await.unwrap(), "replica 1");
    assert_eq!(primary.find(1).await.unwrap(), "primary 1");
    let mut names: Vec<&str> = phurax::cache::stats()
        .into_iter()
        .map(|s| s.name)
        .filter(|n| n.ends_with("::find"))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "cached::Repo<cached::Primary>::find",
            "cached::Repo<cached::Replica>::find"
        ],
        "{names:?}"
    );
    assert!(phurax::cache::invalidate("cached::Repo<cached::Replica>::find").await);
    assert_eq!(primary.find(1).await.unwrap(), "primary 1");
}

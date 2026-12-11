//! Dependency injection.
//!
//! Every injectable type implements [`Component`]. The `#[service]` and
//! `#[config]` macros write that implementation for you. All components are
//! singletons; they are built once at startup, in dependency order, before
//! the server accepts requests. A missing dependency is a compile error
//! (`T: Component` is not satisfied); a dependency cycle is a startup error
//! that names the whole cycle.

use std::any::{Any, TypeId, type_name};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::extension::HealthCheck;
use crate::{Config, Error, Result};

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An injectable singleton.
///
/// You rarely implement this by hand; use `#[service]` or `#[config]`.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be injected",
    label = "not a Phurax component",
    note = "annotate the type with #[service] or #[config(\"prefix\")]",
    note = "types like `Db` or `Redis` are provided by extensions: enable the matching feature of `phurax` (e.g. `postgres`, `redis`)"
)]
pub trait Component: Send + Sync + Sized + 'static {
    /// Builds the component, resolving its own dependencies from `container`.
    fn build(container: &Container) -> BoxFuture<'_, Result<Self>>;
}

/// Registration of a component for eager startup initialisation.
/// Submitted by the `#[service]` and `#[config]` macros.
pub struct ComponentRegistration {
    /// The component's type name, for diagnostics.
    pub type_name: &'static str,
    /// Builds and stores the component.
    pub init: fn(&Container) -> BoxFuture<'_, Result<()>>,
}

inventory::collect!(ComponentRegistration);

type Instance = Arc<dyn Any + Send + Sync>;

/// Holds all singletons, the configuration and the registered health checks.
pub struct Container {
    config: Config,
    instances: Mutex<HashMap<TypeId, Instance>>,
    resolving: Mutex<Vec<&'static str>>,
    health: Mutex<Vec<Arc<dyn HealthCheck>>>,
    names: Mutex<Vec<&'static str>>,
    /// The last readiness run, shared by every probe (see [`Container::readiness`]).
    readiness: Arc<tokio::sync::Mutex<Option<CachedReadiness>>>,
}

/// The last readiness result and when it was taken.
type CachedReadiness = (std::time::Instant, Arc<Vec<CheckOutcome>>);

/// How long a readiness result is reused: public probes (`/q/health/ready`,
/// gRPC `Health`) never run the checks (database round trips) more often.
pub const READINESS_CACHE: std::time::Duration = std::time::Duration::from_secs(1);
/// Longest a readiness check may take; slower ones count as failed.
pub const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The outcome of one readiness check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckOutcome {
    /// The check's name.
    pub name: String,
    /// `None` when it passed; the reason it failed (for logs only: it may
    /// hold driver messages with hosts and user names).
    pub error: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Container {
    /// Creates an empty container.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            instances: Mutex::new(HashMap::new()),
            resolving: Mutex::new(Vec::new()),
            health: Mutex::new(Vec::new()),
            names: Mutex::new(Vec::new()),
            readiness: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// The application configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Stores a ready-made instance, e.g. a connection pool created by an
    /// extension. Returns the shared handle.
    pub fn insert<T: Send + Sync + 'static>(&self, value: T) -> Arc<T> {
        let arc = Arc::new(value);
        if lock(&self.instances)
            .insert(TypeId::of::<T>(), arc.clone())
            .is_none()
        {
            lock(&self.names).push(type_name::<T>());
        }
        arc
    }

    /// Type names of all built or inserted components, in creation order.
    pub fn component_names(&self) -> Vec<&'static str> {
        lock(&self.names).clone()
    }

    /// Returns an instance if it was already built or inserted.
    pub fn try_get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        lock(&self.instances)
            .get(&TypeId::of::<T>())
            .cloned()
            .and_then(|a| a.downcast::<T>().ok())
    }

    /// Resolves a component, building it (and its dependencies) on first use.
    pub fn get<T: Component>(&self) -> BoxFuture<'_, Result<Arc<T>>> {
        Box::pin(async move {
            if let Some(v) = self.try_get::<T>() {
                return Ok(v);
            }
            let name = type_name::<T>();
            {
                let mut stack = lock(&self.resolving);
                if let Some(pos) = stack.iter().position(|n| *n == name) {
                    let mut cycle: Vec<&str> = stack[pos..].to_vec();
                    cycle.push(name);
                    return Err(Error::Injection(format!(
                        "dependency cycle: {}",
                        cycle.join(" -> ")
                    )));
                }
                stack.push(name);
            }
            let built = T::build(self).await;
            lock(&self.resolving).pop();
            let value = built.map_err(|e| match e {
                Error::Injection(_) | Error::Config(_) => e,
                other => Error::Injection(format!("cannot build `{name}`: {other}")),
            })?;
            let arc = Arc::new(value);
            if lock(&self.instances)
                .insert(TypeId::of::<T>(), arc.clone())
                .is_none()
            {
                lock(&self.names).push(name);
            }
            Ok(arc)
        })
    }

    /// Builds every registered component. Called once at startup so that
    /// configuration and wiring errors surface before the first request.
    pub async fn init_all(&self) -> Result<()> {
        for reg in inventory::iter::<ComponentRegistration> {
            tracing::debug!(component = reg.type_name, "initialising");
            (reg.init)(self).await?;
        }
        Ok(())
    }

    /// Registers a readiness check (database ping, …).
    pub fn add_health_check(&self, check: Arc<dyn HealthCheck>) {
        lock(&self.health).push(check);
    }

    /// All registered readiness checks.
    pub fn health_checks(&self) -> Vec<Arc<dyn HealthCheck>> {
        lock(&self.health).clone()
    }

    /// Runs the readiness checks, each within [`CHECK_TIMEOUT`], for the
    /// public probes. Concurrent callers share one run, and its result is
    /// reused for [`READINESS_CACHE`]: a flood of probes runs the checks
    /// (and their database round trips) at most about once a second.
    /// Failures are logged here, once per run.
    ///
    /// A run is a task of its own: a probe that goes away (its client
    /// disconnected) does not abandon it, so the next probe gets its
    /// result instead of starting the checks again.
    pub async fn readiness(&self) -> Arc<Vec<CheckOutcome>> {
        if let Ok(cached) = self.readiness.try_lock()
            && let Some((at, outcome)) = cached.as_ref()
            && at.elapsed() < READINESS_CACHE
        {
            return outcome.clone();
        }
        let cache = Arc::clone(&self.readiness);
        let checks = self.health_checks();
        let run = tokio::spawn(async move {
            let mut cached = cache.lock_owned().await;
            if let Some((at, outcome)) = cached.as_ref()
                && at.elapsed() < READINESS_CACHE
            {
                return outcome.clone();
            }
            let outcome = Arc::new(run_checks(checks).await);
            *cached = Some((std::time::Instant::now(), outcome.clone()));
            outcome
        });
        match run.await {
            Ok(outcome) => outcome,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            // The runtime is shutting down.
            Err(_) => Arc::new(vec![CheckOutcome {
                name: "readiness".to_string(),
                error: Some("cancelled".to_string()),
            }]),
        }
    }
}

/// Runs `checks` in turn, each within [`CHECK_TIMEOUT`]; failures are
/// logged.
async fn run_checks(checks: Vec<Arc<dyn HealthCheck>>) -> Vec<CheckOutcome> {
    let mut outcomes = Vec::new();
    for check in checks {
        let result = tokio::time::timeout(CHECK_TIMEOUT, check.check())
            .await
            .unwrap_or_else(|_| Err("timed out".into()));
        if let Err(error) = &result {
            tracing::warn!(check = check.name(), %error, "health check failed");
        }
        outcomes.push(CheckOutcome {
            name: check.name().to_string(),
            error: result.err(),
        });
    }
    outcomes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;

    struct Counting(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl HealthCheck for Counting {
        fn name(&self) -> &str {
            "db"
        }
        async fn check(&self) -> std::result::Result<(), String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn readiness_runs_are_shared_and_cached() {
        let c = Arc::new(Container::new(Config::empty(Profile::Test)));
        let check = Arc::new(Counting(Default::default()));
        c.add_health_check(check.clone());
        // A burst of probes: one run of the check.
        let probes: Vec<_> = (0..50)
            .map(|_| {
                let c = c.clone();
                tokio::spawn(async move { c.readiness().await })
            })
            .collect();
        for p in probes {
            let r = p.await.unwrap();
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].error, None);
        }
        assert_eq!(check.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_abandoned_probe_does_not_rerun_the_checks() {
        let c = Arc::new(Container::new(Config::empty(Profile::Test)));
        let check = Arc::new(Counting(Default::default()));
        c.add_health_check(check.clone());
        // Probes whose clients disconnect while the checks run (their
        // futures are dropped), one after the other.
        for _ in 0..10 {
            let probe = {
                let c = c.clone();
                tokio::spawn(async move { c.readiness().await })
            };
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            probe.abort();
        }
        let r = c.readiness().await;
        assert_eq!(r[0].error, None);
        // One run (the checks take 20 ms, the probes came within it).
        assert_eq!(check.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    struct Leaf(u32);
    impl Component for Leaf {
        fn build(_: &Container) -> BoxFuture<'_, Result<Self>> {
            Box::pin(async { Ok(Leaf(42)) })
        }
    }

    struct Branch {
        leaf: Arc<Leaf>,
    }
    impl Component for Branch {
        fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
            Box::pin(async move {
                Ok(Branch {
                    leaf: c.get::<Leaf>().await?,
                })
            })
        }
    }

    struct A(#[allow(dead_code)] Arc<B>);
    struct B(#[allow(dead_code)] Arc<A>);
    impl Component for A {
        fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
            Box::pin(async move { Ok(A(c.get::<B>().await?)) })
        }
    }
    impl Component for B {
        fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
            Box::pin(async move { Ok(B(c.get::<A>().await?)) })
        }
    }

    #[tokio::test]
    async fn resolves_singletons() {
        let c = Container::new(Config::empty(Profile::Test));
        let b = c.get::<Branch>().await.unwrap();
        assert_eq!(b.leaf.0, 42);
        let leaf = c.get::<Leaf>().await.unwrap();
        assert!(Arc::ptr_eq(&leaf, &b.leaf));
        let names = c.component_names();
        assert_eq!(names.len(), 2);
        assert!(names[0].ends_with("::Leaf") && names[1].ends_with("::Branch"));
    }

    #[tokio::test]
    async fn detects_cycles() {
        let c = Container::new(Config::empty(Profile::Test));
        let err = match c.get::<A>().await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("cycle not detected"),
        };
        assert!(err.contains("dependency cycle"), "{err}");
        assert!(err.contains("::A -> ") && err.contains("::B -> "), "{err}");
    }
}

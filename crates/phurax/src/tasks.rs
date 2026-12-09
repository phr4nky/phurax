//! Durable background tasks (feature `tasks`): work recorded in the same
//! transaction as the data and run afterwards, retried until it succeeds.
//!
//! ```ignore
//! #[derive(Serialize, Deserialize)]
//! struct SendInvoice { invoice_id: i64 }
//!
//! #[tasks]
//! impl Billing {
//!     #[task]
//!     async fn send_invoice(&self, task: SendInvoice) -> Result<()> { … }
//! }
//!
//! // Recorded with the data; runs after the commit.
//! let mut tx = self.db.begin().await?;
//! /* … insert the invoice … */
//! self.tasks.enqueue(&mut tx, &SendInvoice { invoice_id }).await?;
//! self.tasks.enqueue_in(&mut tx, &Remind { invoice_id }, Duration::from_secs(86_400)).await?;
//! tx.commit().await?;
//! ```
//!
//! - Tasks are rows in the transactional outbox: none for data that was
//!   rolled back, none lost when the process stops. A task that fails,
//!   panics or exceeds `[tasks] timeout_secs` runs again with the outbox
//!   backoff (`[outbox] max_backoff_secs`, `max_attempts`); others do not
//!   wait for it. Several instances share the work.
//! - At least once: a task may run again after a crash, so make it
//!   idempotent (the id from `enqueue` is stable across attempts).
//! - The argument type names the task: `enqueue` accepts only types with a
//!   `#[task]` method, checked by the compiler.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use phurax_core::{BoxFuture, Component, Config, Container, Error, Result};
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Outbox rows for tasks use topics under this prefix.
pub(crate) const TOPIC_PREFIX: &str = "phurax.tasks.";
/// Longest delay for `enqueue_in`.
const MAX_DELAY: Duration = Duration::from_secs(366 * 24 * 3600);

/// A task argument: implemented by `#[task]` for its parameter type.
pub trait Task: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// The task's name (the method name, or `#[task(name = "…")]`).
    const NAME: &'static str;
}

/// Runs one task from its JSON payload.
#[derive(Clone)]
pub struct TaskFn(
    #[allow(clippy::type_complexity)]
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<()>> + Send + Sync>,
);

impl TaskFn {
    #[doc(hidden)]
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        Self(Arc::new(move |p| Box::pin(f(p))))
    }
}

/// A task registered by `#[task]`.
pub struct TaskRegistration {
    /// Task name.
    pub name: &'static str,
    /// `Type::method`, for logs.
    pub handler: &'static str,
    /// Builds the runner from the container.
    pub build: for<'a> fn(&'a Arc<Container>) -> BoxFuture<'a, Result<TaskFn>>,
}

inventory::collect!(TaskRegistration);

/// All registered tasks, by name.
pub fn registered() -> Vec<&'static TaskRegistration> {
    let mut all: Vec<_> = inventory::iter::<TaskRegistration>.into_iter().collect();
    all.sort_by_key(|t| t.name);
    all
}

#[doc(hidden)]
pub mod __private {
    use phurax_core::{Error, Result};
    use serde::de::DeserializeOwned;

    /// The task argument from its payload.
    pub fn decode<T: DeserializeOwned>(name: &str, payload: &[u8]) -> Result<T> {
        serde_json::from_slice(payload).map_err(|e| {
            // The payload changed shape since it was recorded: it will not
            // get better by retrying, but the row stays for inspection.
            Error::internal(std::io::Error::other(format!(
                "task {name}: cannot read its payload: {e}"
            )))
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TasksConfig {
    timeout_secs: u64,
    max_payload_bytes: usize,
}

impl Default for TasksConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 60,
            max_payload_bytes: 256 * 1024,
        }
    }
}

fn load(config: &Config) -> Result<TasksConfig> {
    let cfg: TasksConfig = config.get_section("tasks")?;
    if !(1..=3600).contains(&cfg.timeout_secs) {
        return Err(Error::config("tasks.timeout_secs must be 1 to 3600"));
    }
    if !(1024..=16 * 1024 * 1024).contains(&cfg.max_payload_bytes) {
        return Err(Error::config(
            "tasks.max_payload_bytes must be 1024 to 16777216",
        ));
    }
    Ok(cfg)
}

// -------------------------------------------------------------- component

/// Records tasks. Inject it with `#[inject] tasks: Tasks`.
#[derive(Clone)]
pub struct Tasks {
    max_payload: usize,
    has_db: bool,
}

impl Component for Tasks {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let cfg = load(c.config())?;
            Ok(Self {
                max_payload: cfg.max_payload_bytes,
                has_db: c.try_get::<crate::db::Db>().is_some(),
            })
        })
    }
}

impl Tasks {
    /// Records `task`, run after `tx` commits; returns its id.
    pub async fn enqueue<T: Task>(
        &self,
        tx: &mut crate::db::Connection,
        task: &T,
    ) -> Result<String> {
        self.record(tx, task, Duration::ZERO).await
    }

    /// Records `task`, run `delay` after `tx` commits (by the database
    /// clock; at most a year); returns its id.
    pub async fn enqueue_in<T: Task>(
        &self,
        tx: &mut crate::db::Connection,
        task: &T,
        delay: Duration,
    ) -> Result<String> {
        if delay > MAX_DELAY {
            return Err(Error::bad_request(
                "a task can be delayed by at most a year: use #[scheduled] for recurring work",
            ));
        }
        self.record(tx, task, delay).await
    }

    async fn record<T: Task>(
        &self,
        tx: &mut crate::db::Connection,
        task: &T,
        delay: Duration,
    ) -> Result<String> {
        if !self.has_db {
            return Err(Error::config(
                "tasks are recorded in the database: configure [database]",
            ));
        }
        let payload = serde_json::to_vec(task).map_err(Error::internal)?;
        if payload.len() > self.max_payload {
            return Err(Error::too_large(format!(
                "task {} of {} bytes exceeds tasks.max_payload_bytes ({}): store large data \
                 in a table and pass its id",
                T::NAME,
                payload.len(),
                self.max_payload
            )));
        }
        let id = format!("task_{}", uuid::Uuid::new_v4().simple());
        #[cfg(feature = "messaging")]
        let trace = serde_json::to_string(&phurax_messaging::current_trace_context())
            .map_err(Error::internal)?;
        #[cfg(not(feature = "messaging"))]
        let trace = String::from("[]");
        crate::db::write_outbox(
            tx,
            phurax_core::db::OutboxRecord {
                topic: &format!("{TOPIC_PREFIX}{}", T::NAME),
                key: None,
                trace: &trace,
                payload: &payload,
                message_id: &id,
                delay_secs: delay.as_secs_f64(),
            },
        )
        .await?;
        crate::outbox::wake();
        Ok(id)
    }
}

// ----------------------------------------------------------------- runner

/// Runs task rows of the outbox.
pub(crate) struct Runner {
    tasks: HashMap<&'static str, (TaskFn, &'static str)>,
    timeout: Duration,
}

impl Runner {
    /// `None` without `#[task]` methods.
    pub(crate) async fn build(container: &Arc<Container>) -> Result<Option<Self>> {
        let all = registered();
        if all.is_empty() {
            return Ok(None);
        }
        let cfg = load(container.config())?;
        let mut tasks = HashMap::new();
        for reg in all {
            let f = (reg.build)(container).await?;
            if let Some((_, other)) = tasks.insert(reg.name, (f, reg.handler)) {
                return Err(Error::config(format!(
                    "tasks: {other} and {} are both named `{}`: rename one with \
                     #[task(name = \"…\")]",
                    reg.handler, reg.name
                )));
            }
        }
        Ok(Some(Self {
            tasks,
            timeout: Duration::from_secs(cfg.timeout_secs),
        }))
    }

    /// Runs one row whose topic starts with [`TOPIC_PREFIX`]. The error
    /// recorded in the outbox names the task only; the cause is logged.
    pub(crate) async fn run(&self, topic: &str, id: &str, payload: &[u8]) -> Result<()> {
        let name = topic.strip_prefix(TOPIC_PREFIX).unwrap_or(topic);
        let Some((f, handler)) = self.tasks.get(name) else {
            return Err(Error::unavailable(format!(
                "no #[task] named `{name}` in this version of the application"
            )));
        };
        let span = tracing::info_span!("task", task = name, task_id = id, handler = *handler);
        let started = std::time::Instant::now();
        let mut handle = tokio::spawn(tracing::Instrument::instrument(
            (f.0)(payload.to_vec()),
            span,
        ));
        let outcome = match tokio::time::timeout(self.timeout, &mut handle).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => {
                tracing::warn!(task = name, task_id = id, error = ?e, "task failed, will retry");
                Err(Error::unavailable(format!("task {name} failed")))
            }
            Ok(Err(join)) => {
                tracing::error!(task = name, task_id = id, error = %join, "task panicked, will retry");
                Err(Error::unavailable(format!("task {name} panicked")))
            }
            Err(_) => {
                handle.abort();
                tracing::warn!(task = name, task_id = id, timeout = ?self.timeout, "task timed out, will retry");
                Err(Error::unavailable(format!(
                    "task {name} exceeded tasks.timeout_secs"
                )))
            }
        };
        let result = if outcome.is_ok() { "ok" } else { "error" };
        metrics::counter!("tasks_runs_total", "task" => name.to_string(), "result" => result)
            .increment(1);
        metrics::histogram!("tasks_run_seconds", "task" => name.to_string())
            .record(started.elapsed().as_secs_f64());
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    #[test]
    fn configuration_is_checked() {
        let cfg = |toml: &str| load(&Config::from_toml_str(toml, Profile::Prod).unwrap());
        assert!(cfg("").is_ok());
        assert!(cfg("[tasks]\ntimeout_secs = 0").is_err());
        assert!(cfg("[tasks]\nmax_payload_bytes = 10").is_err());
        assert!(cfg("[tasks]\nunknown = 1").is_err());
    }

    #[tokio::test]
    async fn failures_panics_and_timeouts_are_errors() {
        let runner = Runner {
            tasks: HashMap::from([
                ("ok", (TaskFn::new(|_| async { Ok(()) }), "T::ok")),
                (
                    "fails",
                    (
                        TaskFn::new(|_| async {
                            Err(Error::internal(std::io::Error::other("password=hunter2")))
                        }),
                        "T::fails",
                    ),
                ),
                (
                    "panics",
                    (TaskFn::new(|_| async { panic!("boom") }), "T::panics"),
                ),
                (
                    "slow",
                    (
                        TaskFn::new(|_| async {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            Ok(())
                        }),
                        "T::slow",
                    ),
                ),
            ]),
            timeout: Duration::from_millis(200),
        };
        assert!(runner.run("phurax.tasks.ok", "t1", b"{}").await.is_ok());
        let err = runner
            .run("phurax.tasks.fails", "t2", b"{}")
            .await
            .unwrap_err();
        // What lands in the outbox row names the task, not the cause.
        assert!(!err.to_string().contains("hunter2"), "{err}");
        assert!(
            runner
                .run("phurax.tasks.panics", "t3", b"{}")
                .await
                .is_err()
        );
        let err = runner
            .run("phurax.tasks.slow", "t4", b"{}")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timeout_secs"), "{err}");
        let err = runner
            .run("phurax.tasks.gone", "t5", b"{}")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no #[task] named `gone`"), "{err}");
    }
}

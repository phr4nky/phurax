//! The extension: Dev Service, pool, migrations, health check and
//! credential rotation.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use phurax_core::{Config, Container, Error, Extension, HealthCheck, Result};

use crate::conn::{Connection, Manager};
use crate::url::{self, ConnectOptions};
use crate::{Db, KIND};

/// The database the Dev Service creates.
#[cfg(feature = "devservices")]
const DEV_DATABASE: &str = "phurax";

/// Starts the pool, runs migrations and registers the health check `mssql`.
/// In dev and test without `db.url`, it starts a SQL Server Dev Service.
#[derive(Debug, Default)]
pub struct DbExtension {
    /// `db.url` points to our Dev Service: create its database first.
    dev_service: AtomicBool,
}

struct Health(Db);

#[async_trait]
impl HealthCheck for Health {
    fn name(&self) -> &str {
        KIND
    }
    async fn check(&self) -> std::result::Result<(), String> {
        self.0
            .execute("SELECT 1", &[])
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[allow(unused_variables)]
async fn dev_url(config: &Config) -> Result<Option<String>> {
    #[cfg(feature = "devservices")]
    {
        if !phurax_devservices::enabled(config) {
            return Ok(None);
        }
        let image = phurax_devservices::image(
            config,
            "mssql",
            "mcr.microsoft.com/mssql/server:2022-latest",
        )?;
        let spec = phurax_devservices::DevService::new("mssql", image, 1433)
            .env("ACCEPT_EULA", "Y")
            .secret_env("MSSQL_SA_PASSWORD")
            .env("MSSQL_PID", "Developer")
            .platform("linux/amd64");
        let r = phurax_devservices::start(config, &spec).await?;
        // The container's certificate is self-signed.
        return Ok(Some(format!(
            "mssql://sa:{}@{}:{}/{DEV_DATABASE}?trust_server_certificate=true",
            r.require_secret("mssql")?,
            r.host,
            r.port
        )));
    }
    #[allow(unreachable_code)]
    Ok(None)
}

/// Retries `op` every second until it succeeds or `timeout` has passed.
async fn retry<T, F, Fut>(timeout: Duration, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let start = Instant::now();
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) if start.elapsed() > timeout => return Err(e),
            Err(e) => {
                tracing::debug!(error = %e, "database not ready, retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(feature = "devservices")]
async fn create_dev_database(options: &ConnectOptions) -> Result<()> {
    let mut conn = Connection::open(&options.with_database("master")).await?;
    conn.batch("IF DB_ID(N'phurax') IS NULL CREATE DATABASE [phurax]")
        .await
}

#[async_trait]
impl Extension for DbExtension {
    fn name(&self) -> &'static str {
        KIND
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        if !config.contains("db.url")
            && let Some(url) = dev_url(config).await?
        {
            config.set("db.url", url);
            self.dev_service.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let url: String = config.get_opt("db.url")?.ok_or_else(|| {
            Error::config(
                "set db.url (mssql://user:password@host:1433/database), \
                 or run in dev/test with Docker for a Dev Service",
            )
        })?;
        let password: Option<String> = config.get_opt("db.password")?;
        let options = url::parse(&url, password.as_deref())?;
        let prod = config.profile() == phurax_core::Profile::Prod;
        let allow_plaintext: bool = config.get_or("db.allow_plaintext", false)?;
        url::check_transport(&options, prod, allow_plaintext)?;
        let max: u32 = config.get_or("db.max_connections", 10)?;
        if max == 0 {
            return Err(Error::config("db.max_connections must be at least 1"));
        }
        // SQL Server takes a while to start, longer under emulation.
        let wait = Duration::from_secs(if config.profile().is_dev_or_test() {
            180
        } else {
            10
        });
        #[cfg(feature = "devservices")]
        if self.dev_service.load(Ordering::SeqCst) {
            retry(wait, || create_dev_database(&options))
                .await
                .map_err(|e| {
                    Error::config(format!("cannot create the Dev Service database: {e}"))
                })?;
        }
        retry(wait, || async {
            Connection::open(&options).await.map(drop)
        })
        .await
        .map_err(|e| Error::config(format!("cannot connect to the database: {e}")))?;

        let shared = Arc::new(RwLock::new(options.clone()));
        let pool = bb8::Pool::builder()
            .max_size(max)
            .connection_timeout(Duration::from_secs(5))
            .test_on_check_out(true)
            .build(Manager::new(shared.clone()))
            .await
            .map_err(|e| Error::config(format!("cannot connect to the database: {e}")))?;
        let db = Db::new(pool);

        let migrate: bool =
            config.get_or("db.migrate_at_start", config.profile().is_dev_or_test())?;
        if migrate {
            let dir: String = config.get_or("db.migrations", "migrations".to_string())?;
            let path = Path::new(&dir);
            if path.is_dir() {
                let n = crate::migrate::migrate(&db, path).await?;
                tracing::info!(dir, applied = n, "database migrations applied");
            }
        }
        container.add_health_check(Arc::new(Health(db.clone())));
        if let Some(secrets) = container.try_get::<phurax_core::Secrets>() {
            rotate_credentials(
                Arc::downgrade(&shared),
                (*secrets).clone(),
                url,
                password,
                prod,
                allow_plaintext,
            );
        }
        tracing::info!(database = KIND, target = %options.target, "database connected");
        container.insert(db);
        Ok(())
    }
}

/// Follows rotated `db.url` / `db.password` secrets: new connections use
/// the new credentials, open ones are kept until the pool retires them.
/// A rotated `db.url` without verified TLS is not applied in prod (see
/// [`url::check_transport`]).
fn rotate_credentials(
    options: Weak<RwLock<ConnectOptions>>,
    secrets: phurax_core::Secrets,
    url: String,
    password: Option<String>,
    prod: bool,
    allow_plaintext: bool,
) {
    let mut changes = secrets.subscribe();
    let mut current = (url, password);
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            // The pool (and its manager) is gone.
            let Some(options) = options.upgrade() else {
                return;
            };
            let next = (
                secrets
                    .get("db.url")
                    .map(|s| s.expose().to_string())
                    .unwrap_or_else(|| current.0.clone()),
                secrets
                    .get("db.password")
                    .map(|s| s.expose().to_string())
                    .or_else(|| current.1.clone()),
            );
            if next == current {
                continue;
            }
            let parsed = url::parse(&next.0, next.1.as_deref()).and_then(|o| {
                url::check_transport(&o, prod, allow_plaintext)?;
                Ok(o)
            });
            match parsed {
                Ok(parsed) => {
                    *options.write().unwrap_or_else(|e| e.into_inner()) = parsed;
                    tracing::info!(target: "phurax::audit", action = "credentials.rotated", "database credentials rotated: new connections use them");
                    current = next;
                }
                Err(e) => tracing::warn!(error = %e, "rotated database credentials not applied"),
            }
        }
    });
}

//! Startup: the client library, the session pool (with retries), the Dev
//! Service, migrations, the health check and credential rotation.

use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use oracle::pool::{GetMode, PoolBuilder};
use phurax_core::db::{Migration, read_migrations};
use phurax_core::{Config, Container, Error, Extension, HealthCheck, Result};

use crate::url::{ConnectParams, check_transport, parse};
use crate::{Db, blocking, db_error, sql};

/// The start of the startup error when the Oracle Client library cannot be
/// loaded (tests use it to skip).
pub const CLIENT_MISSING: &str = "cannot load the Oracle Instant Client";

/// The default Dev Service image (multi-architecture: amd64 and arm64).
#[cfg(feature = "devservices")]
const DEV_IMAGE: &str = "gvenzl/oracle-free:23-slim-faststart";

static CLIENT: OnceLock<()> = OnceLock::new();

/// Loads the Oracle Client library once per process (from `lib_dir`, or
/// the platform's library search path).
fn init_client(lib_dir: Option<&str>) -> Result<()> {
    if CLIENT.get().is_some() {
        return Ok(());
    }
    let mut params = oracle::InitParams::new();
    let loaded = match lib_dir {
        Some(dir) => params.oracle_client_lib_dir(dir).and_then(|p| p.init()),
        None => params.init(),
    };
    match loaded {
        Ok(_) => {
            let _ = CLIENT.set(());
            Ok(())
        }
        Err(e) => Err(Error::config(format!(
            "{CLIENT_MISSING} (libclntsh), which the oracle driver loads at runtime: install it \
             (https://www.oracle.com/database/technologies/instant-client.html, Basic or Basic \
             Light) and set db.oracle.lib_dir (PHURAX_DB__ORACLE__LIB_DIR) to its directory, or \
             put that directory on LD_LIBRARY_PATH (Linux) / DYLD_LIBRARY_PATH (macOS). \
             Driver message: {e}"
        ))),
    }
}

/// Whether the Oracle Client library can be loaded (from
/// `PHURAX_DB__ORACLE__LIB_DIR` or the library search path). Loads it if so.
pub fn client_available() -> bool {
    let dir = std::env::var("PHURAX_DB__ORACLE__LIB_DIR").ok();
    init_client(dir.as_deref()).is_ok()
}

fn lib_dir(config: &Config) -> Result<Option<String>> {
    config.get_opt("db.oracle.lib_dir")
}

/// Builds a session pool and checks it with `SELECT 1 FROM DUAL`.
fn build_pool(p: &ConnectParams, max: u32) -> Result<oracle::pool::Pool> {
    let connect_err =
        |e: oracle::Error| Error::config(format!("cannot connect to the database: {e}"));
    let mut builder = PoolBuilder::new(&p.user, &p.password, &p.connect_string);
    builder
        .min_connections(0)
        .max_connections(max)
        .connection_increment(1)
        .get_mode(GetMode::TimedWait(Duration::from_secs(5)));
    builder
        .ping_interval(Some(Duration::from_secs(60)))
        .map_err(connect_err)?;
    let pool = builder.build().map_err(connect_err)?;
    let conn = pool.get().map_err(connect_err)?;
    // A new session: it goes back to the pool, so set it up like
    // `crate::acquire` does.
    conn.execute(crate::SESSION_SETUP, &[])
        .map_err(connect_err)?;
    conn.query_row_as::<i64>("SELECT 1 FROM DUAL", &[])
        .map_err(connect_err)?;
    drop(conn);
    Ok(pool)
}

/// Connects, retrying until `wait` has passed (Oracle takes a while to
/// open its pluggable database after the listener accepts connections).
async fn connect(params: ConnectParams, max: u32, wait: Duration) -> Result<oracle::pool::Pool> {
    let start = Instant::now();
    let mut last_log = Instant::now();
    loop {
        let p = params.clone();
        match blocking(move || build_pool(&p, max)).await {
            Ok(pool) => return Ok(pool),
            Err(e) if start.elapsed() > wait => return Err(e),
            Err(e) => {
                if last_log.elapsed() > Duration::from_secs(30) {
                    tracing::info!(error = %e, "waiting for the Oracle database");
                    last_log = Instant::now();
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

// -------------------------------------------------------------- migrations

const MIGRATIONS_CREATE: &[&str] = &["CREATE TABLE phurax_migrations (
    version NUMBER(19) PRIMARY KEY,
    description VARCHAR2(400 CHAR),
    checksum VARCHAR2(32) NOT NULL,
    applied_at TIMESTAMP NOT NULL
)"];

fn file_name(m: &Migration) -> String {
    if m.description.is_empty() {
        format!("{}.sql", m.version)
    } else {
        format!("{}_{}.sql", m.version, m.description.replace(' ', "_"))
    }
}

/// Applies the pending migrations of `dir`; returns how many ran.
fn migrate(conn: &oracle::Connection, dir: &Path) -> Result<usize> {
    let files = read_migrations(dir, &["sql"])?;
    crate::stores::create_objects(conn, MIGRATIONS_CREATE)?;
    let applied: Vec<(i64, String)> = conn
        .query_as::<(i64, String)>(
            "SELECT version, checksum FROM phurax_migrations ORDER BY version",
            &[],
        )
        .map_err(db_error)?
        .collect::<oracle::Result<_>>()
        .map_err(db_error)?;
    check_applied(&applied, &files, dir)?;
    let mut ran = 0;
    for m in files
        .iter()
        .filter(|m| !applied.iter().any(|(v, _)| *v == m.version))
    {
        let name = file_name(m);
        let fail = |e: oracle::Error| {
            let _ = conn.rollback();
            Error::config(format!(
                "migration {name} in {} failed: {e} (Oracle commits DDL at once: statements \
                 before the failing one stay applied; fix the database or the file and restart)",
                dir.display()
            ))
        };
        for statement in &m.statements {
            conn.execute(sql::migration_statement(statement), &[])
                .map_err(fail)?;
        }
        conn.execute(
            "INSERT INTO phurax_migrations (version, description, checksum, applied_at)
             VALUES (:1, :2, :3, SYS_EXTRACT_UTC(SYSTIMESTAMP))",
            &[&m.version, &m.description, &m.checksum],
        )
        .map_err(fail)?;
        conn.commit().map_err(fail)?;
        tracing::info!(migration = %name, "migration applied");
        ran += 1;
    }
    Ok(ran)
}

/// Every applied migration must still exist unchanged.
fn check_applied(applied: &[(i64, String)], files: &[Migration], dir: &Path) -> Result<()> {
    for (version, checksum) in applied {
        match files.iter().find(|m| m.version == *version) {
            None => {
                return Err(Error::config(format!(
                    "migration {version} was applied to the database but its file is missing \
                     in {}: restore it (applied migrations must not be removed)",
                    dir.display()
                )));
            }
            Some(m) if m.checksum != *checksum => {
                return Err(Error::config(format!(
                    "migration {} in {} was changed after it was applied: restore the original \
                     and put the change into a new migration",
                    file_name(m),
                    dir.display()
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

// ----------------------------------------------------------------- health

struct Health(Db);

#[async_trait]
impl HealthCheck for Health {
    fn name(&self) -> &str {
        crate::KIND
    }

    async fn check(&self) -> std::result::Result<(), String> {
        // Internal: the session stays in the pool.
        let ping = self.0.run(|c| {
            c.query_row_as::<i64>("SELECT 1 FROM DUAL", &[])
                .map_err(crate::db_error)
        });
        match tokio::time::timeout(Duration::from_secs(5), ping).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("the database did not answer within 5 s".into()),
        }
    }
}

// -------------------------------------------------------------- extension

/// Starts the session pool, runs migrations and registers the `oracle`
/// health check. In dev and test without `db.url`, a Dev Service runs
/// Oracle Database Free (`gvenzl/oracle-free`).
/// Create it with `DbExtension::default()`.
#[derive(Debug, Default)]
pub struct DbExtension {
    _private: (),
}

#[async_trait]
impl Extension for DbExtension {
    fn name(&self) -> &'static str {
        crate::KIND
    }

    async fn configure(&self, config: &mut Config) -> Result<()> {
        if !config.contains("db.url") {
            // Fail before pulling and starting a large container.
            init_client(lib_dir(config)?.as_deref())?;
            if let Some(url) = dev_url(config).await? {
                config.set("db.url", url);
            }
        }
        Ok(())
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        init_client(lib_dir(config)?.as_deref())?;
        let url: String = config.get("db.url")?;
        let password: Option<String> = config.get_opt("db.password")?;
        let params = parse(&url, password.as_deref())?;
        let prod = config.profile() == phurax_core::Profile::Prod;
        let allow_plaintext: bool = config.get_or("db.allow_plaintext", false)?;
        check_transport(&params, prod, allow_plaintext)?;
        let max: u32 = config.get_or("db.max_connections", 10)?;
        if max == 0 {
            return Err(Error::config("db.max_connections must be at least 1"));
        }
        let wait = if config.profile().is_dev_or_test() {
            Duration::from_secs(300)
        } else {
            Duration::from_secs(10)
        };
        let pool = connect(params, max, wait).await?;
        let db = Db::with_reset(pool, config.get_or("db.reset_sessions", true)?);
        let migrate_now: bool =
            config.get_or("db.migrate_at_start", config.profile().is_dev_or_test())?;
        if migrate_now {
            let dir: String = config.get_or("db.migrations", "migrations".to_string())?;
            let path = Path::new(&dir).to_path_buf();
            if path.is_dir() {
                let pool = db.pool();
                let ran = blocking(move || {
                    let conn = crate::acquire(&pool, false)?;
                    migrate(&conn, &path)
                })
                .await?;
                tracing::info!(dir, ran, "database migrations applied");
            }
        }
        container.add_health_check(Arc::new(Health(db.clone())));
        if let Some(secrets) = container.try_get::<phurax_core::Secrets>() {
            rotate_credentials(
                db.clone(),
                (*secrets).clone(),
                url,
                password,
                max,
                prod,
                allow_plaintext,
            );
        }
        tracing::info!(database = crate::KIND, "database connected");
        container.insert(db);
        Ok(())
    }
}

#[cfg(feature = "devservices")]
async fn dev_url(config: &Config) -> Result<Option<String>> {
    if !phurax_devservices::enabled(config) {
        return Ok(None);
    }
    let image = phurax_devservices::image(config, "oracle", DEV_IMAGE)?;
    let spec = phurax_devservices::DevService::new("oracle", image, 1521)
        // SYS/SYSTEM and the application user share the generated password.
        .secret_env("ORACLE_PASSWORD")
        .env("APP_USER", "phurax")
        .secret_env("APP_USER_PASSWORD");
    let r = phurax_devservices::start(config, &spec).await?;
    Ok(Some(format!(
        "oracle://phurax:{}@{}:{}/FREEPDB1",
        r.require_secret("oracle")?,
        r.host,
        r.port
    )))
}

#[cfg(not(feature = "devservices"))]
async fn dev_url(_config: &Config) -> Result<Option<String>> {
    Ok(None)
}

/// Follows rotated `db.url` / `db.password` secrets. The session pool of
/// a homogeneous Oracle pool keeps its credentials, so a new pool is built
/// (and checked) with the new ones and replaces the old one; connections
/// in use finish on the old pool, which closes when the last is returned.
/// A rotated `db.url` without verified TLS is not applied in prod (see
/// [`check_transport`]).
fn rotate_credentials(
    db: Db,
    secrets: phurax_core::Secrets,
    url: String,
    password: Option<String>,
    max: u32,
    prod: bool,
    allow_plaintext: bool,
) {
    let mut changes = secrets.subscribe();
    let mut current = (url, password);
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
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
            let parsed = parse(&next.0, next.1.as_deref()).and_then(|p| {
                check_transport(&p, prod, allow_plaintext)?;
                Ok(p)
            });
            let params = match parsed {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "rotated database credentials not applied");
                    continue;
                }
            };
            let target = db.clone();
            let swapped = blocking(move || {
                let pool = build_pool(&params, max)?;
                // The old pool is released here, off the async workers.
                drop(target.replace_pool(pool));
                Ok(())
            })
            .await;
            match swapped {
                Ok(()) => {
                    tracing::info!(target: "phurax::audit", action = "credentials.rotated", "database credentials rotated: new connections use them");
                    current = next;
                }
                Err(e) => tracing::warn!(error = %e, "rotated database credentials not applied"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn migration(version: i64, description: &str, checksum: &str) -> Migration {
        Migration {
            version,
            description: description.into(),
            statements: vec![],
            checksum: checksum.into(),
        }
    }

    #[test]
    fn applied_migrations_must_be_unchanged() {
        let dir = Path::new("migrations");
        let files = vec![migration(1, "create users", "aa"), migration(2, "", "bb")];
        assert!(check_applied(&[(1, "aa".into())], &files, dir).is_ok());
        let err = check_applied(&[(1, "xx".into())], &files, dir)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("1_create_users.sql") && err.contains("changed"),
            "{err}"
        );
        let err = check_applied(&[(3, "cc".into())], &files, dir)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("migration 3") && err.contains("missing"),
            "{err}"
        );
    }

    #[test]
    fn missing_client_says_how_to_fix_it() {
        let err = init_client(Some("/nonexistent/instantclient"));
        if let Err(e) = err {
            let msg = e.to_string();
            assert!(msg.contains(CLIENT_MISSING), "{msg}");
            assert!(
                msg.contains("db.oracle.lib_dir") && msg.contains("LD_LIBRARY_PATH"),
                "{msg}"
            );
            assert!(matches!(e, Error::Config(_)));
        }
    }
}

//! Dev Services: throwaway Docker containers for development and tests.
//!
//! When an extension needs infrastructure (a database, Redis, Keycloak) and the
//! application runs in the `dev` or `test` profile without a configured URL,
//! the extension asks this crate for a container. Containers are labelled per
//! project and service and **reused** across restarts, so `cargo phurax dev`
//! restarts in seconds. Ports are bound to 127.0.0.1 only.
//!
//! Database passwords are not fixed: a service that declares one with
//! [`DevService::secret_env`] gets a random password (128 bits) when its
//! container is created, and the extension builds its connection URL from
//! [`Running::secret`]. A reused container keeps its password: it is read
//! back from the container (`docker inspect`), so restarts stay fast and
//! the data stays. The password reaches `docker run` through the
//! environment of the `docker` process, never its command line, so other
//! accounts on the machine do not see it in the process list. PostgreSQL,
//! MySQL, SQL Server, Oracle and the Keycloak administrator use it.
//!
//! What stays well known: the Keycloak realm's test users (`alice`/`alice`,
//! …), which exist to log in with. Redis, NATS, Kafka, MongoDB and
//! Cassandra run without authentication. Ports are bound to 127.0.0.1,
//! which keeps them off the network, not away from other accounts of the
//! same machine: on a shared host (a multi-user workstation, a CI runner
//! shared between projects) switch Dev Services off and configure your own
//! services. Never put data into them that other local users must not read.
//!
//! The password of a database container is shown by
//! `docker inspect phurax-<project>-<service>` (for your own database
//! client): whoever can run `docker` can read it anyway.
//!
//! Switch them off with `devservices.enabled = false`. Remove them with
//! `docker rm -f $(docker ps -aq --filter label=phurax.devservice)`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use phurax_core::{Config, Error, Result};
use tokio::process::Command;

/// Label key on every Dev Service container.
pub const LABEL: &str = "phurax.devservice";

/// The value of an environment variable that receives the container's
/// generated password (see [`DevService::secret_env`]).
pub const SECRET: &str = "${phurax.devservice.secret}";

/// A new password for a container: `Pd0` and 32 hex digits (128 random
/// bits). Letters and digits only, so it needs no escaping in a URL, with
/// upper and lower case and a digit, as SQL Server's password policy wants.
fn new_secret() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| Error::config(format!("Dev Services: no randomness for a password: {e}")))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("Pd0{hex}"))
}
const IMAGE_LABEL: &str = "phurax.devservice.image";

/// Description of a container.
#[derive(Clone, Debug)]
pub struct DevService {
    /// Service name, e.g. `postgres`.
    pub name: String,
    /// Image, e.g. `postgres:17-alpine`.
    pub image: String,
    /// Container port to publish.
    pub port: u16,
    /// Environment variables.
    pub env: Vec<(String, String)>,
    /// Arguments after the image (the command).
    pub args: Vec<String>,
    /// Read-only bind mounts `(host path, container path)`.
    pub mounts: Vec<(PathBuf, String)>,
    /// Fixed host port (default: a random free port).
    pub host_port: Option<u16>,
    /// Image platform such as `linux/amd64` (default: the host's).
    pub platform: Option<String>,
}

impl DevService {
    /// A service with an image and a port.
    pub fn new(name: impl Into<String>, image: impl Into<String>, port: u16) -> Self {
        Self {
            name: name.into(),
            image: image.into(),
            port,
            env: Vec::new(),
            args: Vec::new(),
            mounts: Vec::new(),
            host_port: None,
            platform: None,
        }
    }

    /// Image plus a hash of everything else that shapes the container, so a
    /// changed command, environment or port mapping recreates it.
    fn fingerprint(&self) -> String {
        // FNV-1a: stable across Rust versions, unlike `DefaultHasher`.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut feed = |s: &str| {
            for b in s.bytes().chain([0u8]) {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        };
        feed(&self.port.to_string());
        feed(&self.host_port.map(|p| p.to_string()).unwrap_or_default());
        for (k, v) in &self.env {
            feed(k);
            feed(v);
        }
        for a in &self.args {
            feed(a);
        }
        for (host, container) in &self.mounts {
            feed(&host.display().to_string());
            feed(container);
        }
        if let Some(p) = &self.platform {
            feed(p);
        }
        if self.env.is_empty()
            && self.args.is_empty()
            && self.mounts.is_empty()
            && self.host_port.is_none()
            && self.platform.is_none()
        {
            // Keep the plain image for simple services, so existing containers are reused.
            return self.image.clone();
        }
        format!("{}#{h:016x}", self.image)
    }

    /// Publishes the port on a fixed host port, for services that must
    /// advertise their own address (Kafka).
    pub fn host_port(mut self, port: u16) -> Self {
        self.host_port = Some(port);
        self
    }

    /// Runs the image for `platform` (`linux/amd64`), for images published
    /// for one architecture only (emulated elsewhere, e.g. on Apple silicon).
    pub fn platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = Some(platform.into());
        self
    }

    /// Adds an environment variable.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Sets the environment variable `key` to the container's password: a
    /// random one when the container is created, the same one when it is
    /// reused. Read it from [`Running::secret`] for the connection URL.
    pub fn secret_env(self, key: impl Into<String>) -> Self {
        self.env(key, SECRET)
    }

    /// The environment variables that receive the password.
    fn secret_keys(&self) -> Vec<&str> {
        self.env
            .iter()
            .filter(|(_, v)| v == SECRET)
            .map(|(k, _)| k.as_str())
            .collect()
    }

    /// The `docker run` arguments for the container `key` and the
    /// environment of the `docker` process: a variable with the password
    /// is passed as `-e NAME` and its value through that environment, so
    /// it never appears on a command line.
    fn run_args(&self, key: &str, secret: Option<&str>) -> (Vec<String>, Vec<(String, String)>) {
        let mut args = vec![
            s("run"),
            s("-d"),
            s("--label"),
            format!("{LABEL}={key}"),
            s("--label"),
            format!("{IMAGE_LABEL}={}", self.fingerprint()),
            s("--name"),
            format!("phurax-{key}"),
            s("-p"),
            match self.host_port {
                Some(hp) => format!("127.0.0.1:{hp}:{}", self.port),
                None => format!("127.0.0.1::{}", self.port),
            },
        ];
        let mut envs = Vec::new();
        for (k, v) in &self.env {
            args.push(s("-e"));
            if v == SECRET {
                args.push(k.clone());
                envs.push((k.clone(), secret.unwrap_or_default().to_string()));
            } else {
                args.push(format!("{k}={v}"));
            }
        }
        for (host, container) in &self.mounts {
            args.push(s("-v"));
            args.push(format!("{}:{container}:ro", host.display()));
        }
        if let Some(platform) = &self.platform {
            args.push(format!("--platform={platform}"));
        }
        args.push(self.image.clone());
        args.extend(self.args.iter().cloned());
        (args, envs)
    }

    /// The password of an existing container, from its environment as
    /// `docker inspect --format '{{json .Config.Env}}'` prints it.
    fn secret_in(&self, env_json: &str) -> Option<String> {
        let key = *self.secret_keys().first()?;
        let env: Vec<String> = serde_json::from_str(env_json).ok()?;
        env.iter()
            .find_map(|e| e.strip_prefix(key)?.strip_prefix('='))
            .filter(|v| !v.is_empty() && *v != SECRET)
            .map(String::from)
    }

    /// Adds command arguments.
    pub fn args<I: IntoIterator<Item = S>, S: Into<String>>(mut self, args: I) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Adds a read-only bind mount.
    pub fn mount(mut self, host: PathBuf, container: impl Into<String>) -> Self {
        self.mounts.push((host, container.into()));
        self
    }
}

/// A started (or reused) container.
#[derive(Clone)]
pub struct Running {
    /// Container id.
    pub id: String,
    /// Host to connect to (`127.0.0.1`).
    pub host: String,
    /// Published host port.
    pub port: u16,
    /// `true` if an existing container was reused.
    pub reused: bool,
    secret: Option<String>,
}

impl Running {
    /// The container's password, when the service declared one with
    /// [`DevService::secret_env`].
    pub fn secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }

    /// The container's password, or an error naming the service.
    pub fn require_secret(&self, service: &str) -> Result<&str> {
        self.secret().ok_or_else(|| {
            Error::config(format!(
                "the {service} Dev Service has no password (its spec needs secret_env)"
            ))
        })
    }
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("id", &self.id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("reused", &self.reused)
            .field("secret", &self.secret.as_ref().map(|_| "[secret]"))
            .finish()
    }
}

/// The image of the Dev Service `name`: `devservices.<name>.image` if set,
/// else `default`, pulled through `devservices.registry` when a registry
/// mirror is configured.
///
/// ```toml
/// [devservices]
/// registry = "registry.corp.example/mirror"
/// ```
///
/// The mirror path follows the upstream repository without its host:
/// `postgres:17-alpine` becomes `<registry>/library/postgres:17-alpine`,
/// `quay.io/keycloak/keycloak:26.4` becomes `<registry>/keycloak/keycloak:26.4`.
pub fn image(config: &Config, name: &str, default: &str) -> Result<String> {
    if let Some(image) = config.get_opt::<String>(&format!("devservices.{name}.image"))? {
        return Ok(image);
    }
    let Some(registry) = config.get_opt::<String>("devservices.registry")? else {
        return Ok(default.to_string());
    };
    let registry = registry.trim_end_matches('/');
    if registry.is_empty() || registry.contains("://") || registry.contains(char::is_whitespace) {
        return Err(Error::config(
            "devservices.registry must be a registry path like `registry.corp.example/mirror` (no scheme)",
        ));
    }
    Ok(format!("{registry}/{}", mirror_path(default)))
}

/// The repository path of an image below a mirror: without the upstream
/// host, and with `library/` for Docker Hub's official images.
fn mirror_path(image: &str) -> String {
    let (first, rest) = image.split_once('/').unwrap_or(("", image));
    let has_host = first.contains(['.', ':']) || first == "localhost";
    let path = if has_host { rest } else { image };
    if path.contains('/') {
        path.to_string()
    } else {
        format!("library/{path}")
    }
}

/// `true` if Dev Services should run: `dev`/`test` profile and not disabled.
pub fn enabled(config: &Config) -> bool {
    config.profile().is_dev_or_test() && config.get_or("devservices.enabled", true).unwrap_or(true)
}

/// The project name used in container labels: `app.name` or the directory name.
pub fn project_name(config: &Config) -> String {
    let name = config
        .get_opt::<String>("app.name")
        .ok()
        .flatten()
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
        })
        .unwrap_or_else(|| "app".into());
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

async fn docker(args: &[String]) -> Result<String> {
    docker_with_env(args, &[]).await
}

/// `docker` with extra environment variables (passwords for `-e NAME`).
async fn docker_with_env(args: &[String], envs: &[(String, String)]) -> Result<String> {
    let out = Command::new("docker")
        .args(args)
        .envs(envs.iter().map(|(k, v)| (k, v)))
        .output()
        .await
        .map_err(|e| {
            Error::config(format!(
                "Dev Services need Docker, but `docker` could not be run: {e}"
            ))
        })?;
    if !out.status.success() {
        return Err(Error::config(format!(
            "`docker {}` failed: {}",
            args.first().map(String::as_str).unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn s(v: &str) -> String {
    v.to_string()
}

/// Starts or reuses the container for `spec`.
///
/// Concurrent calls in one process (parallel tests) are serialised; a
/// container started meanwhile by another process is picked up by name.
pub async fn start(config: &Config, spec: &DevService) -> Result<Running> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.lock().await;
    let running = match start_locked(config, spec).await {
        Err(e) if e.to_string().contains("is already in use") => start_locked(config, spec).await,
        other => other,
    }?;
    let mut list = STARTED.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|s| s.name != spec.name);
    list.push(Started {
        name: spec.name.clone(),
        image: spec.image.clone(),
        container_port: spec.port,
        running: running.clone(),
    });
    Ok(running)
}

static STARTED: std::sync::Mutex<Vec<Started>> = std::sync::Mutex::new(Vec::new());

/// A Dev Service this process started or reused (shown in the Dev UI).
#[derive(Clone, Debug)]
pub struct Started {
    /// Service name, e.g. `postgres`.
    pub name: String,
    /// Image.
    pub image: String,
    /// Port inside the container.
    pub container_port: u16,
    /// Container and published address.
    pub running: Running,
}

/// All Dev Services started or reused by this process.
pub fn started() -> Vec<Started> {
    STARTED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `true` for a plausible image reference (`registry/repo:tag@digest`). It
/// must not start with `-`: it is passed to `docker run` as an argument and
/// would otherwise be parsed as an option.
fn valid_image(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= 512
        && image
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && image
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/:@".contains(c))
}

async fn start_locked(config: &Config, spec: &DevService) -> Result<Running> {
    if !valid_image(&spec.image) {
        return Err(Error::config(format!(
            "invalid Dev Services image `{}` for `{}`: expected an image reference such as \
             `postgres:17-alpine` (set devservices.{}.image)",
            spec.image, spec.name, spec.name
        )));
    }
    let key = format!("{}-{}", project_name(config), spec.name);
    if docker(&[s("info"), s("--format"), s("{{.ServerVersion}}")])
        .await
        .is_err()
    {
        return Err(Error::config(format!(
            "Dev Services want to start `{}`, but Docker is not running. Start Docker, or configure \
             the service yourself, or set devservices.enabled = false",
            spec.image
        )));
    }
    let found = docker(&[
        s("ps"),
        s("-a"),
        s("--filter"),
        format!("label={LABEL}={key}"),
        s("--format"),
        format!("{{{{.ID}}}} {{{{.State}}}} {{{{.Label \"{IMAGE_LABEL}\"}}}}"),
    ])
    .await?;
    let mut reused = false;
    let mut id = None;
    let mut secret = None;
    if let Some(line) = found.lines().next() {
        let mut parts = line.split_whitespace();
        let (cid, state, image) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let uses_secret = !spec.secret_keys().is_empty();
        // The password of a reused container, read back from it. A container
        // without one (made by an older version) is replaced.
        let existing = if image == spec.fingerprint() && uses_secret {
            let env = docker(&[
                s("inspect"),
                s("--format"),
                s("{{json .Config.Env}}"),
                s(cid),
            ])
            .await?;
            spec.secret_in(&env)
        } else {
            None
        };
        if image == spec.fingerprint() && (!uses_secret || existing.is_some()) {
            if state != "running" {
                docker(&[s("start"), s(cid)]).await?;
            }
            reused = true;
            id = Some(cid.to_string());
            secret = existing;
        } else {
            docker(&[s("rm"), s("-f"), s(cid)]).await?;
        }
    }
    let id = match id {
        Some(id) => id,
        None => {
            tracing::info!(service = %spec.name, image = %spec.image, "Dev Services: starting container (first start may pull the image)");
            if !spec.secret_keys().is_empty() {
                secret = Some(new_secret()?);
            }
            let (args, envs) = spec.run_args(&key, secret.as_deref());
            docker_with_env(&args, &envs).await?
        }
    };
    let mapping = docker(&[s("port"), id.clone(), format!("{}/tcp", spec.port)]).await?;
    let port = mapping
        .lines()
        .filter_map(|l| l.rsplit(':').next())
        .find_map(|p| p.trim().parse::<u16>().ok())
        .ok_or_else(|| {
            Error::config(format!(
                "cannot read the published port of `{}`: {mapping}",
                spec.name
            ))
        })?;
    let running = Running {
        id,
        host: "127.0.0.1".into(),
        port,
        reused,
        secret,
    };
    wait_for_port(&running.host, running.port, Duration::from_secs(60)).await?;
    tracing::info!(service = %spec.name, port, reused, "Dev Services: {} ready", spec.name);
    Ok(running)
}

/// Waits until a TCP port accepts connections.
pub async fn wait_for_port(host: &str, port: u16, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        if tokio::net::TcpStream::connect((host, port)).await.is_ok() {
            return Ok(());
        }
        if start.elapsed() > timeout {
            return Err(Error::config(format!(
                "{host}:{port} did not open within {timeout:?}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Retries an async operation until it succeeds or the timeout passes. Used
/// to wait for a database that accepts TCP but is still initialising.
pub async fn retry<T, F, Fut>(timeout: Duration, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let start = Instant::now();
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) if start.elapsed() > timeout => return Err(e),
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    #[test]
    fn images_come_from_the_registry_mirror() {
        let config = |toml: &str| Config::from_toml_str(toml, Profile::Dev).unwrap();
        let direct = config("");
        assert_eq!(
            image(&direct, "postgres", "postgres:17-alpine").unwrap(),
            "postgres:17-alpine"
        );
        let mirrored = config(
            "[devservices]\nregistry = \"registry.corp.example/mirror/\"\n\
             [devservices.redis]\nimage = \"registry.corp.example/base/redis:7\"",
        );
        for (name, default, expected) in [
            (
                "postgres",
                "postgres:17-alpine",
                "registry.corp.example/mirror/library/postgres:17-alpine",
            ),
            (
                "kafka",
                "apache/kafka:4.3.2",
                "registry.corp.example/mirror/apache/kafka:4.3.2",
            ),
            (
                "keycloak",
                "quay.io/keycloak/keycloak:26.4",
                "registry.corp.example/mirror/keycloak/keycloak:26.4",
            ),
            // An explicit image wins.
            (
                "redis",
                "redis:7-alpine",
                "registry.corp.example/base/redis:7",
            ),
        ] {
            let image = image(&mirrored, name, default).unwrap();
            assert_eq!(image, expected);
            assert!(valid_image(&image), "{image}");
        }
        let scheme = config("[devservices]\nregistry = \"https://registry.corp.example\"");
        let err = image(&scheme, "nats", "nats:2.15-alpine").unwrap_err();
        assert!(err.to_string().contains("no scheme"), "{err}");
    }

    #[test]
    fn image_references_are_validated() {
        assert!(valid_image("postgres:17-alpine"));
        assert!(valid_image("quay.io/keycloak/keycloak:26.4"));
        assert!(valid_image("redis@sha256:0123abcd"));
        assert!(!valid_image("--privileged"));
        assert!(!valid_image("-v/:/host"));
        assert!(!valid_image("alpine sh"));
        assert!(!valid_image(""));
    }

    #[test]
    fn fingerprint_changes_with_the_command() {
        let plain = DevService::new("redis", "redis:7", 6379);
        assert_eq!(plain.fingerprint(), "redis:7");
        let js = DevService::new("nats", "nats:2", 4222).args(["-js"]);
        let other = DevService::new("nats", "nats:2", 4222).args(["-DV"]);
        assert!(js.fingerprint().starts_with("nats:2#"));
        assert_ne!(js.fingerprint(), other.fingerprint());
        assert_eq!(
            js.fingerprint(),
            DevService::new("nats", "nats:2", 4222)
                .args(["-js"])
                .fingerprint()
        );
    }

    #[test]
    fn passwords_are_random_and_never_on_the_command_line() {
        let spec = DevService::new("postgres", "postgres:17-alpine", 5432)
            .env("POSTGRES_USER", "phurax")
            .secret_env("POSTGRES_PASSWORD");
        let a = new_secret().unwrap();
        let b = new_secret().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 35);
        assert!(a.starts_with("Pd0") && a.chars().all(|c| c.is_ascii_alphanumeric()));
        let (args, envs) = spec.run_args("shop-postgres", Some(&a));
        assert!(!args.iter().any(|x| x.contains(&a)), "{args:?}");
        assert!(!args.iter().any(|x| x.contains(SECRET)), "{args:?}");
        let e = args.iter().position(|x| x == "POSTGRES_PASSWORD").unwrap();
        assert_eq!(args[e - 1], "-e");
        assert!(args.contains(&"POSTGRES_USER=phurax".to_string()));
        assert_eq!(envs, [("POSTGRES_PASSWORD".to_string(), a.clone())]);
        assert!(args.contains(&"127.0.0.1::5432".to_string()));
        // The fingerprint does not depend on the password: the container
        // is reused, with the password read back from it.
        assert_eq!(
            spec.fingerprint(),
            DevService::new("postgres", "postgres:17-alpine", 5432)
                .env("POSTGRES_USER", "phurax")
                .secret_env("POSTGRES_PASSWORD")
                .fingerprint()
        );
        let env = serde_json::json!([
            "POSTGRES_USER=phurax",
            format!("POSTGRES_PASSWORD={a}"),
            "PATH=/usr/bin"
        ])
        .to_string();
        assert_eq!(spec.secret_in(&env).as_deref(), Some(a.as_str()));
        // Whatever the container holds; none: the container is replaced.
        assert_eq!(
            spec.secret_in(r#"["POSTGRES_PASSWORD_FILE=/x","POSTGRES_PASSWORD=b"]"#),
            Some("b".into())
        );
        assert_eq!(spec.secret_in(r#"["POSTGRES_USER=phurax"]"#), None);
        assert_eq!(spec.secret_in(r#"["POSTGRES_PASSWORD="]"#), None);
        assert_eq!(spec.secret_in("not json"), None);
        assert_eq!(
            DevService::new("redis", "redis:7", 6379).secret_in(&env),
            None
        );
        // Debug never prints it.
        let running = Running {
            id: "c".into(),
            host: "127.0.0.1".into(),
            port: 1,
            reused: false,
            secret: Some(a.clone()),
        };
        assert!(!format!("{running:?}").contains(&a));
        assert_eq!(running.require_secret("postgres").unwrap(), a);
    }

    #[test]
    fn project_name_is_label_safe() {
        let mut c = Config::empty(Profile::Dev);
        c.set("app.name", "My App_1");
        assert_eq!(project_name(&c), "my-app-1");
    }

    #[test]
    fn disabled_in_prod() {
        assert!(!enabled(&Config::empty(Profile::Prod)));
        assert!(enabled(&Config::empty(Profile::Dev)));
        let mut c = Config::empty(Profile::Test);
        c.set("devservices.enabled", false);
        assert!(!enabled(&c));
    }
}

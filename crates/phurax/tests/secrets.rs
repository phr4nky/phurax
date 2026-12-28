//! Secrets: mounted files and a (mock) Vault are merged into the
//! configuration, reloaded while running, never shown; a rotated database
//! password reaches new connections without a restart.

#[cfg(feature = "vault")]
use std::collections::BTreeMap;
use std::path::PathBuf;
#[cfg(feature = "vault")]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::prelude::*;
use phurax::testing::TestApp;
use phurax::{Config, Profile};

#[config(prefix = "app")]
struct AppConfig {
    greeting: String,
}

#[service]
struct Greeter {
    #[inject]
    config: AppConfig,
    #[inject]
    secrets: phurax::Secrets,
}

#[controller("/greeting")]
impl Greeter {
    #[get("/")]
    #[permit_all]
    async fn get(&self) -> Result<String> {
        let now = self
            .secrets
            .get("app.greeting")
            .map(|s| s.expose().to_string())
            .unwrap_or_default();
        Ok(format!("{} / {now}", self.config.greeting))
    }
}

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "phurax-it-secrets-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn wait_for(app: &TestApp, want: &str) -> String {
    let mut last = String::new();
    for _ in 0..40 {
        last = reqwest::get(app.url("/greeting"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if last == want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    last
}

#[phurax::test]
async fn files_are_loaded_and_reloaded() {
    let dir = temp_dir();
    std::fs::write(dir.join("app__greeting"), "hello\n").unwrap();
    let toml = format!(
        "app.greeting = \"from-toml\"\n[secrets]\ndir = {:?}\nrefresh_secs = 1\n",
        dir.display().to_string()
    );
    let app = TestApp::start_with(
        Phurax::builder().config(Config::from_toml_str(&toml, Profile::Test).unwrap()),
    )
    .await;
    // The file wins over phurax.toml and is marked secret.
    assert_eq!(wait_for(&app, "hello / hello").await, "hello / hello");
    assert!(app.container().config().is_secret("app.greeting"));

    // Rotated while running: `Secrets` follows, the startup configuration stays.
    std::fs::write(dir.join("app__greeting"), "rotated").unwrap();
    assert_eq!(wait_for(&app, "hello / rotated").await, "hello / rotated");

    // A broken source keeps the last values.
    std::fs::remove_dir_all(&dir).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(wait_for(&app, "hello / rotated").await, "hello / rotated");
}

#[phurax::test]
async fn unreadable_secrets_stop_the_startup() {
    let toml = "[secrets.files]\n\"app.greeting\" = \"/nonexistent/phurax/greeting\"\n";
    let err = TestApp::try_start_with(
        Phurax::builder().config(Config::from_toml_str(toml, Profile::Test).unwrap()),
    )
    .await
    .err()
    .unwrap();
    assert!(
        err.to_string().contains("/nonexistent/phurax/greeting"),
        "{err}"
    );
}

/// A Vault KV v2 server with Kubernetes auth.
#[derive(Default)]
#[cfg(feature = "vault")]
struct MockVault {
    data: BTreeMap<String, serde_json::Value>,
    logins: usize,
    reads: Vec<(Option<String>, Option<String>)>,
    valid_token: String,
}

#[cfg(feature = "vault")]
async fn mock_vault(state: Arc<Mutex<MockVault>>) -> String {
    use phurax_http::Json;
    use phurax_http::http::{HeaderMap, StatusCode};
    let login_state = state.clone();
    let router = phurax_http::Router::new()
        .route(
            "/v1/auth/kubernetes/login",
            phurax_http::routing::post(move |Json(body): Json<serde_json::Value>| {
                let state = login_state.clone();
                async move {
                    if body["role"] != "orders" || body["jwt"] != "sa-jwt" {
                        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"errors": ["permission denied: internal detail"]})));
                    }
                    let mut s = state.lock().unwrap();
                    s.logins += 1;
                    s.valid_token = format!("token-{}", s.logins);
                    (StatusCode::OK, Json(serde_json::json!({"auth": {"client_token": s.valid_token, "lease_duration": 3600}})))
                }
            }),
        )
        .route(
            "/v1/kv/data/apps/orders",
            phurax_http::routing::get(move |headers: HeaderMap| {
                let state = state.clone();
                async move {
                    let mut s = state.lock().unwrap();
                    let token = headers.get("x-vault-token").and_then(|v| v.to_str().ok()).map(String::from);
                    let ns = headers.get("x-vault-namespace").and_then(|v| v.to_str().ok()).map(String::from);
                    s.reads.push((token.clone(), ns));
                    if token.as_deref() != Some(s.valid_token.as_str()) {
                        return (StatusCode::FORBIDDEN, Json(serde_json::json!({"errors": ["permission denied"]})));
                    }
                    (StatusCode::OK, Json(serde_json::json!({"data": {"data": s.data, "metadata": {"version": 1}}})))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { phurax_http::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

#[cfg(feature = "vault")]
#[phurax::test]
async fn vault_secrets_with_kubernetes_login() {
    let state = Arc::new(Mutex::new(MockVault::default()));
    state
        .lock()
        .unwrap()
        .data
        .insert("app.greeting".into(), "from-vault".into());
    let address = mock_vault(state.clone()).await;
    let dir = temp_dir();
    let jwt = dir.join("token");
    std::fs::write(&jwt, "sa-jwt\n").unwrap();
    let toml = format!(
        "[secrets]\nrefresh_secs = 1\n[secrets.vault]\naddress = \"{address}\"\nmount = \"kv\"\npath = \"apps/orders\"\nauth = \"kubernetes\"\nrole = \"orders\"\njwt_path = {:?}\nnamespace = \"team-a\"\n",
        jwt.display().to_string()
    );
    let app = TestApp::start_with(
        Phurax::builder().config(Config::from_toml_str(&toml, Profile::Test).unwrap()),
    )
    .await;
    assert_eq!(
        wait_for(&app, "from-vault / from-vault").await,
        "from-vault / from-vault"
    );
    {
        let s = state.lock().unwrap();
        assert_eq!(s.logins, 1);
        assert_eq!(s.reads[0], (Some("token-1".into()), Some("team-a".into())));
    }

    // Rotated in Vault, and the login token revoked: one new login, new value.
    {
        let mut s = state.lock().unwrap();
        s.data.insert("app.greeting".into(), "rotated".into());
        s.valid_token = "revoked".into();
    }
    assert_eq!(
        wait_for(&app, "from-vault / rotated").await,
        "from-vault / rotated"
    );
    assert_eq!(state.lock().unwrap().logins, 2);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "vault")]
#[phurax::test]
async fn vault_refusals() {
    let state = Arc::new(Mutex::new(MockVault::default()));
    state
        .lock()
        .unwrap()
        .data
        .insert("app.port".into(), serde_json::json!(8080));
    let address = mock_vault(state.clone()).await;
    let dir = temp_dir();
    let jwt = dir.join("token");
    let start = |toml: String, profile: Profile| async move {
        TestApp::try_start_with(
            Phurax::builder().config(Config::from_toml_str(&toml, profile).unwrap()),
        )
        .await
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
    };
    let base = |extra: &str| {
        format!(
            "[secrets.vault]\naddress = \"{address}\"\nmount = \"kv\"\npath = \"apps/orders\"\nauth = \"kubernetes\"\nrole = \"orders\"\njwt_path = {:?}\n{extra}",
            jwt.display().to_string()
        )
    };
    // A wrong service account token: refused, without Vault's error text.
    std::fs::write(&jwt, "wrong").unwrap();
    let err = start(base(""), Profile::Test).await;
    assert!(
        err.contains("HTTP 403") && !err.contains("internal detail"),
        "{err}"
    );
    // Only string fields.
    std::fs::write(&jwt, "sa-jwt").unwrap();
    let err = start(base(""), Profile::Test).await;
    assert!(
        err.contains("app.port") && err.contains("not a string"),
        "{err}"
    );
    // http only in dev and test; no path tricks; no token in the file.
    let err = start(base(""), Profile::Prod).await;
    assert!(err.contains("must be https"), "{err}");
    let err = start(base("").replace("apps/orders", "../sys"), Profile::Test).await;
    assert!(err.contains("not a Vault path"), "{err}");
    let err = start(base("token = \"s.abc\"\n"), Profile::Test).await;
    assert!(err.contains("token"), "{err}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "postgres")]
#[phurax::test]
async fn rotated_database_password_reaches_new_connections() {
    use phurax::db::sqlx;
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    // The Dev Service database, used as administrator.
    let admin_app = TestApp::start_with(Phurax::builder().set("app.greeting", "x")).await;
    let admin_url: String = admin_app.container().config().get("db.url").unwrap();
    let admin = admin_app.container().get::<phurax::db::Db>().await.unwrap();
    let role = format!("rotator_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'first-pw'"
    )))
    .execute(admin.pool())
    .await
    .unwrap();

    let dir = temp_dir();
    std::fs::write(dir.join("db__password"), "first-pw").unwrap();
    // Dev Services give the container a random password: replace whatever
    // user and password the admin URL carries.
    let (scheme, rest) = admin_url.split_once("://").unwrap();
    let host = &rest[rest.find('@').unwrap() + 1..];
    let url = format!("{scheme}://{role}@{host}");
    let toml = format!(
        "app.greeting = \"x\"\n[db]\nurl = \"{url}\"\nmigrate_at_start = false\n[secrets]\ndir = {:?}\nrefresh_secs = 1\n",
        dir.display().to_string()
    );
    let app = TestApp::start_with(
        Phurax::builder().config(Config::from_toml_str(&toml, Profile::Test).unwrap()),
    )
    .await;
    let db = app.container().get::<phurax::db::Db>().await.unwrap();
    let who = || async {
        sqlx::query_scalar::<_, String>("SELECT current_user::text")
            .fetch_one(db.pool())
            .await
    };
    assert_eq!(who().await.unwrap(), role);

    let kill = || async {
        sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1")
            .bind(&role)
            .execute(admin.pool())
            .await
            .unwrap();
    };
    // The password is rotated in the database; open connections are dropped.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {role} PASSWORD 'second-pw'"
    )))
    .execute(admin.pool())
    .await
    .unwrap();
    kill().await;
    // New connections with the old password fail …
    let mut failed = false;
    for _ in 0..3 {
        if who().await.is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the old password still works");
    // … until the new one arrives as a secret: no restart.
    std::fs::write(dir.join("db__password"), "second-pw").unwrap();
    let mut ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if who().await.is_ok() {
            ok = true;
            break;
        }
    }
    assert!(ok, "the rotated password was not used");
    kill().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE {role}")))
        .execute(admin.pool())
        .await
        .ok();
    std::fs::remove_dir_all(dir).unwrap();
}

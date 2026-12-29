//! API keys: keys from the configuration and keys issued at runtime
//! (Postgres Dev Service), with permissions, expiry, revocation and
//! rotation.

use phurax::api_keys::{ApiKeyExtension, ApiKeys, NewApiKey, generate};
use phurax::prelude::*;
use phurax::testing::TestApp;
use phurax::{Config, Profile};

#[service]
struct Invoices;

#[controller("/invoices")]
impl Invoices {
    #[post("/")]
    #[permissions_allowed("invoices:write")]
    async fn create(&self, principal: Principal) -> Result<String> {
        Ok(format!(
            "{} {}",
            principal.subject,
            principal.tenant.unwrap_or_default()
        ))
    }
}

async fn call(app: &TestApp, key: Option<&str>) -> (u16, String) {
    let mut req = reqwest::Client::new().post(app.url("/invoices"));
    if let Some(k) = key {
        req = req.header("x-api-key", k);
    }
    let res = req.send().await.unwrap();
    (res.status().as_u16(), res.text().await.unwrap())
}

#[phurax::test]
async fn configured_keys() {
    let (id, key, hash) = generate();
    let (old_id, old_key, old_hash) = generate();
    let (ro_id, ro_key, ro_hash) = generate();
    let toml = format!(
        r#"
[auth.api_keys]
enabled = true

[auth.api_keys.keys.billing]
id = "{id}"
hash = "{hash}"
permissions = ["invoices:write"]
tenant = "acme"

[auth.api_keys.keys.expired]
id = "{old_id}"
hash = "{old_hash}"
permissions = ["invoices:write"]
expires_at = 1000

[auth.api_keys.keys.reader]
id = "{ro_id}"
hash = "{ro_hash}"
permissions = ["invoices:read"]
"#
    );
    let app = TestApp::start_with(
        Phurax::builder_bare()
            .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
            .extension(ApiKeyExtension),
    )
    .await;
    assert_eq!(
        call(&app, Some(&key)).await,
        (200, "api-key:billing acme".into())
    );
    // Permissions of the key decide.
    assert_eq!(call(&app, Some(&ro_key)).await.0, 403);
    // Unknown, wrong, expired and malformed keys look the same.
    let wrong = format!("{}0", &key[..key.len() - 1]);
    let wrong = if wrong == key {
        format!("{}1", &key[..key.len() - 1])
    } else {
        wrong
    };
    for bad in [wrong.as_str(), old_key.as_str(), "phx_nope", "Bearer x"] {
        let (status, body) = call(&app, Some(bad)).await;
        assert_eq!(status, 401, "{bad}");
        assert!(!body.contains(bad), "the key is echoed: {body}");
    }
    assert_eq!(call(&app, None).await.0, 401);
    // An API key together with a bearer token is ambiguous.
    let both = reqwest::Client::new()
        .post(app.url("/invoices"))
        .header("x-api-key", &key)
        .bearer_auth("token")
        .send()
        .await
        .unwrap();
    assert_eq!(both.status(), 400);

    let keys = app.container().get::<ApiKeys>().await.unwrap();
    let listed = serde_json::to_string(&keys.list().await.unwrap()).unwrap();
    assert!(
        listed.contains("billing") && !listed.contains(&hash[7..]),
        "{listed}"
    );
    // Runtime keys need a database.
    assert!(
        keys.issue(NewApiKey {
            name: "x".into(),
            ..Default::default()
        })
        .await
        .is_err()
    );
}

#[phurax::test]
async fn invalid_configuration_stops_the_startup() {
    let err = TestApp::try_start_with(
        Phurax::builder_bare()
            .config(
                Config::from_toml_str(
                    "[auth.api_keys]\nenabled = true\n[auth.api_keys.keys.x]\nid = \"short\"\nhash = \"plain-secret\"\n",
                    Profile::Test,
                )
                .unwrap(),
            )
            .extension(ApiKeyExtension),
    )
    .await
    .err()
    .unwrap();
    assert!(err.to_string().contains("cargo-phurax api-key"), "{err}");
}

#[cfg(feature = "postgres")]
#[phurax::test]
async fn issued_keys_rotate_and_revoke() {
    let docker = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !docker {
        eprintln!("skipped: Docker is not available");
        return;
    }
    let app = TestApp::start_with(Phurax::builder().set("auth.api_keys.enabled", true)).await;
    let keys = app.container().get::<ApiKeys>().await.unwrap();
    let new = |name: &str| NewApiKey {
        name: name.into(),
        permissions: vec!["invoices:write".into()],
        ..Default::default()
    };
    let first = keys.issue(new("shipping")).await.unwrap();
    assert!(!format!("{first:?}").contains(&first.key));
    assert_eq!(
        call(&app, Some(&first.key)).await,
        (200, format!("api-key:shipping#{} ", first.id))
    );

    // Rotation: both keys work until the old one is revoked. Two keys with
    // the same name are two principals unless the app gives them a subject.
    let second = keys.issue(new("shipping")).await.unwrap();
    assert_eq!(
        call(&app, Some(&second.key)).await,
        (200, format!("api-key:shipping#{} ", second.id))
    );
    assert_eq!(call(&app, Some(&first.key)).await.0, 200);
    assert!(keys.revoke(&first.id).await.unwrap());
    assert!(!keys.revoke(&first.id).await.unwrap());
    assert_eq!(call(&app, Some(&first.key)).await.0, 401);
    assert_eq!(call(&app, Some(&second.key)).await.0, 200);

    // Expired keys are refused.
    let short = keys
        .issue(NewApiKey {
            expires_in: Some(std::time::Duration::from_secs(1)),
            ..new("temp")
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(call(&app, Some(&short.key)).await.0, 401);

    // The table holds hashes only.
    let listed = serde_json::to_string(&keys.list().await.unwrap()).unwrap();
    let secret = second.key.rsplit('_').next().unwrap();
    assert!(!listed.contains(secret));
    let db = app.container().get::<phurax::db::Db>().await.unwrap();
    let stored: String =
        phurax::db::sqlx::query_scalar("SELECT secret_hash FROM phurax_api_keys WHERE id = $1")
            .bind(&second.id)
            .fetch_one(db.pool())
            .await
            .unwrap();
    assert!(stored.starts_with("sha256:") && !stored.contains(secret));
}

/// A configured key's name becomes its subject `api-key:<name>`: a name that
/// could look like an issued key's subject (`api-key:<name>#<id>`) or another
/// authenticator's principal stops the start.
#[tokio::test]
async fn configured_key_names_cannot_share_an_identity() {
    let (id, _, hash) = generate();
    for name in ["\"shipping#0123456789abcdef\"", "\"oidc:x\"", "\"a b\""] {
        let toml = format!(
            "[auth.api_keys]\nenabled = true\n[auth.api_keys.keys.{name}]\nid = \"{id}\"\nhash = \"{hash}\"\n"
        );
        let started = Phurax::builder_bare()
            .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
            .set("server.port", 0i64)
            .extension(ApiKeyExtension)
            .build()
            .await;
        let err = started.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.contains("use only letters"), "{name}: {err}");
    }
}

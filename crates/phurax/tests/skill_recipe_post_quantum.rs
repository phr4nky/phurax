//! The post-quantum recipe of the Phurax skill, run as it is shipped and with
//! the configuration it shows. In a test binary of its own: the TLS policy is
//! one per process.

#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/post_quantum.rs"]
mod post_quantum;

use phurax::crypto::inventory;
use phurax::encryption::generate_key;
use phurax::testing::{TEST_USER_HEADER, TestApp, TestIdentity};
use phurax::{Config, Phurax, Profile};
use serde_json::{Value, json};

/// The phurax.toml in the doc comment of the recipe.
fn recipe_toml() -> String {
    include_str!("../../cargo-phurax/skill/recipes/post_quantum.rs")
        .split("//! ```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("//! ```\n").next())
        .expect("a toml block")
        .lines()
        .map(|l| l.trim_start_matches("//!").trim_start())
        .collect::<Vec<_>>()
        .join("\n")
}

#[phurax::test]
async fn the_recipe_seals_values_and_passes_the_quantum_gate() {
    let permissions = r#"
[auth.permissions]
doctor = ["records:read", "records:write"]
intake = ["records:write"]
"#;
    let toml = format!("{}\n{permissions}", recipe_toml());
    let app = TestApp::start_with(
        Phurax::builder()
            .config(Config::from_toml_str(&toml, Profile::Test).unwrap())
            .set("encryption.keys.k1.key", generate_key().unwrap())
            .without("oidc")
            .extension(TestIdentity),
    )
    .await;
    let http = reqwest::Client::new();
    let created = http
        .post(app.url("/api/records"))
        .header(TEST_USER_HEADER, "ina; intake")
        .json(&json!({ "diagnosis": "J45.0" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201);
    let id = created.json::<Value>().await.unwrap()["id"].clone();
    let read = |user: &'static str| {
        http.get(app.url(&format!("/api/records/{id}")))
            .header(TEST_USER_HEADER, user)
            .send()
    };
    let record = read("dora; doctor").await.unwrap();
    assert_eq!(record.status(), 200);
    assert_eq!(record.json::<Value>().await.unwrap()["diagnosis"], "J45.0");
    // Who may write may not read.
    assert_eq!(read("ina; intake").await.unwrap().status(), 403);

    // What `cargo-phurax verify --quantum` fails on: nothing in what the
    // recipe configures. With the default policy the TLS lines would.
    let blocking = |config: &Config| -> Vec<String> {
        inventory(Some(config))
            .iter()
            .filter(|a| {
                a.blocks_migration()
                    && ["network", "encryption"]
                        .iter()
                        .any(|s| a.source.contains(s))
            })
            .map(|a| format!("{} [{}]", a.name, a.source))
            .collect()
    };
    let config = app.container().config();
    assert_eq!(blocking(config), Vec::<String>::new());
    assert!(!blocking(&Config::from_toml_str("", Profile::Test).unwrap()).is_empty());
}

//! Field encryption in an application: injected, configured from keys in the
//! environment, listed in the crypto inventory. (Prod without keys: unit
//! tests in `src/encryption.rs`.)

use phurax::encryption::{generate_key, generate_key_pair};
use phurax::prelude::*;
use phurax::testing::TestApp;

#[service]
struct Patients {
    #[inject]
    encryption: Encryption,
}

impl Patients {
    fn store(&self, id: i64, diagnosis: &str) -> Result<String> {
        self.encryption
            .seal(&format!("patients.diagnosis:{id}"), diagnosis)
    }

    fn load(&self, id: i64, sealed: &str) -> Result<String> {
        self.encryption
            .open(&format!("patients.diagnosis:{id}"), sealed)
    }
}

#[phurax::test]
async fn sealed_with_configured_keys() {
    let (public, private) = generate_key_pair().unwrap();
    let app = TestApp::start_with(
        Phurax::builder()
            .set("encryption.primary", "pq1")
            .set("encryption.index_key", generate_key().unwrap())
            .set("encryption.keys.old.key", generate_key().unwrap())
            .set("encryption.keys.pq1.public_key", public)
            .set("encryption.keys.pq1.private_key", private),
    )
    .await;
    let patients = app.container().get::<Patients>().await.unwrap();
    let sealed = patients.store(1, "J45.0").unwrap();
    assert!(sealed.starts_with("pxe1.pq1."));
    assert_eq!(patients.load(1, &sealed).unwrap(), "J45.0");
    // Moved to another patient's row: refused.
    assert!(patients.load(2, &sealed).is_err());

    let inventory = phurax::crypto::inventory(Some(app.container().config()));
    let names: Vec<&str> = inventory.iter().map(|a| a.name.as_str()).collect();
    assert!(names.contains(&"ML-KEM-768 + X25519"), "{names:?}");
    assert!(names.contains(&"HMAC-SHA256"), "{names:?}");
}

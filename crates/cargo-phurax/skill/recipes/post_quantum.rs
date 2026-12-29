//! Recipe: a REST API that withstands a quantum computer, in transit, at
//! rest and at login.
//!
//! Setup: `cargo-phurax add oidc encryption`. The code below needs no
//! cryptography of its own; the rest is configuration in phurax.toml:
//!
//! ```toml
//! # Key exchange of every TLS connection Phurax makes or accepts:
//! # X25519MLKEM768 (hybrid ML-KEM, FIPS 203) only. Peers without it are
//! # refused; the default "prefer" still falls back to X25519 for them.
//! [network]
//! post_quantum = "require"
//!
//! # Values at rest: AES-256-GCM. The key is never in this file, see below.
//! [encryption]
//! primary = "k1"
//! ```
//!
//! - The key: `cargo-phurax encryption-key k1` prints it once; it goes into
//!   the secret store as `PHURAX_ENCRYPTION__KEYS__K1__KEY`. A service that
//!   may seal values but not open them gets a hybrid ML-KEM-768 key instead
//!   (`--hybrid`, see "Field encryption" in the reference).
//! - Login: access tokens signed with ML-DSA (RFC 9964) are accepted as they
//!   are. `[auth.oidc] post_quantum = "require"` refuses all others: set it
//!   only once the identity provider signs with ML-DSA, or nobody gets in.
//!   DPoP proofs have the same switch under `[auth.dpop]`, for the clients.
//! - Inbound TLS usually ends at the ingress: it must offer X25519MLKEM768.
//!   To end it here: `cargo-phurax add tls`; for internal services
//!   `cargo-phurax pki` issues ML-DSA-65 certificates.
//! - Proof: `cargo-phurax verify --quantum` fails while something is left
//!   that this application could replace. `WAIT` and `EXT` lines are up to
//!   others (standards, the identity provider): report them to the user, do
//!   not call the service "quantum-proof".

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use phurax::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Validate)]
pub struct NewRecord {
    #[validate(length(min = 1, max = 2000), not_blank)]
    pub diagnosis: String,
}

#[derive(Serialize)]
pub struct RecordId {
    pub id: u64,
}

#[derive(Serialize)]
pub struct Record {
    pub id: u64,
    pub diagnosis: String,
}

#[service]
pub struct Records {
    #[inject]
    encryption: Encryption,
    /// Only sealed values; in a real service a `String` column of an entity
    /// (recipe `postgres.rs`).
    sealed: Mutex<HashMap<u64, String>>,
    last_id: AtomicU64,
}

/// Names table, column and row: a sealed value copied to another record does
/// not open there.
fn context(id: u64) -> String {
    format!("records.diagnosis:{id}")
}

#[controller("/api/records")]
impl Records {
    /// Seals the value before it is stored.
    #[post("/")]
    #[permissions_allowed("records:write")]
    #[audited]
    async fn create(&self, Json(new): Json<NewRecord>) -> Result<Created<RecordId>> {
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        let sealed = self.encryption.seal(&context(id), &new.diagnosis)?;
        self.sealed.lock().unwrap().insert(id, sealed);
        // The answer does not repeat the value.
        Ok(Created(RecordId { id }))
    }

    /// Opens it only for callers who may read it.
    #[get("/{id}")]
    #[permissions_allowed("records:read")]
    #[audited]
    async fn find(&self, id: u64) -> Result<Record> {
        let sealed = self
            .sealed
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::not_found("no such record"))?;
        let diagnosis = self.encryption.open(&context(id), &sealed)?;
        Ok(Record { id, diagnosis })
    }
}

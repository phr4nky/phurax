//! Data classification: declare on the struct which fields hold personal,
//! sensitive or secret data; Phurax keeps them out of `Debug` output (and so
//! out of logs) and lists where they live and flow (`cargo phurax data-map`).
//!
//! ```ignore
//! #[derive(Entity, Classified, Serialize, Deserialize)]
//! #[data(purpose = "customer accounts", retention = "3y")]
//! pub struct Customer {
//!     #[data(personal, subject)]
//!     pub id: String,
//!     #[data(personal)]
//!     pub email: String,
//!     #[data(sensitive, encrypted, purpose = "allergy warnings")]
//!     pub allergies: String,        // sealed with `Encryption` or `Erasure`
//!     #[data(secret)]
//!     pub password_hash: String,
//!     pub created_at: i64,
//! }
//!
//! format!("{customer:?}")
//! // Customer { id: [personal], email: [personal], allergies: [sensitive],
//! //            password_hash: [secret], created_at: 1767225600 }
//! ```
//!
//! `#[derive(Classified)]` writes `Debug`: do not derive it as well.

use std::collections::BTreeSet;

pub use phurax_core::data::{
    Classified, ClassifiedType, DataClass, DataField, EntityTable, Redacted, table_of, type_names,
    types, valid_retention,
};
use serde_json::{Value, json};

/// The classified types (with their table, if an entity) and the endpoints
/// that receive or return them: the `data` section of the application's
/// self-report, read by `cargo phurax data-map`. Metadata only: no value of
/// any field.
pub fn report() -> Value {
    let types = types();
    let names: BTreeSet<&str> = types.iter().map(|t| t.name).collect();
    let classified = |written: &str| -> Vec<String> {
        type_names(written)
            .into_iter()
            .filter(|n| names.contains(n))
            .map(String::from)
            .collect()
    };
    let endpoints: Vec<Value> = phurax_web::routes()
        .into_iter()
        .filter_map(|r| {
            let mut receives: Vec<String> =
                r.request_types.iter().flat_map(|t| classified(t)).collect();
            receives.dedup();
            let mut returns: Vec<String> = r.response_type.map(classified).unwrap_or_default();
            returns.dedup();
            if receives.is_empty() && returns.is_empty() {
                return None;
            }
            Some(json!({
                "method": r.method,
                "path": r.path,
                "handler": r.handler,
                "access": r.access.describe(),
                "receives": receives,
                "returns": returns,
            }))
        })
        .collect();
    json!({
        "types": types
            .iter()
            .map(|t| json!({
                "name": t.name,
                "module": t.module,
                "table": table_of(t.module, t.name),
                "fields": t.fields,
            }))
            .collect::<Vec<_>>(),
        "endpoints": endpoints,
    })
}

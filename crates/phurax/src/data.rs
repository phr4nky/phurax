//! Data classification: declare on the struct which fields hold personal,
//! sensitive or secret data; Phurax keeps them out of `Debug` output (and so
//! out of logs) and lists where they live and flow (`cargo-phurax data-map`).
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
    Classified, ClassifiedNesting, ClassifiedType, DataClass, DataField, EntityTable, Redacted,
    field_types_of, table_of, type_names, types, valid_retention,
};
use serde_json::{Value, json};

/// The type names a JSON schema mentions: `title`s, `$defs` keys and `$ref`
/// targets (schemars names a definition after its type).
fn schema_names(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            if let Some(Value::String(t)) = o.get("title") {
                out.push(t.clone());
            }
            if let Some(Value::String(r)) = o.get("$ref")
                && let Some((_, name)) = r.rsplit_once('/')
            {
                out.push(name.to_string());
            }
            for key in ["$defs", "definitions"] {
                if let Some(Value::Object(defs)) = o.get(key) {
                    out.extend(defs.keys().cloned());
                }
            }
            o.values().for_each(|v| schema_names(v, out));
        }
        Value::Array(a) => a.iter().for_each(|v| schema_names(v, out)),
        _ => {}
    }
}

/// The classified types a request or response carries: those its written
/// types name, those its JSON schema reaches (when it has one: the
/// `openapi` feature and `schemars::JsonSchema`), and, transitively, those
/// in the unclassified fields of a classified type. Direct ones first.
fn carried(
    written: &[&str],
    schemas: &[Option<crate::web::SchemaFn>],
    classified: &BTreeSet<&str>,
) -> Vec<String> {
    let mut queue: Vec<String> = written
        .iter()
        .flat_map(|w| type_names(w))
        .map(String::from)
        .collect();
    let mut from_schema = Vec::new();
    for schema in schemas.iter().flatten().filter_map(|f| f()) {
        schema_names(&schema, &mut from_schema);
    }
    queue.extend(from_schema);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut i = 0;
    while i < queue.len() {
        let name = queue[i].clone();
        i += 1;
        if !seen.insert(name.clone()) {
            continue;
        }
        if classified.contains(name.as_str()) {
            out.push(name.clone());
            for t in field_types_of(&name) {
                queue.extend(type_names(t).into_iter().map(String::from));
            }
        }
    }
    out
}

/// The classified types (with their table, if an entity) and the endpoints
/// that receive or return them: the `data` section of the application's
/// self-report, read by `cargo-phurax data-map`. An endpoint lists a
/// classified type also when it is nested in the request or response (in a
/// field of a classified type, or anywhere the JSON schema reaches).
/// Metadata only: no value of any field.
pub fn report() -> Value {
    let types = types();
    let names: BTreeSet<&str> = types.iter().map(|t| t.name).collect();
    let endpoints: Vec<Value> = phurax_web::routes()
        .into_iter()
        .filter_map(|r| {
            let receives = carried(&r.request_types, &[r.body, r.query], &names);
            let returns = carried(
                &r.response_type.into_iter().collect::<Vec<_>>(),
                &[r.response],
                &names,
            );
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

# Data classification and the data map

Declare once, on the struct, which fields hold personal, sensitive or secret data. Phurax keeps
their values out of `Debug` output (and so out of logs) and lists where such data lives and flows:
a record of processing generated from the code, for privacy reviews and impact assessments.

```rust
#[derive(Entity, Classified, Serialize, Deserialize)]
#[entity(table = "customers")]
#[data(purpose = "customer accounts", retention = "3y")]   // defaults for the fields
pub struct Customer {
    #[data(subject)]                       // identifies the person (personal)
    pub id: String,
    #[data(personal)]
    pub email: String,
    #[data(sensitive, encrypted, purpose = "allergy warnings", retention = "6m")]
    pub allergies: String,                 // sealed with `Encryption` before it is stored
    #[data(secret)]
    pub password_hash: String,
    pub created_at: i64,
}

// format!("{customer:?}"), tracing::info!(?customer):
// Customer { id: [personal], email: [personal], allergies: [sensitive], password_hash: [secret], created_at: 1767225600 }
```

- **Classes**: `personal` (identifies a person: name, e-mail, address, customer number),
  `sensitive` (personal data that needs special protection: health, biometrics, genetic data,
  beliefs, sexual orientation, criminal records, financial accounts) and `secret` (passwords and
  their hashes, tokens, keys). Options: `subject`, `encrypted` (the value is stored sealed with
  [field encryption](field-encryption.md)), `purpose = "…"`, `retention = "30d"` (`d`, `w`, `m`,
  `y`). An unknown class or a malformed period is a compile error.
- **`Debug` is generated**: classified fields print as `[personal]`, `[sensitive]`, `[secret]`,
  the others as usual. Do not derive `Debug` as well. `Debug` is not a serialization filter: a
  response type with a secret field still sends it, which the data map reports.
- Works on entities and on request and response types (DTOs). With `openapi`, the properties of
  classified types carry `x-data-classification` in `/q/openapi`. `T::DATA_FIELDS` holds the
  metadata.
- `cargo-phurax data-map [--profile prod] [--format md|json] [--check]` writes `data-map.md` (or
  `.json`): every classified type with its fields, classes, purposes, retention and table; the
  endpoints that receive or return them (matched by type name, including classified types nested
  in them: in fields of a classified type, and anywhere the JSON schema reaches, for types with
  `schemars::JsonSchema` and feature `openapi`) with their access rule; and the
  recipients: LLM uses from `[llm.purposes]` and third parties from `cargo-phurax third-parties`.
  Names and classes only, never values. `--check` fails on an endpoint that returns a `secret`
  field and warns on stored personal data without `retention`, `sensitive` fields of an entity not
  marked `encrypted`, and LLM uses with `personal_data = "allow"`.

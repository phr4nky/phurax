//! Data classification: which fields hold personal, sensitive or secret
//! data, declared on the struct with `#[derive(Classified)]` and
//! `#[data(…)]`. The derive writes a `Debug` that never prints those values
//! and registers the metadata here, for the OpenAPI document
//! (`x-data-classification`) and the data map (`cargo-phurax data-map`).
//!
//! Only metadata is kept: type and field names, classes, purposes and
//! retention periods. Never values.

use serde::Serialize;

/// How a field is classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DataClass {
    /// Data about an identifiable person: name, email, address, customer id.
    Personal,
    /// Personal data that needs special protection: health, biometrics,
    /// genetic data, religion, sexual orientation, criminal records,
    /// financial account numbers.
    Sensitive,
    /// Credentials: passwords and their hashes, tokens, API keys, private
    /// keys. Never returned by an endpoint.
    Secret,
}

impl DataClass {
    /// `personal`, `sensitive` or `secret`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Sensitive => "sensitive",
            Self::Secret => "secret",
        }
    }

    /// What `Debug` prints instead of the value: `[personal]`, ….
    pub fn redacted(self) -> &'static str {
        match self {
            Self::Personal => "[personal]",
            Self::Sensitive => "[sensitive]",
            Self::Secret => "[secret]",
        }
    }
}

impl std::fmt::Display for DataClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the generated `Debug` prints for a classified field: its class in
/// brackets, never the value.
pub struct Redacted(pub DataClass);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.redacted())
    }
}

/// A classified field: `#[data(personal, purpose = "billing", retention = "7y")]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DataField {
    /// The Rust field name.
    pub field: &'static str,
    /// The name in JSON (after `#[serde(rename…)]`).
    pub json: &'static str,
    /// Its class.
    pub class: DataClass,
    /// Why the application processes it (the field's, else the struct's).
    pub purpose: Option<&'static str>,
    /// How long it is kept, e.g. `30d`, `6m`, `7y` (the field's, else the
    /// struct's).
    pub retention: Option<&'static str>,
    /// It identifies the data subject (the person the record is about).
    pub subject: bool,
    /// It is stored sealed with field encryption (`Encryption` or `Erasure`).
    pub encrypted: bool,
}

/// Implemented by `#[derive(Classified)]`: the classified fields of a type.
pub trait Classified {
    /// The classified fields, in declaration order.
    const DATA_FIELDS: &'static [DataField];
}

/// A type with classified fields, submitted by `#[derive(Classified)]`.
#[derive(Debug)]
pub struct ClassifiedType {
    /// The type name, e.g. `Customer`.
    pub name: &'static str,
    /// The module it is declared in, e.g. `shop::customers`.
    pub module: &'static str,
    /// Its classified fields.
    pub fields: &'static [DataField],
}

inventory::collect!(ClassifiedType);

/// The types of the unclassified fields of a classified type, as written
/// (e.g. `Option<Account>`), submitted by `#[derive(Classified)]`: the data
/// map follows them to classified types nested inside.
#[derive(Debug)]
pub struct ClassifiedNesting {
    /// The type name.
    pub name: &'static str,
    /// The module it is declared in.
    pub module: &'static str,
    /// The types of its unclassified fields, as written.
    pub field_types: &'static [&'static str],
}

inventory::collect!(ClassifiedNesting);

/// The types of the unclassified fields of the classified types named
/// `name` (any module), as written.
pub fn field_types_of(name: &str) -> Vec<&'static str> {
    inventory::iter::<ClassifiedNesting>
        .into_iter()
        .filter(|n| n.name == name)
        .flat_map(|n| n.field_types.iter().copied())
        .collect()
}

/// The table of an entity, submitted by `#[derive(Entity)]`: the data map
/// names where classified types are stored.
#[derive(Debug)]
pub struct EntityTable {
    /// The type name.
    pub name: &'static str,
    /// The module it is declared in.
    pub module: &'static str,
    /// The table (or collection).
    pub table: &'static str,
}

inventory::collect!(EntityTable);

/// Every classified type of the application, sorted by module and name.
pub fn types() -> Vec<&'static ClassifiedType> {
    let mut all: Vec<_> = inventory::iter::<ClassifiedType>.into_iter().collect();
    all.sort_by_key(|t| (t.module, t.name));
    all
}

/// The table of an entity type, if it is one.
pub fn table_of(module: &str, name: &str) -> Option<&'static str> {
    inventory::iter::<EntityTable>
        .into_iter()
        .find(|e| e.module == module && e.name == name)
        .map(|e| e.table)
}

/// The type names a type as written mentions: `Vec<shop::UserView>` →
/// `Vec`, `shop`, `UserView`. Endpoints are matched to classified types by
/// these names.
pub fn type_names(written: &str) -> Vec<&str> {
    written
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect()
}

/// Whether a retention period is valid: a positive number with `d` (days),
/// `w` (weeks), `m` (months) or `y` (years), e.g. `30d`, `7y`.
pub fn valid_retention(s: &str) -> bool {
    let Some(unit) = s.chars().last() else {
        return false;
    };
    let digits = &s[..s.len() - unit.len_utf8()];
    matches!(unit, 'd' | 'w' | 'm' | 'y')
        && !digits.is_empty()
        && digits.len() <= 5
        && digits.chars().all(|c| c.is_ascii_digit())
        && digits.parse::<u32>().is_ok_and(|n| n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_periods() {
        for ok in ["30d", "6m", "7y", "2w", "1d"] {
            assert!(valid_retention(ok), "{ok}");
        }
        for bad in [
            "", "d", "0d", "7", "7 y", "1h", "-1y", "1.5y", "forever", "999999d",
        ] {
            assert!(!valid_retention(bad), "{bad}");
        }
    }

    #[test]
    fn names_in_written_types() {
        assert_eq!(
            type_names("Vec<shop::UserView>"),
            ["Vec", "shop", "UserView"]
        );
        assert_eq!(type_names("Option<(A,B)>"), ["Option", "A", "B"]);
    }
}

//! Validation of request data: `#[derive(Validate)]` and its runtime.
//!
//! ```ignore
//! #[derive(Deserialize, JsonSchema, Validate)]
//! #[serde(rename_all = "camelCase")]
//! struct NewUser {
//!     #[validate(length(min = 1, max = 100), not_blank)]
//!     display_name: String,
//!     #[validate(email)]
//!     email: String,
//!     #[validate(range(min = 13, max = 150))]
//!     age: Option<u8>,
//!     #[validate(pattern = "^[a-z0-9-]+$")]
//!     handle: String,
//!     #[validate(nested, length(max = 10))]
//!     addresses: Vec<Address>,
//! }
//! ```
//!
//! `Json<T>` and `Query<T>` parameters of endpoints are validated before the
//! handler runs when `T` implements [`Validate`]; failures become a `422`
//! problem response with one entry per field. Messages describe the rule,
//! never the submitted value. The `length`, `range`, `email`, `url` and
//! `required` rules use the syntax `schemars` understands, so they also
//! appear in the OpenAPI schema.
//!
//! `pattern = "…"` passes when the regex matches *somewhere* in the value
//! (like `Regex::is_match` and JSON Schema's `pattern`), not the whole
//! value: `pattern = "[a-z]+"` accepts `"ABC-x-123"`. Anchor it with `^…$`
//! to check the whole value.
//!
//! `#[validate(nested)]` on a list stops at [`MAX_FIELD_ERRORS`] errors,
//! like a list body: the rest of the list is not looked at.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde::Serialize;

#[doc(hidden)]
pub use regex::Regex;

/// Field errors reported at most for one value: a list body with many
/// invalid items yields this many, not one per item, so a `422` stays small
/// whatever the request holds.
pub const MAX_FIELD_ERRORS: usize = 100;

/// One failed rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldError {
    /// JSON path of the field: `name`, `address.city`, `items[2].sku`.
    pub field: String,
    /// The rule: `length`, `range`, `email`, `url`, `pattern`, `not_blank`,
    /// `required`, `custom`.
    pub code: &'static str,
    /// What the rule expects (never the submitted value).
    pub message: String,
}

/// Types whose values can be validated; derive it with `#[derive(Validate)]`.
pub trait Validate {
    /// Appends the failures of this value to `errors`, with field paths
    /// starting with `prefix` (empty or ending with `.`).
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>);

    /// `Ok` if every rule holds, else [`crate::Error::Validation`].
    fn validate(&self) -> crate::Result<()> {
        let mut errors = Vec::new();
        self.validate_into("", &mut errors);
        errors.truncate(MAX_FIELD_ERRORS);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(crate::Error::Validation(errors))
        }
    }
}

impl<T: Validate + ?Sized> Validate for Box<T> {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        (**self).validate_into(prefix, errors);
    }
}

/// Every item, with its index in the field path (`[0].name` for a body
/// that is a list, `items[0].name` below a field `items`).
fn validate_items<'a, T: Validate + 'a>(
    items: impl IntoIterator<Item = &'a T>,
    prefix: &str,
    errors: &mut Vec<FieldError>,
) {
    let base = prefix.strip_suffix('.').unwrap_or(prefix);
    for (i, item) in items.into_iter().enumerate() {
        // Enough to report: the rest of the list is not looked at.
        if errors.len() >= MAX_FIELD_ERRORS {
            break;
        }
        item.validate_into(&format!("{base}[{i}]."), errors);
    }
}

/// A list body (`Json<Vec<T>>`) validates each of its items.
impl<T: Validate> Validate for [T] {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        validate_items(self, prefix, errors);
    }
}

impl<T: Validate> Validate for Vec<T> {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        validate_items(self, prefix, errors);
    }
}

impl<T: Validate> Validate for VecDeque<T> {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        validate_items(self, prefix, errors);
    }
}

impl<T: Validate, const N: usize> Validate for [T; N] {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        validate_items(self, prefix, errors);
    }
}

/// An optional body (`Json<Option<T>>`) validates its value when present.
impl<T: Validate> Validate for Option<T> {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        if let Some(v) = self {
            v.validate_into(prefix, errors);
        }
    }
}

pub(crate) fn summary(errors: &[FieldError]) -> String {
    errors
        .iter()
        .take(MAX_FIELD_ERRORS)
        .map(|e| format!("{} {}", e.field, e.message))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Something with a length: strings count characters, collections items.
pub trait Length {
    /// The length.
    fn length(&self) -> usize;
    /// `characters` or `items`, for messages.
    fn unit(&self) -> &'static str {
        "items"
    }
}

impl Length for str {
    fn length(&self) -> usize {
        self.chars().count()
    }
    fn unit(&self) -> &'static str {
        "characters"
    }
}

impl Length for String {
    fn length(&self) -> usize {
        self.as_str().length()
    }
    fn unit(&self) -> &'static str {
        "characters"
    }
}

impl<T> Length for [T] {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<T> Length for Vec<T> {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<T> Length for VecDeque<T> {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<K, V, S> Length for HashMap<K, V, S> {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<K, V> Length for BTreeMap<K, V> {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<T, S> Length for HashSet<T, S> {
    fn length(&self) -> usize {
        self.len()
    }
}

impl<T> Length for BTreeSet<T> {
    fn length(&self) -> usize {
        self.len()
    }
}

/// Adds a field error, unless [`MAX_FIELD_ERRORS`] are collected already:
/// one value never holds more, however many of its fields or items fail.
#[doc(hidden)]
pub fn push(
    errors: &mut Vec<FieldError>,
    prefix: &str,
    field: &str,
    code: &'static str,
    message: String,
) {
    if errors.len() >= MAX_FIELD_ERRORS {
        return;
    }
    errors.push(FieldError {
        field: format!("{prefix}{field}"),
        code,
        message,
    });
}

#[doc(hidden)]
pub fn check_length<L: Length + ?Sized>(
    value: &L,
    min: Option<usize>,
    max: Option<usize>,
    equal: Option<usize>,
) -> Option<String> {
    let len = value.length();
    let unit = value.unit();
    if let Some(n) = equal {
        return (len != n).then(|| format!("must have exactly {n} {unit}"));
    }
    match (min, max) {
        (Some(a), Some(b)) if len < a || len > b => {
            Some(format!("must have between {a} and {b} {unit}"))
        }
        (Some(a), None) if len < a => Some(format!("must have at least {a} {unit}")),
        (None, Some(b)) if len > b => Some(format!("must have at most {b} {unit}")),
        _ => None,
    }
}

#[doc(hidden)]
pub fn is_blank<S: AsRef<str> + ?Sized>(s: &S) -> bool {
    s.as_ref().trim().is_empty()
}

/// A pragmatic email check: one `@`, a non-empty local part (≤ 64) of
/// letters, digits and the RFC 5322 `atext` symbols in dot-separated atoms
/// (no quoted local parts, so no `<`, `>`, `"`, `,`, `;`, `:`, `(`, `)`,
/// `[`, `]` or `\` that markup or mail headers give meaning to), a domain
/// with a dot and no empty labels, no whitespace or control characters, at
/// most 254 characters.
pub fn is_email<S: AsRef<str> + ?Sized>(s: &S) -> bool {
    let s = s.as_ref();
    if s.len() > 254 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .chars()
                    .all(|c| c.is_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c))
        })
        && !domain.contains('@')
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
}

/// An absolute `http` or `https` URL with a host and no whitespace.
pub fn is_url<S: AsRef<str> + ?Sized>(s: &S) -> bool {
    let s = s.as_ref();
    let rest = match s.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            rest
        }
        _ => return false,
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    !host.is_empty()
        && !host.starts_with(':')
        && s.len() <= 2048
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `pattern = "…"`: a match anywhere in the value (unanchored); a rule
/// for the whole value is written `^…$`.
#[doc(hidden)]
pub fn matches<S: AsRef<str> + ?Sized>(re: &Regex, s: &S) -> bool {
    re.is_match(s.as_ref())
}

/// Validates a value if its type implements [`Validate`], else does nothing.
/// Used by the generated endpoint code (autoref specialization at the call
/// site, where the type is concrete).
#[doc(hidden)]
pub struct Probe<'a, T>(pub &'a T);

#[doc(hidden)]
pub trait ViaValidate {
    fn __phurax_validate(&self) -> crate::Result<()>;
}

impl<T: Validate> ViaValidate for &Probe<'_, T> {
    fn __phurax_validate(&self) -> crate::Result<()> {
        self.0.validate()
    }
}

#[doc(hidden)]
pub trait ViaNothing {
    fn __phurax_validate(&self) -> crate::Result<()>;
}

impl<T> ViaNothing for Probe<'_, T> {
    fn __phurax_validate(&self) -> crate::Result<()> {
        Ok(())
    }
}

/// Tells whether a type implements [`Validate`], without a value: the
/// endpoint metadata (`RouteInfo::validated`) that the threat model reads.
#[doc(hidden)]
pub struct TypeProbe<T: ?Sized>(pub core::marker::PhantomData<T>);

#[doc(hidden)]
pub trait TypeViaValidate {
    fn __phurax_validated(&self) -> bool;
}

impl<T: Validate + ?Sized> TypeViaValidate for &TypeProbe<T> {
    fn __phurax_validated(&self) -> bool {
        true
    }
}

#[doc(hidden)]
pub trait TypeViaNothing {
    fn __phurax_validated(&self) -> bool;
}

impl<T: ?Sized> TypeViaNothing for TypeProbe<T> {
    fn __phurax_validated(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(check_length("äö", Some(2), None, None), None);
        assert_eq!(
            check_length("a", Some(2), Some(5), None).as_deref(),
            Some("must have between 2 and 5 characters")
        );
        assert_eq!(
            check_length(&vec![1, 2, 3], None, Some(2), None).as_deref(),
            Some("must have at most 2 items")
        );
        assert!(check_length("abc", None, None, Some(3)).is_none());
    }

    #[test]
    fn emails() {
        for ok in ["a@b.co", "first.last+tag@sub.example.org", "ä@bücher.de"] {
            assert!(is_email(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "a@b",
            "@b.co",
            "a@@b.co",
            "a b@c.de",
            "a@-b.co",
            "a@b..co",
            "a@b.co\n",
            // Markup and header-significant characters in the local part.
            "<img>@b.co",
            "a<b@c.de",
            "x>y@c.de",
            "\"q\"@b.co",
            "a,b@c.de",
            "a;b@c.de",
            "a:b@c.de",
            "(a)@b.co",
            "[a]@b.co",
            "a\\b@c.de",
            // Dots only between atoms.
            ".a@b.co",
            "a.@b.co",
            "a..b@c.de",
        ] {
            assert!(!is_email(bad), "{bad}");
        }
    }

    #[test]
    fn urls() {
        assert!(is_url("https://example.com/x?y=1"));
        assert!(is_url("http://localhost:8080"));
        assert!(!is_url("ftp://example.com"));
        assert!(!is_url("javascript:alert(1)"));
        assert!(!is_url("https://"));
        assert!(!is_url("https:// example.com"));
    }

    #[test]
    fn collections_and_options_validate_their_items() {
        struct Item(bool);
        impl Validate for Item {
            fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
                if !self.0 {
                    push(errors, prefix, "name", "length", "too long".into());
                }
            }
        }
        let fields = |v: &dyn Fn(&mut Vec<FieldError>)| {
            let mut e = Vec::new();
            v(&mut e);
            e.into_iter().map(|e| e.field).collect::<Vec<_>>()
        };
        let list = vec![Item(true), Item(false)];
        assert_eq!(fields(&|e| list.validate_into("", e)), ["[1].name"]);
        assert_eq!(
            fields(&|e| list.validate_into("items.", e)),
            ["items[1].name"]
        );
        assert!(list.validate().is_err());
        let some = Some(Item(false));
        assert_eq!(fields(&|e| some.validate_into("", e)), ["name"]);
        assert!(None::<Item>.validate().is_ok());
        let deque: VecDeque<Item> = [Item(false)].into();
        assert!(deque.validate().is_err());
        assert!([Item(true), Item(false)].validate().is_err());
        // The generated endpoint code sees them as validating types.
        assert!((&&Probe(&list)).__phurax_validate().is_err());
        assert!((&&TypeProbe::<Vec<Item>>(core::marker::PhantomData)).__phurax_validated());
        assert!((&&TypeProbe::<Option<Item>>(core::marker::PhantomData)).__phurax_validated());
    }

    #[test]
    fn a_long_invalid_list_reports_a_bounded_number_of_errors() {
        struct Item;
        impl Validate for Item {
            fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
                push(errors, prefix, "name", "required", "is required".into());
                push(errors, prefix, "sku", "required", "is required".into());
            }
        }
        let list: Vec<Item> = std::iter::repeat_with(|| Item).take(300_000).collect();
        let mut raw = Vec::new();
        list.validate_into("", &mut raw);
        // The walk stops once enough are found (at most one item more).
        assert!(raw.len() <= MAX_FIELD_ERRORS + 2, "{}", raw.len());
        let Err(crate::Error::Validation(errors)) = list.validate() else {
            panic!("invalid");
        };
        assert_eq!(errors.len(), MAX_FIELD_ERRORS);
        assert_eq!(errors[0].field, "[0].name");
        // Also an error built by hand is capped in the response.
        let many = vec![errors[0].clone(); 10 * MAX_FIELD_ERRORS];
        let p = crate::Error::Validation(many).into_problem();
        assert_eq!(p.errors.len(), MAX_FIELD_ERRORS);
    }

    #[test]
    fn probe_picks_validate_when_implemented() {
        struct Always;
        impl Validate for Always {
            fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
                push(errors, prefix, "x", "custom", "fails".into());
            }
        }
        struct Plain;
        let err = (&&Probe(&Always)).__phurax_validate().unwrap_err();
        assert_eq!(
            err.status(),
            phurax_http::http::StatusCode::UNPROCESSABLE_ENTITY
        );
        assert!({
            #[allow(clippy::needless_borrow)]
            let ok = (&&Probe(&Plain)).__phurax_validate().is_ok();
            ok
        });
        assert!(err.to_string().contains("x fails"));
        #[allow(clippy::needless_borrow)]
        let plain = (&&TypeProbe::<Plain>(core::marker::PhantomData)).__phurax_validated();
        assert!((&&TypeProbe::<Always>(core::marker::PhantomData)).__phurax_validated());
        assert!(!plain);
    }
}

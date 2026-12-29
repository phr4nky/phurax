//! `cargo-phurax api-diff`: what a change does to the API contract and to its
//! security surface, compared with a snapshot saved earlier.
//!
//! The snapshot holds every endpoint with its access rule, rate limit and
//! `#[audited]` flag, the MCP tools, resources and prompts and the GraphQL
//! fields with their rules, and the OpenAPI document when the application has
//! the `openapi` feature. Changes fall into four categories: wider access
//! (`security`), changes that break clients (`breaking`), narrower access
//! (`tightened`) and the rest (`compatible`). The first two fail `--check`
//! unless `[api_diff.accept]` names them with a reason, by their key: the id
//! plus a digest of the old and new values (`security:widened:GET /x#…`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

/// Marks a file as a snapshot and names its format version.
const MARKER: &str = "phurax_api_snapshot";

/// Bytes of SHA-256 in an accept key (128 bits). Keys written by older
/// versions carried 4 bytes (8 hex digits); they are not honoured, since
/// 2^32 hashes suffice to make another change match one.
const KEY_DIGEST_BYTES: usize = 16;

/// Nesting depth after which schemas are no longer followed.
const MAX_DEPTH: usize = 64;

/// What a change means for a reviewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    /// Wider access: more callers can reach something (fails `--check`).
    Security,
    /// Existing clients may stop working (fails `--check`).
    Breaking,
    /// Narrower access: callers without the new rights get 401/403.
    Tightened,
    /// Nothing an existing client notices (some with a note).
    Compatible,
}

impl Category {
    /// The name in change ids and JSON.
    pub fn name(self) -> &'static str {
        match self {
            Category::Security => "security",
            Category::Breaking => "breaking",
            Category::Tightened => "tightened",
            Category::Compatible => "compatible",
        }
    }

    /// `true` if `--check` fails on it unless it is accepted.
    pub fn fails(self) -> bool {
        matches!(self, Category::Security | Category::Breaking)
    }

    fn heading(self) -> &'static str {
        match self {
            Category::Security => "SECURITY: wider access (fails --check)",
            Category::Breaking => "BREAKING: existing clients may stop working (fails --check)",
            Category::Tightened => {
                "TIGHTENED: narrower access (clients without the rights get 401/403)"
            }
            Category::Compatible => "COMPATIBLE",
        }
    }
}

/// One change between the snapshot and the application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// Stable id, e.g. `security:public:POST /api/orders`: the key in
    /// `[api_diff.accept]`.
    pub id: String,
    /// What it means.
    pub category: Category,
    /// The endpoint, tool, … it concerns.
    pub subject: String,
    /// What changed, in plain words.
    pub message: String,
}

impl Change {
    /// The key in `[api_diff.accept]`: the id plus a digest of what changed
    /// (old and new values, as in the message), e.g.
    /// `security:widened:GET /x#1a2b…` with 128 bits of SHA-256 (32 hex
    /// digits). An acceptance covers exactly the reviewed change: a further
    /// widening of the same endpoint has another key and fails `--check`
    /// again, and the digest is long enough that a later change cannot be
    /// ground onto an accepted key by varying a role or path name.
    pub fn key(&self) -> String {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(self.message.as_bytes());
        let hex: String = digest[..KEY_DIGEST_BYTES]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{}#{hex}", self.id)
    }
}

fn change(
    category: Category,
    kind: &str,
    subject: &str,
    loc: Option<&str>,
    message: impl Into<String>,
) -> Change {
    let id = match loc {
        Some(loc) => format!("{}:{kind}:{subject}:{loc}", category.name()),
        None => format!("{}:{kind}:{subject}", category.name()),
    };
    Change {
        id,
        category,
        subject: subject.to_string(),
        message: message.into(),
    }
}

/// The snapshot of the API from the application's self-report
/// (`PHURAX_PRINT_ROUTES`). Lists are sorted so a saved snapshot only changes
/// where the API does.
pub fn snapshot(report: &Value, profile: &str) -> Value {
    let pick = |key: &str, fields: &[&str], sort: &[&str]| -> Value {
        let mut list: Vec<Value> = report[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|item| {
                let mut o = Map::new();
                for f in fields {
                    if let Some(v) = item.get(*f) {
                        o.insert((*f).to_string(), v.clone());
                    }
                }
                Value::Object(o)
            })
            .collect();
        list.sort_by_key(|v| {
            sort.iter()
                .map(|k| v[*k].as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        });
        Value::Array(list)
    };
    let mut snap = json!({
        MARKER: 1,
        "profile": profile,
        "routes": pick(
            "routes",
            &["method", "path", "handler", "access", "audited", "rate_limit", "status", "middleware"],
            &["path", "method"],
        ),
        "global_middleware": report["global_middleware"].clone(),
        "tools": pick("tools", &["name", "access", "read_only", "destructive"], &["name"]),
        "resources": pick("resources", &["uri", "access"], &["uri"]),
        "prompts": pick("prompts", &["name", "access"], &["name"]),
        "graphql": pick("graphql", &["name", "operation", "access"], &["operation", "name"]),
    });
    if report["openapi"].is_object() && report["openapi"].get("error").is_none() {
        snap["openapi"] = report["openapi"].clone();
    }
    snap
}

/// Checks that `v` is a snapshot this version understands.
pub fn check_snapshot(v: &Value, file: &str) -> Result<()> {
    match v[MARKER].as_u64() {
        Some(1) => Ok(()),
        Some(n) => bail!(
            "{file} is an api-diff snapshot of format {n}, this cargo-phurax reads format 1: \
             update cargo-phurax (or save the baseline again with `cargo-phurax api-diff --save \
             {file}`)"
        ),
        None => bail!(
            "{file} is not an api-diff snapshot: write one with `cargo-phurax api-diff --save {file}`"
        ),
    }
}

// --- access rules ---------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Rule {
    Public,
    /// `#[signed_url]`: whoever holds a link the application signed, no
    /// credentials.
    SignedUrl,
    Authenticated,
    Roles(BTreeSet<String>),
    Permissions(BTreeSet<String>),
    Unknown(String),
}

fn rule(v: &Value) -> Rule {
    let values = || -> BTreeSet<String> {
        v["values"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(String::from))
            .collect()
    };
    match v["kind"].as_str() {
        Some("public") => Rule::Public,
        Some("signed_url") => Rule::SignedUrl,
        Some("authenticated") => Rule::Authenticated,
        Some("roles") => Rule::Roles(values()),
        Some("permissions") => Rule::Permissions(values()),
        _ => Rule::Unknown(v.to_string()),
    }
}

fn list(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(", ")
}

fn describe(r: &Rule) -> String {
    match r {
        Rule::Public => "public".into(),
        Rule::SignedUrl => "signed URL".into(),
        Rule::Authenticated => "authenticated".into(),
        Rule::Roles(s) => format!("roles {}", list(s)),
        Rule::Permissions(s) => format!("permissions {}", list(s)),
        Rule::Unknown(s) => format!("unknown rule {s}"),
    }
}

/// How an access rule changed. Roles and permissions are allow lists (any
/// one of them suffices): a value added widens access, one removed narrows it.
fn access_change(subject: &str, old: &Value, new: &Value) -> Option<Change> {
    use Category::*;
    let (o, n) = (rule(old), rule(new));
    if o == n {
        return None;
    }
    let was = describe(&o);
    let (category, kind, message) = match (&o, &n) {
        (_, Rule::Public) => (
            Security,
            "public",
            format!("now public (was {was}): anyone can call it without credentials"),
        ),
        (_, Rule::SignedUrl) => (
            Security,
            "signed-url",
            format!(
                "now reachable with a signed link, without credentials (was {was}): review who \
                 gets links"
            ),
        ),
        (Rule::Public, _) => (
            Tightened,
            "access",
            format!("now requires {} (was public)", describe(&n)),
        ),
        (Rule::Roles(_) | Rule::Permissions(_), Rule::Authenticated) => (
            Security,
            "widened",
            format!("any authenticated caller now (was {was})"),
        ),
        (Rule::Authenticated, Rule::Roles(_) | Rule::Permissions(_)) => (
            Tightened,
            "access",
            format!("now requires {} (was authenticated)", describe(&n)),
        ),
        (Rule::Roles(a), Rule::Roles(b)) | (Rule::Permissions(a), Rule::Permissions(b)) => {
            let what = if matches!(o, Rule::Roles(_)) {
                "role"
            } else {
                "permission"
            };
            let added: BTreeSet<_> = b.difference(a).cloned().collect();
            let removed: BTreeSet<_> = a.difference(b).cloned().collect();
            if added.is_empty() {
                (
                    Tightened,
                    "access",
                    format!("{what}(s) {} no longer allowed", list(&removed)),
                )
            } else {
                let mut m = format!("{what}(s) {} allowed too (was {was})", list(&added));
                if !removed.is_empty() {
                    m.push_str(&format!("; {} no longer", list(&removed)));
                }
                (Security, "widened", m)
            }
        }
        _ => (
            Security,
            "access",
            format!(
                "access rule changed from {was} to {}: review who holds them",
                describe(&n)
            ),
        ),
    };
    Some(change(category, kind, subject, None, message))
}

/// A rate limit as `#[rate_limit]` prints it (`10/min`, `5/s`, `100/h`,
/// `7/30s`): requests per window and the window in seconds.
fn limit(s: &str) -> Option<(f64, f64)> {
    let (max, period) = s.split_once('/')?;
    let max: f64 = max.trim().parse().ok()?;
    let secs: f64 = match period.trim() {
        "s" => 1.0,
        "min" => 60.0,
        "h" => 3600.0,
        p => p.strip_suffix('s')?.parse().ok()?,
    };
    (secs > 0.0 && max >= 0.0).then_some((max, secs))
}

// --- the diff ---------------------------------------------------------------

/// A route template with the parameter names blanked out, so a renamed
/// parameter still matches: `GET /users/{}`.
fn route_key(method: &str, path: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in path.chars() {
        match c {
            '{' => {
                depth += 1;
                if depth == 1 {
                    out.push_str("{}");
                }
            }
            '}' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    format!("{method} {out}")
}

fn path_params(path: &str) -> Vec<String> {
    path.split('{')
        .skip(1)
        .filter_map(|s| s.split_once('}').map(|(name, _)| name.to_string()))
        .collect()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn by_key(list: &Value, key: impl Fn(&Value) -> String) -> BTreeMap<String, &Value> {
    list.as_array()
        .into_iter()
        .flatten()
        .map(|v| (key(v), v))
        .collect()
}

/// Every change from `old` to `new` (both snapshots), security first. Ids
/// are unique.
pub fn diff(old: &Value, new: &Value) -> Vec<Change> {
    let mut out = Vec::new();
    routes(old, new, &mut out);
    middleware(
        "app",
        &old["global_middleware"],
        &new["global_middleware"],
        &mut out,
    );
    for (key, label, name) in [
        ("tools", "tool", "name"),
        ("resources", "resource", "uri"),
        ("prompts", "prompt", "name"),
    ] {
        entries(
            old,
            new,
            key,
            label,
            &|v| text(v, name).to_string(),
            &mut out,
        );
    }
    entries(
        old,
        new,
        "graphql",
        "graphql",
        &|v| format!("{} {}", text(v, "operation"), text(v, "name")),
        &mut out,
    );
    match (old["openapi"].is_object(), new["openapi"].is_object()) {
        (true, false) => out.push(change(
            Category::Breaking,
            "openapi",
            "document",
            None,
            "the application no longer has an OpenAPI document (feature `openapi`): clients \
             generated from it lose their source, and the contract is not compared",
        )),
        (false, true) => out.push(change(
            Category::Compatible,
            "openapi",
            "document",
            None,
            "the baseline has no OpenAPI document, so request and response schemas are not \
             compared: save the baseline again",
        )),
        _ => {}
    }
    // The same change reached twice (a schema used in several places) is
    // listed once; a different change under the same id is kept, with its
    // own key, so accepting one never hides the other.
    let mut seen = HashSet::new();
    out.retain(|c| seen.insert((c.id.clone(), c.message.clone())));
    out.sort_by(|a, b| a.category.cmp(&b.category).then_with(|| a.id.cmp(&b.id)));
    out
}

fn routes(old: &Value, new: &Value, out: &mut Vec<Change>) {
    use Category::*;
    let key = |v: &Value| route_key(text(v, "method"), text(v, "path"));
    let olds = by_key(&old["routes"], key);
    let news = by_key(&new["routes"], key);
    let new_paths: BTreeSet<String> = news.keys().map(|k| path_of(k)).collect();
    for (k, o) in &olds {
        let subject = format!("{} {}", text(o, "method"), text(o, "path"));
        let Some(n) = news.get(k) else {
            let mut message = "endpoint removed".to_string();
            if new_paths.contains(&path_of(k)) {
                let methods: Vec<&str> = news
                    .iter()
                    .filter(|(nk, _)| path_of(nk) == path_of(k) && !olds.contains_key(*nk))
                    .map(|(_, n)| text(n, "method"))
                    .collect();
                if !methods.is_empty() {
                    message = format!("method changed: now {}", methods.join(", "));
                }
            }
            out.push(change(Breaking, "removed", &subject, None, message));
            continue;
        };
        let subject = format!("{} {}", text(n, "method"), text(n, "path"));
        let (op, np) = (path_params(text(o, "path")), path_params(text(n, "path")));
        for (a, b) in op.iter().zip(&np) {
            if a != b {
                out.push(change(
                    Breaking,
                    "path-param",
                    &subject,
                    Some(a),
                    format!("path parameter `{a}` renamed to `{b}`"),
                ));
            }
        }
        out.extend(access_change(&subject, &o["access"], &n["access"]));
        match (o["rate_limit"].as_str(), n["rate_limit"].as_str()) {
            (Some(a), None) => out.push(change(
                Security,
                "rate-limit",
                &subject,
                None,
                format!("rate limit removed (was {a})"),
            )),
            // Lower only if neither the average rate nor the burst grows:
            // the limiter counts in fixed windows, so a longer window with
            // the same rate admits a larger burst at once.
            (Some(a), Some(b)) if a != b => match (limit(a), limit(b)) {
                (Some((xm, xs)), Some((ym, ys))) if ym / ys <= xm / xs && ym <= xm => {
                    out.push(change(
                        Tightened,
                        "rate-limit",
                        &subject,
                        None,
                        format!("rate limit lowered to {b} (was {a})"),
                    ))
                }
                (Some((xm, xs)), Some((ym, ys))) if ym / ys <= xm / xs => out.push(change(
                    Security,
                    "rate-limit",
                    &subject,
                    None,
                    format!(
                        "rate limit window longer: {b} (was {a}) admits a burst of {ym} requests \
                         at once (was {xm})"
                    ),
                )),
                (Some(_), Some(_)) => out.push(change(
                    Security,
                    "rate-limit",
                    &subject,
                    None,
                    format!("rate limit raised to {b} (was {a})"),
                )),
                _ => out.push(change(
                    Security,
                    "rate-limit",
                    &subject,
                    None,
                    format!("rate limit changed to {b} (was {a}): review it"),
                )),
            },
            (None, Some(b)) => out.push(change(
                Tightened,
                "rate-limit",
                &subject,
                None,
                format!("rate limited now: {b}"),
            )),
            _ => {}
        }
        match (o["audited"].as_bool(), n["audited"].as_bool()) {
            (Some(true), Some(false) | None) => out.push(change(
                Security,
                "audit",
                &subject,
                None,
                "#[audited] removed: its calls are no longer audit events",
            )),
            (Some(false) | None, Some(true)) => out.push(change(
                Compatible,
                "audit",
                &subject,
                None,
                "#[audited] added",
            )),
            _ => {}
        }
        middleware(&subject, &o["middleware"], &n["middleware"], out);
        if let (Some(a), Some(b)) = (o["status"].as_u64(), n["status"].as_u64())
            && a != b
        {
            out.push(change(
                Breaking,
                "status",
                &subject,
                None,
                format!("success status changed from {a} to {b}"),
            ));
        }
        if let (Some(od), Some(nd)) = (old.get("openapi"), new.get("openapi"))
            && od.is_object()
            && nd.is_object()
        {
            let op_of = |doc: &Value, r: &Value| {
                doc["paths"][text(r, "path")][text(r, "method").to_ascii_lowercase()].clone()
            };
            Contract {
                old_doc: od,
                new_doc: nd,
                subject: &subject,
                out,
            }
            .operation(
                &op_of(od, o),
                &op_of(nd, n),
                o["status"].as_u64(),
                n["status"].as_u64(),
            );
        }
    }
    for (k, n) in &news {
        if olds.contains_key(k) {
            continue;
        }
        let subject = format!("{} {}", text(n, "method"), text(n, "path"));
        out.push(new_entry(&subject, &n["access"], "endpoint"));
    }
}

fn path_of(key: &str) -> String {
    key.split_once(' ').map_or("", |(_, p)| p).to_string()
}

fn new_entry(subject: &str, access: &Value, what: &str) -> Change {
    let rule = rule(access);
    if rule == Rule::Public {
        change(
            Category::Security,
            "new-public",
            subject,
            None,
            format!("new public {what}: anyone can call it without credentials"),
        )
    } else if rule == Rule::SignedUrl {
        change(
            Category::Security,
            "new-signed-url",
            subject,
            None,
            format!(
                "new {what} for signed links: whoever holds a link calls it without credentials, \
                 review who gets links"
            ),
        )
    } else {
        change(
            Category::Compatible,
            "added",
            subject,
            None,
            format!("new {what} ({})", describe(&rule)),
        )
    }
}

/// Middleware that no longer runs may have checked something (a signature,
/// a tenant, an IP list): review it.
fn middleware(subject: &str, old: &Value, new: &Value, out: &mut Vec<Change>) {
    let names = |v: &Value| -> BTreeSet<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(String::from))
            .collect()
    };
    let (a, b) = (names(old), names(new));
    for m in a.difference(&b) {
        out.push(change(
            Category::Security,
            "middleware",
            subject,
            Some(m),
            format!("middleware `{m}` no longer runs: review what it checked"),
        ));
    }
    for m in b.difference(&a) {
        out.push(change(
            Category::Compatible,
            "middleware",
            subject,
            Some(m),
            format!("middleware `{m}` added"),
        ));
    }
}

/// MCP tools, resources, prompts and GraphQL fields: removed, added, access.
fn entries(
    old: &Value,
    new: &Value,
    key: &str,
    label: &str,
    name: &dyn Fn(&Value) -> String,
    out: &mut Vec<Change>,
) {
    let olds = by_key(&old[key], name);
    let news = by_key(&new[key], name);
    for (k, o) in &olds {
        let subject = format!("{label} {k}");
        match news.get(k) {
            None => out.push(change(
                Category::Breaking,
                "removed",
                &subject,
                None,
                format!("{label} removed"),
            )),
            Some(n) => {
                out.extend(access_change(&subject, &o["access"], &n["access"]));
                if label == "tool"
                    && o["read_only"] == Value::Bool(true)
                    && n["read_only"] != Value::Bool(true)
                {
                    out.push(change(
                        Category::Security,
                        "writes",
                        &subject,
                        None,
                        "the tool is no longer read-only: it may change state now, review which \
                         agents may call it",
                    ));
                }
                if label == "tool"
                    && o["destructive"] != Value::Bool(true)
                    && n["destructive"] == Value::Bool(true)
                {
                    out.push(change(
                        Category::Security,
                        "destructive",
                        &subject,
                        None,
                        "the tool is marked destructive now: review which agents may call it",
                    ));
                }
            }
        }
    }
    for (k, n) in &news {
        if !olds.contains_key(k) {
            out.push(new_entry(&format!("{label} {k}"), &n["access"], label));
        }
    }
}

// --- the contract (OpenAPI) -------------------------------------------------

/// Which side of the exchange a schema describes: a client sends requests
/// and reads responses, so the same change breaks one and not the other.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Request,
    Response,
}

struct Contract<'a> {
    old_doc: &'a Value,
    new_doc: &'a Value,
    subject: &'a str,
    out: &'a mut Vec<Change>,
}

/// Follows `$ref`s (`#/components/…`) in `doc`. Returns the schema and the
/// last reference, or `None` for a reference that leads nowhere or in a
/// circle.
fn resolve<'a>(doc: &'a Value, v: &'a Value) -> Option<(&'a Value, Option<&'a str>)> {
    let mut cur = v;
    let mut last = None;
    let mut seen = BTreeSet::new();
    while let Some(r) = cur.get("$ref").and_then(Value::as_str) {
        if !seen.insert(r) || seen.len() > 32 {
            return None;
        }
        cur = doc.pointer(r.strip_prefix('#')?)?;
        last = Some(r);
    }
    Some((cur, last))
}

/// A schema with `$ref`s, `Option<T>` and a lone `allOf` unwrapped.
struct Unwrapped {
    schema: Value,
    /// `null` is allowed.
    nullable: bool,
    /// The last named schema on the way (`#/components/schemas/…`).
    name: Option<String>,
}

/// Unwraps `Option<T>` as schemars writes it (`type: [T, "null"]`, or
/// `anyOf`/`oneOf` with `{type: null}`) and a lone `allOf`, following
/// references. `None` for a reference that leads nowhere or in a circle.
fn unwrap_schema(doc: &Value, v: &Value, depth: usize) -> Option<Unwrapped> {
    if depth > 16 {
        return None;
    }
    let (v, name) = resolve(doc, v)?;
    let name = name.map(String::from);
    let inner = |other: &Value, nullable: bool| {
        let mut u = unwrap_schema(doc, other, depth + 1)?;
        u.nullable |= nullable;
        u.name = u.name.or_else(|| name.clone());
        Some(u)
    };
    for key in ["anyOf", "oneOf"] {
        if let Some(variants) = v[key].as_array()
            && variants.len() == 2
        {
            let is_null = |s: &Value| s["type"] == "null";
            if let Some(other) = variants.iter().find(|s| !is_null(s))
                && variants.iter().any(is_null)
            {
                return inner(other, true);
            }
        }
    }
    if let Some([only]) = v["allOf"].as_array().map(Vec::as_slice) {
        let mut u = inner(only, false)?;
        // Keywords next to the reference (description, default) stay.
        if let (Some(outer), Some(schema)) = (v.as_object(), u.schema.as_object_mut()) {
            for (k, val) in outer.iter().filter(|(k, _)| *k != "allOf") {
                schema.insert(k.clone(), val.clone());
            }
        }
        return Some(u);
    }
    let mut v = v.clone();
    let mut nullable = false;
    if let Some(types) = v["type"].as_array().cloned()
        && types.iter().any(|t| t == "null")
    {
        nullable = true;
        let rest: Vec<Value> = types.into_iter().filter(|t| t != "null").collect();
        v["type"] = match rest.as_slice() {
            [one] => one.clone(),
            _ => Value::Array(rest),
        };
    }
    Some(Unwrapped {
        schema: v,
        nullable,
        name,
    })
}

fn types(v: &Value) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = match &v["type"] {
        Value::String(s) => [s.clone()].into(),
        Value::Array(a) => a
            .iter()
            .filter_map(|t| t.as_str().map(String::from))
            .collect(),
        _ => BTreeSet::new(),
    };
    if out.is_empty() {
        if v.get("properties").is_some() {
            out.insert("object".into());
        } else if v.get("items").is_some() {
            out.insert("array".into());
        }
    }
    out
}

/// The allowed values of an enum: `enum`, `const`, or a `oneOf`/`anyOf` of
/// those (schemars' enums with documented variants).
fn enum_values(v: &Value) -> Option<BTreeSet<String>> {
    if let Some(a) = v["enum"].as_array() {
        return Some(a.iter().map(Value::to_string).collect());
    }
    if let Some(c) = v.get("const") {
        return Some([c.to_string()].into());
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(variants) = v[key].as_array() {
            let mut all = BTreeSet::new();
            for s in variants {
                if s.get("properties").is_some() {
                    return None;
                }
                all.extend(enum_values(s)?);
            }
            return Some(all);
        }
    }
    None
}

/// Keywords whose changes api-diff does not analyse.
const OPAQUE: [&str; 9] = [
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "patternProperties",
    "$dynamicRef",
];

/// Keywords that only document a schema.
const ANNOTATIONS: [&str; 5] = ["description", "title", "examples", "example", "default"];

/// A schema with references replaced (to a bounded depth) and annotations
/// removed, for comparing schemas api-diff does not analyse. Property names
/// stay, even `title` or `description`.
fn canonical(v: &Value, doc: &Value, depth: usize) -> Value {
    if depth > 8 {
        return v.clone();
    }
    match v {
        Value::Object(o) => {
            if o.contains_key("$ref") {
                return match resolve(doc, v) {
                    Some((s, _)) => canonical(s, doc, depth + 1),
                    None => v.clone(),
                };
            }
            Value::Object(
                o.iter()
                    .filter(|(k, _)| !ANNOTATIONS.contains(&k.as_str()))
                    .map(|(k, v)| {
                        let v = match (k.as_str(), v) {
                            ("properties", Value::Object(props)) => Value::Object(
                                props
                                    .iter()
                                    .map(|(name, s)| (name.clone(), canonical(s, doc, depth + 1)))
                                    .collect(),
                            ),
                            _ => canonical(v, doc, depth + 1),
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| canonical(x, doc, depth + 1)).collect()),
        other => other.clone(),
    }
}

fn required(v: &Value) -> BTreeSet<String> {
    v["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(String::from))
        .collect()
}

/// `loc.name`. A name that is not plain (letters, digits, `_`, `-`) is
/// quoted as a JSON string, so a property named `x[]`, `a.b` or `*` gets
/// another id than the array items of `x`, the property `b` of `a` or the
/// additional properties.
fn join(loc: &str, name: &str) -> String {
    let plain = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if plain {
        format!("{loc}.{name}")
    } else {
        format!("{loc}.{}", Value::from(name))
    }
}

impl Contract<'_> {
    fn push(&mut self, category: Category, kind: &str, loc: &str, message: String) {
        self.out
            .push(change(category, kind, self.subject, Some(loc), message));
    }

    fn operation(
        &mut self,
        old: &Value,
        new: &Value,
        old_status: Option<u64>,
        new_status: Option<u64>,
    ) {
        if !old.is_object() || !new.is_object() {
            return;
        }
        self.parameters(old, new);
        self.request_body(old, new);
        let status = |s: Option<u64>| s.map(|s| s.to_string()).unwrap_or_else(|| "200".into());
        let (os, ns) = (status(old_status), status(new_status));
        let content = |doc: &Value, op: &Value, code: &str| -> Value {
            resolve(doc, &op["responses"][code])
                .map(|(r, _)| r["content"].clone())
                .unwrap_or(Value::Null)
        };
        let (oc, nc) = (
            content(self.old_doc, old, &os),
            content(self.new_doc, new, &ns),
        );
        self.content(&oc, &nc, "response", Dir::Response);
    }

    fn parameters(&mut self, old: &Value, new: &Value) {
        use Category::*;
        let params = |doc: &Value, op: &Value| -> BTreeMap<(String, String), Value> {
            op["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| resolve(doc, p).map(|(p, _)| p.clone()))
                .map(|p| {
                    (
                        (text(&p, "in").to_string(), text(&p, "name").to_string()),
                        p,
                    )
                })
                .collect()
        };
        let (olds, news) = (params(self.old_doc, old), params(self.new_doc, new));
        // Path parameters are matched by position: a rename is reported from
        // the route template.
        let positional = |m: &BTreeMap<(String, String), Value>, op: &Value| -> Vec<Value> {
            op["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    let key = (text(p, "in").to_string(), text(p, "name").to_string());
                    m.get(&key).filter(|p| p["in"] == "path").cloned()
                })
                .collect()
        };
        for (o, n) in positional(&olds, old).iter().zip(&positional(&news, new)) {
            let loc = join("path", text(n, "name"));
            self.schema(&o["schema"], &n["schema"], &loc, Dir::Request);
        }
        for ((place, name), n) in &news {
            if place == "path" {
                continue;
            }
            let loc = join(place, name);
            let req = n["required"] == true;
            match olds.get(&(place.clone(), name.clone())) {
                None if req => self.push(
                    Breaking,
                    "required",
                    &loc,
                    format!("new required {place} parameter `{name}`"),
                ),
                None => self.push(
                    Compatible,
                    "param",
                    &loc,
                    format!("new optional {place} parameter `{name}`"),
                ),
                Some(o) => {
                    if req && o["required"] != true {
                        self.push(
                            Breaking,
                            "required",
                            &loc,
                            format!("{place} parameter `{name}` is required now"),
                        );
                    }
                    self.schema(&o["schema"], &n["schema"], &loc, Dir::Request);
                }
            }
        }
        for (place, name) in olds.keys() {
            if place != "path" && !news.contains_key(&(place.clone(), name.clone())) {
                self.push(
                    Compatible,
                    "param",
                    &join(place, name),
                    format!("{place} parameter `{name}` removed: the application ignores it now"),
                );
            }
        }
    }

    fn request_body(&mut self, old: &Value, new: &Value) {
        use Category::*;
        let body = |doc: &Value, op: &Value| -> Value {
            resolve(doc, &op["requestBody"])
                .map(|(b, _)| b.clone())
                .unwrap_or(Value::Null)
        };
        let (ob, nb) = (body(self.old_doc, old), body(self.new_doc, new));
        match (ob.is_object(), nb.is_object()) {
            (false, false) => {}
            (false, true) => {
                if nb["required"] == true {
                    self.push(
                        Breaking,
                        "required",
                        "body",
                        "a request body is required now".into(),
                    );
                } else {
                    self.push(
                        Compatible,
                        "body",
                        "body",
                        "an optional request body is read now".into(),
                    );
                }
            }
            (true, false) => self.push(
                Compatible,
                "body",
                "body",
                "the request body is no longer read".into(),
            ),
            (true, true) => {
                if nb["required"] == true && ob["required"] != true {
                    self.push(
                        Breaking,
                        "required",
                        "body",
                        "the request body is required now".into(),
                    );
                }
                self.content(&ob["content"], &nb["content"], "body", Dir::Request);
            }
        }
    }

    /// Media types of a body or response, and their schemas.
    fn content(&mut self, old: &Value, new: &Value, loc: &str, dir: Dir) {
        use Category::*;
        let empty = Map::new();
        let (o, n) = (
            old.as_object().unwrap_or(&empty),
            new.as_object().unwrap_or(&empty),
        );
        let side = if dir == Dir::Request {
            "request"
        } else {
            "response"
        };
        for (mt, os) in o {
            match n.get(mt) {
                None => self.push(
                    Breaking,
                    "content-type",
                    &format!("{loc} {mt}"),
                    format!("{side} content type `{mt}` removed"),
                ),
                Some(ns) => {
                    if os.get("schema").is_some() || ns.get("schema").is_some() {
                        self.schema(&os["schema"], &ns["schema"], loc, dir);
                    }
                }
            }
        }
        for mt in n.keys().filter(|mt| !o.contains_key(*mt)) {
            self.push(
                Compatible,
                "content-type",
                &format!("{loc} {mt}"),
                format!("{side} content type `{mt}` added"),
            );
        }
    }

    fn schema(&mut self, old: &Value, new: &Value, loc: &str, dir: Dir) {
        let mut seen = HashSet::new();
        self.compare(old, new, loc, dir, &mut seen, 0);
    }

    fn compare(
        &mut self,
        old: &Value,
        new: &Value,
        loc: &str,
        dir: Dir,
        seen: &mut HashSet<(String, String)>,
        depth: usize,
    ) {
        use Category::*;
        if depth > MAX_DEPTH {
            return;
        }
        let (Some(ou), Some(nu)) = (
            unwrap_schema(self.old_doc, old, 0),
            unwrap_schema(self.new_doc, new, 0),
        ) else {
            if old != new {
                self.push(
                    Breaking,
                    "review",
                    loc,
                    "schema changed and a `$ref` leads nowhere (or in a circle): review it".into(),
                );
            }
            return;
        };
        // A pair of named schemas is compared once: recursive types end here.
        if (ou.name.is_some() || nu.name.is_some())
            && !seen.insert((
                ou.name.clone().unwrap_or_default(),
                nu.name.clone().unwrap_or_default(),
            ))
        {
            return;
        }
        let (o, onull, n, nnull) = (ou.schema, ou.nullable, nu.schema, nu.nullable);
        match dir {
            Dir::Request if onull && !nnull => {
                self.push(Breaking, "type", loc, "`null` is no longer accepted".into())
            }
            Dir::Response if !onull && nnull => {
                self.push(Breaking, "type", loc, "may be `null` now".into())
            }
            _ => {}
        }
        match (enum_values(&o), enum_values(&n)) {
            (Some(a), Some(b)) => {
                let removed: Vec<_> = a.difference(&b).cloned().collect();
                let added: Vec<_> = b.difference(&a).cloned().collect();
                match dir {
                    Dir::Request => {
                        if !removed.is_empty() {
                            self.push(
                                Breaking,
                                "enum",
                                loc,
                                format!("value(s) {} no longer accepted", removed.join(", ")),
                            );
                        }
                        if !added.is_empty() {
                            self.push(
                                Compatible,
                                "enum",
                                loc,
                                format!("value(s) {} accepted too", added.join(", ")),
                            );
                        }
                    }
                    Dir::Response => {
                        if !added.is_empty() {
                            self.push(
                                Compatible,
                                "enum",
                                loc,
                                format!(
                                    "new value(s) {}: note that strict clients may reject a \
                                     value they do not know",
                                    added.join(", ")
                                ),
                            );
                        }
                        if !removed.is_empty() {
                            self.push(
                                Compatible,
                                "enum",
                                loc,
                                format!("value(s) {} no longer returned", removed.join(", ")),
                            );
                        }
                    }
                }
                return;
            }
            (None, None) => {}
            (a, _) => {
                let what = if a.is_some() {
                    "no longer an enum"
                } else {
                    "an enum now"
                };
                let category = match (dir, a.is_some()) {
                    // A request that accepts any value now, or a response
                    // limited to fixed values, breaks no client.
                    (Dir::Request, true) | (Dir::Response, false) => Compatible,
                    _ => Breaking,
                };
                self.push(category, "type", loc, what.to_string());
                return;
            }
        }
        if OPAQUE
            .iter()
            .any(|k| o.get(*k).is_some() || n.get(*k).is_some())
        {
            if canonical(&o, self.old_doc, 0) != canonical(&n, self.new_doc, 0) {
                self.push(
                    Breaking,
                    "review",
                    loc,
                    "schema changed in a way api-diff does not analyse (allOf/oneOf/anyOf/…): \
                     review it"
                        .into(),
                );
            }
            return;
        }
        let (ot, nt) = (types(&o), types(&n));
        if ot != nt {
            // `{}` (any value) on one side, or integer/number widening.
            let widening = match dir {
                Dir::Request => {
                    nt.is_empty()
                        || ot.is_subset(&nt)
                        || (ot.len() == 1 && ot.contains("integer") && nt.contains("number"))
                }
                Dir::Response => !nt.is_empty() && nt.is_subset(&ot),
            };
            let show = |t: &BTreeSet<String>| {
                if t.is_empty() {
                    "any".to_string()
                } else {
                    list(t)
                }
            };
            self.push(
                if widening { Compatible } else { Breaking },
                "type",
                loc,
                format!("type changed from {} to {}", show(&ot), show(&nt)),
            );
            return;
        }
        if let (Some(a), Some(b)) = (o["format"].as_str(), n["format"].as_str())
            && a != b
        {
            self.push(
                Breaking,
                "type",
                loc,
                format!("format changed from `{a}` to `{b}`: check the range of values"),
            );
        }
        if ot.contains("array") {
            let (oi, ni) = (&o["items"], &n["items"]);
            if oi.is_object() && ni.is_object() {
                self.compare(oi, ni, &format!("{loc}[]"), dir, seen, depth + 1);
            }
        }
        if ot.contains("object") {
            self.object(&o, &n, loc, dir, seen, depth);
        }
    }

    fn object(
        &mut self,
        o: &Value,
        n: &Value,
        loc: &str,
        dir: Dir,
        seen: &mut HashSet<(String, String)>,
        depth: usize,
    ) {
        use Category::*;
        let empty = Map::new();
        let op = o["properties"].as_object().unwrap_or(&empty);
        let np = n["properties"].as_object().unwrap_or(&empty);
        let (oreq, nreq) = (required(o), required(n));
        for (name, os) in op {
            let at = join(loc, name);
            let Some(ns) = np.get(name) else {
                match dir {
                    Dir::Response => self.push(
                        Breaking,
                        "removed",
                        &at,
                        format!("property `{name}` removed from the response"),
                    ),
                    Dir::Request if n["additionalProperties"] == false => self.push(
                        Breaking,
                        "removed",
                        &at,
                        format!(
                            "property `{name}` removed and unknown properties are rejected: \
                             clients that send it get 400"
                        ),
                    ),
                    Dir::Request => self.push(
                        Compatible,
                        "removed",
                        &at,
                        format!("property `{name}` removed: the application ignores it now"),
                    ),
                }
                continue;
            };
            match dir {
                Dir::Request if nreq.contains(name) && !oreq.contains(name) => self.push(
                    Breaking,
                    "required",
                    &at,
                    format!("property `{name}` is required now"),
                ),
                Dir::Response if oreq.contains(name) && !nreq.contains(name) => self.push(
                    Breaking,
                    "optional",
                    &at,
                    format!("property `{name}` may be missing now"),
                ),
                _ => {}
            }
            self.compare(os, ns, &at, dir, seen, depth + 1);
        }
        for name in np.keys().filter(|k| !op.contains_key(*k)) {
            let at = join(loc, name);
            match dir {
                Dir::Request if nreq.contains(name) => self.push(
                    Breaking,
                    "required",
                    &at,
                    format!("new required property `{name}`"),
                ),
                Dir::Request => self.push(
                    Compatible,
                    "added",
                    &at,
                    format!("new optional property `{name}`"),
                ),
                Dir::Response => {
                    self.push(Compatible, "added", &at, format!("new property `{name}`"))
                }
            }
        }
        if dir == Dir::Request
            && o["additionalProperties"] != false
            && n["additionalProperties"] == false
        {
            self.push(
                Breaking,
                "closed",
                loc,
                "unknown properties are rejected now".into(),
            );
        }
        let (oa, na) = (&o["additionalProperties"], &n["additionalProperties"]);
        if oa.is_object() && na.is_object() {
            self.compare(oa, na, &format!("{loc}.*"), dir, seen, depth + 1);
        }
    }
}

// --- report -------------------------------------------------------------------

/// The result of a comparison with the accepted changes applied.
pub struct Report {
    /// Every change, security first.
    pub changes: Vec<Change>,
    /// Reasons from `[api_diff.accept]`, by change id.
    pub accept: BTreeMap<String, String>,
}

impl Report {
    /// Changes that fail `--check`: security widening or breaking, not
    /// accepted.
    pub fn failing(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.category.fails() && !self.accept.contains_key(&c.key()))
            .count()
    }

    /// Whether `--check` fails: a change that fails is not accepted, or an
    /// accepted key matches no change. A stale key must go: the digest
    /// covers the change as described, so it would accept the same change
    /// again if it came back later (`#[audited]` added back, then removed
    /// again) without a new review.
    pub fn fails_check(&self) -> bool {
        self.failing() > 0 || !self.unused().is_empty()
    }

    /// Accepted keys that match no change (stale entries).
    pub fn unused(&self) -> Vec<&str> {
        self.accept
            .keys()
            .filter(|key| !self.changes.iter().any(|c| &c.key() == *key))
            .map(String::as_str)
            .collect()
    }

    /// The note for an unused key: an id without the digest (written for an
    /// older cargo-phurax) names the key to use after review.
    fn unused_note(&self, key: &str) -> String {
        if let Some((id, digest)) = key.rsplit_once('#')
            && digest.len() == 8
            && digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let hint = match self.changes.iter().find(|c| c.id == id) {
                Some(c) => format!("review the change, then accept it as \"{}\"", c.key()),
                None => "no current change has this id: remove it".to_string(),
            };
            return format!(
                "[api_diff.accept] \"{key}\" has the short 32-bit digest of an older \
                 cargo-phurax, which is no longer honoured (a later change could be made to \
                 match it): {hint}"
            );
        }
        match self.changes.iter().find(|c| c.id == key) {
            Some(c) => format!(
                "[api_diff.accept] \"{key}\" names the change without its digest, so it \
                 accepts nothing: review the change, then accept it as \"{}\"",
                c.key()
            ),
            None => format!("[api_diff.accept] \"{key}\" matches no change: remove it"),
        }
    }

    /// The report for people, grouped by category. Paths, names, messages
    /// and reasons come from the snapshots and the application: each is
    /// written on one line with control characters as visible escapes
    /// (`term::safe`), so a committed baseline cannot send escape
    /// sequences to the terminal or forge lines of the report.
    pub fn text(&self, base: &str) -> String {
        use crate::term::safe;
        let base = safe(base);
        if self.changes.is_empty() {
            let mut out = format!("No changes to the API against {base}.\n");
            for key in self.unused() {
                out.push_str(&format!(
                    "  stale (fails --check): {}\n",
                    safe(&self.unused_note(key))
                ));
            }
            return out;
        }
        let mut out = format!("API changes against {base}:\n");
        for cat in [
            Category::Security,
            Category::Breaking,
            Category::Tightened,
            Category::Compatible,
        ] {
            let items: Vec<&Change> = self.changes.iter().filter(|c| c.category == cat).collect();
            if items.is_empty() {
                continue;
            }
            out.push_str(&format!("\n{}\n", cat.heading()));
            for c in items {
                out.push_str(&format!(
                    "  {}\n      {}\n",
                    safe(&c.key()),
                    safe(&c.message)
                ));
                if let Some(reason) = self.accept.get(&c.key()) {
                    out.push_str(&format!("      accepted: {}\n", safe(reason)));
                }
            }
        }
        out.push('\n');
        for key in self.unused() {
            out.push_str(&format!(
                "stale (fails --check): {}\n",
                safe(&self.unused_note(key))
            ));
        }
        let count = |cat: Category| self.changes.iter().filter(|c| c.category == cat).count();
        out.push_str(&format!(
            "{} change(s): {} security, {} breaking, {} tightened, {} compatible; {} fail \
             --check.\n",
            self.changes.len(),
            count(Category::Security),
            count(Category::Breaking),
            count(Category::Tightened),
            count(Category::Compatible),
            self.failing()
        ));
        out
    }

    /// The report for tools.
    pub fn json(&self, base: &str) -> Value {
        json!({
            "base": base,
            "changes": self.changes.iter().map(|c| json!({
                "id": c.id,
                "accept_key": c.key(),
                "category": c.category.name(),
                "subject": c.subject,
                "message": c.message,
                "fails_check": c.category.fails() && !self.accept.contains_key(&c.key()),
                "accepted": self.accept.get(&c.key()),
            })).collect::<Vec<_>>(),
            "unused_accept": self.unused(),
            "failing": self.failing(),
            "fails_check": self.fails_check(),
        })
    }
}

/// The note when the baseline `old` (the file `base`) was saved with
/// another profile than `profile`, on one line with control and bidi
/// characters as visible escapes.
pub fn profile_note(base: &str, old: &Value, profile: &str) -> Option<String> {
    let saved = old["profile"].as_str().filter(|p| *p != profile)?;
    // The file name and the profile come from the checkout.
    Some(crate::term::safe(&format!(
        "note: {base} was saved with profile {saved}, compared with {profile}"
    )))
}

/// [`Report::json`] as text for the terminal: strings from the snapshots
/// and the application keep DEL, C1 controls and bidi marks (which JSON
/// allows raw) only as `\u` escapes.
pub fn json_text(report: &Value) -> Result<String> {
    Ok(crate::term::safe_json(&serde_json::to_string_pretty(
        report,
    )?))
}

/// The accepted changes from the application's `api_diff` report.
pub fn accepted(report: &Value) -> Result<BTreeMap<String, String>> {
    if let Some(e) = report["error"].as_str() {
        bail!("the [api_diff.accept] section does not load: {e}");
    }
    Ok(report["accept"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .filter(|(_, v)| !v.trim().is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(method: &str, path: &str, access: Value) -> Value {
        json!({
            "method": method, "path": path, "handler": "C::h", "access": access,
            "audited": false, "rate_limit": null, "status": 200, "middleware": [],
        })
    }

    fn public() -> Value {
        json!({ "kind": "public" })
    }
    fn authenticated() -> Value {
        json!({ "kind": "authenticated" })
    }
    fn roles(r: &[&str]) -> Value {
        json!({ "kind": "roles", "values": r })
    }
    fn perms(p: &[&str]) -> Value {
        json!({ "kind": "permissions", "values": p })
    }

    fn snap(routes: Vec<Value>) -> Value {
        json!({ MARKER: 1, "profile": "prod", "routes": routes, "tools": [], "resources": [],
                "prompts": [], "graphql": [], "global_middleware": [] })
    }

    fn ids(changes: &[Change]) -> Vec<&str> {
        changes.iter().map(|c| c.id.as_str()).collect()
    }

    fn one_route(old: Value, new: Value) -> Vec<Change> {
        diff(&snap(vec![old]), &snap(vec![new]))
    }

    #[test]
    fn no_change_no_report() {
        let s = snap(vec![route("GET", "/a", authenticated())]);
        assert!(diff(&s, &s).is_empty());
    }

    #[test]
    fn endpoint_that_became_public_is_a_security_change() {
        let c = one_route(
            route("POST", "/api/orders", roles(&["admin"])),
            route("POST", "/api/orders", public()),
        );
        assert_eq!(ids(&c), ["security:public:POST /api/orders"]);
        assert!(c[0].category.fails());
        assert!(c[0].message.contains("was roles admin"), "{}", c[0].message);
    }

    #[test]
    fn widening_and_tightening_of_access_rules() {
        let cases = [
            // A role added to the allow list lets more callers in.
            (
                roles(&["admin"]),
                roles(&["admin", "clerk"]),
                "security:widened",
            ),
            // A role removed from it lets fewer in.
            (
                roles(&["admin", "clerk"]),
                roles(&["admin"]),
                "tightened:access",
            ),
            // One added, one removed: still wider for the added one.
            (roles(&["admin"]), roles(&["clerk"]), "security:widened"),
            (
                perms(&["a:read"]),
                perms(&["a:read", "a:write"]),
                "security:widened",
            ),
            (
                perms(&["a:read", "a:write"]),
                perms(&["a:read"]),
                "tightened:access",
            ),
            (roles(&["admin"]), authenticated(), "security:widened"),
            (perms(&["a:read"]), authenticated(), "security:widened"),
            (authenticated(), public(), "security:public"),
            (public(), authenticated(), "tightened:access"),
            (authenticated(), roles(&["admin"]), "tightened:access"),
            // Roles and permissions are not comparable: review.
            (roles(&["admin"]), perms(&["a:read"]), "security:access"),
            (
                json!({ "kind": "new-kind" }),
                authenticated(),
                "security:access",
            ),
        ];
        for (old, new, prefix) in cases {
            let c = one_route(
                route("GET", "/x", old.clone()),
                route("GET", "/x", new.clone()),
            );
            assert_eq!(c.len(), 1, "{old} -> {new}: {c:?}");
            assert_eq!(c[0].id, format!("{prefix}:GET /x"), "{old} -> {new}");
        }
    }

    /// A `#[signed_url]` endpoint is reachable without credentials: new, or
    /// a rule changed to it, it is a security change.
    #[test]
    fn signed_url_endpoints_are_security_changes() {
        let signed = || json!({ "kind": "signed_url" });
        let c = diff(&snap(vec![]), &snap(vec![route("GET", "/f", signed())]));
        assert_eq!(ids(&c), ["security:new-signed-url:GET /f"]);
        assert!(c[0].category.fails());
        let c = one_route(
            route("GET", "/f", roles(&["a"])),
            route("GET", "/f", signed()),
        );
        assert_eq!(ids(&c), ["security:signed-url:GET /f"]);
        let c = one_route(route("GET", "/f", signed()), route("GET", "/f", public()));
        assert_eq!(ids(&c), ["security:public:GET /f"]);
        assert!(c[0].message.contains("was signed URL"), "{}", c[0].message);
    }

    #[test]
    fn rate_limits_and_audit() {
        let with = |limit: Option<&str>, audited: bool| {
            let mut r = route("POST", "/login", public());
            r["rate_limit"] = json!(limit);
            r["audited"] = json!(audited);
            r
        };
        let c = one_route(with(Some("5/min"), true), with(None, false));
        assert_eq!(
            ids(&c),
            [
                "security:audit:POST /login",
                "security:rate-limit:POST /login"
            ]
        );
        let c = one_route(with(Some("5/min"), false), with(Some("10/s"), false));
        assert_eq!(ids(&c), ["security:rate-limit:POST /login"]);
        assert!(c[0].message.contains("raised"));
        // Lower rate and burst.
        let c = one_route(with(Some("5/min"), false), with(Some("2/min"), false));
        assert_eq!(ids(&c), ["tightened:rate-limit:POST /login"]);
        let c = one_route(with(Some("60/min"), false), with(Some("1/2s"), false));
        assert_eq!(ids(&c), ["tightened:rate-limit:POST /login"]);
        // 100/h is a lower rate than 5/min but a burst of 100 instead of 5;
        // 3600/h the same rate as 60/min with a burst 60 times larger.
        for wider in ["100/h", "3600/h"] {
            let was = if wider == "100/h" { "5/min" } else { "60/min" };
            let c = one_route(with(Some(was), false), with(Some(wider), false));
            assert_eq!(ids(&c), ["security:rate-limit:POST /login"], "{wider}");
            assert!(c[0].message.contains("burst"), "{}", c[0].message);
        }
        let c = one_route(with(None, false), with(Some("5/min"), true));
        assert_eq!(
            ids(&c),
            [
                "tightened:rate-limit:POST /login",
                "compatible:audit:POST /login"
            ]
        );
        // A limit api-diff cannot read counts as raised: review.
        let c = one_route(with(Some("5/min"), false), with(Some("5/fortnight"), false));
        assert_eq!(ids(&c), ["security:rate-limit:POST /login"]);
        assert_eq!(limit("7/30s"), Some((7.0, 30.0)));
        assert_eq!(limit("1/0s"), None);
    }

    #[test]
    fn endpoints_added_removed_and_moved() {
        let old = snap(vec![
            route("GET", "/a", authenticated()),
            route("DELETE", "/b", roles(&["admin"])),
        ]);
        let new = snap(vec![
            route("POST", "/b", roles(&["admin"])),
            route("GET", "/c", public()),
            route("GET", "/d", authenticated()),
        ]);
        let c = diff(&old, &new);
        assert_eq!(
            ids(&c),
            [
                "security:new-public:GET /c",
                "breaking:removed:DELETE /b",
                "breaking:removed:GET /a",
                "compatible:added:GET /d",
                "compatible:added:POST /b",
            ]
        );
        assert!(c[1].message.contains("now POST"), "{}", c[1].message);
    }

    #[test]
    fn renamed_path_parameter_and_status() {
        let mut new = route("GET", "/users/{user_id}", authenticated());
        new["status"] = json!(201);
        let c = one_route(route("GET", "/users/{id}", authenticated()), new);
        assert_eq!(
            ids(&c),
            [
                "breaking:path-param:GET /users/{user_id}:id",
                "breaking:status:GET /users/{user_id}",
            ]
        );
        assert_eq!(route_key("GET", "/a/{x}/b/{y}"), "GET /a/{}/b/{}");
    }

    #[test]
    fn middleware_removed_is_reviewed() {
        let mut old = route("POST", "/hook", public());
        old["middleware"] = json!(["verify_signature"]);
        let c = one_route(old, route("POST", "/hook", public()));
        assert_eq!(ids(&c), ["security:middleware:POST /hook:verify_signature"]);
        let mut o = snap(vec![]);
        o["global_middleware"] = json!(["tenant"]);
        assert_eq!(
            ids(&diff(&o, &snap(vec![]))),
            ["security:middleware:app:tenant"]
        );
    }

    #[test]
    fn mcp_tools_and_graphql() {
        let mut old = snap(vec![]);
        old["tools"] = json!([
            { "name": "search", "access": roles(&["agent"]), "destructive": false },
            { "name": "gone", "access": authenticated() },
            { "name": "purge", "access": roles(&["admin"]), "destructive": false },
        ]);
        old["graphql"] =
            json!([{ "name": "orders", "operation": "query", "access": authenticated() }]);
        let mut new = snap(vec![]);
        new["tools"] = json!([
            { "name": "search", "access": roles(&["agent", "guest"]), "destructive": false },
            { "name": "fresh", "access": public() },
            { "name": "purge", "access": roles(&["admin"]), "destructive": true },
        ]);
        new["graphql"] = json!([{ "name": "orders", "operation": "query", "access": public() }]);
        assert_eq!(
            ids(&diff(&old, &new)),
            [
                "security:destructive:tool purge",
                "security:new-public:tool fresh",
                "security:public:graphql query orders",
                "security:widened:tool search",
                "breaking:removed:tool gone",
            ]
        );
    }

    // --- contract ---

    fn with_doc(routes: Vec<Value>, paths: Value, schemas: Value) -> Value {
        let mut s = snap(routes);
        s["openapi"] =
            json!({ "openapi": "3.1.0", "paths": paths, "components": { "schemas": schemas } });
        s
    }

    fn op(body: Option<Value>, response: Option<Value>, params: Value) -> Value {
        let mut o =
            json!({ "parameters": params, "responses": { "200": { "description": "success" } } });
        if let Some(b) = body {
            o["requestBody"] =
                json!({ "required": true, "content": { "application/json": { "schema": b } } });
        }
        if let Some(r) = response {
            o["responses"]["200"]["content"] = json!({ "application/json": { "schema": r } });
        }
        o
    }

    fn contract(
        old_op: Value,
        old_schemas: Value,
        new_op: Value,
        new_schemas: Value,
    ) -> Vec<Change> {
        let r = route("POST", "/o", authenticated());
        diff(
            &with_doc(
                vec![r.clone()],
                json!({ "/o": { "post": old_op } }),
                old_schemas,
            ),
            &with_doc(vec![r], json!({ "/o": { "post": new_op } }), new_schemas),
        )
    }

    #[test]
    fn request_body_rules() {
        let old = json!({ "type": "object", "required": ["sku"], "properties": {
            "sku": { "type": "string" },
            "qty": { "type": "integer", "format": "uint32" },
            "kind": { "type": "string", "enum": ["a", "b"] },
            "note": { "type": "string" },
        }});
        let new = json!({ "type": "object", "required": ["sku", "address", "qty"], "properties": {
            "sku": { "type": "integer" },
            "qty": { "type": "integer", "format": "uint32" },
            "kind": { "type": "string", "enum": ["a", "c"] },
            "address": { "type": "string" },
            "gift": { "type": ["boolean", "null"] },
        }});
        let c = contract(
            op(Some(old), None, json!([])),
            json!({}),
            op(Some(new), None, json!([])),
            json!({}),
        );
        assert_eq!(
            ids(&c),
            [
                "breaking:enum:POST /o:body.kind",
                "breaking:required:POST /o:body.address",
                "breaking:required:POST /o:body.qty",
                "breaking:type:POST /o:body.sku",
                "compatible:added:POST /o:body.gift",
                "compatible:enum:POST /o:body.kind",
                "compatible:removed:POST /o:body.note",
            ]
        );
    }

    /// A property name that looks like a location (`x[]`, `a.b`, `*`) gets
    /// its own id, and no change is dropped for sharing an id with another:
    /// accepting one cannot hide the other under `--check`.
    #[test]
    fn property_names_cannot_make_two_changes_one() {
        let s = |t: &str| {
            json!({ "type": "object", "properties": {
                "x[]": { "type": t },
                "x": { "type": "array", "items": { "type": t } },
                "a.b": { "type": t },
                "a": { "type": "object", "properties": { "b": { "type": t } } },
            }})
        };
        let c = contract(
            op(Some(s("string")), None, json!([])),
            json!({}),
            op(Some(s("integer")), None, json!([])),
            json!({}),
        );
        assert_eq!(
            ids(&c),
            [
                "breaking:type:POST /o:body.\"a.b\"",
                "breaking:type:POST /o:body.\"x[]\"",
                "breaking:type:POST /o:body.a.b",
                "breaking:type:POST /o:body.x[]",
            ]
        );
        let keys: BTreeSet<String> = c.iter().map(Change::key).collect();
        assert_eq!(keys.len(), c.len());
    }

    #[test]
    fn request_property_removed_from_a_closed_type_breaks() {
        let s = |props: Value| json!({ "type": "object", "additionalProperties": false, "properties": props });
        let c = contract(
            op(
                Some(s(
                    json!({ "a": { "type": "string" }, "b": { "type": "string" } }),
                )),
                None,
                json!([]),
            ),
            json!({}),
            op(
                Some(s(json!({ "a": { "type": "string" } }))),
                None,
                json!([]),
            ),
            json!({}),
        );
        assert_eq!(ids(&c), ["breaking:removed:POST /o:body.b"]);
    }

    #[test]
    fn response_rules() {
        let old = json!({ "type": "object", "required": ["id", "name"], "properties": {
            "id": { "type": "integer" },
            "name": { "type": "string" },
            "status": { "type": "string", "enum": ["open", "closed"] },
            "email": { "type": "string" },
        }});
        let new = json!({ "type": "object", "required": ["id"], "properties": {
            "id": { "type": "string" },
            "name": { "type": "string" },
            "status": { "type": "string", "enum": ["open", "closed", "archived"] },
            "created": { "type": "string" },
        }});
        let c = contract(
            op(None, Some(old), json!([])),
            json!({}),
            op(None, Some(new), json!([])),
            json!({}),
        );
        assert_eq!(
            ids(&c),
            [
                "breaking:optional:POST /o:response.name",
                "breaking:removed:POST /o:response.email",
                "breaking:type:POST /o:response.id",
                "compatible:added:POST /o:response.created",
                "compatible:enum:POST /o:response.status",
            ]
        );
        assert!(c[4].message.contains("strict clients"));
    }

    #[test]
    fn parameters_and_content_types() {
        let p = |name: &str, place: &str, required: bool, ty: &str| json!({ "name": name, "in": place, "required": required, "schema": { "type": ty } });
        let mut old = op(
            Some(json!({ "type": "object" })),
            Some(json!({ "type": "object" })),
            json!([
                p("page", "query", false, "integer"),
                p("sort", "query", false, "string"),
                p("old", "query", false, "string"),
            ]),
        );
        old["requestBody"]["content"]["application/xml"] =
            json!({ "schema": { "type": "object" } });
        let new = op(
            Some(json!({ "type": "object" })),
            None,
            json!([
                p("page", "query", true, "integer"),
                p("sort", "query", false, "integer"),
                p("tenant", "header", true, "string"),
                p("filter", "query", false, "string"),
            ]),
        );
        let c = contract(old, json!({}), new, json!({}));
        assert_eq!(
            ids(&c),
            [
                "breaking:content-type:POST /o:body application/xml",
                "breaking:content-type:POST /o:response application/json",
                "breaking:required:POST /o:header.tenant",
                "breaking:required:POST /o:query.page",
                "breaking:type:POST /o:query.sort",
                "compatible:param:POST /o:query.filter",
                "compatible:param:POST /o:query.old",
            ]
        );
    }

    #[test]
    fn refs_are_resolved_and_cycles_end() {
        // A recursive type: a category with sub-categories.
        let node = |extra: Option<(&str, Value)>| {
            let mut props = json!({
                "name": { "type": "string" },
                "children": { "type": "array", "items": { "$ref": "#/components/schemas/Node" } },
            });
            if let Some((k, v)) = extra {
                props[k] = v;
            }
            json!({ "Node": { "type": "object", "required": ["name"], "properties": props } })
        };
        let r = json!({ "$ref": "#/components/schemas/Node" });
        let c = contract(
            op(Some(r.clone()), Some(r.clone()), json!([])),
            node(None),
            op(Some(r.clone()), Some(r.clone()), json!([])),
            node(Some(("name", json!({ "type": "integer" })))),
        );
        assert_eq!(
            ids(&c),
            [
                "breaking:type:POST /o:body.name",
                "breaking:type:POST /o:response.name",
            ]
        );
        // A reference to itself, and one that leads nowhere.
        let looped = json!({ "Loop": { "$ref": "#/components/schemas/Loop" } });
        let l = json!({ "$ref": "#/components/schemas/Loop" });
        let c = contract(
            op(Some(l.clone()), None, json!([])),
            looped.clone(),
            op(
                Some(json!({ "$ref": "#/components/schemas/Missing" })),
                None,
                json!([]),
            ),
            looped,
        );
        assert_eq!(ids(&c), ["breaking:review:POST /o:body"]);
        // `Option<Box<Node>>` (anyOf with null around the reference): the
        // change is reported once, not once per level.
        let tree = |name_type: &str| {
            json!({ "Tree": { "type": "object", "properties": {
                "name": { "type": name_type },
                "parent": { "anyOf": [{ "$ref": "#/components/schemas/Tree" }, { "type": "null" }] },
            }}})
        };
        let t = json!({ "$ref": "#/components/schemas/Tree" });
        let c = contract(
            op(Some(t.clone()), None, json!([])),
            tree("string"),
            op(Some(t), None, json!([])),
            tree("integer"),
        );
        assert_eq!(ids(&c), ["breaking:type:POST /o:body.name"]);
        // An option of itself: unwrapping ends.
        let selfish =
            json!({ "S": { "anyOf": [{ "$ref": "#/components/schemas/S" }, { "type": "null" }] } });
        let s = json!({ "$ref": "#/components/schemas/S" });
        let c = contract(
            op(Some(s.clone()), None, json!([])),
            selfish.clone(),
            op(Some(json!({ "type": "string" })), None, json!([])),
            selfish,
        );
        assert_eq!(ids(&c), ["breaking:review:POST /o:body"]);
        // Two named types that refer to each other, renamed on one side.
        let pair = |a: &str, b: &str| {
            json!({
                a: { "type": "object", "properties": { "b": { "$ref": format!("#/components/schemas/{b}") } } },
                b: { "type": "object", "properties": { "a": { "$ref": format!("#/components/schemas/{a}") } } },
            })
        };
        let c = contract(
            op(
                None,
                Some(json!({ "$ref": "#/components/schemas/A" })),
                json!([]),
            ),
            pair("A", "B"),
            op(
                None,
                Some(json!({ "$ref": "#/components/schemas/X" })),
                json!([]),
            ),
            pair("X", "Y"),
        );
        assert!(c.is_empty(), "{c:?}");
    }

    #[test]
    fn options_enums_and_opaque_schemas() {
        let field = |s: Value| json!({ "type": "object", "properties": { "f": s } });
        let check = |old: Value, new: Value, dir_response: bool| {
            let (o, n) = if dir_response {
                (
                    op(None, Some(field(old)), json!([])),
                    op(None, Some(field(new)), json!([])),
                )
            } else {
                (
                    op(Some(field(old)), None, json!([])),
                    op(Some(field(new)), None, json!([])),
                )
            };
            contract(o, json!({}), n, json!({}))
                .into_iter()
                .map(|c| c.id)
                .collect::<Vec<_>>()
        };
        // Option<T> as anyOf with null: may be null now in a response.
        assert_eq!(
            check(
                json!({ "type": "string" }),
                json!({ "anyOf": [{ "type": "string" }, { "type": "null" }] }),
                true
            ),
            ["breaking:type:POST /o:response.f"]
        );
        // … and accepting null in a request breaks nobody.
        assert!(
            check(
                json!({ "type": "string" }),
                json!({ "type": ["string", "null"] }),
                false
            )
            .is_empty()
        );
        // Documented enum variants (oneOf of consts).
        assert_eq!(
            check(
                json!({ "oneOf": [{ "const": "a" }, { "const": "b" }] }),
                json!({ "oneOf": [{ "const": "a" }] }),
                false
            ),
            ["breaking:enum:POST /o:body.f"]
        );
        // A tagged enum with data: not analysed, but a change is reported.
        let tagged = |t: &str| {
            json!({ "oneOf": [
                { "type": "object", "properties": { "card": { "type": t } } },
                { "type": "object", "properties": { "iban": { "type": "string" } } },
            ]})
        };
        assert_eq!(
            check(tagged("string"), tagged("integer"), false),
            ["breaking:review:POST /o:body.f"]
        );
        assert!(check(tagged("string"), tagged("string"), false).is_empty());
        // A description change alone is no change.
        let mut described = tagged("string");
        described["description"] = json!("how to pay");
        assert!(check(tagged("string"), described, false).is_empty());
        // … but a property *named* `title` is part of the contract.
        let titled = |t: &str| {
            json!({ "oneOf": [
                { "type": "object", "properties": { "title": { "type": t } } },
                { "type": "null" }, { "type": "string" },
            ]})
        };
        assert_eq!(
            check(titled("string"), titled("integer"), false),
            ["breaking:review:POST /o:body.f"]
        );
        // integer → number accepts more in a request, breaks a response.
        assert_eq!(
            check(
                json!({ "type": "integer" }),
                json!({ "type": "number" }),
                false
            ),
            ["compatible:type:POST /o:body.f"]
        );
        assert_eq!(
            check(
                json!({ "type": "integer" }),
                json!({ "type": "number" }),
                true
            ),
            ["breaking:type:POST /o:response.f"]
        );
    }

    #[test]
    fn openapi_missing_on_one_side() {
        let r = vec![route("GET", "/a", authenticated())];
        let with = with_doc(r.clone(), json!({}), json!({}));
        assert_eq!(
            ids(&diff(&with, &snap(r.clone()))),
            ["breaking:openapi:document"]
        );
        assert_eq!(
            ids(&diff(&snap(r.clone()), &with)),
            ["compatible:openapi:document"]
        );
    }

    #[test]
    fn check_counts_only_unaccepted_widening_and_breaking() {
        let changes = one_route(
            route("GET", "/a", roles(&["admin"])),
            route("GET", "/a", public()),
        );
        let mut report = Report {
            changes,
            accept: BTreeMap::new(),
        };
        assert_eq!(report.failing(), 1);
        // The id alone (an older form) accepts nothing and says what to write.
        report
            .accept
            .insert("security:public:GET /a".into(), "old form".into());
        assert_eq!(report.failing(), 1);
        assert!(
            report
                .text("b")
                .contains("without its digest, so it accepts nothing"),
            "{}",
            report.text("b")
        );
        report.accept.clear();
        let key = report.changes[0].key();
        assert!(key.starts_with("security:public:GET /a#"), "{key}");
        report
            .accept
            .insert(key, "status page for the load balancer".into());
        report
            .accept
            .insert("breaking:removed:GET /z".into(), "old".into());
        assert_eq!(report.failing(), 0);
        assert_eq!(report.unused(), ["breaking:removed:GET /z"]);
        let text = report.text("api-baseline.json");
        assert!(text.contains("accepted: status page"), "{text}");
        assert!(text.contains("matches no change"), "{text}");
        let j = report.json("api-baseline.json");
        assert_eq!(j["failing"], 0);
        assert_eq!(j["changes"][0]["fails_check"], false);
        // A tightened change never fails.
        let tightened = Report {
            changes: one_route(
                route("GET", "/a", public()),
                route("GET", "/a", authenticated()),
            ),
            accept: BTreeMap::new(),
        };
        assert_eq!(tightened.failing(), 0);
    }

    /// R2-K05: a key whose change is gone is stale and fails `--check`, so
    /// it cannot accept the same change again when it comes back.
    #[test]
    fn stale_accept_keys_fail_the_check() {
        let removed = |audited: bool| {
            let mut r = route("POST", "/x", authenticated());
            r["audited"] = json!(audited);
            r
        };
        let changes = one_route(removed(true), removed(false));
        let key = changes[0].key();
        let accept: BTreeMap<String, String> = [(key.clone(), "reviewed".to_string())].into();
        let accepted = Report {
            changes: changes.clone(),
            accept: accept.clone(),
        };
        assert!(!accepted.fails_check());
        // `#[audited]` added back: the key matches nothing and must go.
        let back = Report {
            changes: one_route(removed(true), removed(true)),
            accept,
        };
        assert!(back.fails_check());
        assert!(
            back.text("b").contains("stale (fails --check)"),
            "{}",
            back.text("b")
        );
        assert_eq!(back.json("b")["fails_check"], true);
        // Removed again later: the same key would match.
        assert_eq!(one_route(removed(true), removed(false))[0].key(), key);
    }

    /// An acceptance covers the reviewed values only: widening the same
    /// endpoint further fails again.
    #[test]
    fn an_acceptance_does_not_cover_a_wider_change() {
        let old = route("GET", "/x", roles(&["admin"]));
        let reviewed = one_route(old.clone(), route("GET", "/x", roles(&["admin", "clerk"])));
        let wider = one_route(old, route("GET", "/x", roles(&["admin", "clerk", "guest"])));
        assert_eq!(reviewed[0].id, wider[0].id);
        assert_ne!(reviewed[0].key(), wider[0].key());
        let accept: BTreeMap<String, String> =
            [(reviewed[0].key(), "clerks need it".to_string())].into();
        let ok = Report {
            changes: reviewed,
            accept: accept.clone(),
        };
        assert_eq!(ok.failing(), 0);
        let again = Report {
            changes: wider,
            accept,
        };
        assert_eq!(again.failing(), 1);
    }

    /// R2-K01: the digest has 128 bits, and a key with the old 32-bit digest
    /// accepts nothing and says so.
    #[test]
    fn accept_keys_carry_128_bits_and_old_short_keys_are_refused() {
        let changes = one_route(
            route("GET", "/a", roles(&["admin"])),
            route("GET", "/a", public()),
        );
        let key = changes[0].key();
        let (id, digest) = key.rsplit_once('#').unwrap();
        assert_eq!(digest.len(), 32, "{key}");
        let short = format!("{id}#{}", &digest[..8]);
        let report = Report {
            changes,
            accept: [(short.clone(), "reviewed long ago".to_string())].into(),
        };
        assert_eq!(report.failing(), 1);
        assert_eq!(report.unused(), [short.as_str()]);
        let text = report.text("b");
        assert!(text.contains("short 32-bit digest"), "{text}");
        assert!(text.contains(&key), "{text}");
    }

    /// Text from a baseline reaches the terminal escaped and on one line.
    #[test]
    fn the_text_report_escapes_what_the_snapshots_hold() {
        let old = snap(vec![route(
            "GET",
            "/x\u{1b}]0;t\u{7}\nFORGED",
            authenticated(),
        )]);
        let report = Report {
            changes: diff(&old, &snap(vec![])),
            accept: [("k\u{1b}[2J\nFORGED".to_string(), "r".to_string())].into(),
        };
        let text = report.text("base\u{1b}[31m");
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "{text}"
        );
        assert!(text.contains("\\u{1b}"), "{text}");
        assert!(
            !text.lines().any(|l| l.trim_start().starts_with("FORGED")),
            "{text}"
        );
    }

    #[test]
    fn a_tool_that_stops_being_read_only_is_a_security_change() {
        let mut old = snap(vec![]);
        old["tools"] = json!([{ "name": "notes", "access": roles(&["agent"]),
                               "read_only": true, "destructive": false }]);
        let mut new = old.clone();
        new["tools"][0]["read_only"] = json!(false);
        assert_eq!(ids(&diff(&old, &new)), ["security:writes:tool notes"]);
        assert!(diff(&new, &old).is_empty());
    }

    #[test]
    fn accepted_ignores_blank_reasons_and_reports_errors() {
        let a = accepted(&json!({ "accept": { "x": "why", "y": " " } })).unwrap();
        assert_eq!(a.len(), 1);
        assert!(accepted(&json!({ "error": "bad" })).is_err());
    }

    #[test]
    fn snapshot_is_sorted_and_checked() {
        let report = json!({
            "routes": [
                { "method": "POST", "path": "/b", "access": public(), "handler": "h", "summary": "x" },
                { "method": "GET", "path": "/a", "access": public(), "handler": "h" },
            ],
            "tools": [], "openapi": { "error": "no" },
        });
        let s = snapshot(&report, "prod");
        assert_eq!(s["routes"][0]["path"], "/a");
        assert!(s["routes"][1].get("summary").is_none());
        assert!(s.get("openapi").is_none());
        assert!(check_snapshot(&s, "f.json").is_ok());
        assert!(check_snapshot(&json!({}), "f.json").is_err());
        assert!(check_snapshot(&json!({ MARKER: 2 }), "f.json").is_err());
    }

    /// The baseline's `profile` comes from a committed file: the note
    /// writes control and bidi characters in it as visible escapes, and
    /// the JSON report writes C1 controls, DEL and bidi marks (which JSON
    /// allows raw) as `\u` escapes.
    #[test]
    fn baseline_strings_reach_the_terminal_escaped() {
        let old = json!({"profile": "prod\u{1b}]0;T\u{7}\u{202e}"});
        let note = profile_note("base\u{9b}.json", &old, "dev").unwrap();
        for c in ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'] {
            assert!(!note.contains(c), "{note:?}");
        }
        assert!(note.contains("prod\\u{1b}]0;T\\u{7}\\u{202e}"), "{note}");
        assert!(profile_note("b", &json!({"profile": "dev"}), "dev").is_none());

        let report = Report {
            changes: vec![],
            accept: BTreeMap::from([(
                "x\u{9b}\u{202e}\u{7f}\u{2028}".to_string(),
                "r".to_string(),
            )]),
        };
        let text = json_text(&report.json("b\u{1b}\u{85}")).unwrap();
        for c in [
            '\u{1b}', '\u{9b}', '\u{202e}', '\u{7f}', '\u{85}', '\u{2028}',
        ] {
            assert!(!text.contains(c), "{text:?}");
        }
        assert!(text.contains("\\u009b\\u202e\\u007f\\u2028"), "{text}");
        let back: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, report.json("b\u{1b}\u{85}"));
    }
}

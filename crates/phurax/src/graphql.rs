//! GraphQL (feature `graphql`): queries and mutations from `#[graphql]`
//! impl blocks, with the same deny-by-default access rules as endpoints.
//!
//! ```ignore
//! #[derive(Serialize, Deserialize, JsonSchema)]
//! struct Book { id: i64, title: String, author: Option<String> }
//!
//! #[graphql]
//! impl Library {
//!     /// All books.
//!     #[query]
//!     #[permit_all]
//!     async fn books(&self, first: Option<i32>) -> Result<Vec<Book>> { … }
//!
//!     #[mutation]
//!     #[roles_allowed("librarian")]
//!     async fn add_book(&self, title: String, user: Principal) -> Result<Book> { … }
//! }
//! ```
//!
//! The schema follows the Rust types: objects and input objects from
//! structs (`#[derive(JsonSchema)]`), enums from unit enums, `Int` for
//! integers up to 32 bits, the scalar `Long` for wider ones, and the scalar
//! `JSON` for what GraphQL cannot express (maps, data-carrying enums).
//! Names are the JSON names (use `#[serde(rename_all = "camelCase")]` for the
//! GraphQL convention). Each root field's access rule is checked on every
//! call; a refused field is `null` with an `UNAUTHENTICATED` or `FORBIDDEN`
//! error.
//!
//! ```toml
//! [graphql]
//! path = "/graphql"
//! introspection = false   # default: on in dev/test, off in prod
//! max_depth = 12
//! max_complexity = 1000
//! max_query_bytes = 32768
//! max_root_fields = 20     # most root query fields (aliases included) per request
//! max_root_mutations = 10  # most root mutation fields (aliases included) per request
//! ```
//!
//! An alias runs a root field once more: `a: verifyCode(code: "1") b:
//! verifyCode(code: "2") …` would try many codes in one HTTP request, which
//! `http.rate_limit` counts once. A request with more root fields than
//! `max_root_fields` (queries) or `max_root_mutations` (mutations), aliases
//! and fragments included, is refused with `400` before any field runs.
//! Keep fields that guess secrets (codes, passwords) out of GraphQL or
//! rate-limit them in the service.
//!
//! A query with more than 64 brackets (`{`, `[`, `(`) open at once, outside
//! strings and comments, is refused with `400` before it is parsed: deeply
//! nested list or object values would otherwise exhaust the parser's stack.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Arc, OnceLock};

use async_graphql::dynamic::{
    Enum, Field, FieldFuture, FieldValue, InputObject, InputValue, Object, ResolverContext, Scalar,
    Schema, TypeRef,
};
use async_graphql::{ErrorExtensions, Name, Value as GqlValue};
use async_trait::async_trait;
use phurax_core::{Access, BoxFuture, Container, Error, Extension, Principal, Result};
use phurax_http::Router;
use phurax_http::body::Bytes;
use phurax_http::extract::Request;
use phurax_http::http::{HeaderMap, StatusCode, header};
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value};

/// A root field: a query or a mutation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Operation {
    /// `#[query]`: reads.
    Query,
    /// `#[mutation]`: changes; run one after the other within a request.
    Mutation,
}

/// The resolver of a root field, built from the component at start.
#[derive(Clone)]
pub struct Resolver(
    #[allow(clippy::type_complexity)]
    Arc<
        dyn Fn(Option<Principal>, __private::Args) -> BoxFuture<'static, Result<Value>>
            + Send
            + Sync,
    >,
);

impl Resolver {
    #[doc(hidden)]
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(Option<Principal>, __private::Args) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value>> + Send + 'static,
    {
        Self(Arc::new(move |p, a| Box::pin(f(p, a))))
    }
}

/// A root field registered by `#[graphql]`.
pub struct FieldRegistration {
    /// Field name (the method name, or `name = "…"`).
    pub name: &'static str,
    /// Query or mutation.
    pub operation: Operation,
    /// Doc comment.
    pub description: Option<&'static str>,
    /// Access rule, checked on every call.
    pub access: Access,
    /// Argument names and their JSON schemas, in order.
    pub args: fn() -> Vec<(&'static str, Value)>,
    /// JSON schema of the result.
    pub output: fn() -> Value,
    /// `Type::method`, for logs.
    pub handler: &'static str,
    /// Builds the resolver from the container.
    pub build: for<'a> fn(&'a Arc<Container>) -> BoxFuture<'a, Result<Resolver>>,
}

inventory::collect!(FieldRegistration);

/// All registered root fields, by name.
pub fn fields() -> Vec<&'static FieldRegistration> {
    let mut all: Vec<_> = inventory::iter::<FieldRegistration>.into_iter().collect();
    all.sort_by_key(|f| (f.operation == Operation::Mutation, f.name));
    all
}

#[doc(hidden)]
pub mod __private {
    use phurax_core::{Error, Result};
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    pub use serde_json::Value;

    /// The JSON schema of `T`.
    pub fn schema_for<T: schemars::JsonSchema>() -> Value {
        let mut schema = serde_json::to_value(schemars::schema_for!(T)).unwrap_or_default();
        if let Some(o) = schema.as_object_mut() {
            o.remove("$schema");
        }
        schema
    }

    /// The arguments of one call.
    pub struct Args(pub(crate) serde_json::Map<String, Value>);

    impl Args {
        /// Takes argument `name` as `T` (missing ones are `null`).
        pub fn take<T: DeserializeOwned>(&mut self, name: &str) -> Result<T> {
            let value = self.0.remove(name).unwrap_or(Value::Null);
            serde_json::from_value(value)
                .map_err(|e| Error::bad_request(format!("invalid argument `{name}`: {e}")))
        }
    }

    /// The result as JSON.
    pub fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Value> {
        serde_json::to_value(value).map_err(Error::internal)
    }
}

// ----------------------------------------------------------------- config

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GraphqlConfig {
    path: String,
    introspection: Option<bool>,
    max_depth: usize,
    max_complexity: usize,
    max_query_bytes: usize,
    max_root_fields: usize,
    max_root_mutations: usize,
}

impl Default for GraphqlConfig {
    fn default() -> Self {
        Self {
            path: "/graphql".into(),
            introspection: None,
            max_depth: 12,
            max_complexity: 1000,
            max_query_bytes: 32 * 1024,
            max_root_fields: 20,
            max_root_mutations: 10,
        }
    }
}

// ------------------------------------------------------------------ types

/// A GraphQL type for a JSON schema.
#[derive(Clone, Debug, PartialEq)]
enum Ty {
    Named {
        name: String,
        kind: Kind,
        nullable: bool,
    },
    List {
        item: Box<Ty>,
        nullable: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Scalar,
    Enum,
    Object,
}

impl Ty {
    fn leaf(name: &str, nullable: bool) -> Self {
        Ty::Named {
            name: name.into(),
            kind: Kind::Scalar,
            nullable,
        }
    }

    fn json() -> Self {
        Self::leaf("JSON", true)
    }

    fn nullable(mut self) -> Self {
        match &mut self {
            Ty::Named { nullable, .. } | Ty::List { nullable, .. } => *nullable = true,
        }
        self
    }

    fn type_ref(&self) -> TypeRef {
        let (inner, nullable) = match self {
            Ty::Named { name, nullable, .. } => (TypeRef::Named(name.clone().into()), *nullable),
            Ty::List { item, nullable } => (TypeRef::List(Box::new(item.type_ref())), *nullable),
        };
        if nullable {
            inner
        } else {
            TypeRef::NonNull(Box::new(inner))
        }
    }
}

/// `true` for a GraphQL name that is not reserved.
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with("__")
}

const BUILT_IN: [&str; 9] = [
    "String", "Int", "Float", "Boolean", "ID", "Long", "JSON", "Query", "Mutation",
];

/// Turns JSON schemas into GraphQL types.
#[derive(Default)]
struct Types {
    /// Name → (schema it came from, input?), for conflicts.
    seen: HashMap<String, (Value, bool)>,
    objects: BTreeMap<String, Object>,
    inputs: BTreeMap<String, InputObject>,
    enums: BTreeMap<String, Enum>,
}

/// One schema with the `$defs` of the document it came from.
struct Doc<'a> {
    root: &'a Value,
    defs: Option<&'a Map<String, Value>>,
}

impl<'a> Doc<'a> {
    fn new(root: &'a Value) -> Self {
        Self {
            root,
            defs: root.get("$defs").and_then(Value::as_object),
        }
    }

    /// The schema a `$ref` points to, with its name.
    fn resolve(&self, reference: &str) -> Option<(&'a Value, Option<String>)> {
        if reference == "#" {
            let name = self.root.get("title").and_then(Value::as_str);
            return Some((self.root, name.map(str::to_string)));
        }
        let name = reference.strip_prefix("#/$defs/")?;
        Some((self.defs?.get(name)?, Some(name.to_string())))
    }
}

fn is_null_schema(s: &Value) -> bool {
    s.get("type").and_then(Value::as_str) == Some("null")
}

impl Types {
    /// The type of `schema`; `name` names it when it becomes an object,
    /// input object or enum.
    fn ty(&mut self, doc: &Doc, schema: &Value, input: bool, name: Option<&str>) -> Result<Ty> {
        let Some(obj) = schema.as_object() else {
            return Ok(Ty::json());
        };
        // Nullable forms: `"type": ["x", "null"]`, `anyOf: [X, {"type": "null"}]`.
        for key in ["anyOf", "oneOf"] {
            if let Some(alts) = obj.get(key).and_then(Value::as_array)
                && alts.len() == 2
                && let Some(i) = alts.iter().position(is_null_schema)
            {
                return Ok(self.ty(doc, &alts[1 - i], input, name)?.nullable());
            }
        }
        if let Some(reference) = obj.get("$ref").and_then(Value::as_str) {
            let Some((target, target_name)) = doc.resolve(reference) else {
                return Ok(Ty::json());
            };
            return self.ty(doc, target, input, target_name.as_deref().or(name));
        }
        let (kind, nullable) = match obj.get("type") {
            Some(Value::String(t)) => (t.as_str(), false),
            Some(Value::Array(ts)) => {
                let others: Vec<_> = ts
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|t| *t != "null")
                    .collect();
                match others.as_slice() {
                    [one] => (*one, others.len() < ts.len()),
                    _ => return Ok(Ty::json()),
                }
            }
            _ => return Ok(Ty::json()),
        };
        let title = obj.get("title").and_then(Value::as_str);
        let name = name.or(title);
        let ty = match kind {
            "string" => match (obj.get("enum").and_then(Value::as_array), name) {
                (Some(values), Some(name)) if valid_name(name) => {
                    self.enumeration(name, schema, values)?
                }
                _ => Ty::leaf("String", false),
            },
            "integer" => {
                let small = matches!(
                    obj.get("format").and_then(Value::as_str),
                    Some("int8" | "int16" | "int32" | "uint8" | "uint16")
                );
                Ty::leaf(if small { "Int" } else { "Long" }, false)
            }
            "number" => Ty::leaf("Float", false),
            "boolean" => Ty::leaf("Boolean", false),
            "array" => match obj.get("items") {
                Some(items) if items.is_object() => Ty::List {
                    item: Box::new(self.ty(doc, items, input, None)?),
                    nullable: false,
                },
                _ => Ty::json(),
            },
            "object" => match (obj.get("properties").and_then(Value::as_object), name) {
                (Some(props), Some(name)) if !props.is_empty() => {
                    self.object(doc, name, schema, props, input)?
                }
                _ => Ty::json(),
            },
            _ => Ty::json(),
        };
        Ok(if nullable { ty.nullable() } else { ty })
    }

    /// Records `name` for `schema`; `false` when it is known already.
    fn claim(&mut self, name: &str, schema: &Value, input: bool) -> Result<bool> {
        // A type is the same whether it is a document's root or one of its
        // `$defs`: compare without the document parts.
        let mut schema = schema.clone();
        if let Some(o) = schema.as_object_mut() {
            o.remove("title");
            o.remove("$defs");
        }
        let schema = &schema;
        if !valid_name(name) || BUILT_IN.contains(&name) {
            return Err(Error::config(format!(
                "graphql: the type name `{name}` is not allowed (letters, digits and `_`; not a \
                 built-in name): rename the Rust type or use #[schemars(rename = \"…\")]"
            )));
        }
        match self.seen.get(name) {
            Some((known, was_input)) if known == schema && *was_input == input => Ok(false),
            Some(_) => Err(Error::config(format!(
                "graphql: two different types are named `{name}`: rename one with \
                 #[schemars(rename = \"…\")]"
            ))),
            None => {
                self.seen.insert(name.to_string(), (schema.clone(), input));
                Ok(true)
            }
        }
    }

    fn enumeration(&mut self, name: &str, schema: &Value, values: &[Value]) -> Result<Ty> {
        let items: Option<Vec<&str>> = values
            .iter()
            .map(|v| v.as_str().filter(|s| valid_name(s)))
            .collect();
        let Some(items) = items else {
            return Ok(Ty::leaf("String", false));
        };
        // Enums serve as input and output: one name for both.
        if self.claim(name, schema, false)? {
            let mut e = Enum::new(name).items(items);
            if let Some(d) = schema.get("description").and_then(Value::as_str) {
                e = e.description(d);
            }
            self.enums.insert(name.to_string(), e);
        }
        Ok(Ty::Named {
            name: name.to_string(),
            kind: Kind::Enum,
            nullable: false,
        })
    }

    fn object(
        &mut self,
        doc: &Doc,
        name: &str,
        schema: &Value,
        props: &Map<String, Value>,
        input: bool,
    ) -> Result<Ty> {
        let type_name = if input {
            format!("{name}Input")
        } else {
            name.to_string()
        };
        let ty = Ty::Named {
            name: type_name.clone(),
            kind: Kind::Object,
            nullable: false,
        };
        if !self.claim(&type_name, schema, input)? {
            return Ok(ty);
        }
        let required: Vec<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|r| r.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let description = schema.get("description").and_then(Value::as_str);
        let mut fields = Vec::new();
        for (field, field_schema) in props {
            if !valid_name(field) {
                return Err(Error::config(format!(
                    "graphql: field `{field}` of `{name}` is not a GraphQL name: rename it with \
                     #[serde(rename = \"…\")]"
                )));
            }
            let mut fty = self.ty(doc, field_schema, input, None)?;
            if !required.contains(&field.as_str()) {
                fty = fty.nullable();
            }
            let fdesc = field_schema.get("description").and_then(Value::as_str);
            fields.push((field.clone(), fty, fdesc.map(str::to_string)));
        }
        if input {
            let mut o = InputObject::new(&type_name);
            if let Some(d) = description {
                o = o.description(d);
            }
            for (field, fty, fdesc) in fields {
                let mut v = InputValue::new(field, fty.type_ref());
                if let Some(d) = fdesc {
                    v = v.description(d);
                }
                o = o.field(v);
            }
            self.inputs.insert(type_name, o);
        } else {
            let mut o = Object::new(&type_name);
            if let Some(d) = description {
                o = o.description(d);
            }
            for (field, fty, fdesc) in fields {
                let key = field.clone();
                let resolved = fty.clone();
                let mut f = Field::new(field, fty.type_ref(), move |ctx: ResolverContext| {
                    let key = key.clone();
                    let ty = resolved.clone();
                    FieldFuture::new(async move {
                        let parent = ctx.parent_value.try_downcast_ref::<Value>()?;
                        let value = parent.get(&key).cloned().unwrap_or(Value::Null);
                        output(value, &ty)
                    })
                });
                if let Some(d) = fdesc {
                    f = f.description(d);
                }
                o = o.field(f);
            }
            self.objects.insert(type_name, o);
        }
        Ok(ty)
    }
}

/// The field value for `value` of type `ty`.
fn output(value: Value, ty: &Ty) -> async_graphql::Result<Option<FieldValue<'static>>> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(match ty {
        Ty::Named {
            kind: Kind::Object, ..
        } => FieldValue::owned_any(value),
        Ty::Named {
            kind: Kind::Enum, ..
        } => match value {
            Value::String(s) => FieldValue::value(GqlValue::Enum(Name::new(s))),
            _ => return Err("invalid enum value".into()),
        },
        Ty::Named { .. } => FieldValue::value(GqlValue::from_json(value)?),
        Ty::List { item, .. } => {
            let Value::Array(items) = value else {
                return Err("a list was expected".into());
            };
            let mut list = Vec::with_capacity(items.len());
            for v in items {
                list.push(output(v, item)?.unwrap_or(FieldValue::NULL));
            }
            FieldValue::list(list)
        }
    }))
}

/// Distinct refused fields listed in the one `graphql.refused` audit event of
/// a request; the count covers all of them.
const MAX_REFUSED_LISTED: usize = 16;

/// The fields refused during one request. One query can name a protected
/// field hundreds of times (aliases), so the refusals are collected and
/// audited once per request, not once per field.
#[derive(Default)]
struct Refused(std::sync::Mutex<RefusedFields>);

#[derive(Default)]
struct RefusedFields {
    count: usize,
    fields: std::collections::BTreeSet<(&'static str, &'static str)>,
}

impl Refused {
    fn record(&self, field: &'static str, code: &'static str) {
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        r.count += 1;
        if r.fields.len() < MAX_REFUSED_LISTED {
            r.fields.insert((field, code));
        }
    }

    /// One audit event for the request, if anything was refused.
    fn audit(&self) {
        let r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if r.count == 0 {
            return;
        }
        let fields = r
            .fields
            .iter()
            .map(|(field, code)| format!("{field} ({code})"))
            .collect::<Vec<_>>()
            .join(", ");
        let count = r.count;
        tracing::warn!(target: "phurax::audit", action = "graphql.refused", fields, count, "graphql fields refused");
    }
}

/// A Phurax error as a GraphQL error: server errors are logged and only
/// their id is sent; refusals go to the request's [`Refused`].
fn to_graphql_error(
    e: Error,
    field: &'static str,
    refused: Option<&Arc<Refused>>,
) -> async_graphql::Error {
    let code = match e.status().as_u16() {
        400 => "BAD_REQUEST",
        401 => "UNAUTHENTICATED",
        403 => "FORBIDDEN",
        404 => "NOT_FOUND",
        409 => "CONFLICT",
        412 | 428 => "PRECONDITION_FAILED",
        413 => "PAYLOAD_TOO_LARGE",
        422 => "VALIDATION_FAILED",
        429 => "TOO_MANY_REQUESTS",
        503 => "UNAVAILABLE",
        _ => "INTERNAL_SERVER_ERROR",
    };
    if matches!(code, "UNAUTHENTICATED" | "FORBIDDEN") {
        match refused {
            Some(refused) => refused.record(field, code),
            None => {
                tracing::warn!(target: "phurax::audit", action = "graphql.refused", fields = field, count = 1, "graphql fields refused");
            }
        }
    }
    let problem = e.into_problem();
    let message = problem.detail.clone().unwrap_or(problem.title.clone());
    async_graphql::Error::new(message).extend_with(|_, ext| {
        ext.set("code", code);
        if let Some(id) = &problem.error_id {
            ext.set("errorId", id.as_str());
        }
        if !problem.errors.is_empty()
            && let Ok(errors) = serde_json::to_value(&problem.errors)
            && let Ok(errors) = GqlValue::from_json(errors)
        {
            ext.set("errors", errors);
        }
    })
}

// ----------------------------------------------------------------- schema

struct State {
    schema: OnceLock<Schema>,
    resolvers: OnceLock<Vec<Resolver>>,
    max_query_bytes: usize,
    /// Most root query fields per request (aliases included).
    max_root_fields: usize,
    /// Most root mutation fields per request (aliases included).
    max_root_mutations: usize,
    /// `#[middleware(global)]`, around every request to the endpoint.
    middleware: phurax_web::middleware::GlobalChain,
}

fn build_schema(cfg: &GraphqlConfig, prod: bool, state: &Arc<State>) -> Result<Schema> {
    let all = fields();
    let mut types = Types::default();
    let mut query = Object::new("Query");
    let mut mutation = Object::new("Mutation");
    let (mut queries, mut mutations) = (0, 0);
    let mut names = HashMap::new();
    for (index, reg) in all.iter().enumerate() {
        if !valid_name(reg.name) {
            return Err(Error::config(format!(
                "graphql: `{}` ({}) is not a GraphQL field name",
                reg.name, reg.handler
            )));
        }
        if let Some(other) = names.insert((reg.operation, reg.name), reg.handler) {
            return Err(Error::config(format!(
                "graphql: {} and {} both define `{}`: rename one with name = \"…\"",
                other, reg.handler, reg.name
            )));
        }
        let output_schema = (reg.output)();
        let out = types.ty(&Doc::new(&output_schema), &output_schema, false, None)?;
        let arg_names: Vec<&'static str> = (reg.args)().iter().map(|(n, _)| *n).collect();
        let state = state.clone();
        let access = reg.access;
        let name = reg.name;
        let resolved = out.clone();
        let mut field = Field::new(name, out.type_ref(), move |ctx: ResolverContext| {
            let state = state.clone();
            let ty = resolved.clone();
            let arg_names = arg_names.clone();
            FieldFuture::new(async move {
                let principal = ctx.data_opt::<Principal>().cloned();
                if let Err(e) = access.check(principal.as_ref()) {
                    return Err(to_graphql_error(e, name, ctx.data_opt::<Arc<Refused>>()));
                }
                let mut args = Map::new();
                for arg in &arg_names {
                    if let Some(v) = ctx.args.get(arg) {
                        args.insert((*arg).to_string(), v.as_value().clone().into_json()?);
                    }
                }
                let resolver = state
                    .resolvers
                    .get()
                    .and_then(|r| r.get(index))
                    .ok_or_else(|| async_graphql::Error::new("the application is starting"))?;
                let value = (resolver.0)(principal, __private::Args(args))
                    .await
                    .map_err(|e| to_graphql_error(e, name, ctx.data_opt::<Arc<Refused>>()))?;
                output(value, &ty)
            })
        });
        for (arg, schema) in (reg.args)() {
            if !valid_name(arg) {
                return Err(Error::config(format!(
                    "graphql: argument `{arg}` of {} is not a GraphQL name",
                    reg.handler
                )));
            }
            let ty = types.ty(&Doc::new(&schema), &schema, true, None)?;
            field = field.argument(InputValue::new(arg, ty.type_ref()));
        }
        if let Some(d) = reg.description {
            field = field.description(d);
        }
        match reg.operation {
            Operation::Query => {
                query = query.field(field);
                queries += 1;
            }
            Operation::Mutation => {
                mutation = mutation.field(field);
                mutations += 1;
            }
        }
    }
    if queries == 0 {
        return Err(Error::config(
            "graphql: a schema needs at least one #[query] (mutations alone are not a schema)",
        ));
    }
    let mut builder = Schema::build("Query", (mutations > 0).then_some("Mutation"), None)
        .register(query)
        .register(
            Scalar::new("Long")
                .description("A 64-bit integer.")
                .validator(|v| matches!(v, GqlValue::Number(n) if n.is_i64() || n.is_u64())),
        )
        .register(Scalar::new("JSON").description("Any JSON value."))
        .limit_depth(cfg.max_depth)
        .limit_complexity(cfg.max_complexity)
        .limit_recursive_depth(32)
        .limit_directives(16);
    if mutations > 0 {
        builder = builder.register(mutation);
    }
    for (_, o) in std::mem::take(&mut types.objects) {
        builder = builder.register(o);
    }
    for (_, o) in std::mem::take(&mut types.inputs) {
        builder = builder.register(o);
    }
    for (_, e) in std::mem::take(&mut types.enums) {
        builder = builder.register(e);
    }
    if !cfg.introspection.unwrap_or(!prod) {
        builder = builder.disable_introspection().disable_suggestions();
    }
    builder
        .finish()
        .map_err(|e| Error::config(format!("graphql: {e}")))
}

/// The schema in SDL, for `cargo-phurax` and the Dev UI.
pub fn sdl(container: &Container) -> Option<String> {
    container.try_get::<GraphqlSdl>().map(|s| s.0.clone())
}

/// The schema in SDL, kept for the Dev UI.
#[derive(Clone)]
pub struct GraphqlSdl(pub String);

// ---------------------------------------------------------------- request

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphqlRequest {
    query: String,
    #[serde(default)]
    variables: Option<Value>,
    #[serde(default)]
    operation_name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    extensions: Option<Value>,
}

fn bad(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({ "errors": [{ "message": message }] });
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

/// The body limit when the hardening layer set none (`http.max_body_bytes`
/// sets it on every request): its default.
const DEFAULT_MAX_BODY: usize = 1024 * 1024;

async fn handle(state: Arc<State>, req: Request) -> Response {
    // Only JSON: a cross-site form or `text/plain` post cannot reach a
    // mutation with the user's cookies (it would need a CORS preflight).
    if !is_json(req.headers()) {
        return bad(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "send the request as application/json",
        );
    }
    let principal = req.extensions().get::<Principal>().cloned();
    // `http.max_body_bytes`, also for chunked bodies without Content-Length
    // (the hardening layer can only refuse a declared length up front).
    let max = req
        .extensions()
        .get::<phurax_web::hardening::MaxBodyBytes>()
        .map_or(DEFAULT_MAX_BODY, |m| m.0);
    let body = match phurax_http::body::to_bytes(req.into_body(), max).await {
        Ok(b) => b,
        Err(_) => {
            return bad(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("the request body is larger than {max} bytes (http.max_body_bytes)"),
            );
        }
    };
    execute(&state, principal, &body).await
}

async fn execute(state: &State, principal: Option<Principal>, body: &Bytes) -> Response {
    if body.first() == Some(&b'[') {
        return bad(
            StatusCode::BAD_REQUEST,
            "batched requests are not supported",
        );
    }
    let request: GraphqlRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => {
            return bad(
                StatusCode::BAD_REQUEST,
                "expected {\"query\": …, \"variables\": …, \"operationName\": …}",
            );
        }
    };
    if request.query.len() > state.max_query_bytes {
        return bad(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the query exceeds graphql.max_query_bytes",
        );
    }
    // Before anything parses it (`root_fields`, the executor).
    if too_deep(&request.query) {
        tracing::warn!(target: "phurax::audit", action = "graphql.refused", "graphql request nested too deeply refused");
        return bad(
            StatusCode::BAD_REQUEST,
            &format!("the query nests more than {MAX_NESTING} levels of brackets"),
        );
    }
    let Some(schema) = state.schema.get() else {
        return bad(
            StatusCode::SERVICE_UNAVAILABLE,
            "the application is starting",
        );
    };
    if let Some((ty, count)) = root_fields(&request.query, request.operation_name.as_deref())
        && let Err(message) = check_root_fields(ty, count, state)
    {
        tracing::warn!(target: "phurax::audit", action = "graphql.refused", count, "graphql request with too many root fields refused");
        return bad(StatusCode::BAD_REQUEST, &message);
    }
    let mut gql = async_graphql::Request::new(request.query);
    if let Some(vars) = request.variables.filter(|v| !v.is_null()) {
        gql = gql.variables(async_graphql::Variables::from_json(vars));
    }
    if let Some(op) = request.operation_name {
        gql = gql.operation_name(op);
    }
    if let Some(p) = principal {
        gql = gql.data(p);
    }
    let refused = Arc::new(Refused::default());
    gql = gql.data(refused.clone());
    let response = schema.execute(gql).await;
    refused.audit();
    let body = serde_json::to_vec(&response).unwrap_or_default();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// The most `{`, `[` and `(` open at once in a query. The parser recurses
/// once per nested list or object value without a limit of its own, so a
/// few kilobytes of `[[[…` would overflow the worker's stack and abort the
/// process; deeper queries are refused before they are parsed. Well above
/// what `max_depth` lets through.
const MAX_NESTING: usize = 64;

/// Whether more than [`MAX_NESTING`] brackets are open at some point of the
/// query, in one pass over its text: brackets in strings, block strings and
/// comments do not count.
fn too_deep(query: &str) -> bool {
    let b = query.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            // A comment, to the end of the line.
            b'#' => {
                while i < b.len() && !matches!(b[i], b'\n' | b'\r') {
                    i += 1;
                }
                continue;
            }
            // A block string: `\"""` is its only escape. Without its closing
            // quotes the parser reads `""` and then a one-line string from
            // the third quote, so this check does too.
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                let mut end = i + 3;
                while end < b.len() && !b[end..].starts_with(b"\"\"\"") {
                    end += if b[end..].starts_with(b"\\\"\"\"") {
                        4
                    } else {
                        1
                    };
                }
                i = if end < b.len() { end + 3 } else { i + 2 };
                continue;
            }
            // A string: one line, `\` escapes the next character.
            b'"' => {
                i += 1;
                while i < b.len() && !matches!(b[i], b'"' | b'\n' | b'\r') {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                continue;
            }
            b'{' | b'[' | b'(' => {
                depth += 1;
                if depth > MAX_NESTING {
                    return true;
                }
            }
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    false
}

/// Refuses more root fields than the limit of the operation's type.
fn check_root_fields(
    ty: async_graphql::parser::types::OperationType,
    count: usize,
    state: &State,
) -> std::result::Result<(), String> {
    use async_graphql::parser::types::OperationType;
    let (max, what, key) = match ty {
        OperationType::Mutation => (state.max_root_mutations, "mutation", "max_root_mutations"),
        _ => (state.max_root_fields, "query", "max_root_fields"),
    };
    if count > max {
        return Err(format!(
            "the {what} has {count} root fields (aliases included), more than the {max} allowed \
             (graphql.{key}): send fewer per request"
        ));
    }
    Ok(())
}

/// How many root fields the operation that runs selects, aliases, inline
/// fragments and fragment spreads included (`__typename` and other
/// introspection fields not counted), with its type. Without an operation
/// name, the largest operation of the document. `None` when the query does
/// not parse (the executor reports that).
fn root_fields(
    query: &str,
    operation_name: Option<&str>,
) -> Option<(async_graphql::parser::types::OperationType, usize)> {
    use async_graphql::parser::types::{DocumentOperations, Selection, SelectionSet};
    use async_graphql::parser::types::{FragmentDefinition, OperationType};
    use async_graphql::{Name, Positioned};

    type Fragments = HashMap<Name, Positioned<FragmentDefinition>>;

    fn count(
        set: &SelectionSet,
        fragments: &Fragments,
        memo: &mut HashMap<Name, usize>,
        visiting: &mut std::collections::HashSet<Name>,
    ) -> usize {
        let mut n = 0usize;
        for item in &set.items {
            n = n.saturating_add(match &item.node {
                Selection::Field(f) => usize::from(!f.node.name.node.starts_with("__")),
                Selection::InlineFragment(i) => {
                    count(&i.node.selection_set.node, fragments, memo, visiting)
                }
                Selection::FragmentSpread(s) => {
                    let name = &s.node.fragment_name.node;
                    if let Some(known) = memo.get(name) {
                        *known
                    } else if let Some(def) = fragments.get(name) {
                        // A cycle is invalid (the executor refuses it).
                        if !visiting.insert(name.clone()) {
                            0
                        } else {
                            let c = count(&def.node.selection_set.node, fragments, memo, visiting);
                            visiting.remove(name);
                            memo.insert(name.clone(), c);
                            c
                        }
                    } else {
                        0
                    }
                }
            });
        }
        n
    }

    let doc = async_graphql::parser::parse_query(query).ok()?;
    let mut memo = HashMap::new();
    let mut visiting = std::collections::HashSet::new();
    let mut best: Option<(OperationType, usize)> = None;
    let mut consider = |ty: OperationType, set: &SelectionSet| {
        let c = count(set, &doc.fragments, &mut memo, &mut visiting);
        if best.is_none_or(|(_, b)| c > b) {
            best = Some((ty, c));
        }
    };
    match &doc.operations {
        DocumentOperations::Single(op) => consider(op.node.ty, &op.node.selection_set.node),
        DocumentOperations::Multiple(ops) => {
            for (name, op) in ops {
                if operation_name.is_none_or(|wanted| wanted == name.as_str()) {
                    consider(op.node.ty, &op.node.selection_set.node);
                }
            }
        }
    }
    best
}

// -------------------------------------------------------------- extension

/// Serves the GraphQL endpoint when `#[graphql]` fields exist.
#[derive(Default)]
pub(crate) struct GraphqlExtension {
    state: OnceLock<Arc<State>>,
}

#[async_trait]
impl Extension for GraphqlExtension {
    fn name(&self) -> &'static str {
        "graphql"
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        if fields().is_empty() {
            return Ok(None);
        }
        let cfg: GraphqlConfig = container.config().get_section("graphql")?;
        if !cfg.path.starts_with('/') || cfg.path.starts_with("/q/") {
            return Err(Error::config(
                "graphql.path must start with `/` and not be under /q/",
            ));
        }
        if cfg.max_depth == 0
            || cfg.max_complexity == 0
            || cfg.max_query_bytes == 0
            || cfg.max_root_fields == 0
            || cfg.max_root_mutations == 0
        {
            return Err(Error::config(
                "graphql.max_depth, max_complexity, max_query_bytes, max_root_fields and \
                 max_root_mutations must be at least 1",
            ));
        }
        let state = Arc::new(State {
            schema: OnceLock::new(),
            resolvers: OnceLock::new(),
            max_query_bytes: cfg.max_query_bytes,
            max_root_fields: cfg.max_root_fields,
            max_root_mutations: cfg.max_root_mutations,
            middleware: Default::default(),
        });
        let prod = !container.config().profile().is_dev_or_test();
        let schema = build_schema(&cfg, prod, &state)?;
        container.insert(GraphqlSdl(schema.sdl()));
        let _ = state.schema.set(schema);
        let _ = self.state.set(state.clone());
        let chain = state.middleware.clone();
        let route = phurax_http::routing::post(move |req: Request| handle(state.clone(), req))
            .layer(phurax_http::middleware::from_fn(
                move |req: Request, next: phurax_http::middleware::Next| {
                    chain.clone().run(req, next)
                },
            ));
        Ok(Some(Router::new().route(&cfg.path, route)))
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let Some(state) = self.state.get() else {
            return Ok(());
        };
        state.middleware.resolve(container).await?;
        let mut resolvers = Vec::new();
        for reg in fields() {
            resolvers.push((reg.build)(container).await?);
        }
        let _ = state.resolvers.set(resolvers);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ty(schema: Value, input: bool) -> (Ty, Types) {
        let mut types = Types::default();
        let t = types.ty(&Doc::new(&schema), &schema, input, None).unwrap();
        (t, types)
    }

    #[test]
    fn json_schemas_become_graphql_types() {
        let schema = json!({
            "title": "Book",
            "type": "object",
            "properties": {
                "id": { "type": "integer", "format": "int64" },
                "pages": { "type": "integer", "format": "int32" },
                "title": { "type": "string" },
                "author": { "anyOf": [{ "$ref": "#/$defs/Author" }, { "type": "null" }] },
                "tags": { "type": "array", "items": { "type": "string" } },
                "status": { "$ref": "#/$defs/Status" },
                "extra": { "type": "object", "additionalProperties": true },
                "rating": { "type": ["number", "null"] }
            },
            "required": ["id", "pages", "title", "tags", "status", "extra"],
            "$defs": {
                "Author": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] },
                "Status": { "type": "string", "enum": ["draft", "published"] }
            }
        });
        let (t, types) = ty(schema.clone(), false);
        assert_eq!(t.type_ref().to_string(), "Book!");
        assert!(types.objects.contains_key("Book") && types.objects.contains_key("Author"));
        assert!(types.enums.contains_key("Status"));
        let (t, types) = ty(schema, true);
        assert_eq!(t.type_ref().to_string(), "BookInput!");
        assert!(types.inputs.contains_key("AuthorInput"));
        let (t, _) = ty(
            json!({ "type": ["integer", "null"], "format": "uint64" }),
            true,
        );
        assert_eq!(t.type_ref().to_string(), "Long");
        let (t, _) = ty(
            json!({ "type": "array", "items": { "type": "boolean" } }),
            false,
        );
        assert_eq!(t.type_ref().to_string(), "[Boolean!]!");
        let (t, _) = ty(json!(true), false);
        assert_eq!(t.type_ref().to_string(), "JSON");
    }

    #[test]
    fn names_are_checked() {
        let mut types = Types::default();
        let bad_field = json!({ "title": "X", "type": "object", "properties": { "a-b": { "type": "string" } } });
        assert!(
            types
                .ty(&Doc::new(&bad_field), &bad_field, false, None)
                .is_err()
        );
        let a = json!({ "title": "Same", "type": "object", "properties": { "a": { "type": "string" } } });
        let b = json!({ "title": "Same", "type": "object", "properties": { "b": { "type": "string" } } });
        let mut types = Types::default();
        types.ty(&Doc::new(&a), &a, false, None).unwrap();
        let err = types.ty(&Doc::new(&b), &b, false, None).unwrap_err();
        assert!(err.to_string().contains("two different types"), "{err}");
        let reserved = json!({ "title": "Query", "type": "object", "properties": { "a": { "type": "string" } } });
        let mut types = Types::default();
        assert!(
            types
                .ty(&Doc::new(&reserved), &reserved, false, None)
                .is_err()
        );
        assert!(valid_name("bookCount") && valid_name("_x"));
        assert!(!valid_name("__schema") && !valid_name("1a") && !valid_name("ä"));
    }

    #[test]
    fn values_follow_their_types() {
        let list = Ty::List {
            item: Box::new(Ty::Named {
                name: "Status".into(),
                kind: Kind::Enum,
                nullable: false,
            }),
            nullable: false,
        };
        let v = output(json!(["draft"]), &list).unwrap().unwrap();
        assert!(v.as_list().is_some());
        assert!(output(json!("x"), &list).is_err());
        assert!(output(Value::Null, &list).unwrap().is_none());
    }

    #[test]
    fn aliases_and_fragments_count_as_root_fields() {
        use async_graphql::parser::types::OperationType;
        let aliases: String = (0..30)
            .map(|i| format!("a{i}: verifyCode(code: \"MARKER{i}\") "))
            .collect();
        assert_eq!(
            root_fields(&format!("{{ {aliases} }}"), None),
            Some((OperationType::Query, 30))
        );
        assert_eq!(
            root_fields(&format!("mutation {{ {aliases} }}"), None),
            Some((OperationType::Mutation, 30))
        );
        // Fragments and inline fragments are expanded; __typename is free.
        let q = "query { ...F ...F ... on Query { c: x d: x } __typename } \
                 fragment F on Query { a: x b: x ...G } fragment G on Query { e: x }";
        assert_eq!(root_fields(q, None), Some((OperationType::Query, 8)));
        // Nested fragments are counted once each (no blow-up), cycles end.
        let q = "{ ...A } fragment A on Query { x ...A }";
        assert_eq!(root_fields(q, None), Some((OperationType::Query, 1)));
        // The named operation is the one that counts.
        let q = "query Small { x } mutation Big { a: m b: m c: m }";
        assert_eq!(
            root_fields(q, Some("Small")),
            Some((OperationType::Query, 1))
        );
        assert_eq!(root_fields(q, None), Some((OperationType::Mutation, 3)));
        assert_eq!(root_fields("{ not valid", None), None);
    }

    #[test]
    fn too_many_root_fields_are_refused() {
        use async_graphql::parser::types::OperationType;
        let state = idle_state();
        assert!(check_root_fields(OperationType::Mutation, 10, &state).is_ok());
        let err = check_root_fields(OperationType::Mutation, 11, &state).unwrap_err();
        assert!(err.contains("graphql.max_root_mutations"), "{err}");
        assert!(check_root_fields(OperationType::Query, 20, &state).is_ok());
        assert!(check_root_fields(OperationType::Query, 21, &state).is_err());
    }

    fn idle_state() -> State {
        State {
            schema: OnceLock::new(),
            resolvers: OnceLock::new(),
            max_query_bytes: 32 * 1024,
            max_root_fields: 20,
            max_root_mutations: 10,
            middleware: Default::default(),
        }
    }

    #[test]
    fn deep_bracket_nesting_is_found_without_parsing() {
        let deep = |open: &str, close: &str, n: usize| {
            format!("{{ marker(arg: {}1{}) }}", open.repeat(n), close.repeat(n))
        };
        // Lists, objects, parentheses and selection sets all count.
        assert!(too_deep(&deep("[", "]", 4000)));
        assert!(too_deep(&deep("{a: ", "}", 4000)));
        assert!(too_deep(&"{ a ".repeat(4000)));
        assert!(too_deep(&"(".repeat(MAX_NESTING + 1)));
        assert!(!too_deep(&"(".repeat(MAX_NESTING)));
        // Closing brackets first do not buy depth later.
        assert!(too_deep(&format!(
            "{}{}",
            "]".repeat(4000),
            "[".repeat(MAX_NESTING + 1)
        )));
        // Brackets inside strings, block strings and comments are text.
        let text = "[".repeat(4000);
        assert!(!too_deep(&format!("{{ a(s: \"{text}\") }}")));
        assert!(!too_deep(&format!("{{ a(s: \"\\\" {text}\") }}")));
        assert!(!too_deep(&format!(
            "{{ a(s: \"\"\"{text} \\\"\"\" {text}\"\"\") }}"
        )));
        assert!(!too_deep(&format!("# {text}\n{{ a }}")));
        // ... but the string ends where GraphQL ends it.
        assert!(too_deep(&format!("{{ a(s: \"\" b: {text}) }}")));
        assert!(too_deep(&format!("{{ a(s: \"\"\"x\"\"\" b: {text}) }}")));
        assert!(too_deep(&format!("# x\n{{ a(b: {text}) }}")));
        // A block string without its closing quotes is `""` followed by a
        // one-line string to the parser, not text to the end of the query.
        assert!(too_deep(&format!("{{ a(b: [\"\"\"x\" {text}]) }}")));
        assert!(too_deep(&format!("{{ a(b: [\"\"\"x\" {text}")));
        assert!(too_deep(&format!("{{ a(b: [\"\"\"\\\"\"\"x\" {text}")));
        assert!(!too_deep(&format!("{{ a(b: [\"\"\"x {text}")));
        // An ordinary query is fine.
        assert!(!too_deep(
            "query Q($id: ID!) { book(id: $id, filter: {tags: [\"a\", \"b\"]}) { title author { name } } }"
        ));
    }

    /// The check reads strings where the parser does: for queries built from
    /// quotes, escapes, comments and line breaks in front of deep brackets,
    /// either the check refuses the query or the parser finds no list
    /// deeper than the limit (it parses on a large stack here).
    #[test]
    fn too_deep_ends_strings_where_the_parser_does() {
        use async_graphql::Value as GqlValue;
        use async_graphql::parser::types::{Selection, SelectionSet};

        fn value_depth(v: &GqlValue) -> usize {
            match v {
                GqlValue::List(items) => 1 + items.iter().map(value_depth).max().unwrap_or(0),
                GqlValue::Object(fields) => 1 + fields.values().map(value_depth).max().unwrap_or(0),
                _ => 0,
            }
        }
        fn set_depth(set: &SelectionSet) -> usize {
            set.items
                .iter()
                .map(|item| match &item.node {
                    Selection::Field(f) => f
                        .node
                        .arguments
                        .iter()
                        .map(|(_, v)| {
                            let constant = v
                                .node
                                .clone()
                                .into_const_with(|_| Ok::<_, ()>(GqlValue::Null))
                                .unwrap_or(GqlValue::Null);
                            value_depth(&constant)
                        })
                        .chain(std::iter::once(set_depth(&f.node.selection_set.node)))
                        .max()
                        .unwrap_or(0),
                    Selection::InlineFragment(i) => set_depth(&i.node.selection_set.node),
                    Selection::FragmentSpread(_) => 0,
                })
                .max()
                .unwrap_or(0)
        }
        fn parsed_depth(query: &str) -> Option<usize> {
            let doc = async_graphql::parser::parse_query(query).ok()?;
            let async_graphql::parser::types::DocumentOperations::Single(op) = &doc.operations
            else {
                return None;
            };
            Some(set_depth(&op.node.selection_set.node))
        }

        const PIECES: [&str; 9] = ["\"", "\"\"\"", "\\", "\\\"\"\"", "\n", "x", " ", "#", "]"];
        let brackets = 200;
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let checker = std::thread::Builder::new()
            .stack_size(256 << 20)
            .spawn(move || {
                for _ in 0..3000 {
                    let mut prefix = String::new();
                    for _ in 0..next() % 7 {
                        prefix.push_str(PIECES[(next() % PIECES.len() as u64) as usize]);
                    }
                    let query = format!(
                        "{{ a(b: [{prefix} {}1{}]) }}",
                        "[".repeat(brackets),
                        "]".repeat(brackets)
                    );
                    if !too_deep(&query) {
                        let depth = parsed_depth(&query).unwrap_or(0);
                        assert!(
                            depth <= MAX_NESTING,
                            "{depth} levels let through: {query:?}"
                        );
                    }
                }
            })
            .unwrap();
        checker.join().unwrap();
    }

    #[tokio::test]
    async fn deeply_nested_queries_are_refused_before_parsing() {
        let state = idle_state();
        let call = |query: String| {
            let body = Bytes::from(serde_json::to_vec(&json!({ "query": query })).unwrap());
            let state = &state;
            async move {
                let res = execute(state, None, &body).await;
                let status = res.status();
                let body = phurax_http::body::to_bytes(res.into_body(), 1 << 16)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&body).to_string())
            }
        };
        let deep = format!(
            "{{ marker(arg: {}1{}) }}",
            "[".repeat(4000),
            "]".repeat(4000)
        );
        let (status, body) = call(deep).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("nests"), "{body}");
        // An unterminated block string in a list does not hide the rest.
        let (status, body) =
            call(format!("{{ marker(arg: [\"\"\"x\" {}", "[".repeat(30_000))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("nests"), "{body}");
        // A normal query passes the check (the schema is not built here).
        let (status, _) = call("{ marker(arg: [[1]]) }".into()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn only_json_requests() {
        let mut h = HeaderMap::new();
        assert!(!is_json(&h));
        h.insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert!(!is_json(&h));
        h.insert(
            header::CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        assert!(is_json(&h));
    }
}

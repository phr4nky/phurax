//! AI security for Phurax: an MCP server whose tools follow the same
//! deny-by-default access rules as endpoints, and prompt-injection guards.
//!
//! ```ignore
//! use phurax::prelude::*;
//!
//! #[derive(Deserialize, JsonSchema)]
//! struct Search { query: String }
//!
//! #[service]
//! struct Catalog;
//!
//! #[tools]
//! impl Catalog {
//!     /// Searches the product catalog.
//!     #[tool(read_only)]
//!     #[permissions_allowed("catalog:read")]
//!     async fn search_products(&self, args: Search) -> Result<Vec<String>> {
//!         Ok(vec![args.query])
//!     }
//! }
//! ```
//!
//! The tools are served over MCP (Streamable HTTP, JSON responses) at
//! `/mcp`. See [`guard`] for prompt-injection helpers.

pub mod guard;
mod mcp;

use std::future::Future;
use std::sync::Arc;

use phurax_core::{Access, BoxFuture, Container, Error, Principal, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub use mcp::{McpExtension, PROTOCOL_VERSIONS};

#[doc(hidden)]
pub mod __private {
    pub use serde_json::Value;
}
pub use schemars;

type ToolCall = dyn Fn(Option<Principal>, Value) -> BoxFuture<'static, Result<Value>> + Send + Sync;

/// A callable tool. Built by `#[tools]`; rarely used directly.
#[derive(Clone)]
pub struct ToolFn(Arc<ToolCall>);

impl ToolFn {
    /// Wraps an async function of the caller and the JSON arguments.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(Option<Principal>, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value>> + Send + 'static,
    {
        ToolFn(Arc::new(move |p, v| Box::pin(f(p, v))))
    }

    async fn call(&self, principal: Option<Principal>, args: Value) -> Result<Value> {
        (self.0)(principal, args).await
    }
}

/// A tool method, registered by `#[tools]` / `#[tool]`.
pub struct ToolRegistration {
    /// Tool name (the method name unless `#[tool(name = "…")]`).
    pub name: &'static str,
    /// From the method's doc comment.
    pub description: Option<&'static str>,
    /// Who may list and call the tool.
    pub access: Access,
    /// `#[tool(read_only)]`: the tool does not change state.
    pub read_only: bool,
    /// `#[tool(destructive)]`: the tool may delete or overwrite data.
    pub destructive: bool,
    /// JSON Schema of the arguments.
    pub input_schema: fn() -> Value,
    /// `Type::method`, for audit records.
    pub handler: &'static str,
    /// Resolves the service and returns the callable tool.
    pub build: fn(&Arc<Container>) -> BoxFuture<'_, Result<ToolFn>>,
}

inventory::collect!(ToolRegistration);

/// All registered tools.
pub fn tools() -> Vec<&'static ToolRegistration> {
    inventory::iter::<ToolRegistration>.into_iter().collect()
}

/// Decodes tool arguments. Errors name the problem, never the value.
pub fn decode_args<T: DeserializeOwned>(args: Value) -> Result<T> {
    serde_json::from_value(args).map_err(|e| {
        Error::bad_request(format!(
            "invalid tool arguments: {}",
            redact(&e.to_string())
        ))
    })
}

/// `invalid type: string "s3cr3t", expected u32` → `invalid type: string, expected u32`.
/// Messages about fields (`missing field `n``) are kept: they name the schema, not the data.
fn redact(msg: &str) -> String {
    if !msg.starts_with("invalid") {
        return msg.to_string();
    }
    let (head, tail) = match msg.find(", expected") {
        Some(i) => (&msg[..i], &msg[i..]),
        None => (msg, ""),
    };
    let head = match head.find(['"', '`', '\'']) {
        Some(i) => head[..i].trim_end(),
        None => head,
    };
    format!("{head}{tail}")
}

/// Encodes a tool result.
pub fn encode_output<T: Serialize + ?Sized>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(Error::internal)
}

/// JSON Schema for tool arguments (an object schema, as MCP requires).
pub fn schema_for<T: schemars::JsonSchema>() -> Value {
    let mut schema = serde_json::to_value(schemars::schema_for!(T)).unwrap_or_default();
    if let Some(o) = schema.as_object_mut() {
        o.remove("$schema");
        o.entry("type").or_insert_with(|| "object".into());
    }
    schema
}

/// The schema of a tool without arguments.
pub fn empty_schema() -> Value {
    serde_json::json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

/// `true` for a valid MCP tool name: 1–64 ASCII letters, digits, `_`, `-`, `.`.
pub fn valid_tool_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_errors_do_not_echo_values() {
        #[derive(serde::Deserialize, Debug)]
        struct A {
            #[allow(dead_code)]
            n: u32,
        }
        let e = decode_args::<A>(serde_json::json!({ "n": "s3cr3t" })).unwrap_err();
        assert!(!e.to_string().contains("s3cr3t"), "{e}");
        assert!(
            e.to_string().contains("invalid type: string, expected u32"),
            "{e}"
        );
        let e = decode_args::<A>(serde_json::json!({})).unwrap_err();
        assert!(e.to_string().contains("missing field"), "{e}");
    }

    #[test]
    fn schemas_are_objects() {
        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        struct Search {
            query: String,
        }
        let s = schema_for::<Search>();
        assert_eq!(s["type"], "object");
        assert!(s.get("$schema").is_none());
        assert_eq!(s["properties"]["query"]["type"], "string");
    }

    #[test]
    fn tool_names() {
        assert!(valid_tool_name("search_products"));
        assert!(!valid_tool_name(""));
        assert!(!valid_tool_name("a b"));
        assert!(!valid_tool_name(&"a".repeat(65)));
    }
}

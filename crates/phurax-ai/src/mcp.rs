//! MCP server (Streamable HTTP transport, JSON responses).
//!
//! ```toml
//! [mcp]
//! path = "/mcp"
//! allowed_origins = []           # browser origins allowed to call (requests with another Origin get 403)
//! max_calls_per_minute = 60      # per caller, tools/call only
//! output_guard = "sanitize"      # "sanitize" | "block" | "off"
//! require_auth = true            # default: true if any tool is not #[permit_all]
//! resource = "https://api.example.com/mcp"   # public URL, for OAuth metadata behind proxies
//! ```
//!
//! Tool-call authorization: `tools/list` only shows the tools the caller may
//! call; calling any other tool fails exactly like calling a tool that does
//! not exist. Every call is written to the audit log.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use phurax_core::{Access, Container, Extension, Principal, Result};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::guard::{self, OutputGuard};
use crate::{ToolFn, ToolRegistration, tools};

/// MCP protocol versions this server speaks, newest first.
pub const PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

const MAX_BODY: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct McpConfig {
    enabled: Option<bool>,
    path: String,
    allowed_origins: Vec<String>,
    max_calls_per_minute: u32,
    output_guard: OutputGuard,
    require_auth: Option<bool>,
    resource: Option<String>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            path: "/mcp".into(),
            allowed_origins: Vec::new(),
            max_calls_per_minute: 60,
            output_guard: OutputGuard::Sanitize,
            require_auth: None,
            resource: None,
        }
    }
}

struct State {
    config: McpConfig,
    require_auth: bool,
    issuer: Option<String>,
    tools: OnceLock<Vec<(&'static ToolRegistration, ToolFn)>>,
    calls: Mutex<HashMap<String, (Instant, u32)>>,
}

/// Serves the `#[tools]` of the application over MCP.
#[derive(Default)]
pub struct McpExtension {
    state: OnceLock<Arc<State>>,
}

fn active(config: &McpConfig) -> bool {
    config.enabled.unwrap_or(!tools().is_empty())
}

#[async_trait]
impl Extension for McpExtension {
    fn name(&self) -> &'static str {
        "mcp"
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        let config: McpConfig = container.config().get_section("mcp")?;
        if !active(&config) {
            return Ok(None);
        }
        if !config.path.starts_with('/') {
            return Err(phurax_core::Error::config("mcp.path must start with `/`"));
        }
        let require_auth = config
            .require_auth
            .unwrap_or_else(|| tools().iter().any(|t| t.access != Access::Public));
        let issuer: Option<String> = container.config().get_opt("auth.oidc.issuer")?;
        let state = Arc::new(State {
            config: config.clone(),
            require_auth,
            issuer,
            tools: OnceLock::new(),
            calls: Mutex::new(HashMap::new()),
        });
        let _ = self.state.set(state.clone());
        let post_state = state.clone();
        let meta_state = state.clone();
        let mut router = Router::new().route(
            &config.path,
            axum::routing::post(move |req: Request| {
                let state = post_state.clone();
                async move { handle(&state, req).await }
            })
            .get(method_not_allowed)
            .delete(method_not_allowed),
        );
        if state.issuer.is_some() {
            router = router.route(
                "/.well-known/oauth-protected-resource",
                axum::routing::get(move |headers: HeaderMap| {
                    let state = meta_state.clone();
                    async move { protected_resource_metadata(&state, &headers) }
                }),
            );
        }
        tracing::info!(
            path = %config.path,
            tools = tools().len(),
            require_auth,
            "MCP server enabled"
        );
        Ok(Some(router))
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let Some(state) = self.state.get() else {
            return Ok(());
        };
        let mut built = Vec::new();
        for reg in tools() {
            built.push((reg, (reg.build)(container).await?));
        }
        let _ = state.tools.set(built);
        Ok(())
    }
}

async fn method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "this MCP server answers POST requests with JSON (no SSE stream)",
    )
        .into_response()
}

fn resource_url(state: &State, headers: &HeaderMap) -> String {
    if let Some(r) = &state.config.resource {
        return r.clone();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("localhost");
    format!("http://{host}{}", state.config.path)
}

fn protected_resource_metadata(state: &State, headers: &HeaderMap) -> Response {
    phurax_web::json(&json!({
        "resource": resource_url(state, headers),
        "authorization_servers": state.issuer.iter().collect::<Vec<_>>(),
        "bearer_methods_supported": ["header"],
    }))
}

fn rpc_result(id: &Value, result: Value) -> Response {
    json_response(
        StatusCode::OK,
        json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

fn rpc_error(status: StatusCode, id: &Value, code: i64, message: &str) -> Response {
    json_response(
        status,
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    )
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_default(),
    )
        .into_response()
}

fn unauthorized(state: &State, headers: &HeaderMap) -> Response {
    let mut res = rpc_error(
        StatusCode::UNAUTHORIZED,
        &Value::Null,
        -32001,
        "authentication required",
    );
    let challenge = if state.issuer.is_some() {
        let base = resource_url(state, headers);
        let origin = base
            .strip_suffix(&state.config.path)
            .unwrap_or(&base)
            .to_string();
        format!("Bearer resource_metadata=\"{origin}/.well-known/oauth-protected-resource\"")
    } else {
        "Bearer".to_string()
    };
    if let Ok(v) = HeaderValue::from_str(&challenge) {
        res.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    res
}

async fn handle(state: &State, req: Request) -> Response {
    let headers = req.headers().clone();
    // DNS rebinding / cross-site protection required by the MCP spec.
    if let Some(origin) = headers.get(header::ORIGIN) {
        let ok = origin
            .to_str()
            .is_ok_and(|o| state.config.allowed_origins.iter().any(|a| a == o));
        if !ok {
            return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
        }
    }
    if let Some(v) = headers.get("mcp-protocol-version")
        && !v.to_str().is_ok_and(|v| PROTOCOL_VERSIONS.contains(&v))
    {
        return rpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            -32600,
            "unsupported MCP-Protocol-Version",
        );
    }
    let principal = req.extensions().get::<Principal>().cloned();
    if state.require_auth && principal.is_none() {
        return unauthorized(state, &headers);
    }
    let body = match axum::body::to_bytes(Body::new(req.into_body()), MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return rpc_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &Value::Null,
                -32600,
                "request too large",
            );
        }
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return rpc_error(StatusCode::BAD_REQUEST, &Value::Null, -32700, "parse error"),
    };
    let Some(obj) = msg.as_object() else {
        return rpc_error(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            -32600,
            "expected one JSON-RPC message (batches are not supported)",
        );
    };
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        // A response from the client: nothing to do.
        return StatusCode::ACCEPTED.into_response();
    };
    let Some(id) = obj.get("id").cloned() else {
        // A notification (e.g. notifications/initialized).
        return StatusCode::ACCEPTED.into_response();
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => {
            let requested = params["protocolVersion"].as_str().unwrap_or_default();
            let version = if PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                PROTOCOL_VERSIONS[0]
            };
            rpc_result(
                &id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "phurax", "version": env!("CARGO_PKG_VERSION") },
                }),
            )
        }
        "ping" => rpc_result(&id, json!({})),
        "tools/list" => rpc_result(&id, json!({ "tools": list(state, principal.as_ref()) })),
        "tools/call" => call(state, &id, params, principal).await,
        _ => rpc_error(StatusCode::OK, &id, -32601, "method not found"),
    }
}

fn visible<'a>(
    state: &'a State,
    principal: Option<&'a Principal>,
) -> impl Iterator<Item = &'a (&'static ToolRegistration, ToolFn)> + 'a {
    state
        .tools
        .get()
        .into_iter()
        .flatten()
        .filter(move |(reg, _)| reg.access.check(principal).is_ok())
}

fn list(state: &State, principal: Option<&Principal>) -> Vec<Value> {
    visible(state, principal)
        .map(|(reg, _)| {
            let mut tool = json!({
                "name": reg.name,
                "inputSchema": (reg.input_schema)(),
                "annotations": {
                    "readOnlyHint": reg.read_only,
                    "destructiveHint": reg.destructive,
                },
            });
            if let Some(d) = reg.description {
                tool["description"] = d.into();
            }
            tool
        })
        .collect()
}

/// Fixed one-minute window per caller.
fn within_rate_limit(state: &State, caller: &str) -> bool {
    let limit = state.config.max_calls_per_minute;
    if limit == 0 {
        return true;
    }
    let mut calls = state.calls.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if calls.len() > 10_000 {
        calls.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
    }
    let entry = calls.entry(caller.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0) >= Duration::from_secs(60) {
        *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 <= limit
}

async fn call(state: &State, id: &Value, params: Value, principal: Option<Principal>) -> Response {
    let name = params["name"].as_str().unwrap_or_default().to_string();
    let args = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v) => v.clone(),
    };
    let audit = |handler: &str, status: u16| {
        phurax_core::audit::record(
            handler,
            "MCP",
            &format!("tools/call {name}"),
            principal.as_ref(),
            status,
        );
    };
    // Hidden and unknown tools are indistinguishable for the caller.
    let Some((reg, tool)) = visible(state, principal.as_ref()).find(|(r, _)| r.name == name) else {
        audit("mcp", 403);
        return rpc_error(StatusCode::OK, id, -32602, "unknown tool");
    };
    let caller = principal
        .as_ref()
        .map(|p| p.subject.clone())
        .unwrap_or_else(|| "anonymous".into());
    if !within_rate_limit(state, &caller) {
        audit(reg.handler, 429);
        return rpc_error(
            StatusCode::OK,
            id,
            -32000,
            "rate limit exceeded: try again later",
        );
    }
    if !args.is_object() {
        audit(reg.handler, 400);
        return rpc_error(StatusCode::OK, id, -32602, "arguments must be an object");
    }
    let result = tool.call(principal.clone(), args).await;
    let (status, mut value, is_error) = match result {
        Ok(v) => (200, v, false),
        Err(e) => {
            let status = e.status();
            let text = if status.is_server_error() {
                let error_id = uuid::Uuid::new_v4().simple().to_string();
                tracing::error!(%error_id, tool = reg.handler, error = ?e, "tool failed");
                format!("internal error (error id {error_id})")
            } else {
                e.to_string()
            };
            (status.as_u16(), Value::String(text), true)
        }
    };
    if !is_error && state.config.output_guard != OutputGuard::Off {
        let scan = guard::sanitize_json(&mut value);
        if !scan.is_clean() {
            tracing::warn!(
                tool = reg.handler,
                findings = ?scan.findings,
                guard = ?state.config.output_guard,
                "possible prompt injection in tool output"
            );
            if state.config.output_guard == OutputGuard::Block {
                audit(reg.handler, 422);
                return rpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": "output withheld: it looks like a prompt injection" }],
                        "isError": true,
                    }),
                );
            }
        }
    }
    audit(reg.handler, status);
    let text = match &value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    let mut result = json!({ "content": [{ "type": "text", "text": text }], "isError": is_error });
    if value.is_object() {
        result["structuredContent"] = value;
    }
    rpc_result(id, result)
}

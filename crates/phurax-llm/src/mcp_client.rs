//! MCP client: agents use the tools of other MCP servers.
//!
//! ```toml
//! [rest_clients.tickets]                   # the connection: SSRF rules, TLS, OAuth2 …
//! base_url = "https://tickets.example.com"
//!
//! [mcp_clients.tickets]
//! client = "tickets"                        # the REST client
//! path = "/mcp"                             # the MCP endpoint below its base_url (default)
//! tools = ["search_tickets", "get_ticket"]  # the only tools agents are offered (required)
//! as_user = true                            # call as the user (needs token_exchange on the client)
//! roles = ["support"]                       # who may use them (default: any logged-in caller)
//! restore_pii = false                       # send real personal data instead of placeholders (default false)
//! any_caller = false                        # true: no roles/as_user is intended (else a warning; prod with tenants: error)
//! ```
//!
//! ```ignore
//! #[agent(purpose = "support", tools = ["find_order"], mcp = ["tickets"])]
//! pub struct SupportAgent;
//! ```
//!
//! The model sees the tools as `tickets__search_tickets`. What makes it safe
//! to let a model use a server you do not control:
//! - **Allow-list.** Only the tools named in `tools` are offered and called;
//!   anything else the server lists is ignored, a call to it is refused
//!   before it leaves the process.
//! - **Tool descriptions are untrusted.** A description or schema that looks
//!   like a prompt injection (tool poisoning) drops the tool, with a warning.
//!   The definitions are read once and kept, so a server cannot change them
//!   later (no rug pull). With `as_user = true` they are read and kept per
//!   caller (tenant and subject): what one user is shown never decides what
//!   another is offered.
//! - **The same guards as local tools.** Who may use them (`roles`, default
//!   any logged-in caller), the output guard on results, the audit log
//!   (`agent.tool tickets__search_tickets`) and the metrics.
//! - **Arguments are checked before they leave.** Personal data stays a
//!   placeholder (`[EMAIL_1]`) unless `restore_pii = true`; secrets and new
//!   personal data the model wrote into the arguments are withheld, or the
//!   call is refused, as `[llm] answer_guard` says.
//! - **The connection is a REST client**, with its address checks, TLS,
//!   timeouts and size limits; `as_user = true` calls as the user through
//!   token exchange (RFC 8693), never with the user's own token.
//! - **A session per caller.** Each caller (tenant and subject) gets its
//!   own `Mcp-Session-Id`, also without `as_user`: what a server keeps in
//!   one caller's session never reaches another's.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use phurax_client::RestClient;
use phurax_core::{Component, Config, Container, Error, Principal, Result};
use serde::Deserialize;
use serde_json::{Value, json};

/// The MCP protocol version this client asks for.
const PROTOCOL_VERSION: &str = "2025-06-18";
/// Pages of `tools/list` read at most.
const MAX_PAGES: usize = 10;
/// The longest model-facing tool name providers accept.
const MAX_TOOL_NAME: usize = 64;
/// Callers whose tool definitions or agent card a client keeps at most;
/// with more, one is forgotten (and read again on its next use).
const MAX_CALLERS: usize = 4096;

/// Whose view of a remote (tool list, agent card) a call uses:
/// the application's, or with `as_user` the caller's, by tenant and
/// subject (JSON-encoded, so no two callers share a key).
pub(crate) fn caller_key(as_user: bool, principal: Option<&Principal>) -> String {
    match (as_user, principal) {
        (false, _) => "application".into(),
        (true, Some(p)) => format!(
            "user:{}",
            serde_json::to_string(&(p.tenant.as_deref(), p.subject.as_str())).unwrap_or_default()
        ),
        (true, None) => "nobody".into(),
    }
}

/// What a client reads from a remote once per caller (see [`caller_key`])
/// and keeps: a failed read is not kept, at most [`MAX_CALLERS`] are.
pub(crate) struct PerCaller<T> {
    cells: Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Arc<T>>>>>,
}

impl<T> Default for PerCaller<T> {
    fn default() -> Self {
        Self {
            cells: Mutex::new(HashMap::new()),
        }
    }
}

impl<T> PerCaller<T> {
    /// The value kept for `key`, read with `read` on first use.
    pub(crate) async fn get_or_try_init<F, Fut>(&self, key: String, read: F) -> Result<Arc<T>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let cell = {
            let mut cells = self.cells.lock().unwrap_or_else(|e| e.into_inner());
            make_room(&mut cells, &key);
            cells.entry(key).or_default().clone()
        };
        cell.get_or_try_init(|| async { read().await.map(Arc::new) })
            .await
            .cloned()
    }
}

/// Forgets one caller of `map` when it holds [`MAX_CALLERS`] and `key` is
/// not among them (it is read or started again on its next use).
fn make_room<V>(map: &mut HashMap<String, V>, key: &str) {
    if map.len() >= MAX_CALLERS
        && !map.contains_key(key)
        && let Some(any) = map.keys().next().cloned()
    {
        map.remove(&any);
    }
}

/// `[mcp_clients.<name>]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpClientConfig {
    /// The REST client (`[rest_clients.<client>]`): the connection.
    pub client: String,
    /// The MCP endpoint below the client's `base_url` (default `/mcp`).
    pub path: Option<String>,
    /// The tools agents may use; nothing else is offered or called.
    pub tools: Vec<String>,
    /// Call as the user (`on_behalf_of`, needs `token_exchange` on the
    /// client) instead of as the application.
    pub as_user: bool,
    /// Roles that may use these tools (default: any logged-in caller).
    pub roles: Vec<String>,
    /// Put personal data back into the arguments of calls to this server
    /// (default `false`: it gets the placeholders, `[EMAIL_1]` …, as the
    /// model wrote them). Needs `[llm.pii] restore = true` as well.
    pub restore_pii: bool,
    /// Without `roles` and `as_user`, every logged-in caller (of every
    /// tenant) uses the server with the application's identity: `true`
    /// says that is intended. Otherwise startup warns, and in prod with
    /// tenants (a `tenant_claim` of any OIDC provider, a `tenant` of an API
    /// key or mTLS client, or `[auth.api_keys]` on) refuses to start.
    pub any_caller: bool,
}

/// A tool of a remote MCP server, as an agent offers it.
#[derive(Clone, Debug)]
pub struct RemoteTool {
    /// The model-facing name: `<server>__<tool>`.
    pub name: String,
    /// The tool's name on the server.
    pub remote_name: String,
    /// Its description, checked for prompt injections.
    pub description: String,
    /// Its input schema.
    pub schema: Value,
}

/// One remote MCP server.
pub struct McpClient {
    name: String,
    rest: RestClient,
    config: McpClientConfig,
    /// Tool definitions, read once (per caller with `as_user`).
    tools: PerCaller<Vec<RemoteTool>>,
    /// `Mcp-Session-Id` per caller (also without `as_user`), with the
    /// negotiated protocol version; at most [`MAX_CALLERS`].
    sessions: Mutex<HashMap<String, Session>>,
}

#[derive(Clone)]
struct Session {
    id: Option<String>,
    version: String,
}

impl std::fmt::Debug for McpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpClient")
            .field("name", &self.name)
            .field("config", &self.config)
            .finish()
    }
}

impl McpClient {
    /// A client for `[mcp_clients.<name>]`, over `rest`.
    pub fn new(name: &str, config: McpClientConfig, rest: RestClient) -> Result<Self> {
        let err = |m: String| Error::config(format!("mcp_clients.{name}: {m}"));
        if !valid_part(name) {
            return Err(err(
                "the name is part of the tool names models see: letters, digits, `_` and `-`"
                    .into(),
            ));
        }
        if config.tools.is_empty() {
            return Err(err(
                "tools is empty: list the tools agents may use (tools = [\"search\"]); nothing \
                 is offered by default"
                    .into(),
            ));
        }
        for tool in &config.tools {
            if !valid_part(tool) || name.len() + 2 + tool.len() > MAX_TOOL_NAME {
                return Err(err(format!(
                    "tool `{tool}`: as `{name}__{tool}` it is not a tool name models accept \
                     (letters, digits, `_`, `-`, at most {MAX_TOOL_NAME} characters)"
                )));
            }
        }
        Ok(Self {
            name: name.to_string(),
            rest,
            config,
            tools: PerCaller::default(),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// The server's name in `[mcp_clients]`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether personal data is put back into the arguments of its calls
    /// (`restore_pii`).
    pub fn restores_pii(&self) -> bool {
        self.config.restore_pii
    }

    /// Whether `principal` may use this server's tools.
    pub fn allows(&self, principal: Option<&Principal>) -> bool {
        match principal {
            None => false,
            Some(p) => {
                self.config.roles.is_empty() || self.config.roles.iter().any(|r| p.has_role(r))
            }
        }
    }

    /// The allowed tools the server offers; read on first use and kept, as
    /// the application, or with `as_user` as `principal` and for it alone.
    pub async fn tools(&self, principal: Option<&Principal>) -> Result<Arc<Vec<RemoteTool>>> {
        self.tools
            .get_or_try_init(caller_key(self.config.as_user, principal), || {
                self.list(principal)
            })
            .await
    }

    async fn list(&self, principal: Option<&Principal>) -> Result<Vec<RemoteTool>> {
        let mut offered = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let page = self.rpc(principal, "tools/list", params).await?;
            offered.extend(page["tools"].as_array().cloned().unwrap_or_default());
            cursor = page["nextCursor"].as_str().map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        let mut tools = Vec::new();
        for allowed in &self.config.tools {
            let Some(def) = offered.iter().find(|t| t["name"] == allowed.as_str()) else {
                tracing::warn!(server = %self.name, tool = %allowed, "MCP server does not offer an allowed tool");
                continue;
            };
            let description = def["description"].as_str().unwrap_or_default().to_string();
            let schema = def
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"}));
            // Tool poisoning: instructions hidden in what the model reads,
            // the schema's texts read as text (not as escaped JSON).
            let text = format!("{description}\n{schema}");
            let mut scan = phurax_ai::guard::scan(&description);
            scan.findings
                .extend(phurax_ai::guard::scan_json(&schema).findings);
            if !scan.is_clean() || text.len() > 20_000 || !schema.is_object() {
                tracing::warn!(server = %self.name, tool = %allowed, findings = ?scan.findings,
                    "MCP tool dropped: its definition looks like a prompt injection or is malformed");
                continue;
            }
            tools.push(RemoteTool {
                name: format!("{}__{allowed}", self.name),
                remote_name: allowed.clone(),
                description,
                schema,
            });
        }
        tracing::info!(server = %self.name, tools = ?tools.iter().map(|t| &t.name).collect::<Vec<_>>(), "MCP tools ready");
        Ok(tools)
    }

    /// Calls `tool` (its name on the server) with `args`; only allowed tools.
    pub async fn call(
        &self,
        principal: Option<&Principal>,
        tool: &str,
        args: Value,
    ) -> Result<Value> {
        if !self.config.tools.iter().any(|t| t == tool) {
            return Err(Error::forbidden(format!("unknown tool `{tool}`")));
        }
        if !self.allows(principal) {
            return Err(Error::forbidden(format!("unknown tool `{tool}`")));
        }
        let result = self
            .rpc(
                principal,
                "tools/call",
                json!({ "name": tool, "arguments": args }),
            )
            .await?;
        let text = result["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| (c["type"] == "text").then(|| c["text"].as_str()).flatten())
            .collect::<Vec<_>>()
            .join("\n");
        if result["isError"] == true {
            // The tool's own error, for the model to read; not a failure of
            // this server.
            return Err(Error::bad_request(text));
        }
        Ok(match result.get("structuredContent") {
            Some(structured) if !structured.is_null() => structured.clone(),
            _ => Value::String(text),
        })
    }

    /// Whose session a call uses: always the caller's (by tenant and
    /// subject), also without `as_user`, where every caller calls with the
    /// application's identity: state a server keeps per session (search
    /// context, cursors, uploaded data) never passes from one caller or
    /// tenant to another.
    fn session_key(&self, principal: Option<&Principal>) -> String {
        match principal {
            Some(_) => caller_key(true, principal),
            None => caller_key(self.config.as_user, principal),
        }
    }

    /// A JSON-RPC request in a session; a session the server forgot (`404`)
    /// is started again, once.
    async fn rpc(
        &self,
        principal: Option<&Principal>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let key = self.session_key(principal);
        for attempt in 0..2 {
            let session = self.session(principal, &key).await?;
            let res = self
                .post(
                    principal,
                    &session,
                    &json!({
                        "jsonrpc": "2.0", "id": 2, "method": method, "params": params,
                    }),
                )
                .await?;
            if res.status == 404 && session.id.is_some() && attempt == 0 {
                self.lock().remove(&key);
                continue;
            }
            return self.answer(res, 2);
        }
        unreachable!("the loop returns on its second pass")
    }

    async fn session(&self, principal: Option<&Principal>, key: &str) -> Result<Session> {
        if let Some(s) = self.lock().get(key) {
            return Ok(s.clone());
        }
        let fresh = Session {
            id: None,
            version: PROTOCOL_VERSION.into(),
        };
        let res = self
            .post(
                principal,
                &fresh,
                &json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": { "name": "phurax", "version": env!("CARGO_PKG_VERSION") },
                    },
                }),
            )
            .await?;
        let id = res
            .header("mcp-session-id")
            .filter(|id| {
                !id.is_empty() && id.len() <= 256 && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
            })
            .map(str::to_string);
        let result = self.answer(res, 1)?;
        let version = result["protocolVersion"]
            .as_str()
            .filter(|v| phurax_ai::PROTOCOL_VERSIONS.contains(v))
            .ok_or_else(|| self.unavailable("it speaks no MCP version this client knows"))?
            .to_string();
        let session = Session { id, version };
        self.post(
            principal,
            &session,
            &json!({
                "jsonrpc": "2.0", "method": "notifications/initialized",
            }),
        )
        .await?;
        let mut sessions = self.lock();
        make_room(&mut sessions, key);
        sessions.insert(key.to_string(), session.clone());
        Ok(session)
    }

    async fn post(
        &self,
        principal: Option<&Principal>,
        session: &Session,
        message: &Value,
    ) -> Result<phurax_client::Response> {
        let mut req = self
            .rest
            .post(self.config.path.as_deref().unwrap_or("/mcp"))
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", session.version.clone())
            .json(message);
        if let Some(id) = &session.id {
            req = req.header("mcp-session-id", id.clone());
        }
        if self.config.as_user {
            let principal = principal.ok_or_else(|| {
                Error::forbidden("this MCP server is used as the caller: nobody is logged in")
            })?;
            req = req.on_behalf_of(principal);
        }
        req.send_raw().await
    }

    /// The result of request `id` in a JSON or SSE answer.
    fn answer(&self, res: phurax_client::Response, id: i64) -> Result<Value> {
        if res.status.is_client_error() || res.status.is_server_error() {
            if res.status == 401 || res.status == 403 {
                tracing::warn!(server = %self.name, status = res.status.as_u16(), "MCP server refused the call");
            }
            return Err(self.unavailable(&format!("it answered {}", res.status.as_u16())));
        }
        let sse = res
            .header("content-type")
            .is_some_and(|c| c.starts_with("text/event-stream"));
        let body = String::from_utf8_lossy(&res.body);
        let messages: Vec<Value> = if sse {
            sse_data(&body)
                .filter_map(|d| serde_json::from_str(&d).ok())
                .collect()
        } else if body.trim().is_empty() {
            Vec::new()
        } else {
            vec![
                serde_json::from_str(&body)
                    .map_err(|_| self.unavailable("its answer is not JSON"))?,
            ]
        };
        let Some(reply) = messages.into_iter().find(|m| m["id"] == id) else {
            // A notification needs no answer.
            return Ok(Value::Null);
        };
        if let Some(error) = reply.get("error") {
            let message: String = error["message"]
                .as_str()
                .unwrap_or("error")
                .chars()
                .take(200)
                .collect();
            return Err(Error::bad_request(format!(
                "MCP server `{}`: {message}",
                self.name
            )));
        }
        Ok(reply["result"].clone())
    }

    fn unavailable(&self, why: &str) -> Error {
        Error::unavailable(format!("MCP server `{}` is not usable: {why}", self.name))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The `data` of each event in an SSE body.
fn sse_data(body: &str) -> impl Iterator<Item = String> + '_ {
    body.split("\n\n").filter_map(|event| {
        let data: Vec<&str> = event
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect();
        (!data.is_empty()).then(|| data.join("\n"))
    })
}

/// A server or tool name as part of a model-facing tool name.
fn valid_part(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("__")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// A remote MCP server or A2A agent offered to everyone: no `roles` and no
/// `as_user` (`open`), so every logged-in caller of every tenant uses it
/// with the application's identity. Warned about, unless `any_caller =
/// true`; in prod with tenants (any of [`tenant_sources`]) a startup error.
pub(crate) fn check_audience(
    config: &Config,
    section: &str,
    name: &str,
    open: bool,
    any_caller: bool,
) -> Result<()> {
    if !open || any_caller {
        return Ok(());
    }
    let message = format!(
        "{section}.{name}: neither roles nor as_user is set, so every logged-in caller (of \
         every tenant) uses it with the application's identity; set roles = [\"…\"], or \
         as_user = true (token exchange), or any_caller = true if that is intended"
    );
    let sources = tenant_sources(config);
    if !sources.is_empty() && config.profile() == phurax_core::Profile::Prod {
        return Err(Error::config(format!(
            "{message} (callers have tenants: {})",
            sources.join(", ")
        )));
    }
    tracing::warn!("{message}");
    Ok(())
}

/// The settings that can give callers a tenant (`Principal::tenant`): a
/// `tenant_claim` of any OIDC provider (`[auth.oidc]`,
/// `[auth.oidc.issuers.<name>]`), a `tenant` of a key or client declared
/// under `[auth]` (`[auth.api_keys.keys.<name>]`,
/// `[auth.mtls.clients.<name>]`), and `[auth.api_keys] enabled = true`:
/// keys issued at runtime may carry a tenant. Empty if none can.
pub(crate) fn tenant_sources(config: &Config) -> Vec<String> {
    config
        .entries()
        .into_iter()
        .filter(|(key, value)| {
            key.starts_with("auth.")
                && ((key.ends_with(".tenant_claim") || key.ends_with(".tenant")) && value.is_str()
                    || key == "auth.api_keys.enabled" && value.as_bool() == Some(true))
        })
        .map(|(key, _)| key)
        .collect()
}

/// Every `[mcp_clients]` server, by name.
#[derive(Debug, Default)]
pub struct McpClients {
    servers: HashMap<String, Arc<McpClient>>,
}

impl McpClients {
    /// The servers of `[mcp_clients]`, connected through `rest_clients`.
    pub fn from_config(config: &Config, rest: &phurax_client::RestClients) -> Result<Self> {
        let configs: HashMap<String, McpClientConfig> = config.get_section("mcp_clients")?;
        let mut servers = HashMap::new();
        for (name, cfg) in configs {
            if cfg.client.is_empty() {
                return Err(Error::config(format!(
                    "mcp_clients.{name}: client is missing: name the REST client of the server \
                     ([rest_clients.<client>] with base_url)"
                )));
            }
            let client = rest.client(&cfg.client).map_err(|_| {
                Error::config(format!(
                    "mcp_clients.{name}: the REST client `{}` does not exist: add \
                     [rest_clients.{}] with base_url",
                    cfg.client, cfg.client
                ))
            })?;
            check_audience(
                config,
                "mcp_clients",
                &name,
                cfg.roles.is_empty() && !cfg.as_user,
                cfg.any_caller,
            )?;
            servers.insert(name.clone(), Arc::new(McpClient::new(&name, cfg, client)?));
        }
        Ok(Self { servers })
    }

    /// A server of `[mcp_clients]`.
    pub fn get(&self, name: &str) -> Option<Arc<McpClient>> {
        self.servers.get(name).cloned()
    }
}

impl Component for McpClients {
    fn build(c: &Container) -> phurax_core::BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            let rest = match c.try_get::<phurax_client::RestClients>() {
                Some(rest) => rest,
                None => Arc::new(phurax_client::clients_from_config(c.config())?),
            };
            Self::from_config(c.config(), &rest)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// K12: a remote offered to every caller with the application's
    /// identity does not start in prod with tenants, unless that is said
    /// with `any_caller = true`; elsewhere it is only warned about.
    #[test]
    fn remotes_open_to_every_tenant_need_saying_so_in_prod() {
        use phurax_core::Profile;
        let config = |toml: &str, profile| Config::from_toml_str(toml, profile).unwrap();
        let tenanted = "[auth.oidc]\ntenant_claim = \"tenant\"\n";
        let prod = config(tenanted, Profile::Prod);
        let err = check_audience(&prod, "mcp_clients", "t", true, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mcp_clients.t"), "{err}");
        assert!(err.contains("any_caller = true"), "{err}");
        assert!(check_audience(&prod, "mcp_clients", "t", true, true).is_ok());
        assert!(check_audience(&prod, "mcp_clients", "t", false, false).is_ok());
        assert!(
            check_audience(
                &config(tenanted, Profile::Dev),
                "a2a_clients",
                "b",
                true,
                false
            )
            .is_ok()
        );
        assert!(
            check_audience(&config("", Profile::Prod), "a2a_clients", "b", true, false).is_ok()
        );
    }

    /// F-002: every source of tenants counts, not only
    /// `auth.oidc.tenant_claim`: further OIDC providers, API keys (declared
    /// with a tenant, or issued at runtime) and mTLS clients.
    #[test]
    fn every_tenant_source_counts_in_prod() {
        use phurax_core::Profile;
        for tenanted in [
            "[auth.oidc]\ntenant_claim = \"tenant\"\n",
            "[auth.oidc.issuers.directory]\nissuer = \"https://idp\"\ntenant_claim = \"org\"\n",
            "[auth.api_keys]\nenabled = true\n",
            "[auth.api_keys.keys.billing]\nid = \"3f9c0a7d5e2b4c18\"\nhash = \"sha256:00\"\n\
             tenant = \"acme\"\n",
            "[auth.mtls.clients.billing]\nname = \"billing.internal\"\ntenant = \"acme\"\n",
        ] {
            let prod = Config::from_toml_str(tenanted, Profile::Prod).unwrap();
            let err = check_audience(&prod, "a2a_clients", "b", true, false)
                .expect_err(tenanted)
                .to_string();
            assert!(err.contains("any_caller = true"), "{err}");
            assert!(check_audience(&prod, "a2a_clients", "b", true, true).is_ok());
        }
        for untenanted in [
            "",
            "[auth.oidc]\nroles_claim = \"groups\"\n",
            "[auth.api_keys]\nenabled = false\n",
            "[auth.mtls.clients.billing]\nname = \"billing.internal\"\n",
        ] {
            let prod = Config::from_toml_str(untenanted, Profile::Prod).unwrap();
            assert!(
                check_audience(&prod, "a2a_clients", "b", true, false).is_ok(),
                "{untenanted}"
            );
        }
    }

    /// V1: sessions (and definitions) are kept for at most `MAX_CALLERS`
    /// callers; a known caller keeps its own.
    #[test]
    fn callers_kept_are_bounded() {
        let mut map = HashMap::new();
        for i in 0..MAX_CALLERS + 100 {
            let key = format!("user:{i}");
            make_room(&mut map, &key);
            map.insert(key, i);
        }
        assert_eq!(map.len(), MAX_CALLERS);
        let known = map.keys().next().cloned().unwrap();
        make_room(&mut map, &known);
        assert!(map.contains_key(&known));
        assert_eq!(map.len(), MAX_CALLERS);
    }

    #[test]
    fn sse_events() {
        let body = "event: message\ndata: {\"id\":1}\n\n: comment\n\ndata: {\"a\":\ndata: 2}\n\n";
        let data: Vec<String> = sse_data(body).collect();
        assert_eq!(data, ["{\"id\":1}", "{\"a\":\n2}"]);
    }

    #[test]
    fn names_models_accept() {
        assert!(valid_part("tickets") && valid_part("search-tickets_2"));
        assert!(!valid_part("a.b") && !valid_part("a__b") && !valid_part("") && !valid_part("a b"));
    }
}

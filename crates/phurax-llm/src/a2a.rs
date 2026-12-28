//! Agent2Agent (A2A): publish `#[agent]`s to other agents, and call remote
//! agents from your own.
//!
//! ## Publishing
//!
//! ```toml
//! [a2a]
//! url = "https://api.example.com"     # public base URL for the cards (required in prod)
//! max_runs_per_minute = 30            # per caller (default 30, 0: no limit)
//!
//! [a2a.agents.OrderAgent]             # only agents listed here are published
//! description = "Answers questions about orders and their delivery."
//! examples = ["Where is order 7?"]
//! ```
//!
//! Each published agent gets an Agent Card at
//! `/a2a/<Agent>/.well-known/agent-card.json` (also at
//! `/.well-known/agent-card.json` when only one is published) and a JSON-RPC
//! endpoint at `POST /a2a/<Agent>` with `message/send`.
//!
//! - **Opt-in.** An agent is published only when `[a2a.agents.<Agent>]`
//!   describes it. The card shows that description, never the agent's
//!   instructions (its system prompt).
//! - **Logged-in callers only.** `message/send` needs a principal (bearer
//!   token or API key); the agent runs with the caller's rights, under its
//!   declared use and every gateway rule. The card names the security scheme.
//! - **Plain text, bounded.** Text parts only (others: `ContentTypeNotSupported`),
//!   at most 32 KiB; internal errors are an error id.
//! - **Disclosed.** Answers carry the `AI-Disclosure` header and the same
//!   as `metadata["ai-disclosure"]` of the message (see
//!   [`phurax_web::disclosure`]).
//!
//! ## Calling remote agents
//!
//! ```toml
//! [rest_clients.billing]
//! base_url = "https://billing.example.com"
//!
//! [a2a_clients.billing]
//! client = "billing"                          # the REST client
//! card = "/a2a/BillingAgent/.well-known/agent-card.json"   # default: /.well-known/agent-card.json
//! roles = ["support"]                         # who may use it (default: any logged-in caller)
//! as_user = true                              # call as the user (token_exchange on the client)
//! restore_pii = false                         # send real personal data instead of placeholders (default false)
//! ```
//!
//! `#[agent(agents = ["billing"])]` offers the remote agent as the tool
//! `billing__ask`; `A2aClients::get("billing")?.send(&principal, text)`
//! calls it directly. The card is untrusted: its endpoint must be on the
//! REST client's own origin, and a description that looks like a prompt
//! injection makes the agent unusable. Answers pass the output guard like
//! any tool result. Messages to it keep personal data as placeholders unless
//! `restore_pii = true`, and pass `[llm] answer_guard` before they leave.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use phurax_core::{Component, Config, Container, Error, Extension, Principal, Profile, Result};
use phurax_http::Router;
use phurax_http::extract::{Path, Request};
use phurax_http::http::{HeaderMap, HeaderValue, StatusCode, header};
use phurax_http::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use crate::mcp_client::{each_item, object, text as json_str};

use crate::agent::{Agent, AgentSpec, agents};

/// The A2A protocol version spoken.
pub const PROTOCOL_VERSION: &str = "0.3.0";
const MAX_MESSAGE: usize = 32 << 10;
const MAX_BODY: usize = 64 << 10;

// ------------------------------------------------------------- publishing

/// `[a2a]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct A2aConfig {
    /// Public base URL, for the cards.
    url: Option<String>,
    /// The version the cards show (default `1.0.0`).
    version: Option<String>,
    /// Published agents, by type name.
    agents: BTreeMap<String, PublishedConfig>,
    /// Runs per caller and minute (default 30, 0: no limit).
    max_runs_per_minute: Option<u32>,
}

/// `[a2a.agents.<Agent>]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PublishedConfig {
    /// What the agent does, for other agents (required).
    description: String,
    /// Example requests.
    examples: Vec<String>,
}

struct Published {
    spec: &'static AgentSpec,
    config: PublishedConfig,
    agent: OnceLock<Agent>,
}

struct ServerState {
    runs: crate::agent::RunLimit,
    url: Option<String>,
    version: String,
    issuer: Option<String>,
    agents: BTreeMap<String, Published>,
}

/// Publishes the agents of `[a2a.agents]` over A2A.
#[derive(Default)]
pub struct A2aExtension {
    state: OnceLock<Arc<ServerState>>,
    /// `#[middleware(global)]`, around every `message/send` request.
    middleware: phurax_web::middleware::GlobalChain,
}

#[async_trait]
impl Extension for A2aExtension {
    fn name(&self) -> &'static str {
        "a2a"
    }

    fn routes(&self, container: &Arc<Container>) -> Result<Option<Router>> {
        let config: A2aConfig = container.config().get_section("a2a")?;
        if config.agents.is_empty() {
            return Ok(None);
        }
        let err = |m: String| Error::config(format!("a2a: {m}"));
        if config.url.is_none() && container.config().profile() == Profile::Prod {
            return Err(err(
                "url is missing: set [a2a] url to the public base URL (the cards name the \
                 endpoints; a Host header is not trusted in prod)"
                    .into(),
            ));
        }
        let declared = agents();
        let mut published = BTreeMap::new();
        for (name, cfg) in config.agents {
            let spec = declared.iter().find(|a| a.name == name).ok_or_else(|| {
                err(format!(
                    "agents.{name}: there is no #[agent] named `{name}` (published agents are \
                     named by their type)"
                ))
            })?;
            if cfg.description.trim().is_empty() {
                return Err(err(format!(
                    "agents.{name}.description is missing: describe what it does for other \
                     agents (its instructions are not shown)"
                )));
            }
            published.insert(
                name,
                Published {
                    spec,
                    config: cfg,
                    agent: OnceLock::new(),
                },
            );
        }
        let state = Arc::new(ServerState {
            runs: crate::agent::RunLimit::new(
                config
                    .max_runs_per_minute
                    .unwrap_or(crate::agent::RUNS_PER_MINUTE),
            ),
            url: config.url.map(|u| u.trim_end_matches('/').to_string()),
            version: config.version.unwrap_or_else(|| "1.0.0".into()),
            issuer: container.config().get_opt("auth.oidc.issuer")?,
            agents: published,
        });
        let _ = self.state.set(state.clone());
        let (card_state, post_state, root_state) = (state.clone(), state.clone(), state.clone());
        // `#[middleware(global)]` runs around the JSON-RPC endpoint as around
        // controller endpoints. The Agent Cards are public discovery
        // metadata (like the MCP protected-resource metadata) and do not.
        let chain = self.middleware.clone();
        let mut router = Router::new()
            .route(
                "/a2a/{agent}/.well-known/agent-card.json",
                phurax_http::routing::get(move |Path(name): Path<String>, headers: HeaderMap| {
                    let state = card_state.clone();
                    async move { card_response(&state, &name, &headers) }
                }),
            )
            .route(
                "/a2a/{agent}",
                phurax_http::routing::post(move |Path(name): Path<String>, req: Request| {
                    let state = post_state.clone();
                    async move { handle(&state, &name, req).await }
                })
                .layer(phurax_http::middleware::from_fn(
                    move |req: Request, next: phurax_http::middleware::Next| {
                        chain.clone().run(req, next)
                    },
                )),
            );
        if state.agents.len() == 1 {
            router = router.route(
                "/.well-known/agent-card.json",
                phurax_http::routing::get(move |headers: HeaderMap| {
                    let state = root_state.clone();
                    async move {
                        let name = state.agents.keys().next().cloned().unwrap_or_default();
                        card_response(&state, &name, &headers)
                    }
                }),
            );
        }
        tracing::info!(agents = ?state.agents.keys().collect::<Vec<_>>(), "A2A agents published");
        Ok(Some(router))
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let Some(state) = self.state.get() else {
            return Ok(());
        };
        self.middleware.resolve(container).await?;
        for published in state.agents.values() {
            let agent = Agent::build(container, *published.spec).await?;
            let _ = published.agent.set(agent);
        }
        Ok(())
    }
}

fn base_url(state: &ServerState, headers: &HeaderMap) -> String {
    if let Some(url) = &state.url {
        return url.clone();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| {
            h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        })
        .unwrap_or("localhost");
    format!("http://{host}")
}

fn kebab(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push('-');
        }
        out.extend(c.to_lowercase());
    }
    out
}

/// The Agent Card of a published agent.
fn card(state: &ServerState, name: &str, published: &Published, base: &str) -> Value {
    let (schemes, security) = match &state.issuer {
        Some(issuer) => (
            json!({ "oidc": {
                "type": "openIdConnect",
                "openIdConnectUrl": format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')),
            }}),
            json!([{ "oidc": [] }]),
        ),
        None => (
            json!({ "bearer": { "type": "http", "scheme": "bearer" } }),
            json!([{ "bearer": [] }]),
        ),
    };
    let description = published.config.description.trim();
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "name": name,
        "description": description,
        "url": format!("{base}/a2a/{name}"),
        "preferredTransport": "JSONRPC",
        "version": state.version,
        "capabilities": { "streaming": false, "pushNotifications": false },
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{
            "id": kebab(name),
            "name": name,
            "description": description,
            "tags": [published.spec.purpose.unwrap_or("agent")],
            "examples": published.config.examples,
        }],
        "securitySchemes": schemes,
        "security": security,
    })
}

fn card_response(state: &ServerState, name: &str, headers: &HeaderMap) -> Response {
    match state.agents.get(name) {
        Some(published) => {
            phurax_web::json(&card(state, name, published, &base_url(state, headers)))
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn rpc(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&body).unwrap_or_default(),
    )
        .into_response()
}

fn rpc_error(status: StatusCode, id: &Value, code: i64, message: &str) -> Response {
    rpc(
        status,
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    )
}

async fn handle(state: &ServerState, name: &str, req: Request) -> Response {
    let Some(published) = state.agents.get(name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(principal) = req.extensions().get::<Principal>().cloned() else {
        let mut res = rpc_error(
            StatusCode::UNAUTHORIZED,
            &Value::Null,
            -32600,
            "authentication required",
        );
        res.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return res;
    };
    // At most MAX_BODY, and never more than `http.max_body_bytes`.
    let max = phurax_web::hardening::MaxBodyBytes::limit(req.extensions(), MAX_BODY);
    let body = match phurax_http::body::to_bytes(req.into_body(), max).await {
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
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return rpc_error(StatusCode::BAD_REQUEST, &Value::Null, -32700, "parse error");
    };
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    if msg["jsonrpc"] != "2.0" || !msg["method"].is_string() {
        return rpc_error(StatusCode::BAD_REQUEST, &id, -32600, "invalid request");
    }
    match msg["method"].as_str().unwrap_or_default() {
        // Only what runs the agent counts as a run.
        "message/send" => {
            if !state.runs.allow(&principal) {
                return rpc_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    &id,
                    -32000,
                    "too many agent runs: try again in a minute ([a2a] max_runs_per_minute)",
                );
            }
        }
        "message/stream" | "tasks/resubscribe" | "tasks/pushNotificationConfig/set" => {
            return rpc_error(
                StatusCode::OK,
                &id,
                -32004,
                "this operation is not supported",
            );
        }
        "tasks/get" | "tasks/cancel" => {
            // Answers are messages: no task is ever kept.
            return rpc_error(StatusCode::OK, &id, -32001, "task not found");
        }
        _ => return rpc_error(StatusCode::OK, &id, -32601, "method not found"),
    }
    let message = &msg["params"]["message"];
    let mut text = String::new();
    for part in message["parts"].as_array().into_iter().flatten() {
        match (part["kind"].as_str(), part["text"].as_str()) {
            (Some("text"), Some(t)) => {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(t);
            }
            _ => {
                return rpc_error(StatusCode::OK, &id, -32005, "only text parts are supported");
            }
        }
    }
    if text.trim().is_empty() {
        return rpc_error(StatusCode::OK, &id, -32602, "the message has no text");
    }
    if text.len() > MAX_MESSAGE {
        return rpc_error(StatusCode::OK, &id, -32602, "the message is too long");
    }
    let Some(agent) = published.agent.get() else {
        return rpc_error(StatusCode::SERVICE_UNAVAILABLE, &id, -32603, "not ready");
    };
    let context = message["contextId"]
        .as_str()
        .filter(|c| c.len() <= 128)
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    match agent.run(&principal, text).await {
        Ok(reply) => {
            let disclosure = phurax_web::Discloses::disclosure(&reply);
            let mut res = rpc(
                StatusCode::OK,
                json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "kind": "message",
                    "role": "agent",
                    "messageId": uuid::Uuid::new_v4().to_string(),
                    "contextId": context,
                    "parts": [{ "kind": "text", "text": reply.text }],
                    "metadata": { "ai-disclosure": disclosure.to_json() },
                }}),
            );
            disclosure.insert_into(res.headers_mut());
            res
        }
        Err(e) if e.status().is_server_error() => {
            let error_id = uuid::Uuid::new_v4().simple().to_string();
            tracing::error!(%error_id, agent = name, error = ?e, "A2A request failed");
            rpc_error(
                StatusCode::OK,
                &id,
                -32603,
                &format!("internal error (error id {error_id})"),
            )
        }
        Err(e) => rpc_error(StatusCode::OK, &id, -32600, &e.to_string()),
    }
}

// ----------------------------------------------------------------- client

/// `[a2a_clients.<name>]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct A2aClientConfig {
    /// The REST client (`[rest_clients.<client>]`): the connection.
    pub client: String,
    /// The Agent Card below the client's `base_url` (default
    /// `/.well-known/agent-card.json`).
    pub card: Option<String>,
    /// Call as the user (needs `token_exchange` on the client).
    pub as_user: bool,
    /// Roles that may use it (default: any logged-in caller).
    pub roles: Vec<String>,
    /// Put personal data back into the messages to this agent (default
    /// `false`: it gets the placeholders, `[EMAIL_1]` …, as the model wrote
    /// them). Needs `[llm.pii] restore = true` as well.
    pub restore_pii: bool,
    /// Without `roles` and `as_user`, every logged-in caller (of every
    /// tenant) uses the agent with the application's identity: `true` says
    /// that is intended. Otherwise startup warns, and in prod with tenants
    /// (a `tenant_claim` of any OIDC provider, a `tenant` of an API key or
    /// mTLS client, or `[auth.api_keys]` on) refuses to start.
    pub any_caller: bool,
}

/// What a remote agent's card says, checked.
#[derive(Clone, Debug)]
pub struct RemoteAgent {
    /// Its name on the card.
    pub name: String,
    /// What it does (description and skills), checked for prompt injections.
    pub description: String,
    /// The JSON-RPC endpoint, on the client's own origin.
    endpoint: String,
}

/// A remote A2A agent.
pub struct A2aClient {
    name: String,
    rest: phurax_client::RestClient,
    config: A2aClientConfig,
    /// The card, read once (per caller with `as_user`).
    card: crate::mcp_client::PerCaller<RemoteAgent>,
}

impl std::fmt::Debug for A2aClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A2aClient")
            .field("name", &self.name)
            .field("config", &self.config)
            .finish()
    }
}

impl A2aClient {
    /// A client for `[a2a_clients.<name>]`, over `rest`.
    pub fn new(
        name: &str,
        config: A2aClientConfig,
        rest: phurax_client::RestClient,
    ) -> Result<Self> {
        if name.is_empty()
            || name.contains("__")
            || name.len() > 59
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return Err(Error::config(format!(
                "a2a_clients.{name}: the name is part of the tool name models see \
                 (`{name}__ask`): letters, digits, `_` and `-`"
            )));
        }
        Ok(Self {
            name: name.to_string(),
            rest,
            config,
            card: crate::mcp_client::PerCaller::default(),
        })
    }

    /// Its name in `[a2a_clients]`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether personal data is put back into the messages to it
    /// (`restore_pii`).
    pub fn restores_pii(&self) -> bool {
        self.config.restore_pii
    }

    /// Whether `principal` may use it.
    pub fn allows(&self, principal: Option<&Principal>) -> bool {
        principal.is_some_and(|p| {
            self.config.roles.is_empty() || self.config.roles.iter().any(|r| p.has_role(r))
        })
    }

    /// The remote agent's card, read once and kept: as the application, or
    /// with `as_user` as `principal` and for it alone.
    pub async fn card(&self, principal: Option<&Principal>) -> Result<std::sync::Arc<RemoteAgent>> {
        self.card
            .get_or_try_init(
                crate::mcp_client::caller_key(self.config.as_user, principal),
                || self.read_card(principal),
            )
            .await
    }

    async fn read_card(&self, principal: Option<&Principal>) -> Result<RemoteAgent> {
        let path = self
            .config
            .card
            .as_deref()
            .unwrap_or("/.well-known/agent-card.json");
        let mut req = self.rest.get(path);
        if self.config.as_user {
            req = req.on_behalf_of(self.caller(principal)?);
        }
        // Read as JSON text: only the fields used below are parsed.
        let card: Box<RawValue> = req.send_json().await?;
        #[derive(Default, Deserialize)]
        struct Card<'a> {
            #[serde(borrow, default)]
            url: Option<&'a RawValue>,
            #[serde(borrow, default)]
            skills: Option<&'a RawValue>,
            #[serde(borrow, default)]
            description: Option<&'a RawValue>,
            #[serde(borrow, default)]
            name: Option<&'a RawValue>,
        }
        #[derive(Default, Deserialize)]
        struct Skill<'a> {
            #[serde(borrow, default)]
            description: Option<&'a RawValue>,
        }
        let card: Card = object(Some(&card));
        let unusable = |why: &str| {
            tracing::warn!(agent = %self.name, why, "remote A2A agent is not usable");
            Error::unavailable(format!("A2A agent `{}` is not usable: {why}", self.name))
        };
        let endpoint = json_str(card.url).ok_or_else(|| unusable("its card has no url"))?;
        // The card is data from the remote: its endpoint must not send us
        // (and the caller's token) anywhere else.
        let url = self
            .rest
            .url(&endpoint)
            .map_err(|_| unusable("its card points to another host"))?;
        let base = self
            .rest
            .base_url()
            .ok_or_else(|| unusable("no base_url"))?;
        if url.origin() != base.origin() {
            return Err(unusable("its card points to another origin"));
        }
        let mut skills = Vec::new();
        each_item(card.skills, |s| {
            skills.extend(json_str(object::<Skill>(Some(s)).description));
        });
        let skills = skills.join(" ");
        let description = format!(
            "{} {skills}",
            json_str(card.description).unwrap_or_default()
        )
        .trim()
        .to_string();
        let scan = phurax_ai::guard::scan(&description);
        if !scan.is_clean() || description.len() > 4_000 {
            tracing::warn!(agent = %self.name, findings = ?scan.findings, "remote A2A agent card looks like a prompt injection");
            return Err(unusable("its card looks like a prompt injection"));
        }
        // The name goes into the tool description as well: checked like
        // it, then kept to a plain name.
        let raw = json_str(card.name);
        let raw = raw.as_deref().unwrap_or(&self.name);
        let scan = phurax_ai::guard::scan(raw);
        if !scan.is_clean() {
            tracing::warn!(agent = %self.name, findings = ?scan.findings, "remote A2A agent name looks like a prompt injection");
            return Err(unusable("its card looks like a prompt injection"));
        }
        let name: String = raw
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
            .take(64)
            .collect();
        let name = match name.trim() {
            "" => self.name.clone(),
            name => name.to_string(),
        };
        Ok(RemoteAgent {
            name,
            description,
            endpoint: url.to_string(),
        })
    }

    fn caller<'a>(&self, principal: Option<&'a Principal>) -> Result<&'a Principal> {
        principal.ok_or_else(|| {
            Error::forbidden("this A2A agent is called as the user: nobody is logged in")
        })
    }

    /// Sends `text` to the remote agent; returns its answer.
    pub async fn send(&self, principal: Option<&Principal>, text: &str) -> Result<String> {
        if !self.allows(principal) {
            return Err(Error::forbidden(format!("unknown agent `{}`", self.name)));
        }
        let card = self.card(principal).await?;
        let mut req = self.rest.post(&card.endpoint).json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "message/send",
            "params": { "message": {
                "kind": "message",
                "role": "user",
                "messageId": uuid::Uuid::new_v4().to_string(),
                "parts": [{ "kind": "text", "text": text }],
            }},
        }));
        if self.config.as_user {
            req = req.on_behalf_of(self.caller(principal)?);
        }
        // Read as JSON text: only the fields used below are parsed.
        let answer: Box<RawValue> = req.send_json().await?;
        #[derive(Default, Deserialize)]
        struct Answer<'a> {
            #[serde(borrow, default, deserialize_with = "crate::mcp_client::present")]
            error: Option<&'a RawValue>,
            #[serde(borrow, default)]
            result: Option<&'a RawValue>,
        }
        #[derive(Default, Deserialize)]
        struct Fields<'a> {
            #[serde(borrow, default)]
            kind: Option<&'a RawValue>,
            #[serde(borrow, default)]
            message: Option<&'a RawValue>,
            #[serde(borrow, default)]
            parts: Option<&'a RawValue>,
            #[serde(borrow, default)]
            status: Option<&'a RawValue>,
            #[serde(borrow, default)]
            state: Option<&'a RawValue>,
            #[serde(borrow, default)]
            artifacts: Option<&'a RawValue>,
            #[serde(borrow, default)]
            text: Option<&'a RawValue>,
        }
        let answer: Answer = object(Some(&answer));
        if let Some(error) = answer.error {
            let message: String = json_str(object::<Fields>(Some(error)).message)
                .as_deref()
                .unwrap_or("error")
                .chars()
                .take(200)
                .collect();
            return Err(Error::bad_request(format!(
                "A2A agent `{}`: {message}",
                self.name
            )));
        }
        let result: Fields = object(answer.result);
        // The texts of the `parts` of an object (a message, an artifact).
        let parts = |v: Option<&RawValue>| {
            let mut texts = Vec::new();
            each_item(object::<Fields>(v).parts, |p| {
                texts.extend(json_str(object::<Fields>(Some(p)).text));
            });
            texts.join("\n")
        };
        match json_str(result.kind).as_deref() {
            Some("message") => Ok(parts(answer.result)),
            Some("task") => {
                let status: Fields = object(result.status);
                let state = json_str(status.state);
                let state = state.as_deref().unwrap_or("unknown");
                let mut artifacts = Vec::new();
                each_item(result.artifacts, |a| artifacts.push(parts(Some(a))));
                let artifacts = artifacts.join("\n");
                let status = parts(status.message);
                match state {
                    "completed" => Ok(if artifacts.is_empty() {
                        status
                    } else {
                        artifacts
                    }),
                    "failed" | "rejected" | "canceled" => Err(Error::bad_request(format!(
                        "A2A agent `{}`: the task {state}",
                        self.name
                    ))),
                    // input-required, auth-required, working …: what it said.
                    other => Ok(format!("(task {other}) {status}")),
                }
            }
            _ => Err(Error::unavailable(format!(
                "A2A agent `{}` answered neither a message nor a task",
                self.name
            ))),
        }
    }
}

/// Every `[a2a_clients]` agent, by name.
#[derive(Debug, Default)]
pub struct A2aClients {
    agents: HashMap<String, Arc<A2aClient>>,
}

impl A2aClients {
    /// The agents of `[a2a_clients]`, connected through `rest_clients`.
    pub fn from_config(config: &Config, rest: &phurax_client::RestClients) -> Result<Self> {
        let configs: HashMap<String, A2aClientConfig> = config.get_section("a2a_clients")?;
        let mut agents = HashMap::new();
        for (name, cfg) in configs {
            let client = rest.client(&cfg.client).map_err(|_| {
                Error::config(format!(
                    "a2a_clients.{name}: the REST client `{}` does not exist: add \
                     [rest_clients.{}] with base_url",
                    cfg.client, cfg.client
                ))
            })?;
            crate::mcp_client::check_audience(
                config,
                "a2a_clients",
                &name,
                cfg.roles.is_empty() && !cfg.as_user,
                cfg.any_caller,
            )?;
            agents.insert(name.clone(), Arc::new(A2aClient::new(&name, cfg, client)?));
        }
        Ok(Self { agents })
    }

    /// A remote agent of `[a2a_clients]`.
    pub fn get(&self, name: &str) -> Option<Arc<A2aClient>> {
        self.agents.get(name).cloned()
    }
}

impl Component for A2aClients {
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
    #[test]
    fn skill_ids() {
        assert_eq!(super::kebab("OrderAgent"), "order-agent");
    }
}

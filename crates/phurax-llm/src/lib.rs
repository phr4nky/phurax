//! LLM gateway: one client for Anthropic and OpenAI-compatible models, with
//! token budgets per tenant, personal data kept out of prompts, fallback
//! between models, an audit trail and metrics.
//!
//! ```toml
//! [llm]
//! default = "claude"                 # the model used when a Chat names none
//!
//! [llm.models.claude]
//! provider = "anthropic"
//! model = "claude-opus-5-5"
//! api_key = "…"                      # better: the secret llm.models.claude.api_key
//! fallback = ["local"]               # tried when this one is unavailable or refuses
//!
//! [llm.models.local]
//! provider = "openai"                # any OpenAI-compatible API: OpenAI, Ollama, vLLM …
//! base_url = "http://ollama:11434/v1"
//! model = "llama3.3"
//!
//! [llm.budget]
//! tokens_per_day = 200000            # per tenant (input + output), 0 = no limit
//! tenants = { acme = 2000000 }
//! ```
//!
//! ```ignore
//! #[service]
//! struct Support {
//!     #[inject]
//!     llm: Llm,
//! }
//!
//! let reply = self.llm.chat(
//!     Chat::new()
//!         .system("You answer customer questions about orders.")
//!         .user(question)
//!         .on_behalf_of(&principal),
//! ).await?;
//!
//! #[derive(Deserialize, JsonSchema)]
//! struct Triage { category: String, urgent: bool }
//! let triage: Triage = self.llm.extract(Chat::new().user(ticket)).await?;
//! ```
//!
//! What every call gets, without code:
//! - **Personal data stays inside.** E-mail addresses, IBANs, card numbers,
//!   phone numbers, IPv4 addresses and `[llm.pii] patterns` of your own are
//!   replaced by placeholders (`[EMAIL_1]`) before the request leaves, and
//!   put back into the answer (see [`pii`]). Invisible and bidirectional
//!   control characters are removed from the messages (prompt-injection
//!   smuggling).
//! - **Budgets.** Tokens are counted per tenant and UTC day; a tenant over
//!   its budget gets `429`. `store = "redis"` shares the counts between
//!   instances. A request already running may go over by its own size.
//! - **Fallback.** When a model is unavailable (timeout, `429`, `5xx`) or
//!   refuses, the models in its `fallback` list are tried in order. On
//!   Anthropic models that support it, refusals also fall back on the
//!   server (`fallbacks: "default"`; `server_fallback = false` turns it off).
//! - **Audit and metrics.** One `phurax::audit` event per call (subject,
//!   tenant, model, tokens, duration, outcome; never the text), and the
//!   metrics `llm_requests_total`, `llm_tokens_total` and
//!   `llm_request_duration_seconds`.
//! - **The network rules of the REST client**: `[network]` certificate
//!   authorities, `proxy = true` for the egress proxy, plain `http` only
//!   outside `prod` or with `allow_http = true`, upstream bodies never
//!   returned to callers.

mod budget;
pub mod pii;
mod provider;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use phurax_core::{
    BoxFuture, Component, Config, Container, Error, Extension, Principal, Profile, Result, Secret,
    Secrets, Tenant,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub use budget::{BudgetStore, MemoryBudgetStore};
use provider::{Key, Provider, ProviderRequest};

/// Who wrote a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The user (or the application on its behalf).
    User,
    /// The model, in an earlier turn.
    Assistant,
}

/// One message of a conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Who wrote it.
    pub role: Role,
    /// The text.
    pub content: String,
}

impl Message {
    /// A user message.
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: content.into(),
        }
    }

    /// A model message from an earlier turn.
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
        }
    }
}

/// A request to a model.
#[derive(Clone, Debug, Default)]
pub struct Chat {
    system: Option<String>,
    messages: Vec<Message>,
    max_tokens: Option<u32>,
    model: Option<String>,
    subject: Option<String>,
    tenant: Option<String>,
    purpose: Option<String>,
    schema: Option<Value>,
}

impl Chat {
    /// An empty request.
    pub fn new() -> Self {
        Self::default()
    }

    /// The system prompt: instructions from the application.
    pub fn system(mut self, text: impl Into<String>) -> Self {
        self.system = Some(text.into());
        self
    }

    /// Adds a user message.
    pub fn user(mut self, text: impl Into<String>) -> Self {
        self.messages.push(Message::user(text));
        self
    }

    /// Adds a model message (an earlier answer, for multi-turn chats).
    pub fn assistant(mut self, text: impl Into<String>) -> Self {
        self.messages.push(Message::assistant(text));
        self
    }

    /// Adds messages.
    pub fn messages(mut self, messages: impl IntoIterator<Item = Message>) -> Self {
        self.messages.extend(messages);
        self
    }

    /// The most output tokens (default `[llm] max_tokens`, 4096; never more
    /// than the model's `max_tokens`).
    pub fn max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = Some(n);
        self
    }

    /// The model, by its name in `[llm.models]` (default `[llm] default`).
    pub fn model(mut self, name: impl Into<String>) -> Self {
        self.model = Some(name.into());
        self
    }

    /// The caller: its subject goes into the audit event, its tenant pays
    /// from its budget.
    pub fn on_behalf_of(mut self, principal: &Principal) -> Self {
        self.subject = Some(principal.subject.clone());
        self.tenant = principal.tenant.clone();
        self
    }

    /// The tenant whose budget pays (for work without a caller, e.g. jobs).
    pub fn tenant(mut self, tenant: &Tenant) -> Self {
        self.tenant = Some(tenant.id().to_string());
        self
    }

    /// A label for the audit event and metrics, e.g. `"ticket-triage"`.
    pub fn purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = Some(purpose.into());
        self
    }
}

/// Why the model stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It finished.
    End,
    /// It hit `max_tokens`: the text is cut off.
    MaxTokens,
    /// It declined (also after every fallback).
    Refusal,
    /// Anything else the provider reported.
    Other,
}

/// Tokens of one call (all attempts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Prompt tokens, including cached ones.
    pub input_tokens: u64,
    /// Generated tokens.
    pub output_tokens: u64,
}

impl Usage {
    /// Input plus output.
    pub fn total(&self) -> u64 {
        self.input_tokens + self.output_tokens
    }
}

/// A model's answer.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The text, with personal data put back.
    pub text: String,
    /// The `[llm.models]` name that answered (after fallback).
    pub model: String,
    /// The provider's model id, as it reported it.
    pub provider_model: String,
    /// Tokens of all attempts.
    pub usage: Usage,
    /// Why it stopped.
    pub stop: Stop,
}

/// `[llm]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LlmConfig {
    /// The model used when a request names none (optional with one model).
    pub default: Option<String>,
    /// Output tokens per request unless it sets its own (default 4096).
    pub max_tokens: Option<u32>,
    /// Remove invisible and bidirectional control characters (default true).
    pub sanitize: Option<bool>,
    /// `[llm.pii]`.
    pub pii: PiiConfig,
    /// `[llm.budget]`.
    pub budget: BudgetConfig,
    /// `[llm.models.<name>]`.
    pub models: BTreeMap<String, ModelConfig>,
}

/// `[llm.pii]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PiiConfig {
    /// Replace personal data with placeholders (default true).
    pub redact: Option<bool>,
    /// Put the values back into the answer (default true).
    pub restore: Option<bool>,
    /// Patterns of your own, by placeholder label: `employee = "E-\\d{6}"`.
    pub patterns: BTreeMap<String, String>,
}

/// `[llm.budget]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// `"memory"` (per instance, default) or `"redis"` (shared).
    pub store: Option<String>,
    /// Tokens per tenant and UTC day (0 or unset: no limit). Requests
    /// without a tenant share the budget of the tenant `-`.
    pub tokens_per_day: Option<u64>,
    /// Budgets of single tenants.
    pub tenants: BTreeMap<String, u64>,
}

/// `[llm.models.<name>]`.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelConfig {
    /// `"anthropic"`, `"openai"` (any OpenAI-compatible API) or `"mock"`
    /// (no network; not in `prod`).
    pub provider: String,
    /// The provider's model id, e.g. `claude-opus-5-5`.
    pub model: String,
    /// The API key (better kept in the secret `llm.models.<name>.api_key`).
    pub api_key: Option<String>,
    /// The API base (defaults: `https://api.anthropic.com/v1`,
    /// `https://api.openai.com/v1`).
    pub base_url: Option<String>,
    /// Models tried, in order, when this one is unavailable or refuses.
    pub fallback: Vec<String>,
    /// The most output tokens a request may ask of this model.
    pub max_tokens: Option<u32>,
    /// Whole request, in seconds (default 120).
    pub timeout_secs: Option<u64>,
    /// Through the egress proxy of `[network]`.
    pub proxy: Option<bool>,
    /// Plain `http` in `prod` (e.g. a model server in the same pod).
    pub allow_http: Option<bool>,
    /// Anthropic: `output_config.effort` (`low` … `max`).
    pub effort: Option<String>,
    /// Anthropic: server-side fallback on refusals (default true).
    pub server_fallback: Option<bool>,
    /// Mock: the fixed answer (default: echo of the last user message).
    pub reply: Option<String>,
}

impl std::fmt::Debug for ModelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelConfig")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "***"))
            .field("base_url", &self.base_url)
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

struct Route {
    name: String,
    model: String,
    provider: Box<dyn Provider>,
    fallback: Vec<String>,
    max_tokens: Option<u32>,
}

/// The LLM gateway. Inject it with `#[inject] llm: Llm`; cheap to clone.
#[derive(Clone)]
pub struct Llm {
    inner: Arc<Inner>,
}

struct Inner {
    default: Option<String>,
    routes: BTreeMap<String, Route>,
    max_tokens: u32,
    sanitize: bool,
    redactor: Option<pii::Redactor>,
    restore: bool,
    tokens_per_day: u64,
    tenants: BTreeMap<String, u64>,
    store: Arc<dyn BudgetStore>,
}

const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];

impl Llm {
    /// Builds the gateway from `[llm]` with an in-memory budget store
    /// (normally done by the extension).
    pub fn from_config(config: &Config) -> Result<Self> {
        Self::build(config, None, Arc::new(MemoryBudgetStore::default()))
    }

    fn build(
        config: &Config,
        secrets: Option<Secrets>,
        store: Arc<dyn BudgetStore>,
    ) -> Result<Self> {
        let cfg: LlmConfig = config.get_section("llm")?;
        let network = phurax_core::NetworkConfig::load(config)?;
        let profile = config.profile();
        let mut routes = BTreeMap::new();
        for (name, m) in &cfg.models {
            routes.insert(
                name.clone(),
                route(name, m, profile, &network, secrets.clone())?,
            );
        }
        for (name, m) in &cfg.models {
            for f in &m.fallback {
                if f == name || !cfg.models.contains_key(f) {
                    return Err(Error::config(format!(
                        "llm.models.{name}.fallback: `{f}` is not another model in [llm.models]"
                    )));
                }
            }
        }
        let default = match (&cfg.default, cfg.models.len()) {
            (Some(d), _) if !cfg.models.contains_key(d) => {
                return Err(Error::config(format!(
                    "llm.default: `{d}` is not in [llm.models] (add [llm.models.{d}])"
                )));
            }
            (Some(d), _) => Some(d.clone()),
            (None, 1) => cfg.models.keys().next().cloned(),
            (None, 0) => None,
            (None, _) => {
                return Err(Error::config(
                    "llm.default is missing: name the model used when a request names none",
                ));
            }
        };
        let redactor = if cfg.pii.redact.unwrap_or(true) {
            Some(pii::Redactor::with_patterns(&cfg.pii.patterns)?)
        } else {
            None
        };
        Ok(Self {
            inner: Arc::new(Inner {
                default,
                routes,
                max_tokens: cfg.max_tokens.unwrap_or(4096),
                sanitize: cfg.sanitize.unwrap_or(true),
                redactor,
                restore: cfg.pii.restore.unwrap_or(true),
                tokens_per_day: cfg.budget.tokens_per_day.unwrap_or(0),
                tenants: cfg.budget.tenants,
                store,
            }),
        })
    }

    /// The configured model names.
    pub fn models(&self) -> Vec<String> {
        self.inner.routes.keys().cloned().collect()
    }

    /// Asks the default model one question.
    pub async fn ask(&self, prompt: impl Into<String>) -> Result<String> {
        Ok(self.chat(Chat::new().user(prompt)).await?.text)
    }

    /// Tokens a tenant (`None`: requests without one) used today.
    pub async fn used_today(&self, tenant: Option<&str>) -> Result<u64> {
        self.inner
            .store
            .used(tenant.unwrap_or("-"), budget::today())
            .await
    }

    /// Asks for JSON matching `T`'s schema and decodes it. The provider is
    /// asked for structured output; the answer is checked by decoding.
    pub async fn extract<T: DeserializeOwned + schemars::JsonSchema>(
        &self,
        mut chat: Chat,
    ) -> Result<T> {
        chat.schema = Some(strict_schema(schemars::schema_for!(T).to_value()));
        let (reply, redaction) = self.run(chat).await?;
        if reply.stop != Stop::End {
            return Err(Error::internal(anyhow::anyhow!(
                "LLM model `{}` stopped without a complete answer ({:?})",
                reply.model,
                reply.stop
            )));
        }
        let mut value: Value = serde_json::from_str(reply.text.trim()).map_err(|e| {
            Error::internal(anyhow::anyhow!(
                "LLM model `{}` answered no JSON: {e}",
                reply.model
            ))
        })?;
        if self.inner.restore {
            redaction.restore_json(&mut value);
        }
        serde_json::from_value(value).map_err(|e| {
            Error::internal(anyhow::anyhow!(
                "LLM model `{}` answered JSON that does not fit: {e}",
                reply.model
            ))
        })
    }

    /// Sends a request and returns the answer.
    pub async fn chat(&self, chat: Chat) -> Result<Reply> {
        let (mut reply, redaction) = self.run(chat).await?;
        if self.inner.restore {
            reply.text = redaction.restore(&reply.text);
        }
        Ok(reply)
    }

    async fn run(&self, chat: Chat) -> Result<(Reply, pii::Redaction)> {
        let inner = &self.inner;
        let name = chat
            .model
            .clone()
            .or_else(|| inner.default.clone())
            .ok_or_else(|| Error::config("no LLM model is configured: add [llm.models.<name>]"))?;
        let first = inner.routes.get(&name).ok_or_else(|| {
            Error::internal(anyhow::anyhow!(
                "LLM model `{name}` is not configured: add [llm.models.{name}]"
            ))
        })?;
        if chat.messages.first().map(|m| m.role) != Some(Role::User) {
            return Err(Error::internal(anyhow::anyhow!(
                "an LLM request must start with a user message (Chat::user)"
            )));
        }
        let tenant = chat.tenant.clone().unwrap_or_else(|| "-".into());
        let limit = inner
            .tenants
            .get(&tenant)
            .copied()
            .unwrap_or(inner.tokens_per_day);
        let day = budget::today();
        if limit > 0 {
            let used = inner.store.used(&tenant, day).await.map_err(|e| {
                tracing::warn!(error = %e, "LLM budget store unreachable");
                Error::unavailable("the LLM token budget cannot be checked")
            })?;
            if used >= limit {
                tracing::warn!(target: "phurax::audit", tenant = %tenant, used, limit, "LLM token budget used up");
                metrics::counter!("llm_budget_refusals_total").increment(1);
                return Err(Error::too_many_requests(
                    "the LLM token budget for today is used up",
                ));
            }
        }

        // What leaves the application.
        let mut redaction = pii::Redaction::default();
        let clean = |text: &str, redaction: &mut pii::Redaction| {
            let text = if inner.sanitize {
                phurax_ai::guard::sanitize(text)
            } else {
                text.to_string()
            };
            match &inner.redactor {
                Some(r) => r.redact(&text, redaction),
                None => text,
            }
        };
        let system = chat.system.as_deref().map(|s| clean(s, &mut redaction));
        let messages: Vec<Message> = chat
            .messages
            .iter()
            .map(|m| Message {
                role: m.role,
                content: clean(&m.content, &mut redaction),
            })
            .collect();

        let mut candidates = vec![first];
        for f in &first.fallback {
            if let Some(r) = inner.routes.get(f) {
                candidates.push(r);
            }
        }
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut outcome: Result<(provider::ProviderReply, &Route)> =
            Err(Error::unavailable("no LLM model answered"));
        let last = candidates.len() - 1;
        for (i, route) in candidates.into_iter().enumerate() {
            let max_tokens = chat
                .max_tokens
                .unwrap_or(inner.max_tokens)
                .min(route.max_tokens.unwrap_or(u32::MAX))
                .max(1);
            let attempt = Instant::now();
            let result = route
                .provider
                .complete(ProviderRequest {
                    model: &route.model,
                    system: system.as_deref(),
                    messages: &messages,
                    max_tokens,
                    schema: chat.schema.as_ref(),
                })
                .await;
            let kind = route.provider.kind();
            let label = match &result {
                Ok(r) if r.stop == Stop::Refusal => "refused",
                Ok(_) => "success",
                Err(Error::Unavailable(_)) => "unavailable",
                Err(_) => "error",
            };
            let labels = [
                ("model", route.name.clone()),
                ("provider", kind.to_string()),
                ("outcome", label.to_string()),
            ];
            metrics::counter!("llm_requests_total", &labels).increment(1);
            metrics::histogram!("llm_request_duration_seconds", &labels)
                .record(attempt.elapsed().as_secs_f64());
            if let Ok(r) = &result {
                usage.input_tokens += r.usage.input_tokens;
                usage.output_tokens += r.usage.output_tokens;
                for (k, n) in [
                    ("input", r.usage.input_tokens),
                    ("output", r.usage.output_tokens),
                ] {
                    metrics::counter!("llm_tokens_total", "model" => route.name.clone(), "provider" => kind, "kind" => k)
                        .increment(n);
                }
            }
            let retryable = match &result {
                Err(Error::Unavailable(_)) => true,
                Ok(r) => r.stop == Stop::Refusal,
                Err(_) => false,
            };
            let try_next = i < last && retryable;
            if try_next {
                tracing::info!(model = %route.name, outcome = label, "LLM falling back to the next model");
                continue;
            }
            outcome = result.map(|r| (r, route));
            break;
        }
        if usage.total() > 0
            && let Err(e) = inner.store.add(&tenant, day, usage.total()).await
        {
            tracing::warn!(error = %e, tenant = %tenant, "LLM tokens could not be counted");
        }
        let (status, answered) = match &outcome {
            Ok((r, route)) if r.stop == Stop::Refusal => ("refused", route.name.as_str()),
            Ok((_, route)) => ("success", route.name.as_str()),
            Err(_) => ("failure", name.as_str()),
        };
        tracing::info!(
            target: "phurax::audit",
            action = "llm",
            purpose = chat.purpose.as_deref().unwrap_or(""),
            subject = chat.subject.as_deref().unwrap_or("anonymous"),
            tenant = %tenant,
            requested = %name,
            model = answered,
            fallback = answered != name,
            input_tokens = usage.input_tokens,
            output_tokens = usage.output_tokens,
            redacted = redaction.len(),
            duration_ms = started.elapsed().as_millis() as u64,
            outcome = status,
            "audit"
        );
        let (r, route) = outcome?;
        Ok((
            Reply {
                text: r.text,
                model: route.name.clone(),
                provider_model: r.model,
                usage,
                stop: r.stop,
            },
            redaction,
        ))
    }
}

fn route(
    name: &str,
    m: &ModelConfig,
    profile: Profile,
    network: &phurax_core::NetworkConfig,
    secrets: Option<Secrets>,
) -> Result<Route> {
    let err = |msg: String| Error::config(format!("llm.models.{name}: {msg}"));
    if m.model.is_empty() {
        return Err(err("model is missing (the provider's model id)".into()));
    }
    let key = Key {
        name: name.to_string(),
        configured: m.api_key.clone().map(Secret::new),
        secrets,
    };
    let client = |default_base: &str| {
        let cfg = phurax_client::ClientConfig {
            base_url: Some(m.base_url.clone().unwrap_or_else(|| default_base.into())),
            timeout_secs: Some(m.timeout_secs.unwrap_or(120)),
            allow_http: m.allow_http,
            proxy: m.proxy,
            user_agent: Some("phurax-llm".into()),
            // Model providers are third parties: no trace ids.
            propagate_trace: Some(false),
            ..Default::default()
        };
        phurax_client::RestClient::with_network(&format!("llm.{name}"), &cfg, profile, network)
    };
    if m.effort.is_some() && m.provider != "anthropic" {
        return Err(err("effort is an Anthropic setting".into()));
    }
    if let Some(e) = &m.effort
        && !EFFORTS.contains(&e.as_str())
    {
        return Err(err(format!(
            "effort `{e}` is unknown (use {})",
            EFFORTS.join(", ")
        )));
    }
    let provider: Box<dyn Provider> = match m.provider.as_str() {
        "anthropic" => Box::new(provider::Anthropic {
            route: name.to_string(),
            client: client("https://api.anthropic.com/v1")?,
            key,
            effort: m.effort.clone(),
            server_fallback: m.server_fallback.unwrap_or(true),
        }),
        "openai" => Box::new(provider::OpenAi {
            route: name.to_string(),
            client: client("https://api.openai.com/v1")?,
            key,
        }),
        "mock" if profile == Profile::Prod => {
            return Err(err(
                "provider \"mock\" is for dev and test; configure a real provider for prod".into(),
            ));
        }
        "mock" => Box::new(provider::Mock {
            reply: m.reply.clone(),
        }),
        "" => {
            return Err(err(
                "provider is missing (\"anthropic\" or \"openai\")".into()
            ));
        }
        other => {
            return Err(err(format!(
                "provider `{other}` is unknown (use \"anthropic\", \"openai\" or \"mock\")"
            )));
        }
    };
    Ok(Route {
        name: name.to_string(),
        model: m.model.clone(),
        provider,
        fallback: m.fallback.clone(),
        max_tokens: m.max_tokens,
    })
}

/// A JSON schema in the subset structured output accepts: every object
/// closed (`additionalProperties: false`), no numeric or length constraints,
/// only common string formats. Decoding checks the type afterwards.
fn strict_schema(mut schema: Value) -> Value {
    fn walk(v: &mut Value) {
        match v {
            Value::Object(map) => {
                for k in [
                    "$schema",
                    "minimum",
                    "maximum",
                    "exclusiveMinimum",
                    "exclusiveMaximum",
                    "multipleOf",
                    "minLength",
                    "maxLength",
                    "minItems",
                    "maxItems",
                    "uniqueItems",
                ] {
                    map.remove(k);
                }
                const FORMATS: [&str; 10] = [
                    "date-time",
                    "time",
                    "date",
                    "duration",
                    "email",
                    "hostname",
                    "uri",
                    "ipv4",
                    "ipv6",
                    "uuid",
                ];
                if map
                    .get("format")
                    .and_then(Value::as_str)
                    .is_some_and(|f| !FORMATS.contains(&f))
                {
                    map.remove("format");
                }
                if map.get("type").and_then(Value::as_str) == Some("object")
                    || map.contains_key("properties")
                {
                    map.insert("additionalProperties".into(), Value::Bool(false));
                }
                map.values_mut().for_each(walk);
            }
            Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut schema);
    schema
}

impl Component for Llm {
    fn build(c: &Container) -> BoxFuture<'_, Result<Self>> {
        Box::pin(async move {
            c.try_get::<Llm>().map(|l| (*l).clone()).ok_or_else(|| {
                Error::Injection("`Llm` is provided by the llm extension (feature `llm`)".into())
            })
        })
    }
}

/// Builds the gateway from `[llm]` at startup.
#[derive(Default)]
pub struct LlmExtension;

#[async_trait]
impl Extension for LlmExtension {
    fn name(&self) -> &'static str {
        "llm"
    }

    async fn register(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let store: String = config.get_or("llm.budget.store", "memory".to_string())?;
        let store: Arc<dyn BudgetStore> = match store.as_str() {
            "memory" => Arc::new(MemoryBudgetStore::default()),
            "redis" => redis_store(container)?,
            other => {
                return Err(Error::config(format!(
                    "llm.budget.store: `{other}` is unknown (use \"memory\" or \"redis\")"
                )));
            }
        };
        let secrets = container.try_get::<Secrets>().map(|s| (*s).clone());
        let llm = Llm::build(config, secrets, store)?;
        tracing::info!(models = ?llm.models(), default = ?llm.inner.default, "LLM gateway ready");
        container.insert(llm);
        Ok(())
    }
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn BudgetStore>> {
    Err(Error::config(
        "llm.budget.store = \"redis\" needs the `redis` feature of phurax (`cargo phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container) -> Result<Arc<dyn BudgetStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config("llm.budget.store = \"redis\" needs the redis extension (`[redis] url`)")
    })?;
    Ok(Arc::new(budget::redis_store::RedisBudgetStore(
        redis.connection(),
    )))
}

#[cfg(test)]
mod tests;

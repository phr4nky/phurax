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
//!   instances. Each call counts an estimate (its input and `max_tokens`)
//!   before it is sent, in one step with the check, and is settled to what
//!   it used afterwards; a call that fails or reports no usage keeps its
//!   estimate counted. A request may still go over by its own size.
//! - **Fallback.** When a model is unavailable (timeout, `429`, `5xx`) or
//!   refuses, the models in its `fallback` list are tried in order. On
//!   Anthropic models that support it, refusals also fall back on the
//!   server (`fallbacks: "default"`; `server_fallback = false` turns it off).
//! - **Audit and metrics.** One `phurax::audit` event per call (subject,
//!   tenant, model, tokens, duration, outcome; never the text), and the
//!   metrics `llm_requests_total`, `llm_tokens_total` and
//!   `llm_request_duration_seconds`.
//! - **Governance** (see [`governance`]): declared uses under
//!   `[llm.purposes]` with allowed callers, models and data rules; kill
//!   switches; the AI register ([`Llm::register`]).
//! - **Agents** (see [`agent`]): `#[agent]` lets a model call your
//!   `#[tool]` methods with the caller's rights.
//! - **The network rules of the REST client**: `[network]` certificate
//!   authorities, `proxy = true` for the egress proxy, plain `http` only
//!   outside `prod` or with `allow_http = true`, upstream bodies never
//!   returned to callers.

pub mod a2a;
pub mod ag_ui;
pub mod agent;
pub mod aibom;
pub mod approval;
mod batch;
mod budget;
pub mod eval;
#[cfg(test)]
mod fuzz;
pub mod governance;
mod image;
pub mod leak;
mod markup;
pub mod mcp_client;
pub mod pii;
mod provider;
mod rerank;
pub mod stream;
mod telemetry;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::Instant;

use async_trait::async_trait;
use phurax_core::{
    BoxFuture, Component, Config, Container, Error, Extension, Principal, Profile, Result, Secret,
    Secrets, Tenant,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub use a2a::{A2aClient, A2aClientConfig, A2aClients, A2aExtension};
pub use ag_ui::AgUiExtension;
pub use agent::{Agent, AgentEvent, AgentReply, AgentSpec, AgentStep};
pub use approval::{ApprovalStore, MemoryApprovalStore, PendingApproval};
pub use budget::{BudgetStore, MemoryBudgetStore};
pub use governance::{PersonalData, Purpose, PurposeConfig, Register};
pub use image::Image;
pub use leak::AnswerGuard;
pub use mcp_client::{McpClient, McpClientConfig, McpClients};
use provider::{Key, Provider, ProviderRequest};
pub use rerank::{Ranked, Ranking, Rerank};
pub use stream::ChatStream;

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

/// Part of a turn: text, an image, a tool call of the model, or a tool's
/// result.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Part {
    Text(String),
    /// Text in a user turn the server did not verify: what an AG-UI client
    /// says the agent replied earlier, already wrapped as untrusted. It
    /// goes to the model as text, never to the auto-approval reviewer.
    Quoted(String),
    Image(Image),
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        id: String,
        content: String,
        is_error: bool,
    },
}

/// A message as it goes to the provider.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Turn {
    pub(crate) role: Role,
    pub(crate) parts: Vec<Part>,
}

impl Turn {
    pub(crate) fn text(role: Role, text: impl Into<String>) -> Self {
        Self {
            role,
            parts: vec![Part::Text(text.into())],
        }
    }
}

impl From<Message> for Turn {
    fn from(m: Message) -> Self {
        Turn::text(m.role, m.content)
    }
}

/// A tool offered to the model.
#[derive(Clone, Debug)]
pub(crate) struct ToolSpec {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) schema: Value,
}

/// A tool the model asked to call.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ToolCall {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) input: Value,
}

/// A request to a model.
#[derive(Clone, Debug, Default)]
pub struct Chat {
    system: Option<String>,
    messages: Vec<Turn>,
    tools: Vec<ToolSpec>,
    max_tokens: Option<u32>,
    model: Option<String>,
    principal: Option<Principal>,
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
        self.messages.push(Turn::text(Role::User, text));
        self
    }

    /// Adds a user message whose text follows `quoted`, text the server
    /// did not verify (already wrapped as untrusted): the model gets both,
    /// the auto-approval reviewer only `text`.
    pub(crate) fn user_after_quoted(mut self, quoted: String, text: String) -> Self {
        self.messages.push(Turn {
            role: Role::User,
            parts: vec![Part::Quoted(quoted), Part::Text(text)],
        });
        self
    }

    /// Adds a user message with an image (for models that see: Claude, GPT
    /// and other vision models). The image is sent as it is: personal data
    /// in it cannot be replaced, so a use with `personal_data = "block"`
    /// refuses it.
    pub fn user_image(mut self, text: impl Into<String>, image: Image) -> Self {
        let text = text.into();
        let mut parts = vec![Part::Image(image)];
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        self.messages.push(Turn {
            role: Role::User,
            parts,
        });
        self
    }

    /// Adds a model message (an earlier answer, for multi-turn chats).
    pub fn assistant(mut self, text: impl Into<String>) -> Self {
        self.messages.push(Turn::text(Role::Assistant, text));
        self
    }

    /// Adds messages.
    pub fn messages(mut self, messages: impl IntoIterator<Item = Message>) -> Self {
        self.messages.extend(messages.into_iter().map(Turn::from));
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
    /// from its budget (a caller without a tenant leaves the one set with
    /// [`tenant`](Self::tenant)), and a purpose's `roles` and `permissions`
    /// are checked against it.
    pub fn on_behalf_of(mut self, principal: &Principal) -> Self {
        // A caller without a tenant keeps the tenant set with `tenant`.
        if principal.tenant.is_some() {
            self.tenant = principal.tenant.clone();
        }
        self.principal = Some(principal.clone());
        self
    }

    /// The tenant whose budget pays (for work without a caller, e.g. jobs).
    pub fn tenant(mut self, tenant: &Tenant) -> Self {
        self.tenant = Some(tenant.id().to_string());
        self
    }

    /// The use, by its name in `[llm.purposes]`: its rules apply (allowed
    /// callers and models, personal data, budget). Without declared
    /// purposes it is a free label for the audit event.
    pub fn purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = Some(purpose.into());
        self
    }
}

/// What a text is embedded for: some models embed documents and the
/// questions that look for them differently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EmbedKind {
    /// Text to be found (stored).
    #[default]
    Document,
    /// A question that looks for documents.
    Query,
}

/// A request for embedding vectors.
#[derive(Clone, Debug, Default)]
pub struct Embed {
    texts: Vec<String>,
    kind: EmbedKind,
    model: Option<String>,
    principal: Option<Principal>,
    tenant: Option<String>,
    purpose: Option<String>,
}

impl Embed {
    /// Texts to be stored and found.
    pub fn documents(texts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            texts: texts.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// A question to search with.
    pub fn query(text: impl Into<String>) -> Self {
        Self {
            texts: vec![text.into()],
            kind: EmbedKind::Query,
            ..Self::default()
        }
    }

    /// The model, by its name in `[llm.models]` (default `[llm] embedding`).
    pub fn model(mut self, name: impl Into<String>) -> Self {
        self.model = Some(name.into());
        self
    }

    /// The caller (audit, budget, the use's callers); see [`Chat::on_behalf_of`].
    pub fn on_behalf_of(mut self, principal: &Principal) -> Self {
        // A caller without a tenant keeps the tenant set with `tenant`.
        if principal.tenant.is_some() {
            self.tenant = principal.tenant.clone();
        }
        self.principal = Some(principal.clone());
        self
    }

    /// The tenant whose budget pays.
    pub fn tenant(mut self, tenant: &Tenant) -> Self {
        self.tenant = Some(tenant.id().to_string());
        self
    }

    /// The declared use; see [`Chat::purpose`].
    pub fn purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = Some(purpose.into());
        self
    }
}

/// Embedding vectors, one per text, in order.
#[derive(Clone, Debug)]
pub struct Embeddings {
    /// The vectors.
    pub vectors: Vec<Vec<f32>>,
    /// The `[llm.models]` name that embedded them.
    pub model: String,
    /// The provider's model id, as it reported it.
    pub provider_model: String,
    /// Tokens (input only).
    pub usage: Usage,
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
    /// It asked to call tools (only for [`Agent`]s).
    ToolUse,
    /// Anything else the provider reported.
    Other,
}

/// Tokens of one call (all attempts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Usage {
    /// Prompt tokens, including cached ones.
    pub input_tokens: u64,
    /// Generated tokens.
    pub output_tokens: u64,
    /// Prompt tokens read from the provider's prompt cache (part of
    /// `input_tokens`).
    pub cache_read_tokens: u64,
    /// Prompt tokens written to the provider's prompt cache (part of
    /// `input_tokens`).
    pub cache_write_tokens: u64,
    /// What the call counted against the token budgets: tokens weighted by
    /// what they cost (cache reads less, cache writes more).
    pub counted_tokens: u64,
}

impl Usage {
    /// Input plus output.
    pub fn total(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Input and output tokens (no cache use).
    pub fn new(input_tokens: u64, output_tokens: u64) -> Self {
        Self {
            input_tokens,
            output_tokens,
            counted_tokens: input_tokens.saturating_add(output_tokens),
            ..Self::default()
        }
    }
}

impl std::ops::AddAssign for Usage {
    fn add_assign(&mut self, other: Self) {
        // Counts the provider reports: never overflowing.
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
        self.counted_tokens = self.counted_tokens.saturating_add(other.counted_tokens);
    }
}

/// How long a model's provider keeps a prompt in its cache
/// (`llm.models.<name>.cache`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheTtl {
    Off,
    FiveMinutes,
    OneHour,
}

impl CacheTtl {
    fn parse(model: &str, value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("5m") => Ok(Self::FiveMinutes),
            Some("1h") => Ok(Self::OneHour),
            Some("off") => Ok(Self::Off),
            Some(other) => Err(Error::config(format!(
                "llm.models.{model}.cache: `{other}` is not one of \"5m\", \"1h\", \"off\""
            ))),
        }
    }
}

/// The tokens an answer counts against the budgets, weighted by price:
/// a cache read counts a tenth (Anthropic) or half (others, whose
/// discounts differ by model), a cache write a quarter more (5 minutes) or
/// double (1 hour). Rounded up.
pub(crate) fn counted(kind: &str, ttl: CacheTtl, u: &Usage) -> u64 {
    // The counts come from the provider: saturating, never overflowing.
    let cached = u.cache_read_tokens.saturating_add(u.cache_write_tokens);
    let plain = u
        .input_tokens
        .saturating_sub(cached)
        .saturating_add(u.output_tokens);
    let read = if kind == "anthropic" {
        u.cache_read_tokens.div_ceil(10)
    } else {
        u.cache_read_tokens.div_ceil(2)
    };
    let write = match ttl {
        CacheTtl::OneHour => u.cache_write_tokens.saturating_mul(2),
        _ => u.cache_write_tokens.saturating_mul(5).div_ceil(4),
    };
    plain.saturating_add(read).saturating_add(write)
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
    /// Who runs the model: `Anthropic`, `OpenAI`, the host of `base_url`
    /// for other OpenAI-compatible servers, or `mock`.
    pub provider: String,
    /// Tokens of all attempts.
    pub usage: Usage,
    /// Why it stopped.
    pub stop: Stop,
    tool_calls: Vec<ToolCall>,
}

impl phurax_web::Discloses for Reply {
    /// `machine-generated`, with the provider's model id and the provider.
    fn disclosure(&self) -> phurax_web::Disclosure {
        phurax_web::Disclosure::new(phurax_web::AiMode::MachineGenerated)
            .model(&self.provider_model)
            .provider(&self.provider)
    }
}

/// `[llm]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LlmConfig {
    /// The model used when a request names none (optional with one model).
    pub default: Option<String>,
    /// The embedding model (`provider = "voyage"`, `"openai"` or `"mock"`).
    pub embedding: Option<String>,
    /// The rerank model for [`Llm::rerank`] (`provider = "voyage"`,
    /// `"openai"` for vLLM, Text Embeddings Inference and other
    /// `POST /rerank` servers, or `"mock"`).
    pub rerank: Option<String>,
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
    /// `false` refuses every call (`503`); see also [`Llm::set_enabled`].
    pub enabled: Option<bool>,
    /// Seconds between two looks at a running [`Llm::batch`] (default 30).
    pub batch_poll_secs: Option<u64>,
    /// Every call must name a declared purpose (default: true when
    /// `[llm.purposes]` declares any).
    pub require_purpose: Option<bool>,
    /// `[llm.purposes.<name>]`: declared uses (see [`governance`]).
    pub purposes: BTreeMap<String, PurposeConfig>,
    /// What an [`Agent`] does with a tool result that looks like a prompt
    /// injection: `block` (default: the model gets an error instead),
    /// `sanitize` (invisible characters removed, finding logged) or `off`.
    pub tool_output_guard: Option<phurax_ai::guard::OutputGuard>,
    /// What happens to an answer with secrets or personal data the model
    /// wrote: `redact` (default: `[WITHHELD_<KIND>]`), `block` (an error)
    /// or `off` (see [`leak`]).
    pub answer_guard: Option<AnswerGuard>,
    /// Hosts that images in answers may load from (Markdown `![…](…)`,
    /// HTML `<img>`); images from other hosts are withheld by the answer
    /// guard (`[WITHHELD_IMAGE]`). Relative sources always stay; `["*"]`
    /// allows any host.
    pub image_hosts: Vec<String>,
    /// Regulations whose specific references the AI-BOM findings add, opt-in:
    /// `["eu-ai-act"]`. Without it the findings name practices only.
    pub regulations: Vec<String>,
    /// `[llm.approvals]`: who decides on calls of `#[agent(approve = …)]`
    /// tools (see [`approval`]).
    pub approvals: ApprovalsConfig,
    /// Put the agents' instructions (system prompts) into the AI-BOM as
    /// written (default false: their SHA-256 and length only, so a shared
    /// BOM does not hand out the prompts).
    pub aibom_prompts: Option<bool>,
    /// The most tool calls an [`Agent`] runs of one model turn (default 16,
    /// 1 to 1000): the calls beyond it are not run, the model is told so.
    pub max_tool_calls_per_turn: Option<u32>,
}

/// `[llm.approvals]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalsConfig {
    /// `"auto"` (a reviewer model decides, a person only when it is unsure
    /// and the agent names approvers) or `"human"` (always a person). The
    /// default `"auto"` holds in dev and test only: elsewhere an agent with
    /// `approve` tools does not start until `mode` is set.
    pub mode: Option<String>,
    /// The `[llm.models]` key of the reviewer (default: the agent's model).
    pub reviewer: Option<String>,
    /// Rules for the reviewer, by agent type name:
    /// `OrderAgent = "Cancel only orders the customer names."`.
    pub policies: BTreeMap<String, String>,
    /// Where waiting runs are kept: `"memory"` (default) or `"redis"`.
    pub store: Option<String>,
    /// How long a run waits for a person (default 86400, 60 to 2592000).
    pub ttl_secs: Option<u64>,
    /// How long after the call a run of a caller whose credential has no
    /// end of its own (no `exp` claim: API keys without an expiry, passkey
    /// sessions, client certificates), or one the server can revoke (API
    /// keys, browser sessions: the earlier of this and their `exp`), can
    /// still be approved (default 3600, at most `ttl_secs`). Approved later,
    /// it could run with rights the caller has lost since. A revoked API
    /// key or a logged-out session ends it when the decision comes.
    pub requester_ttl_secs: Option<u64>,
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
    /// A pattern that can match a markup character (`` < > " ' ` = ( ) [ ]
    /// \ ``, as `\S` or `.` can) is refused at startup: its value, put back
    /// into the answer, could open a tag or link the answer guard never saw.
    pub patterns: BTreeMap<String, String>,
}

/// `[llm.budget]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// `"memory"` (per instance, default) or `"redis"` (shared).
    pub store: Option<String>,
    /// Tokens per tenant and UTC day (0 or unset: no limit). Requests
    /// without a tenant share one budget, limited by `tenants."-"` if set;
    /// a tenant whose id is `-` is counted apart from them.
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
    /// Anthropic: prompt caching, `"5m"` (default), `"1h"` or `"off"`. The
    /// system prompt and tools are cached, and conversations of more than
    /// one message up to their last turn; a tenant's or caller's (a chat
    /// `on_behalf_of` a principal) conversations only when `cache` is set
    /// explicitly, as the provider's cache is shared by all requests under
    /// one API key and a cache hit would confirm another tenant's or user's
    /// guess of a recent conversation. OpenAI-compatible providers
    /// cache on their own.
    pub cache: Option<String>,
    /// Mock: the fixed answer (default: echo of the last user message).
    pub reply: Option<String>,
    /// `false` takes it out of service (requests go to its fallbacks).
    pub enabled: Option<bool>,
    /// Embedding models: the vector size, if the model offers a choice.
    pub dimensions: Option<u32>,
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
    host: Option<String>,
    /// Who runs the model, for [`Reply::provider`].
    vendor: String,
    provider: Box<dyn Provider>,
    fallback: Vec<String>,
    max_tokens: Option<u32>,
    dimensions: Option<u32>,
    cache: CacheTtl,
}

/// The LLM gateway. Inject it with `#[inject] llm: Llm`; cheap to clone.
#[derive(Clone)]
pub struct Llm {
    inner: Arc<Inner>,
}

struct Inner {
    container: OnceLock<Weak<Container>>,
    approvals: Arc<dyn ApprovalStore>,
    approval_ttl: std::time::Duration,
    /// See [`ApprovalsConfig::requester_ttl_secs`].
    approval_requester_ttl: std::time::Duration,
    approval_mode: approval::Mode,
    approval_reviewer: Option<String>,
    approval_policies: BTreeMap<String, String>,
    /// `[auth.permissions]`: a paused run keeps its caller without the
    /// mapped permissions and gets this mapping again when it continues.
    permissions: Option<phurax_core::PermissionMap>,
    tool_output_guard: phurax_ai::guard::OutputGuard,
    enabled: AtomicBool,
    disabled_models: RwLock<BTreeSet<String>>,
    require_purpose: bool,
    regulations: Vec<String>,
    purposes: BTreeMap<String, Purpose>,
    pii_kinds: Vec<String>,
    store_kind: String,
    default: Option<String>,
    embedding: Option<String>,
    rerank: Option<String>,
    routes: BTreeMap<String, Route>,
    max_tokens: u32,
    /// See [`LlmConfig::max_tool_calls_per_turn`].
    max_tool_calls: usize,
    /// See [`LlmConfig::aibom_prompts`].
    aibom_prompts: bool,
    batch_poll: std::time::Duration,
    sanitize: bool,
    redactor: Option<pii::Redactor>,
    leaks: Arc<leak::Leaks>,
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
        Self::build(
            config,
            None,
            Arc::new(MemoryBudgetStore::default()),
            Arc::new(MemoryApprovalStore::default()),
        )
    }

    fn build(
        config: &Config,
        secrets: Option<Secrets>,
        store: Arc<dyn BudgetStore>,
        approvals: Arc<dyn ApprovalStore>,
    ) -> Result<Self> {
        let approval_ttl: u64 = config.get_or("llm.approvals.ttl_secs", 86_400)?;
        if !(60..=30 * 86_400).contains(&approval_ttl) {
            return Err(Error::config(
                "llm.approvals.ttl_secs: 60 to 2592000 (how long a tool call waits for a decision)",
            ));
        }
        let requester_ttl: u64 = config.get_or(
            "llm.approvals.requester_ttl_secs",
            3_600u64.min(approval_ttl),
        )?;
        if !(60..=approval_ttl).contains(&requester_ttl) {
            return Err(Error::config(format!(
                "llm.approvals.requester_ttl_secs: 60 to {approval_ttl} (llm.approvals.ttl_secs): \
                 how long a call of a caller without a token expiry (API key, client \
                 certificate) can be approved"
            )));
        }
        let approval_mode = match config
            .get_or("llm.approvals.mode", "auto".to_string())?
            .as_str()
        {
            "auto" => approval::Mode::Auto,
            "human" => approval::Mode::Human,
            other => {
                return Err(Error::config(format!(
                    "llm.approvals.mode: `{other}` is unknown (use \"auto\": a reviewer model \
                     decides, a person only when it is unsure; or \"human\")"
                )));
            }
        };
        let approval_reviewer: Option<String> = config.get_opt("llm.approvals.reviewer")?;
        let approval_policies: BTreeMap<String, String> =
            config.get_or("llm.approvals.policies", BTreeMap::new())?;
        let permissions: phurax_core::PermissionMap = config.get_section("auth.permissions")?;
        let store_kind: String = config.get_or("llm.budget.store", "memory".to_string())?;
        let cfg: LlmConfig = config.get_section("llm")?;
        for r in &cfg.regulations {
            if !aibom::REGULATIONS.contains(&r.as_str()) {
                return Err(Error::config(format!(
                    "llm.regulations: `{r}` is unknown (known: {:?}); leave it out unless you \
                     want its references in `cargo-phurax aibom`",
                    aibom::REGULATIONS
                )));
            }
        }
        let max_tool_calls = cfg.max_tool_calls_per_turn.unwrap_or(16);
        if !(1..=1000).contains(&max_tool_calls) {
            return Err(Error::config(
                "llm.max_tool_calls_per_turn: 1 to 1000 (the most tool calls an agent runs of \
                 one model turn; default 16)",
            ));
        }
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
        for (key, name, what) in [
            ("embedding", &cfg.embedding, "embeddings"),
            ("rerank", &cfg.rerank, "rerank API"),
        ] {
            let Some(e) = name else { continue };
            match cfg.models.get(e) {
                None => {
                    return Err(Error::config(format!(
                        "llm.{key}: `{e}` is not in [llm.models] (add [llm.models.{e}])"
                    )));
                }
                Some(m) if m.provider == "anthropic" => {
                    return Err(Error::config(format!(
                        "llm.{key}: `{e}` is an Anthropic model, which has no {what}; use \
                         provider = \"voyage\" (or \"openai\")"
                    )));
                }
                Some(_) => {}
            }
        }
        let mut purposes = BTreeMap::new();
        for (name, p) in &cfg.purposes {
            purposes.insert(
                name.clone(),
                governance::Purpose::from_config(name, p, &cfg.models)?,
            );
        }
        let disabled_models = cfg
            .models
            .iter()
            .filter(|(_, m)| m.enabled == Some(false))
            .map(|(n, _)| n.clone())
            .collect();
        let mut pii_kinds: Vec<String> = ["EMAIL", "IBAN", "CARD", "PHONE", "IP"]
            .into_iter()
            .map(String::from)
            .collect();
        pii_kinds.extend(cfg.pii.patterns.keys().map(|k| k.to_ascii_uppercase()));
        let redactor = if cfg.pii.redact.unwrap_or(true) {
            Some(pii::Redactor::with_patterns(&cfg.pii.patterns)?)
        } else {
            None
        };
        Ok(Self {
            inner: Arc::new(Inner {
                container: OnceLock::new(),
                approvals,
                approval_ttl: std::time::Duration::from_secs(approval_ttl),
                approval_requester_ttl: std::time::Duration::from_secs(requester_ttl),
                approval_mode,
                approval_reviewer,
                approval_policies,
                permissions: (!permissions.is_empty()).then_some(permissions),
                tool_output_guard: cfg
                    .tool_output_guard
                    .unwrap_or(phurax_ai::guard::OutputGuard::Block),
                enabled: AtomicBool::new(cfg.enabled.unwrap_or(true)),
                disabled_models: RwLock::new(disabled_models),
                require_purpose: cfg.require_purpose.unwrap_or(!purposes.is_empty()),
                regulations: cfg.regulations.clone(),
                purposes,
                pii_kinds,
                store_kind,
                default,
                embedding: cfg.embedding.clone(),
                rerank: cfg.rerank.clone(),
                routes,
                max_tokens: cfg.max_tokens.unwrap_or(4096),
                max_tool_calls: max_tool_calls as usize,
                aibom_prompts: cfg.aibom_prompts.unwrap_or(false),
                batch_poll: std::time::Duration::from_secs(cfg.batch_poll_secs.unwrap_or(30)),
                sanitize: cfg.sanitize.unwrap_or(true),
                redactor,
                leaks: Arc::new({
                    let leaks = leak::Leaks::new(
                        cfg.answer_guard.unwrap_or_default(),
                        cfg.models
                            .values()
                            .filter_map(|m| m.api_key.clone())
                            .collect(),
                    )
                    .with_image_hosts(cfg.image_hosts.clone());
                    // Keys kept (and rotated) in the secret store count
                    // as well, at their current value.
                    match &secrets {
                        Some(secrets) => leaks.with_stored(
                            secrets.clone(),
                            cfg.models
                                .keys()
                                .map(|name| format!("llm.models.{name}.api_key"))
                                .collect(),
                        ),
                        None => leaks,
                    }
                }),
                restore: cfg.pii.restore.unwrap_or(true),
                tokens_per_day: cfg.budget.tokens_per_day.unwrap_or(0),
                tenants: cfg.budget.tenants,
                store,
            }),
        })
    }

    /// Switches all calls on or off at runtime (the kill switch): while
    /// off, every call fails with `503`. Audited.
    pub fn set_enabled(&self, enabled: bool) {
        self.inner.enabled.store(enabled, Ordering::Relaxed);
        tracing::warn!(target: "phurax::audit", action = "llm.switch", enabled, "LLM calls switched");
    }

    /// Whether calls are allowed.
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled.load(Ordering::Relaxed)
    }

    /// Takes a model out of service or back: requests go to its fallbacks
    /// meanwhile. Audited.
    pub fn set_model_enabled(&self, model: &str, enabled: bool) -> Result<()> {
        if !self.inner.routes.contains_key(model) {
            return Err(Error::not_found(format!("no LLM model `{model}`")));
        }
        let mut off = self
            .inner
            .disabled_models
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if enabled {
            off.remove(model);
        } else {
            off.insert(model.to_string());
        }
        tracing::warn!(target: "phurax::audit", action = "llm.switch", model, enabled, "LLM model switched");
        Ok(())
    }

    /// The AI register: models, declared purposes and their controls.
    pub fn register(&self) -> Register {
        let inner = &self.inner;
        let off = inner
            .disabled_models
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Register {
            enabled: self.is_enabled(),
            require_purpose: inner.require_purpose,
            regulations: inner.regulations.clone(),
            default_model: inner.default.clone(),
            models: inner
                .routes
                .values()
                .map(|r| governance::ModelEntry {
                    name: r.name.clone(),
                    provider: r.provider.kind().to_string(),
                    model: r.model.clone(),
                    host: r.host.clone(),
                    fallback: r.fallback.clone(),
                    enabled: !off.contains(&r.name),
                })
                .collect(),
            purposes: inner.purposes.values().cloned().collect(),
            agents: agent::agents()
                .into_iter()
                .map(|a| governance::AgentEntry {
                    name: a.name.to_string(),
                    instructions: a.instructions.to_string(),
                    purpose: a.purpose.map(str::to_string),
                    model: a.model.map(str::to_string),
                    tools: a.tools.iter().map(|t| t.to_string()).collect(),
                    mcp: a.mcp.iter().map(|t| t.to_string()).collect(),
                    agents: a.agents.iter().map(|t| t.to_string()).collect(),
                    max_steps: a.max_steps,
                    approve: a.approve.iter().map(|t| t.to_string()).collect(),
                    approvers: a.approvers.iter().map(|t| t.to_string()).collect(),
                })
                .collect(),
            tool_output_guard: format!("{:?}", inner.tool_output_guard).to_ascii_lowercase(),
            personal_data: governance::PersonalDataEntry {
                redact: inner.redactor.is_some(),
                restore: inner.restore,
                kinds: inner.pii_kinds.clone(),
            },
            budget: governance::BudgetEntry {
                tokens_per_day: inner.tokens_per_day,
                tenants_with_own_budget: inner.tenants.len(),
                store: inner.store_kind.clone(),
            },
            export_prompts: inner.aibom_prompts,
        }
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
            .used(&budget::tenant_key(tenant), budget::today())
            .await
    }

    /// Asks for JSON matching `T`'s schema and decodes it. The provider is
    /// asked for structured output (without the numeric, length and item
    /// constraints providers refuse); the answer is checked by decoding
    /// and against those constraints of `T`'s schema (`#[schemars(range,
    /// length)]`: `minimum`, `maximum`, `exclusiveMinimum`,
    /// `exclusiveMaximum`, `multipleOf`, `minLength`, `maxLength`,
    /// `minItems`, `maxItems`, `uniqueItems`); an answer outside them is an
    /// error.
    pub async fn extract<T: DeserializeOwned + schemars::JsonSchema>(
        &self,
        chat: Chat,
    ) -> Result<T> {
        Ok(self.extract_with_usage(chat).await?.0)
    }

    /// [`Llm::extract`] and the tokens it used.
    pub(crate) async fn extract_with_usage<T: DeserializeOwned + schemars::JsonSchema>(
        &self,
        mut chat: Chat,
    ) -> Result<(T, Usage)> {
        let full = schemars::schema_for!(T).to_value();
        chat.schema = Some(strict_schema(full.clone()));
        let purpose = chat
            .purpose
            .as_deref()
            .and_then(|name| self.inner.purposes.get(name));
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
        // The answer guard on what the application reads: the decoded
        // strings, keys and numbers (the JSON text was checked as well, but
        // its escapes hide tags, images and split secrets). Before personal
        // data is put back, as for text answers.
        let personal = self.redactor_for(purpose).1;
        let (checked, _) = self
            .inner
            .leaks
            .check_json(&mut value, personal.as_ref(), &reply.model);
        checked?;
        if self.inner.restore {
            redaction.restore_json(&mut value);
        }
        // What strict_schema left out for the provider is checked here.
        let mut outside = Vec::new();
        constraint_violations(&full, &full, &value, "", 0, &mut outside);
        if let Some(first) = outside.first() {
            return Err(Error::internal(anyhow::anyhow!(
                "LLM model `{}` answered JSON outside the schema: {first}",
                reply.model
            )));
        }
        let value = serde_json::from_value(value).map_err(|e| {
            Error::internal(anyhow::anyhow!(
                "LLM model `{}` answered JSON that does not fit: {e}",
                reply.model
            ))
        })?;
        Ok((value, reply.usage))
    }

    /// Sends a request and returns the answer.
    pub async fn chat(&self, chat: Chat) -> Result<Reply> {
        let (mut reply, redaction) = self.run(chat).await?;
        if self.inner.restore {
            reply.text = redaction.restore(&reply.text);
        }
        Ok(reply)
    }

    /// Like [`chat`](Self::chat), with the text as the model writes it:
    /// every rule of `chat` applies (kill switches, the declared use and its
    /// callers, budgets, personal data, fallback until the first piece,
    /// audit). Refusals (budget, use, caller) are errors here, before
    /// anything streams. See [`ChatStream`].
    pub async fn chat_stream(&self, chat: Chat) -> Result<ChatStream> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let llm = self.clone();
        // In the caller's audit scope: the chat's audit events name the client.
        phurax_core::audit::spawn(async move {
            let item = match llm.run_inner(chat, Some(tx.clone())).await {
                Ok((mut reply, redaction)) => {
                    if llm.inner.restore {
                        reply.text = redaction.restore(&reply.text);
                    }
                    stream::Item::Done(reply)
                }
                Err(e) => stream::Item::Failed(e),
            };
            let _ = tx.send(item);
        });
        match rx.recv().await {
            Some(stream::Item::Failed(e)) => Err(e),
            Some(first) => Ok(ChatStream::new(rx, first)),
            None => Err(Error::unavailable("the LLM stream ended before it began")),
        }
    }

    /// Embedding vectors for texts, under the same rules as a chat: kill
    /// switches, the declared use and its callers, budgets, personal data
    /// (replaced before sending; `block` refuses). There is no fallback:
    /// vectors of different models cannot be compared.
    pub async fn embed(&self, req: Embed) -> Result<Embeddings> {
        let inner = &self.inner;
        let mut admitted = self
            .admit(
                req.purpose.as_deref(),
                req.principal.as_ref(),
                req.tenant.as_deref(),
            )
            .await?;
        if req.texts.is_empty() || req.texts.iter().any(|t| t.trim().is_empty()) {
            return Err(Error::internal(anyhow::anyhow!(
                "an embedding request needs texts, none of them empty"
            )));
        }
        let name = req
            .model
            .clone()
            .or_else(|| inner.embedding.clone())
            .ok_or_else(|| {
                Error::config("no embedding model is configured: set [llm] embedding = \"<model>\"")
            })?;
        let route = self.direct_route(&admitted, &name)?;
        let (texts, redaction) = self.redact_all(&admitted, &req.texts)?;
        let chars: usize = texts.iter().map(|t| t.chars().count()).sum();
        self.reserve(&mut admitted, (chars as u64).div_ceil(4))
            .await?;
        let started = Instant::now();
        let span = telemetry::inference("embeddings", route, None);
        let result = tracing::Instrument::instrument(
            route.provider.embed(provider::EmbedRequest {
                model: &route.model,
                texts: &texts,
                kind: req.kind,
                dimensions: route.dimensions,
            }),
            span.clone(),
        )
        .await;
        telemetry::embed_done(
            &span,
            "embeddings",
            route,
            result
                .as_ref()
                .map(|r| r.tokens)
                .map_err(telemetry::error_type),
            started,
        );
        let tokens = result.as_ref().map(|r| r.tokens).unwrap_or(0);
        record_direct(route, result.as_ref().err(), tokens, started);
        self.settle(&admitted, tokens, result.is_err()).await;
        tracing::info!(
            target: "phurax::audit",
            action = "llm.embed",
            purpose = %phurax_core::log::text(req.purpose.as_deref().unwrap_or("")),
            subject = %phurax_core::log::text(&admitted.subject),
            tenant = %phurax_core::log::text(&admitted.tenant),
            model = %name,
            texts = texts.len(),
            input_tokens = tokens,
            redacted = redaction.len(),
            duration_ms = started.elapsed().as_millis() as u64,
            outcome = if result.is_ok() { "success" } else { "failure" },
            "audit"
        );
        let reply = result?;
        Ok(Embeddings {
            vectors: reply.vectors,
            model: route.name.clone(),
            provider_model: if reply.model.is_empty() {
                route.model.clone()
            } else {
                reply.model
            },
            usage: Usage::new(tokens, 0),
        })
    }

    /// The model of a call without fallback (embeddings, reranking):
    /// configured, allowed by the declared use and in service.
    fn direct_route(&self, admitted: &Admitted<'_>, name: &str) -> Result<&Route> {
        let route = self.inner.routes.get(name).ok_or_else(|| {
            Error::internal(anyhow::anyhow!(
                "LLM model `{name}` is not configured: add [llm.models.{name}]"
            ))
        })?;
        if let Some(p) = admitted.purpose
            && !p.allows(name)
        {
            return Err(Error::internal(anyhow::anyhow!(
                "the AI use `{}` may not use the model `{name}` (llm.purposes.{}.models)",
                p.name,
                p.name
            )));
        }
        let off = self
            .inner
            .disabled_models
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(name);
        if off {
            return Err(admitted.refusal.refuse(
                Error::unavailable(format!("the LLM model `{name}` is out of service")),
                "model_off",
            ));
        }
        Ok(route)
    }

    /// Texts without invisible characters and with personal data replaced
    /// by placeholders (one redaction for all, so the same value gets the
    /// same placeholder); refused if the use blocks personal data.
    fn redact_all(
        &self,
        admitted: &Admitted<'_>,
        texts: &[String],
    ) -> Result<(Vec<String>, pii::Redaction)> {
        let (personal_data, redactor) = self.redactor_for(admitted.purpose);
        let mut redaction = pii::Redaction::default();
        let texts: Vec<String> = texts
            .iter()
            .map(|t| {
                let t = if self.inner.sanitize {
                    phurax_ai::guard::sanitize(t)
                } else {
                    t.clone()
                };
                match &redactor {
                    Some(r) => r.redact(&t, &mut redaction),
                    None => t,
                }
            })
            .collect();
        if personal_data == PersonalData::Block && !redaction.is_empty() {
            return Err(admitted.refusal.refuse(
                Error::bad_request(
                    "the text contains personal data, which this use may not send to a language model",
                ),
                "personal_data",
            ));
        }
        Ok((texts, redaction))
    }

    /// The embedding model's name (`[llm] embedding`), if one is configured.
    pub fn embedding_model(&self) -> Option<&str> {
        self.inner.embedding.as_deref()
    }

    /// The checks every call passes before anything is sent: the kill
    /// switch, the declared use and its callers, the budgets.
    async fn admit(
        &self,
        purpose: Option<&str>,
        principal: Option<&Principal>,
        tenant: Option<&str>,
    ) -> Result<Admitted<'_>> {
        let inner = &self.inner;
        let subject = principal
            .map(|p| p.subject.clone())
            .unwrap_or_else(|| "anonymous".into());
        let tenant_id = tenant;
        let tenant = tenant.unwrap_or("-").to_string();
        let refusal = Refusal {
            purpose: purpose.unwrap_or_default().to_string(),
            subject: subject.clone(),
            tenant: tenant.clone(),
        };
        if !inner.enabled.load(Ordering::Relaxed) {
            return Err(refusal.refuse(
                Error::unavailable("calls to language models are switched off"),
                "switched_off",
            ));
        }
        let purpose = match purpose {
            Some(name) => match inner.purposes.get(name) {
                Some(p) => Some(p),
                None if inner.purposes.is_empty() && !inner.require_purpose => None,
                None => {
                    return Err(Error::internal(anyhow::anyhow!(
                        "the AI use `{name}` is not declared: add [llm.purposes.{name}] with a description"
                    )));
                }
            },
            None if inner.require_purpose => {
                return Err(Error::internal(anyhow::anyhow!(
                    "every LLM request must name its use (Chat::purpose) declared under [llm.purposes]"
                )));
            }
            None => None,
        };
        if let Some(p) = purpose {
            if !p.enabled {
                return Err(refusal.refuse(
                    Error::unavailable(format!("the AI use `{}` is switched off", p.name)),
                    "purpose_off",
                ));
            }
            p.check_caller(principal)
                .map_err(|e| refusal.refuse(e, "caller"))?;
        }
        // Budgets: the tenant's, and the tenant's for this use.
        let day = budget::today();
        let limit = inner
            .tenants
            .get(&tenant)
            .copied()
            .unwrap_or(inner.tokens_per_day);
        let mut budgets = vec![(budget::tenant_key(tenant_id), limit)];
        if let Some(p) = purpose {
            budgets.push((
                budget::purpose_key(tenant_id, &p.name),
                p.tokens_per_day.unwrap_or(0),
            ));
        }
        for (key, limit) in &budgets {
            if *limit == 0 {
                continue;
            }
            let used = inner.store.used(key, day).await.map_err(|e| {
                tracing::warn!(error = %phurax_core::log::text(&e), "LLM budget store unreachable");
                Error::unavailable("the LLM token budget cannot be checked")
            })?;
            if used >= *limit {
                metrics::counter!("llm_budget_refusals_total").increment(1);
                return Err(refusal.refuse(
                    Error::too_many_requests("the LLM token budget for today is used up"),
                    "budget",
                ));
            }
        }
        Ok(Admitted {
            purpose,
            subject,
            tenant,
            budgets,
            day,
            refusal,
            reserved: 0,
        })
    }

    /// Counts `tokens` against every budget of the call right before it is
    /// sent, in one atomic step per budget, so concurrent calls cannot all
    /// pass a check made before any of them is counted. Refused (and given
    /// back) when a budget was used up before this reservation.
    async fn reserve(&self, admitted: &mut Admitted<'_>, tokens: u64) -> Result<()> {
        let tokens = tokens.max(1);
        let store = &self.inner.store;
        let mut done = Vec::new();
        let mut refusal = None;
        for (key, limit) in &admitted.budgets {
            match store.add(key, admitted.day, tokens).await {
                Ok(total) => {
                    done.push(key.as_str());
                    if *limit > 0 && total - tokens.min(total) >= *limit {
                        metrics::counter!("llm_budget_refusals_total").increment(1);
                        refusal = Some(admitted.refusal.refuse(
                            Error::too_many_requests("the LLM token budget for today is used up"),
                            "budget",
                        ));
                        break;
                    }
                }
                // A budget without a limit only counts: the call goes on.
                Err(e) if *limit == 0 => {
                    tracing::warn!(error = %phurax_core::log::text(&e), tenant = %phurax_core::log::text(&admitted.tenant), "LLM tokens could not be counted");
                }
                Err(e) => {
                    tracing::warn!(error = %phurax_core::log::text(&e), "LLM budget store unreachable");
                    refusal = Some(Error::unavailable("the LLM token budget cannot be checked"));
                    break;
                }
            }
        }
        if let Some(refusal) = refusal {
            for key in done {
                if let Err(e) = store.release(key, admitted.day, tokens).await {
                    tracing::warn!(error = %phurax_core::log::text(&e), tenant = %phurax_core::log::text(&admitted.tenant), "LLM token reservation could not be given back");
                }
            }
            return Err(refusal);
        }
        admitted.reserved = tokens;
        Ok(())
    }

    /// Settles the reservation of a call: it counts what the call `used`.
    /// A call that failed, or whose answer said nothing about its tokens,
    /// counts at least its reservation: a stream that broke off still
    /// delivered text, a timeout still made the model work.
    async fn settle(&self, admitted: &Admitted<'_>, used: u64, failed: bool) {
        self.settle_attempts(admitted, used, failed, 0).await;
    }

    /// [`settle`](Self::settle) for a call that tried other models first:
    /// each of the `earlier` attempts that failed (a timeout, an overloaded
    /// or unreachable model) counts its reservation too, as a call that
    /// fails altogether does; it said nothing about its tokens, and the
    /// model may still have worked (F-019).
    async fn settle_attempts(
        &self,
        admitted: &Admitted<'_>,
        used: u64,
        failed: bool,
        earlier: u64,
    ) {
        let reserved = admitted.reserved;
        let charge = if failed || used == 0 {
            used.max(reserved)
        } else {
            used
        };
        let charge = charge.saturating_add(earlier.saturating_mul(reserved));
        self.settle_exactly(admitted, charge).await;
    }

    /// Settles the reservation of a call to exactly `charge` tokens.
    async fn settle_exactly(&self, admitted: &Admitted<'_>, charge: u64) {
        let reserved = admitted.reserved;
        let store = &self.inner.store;
        for (key, _) in &admitted.budgets {
            let result = if charge > reserved {
                store
                    .add(key, admitted.day, charge - reserved)
                    .await
                    .map(drop)
            } else if charge < reserved {
                store.release(key, admitted.day, reserved - charge).await
            } else {
                Ok(())
            };
            if let Err(e) = result {
                tracing::warn!(error = %phurax_core::log::text(&e), tenant = %phurax_core::log::text(&admitted.tenant), "LLM tokens could not be counted");
            }
        }
    }

    /// Who removes personal data, and how, for a use.
    fn redactor_for(&self, purpose: Option<&Purpose>) -> (PersonalData, Option<pii::Redactor>) {
        let personal_data = purpose.map_or(PersonalData::Redact, |p| p.personal_data);
        let redactor = match personal_data {
            PersonalData::Allow => None,
            // Blocking needs to find it even where redaction is off.
            PersonalData::Block => Some(
                self.inner
                    .redactor
                    .clone()
                    .unwrap_or_else(pii::Redactor::standard),
            ),
            PersonalData::Redact => self.inner.redactor.clone(),
        };
        (personal_data, redactor)
    }

    async fn run(&self, chat: Chat) -> Result<(Reply, pii::Redaction)> {
        self.run_inner(chat, None).await
    }

    /// Admits a chat and cleans what leaves the application: the use, its
    /// callers and budgets, sanitizing, personal data, the models it may go
    /// to.
    async fn prepare(&self, chat: &Chat) -> Result<Prepared<'_>> {
        let inner = &self.inner;
        let admitted = self
            .admit(
                chat.purpose.as_deref(),
                chat.principal.as_ref(),
                chat.tenant.as_deref(),
            )
            .await?;
        if chat.messages.first().map(|t| t.role) != Some(Role::User) {
            return Err(Error::internal(anyhow::anyhow!(
                "an LLM request must start with a user message (Chat::user)"
            )));
        }
        let purpose = admitted.purpose;
        let name = chat
            .model
            .clone()
            .or_else(|| purpose.and_then(|p| p.models.first().cloned()))
            .or_else(|| inner.default.clone())
            .ok_or_else(|| Error::config("no LLM model is configured: add [llm.models.<name>]"))?;
        let first = inner.routes.get(&name).ok_or_else(|| {
            Error::internal(anyhow::anyhow!(
                "LLM model `{name}` is not configured: add [llm.models.{name}]"
            ))
        })?;
        if let Some(p) = purpose
            && !p.allows(&name)
        {
            return Err(Error::internal(anyhow::anyhow!(
                "the AI use `{}` may not use the model `{name}` (llm.purposes.{}.models)",
                p.name,
                p.name
            )));
        }

        // What leaves the application.
        let (personal_data, redactor) = self.redactor_for(purpose);
        let mut redaction = pii::Redaction::default();
        let clean = |text: &str, redaction: &mut pii::Redaction| {
            let text = if inner.sanitize {
                phurax_ai::guard::sanitize(text)
            } else {
                text.to_string()
            };
            match &redactor {
                Some(r) => r.redact(&text, redaction),
                None => text,
            }
        };
        let system = chat.system.as_deref().map(|s| clean(s, &mut redaction));
        fn clean_json(v: &mut Value, clean: &mut dyn FnMut(&str) -> String) {
            match v {
                Value::String(s) => *s = clean(s),
                // A card or phone number written as a JSON number: its
                // digits are read, and replaced as a string.
                Value::Number(n) => {
                    let digits = n.to_string();
                    let cleaned = clean(&digits);
                    if cleaned != digits {
                        *v = Value::String(cleaned);
                    }
                }
                Value::Array(items) => items.iter_mut().for_each(|v| clean_json(v, clean)),
                // Keys go to the model too: the object is built anew.
                Value::Object(map) => {
                    *map = std::mem::take(map)
                        .into_iter()
                        .map(|(k, mut v)| {
                            clean_json(&mut v, clean);
                            (clean(&k), v)
                        })
                        .collect();
                }
                _ => {}
            }
        }
        let messages: Vec<Turn> = chat
            .messages
            .iter()
            .map(|t| Turn {
                role: t.role,
                parts: t
                    .parts
                    .iter()
                    .map(|p| match p {
                        Part::Text(text) => Part::Text(clean(text, &mut redaction)),
                        Part::Quoted(text) => Part::Quoted(clean(text, &mut redaction)),
                        Part::Image(image) => Part::Image(image.clone()),
                        Part::ToolUse { id, name, input } => {
                            let mut input = input.clone();
                            clean_json(&mut input, &mut |s| clean(s, &mut redaction));
                            Part::ToolUse {
                                id: id.clone(),
                                name: name.clone(),
                                input,
                            }
                        }
                        Part::ToolResult {
                            id,
                            content,
                            is_error,
                        } => Part::ToolResult {
                            id: id.clone(),
                            content: clean(content, &mut redaction),
                            is_error: *is_error,
                        },
                    })
                    .collect(),
            })
            .collect();
        if personal_data == PersonalData::Block && !redaction.is_empty() {
            return Err(admitted.refusal.refuse(
                Error::bad_request(
                    "the text contains personal data, which this use may not send to a language model",
                ),
                "personal_data",
            ));
        }
        let images = messages
            .iter()
            .flat_map(|t| &t.parts)
            .any(|p| matches!(p, Part::Image(_)));
        if personal_data == PersonalData::Block && images {
            // Nothing can look for personal data in an image.
            return Err(admitted.refusal.refuse(
                Error::bad_request(
                    "this use may not send personal data to a language model, and images cannot \
                     be checked for it: declare another use for images",
                ),
                "personal_data",
            ));
        }

        // Models in service, allowed for this use, in fallback order.
        let disabled = inner
            .disabled_models
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let candidates: Vec<&Route> = std::iter::once(&name)
            .chain(first.fallback.iter())
            .filter(|n| !disabled.contains(*n) && purpose.is_none_or(|p| p.allows(n)))
            .filter_map(|n| inner.routes.get(n))
            .collect();
        if candidates.is_empty() {
            return Err(admitted.refusal.refuse(
                Error::unavailable(format!("the LLM model `{name}` is out of service")),
                "model_off",
            ));
        }
        Ok(Prepared {
            admitted,
            name,
            system,
            messages,
            redaction,
            candidates,
        })
    }

    /// Output tokens a chat may ask of a route: its own, else the default,
    /// within the route's and the use's limits.
    fn max_tokens_for(&self, chat: &Chat, route: &Route, purpose: Option<&Purpose>) -> u32 {
        chat.max_tokens
            .unwrap_or(self.inner.max_tokens)
            .min(route.max_tokens.unwrap_or(u32::MAX))
            .min(purpose.and_then(|p| p.max_tokens).unwrap_or(u32::MAX))
            .max(1)
    }

    /// `run`, writing the text to `stream` while it arrives.
    pub(crate) async fn run_inner(
        &self,
        chat: Chat,
        stream: Option<tokio::sync::mpsc::UnboundedSender<stream::Item>>,
    ) -> Result<(Reply, pii::Redaction)> {
        let mut prepared = self.prepare(&chat).await?;
        let estimate = prepared.estimate(&chat, self);
        self.reserve(&mut prepared.admitted, estimate).await?;
        let deltas = stream.map(|tx| {
            stream::Deltas::new(
                tx,
                self.inner.restore.then(|| prepared.redaction.clone()),
                self.inner.leaks.on().then(|| {
                    (
                        self.inner.leaks.clone(),
                        self.redactor_for(prepared.admitted.purpose).1,
                    )
                }),
            )
        });
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut outcome: Result<(provider::ProviderReply, &Route)> =
            Err(Error::unavailable("no LLM model answered"));
        let last = prepared.candidates.len() - 1;
        // Attempts that failed before the next model was tried.
        let mut failed = 0;
        for (i, &route) in prepared.candidates.iter().enumerate() {
            let attempt = Instant::now();
            let request = prepared.request(&chat, route, self);
            let span = telemetry::inference("chat", route, Some(request.max_tokens));
            let call = async {
                match &deltas {
                    Some(deltas) => route.provider.stream(request, deltas).await,
                    None => route.provider.complete(request).await,
                }
            };
            let mut result = tracing::Instrument::instrument(call, span.clone()).await;
            telemetry::chat_done(&span, route, "chat", &result, attempt);
            let label = record(route, &mut result, attempt, false);
            if let Ok(r) = &result {
                usage += r.usage;
            }
            let retryable = match &result {
                Err(Error::Unavailable(_)) => true,
                Ok(r) => r.stop == Stop::Refusal,
                Err(_) => false,
            };
            // Once text went out, another model cannot take over.
            let try_next = i < last && retryable && !deltas.as_ref().is_some_and(|d| d.sent());
            if try_next {
                tracing::info!(model = %route.name, outcome = label, "LLM falling back to the next model");
                failed += u64::from(result.is_err());
                continue;
            }
            outcome = result.map(|r| (r, route));
            break;
        }
        self.settle_attempts(
            &prepared.admitted,
            usage.counted_tokens,
            outcome.is_err(),
            failed,
        )
        .await;
        let cancelled = deltas.as_ref().is_some_and(|d| d.closed());
        if let Some(deltas) = &deltas {
            deltas.flush();
        }
        let how = if deltas.is_some() {
            "streamed"
        } else {
            "direct"
        };
        let reply = prepared.finish(self, &chat, outcome, usage, started, how, cancelled)?;
        Ok((reply, prepared.redaction))
    }
}

/// Metrics of one attempt; sets the tokens it counts against the budgets
/// (half for a batch). Returns the outcome label.
/// Metrics of a call without fallback (embeddings, reranking).
fn record_direct(route: &Route, error: Option<&Error>, tokens: u64, started: Instant) {
    let kind = route.provider.kind();
    let label = match error {
        None => "success",
        Some(Error::Unavailable(_)) => "unavailable",
        Some(_) => "error",
    };
    let labels = [
        ("model", route.name.clone()),
        ("provider", kind.to_string()),
        ("outcome", label.to_string()),
    ];
    metrics::counter!("llm_requests_total", &labels).increment(1);
    metrics::histogram!("llm_request_duration_seconds", &labels)
        .record(started.elapsed().as_secs_f64());
    metrics::counter!("llm_tokens_total", "model" => route.name.clone(), "provider" => kind, "kind" => "input")
        .increment(tokens);
}

fn record(
    route: &Route,
    result: &mut Result<provider::ProviderReply>,
    started: Instant,
    batch: bool,
) -> &'static str {
    let kind = route.provider.kind();
    let label = match &*result {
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
        .record(started.elapsed().as_secs_f64());
    if let Ok(r) = result {
        let full = counted(kind, route.cache, &r.usage);
        r.usage.counted_tokens = if batch { full.div_ceil(2) } else { full };
        for (k, n) in [
            ("input", r.usage.input_tokens),
            ("output", r.usage.output_tokens),
            ("cache_read", r.usage.cache_read_tokens),
            ("cache_write", r.usage.cache_write_tokens),
        ] {
            metrics::counter!("llm_tokens_total", "model" => route.name.clone(), "provider" => kind, "kind" => k)
                .increment(n);
        }
    }
    label
}

/// A chat that passed [`Llm::prepare`].
struct Prepared<'a> {
    admitted: Admitted<'a>,
    /// The model asked for.
    name: String,
    system: Option<String>,
    messages: Vec<Turn>,
    redaction: pii::Redaction,
    /// Models in service, allowed for the use, in fallback order (never
    /// empty).
    candidates: Vec<&'a Route>,
}

impl Prepared<'_> {
    /// Characters of everything the chat sends; an image as `image` of them.
    pub(crate) fn input_chars(&self, image: usize) -> u64 {
        let chars = self.system.as_ref().map_or(0, |s| s.chars().count())
            + self
                .messages
                .iter()
                .flat_map(|t| &t.parts)
                .map(|part| match part {
                    Part::Text(t) | Part::Quoted(t) => t.chars().count(),
                    Part::ToolUse { input, .. } => input.to_string().len(),
                    Part::ToolResult { content, .. } => content.chars().count(),
                    Part::Image(_) => image,
                })
                .sum::<usize>();
        chars as u64
    }

    /// What the chat may use at most, roughly: its input (four characters a
    /// token) and the most output any of its models may write.
    fn estimate(&self, chat: &Chat, llm: &Llm) -> u64 {
        let output = self
            .candidates
            .iter()
            .map(|route| u64::from(llm.max_tokens_for(chat, route, self.admitted.purpose)))
            .max()
            .unwrap_or(0);
        let tools: usize = chat
            .tools
            .iter()
            .map(|t| t.name.len() + t.description.len() + t.schema.to_string().len())
            .sum();
        // An image costs up to about 1,600 tokens.
        (self.input_chars(1_600 * 4) + tools as u64).div_ceil(4) + output
    }

    fn request<'r>(&'r self, chat: &'r Chat, route: &'r Route, llm: &Llm) -> ProviderRequest<'r> {
        ProviderRequest {
            model: &route.model,
            system: self.system.as_deref(),
            messages: &self.messages,
            max_tokens: llm.max_tokens_for(chat, route, self.admitted.purpose),
            schema: chat.schema.as_ref(),
            tools: &chat.tools,
            caller_scoped: chat.tenant.is_some() || chat.principal.is_some(),
        }
    }

    /// Audits the call and builds the reply (personal data still out).
    /// Checks the answer for leaks ([`leak`]), audits the call and builds
    /// the reply (personal data still out).
    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        llm: &Llm,
        chat: &Chat,
        outcome: Result<(provider::ProviderReply, &Route)>,
        usage: Usage,
        started: Instant,
        how: &str,
        cancelled: bool,
    ) -> Result<Reply> {
        let answered = match &outcome {
            Ok((_, route)) => route.name.clone(),
            Err(_) => self.name.clone(),
        };
        let mut leaks = 0;
        let outcome = outcome.and_then(|(mut r, route)| {
            let personal = llm.redactor_for(self.admitted.purpose).1;
            let (checked, n) = llm
                .inner
                .leaks
                .check(&r.text, personal.as_ref(), &route.name);
            leaks = n;
            r.text = checked?;
            Ok((r, route))
        });
        let status = match &outcome {
            Ok(_) if cancelled => "cancelled",
            Ok((r, _)) if r.stop == Stop::Refusal => "refused",
            Ok(_) => "success",
            Err(_) if leaks > 0 => "withheld",
            Err(_) => "failure",
        };
        let answered = answered.as_str();
        tracing::info!(
            target: "phurax::audit",
            action = "llm",
            purpose = %phurax_core::log::text(chat.purpose.as_deref().unwrap_or("")),
            subject = %phurax_core::log::text(&self.admitted.subject),
            tenant = %phurax_core::log::text(&self.admitted.tenant),
            requested = %self.name,
            model = answered,
            fallback = answered != self.name,
            input_tokens = usage.input_tokens,
            output_tokens = usage.output_tokens,
            cache_read_tokens = usage.cache_read_tokens,
            cache_write_tokens = usage.cache_write_tokens,
            counted_tokens = usage.counted_tokens,
            redacted = self.redaction.len(),
            leaks,
            mode = how,
            duration_ms = started.elapsed().as_millis() as u64,
            outcome = status,
            "audit"
        );
        let (r, route) = outcome?;
        Ok(Reply {
            text: r.text,
            model: route.name.clone(),
            provider_model: r.model,
            provider: route.vendor.clone(),
            usage,
            stop: r.stop,
            tool_calls: r.tool_calls,
        })
    }
}

/// A call that passed [`Llm::admit`].
struct Admitted<'a> {
    purpose: Option<&'a Purpose>,
    subject: String,
    tenant: String,
    budgets: Vec<(String, u64)>,
    day: u64,
    refusal: Refusal,
    /// Tokens counted ahead of the call ([`Llm::reserve`]).
    reserved: u64,
}

/// Audits and counts a refusal.
struct Refusal {
    purpose: String,
    subject: String,
    tenant: String,
}

impl Refusal {
    fn refuse(&self, error: Error, why: &str) -> Error {
        tracing::warn!(
            target: "phurax::audit",
            action = "llm",
            purpose = %phurax_core::log::text(&self.purpose),
            subject = %phurax_core::log::text(&self.subject),
            tenant = %phurax_core::log::text(&self.tenant),
            reason = why,
            outcome = "refused",
            "audit"
        );
        metrics::counter!("llm_refusals_total", "reason" => why.to_string()).increment(1);
        error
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
    if m.cache.is_some() && m.provider != "anthropic" {
        return Err(err(
            "cache is an Anthropic setting (OpenAI-compatible providers cache on their own)".into(),
        ));
    }
    let cache = CacheTtl::parse(name, m.cache.as_deref())?;
    let provider: Box<dyn Provider> = match m.provider.as_str() {
        "anthropic" => Box::new(provider::Anthropic {
            cache,
            route: name.to_string(),
            client: client("https://api.anthropic.com/v1")?,
            key,
            effort: m.effort.clone(),
            server_fallback: m.server_fallback.unwrap_or(true),
            cache_tenants: m.cache.is_some(),
        }),
        "openai" => Box::new(provider::OpenAi {
            route: name.to_string(),
            client: client("https://api.openai.com/v1")?,
            key,
        }),
        "voyage" => Box::new(provider::Voyage {
            route: name.to_string(),
            client: client("https://api.voyageai.com/v1")?,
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
                "provider `{other}` is unknown (use \"anthropic\", \"openai\", \"voyage\" or \"mock\")"
            )));
        }
    };
    let host = match m.provider.as_str() {
        "anthropic" => Some(
            m.base_url
                .as_deref()
                .unwrap_or("https://api.anthropic.com/v1"),
        ),
        "openai" => Some(m.base_url.as_deref().unwrap_or("https://api.openai.com/v1")),
        "voyage" => Some(
            m.base_url
                .as_deref()
                .unwrap_or("https://api.voyageai.com/v1"),
        ),
        _ => None,
    }
    .and_then(|u| phurax_client::reqwest::Url::parse(u).ok())
    .and_then(|u| u.host_str().map(str::to_string));
    let vendor = match (m.provider.as_str(), host.as_deref()) {
        ("anthropic", _) => "Anthropic".to_string(),
        ("openai", Some("api.openai.com")) => "OpenAI".to_string(),
        ("voyage", _) => "Voyage AI".to_string(),
        (_, Some(host)) => host.to_string(),
        (kind, None) => kind.to_string(),
    };
    Ok(Route {
        name: name.to_string(),
        model: m.model.clone(),
        host,
        vendor,
        provider,
        fallback: m.fallback.clone(),
        max_tokens: m.max_tokens,
        dimensions: m.dimensions,
        cache,
    })
}

/// Where `value` breaks a numeric, length or item constraint of `schema`
/// (the ones [`strict_schema`] leaves out for the provider), as `path:
/// what` (never the value). Follows `$ref` within `root`, `allOf`, `anyOf`
/// and `oneOf` (one branch without a violation is enough), `properties`,
/// `additionalProperties` and `items`.
fn constraint_violations(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    let Some(map) = schema.as_object() else {
        return;
    };
    if depth > 64 {
        out.push(format!("{path}: the schema nests too deep to check"));
        return;
    }
    if let Some(r) = map.get("$ref").and_then(Value::as_str) {
        match r
            .strip_prefix('#')
            .and_then(|pointer| root.pointer(pointer))
        {
            Some(target) => constraint_violations(root, target, value, path, depth + 1, out),
            None => out.push(format!("{path}: unknown $ref `{r}`")),
        }
    }
    if let Some(all) = map.get("allOf").and_then(Value::as_array) {
        for s in all {
            constraint_violations(root, s, value, path, depth + 1, out);
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(any) = map.get(key).and_then(Value::as_array) {
            let results: Vec<Vec<String>> = any
                .iter()
                .map(|s| {
                    let mut v = Vec::new();
                    constraint_violations(root, s, value, path, depth + 1, &mut v);
                    v
                })
                .collect();
            if !results.iter().any(Vec::is_empty)
                && let Some(first) = results.into_iter().flatten().next()
            {
                out.push(first);
            }
        }
    }
    // The type, so that of `anyOf` branches only one that can hold the
    // value counts (`Option<T>` is `T` or `null`).
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let fits = |t: &Value| {
        t.as_str()
            .is_some_and(|t| t == kind || (t == "number" && kind == "integer"))
    };
    match map.get("type") {
        Some(Value::Array(types)) if !types.iter().any(fits) => {
            out.push(format!("{path}: not of its type"));
            return;
        }
        Some(t @ Value::String(_)) if !fits(t) => {
            out.push(format!("{path}: not of its type"));
            return;
        }
        _ => {}
    }
    let num = |k: &str| map.get(k).and_then(Value::as_f64);
    let count = |k: &str| map.get(k).and_then(Value::as_u64);
    match value {
        Value::Number(n) => {
            let Some(x) = n.as_f64() else { return };
            if num("minimum").is_some_and(|m| x < m) {
                out.push(format!("{path}: below minimum"));
            }
            if num("maximum").is_some_and(|m| x > m) {
                out.push(format!("{path}: above maximum"));
            }
            if num("exclusiveMinimum").is_some_and(|m| x <= m) {
                out.push(format!("{path}: not above exclusiveMinimum"));
            }
            if num("exclusiveMaximum").is_some_and(|m| x >= m) {
                out.push(format!("{path}: not below exclusiveMaximum"));
            }
            if let Some(m) = num("multipleOf").filter(|m| *m > 0.0) {
                let q = x / m;
                if (q - q.round()).abs() > 1e-9 {
                    out.push(format!("{path}: not a multiple of multipleOf"));
                }
            }
        }
        Value::String(s) => {
            let n = s.chars().count() as u64;
            if count("minLength").is_some_and(|m| n < m) {
                out.push(format!("{path}: shorter than minLength"));
            }
            if count("maxLength").is_some_and(|m| n > m) {
                out.push(format!("{path}: longer than maxLength"));
            }
        }
        Value::Array(items) => {
            let n = items.len() as u64;
            if count("minItems").is_some_and(|m| n < m) {
                out.push(format!("{path}: fewer items than minItems"));
            }
            if count("maxItems").is_some_and(|m| n > m) {
                out.push(format!("{path}: more items than maxItems"));
            }
            if map.get("uniqueItems") == Some(&Value::Bool(true))
                && items
                    .iter()
                    .enumerate()
                    .any(|(i, a)| items[..i].contains(a))
            {
                out.push(format!("{path}: repeated items (uniqueItems)"));
            }
            if let Some(item) = map.get("items").filter(|i| i.is_object()) {
                for (i, v) in items.iter().enumerate() {
                    constraint_violations(root, item, v, &format!("{path}/{i}"), depth + 1, out);
                }
            }
        }
        Value::Object(fields) => {
            let props = map.get("properties").and_then(Value::as_object);
            for (k, v) in fields {
                let sub = props
                    .and_then(|p| p.get(k))
                    .or_else(|| map.get("additionalProperties").filter(|a| a.is_object()));
                if let Some(sub) = sub {
                    constraint_violations(root, sub, v, &format!("{path}/{k}"), depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// A JSON schema in the subset structured output accepts: every object
/// closed (`additionalProperties: false`), no numeric or length constraints,
/// only common string formats. Decoding checks the type afterwards, and
/// [`Llm::extract`] the constraints left out ([`constraint_violations`]).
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
        let approvals: String = config.get_or("llm.approvals.store", "memory".to_string())?;
        let approvals: Arc<dyn ApprovalStore> = match approvals.as_str() {
            "memory" => Arc::new(MemoryApprovalStore::default()),
            "redis" => redis_approvals(container)?,
            other => {
                return Err(Error::config(format!(
                    "llm.approvals.store: `{other}` is unknown (use \"memory\" or \"redis\")"
                )));
            }
        };
        let secrets = container.try_get::<Secrets>().map(|s| (*s).clone());
        let llm = Llm::build(config, secrets, store, approvals)?;
        agent::check_unique(&agent::agents())?;
        // Tools that agents call only after an approval: the MCP server
        // does not serve them without that review.
        let mut approval_tools: Vec<String> = agent::agents()
            .iter()
            .flat_map(|a| a.approve.iter().map(|t| t.to_string()))
            .collect();
        approval_tools.sort();
        approval_tools.dedup();
        container.insert(phurax_ai::ApprovalTools(approval_tools));
        let _ = llm.inner.container.set(Arc::downgrade(container));
        tracing::info!(models = ?llm.models(), default = ?llm.inner.default, "LLM gateway ready");
        container.insert(llm);
        Ok(())
    }
}

#[cfg(not(feature = "redis"))]
fn redis_approvals(_: &Container) -> Result<Arc<dyn ApprovalStore>> {
    Err(Error::config(
        "llm.approvals.store = \"redis\" needs the `redis` feature of phurax (`cargo-phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_approvals(container: &Container) -> Result<Arc<dyn ApprovalStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config("llm.approvals.store = \"redis\" needs the redis extension (`[redis] url`)")
    })?;
    Ok(Arc::new(approval::redis_store::RedisApprovalStore::new(
        redis.connection(),
        approval::redis_store::Binding::load(container.config())?,
    )))
}

#[cfg(not(feature = "redis"))]
fn redis_store(_: &Container) -> Result<Arc<dyn BudgetStore>> {
    Err(Error::config(
        "llm.budget.store = \"redis\" needs the `redis` feature of phurax (`cargo-phurax add redis`)",
    ))
}

#[cfg(feature = "redis")]
fn redis_store(container: &Container) -> Result<Arc<dyn BudgetStore>> {
    let redis = container.try_get::<phurax_redis::Redis>().ok_or_else(|| {
        Error::config("llm.budget.store = \"redis\" needs the redis extension (`[redis] url`)")
    })?;
    Ok(Arc::new(budget::redis_store::RedisBudgetStore {
        connection: redis.connection(),
        namespace: phurax_core::namespace::app_namespace(container.config())?,
    }))
}

#[cfg(test)]
mod tests;

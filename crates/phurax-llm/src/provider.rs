//! The wire formats: Anthropic Messages API, OpenAI-compatible chat
//! completions (OpenAI, Azure OpenAI with `/openai/v1`, Ollama, vLLM, LM
//! Studio …) and a mock for development and tests.

use std::collections::BTreeSet;

use phurax_client::RestClient;
use phurax_core::{BoxFuture, Error, Result, Secret};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::stream::{Deltas, SseParser};
use crate::{CacheTtl, EmbedKind, Part, Role, Stop, ToolCall, ToolSpec, Turn, Usage};

/// What a provider is asked.
pub(crate) struct ProviderRequest<'a> {
    pub(crate) model: &'a str,
    pub(crate) system: Option<&'a str>,
    pub(crate) messages: &'a [Turn],
    pub(crate) max_tokens: u32,
    pub(crate) schema: Option<&'a Value>,
    pub(crate) tools: &'a [ToolSpec],
    /// Whether the chat runs for a tenant or on behalf of a caller (with
    /// or without a tenant): its conversation is cached only when the
    /// model's cache was asked for explicitly (K19, F-020).
    pub(crate) caller_scoped: bool,
}

/// What a provider answered.
pub(crate) struct ProviderReply {
    pub(crate) text: String,
    pub(crate) model: String,
    pub(crate) usage: Usage,
    pub(crate) stop: Stop,
    pub(crate) tool_calls: Vec<ToolCall>,
}

/// Texts to embed.
pub(crate) struct EmbedRequest<'a> {
    pub(crate) model: &'a str,
    pub(crate) texts: &'a [String],
    pub(crate) kind: EmbedKind,
    pub(crate) dimensions: Option<u32>,
}

/// Their vectors.
pub(crate) struct EmbedReply {
    pub(crate) vectors: Vec<Vec<f32>>,
    pub(crate) model: String,
    pub(crate) tokens: u64,
}

/// Documents to order by relevance to a query.
pub(crate) struct RerankRequest<'a> {
    pub(crate) model: &'a str,
    pub(crate) query: &'a str,
    pub(crate) documents: &'a [String],
}

/// A relevance score per document, in the documents' order.
pub(crate) struct RerankReply {
    pub(crate) scores: Vec<f32>,
    pub(crate) tokens: u64,
}

pub(crate) trait Provider: Send + Sync {
    fn kind(&self) -> &'static str;
    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>>;
    /// Like `complete`, writing text to `deltas` as it arrives. Stops early
    /// (with the usage so far) when `deltas` is closed.
    fn stream<'a>(
        &'a self,
        req: ProviderRequest<'a>,
        deltas: &'a Deltas,
    ) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let reply = self.complete(req).await?;
            deltas.push(&reply.text);
            Ok(reply)
        })
    }
    /// Whether [`batch`](Self::batch) is offered.
    fn has_batches(&self) -> bool {
        false
    }
    /// Many requests at once, answered within a day at half the price; an
    /// answer per request, in order. `None`: the provider has no batch API.
    fn batch<'a>(
        &'a self,
        reqs: Vec<ProviderRequest<'a>>,
        poll: std::time::Duration,
    ) -> Option<BoxFuture<'a, Result<Vec<Result<ProviderReply>>>>> {
        let _ = (reqs, poll);
        None
    }
    fn embed<'a>(&'a self, req: EmbedRequest<'a>) -> BoxFuture<'a, Result<EmbedReply>> {
        let _ = req;
        let kind = self.kind();
        Box::pin(async move {
            Err(Error::internal(anyhow::anyhow!(
                "provider `{kind}` has no embeddings API: use provider = \"voyage\" or \"openai\" for [llm] embedding"
            )))
        })
    }
    fn rerank<'a>(&'a self, req: RerankRequest<'a>) -> BoxFuture<'a, Result<RerankReply>> {
        let _ = req;
        let kind = self.kind();
        Box::pin(async move {
            Err(Error::internal(anyhow::anyhow!(
                "provider `{kind}` has no rerank API: use provider = \"voyage\" or \"openai\" for [llm] rerank"
            )))
        })
    }
}

/// `{"data" | "results": [{"index", "relevance_score"}], "usage": {…}}`, as
/// Voyage, Cohere, Jina, vLLM and Text Embeddings Inference answer.
#[derive(Deserialize)]
struct RerankAnswer {
    #[serde(default, alias = "results")]
    data: Vec<RerankItem>,
    #[serde(default)]
    usage: Value,
}

#[derive(Deserialize)]
struct RerankItem {
    index: usize,
    #[serde(alias = "score")]
    relevance_score: f32,
}

async fn post_rerank(
    route: &str,
    client: &RestClient,
    key: Option<Secret>,
    body: Value,
    count: usize,
) -> Result<RerankReply> {
    let mut call = client.post("rerank").json(&body);
    if let Some(key) = key {
        call = call.bearer_auth(key.expose());
    }
    let res = call.send_raw().await?;
    if !res.status.is_success() {
        return Err(refused(route, &res));
    }
    let reply: RerankAnswer = res.json()?;
    // A score for every document, each once.
    let mut scores: Vec<Option<f32>> = vec![None; count];
    for item in reply.data {
        match scores.get_mut(item.index) {
            Some(slot @ None) if item.relevance_score.is_finite() => {
                *slot = Some(item.relevance_score);
            }
            _ => return Err(bad_answer(route, "one finite score per document")),
        }
    }
    let scores = scores
        .into_iter()
        .collect::<Option<Vec<f32>>>()
        .ok_or_else(|| bad_answer(route, "a score per document"))?;
    let tokens = reply
        .usage
        .get("total_tokens")
        .or_else(|| reply.usage.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(RerankReply { scores, tokens })
}

/// `{"data": [{"index", "embedding"}], "usage": {…}}`, as OpenAI and Voyage
/// answer.
#[derive(Deserialize)]
struct EmbeddingsReply {
    #[serde(default)]
    data: Vec<EmbeddingItem>,
    #[serde(default)]
    model: String,
    #[serde(default)]
    usage: Value,
}

#[derive(Deserialize)]
struct EmbeddingItem {
    #[serde(default)]
    index: Option<usize>,
    embedding: Vec<f32>,
}

/// The vectors of an embeddings reply in the order of the texts: one per
/// text, each index once (or none given: in order), all finite and of one
/// length (`dimensions` if it was asked for).
fn embedding_vectors(
    route: &str,
    data: Vec<EmbeddingItem>,
    count: usize,
    dimensions: Option<u32>,
) -> Result<Vec<Vec<f32>>> {
    if data.len() != count {
        return Err(bad_answer(route, "a vector per text"));
    }
    let mut slots: Vec<Option<Vec<f32>>> = vec![None; count];
    let indexed = data.iter().any(|d| d.index.is_some());
    for (i, item) in data.into_iter().enumerate() {
        let at = if indexed { item.index } else { Some(i) };
        match at.and_then(|at| slots.get_mut(at)) {
            Some(slot @ None) => *slot = Some(item.embedding),
            _ => return Err(bad_answer(route, "each text's index once")),
        }
    }
    let vectors: Vec<Vec<f32>> = slots.into_iter().flatten().collect();
    let len = dimensions.map_or_else(|| vectors.first().map_or(0, Vec::len), |d| d as usize);
    if vectors
        .iter()
        .any(|v| v.is_empty() || v.len() != len || v.iter().any(|x| !x.is_finite()))
    {
        return Err(bad_answer(route, "finite vectors of one length"));
    }
    Ok(vectors)
}

async fn post_embeddings(
    route: &str,
    client: &RestClient,
    key: Option<Secret>,
    body: Value,
    count: usize,
    dimensions: Option<u32>,
) -> Result<EmbedReply> {
    let mut call = client.post("embeddings").json(&body);
    if let Some(key) = key {
        call = call.bearer_auth(key.expose());
    }
    let res = call.send_raw().await?;
    if !res.status.is_success() {
        return Err(refused(route, &res));
    }
    let reply: EmbeddingsReply = res.json()?;
    let tokens = reply
        .usage
        .get("total_tokens")
        .or_else(|| reply.usage.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(EmbedReply {
        vectors: embedding_vectors(route, reply.data, count, dimensions)?,
        model: reply.model,
        tokens,
    })
}

/// Voyage AI embeddings (the embeddings Anthropic recommends).
pub(crate) struct Voyage {
    pub(crate) route: String,
    pub(crate) client: RestClient,
    pub(crate) key: Key,
}

impl Voyage {
    pub(crate) fn body(req: &EmbedRequest<'_>) -> Value {
        let mut body = json!({
            "model": req.model,
            "input": req.texts,
            "input_type": match req.kind {
                EmbedKind::Document => "document",
                EmbedKind::Query => "query",
            },
        });
        if let Some(d) = req.dimensions {
            body["output_dimension"] = json!(d);
        }
        body
    }
}

impl Provider for Voyage {
    fn kind(&self) -> &'static str {
        "voyage"
    }

    fn complete<'a>(&'a self, _: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            Err(Error::internal(anyhow::anyhow!(
                "LLM model `{}` is a Voyage embedding model: it cannot chat",
                self.route
            )))
        })
    }

    fn embed<'a>(&'a self, req: EmbedRequest<'a>) -> BoxFuture<'a, Result<EmbedReply>> {
        Box::pin(async move {
            let key = self.key.get().ok_or_else(|| {
                Error::config(format!(
                    "LLM model `{0}` needs an API key: set llm.models.{0}.api_key",
                    self.route
                ))
            })?;
            post_embeddings(
                &self.route,
                &self.client,
                Some(key),
                Self::body(&req),
                req.texts.len(),
                req.dimensions,
            )
            .await
        })
    }

    fn rerank<'a>(&'a self, req: RerankRequest<'a>) -> BoxFuture<'a, Result<RerankReply>> {
        Box::pin(async move {
            let key = self.key.get().ok_or_else(|| {
                Error::config(format!(
                    "LLM model `{0}` needs an API key: set llm.models.{0}.api_key",
                    self.route
                ))
            })?;
            let body = json!({
                "model": req.model,
                "query": req.query,
                "documents": req.documents,
                "truncation": true,
            });
            post_rerank(
                &self.route,
                &self.client,
                Some(key),
                body,
                req.documents.len(),
            )
            .await
        })
    }
}

/// The API key of a model: the current value of the secret
/// `llm.models.<name>.api_key` (rotated without a restart), else the one in
/// the configuration.
#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) name: String,
    pub(crate) configured: Option<Secret>,
    pub(crate) secrets: Option<phurax_core::Secrets>,
}

impl Key {
    fn get(&self) -> Option<Secret> {
        self.secrets
            .as_ref()
            .and_then(|s| s.get(&format!("llm.models.{}.api_key", self.name)))
            .or_else(|| self.configured.clone())
    }
}

/// Maps an answer that is not 2xx. Overload, rate limits and server errors
/// are `503`, so the next model of the fallback list is tried; the upstream
/// body is never returned (its error type is logged).
fn refused(route: &str, res: &phurax_client::Response) -> Error {
    let kind = serde_json::from_slice::<Value>(&res.body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/type")
                .or_else(|| v.pointer("/error/code"))
                .and_then(Value::as_str)
                // The provider's text: bounded and on one line in a log.
                .map(crate::telemetry::untrusted)
        })
        .unwrap_or_default();
    let status = res.status.as_u16();
    tracing::warn!(model = route, status, error_type = %kind, "LLM provider refused the request");
    match status {
        429 | 500..=599 => {
            Error::unavailable(format!("LLM model `{route}` is unavailable ({status})"))
        }
        401 | 403 => Error::internal(anyhow::anyhow!(
            "LLM model `{route}`: the provider refused the credentials ({status}); check \
             llm.models.{route}.api_key"
        )),
        _ => Error::internal(anyhow::anyhow!(
            "LLM model `{route}`: the provider refused the request ({status} {kind})"
        )),
    }
}

fn role(r: Role) -> &'static str {
    match r {
        Role::User => "user",
        Role::Assistant => "assistant",
    }
}

fn bad_answer(route: &str, what: &str) -> Error {
    Error::internal(anyhow::anyhow!(
        "LLM model `{route}`: unexpected answer ({what})"
    ))
}

/// Models that accept server-side fallback on refusals.
const SERVER_FALLBACK_MODELS: [&str; 5] = [
    "claude-fable-5-2",
    "claude-fable-5-1",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
];

/// The Anthropic Messages API.
pub(crate) struct Anthropic {
    pub(crate) route: String,
    pub(crate) client: RestClient,
    pub(crate) key: Key,
    pub(crate) effort: Option<String>,
    pub(crate) server_fallback: bool,
    pub(crate) cache: CacheTtl,
    /// `cache` was set explicitly: conversations of tenants and callers
    /// are cached too.
    pub(crate) cache_tenants: bool,
}

pub(crate) const ANTHROPIC_VERSION: &str = "2026-10-21";
const SERVER_FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

/// A turn's content: a plain string for a single text, else content blocks.
fn anthropic_content(turn: &Turn) -> Value {
    if let [Part::Text(text)] = turn.parts.as_slice() {
        return json!(text);
    }
    // Text only (quoted earlier replies and the user's text): one string.
    if turn
        .parts
        .iter()
        .all(|p| matches!(p, Part::Text(_) | Part::Quoted(_)))
    {
        return json!(
            turn.parts
                .iter()
                .filter_map(|p| match p {
                    Part::Text(t) | Part::Quoted(t) => Some(t.as_str()),
                    _ => None,
                })
                .collect::<String>()
        );
    }
    let blocks: Vec<Value> = turn
        .parts
        .iter()
        .filter_map(|p| match p {
            Part::Text(t) | Part::Quoted(t) if t.is_empty() => None,
            Part::Text(t) | Part::Quoted(t) => Some(json!({"type": "text", "text": t})),
            Part::Image(image) => Some(json!({
                "type": "image",
                "source": {"type": "base64", "media_type": image.media_type(), "data": image.base64()},
            })),
            Part::ToolUse { id, name, input } => {
                Some(json!({"type": "tool_use", "id": id, "name": name, "input": input}))
            }
            Part::ToolResult {
                id,
                content,
                is_error,
            } => Some(json!({
                "type": "tool_result",
                "tool_use_id": id,
                "content": content,
                "is_error": is_error,
            })),
        })
        .collect();
    Value::Array(blocks)
}

impl Anthropic {
    pub(crate) fn body(&self, req: &ProviderRequest<'_>) -> (Value, bool) {
        let messages: Vec<Value> = req
            .messages
            .iter()
            .map(|t| json!({"role": role(t.role), "content": anthropic_content(t)}))
            .collect();
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "messages": messages,
        });
        let cache = match self.cache {
            CacheTtl::Off => None,
            CacheTtl::FiveMinutes => Some(json!({"type": "ephemeral"})),
            CacheTtl::OneHour => Some(json!({"type": "ephemeral", "ttl": "1h"})),
        };
        if !req.tools.is_empty() {
            let mut tools: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({"name": t.name, "description": t.description, "input_schema": t.schema})
                })
                .collect();
            // Tools come first in the prompt: without a system prompt, the
            // last tool ends the part every request shares.
            if let (Some(cache), None, Some(last)) = (&cache, req.system, tools.last_mut()) {
                last["cache_control"] = cache.clone();
            }
            body["tools"] = Value::Array(tools);
        }
        if let Some(system) = req.system {
            body["system"] = match &cache {
                // Cached with the tools before it.
                Some(cache) => json!([{"type": "text", "text": system, "cache_control": cache}]),
                None => json!(system),
            };
        }
        // A conversation is sent again with its next turn: cache it up to
        // its last block (automatic caching moves the breakpoint along).
        // Not a tenant's or a caller's, unless asked for (K19, F-020): the
        // provider's cache is shared by everything sent under the API key,
        // so a hit (cheaper, faster) would confirm to another tenant or
        // user that exactly this conversation was sent a moment ago.
        if let Some(cache) = &cache
            && req.messages.len() > 1
            && (!req.caller_scoped || self.cache_tenants)
        {
            body["cache_control"] = cache.clone();
        }
        let mut output = serde_json::Map::new();
        if let Some(effort) = &self.effort {
            output.insert("effort".into(), json!(effort));
        }
        if let Some(schema) = req.schema {
            output.insert(
                "format".into(),
                json!({"type": "json_schema", "schema": schema}),
            );
        }
        if !output.is_empty() {
            body["output_config"] = Value::Object(output);
        }
        let fallback = self.server_fallback && SERVER_FALLBACK_MODELS.contains(&req.model);
        if fallback {
            body["fallbacks"] = json!("default");
        }
        (body, fallback)
    }
}

#[derive(Deserialize)]
struct AnthropicReply {
    #[serde(default)]
    content: Vec<AnthropicBlock>,
    #[serde(default)]
    model: String,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    usage: AnthropicUsage,
}

#[derive(Deserialize)]
struct AnthropicBlock {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    input: Value,
}

#[derive(Deserialize, Default)]
struct AnthropicUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
}

impl Provider for Anthropic {
    fn kind(&self) -> &'static str {
        "anthropic"
    }

    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let res = self.call(&req, false)?.send_raw().await?;
            if !res.status.is_success() {
                return Err(refused(&self.route, &res));
            }
            anthropic_reply(&self.route, res.json()?)
        })
    }

    fn has_batches(&self) -> bool {
        true
    }

    fn batch<'a>(
        &'a self,
        reqs: Vec<ProviderRequest<'a>>,
        poll: std::time::Duration,
    ) -> Option<BoxFuture<'a, Result<Vec<Result<ProviderReply>>>>> {
        Some(Box::pin(self.run_batch(reqs, poll)))
    }

    fn stream<'a>(
        &'a self,
        req: ProviderRequest<'a>,
        deltas: &'a Deltas,
    ) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let mut sse = SseParser::default();
            let mut answer = AnthropicStream::default();
            let res = self
                .call(&req, true)?
                .send_streamed(&mut |chunk| {
                    for data in sse.push(chunk) {
                        if let Ok(event) = serde_json::from_str::<Value>(&data) {
                            answer.event(&event, deltas);
                        }
                    }
                    !deltas.closed()
                })
                .await?;
            if !res.status.is_success() {
                return Err(refused(&self.route, &res));
            }
            answer.finish(&self.route, deltas.closed())
        })
    }
}

/// The text, tool calls, stop reason and usage of an Anthropic message.
fn anthropic_reply(route: &str, reply: AnthropicReply) -> Result<ProviderReply> {
    let text: String = reply
        .content
        .iter()
        .filter(|b| b.kind == "text")
        .map(|b| b.text.as_str())
        .collect();
    let tool_calls = reply
        .content
        .iter()
        .filter(|b| b.kind == "tool_use")
        .map(|b| ToolCall {
            id: b.id.clone(),
            name: b.name.clone(),
            input: b.input.clone(),
        })
        .collect();
    let stop = match reply.stop_reason.as_deref() {
        Some("end_turn") | Some("stop_sequence") => Stop::End,
        Some("max_tokens") => Stop::MaxTokens,
        Some("refusal") => Stop::Refusal,
        Some("tool_use") => Stop::ToolUse,
        None => return Err(bad_answer(route, "no stop_reason")),
        Some(_) => Stop::Other,
    };
    let u = reply.usage;
    Ok(ProviderReply {
        text,
        model: reply.model,
        usage: Usage {
            input_tokens: u
                .input_tokens
                .saturating_add(u.cache_creation_input_tokens)
                .saturating_add(u.cache_read_input_tokens),
            output_tokens: u.output_tokens,
            cache_read_tokens: u.cache_read_input_tokens,
            cache_write_tokens: u.cache_creation_input_tokens,
            counted_tokens: 0,
        },
        stop,
        tool_calls,
    })
}

impl Anthropic {
    /// A call to the API with its key and version.
    fn authed(&self, call: phurax_client::Request) -> Result<phurax_client::Request> {
        let key = self.key.get().ok_or_else(|| {
            Error::config(format!(
                "LLM model `{0}` needs an API key: set llm.models.{0}.api_key (a secret, or \
                 PHURAX_LLM__MODELS__{1}__API_KEY)",
                self.route,
                self.route.to_ascii_uppercase()
            ))
        })?;
        Ok(call
            .header("x-api-key", key.expose())
            .header("anthropic-version", ANTHROPIC_VERSION))
    }

    fn call(&self, req: &ProviderRequest<'_>, stream: bool) -> Result<phurax_client::Request> {
        let (mut body, fallback) = self.body(req);
        if stream {
            body["stream"] = json!(true);
        }
        let mut call = self.authed(self.client.post("messages"))?.json(&body);
        if fallback {
            call = call.header("anthropic-beta", SERVER_FALLBACK_BETA);
        }
        Ok(call)
    }

    /// The Message Batches API: creates the batch, polls it until it ended
    /// and reads its results (from this model's API, never from a URL the
    /// answer names).
    async fn run_batch(
        &self,
        reqs: Vec<ProviderRequest<'_>>,
        poll: std::time::Duration,
    ) -> Result<Vec<Result<ProviderReply>>> {
        let requests: Vec<Value> = reqs
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let (mut params, _) = self.body(r);
                // Batches take no server-side fallback.
                if let Some(p) = params.as_object_mut() {
                    p.remove("fallbacks");
                }
                json!({"custom_id": format!("r{i}"), "params": params})
            })
            .collect();
        let res = self
            .authed(self.client.post("messages/batches"))?
            .json(&json!({"requests": requests}))
            .send_raw()
            .await?;
        if !res.status.is_success() {
            return Err(refused(&self.route, &res));
        }
        let created: Value = res.json()?;
        let id = created["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
            .ok_or_else(|| bad_answer(&self.route, "a batch id"))?
            .to_string();
        tracing::info!(model = %self.route, batch = %id, requests = reqs.len(), "LLM batch created");
        // Batches end within 24 hours; the provider expires what is left.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25 * 3600);
        let mut status = created["processing_status"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        while status != "ended" {
            if std::time::Instant::now() > deadline {
                return Err(Error::unavailable(format!(
                    "LLM model `{}`: batch {id} did not end within a day",
                    self.route
                )));
            }
            tokio::time::sleep(poll).await;
            let res = self
                .authed(self.client.get(&format!("messages/batches/{id}")))?
                .send_raw()
                .await;
            match res {
                Ok(res) if res.status.is_success() => {
                    let batch: Value = res.json()?;
                    status = batch["processing_status"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                }
                // Overloaded or down for a moment: ask again later.
                Ok(res) if matches!(res.status.as_u16(), 429 | 500..=599) => {}
                Ok(res) => return Err(refused(&self.route, &res)),
                Err(e) => {
                    tracing::warn!(model = %self.route, batch = %id, error = %e, "LLM batch poll failed")
                }
            }
        }
        let res = self
            .authed(self.client.get(&format!("messages/batches/{id}/results")))?
            .send_raw()
            .await?;
        if !res.status.is_success() {
            return Err(refused(&self.route, &res));
        }
        let mut out: Vec<Option<Result<ProviderReply>>> = reqs.iter().map(|_| None).collect();
        for line in res.body.split(|b| *b == b'\n') {
            let Ok(line) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            let Some(i) = line["custom_id"]
                .as_str()
                .and_then(|c| c.strip_prefix('r'))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|i| *i < out.len())
            else {
                continue;
            };
            let result = &line["result"];
            out[i] = Some(match result["type"].as_str() {
                Some("succeeded") => serde_json::from_value(result["message"].clone())
                    .map_err(|_| bad_answer(&self.route, "a batch message"))
                    .and_then(|m| anthropic_reply(&self.route, m)),
                Some("errored") => {
                    let kind = crate::telemetry::untrusted(
                        result["error"]["error"]["type"]
                            .as_str()
                            .or_else(|| result["error"]["type"].as_str())
                            .unwrap_or("error"),
                    );
                    tracing::warn!(model = %self.route, batch = %id, error_type = %kind, "LLM batch request failed");
                    Err(match kind.as_str() {
                        "invalid_request_error" => Error::internal(anyhow::anyhow!(
                            "LLM model `{}`: the provider refused the request ({kind})",
                            self.route
                        )),
                        _ => Error::unavailable(format!(
                            "LLM model `{}` is unavailable ({kind})",
                            self.route
                        )),
                    })
                }
                other => Err(Error::unavailable(format!(
                    "LLM model `{}`: the batch request was {}",
                    self.route,
                    crate::telemetry::untrusted(other.unwrap_or("lost"))
                ))),
            });
        }
        Ok(out
            .into_iter()
            .map(|r| r.unwrap_or_else(|| Err(bad_answer(&self.route, "a result per request"))))
            .collect())
    }
}

/// An Anthropic answer, put together from its stream events.
#[derive(Default)]
struct AnthropicStream {
    model: String,
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
    stop: Option<String>,
    text: String,
    /// Tool use blocks by index: (id, name, JSON arguments so far).
    tools: std::collections::BTreeMap<u64, (String, String, String)>,
    error: Option<String>,
}

impl AnthropicStream {
    fn event(&mut self, event: &Value, deltas: &Deltas) {
        match event["type"].as_str().unwrap_or_default() {
            "message_start" => {
                let m = &event["message"];
                self.model = m["model"].as_str().unwrap_or_default().to_string();
                let u = &m["usage"];
                self.cache_read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                self.cache_write = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                self.input = u["input_tokens"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_add(self.cache_read)
                    .saturating_add(self.cache_write);
                self.output = u["output_tokens"].as_u64().unwrap_or(0);
            }
            "content_block_start" if event["content_block"]["type"] == "tool_use" => {
                let b = &event["content_block"];
                self.tools.insert(
                    event["index"].as_u64().unwrap_or(0),
                    (
                        b["id"].as_str().unwrap_or_default().to_string(),
                        b["name"].as_str().unwrap_or_default().to_string(),
                        String::new(),
                    ),
                );
            }
            "content_block_delta" => {
                let d = &event["delta"];
                match d["type"].as_str() {
                    Some("text_delta") => {
                        let text = d["text"].as_str().unwrap_or_default();
                        self.text.push_str(text);
                        deltas.push(text);
                    }
                    Some("input_json_delta") => {
                        if let Some(tool) =
                            self.tools.get_mut(&event["index"].as_u64().unwrap_or(0))
                        {
                            tool.2
                                .push_str(d["partial_json"].as_str().unwrap_or_default());
                        }
                    }
                    _ => {}
                }
            }
            "message_delta" => {
                if let Some(stop) = event["delta"]["stop_reason"].as_str() {
                    self.stop = Some(stop.to_string());
                }
                if let Some(n) = event["usage"]["output_tokens"].as_u64() {
                    self.output = self.output.max(n);
                }
            }
            "error" => {
                self.error = Some(crate::telemetry::untrusted(
                    event["error"]["type"].as_str().unwrap_or("error"),
                ));
            }
            _ => {}
        }
    }

    fn finish(self, route: &str, cancelled: bool) -> Result<ProviderReply> {
        if let Some(kind) = &self.error {
            tracing::warn!(model = route, error_type = %kind, "LLM stream ended with an error");
            return Err(match kind.as_str() {
                "overloaded_error" | "rate_limit_error" | "api_error" => {
                    Error::unavailable(format!("LLM model `{route}` is unavailable ({kind})"))
                }
                _ => bad_answer(route, kind),
            });
        }
        let stop = match self.stop.as_deref() {
            Some("end_turn") | Some("stop_sequence") => Stop::End,
            Some("max_tokens") => Stop::MaxTokens,
            Some("refusal") => Stop::Refusal,
            Some("tool_use") => Stop::ToolUse,
            Some(_) => Stop::Other,
            None if cancelled => Stop::Other,
            None => return Err(bad_answer(route, "the stream ended early")),
        };
        let written: usize =
            self.text.len() + self.tools.values().map(|t| t.2.len()).sum::<usize>();
        Ok(ProviderReply {
            usage: Usage {
                input_tokens: self.input,
                // Cut off: at least what arrived.
                output_tokens: self.output.max((written as u64).div_ceil(4)),
                cache_read_tokens: self.cache_read,
                cache_write_tokens: self.cache_write,
                counted_tokens: 0,
            },
            tool_calls: self
                .tools
                .into_values()
                .map(|(id, name, args)| ToolCall {
                    id,
                    name,
                    input: if args.is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&args).unwrap_or(Value::Null)
                    },
                })
                .collect(),
            text: self.text,
            model: self.model,
            stop,
        })
    }
}

/// OpenAI-compatible chat completions.
pub(crate) struct OpenAi {
    pub(crate) route: String,
    pub(crate) client: RestClient,
    pub(crate) key: Key,
}

impl OpenAi {
    pub(crate) fn body(req: &ProviderRequest<'_>) -> Value {
        let mut messages = Vec::new();
        if let Some(system) = req.system {
            messages.push(json!({"role": "system", "content": system}));
        }
        for turn in req.messages {
            let text: String = turn
                .parts
                .iter()
                .filter_map(|p| match p {
                    Part::Text(t) | Part::Quoted(t) => Some(t.as_str()),
                    _ => None,
                })
                .collect();
            let calls: Vec<Value> = turn
                .parts
                .iter()
                .filter_map(|p| match p {
                    Part::ToolUse { id, name, input } => Some(json!({
                        "id": id,
                        "type": "function",
                        "function": {"name": name, "arguments": input.to_string()},
                    })),
                    _ => None,
                })
                .collect();
            // Tool results are messages of their own, before any text.
            for p in &turn.parts {
                if let Part::ToolResult { id, content, .. } = p {
                    messages.push(json!({"role": "tool", "tool_call_id": id, "content": content}));
                }
            }
            if !calls.is_empty() {
                let content = if text.is_empty() {
                    Value::Null
                } else {
                    json!(text)
                };
                messages
                    .push(json!({"role": "assistant", "content": content, "tool_calls": calls}));
            } else if turn.parts.iter().any(|p| matches!(p, Part::Image(_))) {
                // Content parts: images first, then the text.
                let mut content: Vec<Value> = turn
                    .parts
                    .iter()
                    .filter_map(|p| match p {
                        Part::Image(image) => Some(json!({
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:{};base64,{}", image.media_type(), image.base64()),
                            },
                        })),
                        _ => None,
                    })
                    .collect();
                if !text.is_empty() {
                    content.push(json!({"type": "text", "text": text}));
                }
                messages.push(json!({"role": role(turn.role), "content": content}));
            } else if !text.is_empty() || turn.parts.is_empty() {
                messages.push(json!({"role": role(turn.role), "content": text}));
            }
        }
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "messages": messages,
        });
        if !req.tools.is_empty() {
            body["tools"] = req
                .tools
                .iter()
                .map(|t| {
                    json!({"type": "function", "function": {
                        "name": t.name, "description": t.description, "parameters": t.schema,
                    }})
                })
                .collect();
        }
        if let Some(schema) = req.schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {"name": "output", "schema": schema, "strict": true},
            });
        }
        body
    }
}

#[derive(Deserialize)]
struct OpenAiReply {
    #[serde(default)]
    choices: Vec<OpenAiChoice>,
    #[serde(default)]
    model: String,
    #[serde(default)]
    usage: OpenAiUsage,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    refusal: Option<String>,
    #[serde(default)]
    tool_calls: Vec<OpenAiToolCall>,
}

#[derive(Deserialize)]
struct OpenAiToolCall {
    #[serde(default)]
    id: String,
    function: OpenAiFunction,
}

#[derive(Deserialize)]
struct OpenAiFunction {
    #[serde(default)]
    name: String,
    #[serde(default)]
    arguments: String,
}

#[derive(Deserialize, Default)]
struct OpenAiUsage {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
    #[serde(default)]
    prompt_tokens_details: Value,
}

/// OpenAI-compatible usage; cached prompt tokens are in
/// `prompt_tokens_details.cached_tokens`.
fn openai_usage(prompt: u64, completion: u64, details: &Value) -> Usage {
    Usage {
        input_tokens: prompt,
        output_tokens: completion,
        cache_read_tokens: details["cached_tokens"].as_u64().unwrap_or(0).min(prompt),
        cache_write_tokens: 0,
        counted_tokens: 0,
    }
}

impl Provider for OpenAi {
    fn kind(&self) -> &'static str {
        "openai"
    }

    /// `POST rerank` as vLLM, Text Embeddings Inference, Jina and Cohere
    /// offer it (OpenAI itself has none).
    fn rerank<'a>(&'a self, req: RerankRequest<'a>) -> BoxFuture<'a, Result<RerankReply>> {
        Box::pin(async move {
            let body = json!({
                "model": req.model,
                "query": req.query,
                "documents": req.documents,
                "top_n": req.documents.len(),
            });
            post_rerank(
                &self.route,
                &self.client,
                self.key.get(),
                body,
                req.documents.len(),
            )
            .await
        })
    }

    fn embed<'a>(&'a self, req: EmbedRequest<'a>) -> BoxFuture<'a, Result<EmbedReply>> {
        Box::pin(async move {
            let mut body = json!({"model": req.model, "input": req.texts});
            if let Some(d) = req.dimensions {
                body["dimensions"] = json!(d);
            }
            post_embeddings(
                &self.route,
                &self.client,
                self.key.get(),
                body,
                req.texts.len(),
                req.dimensions,
            )
            .await
        })
    }

    fn stream<'a>(
        &'a self,
        req: ProviderRequest<'a>,
        deltas: &'a Deltas,
    ) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let mut body = Self::body(&req);
            body["stream"] = json!(true);
            body["stream_options"] = json!({"include_usage": true});
            let sent = body.to_string().len();
            let mut sse = SseParser::default();
            let mut answer = OpenAiStream::default();
            let res = self
                .call(&body)
                .send_streamed(&mut |chunk| {
                    for data in sse.push(chunk) {
                        if let Ok(event) = serde_json::from_str::<Value>(&data) {
                            answer.event(&event, deltas);
                        }
                    }
                    !deltas.closed()
                })
                .await?;
            if !res.status.is_success() {
                return Err(refused(&self.route, &res));
            }
            answer.finish(&self.route, deltas.closed(), sent)
        })
    }

    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let res = self.call(&Self::body(&req)).send_raw().await?;
            if !res.status.is_success() {
                return Err(refused(&self.route, &res));
            }
            let reply: OpenAiReply = res.json()?;
            let choice = reply
                .choices
                .into_iter()
                .next()
                .ok_or_else(|| bad_answer(&self.route, "no choices"))?;
            let refusal = choice.message.refusal.is_some_and(|r| !r.is_empty());
            let stop = match choice.finish_reason.as_deref() {
                _ if refusal => Stop::Refusal,
                Some("stop") => Stop::End,
                Some("length") => Stop::MaxTokens,
                Some("content_filter") => Stop::Refusal,
                Some("tool_calls") => Stop::ToolUse,
                _ => Stop::Other,
            };
            let tool_calls = choice
                .message
                .tool_calls
                .into_iter()
                .map(|c| ToolCall {
                    id: c.id,
                    name: c.function.name,
                    // Arguments that are not JSON reach the tool as null and
                    // are refused there.
                    input: serde_json::from_str(&c.function.arguments).unwrap_or(Value::Null),
                })
                .collect();
            Ok(ProviderReply {
                tool_calls,
                text: choice.message.content.unwrap_or_default(),
                model: reply.model,
                usage: openai_usage(
                    reply.usage.prompt_tokens,
                    reply.usage.completion_tokens,
                    &reply.usage.prompt_tokens_details,
                ),
                stop,
            })
        })
    }
}

impl OpenAi {
    fn call(&self, body: &Value) -> phurax_client::Request {
        let mut call = self.client.post("chat/completions").json(body);
        // Local servers (Ollama, vLLM) usually need no key.
        if let Some(key) = self.key.get() {
            call = call.bearer_auth(key.expose());
        }
        call
    }
}

/// An OpenAI-compatible answer, put together from its chunks.
#[derive(Default)]
struct OpenAiStream {
    model: String,
    usage: Option<Usage>,
    finish: Option<String>,
    refused: bool,
    text: String,
    /// Tool calls by index: (id, name, JSON arguments so far).
    tools: std::collections::BTreeMap<u64, (String, String, String)>,
}

impl OpenAiStream {
    fn event(&mut self, event: &Value, deltas: &Deltas) {
        if let Some(model) = event["model"].as_str() {
            self.model = model.to_string();
        }
        if let Some(u) = event.get("usage").filter(|u| u.is_object()) {
            self.usage = Some(openai_usage(
                u["prompt_tokens"].as_u64().unwrap_or(0),
                u["completion_tokens"].as_u64().unwrap_or(0),
                &u["prompt_tokens_details"],
            ));
        }
        let Some(choice) = event["choices"].get(0) else {
            return;
        };
        let d = &choice["delta"];
        if let Some(text) = d["content"].as_str() {
            self.text.push_str(text);
            deltas.push(text);
        }
        if d["refusal"].as_str().is_some_and(|r| !r.is_empty()) {
            self.refused = true;
        }
        for call in d["tool_calls"].as_array().into_iter().flatten() {
            let tool = self
                .tools
                .entry(call["index"].as_u64().unwrap_or(0))
                .or_default();
            if let Some(id) = call["id"].as_str() {
                tool.0 = id.to_string();
            }
            if let Some(name) = call["function"]["name"].as_str() {
                tool.1.push_str(name);
            }
            if let Some(args) = call["function"]["arguments"].as_str() {
                tool.2.push_str(args);
            }
        }
        if let Some(finish) = choice["finish_reason"].as_str() {
            self.finish = Some(finish.to_string());
        }
    }

    fn finish(self, route: &str, cancelled: bool, sent: usize) -> Result<ProviderReply> {
        let stop = match self.finish.as_deref() {
            _ if self.refused => Stop::Refusal,
            Some("stop") => Stop::End,
            Some("length") => Stop::MaxTokens,
            Some("content_filter") => Stop::Refusal,
            Some("tool_calls") => Stop::ToolUse,
            Some(_) => Stop::Other,
            None if cancelled => Stop::Other,
            None => return Err(bad_answer(route, "the stream ended early")),
        };
        let written: usize =
            self.text.len() + self.tools.values().map(|t| t.2.len()).sum::<usize>();
        // Usage comes last; a stream cut short is estimated.
        let usage = self
            .usage
            .unwrap_or_else(|| Usage::new((sent as u64).div_ceil(4), (written as u64).div_ceil(4)));
        Ok(ProviderReply {
            usage,
            tool_calls: self
                .tools
                .into_values()
                .map(|(id, name, args)| ToolCall {
                    id,
                    name,
                    input: serde_json::from_str(&args).unwrap_or(Value::Null),
                })
                .collect(),
            text: self.text,
            model: self.model,
            stop,
        })
    }
}

/// Answers without a network: the configured `reply`, or the last user
/// message prefixed with `mock: `. Tokens are counted as characters / 4.
///
/// With tools offered, `call:<tool> {json}` in the last user message makes
/// it call that tool; after tool results it answers `mock: ` and the results.
pub(crate) struct Mock {
    pub(crate) reply: Option<String>,
}

fn texts(turn: &Turn) -> String {
    turn.parts
        .iter()
        .map(|p| match p {
            Part::Text(t) | Part::Quoted(t) => t.clone(),
            Part::Image(image) => format!("[{image:?}]"),
            Part::ToolUse { input, .. } => input.to_string(),
            Part::ToolResult { content, .. } => content.clone(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `call:<tool> {json}` in a text, for an offered tool.
fn mock_call(text: &str, tools: &[ToolSpec]) -> Option<(String, Value)> {
    let rest = &text[text.find("call:")? + 5..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    tools.iter().find(|t| t.name == name)?;
    let args = rest[name.len()..].trim_start();
    let input = serde_json::Deserializer::from_str(args)
        .into_iter::<Value>()
        .next()
        .and_then(|v| v.ok())
        .unwrap_or_else(|| json!({}));
    Some((name, input))
}

/// A deterministic bag-of-words vector: texts sharing words are close.
pub(crate) fn mock_vector(text: &str, dimensions: usize) -> Vec<f32> {
    let mut v = vec![0f32; dimensions.max(1)];
    for word in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 2)
    {
        // FNV-1a
        let mut h: u64 = 0xcbf29ce484222325;
        for b in word.to_lowercase().bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        let n = v.len() as u64;
        v[(h % n) as usize] += 1.0;
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        v.iter_mut().for_each(|x| *x /= norm);
    }
    v
}

impl Provider for Mock {
    fn kind(&self) -> &'static str {
        "mock"
    }

    /// Streams the answer in pieces of four characters.
    fn stream<'a>(
        &'a self,
        req: ProviderRequest<'a>,
        deltas: &'a Deltas,
    ) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let mut reply = self.complete(req).await?;
            let chars: Vec<char> = reply.text.chars().collect();
            for (i, piece) in chars.chunks(4).enumerate() {
                if deltas.closed() {
                    let kept: String = chars[..i * 4].iter().collect();
                    reply.usage.output_tokens = (kept.len() as u64).div_ceil(4);
                    reply.text = kept;
                    reply.stop = Stop::Other;
                    break;
                }
                deltas.push(&piece.iter().collect::<String>());
                tokio::task::yield_now().await;
            }
            Ok(reply)
        })
    }

    /// The share of the query's words in the document.
    fn rerank<'a>(&'a self, req: RerankRequest<'a>) -> BoxFuture<'a, Result<RerankReply>> {
        Box::pin(async move {
            let words = |t: &str| -> BTreeSet<String> {
                t.split(|c: char| !c.is_alphanumeric())
                    .filter(|w| !w.is_empty())
                    .map(str::to_lowercase)
                    .collect()
            };
            let query = words(req.query);
            let scores = req
                .documents
                .iter()
                .map(|d| {
                    let doc = words(d);
                    query.iter().filter(|w| doc.contains(*w)).count() as f32
                        / query.len().max(1) as f32
                })
                .collect();
            let chars = req.query.len() * req.documents.len()
                + req.documents.iter().map(String::len).sum::<usize>();
            Ok(RerankReply {
                scores,
                tokens: (chars as u64).div_ceil(4).max(1),
            })
        })
    }

    fn embed<'a>(&'a self, req: EmbedRequest<'a>) -> BoxFuture<'a, Result<EmbedReply>> {
        Box::pin(async move {
            let dims = req.dimensions.unwrap_or(256) as usize;
            Ok(EmbedReply {
                vectors: req.texts.iter().map(|t| mock_vector(t, dims)).collect(),
                model: req.model.to_string(),
                tokens: req
                    .texts
                    .iter()
                    .map(|t| (t.len() as u64).div_ceil(4).max(1))
                    .sum(),
            })
        })
    }

    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let last = req.messages.last();
            let after_tools =
                last.is_some_and(|t| t.parts.iter().any(|p| matches!(p, Part::ToolResult { .. })));
            let last_user = req
                .messages
                .iter()
                .rev()
                .find(|t| t.role == Role::User)
                .map(texts)
                .unwrap_or_default();
            let call = if after_tools {
                None
            } else {
                mock_call(&last_user, req.tools)
            };
            let (text, stop, tool_calls) = match call {
                Some((name, input)) => (
                    String::new(),
                    Stop::ToolUse,
                    vec![ToolCall {
                        id: format!("mock_{}", req.messages.len()),
                        name,
                        input,
                    }],
                ),
                None => (
                    self.reply
                        .clone()
                        .unwrap_or_else(|| format!("mock: {last_user}")),
                    Stop::End,
                    Vec::new(),
                ),
            };
            let input: usize = req.system.map_or(0, str::len)
                + req.messages.iter().map(|t| texts(t).len()).sum::<usize>();
            let tokens = |n: usize| (n as u64).div_ceil(4).max(1);
            Ok(ProviderReply {
                usage: Usage::new(tokens(input), tokens(text.len())),
                text,
                model: req.model.to_string(),
                stop,
                tool_calls,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(messages: &'a [Turn], schema: Option<&'a Value>) -> ProviderRequest<'a> {
        ProviderRequest {
            model: "claude-opus-5-5",
            system: Some("Be brief."),
            messages,
            max_tokens: 500,
            schema,
            tools: &[],
            caller_scoped: false,
        }
    }

    fn tool_turns() -> (Vec<Turn>, Vec<ToolSpec>) {
        let turns = vec![
            Turn::text(Role::User, "Where is order 7?"),
            Turn {
                role: Role::Assistant,
                parts: vec![
                    Part::Text("Looking it up.".into()),
                    Part::ToolUse {
                        id: "t1".into(),
                        name: "find_order".into(),
                        input: json!({"id": 7}),
                    },
                ],
            },
            Turn {
                role: Role::User,
                parts: vec![Part::ToolResult {
                    id: "t1".into(),
                    content: "{\"status\":\"shipped\"}".into(),
                    is_error: false,
                }],
            },
        ];
        let tools = vec![ToolSpec {
            name: "find_order".into(),
            description: "Finds an order.".into(),
            schema: json!({"type": "object"}),
        }];
        (turns, tools)
    }

    #[test]
    fn anthropic_tool_turns() {
        let (turns, tools) = tool_turns();
        let mut r = req(&turns, None);
        r.tools = &tools;
        let (body, _) = anthropic(None).body(&r);
        assert_eq!(
            body["tools"],
            json!([{"name": "find_order", "description": "Finds an order.", "input_schema": {"type": "object"}}])
        );
        assert_eq!(body["messages"][0]["content"], "Where is order 7?");
        assert_eq!(
            body["messages"][1]["content"][1],
            json!({"type": "tool_use", "id": "t1", "name": "find_order", "input": {"id": 7}})
        );
        assert_eq!(
            body["messages"][2],
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                "content": "{\"status\":\"shipped\"}", "is_error": false}]})
        );
    }

    #[test]
    fn openai_tool_turns() {
        let (turns, tools) = tool_turns();
        let mut r = req(&turns, None);
        r.tools = &tools;
        let body = OpenAi::body(&r);
        assert_eq!(
            body["tools"][0]["function"]["parameters"],
            json!({"type": "object"})
        );
        assert_eq!(
            body["messages"][2],
            json!({"role": "assistant", "content": "Looking it up.", "tool_calls": [
                {"id": "t1", "type": "function", "function": {"name": "find_order", "arguments": "{\"id\":7}"}}
            ]})
        );
        assert_eq!(
            body["messages"][3],
            json!({"role": "tool", "tool_call_id": "t1", "content": "{\"status\":\"shipped\"}"})
        );
    }

    fn anthropic(effort: Option<&str>) -> Anthropic {
        Anthropic {
            route: "claude".into(),
            client: RestClient::new(
                "t",
                &phurax_client::ClientConfig {
                    base_url: Some("https://api.anthropic.com/v1".into()),
                    ..Default::default()
                },
                phurax_core::Profile::Prod,
            )
            .unwrap(),
            key: Key {
                name: "claude".into(),
                configured: None,
                secrets: None,
            },
            effort: effort.map(String::from),
            server_fallback: true,
            cache: CacheTtl::Off,
            cache_tenants: false,
        }
    }

    #[test]
    fn anthropic_cache_breakpoints() {
        let mut claude = anthropic(None);
        claude.cache = CacheTtl::FiveMinutes;
        // One question: the system prompt (and the tools before it) is the
        // shared part.
        let one = [Turn::text(Role::User, "Hi")];
        let (body, _) = claude.body(&req(&one, None));
        assert_eq!(
            body["system"],
            json!([{"type": "text", "text": "Be brief.", "cache_control": {"type": "ephemeral"}}])
        );
        assert!(body.get("cache_control").is_none());
        // A conversation: also cached up to its last turn.
        let (turns, tools) = tool_turns();
        let mut r = req(&turns, None);
        r.tools = &tools;
        claude.cache = CacheTtl::OneHour;
        let (body, _) = claude.body(&r);
        let hour = json!({"type": "ephemeral", "ttl": "1h"});
        assert_eq!(body["cache_control"], hour);
        assert_eq!(body["system"][0]["cache_control"], hour);
        assert!(body["tools"][0].get("cache_control").is_none());
        // Without a system prompt the last tool closes the shared part.
        r.system = None;
        let (body, _) = claude.body(&r);
        assert_eq!(
            body["tools"].as_array().unwrap().last().unwrap()["cache_control"],
            hour
        );
        // A tenant's or caller's conversation: only with an explicit
        // setting (K19, F-020).
        r.system = Some("Be brief.");
        r.caller_scoped = true;
        let (body, _) = claude.body(&r);
        assert!(body.get("cache_control").is_none());
        assert_eq!(body["system"][0]["cache_control"], hour);
        claude.cache_tenants = true;
        let (body, _) = claude.body(&r);
        assert_eq!(body["cache_control"], hour);
        r.system = None;
        // Off: plain strings, no markers.
        claude.cache = CacheTtl::Off;
        let (body, _) = claude.body(&r);
        assert!(!body.to_string().contains("cache_control"));
    }

    #[test]
    fn anthropic_request_shape() {
        let msgs = [Turn::text(Role::User, "Hi")];
        let schema = json!({"type": "object"});
        let (body, fallback) = anthropic(Some("low")).body(&req(&msgs, Some(&schema)));
        assert!(fallback);
        assert_eq!(
            body,
            json!({
                "model": "claude-opus-5-5",
                "max_tokens": 500,
                "system": "Be brief.",
                "messages": [{"role": "user", "content": "Hi"}],
                "output_config": {"effort": "low", "format": {"type": "json_schema", "schema": {"type": "object"}}},
                "fallbacks": "default",
            })
        );
        // Only models that accept it get server-side fallback.
        let mut r = req(&msgs, None);
        r.model = "claude-haiku-5-5";
        let (body, fallback) = anthropic(None).body(&r);
        assert!(!fallback);
        assert!(body.get("fallbacks").is_none() && body.get("output_config").is_none());
    }

    #[test]
    fn openai_request_shape() {
        let msgs = [
            Turn::text(Role::User, "Hi"),
            Turn::text(Role::Assistant, "Hello"),
            Turn::text(Role::User, "?"),
        ];
        let schema = json!({"type": "object"});
        let body = OpenAi::body(&req(&msgs, Some(&schema)));
        assert_eq!(
            body["messages"][0],
            json!({"role": "system", "content": "Be brief."})
        );
        assert_eq!(body["messages"][2]["role"], "assistant");
        assert_eq!(body["response_format"]["json_schema"]["strict"], true);
    }

    /// F-011: an error type the provider sends (here in a stream `error`
    /// event) is logged bounded and on one line: it cannot forge a line in
    /// a text log.
    #[test]
    fn provider_error_types_cannot_forge_log_lines() {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .compact()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let kind = format!(
            "x\n2026-12-16T00:00:00Z  INFO phurax::audit: FORGED MARKER\r\u{2028}{}",
            "y".repeat(500)
        );
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let deltas = Deltas::new(tx, None, None);
        let err = tracing::subscriber::with_default(subscriber, || {
            let mut answer = AnthropicStream::default();
            answer.event(&json!({"type": "error", "error": {"type": kind}}), &deltas);
            answer.finish("main", false).err().unwrap()
        });
        let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(log.trim_end().lines().count(), 1, "{log}");
        assert!(log.contains("x\\u{a}2026-12-16T00:00:00Z"), "{log}");
        assert!(!log.contains(&"y".repeat(100)), "bounded: {log}");
        let err = format!("{err:?}");
        assert!(
            !err.contains('\n') && !err.contains(&"y".repeat(100)),
            "{err}"
        );
    }
}

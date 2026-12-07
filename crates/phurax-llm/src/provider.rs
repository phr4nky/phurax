//! The wire formats: Anthropic Messages API, OpenAI-compatible chat
//! completions (OpenAI, Azure OpenAI with `/openai/v1`, Ollama, vLLM, LM
//! Studio …) and a mock for development and tests.

use phurax_client::RestClient;
use phurax_core::{BoxFuture, Error, Result, Secret};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{EmbedKind, Part, Role, Stop, ToolCall, ToolSpec, Turn, Usage};

/// What a provider is asked.
pub(crate) struct ProviderRequest<'a> {
    pub(crate) model: &'a str,
    pub(crate) system: Option<&'a str>,
    pub(crate) messages: &'a [Turn],
    pub(crate) max_tokens: u32,
    pub(crate) schema: Option<&'a Value>,
    pub(crate) tools: &'a [ToolSpec],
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

pub(crate) trait Provider: Send + Sync {
    fn kind(&self) -> &'static str;
    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>>;
    fn embed<'a>(&'a self, req: EmbedRequest<'a>) -> BoxFuture<'a, Result<EmbedReply>> {
        let _ = req;
        let kind = self.kind();
        Box::pin(async move {
            Err(Error::internal(anyhow::anyhow!(
                "provider `{kind}` has no embeddings API: use provider = \"voyage\" or \"openai\" for [llm] embedding"
            )))
        })
    }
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
    index: usize,
    embedding: Vec<f32>,
}

async fn post_embeddings(
    route: &str,
    client: &RestClient,
    key: Option<Secret>,
    body: Value,
    count: usize,
) -> Result<EmbedReply> {
    let mut call = client.post("embeddings").json(&body);
    if let Some(key) = key {
        call = call.bearer_auth(key.expose());
    }
    let res = call.send_raw().await?;
    if !res.status.is_success() {
        return Err(refused(route, &res));
    }
    let mut reply: EmbeddingsReply = res.json()?;
    if reply.data.len() != count {
        return Err(bad_answer(route, "a vector per text"));
    }
    reply.data.sort_by_key(|d| d.index);
    let tokens = reply
        .usage
        .get("total_tokens")
        .or_else(|| reply.usage.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(EmbedReply {
        vectors: reply.data.into_iter().map(|d| d.embedding).collect(),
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
                .map(str::to_string)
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
}

pub(crate) const ANTHROPIC_VERSION: &str = "2026-10-21";
const SERVER_FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

/// A turn's content: a plain string for a single text, else content blocks.
fn anthropic_content(turn: &Turn) -> Value {
    if let [Part::Text(text)] = turn.parts.as_slice() {
        return json!(text);
    }
    let blocks: Vec<Value> = turn
        .parts
        .iter()
        .filter_map(|p| match p {
            Part::Text(t) if t.is_empty() => None,
            Part::Text(t) => Some(json!({"type": "text", "text": t})),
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
        if let Some(system) = req.system {
            body["system"] = json!(system);
        }
        if !req.tools.is_empty() {
            body["tools"] = req
                .tools
                .iter()
                .map(|t| {
                    json!({"name": t.name, "description": t.description, "input_schema": t.schema})
                })
                .collect();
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
            let key = self.key.get().ok_or_else(|| {
                Error::config(format!(
                    "LLM model `{0}` needs an API key: set llm.models.{0}.api_key (a secret, or \
                     PHURAX_LLM__MODELS__{1}__API_KEY)",
                    self.route,
                    self.route.to_ascii_uppercase()
                ))
            })?;
            let (body, fallback) = self.body(&req);
            let mut call = self
                .client
                .post("messages")
                .header("x-api-key", key.expose())
                .header("anthropic-version", ANTHROPIC_VERSION)
                .json(&body);
            if fallback {
                call = call.header("anthropic-beta", SERVER_FALLBACK_BETA);
            }
            let res = call.send_raw().await?;
            if !res.status.is_success() {
                return Err(refused(&self.route, &res));
            }
            let reply: AnthropicReply = res.json()?;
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
                None => return Err(bad_answer(&self.route, "no stop_reason")),
                Some(_) => Stop::Other,
            };
            let u = reply.usage;
            Ok(ProviderReply {
                text,
                model: reply.model,
                usage: Usage {
                    input_tokens: u.input_tokens
                        + u.cache_creation_input_tokens
                        + u.cache_read_input_tokens,
                    output_tokens: u.output_tokens,
                },
                stop,
                tool_calls,
            })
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
                    Part::Text(t) => Some(t.as_str()),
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
}

impl Provider for OpenAi {
    fn kind(&self) -> &'static str {
        "openai"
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
            )
            .await
        })
    }

    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let mut call = self.client.post("chat/completions").json(&Self::body(&req));
            // Local servers (Ollama, vLLM) usually need no key.
            if let Some(key) = self.key.get() {
                call = call.bearer_auth(key.expose());
            }
            let res = call.send_raw().await?;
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
                usage: Usage {
                    input_tokens: reply.usage.prompt_tokens,
                    output_tokens: reply.usage.completion_tokens,
                },
                stop,
            })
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
            Part::Text(t) => t.clone(),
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
                usage: Usage {
                    input_tokens: tokens(input),
                    output_tokens: tokens(text.len()),
                },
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
        }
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
}

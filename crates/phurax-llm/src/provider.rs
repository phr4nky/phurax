//! The wire formats: Anthropic Messages API, OpenAI-compatible chat
//! completions (OpenAI, Azure OpenAI with `/openai/v1`, Ollama, vLLM, LM
//! Studio …) and a mock for development and tests.

use phurax_client::RestClient;
use phurax_core::{BoxFuture, Error, Result, Secret};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Message, Role, Stop, Usage};

/// What a provider is asked.
pub(crate) struct ProviderRequest<'a> {
    pub(crate) model: &'a str,
    pub(crate) system: Option<&'a str>,
    pub(crate) messages: &'a [Message],
    pub(crate) max_tokens: u32,
    pub(crate) schema: Option<&'a Value>,
}

/// What a provider answered.
pub(crate) struct ProviderReply {
    pub(crate) text: String,
    pub(crate) model: String,
    pub(crate) usage: Usage,
    pub(crate) stop: Stop,
}

pub(crate) trait Provider: Send + Sync {
    fn kind(&self) -> &'static str;
    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>>;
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

impl Anthropic {
    pub(crate) fn body(&self, req: &ProviderRequest<'_>) -> (Value, bool) {
        let messages: Vec<Value> = req
            .messages
            .iter()
            .map(|m| json!({"role": role(m.role), "content": m.content}))
            .collect();
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "messages": messages,
        });
        if let Some(system) = req.system {
            body["system"] = json!(system);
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
            let stop = match reply.stop_reason.as_deref() {
                Some("end_turn") | Some("stop_sequence") => Stop::End,
                Some("max_tokens") => Stop::MaxTokens,
                Some("refusal") => Stop::Refusal,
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
        messages.extend(
            req.messages
                .iter()
                .map(|m| json!({"role": role(m.role), "content": m.content})),
        );
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "messages": messages,
        });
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
                _ => Stop::Other,
            };
            Ok(ProviderReply {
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
pub(crate) struct Mock {
    pub(crate) reply: Option<String>,
}

impl Provider for Mock {
    fn kind(&self) -> &'static str {
        "mock"
    }

    fn complete<'a>(&'a self, req: ProviderRequest<'a>) -> BoxFuture<'a, Result<ProviderReply>> {
        Box::pin(async move {
            let last = req
                .messages
                .iter()
                .rev()
                .find(|m| m.role == Role::User)
                .map(|m| m.content.as_str())
                .unwrap_or_default();
            let text = self
                .reply
                .clone()
                .unwrap_or_else(|| format!("mock: {last}"));
            let input: usize = req.system.map_or(0, str::len)
                + req.messages.iter().map(|m| m.content.len()).sum::<usize>();
            let tokens = |n: usize| (n as u64).div_ceil(4).max(1);
            Ok(ProviderReply {
                usage: Usage {
                    input_tokens: tokens(input),
                    output_tokens: tokens(text.len()),
                },
                text,
                model: req.model.to_string(),
                stop: Stop::End,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(messages: &'a [Message], schema: Option<&'a Value>) -> ProviderRequest<'a> {
        ProviderRequest {
            model: "claude-opus-5-5",
            system: Some("Be brief."),
            messages,
            max_tokens: 500,
            schema,
        }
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
        let msgs = [Message::user("Hi")];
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
            Message::user("Hi"),
            Message::assistant("Hello"),
            Message::user("?"),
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

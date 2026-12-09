//! OpenTelemetry GenAI semantic conventions: a span per model call,
//! embedding, agent run and tool call, and the `gen_ai.client.*` metrics.
//!
//! Spans carry the operation, provider, model, token counts and why the
//! model stopped, never the prompts, answers or tool arguments (they hold
//! personal data). The metrics are recorded as
//! `gen_ai_client_operation_duration_seconds` and `gen_ai_client_token_usage`
//! and leave for OpenTelemetry as `gen_ai.client.operation.duration` and
//! `gen_ai.client.token.usage`.

use std::time::Instant;

use phurax_core::Error;
use tracing::Span;
use tracing::field::Empty;

use crate::provider::ProviderReply;
use crate::{Route, Stop};

/// The span of one call to a model (`chat`, `embeddings`), or of a batch
/// (`batch`, Phurax's own operation name: a batch takes up to a day and
/// would distort the durations of `chat`).
pub(crate) fn inference(operation: &'static str, route: &Route, max_tokens: Option<u32>) -> Span {
    tracing::info_span!(
        "gen_ai.client",
        otel.name = %format_args!("{operation} {}", route.model),
        otel.kind = "client",
        otel.status_code = Empty,
        gen_ai.operation.name = operation,
        gen_ai.provider.name = provider(route),
        gen_ai.request.model = %route.model,
        gen_ai.request.max_tokens = max_tokens,
        gen_ai.response.model = Empty,
        gen_ai.response.finish_reasons = Empty,
        gen_ai.usage.input_tokens = Empty,
        gen_ai.usage.output_tokens = Empty,
        gen_ai.usage.cache_read.input_tokens = Empty,
        gen_ai.usage.cache_creation.input_tokens = Empty,
        server.address = route.host.as_deref(),
        error.type = Empty,
        phurax.llm.model = %route.name,
    )
}

/// `gen_ai.provider.name`: the convention's names where it has one.
pub(crate) fn provider(route: &Route) -> &'static str {
    match route.provider.kind() {
        "mock" => "phurax.mock",
        "voyage" => "voyage_ai",
        other => other,
    }
}

/// Records the answer of a chat call on its span and in the metrics.
pub(crate) fn chat_done(
    span: &Span,
    route: &Route,
    operation: &'static str,
    result: &crate::Result<ProviderReply>,
    started: Instant,
) {
    let error = match result {
        Ok(r) => {
            span.record("gen_ai.response.model", r.model.as_str());
            span.record("gen_ai.response.finish_reasons", finish_reason(r.stop));
            let u = &r.usage;
            span.record("gen_ai.usage.input_tokens", u.input_tokens);
            span.record("gen_ai.usage.output_tokens", u.output_tokens);
            span.record("gen_ai.usage.cache_read.input_tokens", u.cache_read_tokens);
            span.record(
                "gen_ai.usage.cache_creation.input_tokens",
                u.cache_write_tokens,
            );
            tokens(route, operation, "input", u.input_tokens);
            tokens(route, operation, "output", u.output_tokens);
            None
        }
        Err(e) => Some(error_type(e)),
    };
    done(span, route, operation, error, started);
}

/// Records the answer of a call that returns no text (embeddings, rerank).
pub(crate) fn embed_done(
    span: &Span,
    operation: &'static str,
    route: &Route,
    result: Result<u64, &'static str>,
    started: Instant,
) {
    let error = match result {
        Ok(input) => {
            span.record("gen_ai.usage.input_tokens", input);
            tokens(route, operation, "input", input);
            None
        }
        Err(e) => Some(e),
    };
    done(span, route, operation, error, started);
}

fn done(
    span: &Span,
    route: &Route,
    operation: &'static str,
    error: Option<&'static str>,
    started: Instant,
) {
    if let Some(error) = error {
        span.record("error.type", error);
        span.record("otel.status_code", "ERROR");
    }
    metrics::histogram!(
        "gen_ai_client_operation_duration_seconds",
        "operation" => operation,
        "provider" => provider(route),
        "model" => route.model.clone(),
        "error_type" => error.unwrap_or("none"),
    )
    .record(started.elapsed().as_secs_f64());
}

fn tokens(route: &Route, operation: &'static str, kind: &'static str, n: u64) {
    metrics::histogram!(
        "gen_ai_client_token_usage",
        "operation" => operation,
        "provider" => provider(route),
        "model" => route.model.clone(),
        "token_type" => kind,
    )
    .record(n as f64);
}

/// `gen_ai.response.finish_reasons`.
pub(crate) fn finish_reason(stop: Stop) -> &'static str {
    match stop {
        Stop::End => "stop",
        Stop::MaxTokens => "length",
        Stop::Refusal => "content_filter",
        Stop::ToolUse => "tool_calls",
        Stop::Other => "other",
    }
}

/// `error.type`: a short, fixed name of the kind of failure.
pub(crate) fn error_type(e: &Error) -> &'static str {
    match e {
        Error::Unavailable(_) => "unavailable",
        Error::TooManyRequests(_) => "too_many_requests",
        Error::BadRequest(_) | Error::Validation(_) => "bad_request",
        Error::Unauthorized(_) => "unauthorized",
        Error::Forbidden(_) => "forbidden",
        Error::NotFound(_) => "not_found",
        Error::Config(_) => "configuration",
        _ => "_OTHER",
    }
}

/// The span of an agent run (`invoke_agent`).
pub(crate) fn agent(name: &str, model: Option<&str>) -> Span {
    tracing::info_span!(
        "gen_ai.agent",
        otel.name = %format_args!("invoke_agent {name}"),
        otel.kind = "internal",
        otel.status_code = Empty,
        gen_ai.operation.name = "invoke_agent",
        gen_ai.agent.name = name,
        gen_ai.request.model = model,
        gen_ai.usage.input_tokens = Empty,
        gen_ai.usage.output_tokens = Empty,
        error.type = Empty,
    )
}

/// The span of one tool call of an agent (`execute_tool`): `function` for
/// the application's tools, `extension` for remote MCP tools and agents.
pub(crate) fn tool(name: &str, call_id: &str, kind: &'static str) -> Span {
    // Both come from the model: bounded.
    let name: String = name.chars().take(64).collect();
    let call_id: String = call_id.chars().take(64).collect();
    tracing::info_span!(
        "gen_ai.tool",
        otel.name = %format_args!("execute_tool {name}"),
        otel.kind = "internal",
        otel.status_code = Empty,
        gen_ai.operation.name = "execute_tool",
        gen_ai.tool.name = %name,
        gen_ai.tool.call.id = %call_id,
        gen_ai.tool.type = kind,
        error.type = Empty,
    )
}

/// Marks a span as failed.
pub(crate) fn failed(span: &Span, error: &'static str) {
    span.record("error.type", error);
    span.record("otel.status_code", "ERROR");
}

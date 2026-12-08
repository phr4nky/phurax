//! Streamed answers: text as the model writes it, under the same rules as
//! [`Llm::chat`](crate::Llm::chat).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use phurax_core::{Error, Result};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::{Reply, Stop, pii};

/// What the background run sends to a [`ChatStream`].
pub(crate) enum Item {
    Text(String),
    Done(Reply),
    Failed(Error),
}

/// Placeholders are at most this long: `[LABEL_N]`.
const MAX_PLACEHOLDER: usize = 64;

/// Where a provider writes text while it arrives. Puts personal data back
/// (holding text back while a placeholder may be cut in two) and tells the
/// provider when nobody listens any more.
pub(crate) struct Deltas {
    tx: mpsc::UnboundedSender<Item>,
    restore: Option<pii::Redaction>,
    held: Mutex<String>,
    sent: AtomicBool,
}

impl Deltas {
    pub(crate) fn new(tx: mpsc::UnboundedSender<Item>, restore: Option<pii::Redaction>) -> Self {
        Self {
            tx,
            restore,
            held: Mutex::new(String::new()),
            sent: AtomicBool::new(false),
        }
    }

    /// A piece of the answer, as the provider sent it.
    pub(crate) fn push(&self, delta: &str) {
        if delta.is_empty() {
            return;
        }
        self.sent.store(true, Ordering::Relaxed);
        let Some(redaction) = &self.restore else {
            let _ = self.tx.send(Item::Text(delta.to_string()));
            return;
        };
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        held.push_str(delta);
        // A `[` without its `]` may be the start of a placeholder: wait.
        let cut = match held.rfind('[') {
            Some(i) if !held[i..].contains(']') && held.len() - i < MAX_PLACEHOLDER => i,
            _ => held.len(),
        };
        if cut == 0 {
            return;
        }
        let out: String = held.drain(..cut).collect();
        let _ = self.tx.send(Item::Text(redaction.restore(&out)));
    }

    /// Sends what is held back (at the end of the answer).
    pub(crate) fn flush(&self) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.is_empty() {
            return;
        }
        let out = std::mem::take(&mut *held);
        let out = match &self.restore {
            Some(r) => r.restore(&out),
            None => out,
        };
        let _ = self.tx.send(Item::Text(out));
    }

    /// `true` once text went out: no fallback to another model after that.
    pub(crate) fn sent(&self) -> bool {
        self.sent.load(Ordering::Relaxed)
    }

    /// `true` when nobody reads the stream any more: stop, and pay for what
    /// was used.
    pub(crate) fn closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Server-sent events from a byte stream: the `data` of each event.
#[derive(Default)]
pub(crate) struct SseParser {
    buf: Vec<u8>,
    data: String,
}

impl SseParser {
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(end) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    events.push(std::mem::take(&mut self.data));
                }
            } else if let Some(data) = line.strip_prefix("data:") {
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(data.strip_prefix(' ').unwrap_or(data));
            }
        }
        events
    }
}

/// An answer while the model writes it (see [`Llm::chat_stream`](crate::Llm::chat_stream)).
///
/// ```ignore
/// let mut stream = llm.chat_stream(Chat::new().user(question).on_behalf_of(&principal)).await?;
/// while let Some(piece) = stream.next().await {
///     print!("{}", piece?);
/// }
/// let reply = stream.reply().unwrap();   // the whole text, model, usage, stop
/// ```
///
/// Dropping it stops the model at the next piece; the tokens used so far
/// are counted against the budgets and audited (`outcome = "cancelled"`).
pub struct ChatStream {
    rx: mpsc::UnboundedReceiver<Item>,
    first: Option<Item>,
    reply: Option<Reply>,
}

impl std::fmt::Debug for ChatStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatStream")
            .field("done", &self.reply.is_some())
            .finish_non_exhaustive()
    }
}

impl ChatStream {
    pub(crate) fn new(rx: mpsc::UnboundedReceiver<Item>, first: Item) -> Self {
        Self {
            rx,
            first: Some(first),
            reply: None,
        }
    }

    /// The next piece of text; `None` at the end (then [`reply`](Self::reply)
    /// is the whole answer). An error ends the stream.
    pub async fn next(&mut self) -> Option<Result<String>> {
        if self.reply.is_some() {
            return None;
        }
        let item = match self.first.take() {
            Some(item) => item,
            None => self.rx.recv().await?,
        };
        match item {
            Item::Text(text) => Some(Ok(text)),
            Item::Done(reply) => {
                self.reply = Some(reply);
                None
            }
            Item::Failed(e) => Some(Err(e)),
        }
    }

    /// The whole answer, once [`next`](Self::next) returned `None`.
    pub fn reply(&self) -> Option<&Reply> {
        self.reply.as_ref()
    }

    /// The stream as Server-Sent Events, for an endpoint:
    /// `data: {"text": "…"}` per piece, then `event: done` with
    /// `{"model", "stop", "usage"}`, or `event: error` with
    /// `{"error"}` (server errors as an error id).
    pub fn into_sse(self) -> Response {
        let events = futures_util::stream::unfold(Some(self), |stream| async move {
            let mut stream = stream?;
            let frame = match stream.next().await {
                Some(Ok(text)) => format!("data: {}\n\n", json!({ "text": text })),
                Some(Err(e)) => {
                    let message = if e.status().is_server_error() {
                        let error_id = uuid::Uuid::new_v4().simple().to_string();
                        tracing::error!(%error_id, error = ?e, "streamed LLM answer failed");
                        format!("internal error (error id {error_id})")
                    } else {
                        e.to_string()
                    };
                    let frame = format!("event: error\ndata: {}\n\n", json!({ "error": message }));
                    return Some((Ok::<_, std::convert::Infallible>(frame), None));
                }
                None => {
                    let done = stream.reply().map(|r| {
                        json!({
                            "model": r.model,
                            "stop": stop_name(r.stop),
                            "usage": {
                                "input_tokens": r.usage.input_tokens,
                                "output_tokens": r.usage.output_tokens,
                            },
                        })
                    });
                    let frame = format!("event: done\ndata: {}\n\n", done.unwrap_or(Value::Null));
                    return Some((Ok(frame), None));
                }
            };
            Some((Ok(frame), Some(stream)))
        });
        (
            [
                (header::CONTENT_TYPE, "text/event-stream"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            [("x-accel-buffering", "no")],
            Body::from_stream(events),
        )
            .into_response()
    }
}

fn stop_name(stop: Stop) -> &'static str {
    match stop {
        Stop::End => "end",
        Stop::MaxTokens => "max_tokens",
        Stop::Refusal => "refusal",
        Stop::ToolUse => "tool_use",
        Stop::Other => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_events_across_chunks() {
        let mut p = SseParser::default();
        assert!(p.push(b"event: a\r\ndata: {\"x\":").is_empty());
        assert_eq!(
            p.push(b"1}\r\n\r\ndata: [DONE]\n\n"),
            ["{\"x\":1}", "[DONE]"]
        );
        // A character cut in two by the network.
        let text = "data: Grüße\n\n".as_bytes();
        assert!(p.push(&text[..9]).is_empty());
        assert_eq!(p.push(&text[9..]), ["Grüße"]);
    }

    fn collect(rx: &mut mpsc::UnboundedReceiver<Item>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(Item::Text(t)) = rx.try_recv() {
            out.push(t);
        }
        out
    }

    #[test]
    fn placeholders_cut_in_two_are_put_back() {
        let redactor = pii::Redactor::standard();
        let mut redaction = pii::Redaction::default();
        let redacted = redactor.redact("Write to ann@example.com", &mut redaction);
        let placeholder = redacted.trim_start_matches("Write to ");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let deltas = Deltas::new(tx, Some(redaction));
        let answer = format!("Mail {placeholder} [soon] or {placeholder}.");
        // Every split point, one character at a time.
        for c in answer.chars() {
            deltas.push(&c.to_string());
        }
        deltas.flush();
        let pieces = collect(&mut rx);
        assert_eq!(
            pieces.concat(),
            "Mail ann@example.com [soon] or ann@example.com."
        );
        assert!(pieces.iter().all(|p| !p.contains('[') || p.contains(']')));
        assert!(deltas.sent());
    }

    #[test]
    fn a_lone_bracket_is_not_held_forever() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let deltas = Deltas::new(tx, Some(pii::Redaction::default()));
        deltas.push("a [");
        deltas.push(&"x".repeat(80));
        let pieces = collect(&mut rx);
        assert_eq!(pieces.concat().len(), 83);
        drop(rx);
        assert!(deltas.closed());
    }
}

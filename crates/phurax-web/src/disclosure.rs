//! Disclosure of AI-generated content: the `AI-Disclosure` response header of
//! the IETF draft "AI Content Disclosure Header" (draft-abaris-aicdh), a
//! structured-field dictionary (RFC 9651):
//!
//! ```text
//! AI-Disclosure: mode=machine-generated, model="claude-opus-5-5", provider="Anthropic", date=@1733900000
//! ```
//!
//! ```ignore
//! #[post("/summaries")]
//! #[authenticated]
//! async fn summarize(&self, principal: Principal, Json(doc): Json<Doc>) -> Result<AiGenerated<Summary>> {
//!     let reply = self.llm.chat(Chat::new().user(doc.text).on_behalf_of(&principal)).await?;
//!     Ok(AiGenerated::from_reply(&reply, Summary { text: reply.text.clone() }))
//! }
//! ```
//!
//! Values are cleaned when they are set: a value with a control character
//! (CR, LF, NUL, DEL …) is dropped, other characters outside printable ASCII
//! become `?`, and values are cut at 256 characters. A header can therefore
//! never be split or injected through a model name or a reviewer.

use std::time::{SystemTime, UNIX_EPOCH};

use phurax_http::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use phurax_http::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Value, json};

/// The response header: `ai-disclosure`.
pub const HEADER: HeaderName = HeaderName::from_static("ai-disclosure");

/// The longest value kept, in characters.
const MAX_VALUE: usize = 256;

/// How much of the content a model made (`mode` of `AI-Disclosure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AiMode {
    /// No AI was used to create or substantially change the content.
    None,
    /// AI assisted or changed content people wrote.
    AiModified,
    /// AI made the core content, which people reviewed, edited or guided.
    AiOriginated,
    /// AI made the content with little or no human review.
    MachineGenerated,
}

impl AiMode {
    /// The token in the header: `none`, `ai-modified`, `ai-originated` or
    /// `machine-generated`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AiModified => "ai-modified",
            Self::AiOriginated => "ai-originated",
            Self::MachineGenerated => "machine-generated",
        }
    }
}

impl std::fmt::Display for AiMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a response discloses about AI use: mode, model, provider, human
/// reviewer and the time it was made. Build it with [`Disclosure::new`] or
/// take it from an LLM reply ([`Discloses`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disclosure {
    mode: AiMode,
    model: Option<String>,
    provider: Option<String>,
    reviewed_by: Option<String>,
    date: Option<i64>,
}

impl Disclosure {
    /// A disclosure with the given mode, dated now.
    pub fn new(mode: AiMode) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .ok();
        Self {
            mode,
            model: None,
            provider: None,
            reviewed_by: None,
            date: now,
        }
    }

    /// The model that made the content (`model="claude-opus-5-5"`).
    pub fn model(mut self, model: impl AsRef<str>) -> Self {
        self.model = clean(model.as_ref());
        self
    }

    /// Who runs the model (`provider="Anthropic"`).
    pub fn provider(mut self, provider: impl AsRef<str>) -> Self {
        self.provider = clean(provider.as_ref());
        self
    }

    /// Who reviewed the content (`reviewed-by="editorial-team"`). A
    /// reviewed `machine-generated` content becomes `ai-originated`.
    pub fn reviewed_by(mut self, reviewer: impl AsRef<str>) -> Self {
        self.reviewed_by = clean(reviewer.as_ref());
        if self.reviewed_by.is_some() && self.mode == AiMode::MachineGenerated {
            self.mode = AiMode::AiOriginated;
        }
        self
    }

    /// Sets the mode.
    pub fn mode(mut self, mode: AiMode) -> Self {
        self.mode = mode;
        self
    }

    /// When the content was made, in seconds since the Unix epoch (default:
    /// when the disclosure was built).
    pub fn date(mut self, unix_seconds: i64) -> Self {
        self.date = Some(unix_seconds);
        self
    }

    /// The mode.
    pub fn ai_mode(&self) -> AiMode {
        self.mode
    }

    /// The header value, an RFC 9651 dictionary:
    /// `mode=machine-generated, model="…", provider="…", reviewed-by="…", date=@…`.
    pub fn header_value(&self) -> String {
        let mut out = format!("mode={}", self.mode);
        for (key, value) in [
            ("model", &self.model),
            ("provider", &self.provider),
            ("reviewed-by", &self.reviewed_by),
        ] {
            if let Some(v) = value {
                out.push_str(", ");
                out.push_str(key);
                out.push('=');
                sf_string(&mut out, v);
            }
        }
        if let Some(date) = self.date {
            out.push_str(&format!(", date=@{date}"));
        }
        out
    }

    /// Sets the `AI-Disclosure` header.
    pub fn insert_into(&self, headers: &mut HeaderMap) {
        // Values hold printable ASCII only (see `clean`): never fails.
        if let Ok(value) = HeaderValue::from_str(&self.header_value()) {
            headers.insert(HEADER, value);
        }
    }

    /// The same as JSON, for protocols that carry metadata (A2A, AG-UI):
    /// `{"mode": "machine-generated", "model": "…", "provider": "…",
    /// "reviewedBy": "…", "date": 1733900000}`.
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "mode": self.mode.as_str() });
        if let Some(m) = &self.model {
            v["model"] = json!(m);
        }
        if let Some(p) = &self.provider {
            v["provider"] = json!(p);
        }
        if let Some(r) = &self.reviewed_by {
            v["reviewedBy"] = json!(r);
        }
        if let Some(d) = self.date {
            v["date"] = json!(d);
        }
        v
    }
}

/// Something whose content a model made, e.g. an LLM reply or an agent's
/// answer.
pub trait Discloses {
    /// What a response with this content discloses.
    fn disclosure(&self) -> Disclosure;
}

impl Discloses for Disclosure {
    fn disclosure(&self) -> Disclosure {
        self.clone()
    }
}

/// A response whose content a model generated or changed: `body` as JSON
/// (like a plain return value, status `200` unless [`status`](Self::status)
/// sets another) with the `AI-Disclosure` header.
#[derive(Clone, Debug)]
pub struct AiGenerated<T> {
    /// What is disclosed.
    pub disclosure: Disclosure,
    /// The response body.
    pub body: T,
    status: StatusCode,
}

impl<T> AiGenerated<T> {
    /// `body` made from an LLM reply or agent answer: `machine-generated`,
    /// with the model and provider that answered.
    pub fn from_reply(reply: &impl Discloses, body: T) -> Self {
        Self::new(reply.disclosure(), body)
    }

    /// `body` with a disclosure of your own (content from elsewhere).
    pub fn new(disclosure: Disclosure, body: T) -> Self {
        Self {
            disclosure,
            body,
            status: StatusCode::OK,
        }
    }

    /// Another success status, e.g. `StatusCode::CREATED`.
    pub fn status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    /// Who reviewed the content; `machine-generated` becomes `ai-originated`.
    pub fn reviewed_by(mut self, reviewer: impl AsRef<str>) -> Self {
        self.disclosure = self.disclosure.reviewed_by(reviewer);
        self
    }
}

impl<T: Serialize> IntoResponse for AiGenerated<T> {
    fn into_response(self) -> Response {
        let mut response = crate::json(&self.body);
        if response.status().is_success() {
            *response.status_mut() = self.status;
            self.disclosure.insert_into(response.headers_mut());
        }
        response
    }
}

/// A value fit for a structured-field string: `None` with a control
/// character, other non-ASCII as `?`, at most [`MAX_VALUE`] characters.
fn clean(value: &str) -> Option<String> {
    if value.chars().any(char::is_control) {
        return None;
    }
    let v: String = value
        .trim()
        .chars()
        .take(MAX_VALUE)
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect();
    (!v.is_empty()).then_some(v)
}

/// Writes an RFC 9651 sf-string: quoted, `"` and `\` escaped.
fn sf_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(mode: AiMode) -> Disclosure {
        Disclosure::new(mode).date(1_733_900_000)
    }

    #[test]
    fn every_mode_is_a_token() {
        for (mode, token) in [
            (AiMode::None, "none"),
            (AiMode::AiModified, "ai-modified"),
            (AiMode::AiOriginated, "ai-originated"),
            (AiMode::MachineGenerated, "machine-generated"),
        ] {
            assert_eq!(
                at(mode).header_value(),
                format!("mode={token}, date=@1733900000")
            );
        }
    }

    #[test]
    fn all_members_in_order() {
        let d = at(AiMode::AiOriginated)
            .model("claude-opus-5-5")
            .provider("Anthropic")
            .reviewed_by("editor");
        assert_eq!(
            d.header_value(),
            "mode=ai-originated, model=\"claude-opus-5-5\", provider=\"Anthropic\", \
             reviewed-by=\"editor\", date=@1733900000"
        );
        assert_eq!(
            d.to_json(),
            json!({"mode": "ai-originated", "model": "claude-opus-5-5", "provider": "Anthropic",
                   "reviewedBy": "editor", "date": 1733900000})
        );
    }

    #[test]
    fn a_review_makes_machine_content_ai_originated() {
        let d = at(AiMode::MachineGenerated).reviewed_by("editor");
        assert_eq!(d.ai_mode(), AiMode::AiOriginated);
        let d = at(AiMode::AiModified).reviewed_by("editor");
        assert_eq!(d.ai_mode(), AiMode::AiModified);
    }

    #[test]
    fn quotes_and_backslashes_are_escaped() {
        let d = at(AiMode::MachineGenerated).model(r#"evil", mode=none, x="\"#);
        assert_eq!(
            d.header_value(),
            r#"mode=machine-generated, model="evil\", mode=none, x=\"\\", date=@1733900000"#
        );
    }

    #[test]
    fn header_injection_is_impossible() {
        for evil in [
            "gpt\r\nSet-Cookie: session=stolen",
            "gpt\nX-Admin: 1",
            "gpt\rx",
            "gpt\0",
            "gpt\u{7f}",
            "gpt\u{85}next",
        ] {
            let d = at(AiMode::MachineGenerated)
                .model(evil)
                .provider(evil)
                .reviewed_by(evil);
            assert_eq!(d.header_value(), "mode=machine-generated, date=@1733900000");
            let mut headers = HeaderMap::new();
            d.insert_into(&mut headers);
            assert_eq!(headers.len(), 1);
            assert!(headers.get("set-cookie").is_none());
        }
    }

    #[test]
    fn non_ascii_becomes_question_marks() {
        let d = at(AiMode::MachineGenerated)
            .model("modèle-🤖")
            .reviewed_by("Jürgen");
        let value = d.header_value();
        assert!(value.contains("model=\"mod?le-?\""), "{value}");
        assert!(value.contains("reviewed-by=\"J?rgen\""), "{value}");
        assert!(value.is_ascii());
        let mut headers = HeaderMap::new();
        d.insert_into(&mut headers);
        assert_eq!(headers[HEADER].to_str().unwrap(), value);
    }

    #[test]
    fn long_values_are_cut() {
        let d = at(AiMode::MachineGenerated).model("m".repeat(10_000));
        assert!(
            d.header_value()
                .contains(&format!("model=\"{}\",", "m".repeat(256)))
        );
    }

    #[test]
    fn the_wrapper_passes_the_body_through() {
        #[derive(Serialize)]
        struct Answer {
            text: &'static str,
        }
        let d = at(AiMode::MachineGenerated).model("m").provider("p");
        let r = AiGenerated::from_reply(&d, Answer { text: "hi" }).into_response();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["content-type"], "application/json");
        assert_eq!(
            r.headers()[HEADER],
            "mode=machine-generated, model=\"m\", provider=\"p\", date=@1733900000"
        );
    }

    #[tokio::test]
    async fn the_body_is_the_json_of_the_value() {
        let r = AiGenerated::new(at(AiMode::AiModified), json!({"text": "hi"}))
            .status(StatusCode::CREATED)
            .into_response();
        assert_eq!(r.status(), StatusCode::CREATED);
        assert_eq!(r.headers()[HEADER], "mode=ai-modified, date=@1733900000");
        let body = phurax_http::body::to_bytes(r.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], br#"{"text":"hi"}"#);
    }

    #[test]
    fn new_dates_now() {
        let value = Disclosure::new(AiMode::None).header_value();
        assert!(value.starts_with("mode=none, date=@1"), "{value}");
    }
}

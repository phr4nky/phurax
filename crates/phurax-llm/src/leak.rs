//! Guards on answers: secrets and personal data the model wrote are
//! withheld before the answer leaves (`[llm] answer_guard`).
//!
//! Personal data counts only where requests are redacted: the model got
//! placeholders, so a real e-mail address or IBAN in its answer did not come
//! from the caller (the values put back into placeholders are not checked).
//! Secrets are private keys, tokens of well-known services, JSON web tokens
//! and the API keys of `[llm.models]`.
//!
//! The same guard checks the arguments of agent tool calls that leave the
//! application (remote MCP tools, remote A2A agents) before they are sent:
//! `redact` withholds the leak in the argument, `block` refuses the call.

use std::ops::Range;

use phurax_core::{Error, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use crate::pii::Redactor;

/// What happens to an answer with a leak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnswerGuard {
    /// Leaks are replaced by `[WITHHELD_<KIND>]` (default).
    #[default]
    Redact,
    /// The answer is refused with an error.
    Block,
    /// Answers are not checked.
    Off,
}

/// Finds leaks in answers.
pub(crate) struct Leaks {
    pub(crate) mode: AnswerGuard,
    secrets: Vec<(&'static str, Regex)>,
    /// Values of the application's own keys.
    own: Vec<String>,
}

/// A secret is at most this long, except private keys (kept whole from
/// `-----BEGIN`): text this close to the end of a stream waits.
pub(crate) const MAX_LEAK: usize = 48;

const SECRETS: [(&str, &str); 10] = [
    (
        "PRIVATE_KEY",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
    ),
    ("AWS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "GITHUB_TOKEN",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
    ),
    ("ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("OPENAI_KEY", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"),
    ("SLACK_TOKEN", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("GOOGLE_KEY", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("STRIPE_KEY", r"\b[rs]k_live_[0-9A-Za-z]{20,}"),
    (
        "JWT",
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    ),
    (
        "CONNECTION_STRING",
        r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s/@]+@[^\s/]+",
    ),
];

impl Leaks {
    pub(crate) fn new(mode: AnswerGuard, own: Vec<String>) -> Self {
        Self {
            mode,
            secrets: SECRETS
                .iter()
                .map(|(label, p)| (*label, Regex::new(p).expect("built-in pattern")))
                .collect(),
            // Short values would match ordinary words.
            own: own.into_iter().filter(|k| k.len() >= 12).collect(),
        }
    }

    pub(crate) fn on(&self) -> bool {
        self.mode != AnswerGuard::Off
    }

    /// Leaks in a text, by position, with their kind.
    pub(crate) fn find(
        &self,
        text: &str,
        personal: Option<&Redactor>,
    ) -> Vec<(Range<usize>, String)> {
        let mut found: Vec<(Range<usize>, String)> = Vec::new();
        let mut add = |r: Range<usize>, label: &str| {
            if found
                .iter()
                .all(|(o, _)| r.end <= o.start || r.start >= o.end)
            {
                found.push((r, label.to_string()));
            }
        };
        for key in &self.own {
            for (i, _) in text.match_indices(key.as_str()) {
                add(i..i + key.len(), "SECRET");
            }
        }
        for (label, pattern) in &self.secrets {
            for m in pattern.find_iter(text) {
                add(m.range(), label);
            }
        }
        if let Some(personal) = personal {
            for (r, label) in personal.find(text) {
                add(r, &label);
            }
        }
        found.sort_by_key(|(r, _)| r.start);
        found
    }

    /// The text with leaks replaced, and their kinds.
    pub(crate) fn redact(&self, text: &str, personal: Option<&Redactor>) -> (String, Vec<String>) {
        let found = self.find(text, personal);
        if found.is_empty() {
            return (text.to_string(), Vec::new());
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        let mut kinds = Vec::new();
        for (r, label) in found {
            out.push_str(&text[last..r.start]);
            out.push_str(&format!("[WITHHELD_{label}]"));
            last = r.end;
            kinds.push(label);
        }
        out.push_str(&text[last..]);
        (out, kinds)
    }

    /// Checks a whole answer: the text to send, or the error that refuses
    /// it. Logs and counts what was found, never the values.
    pub(crate) fn check(
        &self,
        text: &str,
        personal: Option<&Redactor>,
        model: &str,
    ) -> (Result<String>, usize) {
        if !self.on() {
            return (Ok(text.to_string()), 0);
        }
        let (clean, kinds) = self.redact(text, personal);
        if kinds.is_empty() {
            return (Ok(clean), 0);
        }
        for kind in &kinds {
            metrics::counter!("llm_answer_leaks_total", "kind" => kind.clone(), "model" => model.to_string())
                .increment(1);
        }
        tracing::warn!(model, ?kinds, mode = ?self.mode, "a model answer contained secrets or personal data");
        let n = kinds.len();
        match self.mode {
            AnswerGuard::Block => (
                Err(Error::internal(anyhow::anyhow!(
                    "the answer of LLM model `{model}` was withheld: it contained {} \
                     ([llm] answer_guard = \"block\")",
                    kinds.join(", ")
                ))),
                n,
            ),
            _ => (Ok(clean), n),
        }
    }

    /// Checks the arguments of a tool call that leaves the application
    /// (`tool`: its model-facing name). Leaks in string values and keys are
    /// replaced in place; with `block` the call is refused: `Err` with the
    /// kinds found. Logs and counts the kinds, never the values.
    pub(crate) fn check_args(
        &self,
        args: &mut Value,
        personal: Option<&Redactor>,
        tool: &str,
    ) -> std::result::Result<(), Vec<String>> {
        if !self.on() {
            return Ok(());
        }
        let mut kinds = Vec::new();
        self.redact_json(args, personal, &mut kinds);
        if kinds.is_empty() {
            return Ok(());
        }
        for kind in &kinds {
            metrics::counter!("llm_tool_argument_leaks_total", "kind" => kind.clone(), "tool" => tool.to_string())
                .increment(1);
        }
        tracing::warn!(tool, ?kinds, mode = ?self.mode,
            "the arguments of a call to a remote tool contained secrets or personal data");
        match self.mode {
            AnswerGuard::Block => Err(kinds),
            _ => Ok(()),
        }
    }

    fn redact_json(&self, value: &mut Value, personal: Option<&Redactor>, kinds: &mut Vec<String>) {
        match value {
            Value::String(s) => {
                let (clean, found) = self.redact(s, personal);
                if !found.is_empty() {
                    *s = clean;
                    kinds.extend(found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json(item, personal, kinds);
                }
            }
            Value::Object(map) => {
                for (key, mut item) in std::mem::take(map) {
                    self.redact_json(&mut item, personal, kinds);
                    let (key, found) = self.redact(&key, personal);
                    kinds.extend(found);
                    map.insert(key, item);
                }
            }
            _ => {}
        }
    }

    /// Where text of a stream can go out: before anything that may still
    /// become a leak (the last `MAX_LEAK` bytes, a word still being
    /// written, a private key not yet ended).
    pub(crate) fn safe_cut(&self, held: &str) -> usize {
        let mut cut = held.len().saturating_sub(MAX_LEAK);
        if let Some(word) = held.rfind(char::is_whitespace) {
            // A word of up to 8 KiB waits whole (tokens have no spaces).
            if held.len() - word < 8192 {
                cut = cut.min(word);
            }
        } else if held.len() < 8192 {
            cut = 0;
        }
        if let Some(begin) = held.rfind("-----BEGIN")
            && !held[begin..].contains("-----END")
        {
            cut = cut.min(begin);
        }
        while !held.is_char_boundary(cut) {
            cut -= 1;
        }
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaks() -> Leaks {
        Leaks::new(AnswerGuard::Redact, vec!["k-own-0123456789".into()])
    }

    #[test]
    fn secrets_are_withheld() {
        let l = leaks();
        let text = "Use AKIAIOSFODNN7EXAMPLE and sk-ant-api03-abcdefghijklmnopqrstuv, \
                    token ghp_0123456789abcdefghijklmnopqrstuvwxyz, \
                    jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl, \
                    db postgres://app:hunter2@db.internal/shop, own k-own-0123456789, \
                    -----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY----- done";
        let (out, kinds) = l.redact(text, None);
        assert_eq!(
            kinds,
            [
                "AWS_KEY",
                "ANTHROPIC_KEY",
                "GITHUB_TOKEN",
                "JWT",
                "CONNECTION_STRING",
                "SECRET",
                "PRIVATE_KEY"
            ]
        );
        for secret in [
            "AKIA", "sk-ant", "ghp_", "eyJ", "hunter2", "k-own", "MIIEow",
        ] {
            assert!(!out.contains(secret), "{secret}: {out}");
        }
        assert!(out.ends_with("[WITHHELD_PRIVATE_KEY] done"), "{out}");
        // Ordinary text is left alone.
        let plain = "The order ships on 2026-12-09; see https://example.com/help.";
        assert_eq!(l.redact(plain, None).0, plain);
    }

    #[test]
    fn personal_data_only_where_requests_are_redacted() {
        let l = leaks();
        let text = "Write to [EMAIL_1] or bo@example.org.";
        let (out, kinds) = l.redact(text, Some(&Redactor::standard()));
        assert_eq!(out, "Write to [EMAIL_1] or [WITHHELD_EMAIL].");
        assert_eq!(kinds, ["EMAIL"]);
        assert_eq!(l.redact(text, None).0, text);
    }

    #[test]
    fn block_refuses_and_off_lets_through() {
        let block = Leaks::new(AnswerGuard::Block, vec![]);
        let (result, n) = block.check("key AKIAIOSFODNN7EXAMPLE", None, "claude");
        assert_eq!(n, 1);
        let err = result.unwrap_err();
        assert_eq!(err.status(), 500);
        assert!(format!("{err:#}").contains("AWS_KEY"));
        assert!(!format!("{err:#}").contains("AKIAIOSFODNN7EXAMPLE"));
        let off = Leaks::new(AnswerGuard::Off, vec![]);
        assert_eq!(
            off.check("AKIAIOSFODNN7EXAMPLE", None, "c").0.unwrap(),
            "AKIAIOSFODNN7EXAMPLE"
        );
    }

    /// F-026: arguments that leave the application are checked like
    /// answers, deep inside the JSON and in keys.
    #[test]
    fn arguments_of_remote_calls_are_checked() {
        let l = leaks();
        let mut args = serde_json::json!({
            "note": "key AKIAIOSFODNN7EXAMPLE",
            "to": ["[EMAIL_1]", {"cc": "bo@example.org"}],
            "k-own-0123456789": 1,
            "n": 3,
        });
        assert!(
            l.check_args(&mut args, Some(&Redactor::standard()), "t__x")
                .is_ok()
        );
        let text = args.to_string();
        for leak in ["AKIA", "bo@example.org", "k-own"] {
            assert!(!text.contains(leak), "{leak}: {text}");
        }
        assert_eq!(args["to"][0], "[EMAIL_1]");
        assert_eq!(args["to"][1]["cc"], "[WITHHELD_EMAIL]");
        assert_eq!(args["n"], 3);

        let block = Leaks::new(AnswerGuard::Block, vec![]);
        let mut args = serde_json::json!({"q": "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"});
        assert_eq!(
            block.check_args(&mut args, None, "t__x"),
            Err(vec!["JWT".to_string()])
        );
        let mut clean = serde_json::json!({"q": "printer"});
        assert!(block.check_args(&mut clean, None, "t__x").is_ok());

        let off = Leaks::new(AnswerGuard::Off, vec![]);
        let mut args = serde_json::json!({"q": "AKIAIOSFODNN7EXAMPLE"});
        assert!(off.check_args(&mut args, None, "t__x").is_ok());
        assert_eq!(args["q"], "AKIAIOSFODNN7EXAMPLE");
    }

    #[test]
    fn streams_wait_for_what_may_become_a_leak() {
        let l = leaks();
        assert_eq!(l.safe_cut("short"), 0);
        let text = format!("{} then sk-ant-api0", "word ".repeat(40));
        let cut = l.safe_cut(&text);
        assert!(text[cut..].starts_with(" sk-ant") || text[cut..].len() >= MAX_LEAK);
        assert!(!text[..cut].contains("sk-"));
        let key = format!(
            "{}-----BEGIN PRIVATE KEY-----\nMII {}",
            "x ".repeat(100),
            "y ".repeat(100)
        );
        assert!(l.safe_cut(&key) <= key.find("-----BEGIN").unwrap());
    }
}

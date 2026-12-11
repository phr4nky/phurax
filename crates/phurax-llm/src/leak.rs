//! Guards on answers: secrets and personal data the model wrote are
//! withheld before the answer leaves (`[llm] answer_guard`).
//!
//! Personal data counts only where requests are redacted: the model got
//! placeholders, so a real e-mail address or IBAN in its answer did not come
//! from the caller (the values put back into placeholders are not checked).
//! Secrets are private keys, tokens of well-known services, JSON web tokens
//! and the API keys of `[llm.models]` (also those kept in the secret store
//! under `llm.models.<name>.api_key`, at their current value).
//!
//! Images the answer would make a frontend load are withheld too
//! (`[WITHHELD_IMAGE]`): a Markdown image (`![…](…)`, also by reference) or
//! an HTML `<img>` whose source is on another host. Text that steers the
//! model (a document, a tool result) could otherwise have it put
//! conversation data into an image URL, which leaves as soon as the answer
//! is rendered. Relative sources and hosts of `[llm] image_hosts` stay.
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
    /// The secret store and the names of keys in it (read when a text is
    /// checked, so rotated keys count).
    stored: Option<(phurax_core::Secrets, Vec<String>)>,
    /// Hosts images may load from (`*`: any).
    image_hosts: Vec<String>,
    img_tag: Regex,
}

/// Shorter key values would match ordinary words.
const MIN_KEY: usize = 12;
/// The most bytes of an image's text and of its target.
const MAX_IMAGE_TEXT: usize = 1000;
const MAX_IMAGE_TARGET: usize = 2000;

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
            own: own.into_iter().filter(|k| k.len() >= MIN_KEY).collect(),
            stored: None,
            image_hosts: Vec::new(),
            img_tag: Regex::new(r"(?i)<img\b[^>]*>").expect("built-in pattern"),
        }
    }

    /// Also withholds the current values of these keys of the secret store.
    pub(crate) fn with_stored(mut self, secrets: phurax_core::Secrets, keys: Vec<String>) -> Self {
        self.stored = Some((secrets, keys));
        self
    }

    /// Hosts images in answers may load from (`*`: any).
    pub(crate) fn with_image_hosts(mut self, hosts: Vec<String>) -> Self {
        self.image_hosts = hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        self
    }

    /// The application's keys: configured, and their current values in the
    /// secret store.
    fn own_keys(&self) -> Vec<String> {
        let mut keys = self.own.clone();
        if let Some((secrets, names)) = &self.stored {
            for name in names {
                if let Some(v) = secrets.get(name) {
                    let v = v.expose();
                    if v.len() >= MIN_KEY && !keys.iter().any(|k| k == v) {
                        keys.push(v.to_string());
                    }
                }
            }
        }
        keys
    }

    /// Whether an image may load from `target` (as written in the answer).
    fn image_allowed(&self, target: &str) -> bool {
        if self.image_hosts.iter().any(|h| h == "*") {
            return true;
        }
        let target = target.trim();
        let lower = target.to_ascii_lowercase();
        if lower.starts_with("data:image/") && !lower.starts_with("data:image/svg") {
            return true;
        }
        let Ok(base) = phurax_client::reqwest::Url::parse("https://relative.invalid/") else {
            return false;
        };
        let Ok(url) = base.join(target) else {
            return false;
        };
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        match url.host_str() {
            Some("relative.invalid") => !lower.contains("relative.invalid"),
            Some(host) => self.image_hosts.iter().any(|h| h == host),
            None => false,
        }
    }

    /// Images in a text whose source is not allowed.
    fn images(&self, text: &str) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        for (r, target) in markdown_images(text) {
            if !target.is_some_and(|t| self.image_allowed(&t)) {
                found.push(r);
            }
        }
        for m in self.img_tag.find_iter(text) {
            let tag = m.as_str();
            let lower = tag.to_ascii_lowercase();
            let src = img_src(tag);
            if lower.contains("srcset") || !src.is_some_and(|s| self.image_allowed(&s)) {
                found.push(m.range());
            }
        }
        found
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
        // Images first: a whole image goes, whatever it carries.
        for r in self.images(text) {
            add(r, "IMAGE");
        }
        for key in self.own_keys() {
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

    /// Withholds leaks in every string and key of a JSON value, without
    /// logging (for what a frontend is shown of an agent's steps).
    pub(crate) fn redact_value(&self, value: &mut Value, personal: Option<&Redactor>) {
        if self.on() {
            self.redact_json(value, personal, &mut Vec::new());
        }
    }

    /// Withholds leaks in a text, without logging (see
    /// [`redact_value`](Self::redact_value)).
    pub(crate) fn redact_text(&self, text: String, personal: Option<&Redactor>) -> String {
        if self.on() {
            self.redact(&text, personal).0
        } else {
            text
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
        // An image not yet complete waits, so it is judged whole.
        if let Some(begin) = open_image(held) {
            cut = cut.min(begin);
        }
        while !held.is_char_boundary(cut) {
            cut -= 1;
        }
        cut
    }
}

/// Markdown images (`![text](target)`, `![text][ref]`, `![ref]`) with their
/// range and, for inline ones, the target. References are not resolved:
/// they have no target here.
fn markdown_images(text: &str) -> Vec<(Range<usize>, Option<String>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find("![") {
        let start = i + off;
        if escaped(text, start) {
            i = start + 2;
            continue;
        }
        match image_end(text, start) {
            Some(Ok((end, target))) => {
                out.push((start..end, target));
                i = end;
            }
            _ => i = start + 2,
        }
    }
    out
}

/// Whether the byte at `at` follows an odd number of backslashes.
fn escaped(text: &str, at: usize) -> bool {
    text.as_bytes()[..at]
        .iter()
        .rev()
        .take_while(|b| **b == b'\\')
        .count()
        % 2
        == 1
}

/// The end of the image starting at `start` (at `![`) and its inline
/// target: `Ok` for a whole image, `Err(())` when the text ends before the
/// image does, `None` when it is no image.
#[allow(clippy::type_complexity)]
fn image_end(text: &str, start: usize) -> Option<std::result::Result<(usize, Option<String>), ()>> {
    let b = text.as_bytes();
    let mut j = start + 2;
    let mut depth = 0usize;
    loop {
        if j >= b.len() {
            return Some(Err(()));
        }
        if j - start > MAX_IMAGE_TEXT {
            return None;
        }
        match b[j] {
            b'\\' => {
                j += 2;
                continue;
            }
            b'[' => depth += 1,
            b']' if depth == 0 => break,
            b']' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    let close = j;
    match b.get(close + 1) {
        None => Some(Err(())),
        Some(b'(') => {
            let mut k = close + 2;
            let mut depth = 0usize;
            loop {
                if k >= b.len() {
                    return Some(Err(()));
                }
                if k - close > MAX_IMAGE_TARGET {
                    return None;
                }
                match b[k] {
                    b'\\' => {
                        k += 2;
                        continue;
                    }
                    b'(' => depth += 1,
                    b')' if depth == 0 => break,
                    b')' => depth -= 1,
                    _ => {}
                }
                k += 1;
            }
            let inner = text[close + 2..k].trim();
            let target = match inner.strip_prefix('<') {
                Some(rest) => rest.split('>').next().unwrap_or(""),
                None => inner.split_whitespace().next().unwrap_or(""),
            };
            Some(Ok((k + 1, Some(target.to_string()))))
        }
        Some(b'[') => match text[close + 2..].find(']') {
            Some(k) if k <= MAX_IMAGE_TEXT => Some(Ok((close + 2 + k + 1, None))),
            Some(_) => Some(Ok((close + 1, None))),
            None => Some(Err(())),
        },
        Some(_) => Some(Ok((close + 1, None))),
    }
}

/// The `src` of an `<img>` tag.
fn img_src(tag: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(off) = lower[from..].find("src") {
        let at = from + off;
        from = at + 3;
        let before = lower[..at].chars().last().unwrap_or(' ');
        if !before.is_whitespace() && before != '/' {
            continue;
        }
        let rest = tag[at + 3..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or(""),
            _ => rest
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or(""),
        };
        return Some(value.to_string());
    }
    None
}

/// Where an image that is not complete yet starts (at the end of a
/// stream's text): Markdown `![` or HTML `<img`.
fn open_image(held: &str) -> Option<usize> {
    let mut open = None;
    let mut i = 0;
    while let Some(off) = held[i..].find("![") {
        let start = i + off;
        if !escaped(held, start)
            && let Some(Err(())) = image_end(held, start)
        {
            open = Some(start);
            break;
        }
        i = start + 2;
    }
    let lower = held.to_ascii_lowercase();
    if let Some(begin) = lower.rfind("<img")
        && !held[begin..].contains('>')
        && held.len() - begin <= MAX_IMAGE_TARGET
    {
        open = Some(open.map_or(begin, |o: usize| o.min(begin)));
    }
    open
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

    /// K71: images that would load from another host are withheld;
    /// relative ones and allowed hosts stay, links are left alone.
    #[test]
    fn images_from_other_hosts_are_withheld() {
        let l = leaks();
        for text in [
            "![x](https://evil.example/p.png?d=data)",
            "![x](<https://evil.example/a b.png>)",
            "![x](//evil.example/p.png)",
            "![x](/\\evil.example/p.png)",
            "![a [b] c](http://evil.example/p.png \"title\")",
            "![x](javascript:alert(1))",
            "![x](data:image/svg+xml;base64,AAAA)",
            "![x][ref]",
            "![ref]",
            "<img src=\"https://evil.example/p.png\">",
            "<IMG alt='a' SRC=//evil.example/p>",
            "<img srcset=\"https://evil.example/p.png 1x\" src=\"/ok.png\">",
            "<img>",
        ] {
            let (out, kinds) = l.redact(&format!("Look: {text} done"), None);
            assert_eq!(out, "Look: [WITHHELD_IMAGE] done", "{text}");
            assert_eq!(kinds, ["IMAGE"]);
        }
        for text in [
            "![logo](/static/logo.png)",
            "![logo](logo.png)",
            "![dot](data:image/png;base64,iVBORw0KGgo=)",
            "<img src=\"/static/a.png\">",
            "[a link](https://example.com/x)",
            "\\![not an image](https://evil.example/p.png)",
            "Hello! [EMAIL_1] wrote.",
        ] {
            assert_eq!(l.redact(text, None).0, text, "{text}");
        }
        let allowed = Leaks::new(AnswerGuard::Redact, vec![])
            .with_image_hosts(vec!["CDN.example.com".into()]);
        let ok = "![c](https://cdn.example.com/c.png)";
        assert_eq!(allowed.redact(ok, None).0, ok);
        let (out, _) = allowed.redact("![c](https://cdn.example.com@evil.example/c.png)", None);
        assert_eq!(out, "[WITHHELD_IMAGE]");
        let any = Leaks::new(AnswerGuard::Redact, vec![]).with_image_hosts(vec!["*".into()]);
        let text = "![x](https://evil.example/p.png)";
        assert_eq!(any.redact(text, None).0, text);
        let off = Leaks::new(AnswerGuard::Off, vec![]);
        assert_eq!(off.check(text, None, "m").0.unwrap(), text);
    }

    #[test]
    fn streams_wait_for_an_image_to_end() {
        let l = leaks();
        let words = "word ".repeat(40);
        for open in [
            "![chart",
            "![chart](https://evil.exa",
            "![a]",
            "<img src=\"https://e",
        ] {
            let text = format!("{words}{open}");
            let cut = l.safe_cut(&text);
            assert!(cut <= words.len(), "{open}: {cut}");
        }
        // A `![` that never becomes an image is not held forever.
        let text = format!("{words}![{}", "x ".repeat(1000));
        assert!(l.safe_cut(&text) > words.len());
    }

    /// R2-K15: keys kept in the secret store, also rotated ones, are
    /// withheld like configured keys.
    #[test]
    fn keys_of_the_secret_store_are_withheld() {
        let secrets = phurax_core::Secrets::fixed([(
            "llm.models.mistral.api_key".to_string(),
            "mistral-key-0123456789abcdef".to_string(),
        )]);
        let l = Leaks::new(AnswerGuard::Redact, vec![]).with_stored(
            secrets,
            vec![
                "llm.models.mistral.api_key".into(),
                "llm.models.none.api_key".into(),
            ],
        );
        let (out, kinds) = l.redact("the key is mistral-key-0123456789abcdef.", None);
        assert_eq!(out, "the key is [WITHHELD_SECRET].");
        assert_eq!(kinds, ["SECRET"]);
    }
}

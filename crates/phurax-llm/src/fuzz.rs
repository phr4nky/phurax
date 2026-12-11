//! Generated answers checked against a reference CommonMark renderer
//! (pulldown-cmark): every image it would load must be allowed by the
//! answer guard or withheld, and no personal data put back by the restore
//! may end up in a link or image target or an HTML attribute.

use pulldown_cmark::{Event, Options, Parser, Tag};

use crate::leak::{AnswerGuard, Leaks};
use crate::markup;
use crate::pii::{Redaction, Redactor};

/// A small deterministic generator (xorshift), so failures reproduce.
pub(crate) struct Gen(u64);

impl Gen {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Pieces answers are made of: the syntax of images, links, definitions,
/// code spans, comments and tags, with targets on another host.
const PIECES: [&str; 63] = [
    "![",
    "!",
    "[",
    "]",
    "(",
    ")",
    "<",
    ">",
    "r",
    "x",
    " ",
    "\n",
    "\n\n",
    "\"",
    "'",
    "`",
    "``",
    "\\",
    ":",
    "]:",
    "](",
    "[]",
    "[r]",
    "![r]",
    "![r][r]",
    "![x][r]",
    "![r][]",
    "[r]: https://evil.example/d.png\n",
    "\n[R]:\n  <https://evil.example/e.png>\n",
    "[r]: /ok.png\n",
    "https://evil.example/p.png",
    "//evil.example/q",
    "/ok.png",
    "https://cdn.example/ok.png",
    "https&#58;//evil.example/c",
    "https&#x0000000003a;//evil.example/n",
    "&#00000000058;",
    "<img src=",
    "<img src=\"/ok.png\" ",
    "<a href=\"https://evil.example/?d=",
    "<a title='",
    "<b title=\"",
    "<svg><rect filter=\"url(",
    "fill=",
    "<!--",
    "-->",
    "<![CDATA[",
    "]]>",
    "<div>\n",
    " \"t\"",
    "|",
    "\n|-|\n|",
    "[^r]",
    "\n> ",
    "> ",
    "\n- ",
    "\n  ",
    "\t",
    "&",
    "#",
    "[EMAIL_1]",
    " [EMAIL_1]",
    "    ",
];

/// Rounds per test: `PHURAX_FUZZ_ROUNDS` times the default (for a longer
/// run by hand).
fn rounds(default: usize) -> usize {
    default
        * std::env::var("PHURAX_FUZZ_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1)
}

fn seed(default: u64) -> u64 {
    std::env::var("PHURAX_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub(crate) fn answer(g: &mut Gen) -> String {
    let n = 1 + g.below(24);
    (0..n).map(|_| PIECES[g.below(PIECES.len())]).collect()
}

/// The image targets, the link targets and the raw HTML a CommonMark
/// renderer reads (with and without the GitHub extensions).
fn targets(text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut images = Vec::new();
    let mut links = Vec::new();
    let mut html = Vec::new();
    // CommonMark, and with the GitHub extensions (tables, footnotes...).
    let gfm = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_GFM;
    let events = Parser::new(text).chain(Parser::new_ext(text, gfm));
    for event in events {
        match event {
            Event::Start(Tag::Image { dest_url, .. }) => images.push(dest_url.to_string()),
            Event::Start(Tag::Link { dest_url, .. }) => links.push(dest_url.to_string()),
            Event::Html(h) | Event::InlineHtml(h) => html.push(h.to_string()),
            _ => {}
        }
    }
    (images, links, html)
}

/// The HTML tags in a piece of raw HTML: name and attributes.
fn tags(html: &str) -> Vec<markup::Tag> {
    let mut out = Vec::new();
    for (i, _) in html.match_indices('<') {
        if markup::tag_start(html, i)
            && let markup::Parse::Done(t) =
                markup::tag(html, i, &mut markup::Budget::for_text(html))
        {
            out.push(t);
        }
    }
    out
}

/// Whether a browser loads `target` from the page's own host or
/// `cdn.example` (`image_hosts = ["cdn.example"]`), on a page served over
/// https or http.
fn image_ok(target: &str) -> bool {
    ["https://app.invalid/", "http://app.invalid/"]
        .iter()
        .all(|base| {
            let base = phurax_client::reqwest::Url::parse(base).unwrap();
            match base.join(target.trim()) {
                Ok(url) => {
                    url.scheme() == "data"
                        || matches!(url.host_str(), Some("app.invalid" | "cdn.example"))
                            && matches!(url.scheme(), "http" | "https")
                }
                Err(_) => true,
            }
        })
}

/// Every reading of an HTML attribute value that loads something.
fn loaded(tag: &markup::Tag) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in &tag.attrs {
        let all = markup::readings(value, false).unwrap_or_else(|| vec![value.clone()]);
        for v in all {
            let link = name == "href" && matches!(tag.name.as_str(), "a" | "area");
            if !link
                && matches!(
                    name.as_str(),
                    "src" | "href" | "xlink:href" | "poster" | "background" | "data"
                )
            {
                out.push(v.clone());
            }
            if name == "srcset" {
                out.extend(
                    v.split(',')
                        .filter_map(|c| c.split_whitespace().next().map(str::to_string)),
                );
            }
            if matches!(
                name.as_str(),
                "src" | "href" | "xlink:href" | "poster" | "background" | "data" | "srcset"
            ) {
                continue;
            }
            let lower = v.to_ascii_lowercase();
            for (at, _) in lower.match_indices("url(") {
                let rest = v[at + 4..].trim_start();
                let t = match rest.chars().next() {
                    Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or(""),
                    _ => rest.split(')').next().unwrap_or(""),
                };
                out.push(t.to_string());
            }
        }
    }
    out
}

fn guard() -> Leaks {
    Leaks::new(AnswerGuard::Redact, vec![]).with_image_hosts(vec!["cdn.example".into()])
}

pub(crate) fn check_guard(input: &str, out: &str) {
    let (images, _, html) = targets(out);
    for img in &images {
        assert!(
            image_ok(img),
            "image {img:?} loads\n input: {input:?}\noutput: {out:?}"
        );
    }
    for h in &html {
        for t in tags(h) {
            for v in loaded(&t) {
                assert!(
                    image_ok(&v),
                    "<{}> loads {v:?}\n input: {input:?}\noutput: {out:?}",
                    t.name
                );
            }
        }
    }
}

#[test]
fn the_guard_withholds_every_image_a_renderer_loads() {
    let l = guard();
    let mut g = Gen::new(seed(1));
    for _ in 0..rounds(60_000) {
        let input = answer(&mut g);
        let (out, _) = l.redact(&input, None);
        check_guard(&input, &out);
    }
}

#[test]
fn the_stream_guard_withholds_every_image_a_renderer_loads() {
    let l = std::sync::Arc::new(guard());
    let mut found = Redaction::default();
    Redactor::standard().redact("ada@example.com", &mut found);
    let mut g = Gen::new(seed(2));
    for _ in 0..rounds(6_000) {
        let input = answer(&mut g);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        // As answers go out: withheld, then personal data put back.
        let deltas = crate::stream::Deltas::new(tx, Some(found.clone()), Some((l.clone(), None)));
        let mut rest = input.as_str();
        while !rest.is_empty() {
            let mut cut = (1 + g.below(6)).min(rest.len());
            while !rest.is_char_boundary(cut) {
                cut += 1;
            }
            deltas.push(&rest[..cut]);
            rest = &rest[cut..];
        }
        deltas.flush();
        let mut out = String::new();
        while let Ok(crate::stream::Item::Text(t)) = rx.try_recv() {
            out.push_str(&t);
        }
        check_guard(&input, &out);
        check_restore(&input, &out);
    }
}

pub(crate) fn check_restore(input: &str, out: &str) {
    let (images, links, html) = targets(out);
    // `<[EMAIL_1]>` is put back on purpose: a link to that address only.
    let own = |t: &str| t == "ada@example.com" || t == "mailto:ada@example.com";
    for t in images.iter().chain(&links) {
        assert!(
            !t.contains("ada@") || own(t),
            "restored into {t:?}\n input: {input:?}\noutput: {out:?}"
        );
    }
    for h in &html {
        for v in tags(h).into_iter().flat_map(|t| t.attrs).map(|(_, v)| v) {
            assert!(
                !v.contains("ada@"),
                "restored into attribute {v:?}\n input: {input:?}\noutput: {out:?}"
            );
        }
    }
}

#[test]
fn restored_personal_data_never_lands_in_a_target() {
    let mut found = Redaction::default();
    Redactor::standard().redact("ada@example.com", &mut found);
    let mut g = Gen::new(seed(3));
    for _ in 0..rounds(60_000) {
        let input = answer(&mut g);
        check_restore(&input, &found.restore(&input));
    }
}

#[test]
fn restored_personal_data_never_lands_in_a_target_in_streams() {
    let mut found = Redaction::default();
    Redactor::standard().redact("ada@example.com", &mut found);
    let mut g = Gen::new(seed(4));
    for _ in 0..rounds(6_000) {
        let input = answer(&mut g);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let deltas = crate::stream::Deltas::new(tx, Some(found.clone()), None);
        let mut rest = input.as_str();
        while !rest.is_empty() {
            let mut cut = (1 + g.below(6)).min(rest.len());
            while !rest.is_char_boundary(cut) {
                cut += 1;
            }
            deltas.push(&rest[..cut]);
            rest = &rest[cut..];
        }
        deltas.flush();
        let mut out = String::new();
        while let Ok(crate::stream::Item::Text(t)) = rx.try_recv() {
            out.push_str(&t);
        }
        check_restore(&input, &out);
    }
}

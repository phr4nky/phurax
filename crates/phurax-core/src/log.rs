//! Text from outside the process, made fit for a log line.
//!
//! The text log formats (`compact`, `pretty`) write a field recorded with
//! `%` (Display) as it is: tracing-subscriber escapes ESC, BEL and a few
//! other controls, but not `\n` or `\r`. A peer, an upstream or a model
//! that chooses the text could therefore end the line and write one that
//! looks real. The `json` format escapes everything, the text formats do
//! not.
//!
//! Anything a peer, an upstream response, a remote server, a model or a
//! request chose goes through this module before it reaches a `%` field
//! or the message of a log event:
//!
//! ```
//! let body = "oops\n2026-01-01T00:00:00Z  INFO forged";
//! tracing::debug!(body = %phurax_core::log::text(body), "unexpected answer body");
//! let tool = phurax_core::log::untrusted("lookup\r\n"); // short names: also bounded
//! assert_eq!(tool, "lookup\\u{d}\\u{a}");
//! ```
//!
//! A field recorded without `%` (`field = value` for a `&str`) is written
//! with Debug, which quotes and escapes it already.

use std::fmt;

/// How many characters of a name [`untrusted`] keeps.
pub const NAME_CHARS: usize = 64;

/// Whether `c` is written as an escape: control characters (C0 including
/// line breaks and tab, DEL, C1), the Unicode line and paragraph
/// separators, the bidirectional marks, embeddings, overrides and isolates
/// that reorder what is shown, and the invisible zero-width and format
/// characters that hide text.
pub fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
}

/// `value`, written so that it stays on one line and shows what it holds:
/// every character of [`is_unsafe`] becomes `\u{..}` (a newline is
/// `\u{a}`). Wraps anything with Display, an error as well as a string;
/// nothing is cut, so bound long input before (an upstream body, say).
pub fn text<T: fmt::Display>(value: T) -> Text<T> {
    Text(value)
}

/// A name from outside (a tool name, an error type, a call id): at most
/// [`NAME_CHARS`] characters, escaped as [`text`] does.
pub fn untrusted(value: &str) -> String {
    let short: String = value.chars().take(NAME_CHARS).collect();
    text(short).to_string()
}

/// See [`text`].
#[derive(Clone, Copy, Debug)]
pub struct Text<T>(pub T);

impl<T: fmt::Display> fmt::Display for Text<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write as _;
        write!(Escape(f), "{}", self.0)
    }
}

/// Writes through to a formatter, escaping as it goes.
struct Escape<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl fmt::Write for Escape<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut rest = s;
        while let Some((i, c)) = rest.char_indices().find(|&(_, c)| is_unsafe(c)) {
            self.0.write_str(&rest[..i])?;
            write!(self.0, "\\u{{{:x}}}", c as u32)?;
            rest = &rest[i + c.len_utf8()..];
        }
        self.0.write_str(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_breaks_and_controls_are_escaped() {
        let forged =
            "x\n2026-12-21T00:00:00Z  INFO phurax::audit: MARKER\r\t\u{1b}[31m\u{7f}\u{9b}";
        assert_eq!(
            text(forged).to_string(),
            "x\\u{a}2026-12-21T00:00:00Z  INFO phurax::audit: MARKER\\u{d}\\u{9}\\u{1b}[31m\\u{7f}\\u{9b}"
        );
    }

    #[test]
    fn bidi_and_invisible_characters_are_escaped() {
        let s = text("a\u{202e}b\u{2066}c\u{200b}d\u{feff}e\u{2028}f\u{2029}").to_string();
        assert_eq!(
            s,
            "a\\u{202e}b\\u{2066}c\\u{200b}d\\u{feff}e\\u{2028}f\\u{2029}"
        );
    }

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(
            text("get_order: Grüße, 東京").to_string(),
            "get_order: Grüße, 東京"
        );
        assert_eq!(untrusted("get_order"), "get_order");
    }

    #[test]
    fn errors_are_escaped_through_display() {
        let e = std::io::Error::other("MCP server `x`: bad\nINFO forged MARKER");
        let s = text(&e).to_string();
        assert!(!s.contains('\n'), "{s}");
        assert!(s.ends_with("bad\\u{a}INFO forged MARKER"), "{s}");
    }

    #[test]
    fn names_are_bounded() {
        assert_eq!(untrusted(&"x".repeat(100)), "x".repeat(NAME_CHARS));
        assert_eq!(untrusted("a\nb"), "a\\u{a}b");
    }
}

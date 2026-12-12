//! Text for the terminal that came from somewhere else: a checkout someone
//! else wrote (key names in its deny.toml, file names, `package.name`), the
//! audit trail being checked. Written as is, an escape sequence in it would
//! reach the terminal, which acts on it: set the title, hide or forge lines,
//! open links, write the clipboard.

/// Whether `c` is written as an escape: control characters (C0 including
/// ESC and line breaks, DEL, C1), the Unicode line and paragraph
/// separators, and the bidirectional marks, embeddings, overrides and
/// isolates that reorder what is shown.
fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// `s` with every character of [`unsafe_char`] written as `\u{..}`: one
/// line of plain text whatever `s` holds.
pub fn safe(s: &str) -> String {
    escape(s, |_| false)
}

/// [`safe`] for text of several lines, such as an error that quotes a
/// tool's output: line breaks (`\n`) stay, everything else of
/// [`unsafe_char`] is escaped.
pub fn safe_lines(s: &str) -> String {
    escape(s, |c| c == '\n')
}

fn escape(s: &str, keep: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if unsafe_char(c) && !keep(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_and_bidi_characters_become_visible_escapes() {
        assert_eq!(safe("plain-name_1.2 ü"), "plain-name_1.2 ü");
        assert_eq!(safe("x\u{1b}]0;T\u{7}"), "x\\u{1b}]0;T\\u{7}");
        assert_eq!(safe("a\u{9b}31m"), "a\\u{9b}31m");
        assert_eq!(safe("a\u{7f}"), "a\\u{7f}");
        assert_eq!(safe("a\nb\r"), "a\\u{a}b\\u{d}");
        assert_eq!(safe("a\u{202e}b\u{2066}"), "a\\u{202e}b\\u{2066}");
        assert_eq!(safe("a\u{2028}b"), "a\\u{2028}b");
        // Several lines keep their breaks, nothing else.
        assert_eq!(safe_lines("a\nb\u{1b}[2J\r"), "a\nb\\u{1b}[2J\\u{d}");
    }
}

//! Glob segments as the tools the CLI checks for read them: `.dockerignore`
//! lines (Docker's moby/patternmatcher) and `[workspace] members` (cargo's
//! `glob` crate). One segment is the text between two `/`.

/// The dialect of a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// moby/patternmatcher: `\` escapes the next character, a class is
    /// passed to Go's regexp (`[^…]` negates, `!` is a plain character).
    Docker,
    /// The `glob` crate: no escapes, `[!…]` negates.
    #[allow(dead_code)]
    Cargo,
}

/// One item of a compiled segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// `*`: any run of characters.
    Star,
    /// `?`: one character.
    One,
    /// A character, as is.
    Char(char),
    /// `[…]`: one character in (or, negated, not in) the ranges.
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Whether `text` matches `pattern`, where `is_star(p)` is an item that
/// matches any run of items and `one(p, t)` decides a single item. Only the
/// last star is retried on a mismatch (a match for it is also one for every
/// earlier star), so the work is at most `pattern.len() * text.len()` steps
/// however many stars the pattern has: the checkout writes the patterns.
pub fn wildcard<P, T>(
    pattern: &[P],
    text: &[T],
    is_star: impl Fn(&P) -> bool,
    one: impl Fn(&P, &T) -> bool,
) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut retry: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && is_star(&pattern[p]) {
            retry = Some((p, t));
            p += 1;
        } else if p < pattern.len() && one(&pattern[p], &text[t]) {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = retry {
            retry = Some((sp, st + 1));
            p = sp + 1;
            t = st + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(is_star)
}

/// `segment` compiled, or `None` for syntax the CLI does not follow the tool
/// in (an unclosed class, a POSIX class such as `[[:alpha:]]`): the caller
/// then decides what is the safe reading.
pub fn compile(segment: &str, dialect: Dialect) -> Option<Vec<Item>> {
    let chars: Vec<char> = segment.chars().collect();
    let mut items = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '*' => {
                if items.last() != Some(&Item::Star) {
                    items.push(Item::Star);
                }
            }
            '?' => items.push(Item::One),
            '\\' if dialect == Dialect::Docker => match chars.get(i) {
                Some(&n) => {
                    items.push(Item::Char(n));
                    i += 1;
                }
                // A trailing backslash stays one.
                None => items.push(Item::Char('\\')),
            },
            '[' => {
                let (class, next) = class(&chars, i, dialect)?;
                items.push(class);
                i = next;
            }
            // A lone `]` is a plain character in both dialects.
            _ => items.push(Item::Char(c)),
        }
    }
    Some(items)
}

/// The class starting after the `[` at `start`, and the index after its `]`.
fn class(chars: &[char], start: usize, dialect: Dialect) -> Option<(Item, usize)> {
    let mut i = start;
    let negator = match dialect {
        Dialect::Docker => '^',
        Dialect::Cargo => '!',
    };
    let negated = chars.get(i) == Some(&negator);
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    loop {
        let mut c = *chars.get(i)?;
        if c == ']' && !first {
            return Some((Item::Class { negated, ranges }, i + 1));
        }
        if c == '[' && chars.get(i + 1) == Some(&':') {
            // POSIX classes: not followed.
            return None;
        }
        if c == '\\' && dialect == Dialect::Docker {
            i += 1;
            c = *chars.get(i)?;
        }
        first = false;
        i += 1;
        let mut end = c;
        if chars.get(i) == Some(&'-') && chars.get(i + 1).is_some_and(|n| *n != ']') {
            i += 1;
            end = chars[i];
            if end == '\\' && dialect == Dialect::Docker {
                i += 1;
                end = *chars.get(i)?;
            }
            i += 1;
            if end < c {
                return None;
            }
        }
        ranges.push((c, end));
    }
}

/// Whether `name` (one path segment) matches the compiled `items`.
pub fn matches(items: &[Item], name: &str) -> bool {
    let text: Vec<char> = name.chars().collect();
    wildcard(
        items,
        &text,
        |p| *p == Item::Star,
        |p, c| match p {
            Item::Star => false,
            Item::One => true,
            Item::Char(x) => x == c,
            Item::Class { negated, ranges } => {
                ranges.iter().any(|(a, b)| (a..=b).contains(&c)) != *negated
            }
        },
    )
}

/// Whether `segment` uses wildcard syntax (`*`, `?` or a class).
#[allow(dead_code)]
pub fn is_pattern(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, d: Dialect, name: &str) -> bool {
        matches(&compile(p, d).unwrap(), name)
    }

    #[test]
    fn segments_match_like_the_tools() {
        use Dialect::{Cargo, Docker};
        assert!(m("*.key", Docker, "ca.key"));
        assert!(!m("*.key", Docker, "ca.crt"));
        assert!(m("c?.key", Docker, "ca.key"));
        assert!(m("[a-c]a.key", Docker, "ca.key"));
        assert!(!m("[^c]a.key", Docker, "ca.key"));
        assert!(m("[^x]a.key", Docker, "ca.key"));
        // In Go's regexp `!` is no negation.
        assert!(m("[!c]a.key", Docker, "ca.key"));
        assert!(!m("[!c]a.key", Cargo, "ca.key"));
        assert!(m("[!x]a.key", Cargo, "ca.key"));
        // Docker escapes.
        assert!(m("\\*", Docker, "*"));
        assert!(!m("\\*", Docker, "a"));
        assert!(m("p\\ki", Docker, "pki"));
        assert!(m("[\\]]", Docker, "]"));
        assert!(m("[]a]", Docker, "]"));
        // Unsupported syntax is reported, not guessed.
        assert!(compile("[abc", Docker).is_none());
        assert!(compile("[[:alpha:]]", Docker).is_none());
        assert!(compile("[z-a]", Docker).is_none());
        // Many stars stay linear.
        let p = "*a".repeat(200);
        assert!(!m(&p, Docker, &"a".repeat(199)));
    }
}

//! A small, conservative reader of the Markdown and HTML an answer can use
//! to make a frontend load or link something: Markdown images and link
//! destinations, reference definitions and HTML tags with their
//! attributes. The answer guard ([`crate::leak`]) and the restore of
//! personal data ([`crate::pii`]) judge answers by what this reader finds.
//!
//! It reads the way a renderer would (HTML tag tokenizer, CommonMark
//! escapes and character references) and errs on the side of finding a
//! construct where a renderer might see one. Its work is bounded by
//! [`Budget`]: what it cannot read within the budget counts as unreadable,
//! and callers treat that construct as unsafe.

use std::ops::Range;

/// A construct still open at the end of a stream is held back up to this
/// many bytes; past that it is neutralised (see [`neutralise_long`]).
pub(crate) const MAX_OPEN: usize = 4096;

/// The steps a reader may take for one text: linear in its length.
pub(crate) struct Budget(usize);

impl Budget {
    pub(crate) fn for_text(text: &str) -> Self {
        Self(text.len().saturating_mul(16).saturating_add(1 << 16))
    }

    fn take(&mut self) -> bool {
        if self.0 == 0 {
            false
        } else {
            self.0 -= 1;
            true
        }
    }
}

/// What reading a construct gave.
pub(crate) enum Parse<T> {
    /// The construct, complete.
    Done(T),
    /// The text ends before the construct does.
    Open,
    /// The budget ran out.
    Unread,
}

/// Whether the byte at `at` follows an odd number of backslashes.
pub(crate) fn escaped(text: &str, at: usize) -> bool {
    text.as_bytes()[..at]
        .iter()
        .rev()
        .take_while(|b| **b == b'\\')
        .count()
        % 2
        == 1
}

/// A Markdown image (`![text](target)`, `![text][ref]`, `![ref]`).
pub(crate) struct MdImage {
    pub(crate) end: usize,
    /// The target as written (inline images only; references are not
    /// resolved).
    pub(crate) target: Option<String>,
    /// The image text holds a code span or raw HTML, which a renderer may
    /// read so that the image ends elsewhere.
    pub(crate) ambiguous: bool,
}

/// The Markdown image at `start` (where the text has `![`).
pub(crate) fn md_image(text: &str, start: usize, budget: &mut Budget) -> Parse<MdImage> {
    let b = text.as_bytes();
    let mut j = start + 2;
    let mut depth = 0usize;
    loop {
        if !budget.take() {
            return Parse::Unread;
        }
        let Some(&c) = b.get(j) else {
            return Parse::Open;
        };
        match c {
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
    let ambiguous = text[start + 2..close].contains(['`', '<']);
    let image = |end, target| {
        Parse::Done(MdImage {
            end,
            target,
            ambiguous,
        })
    };
    match b.get(close + 1) {
        None => Parse::Open,
        Some(b'(') => match destination(text, close + 1, budget) {
            Parse::Done((end, target)) => image(end, Some(target)),
            Parse::Open => Parse::Open,
            Parse::Unread => Parse::Unread,
        },
        Some(b'[') => {
            let mut k = close + 2;
            loop {
                if !budget.take() {
                    return Parse::Unread;
                }
                match b.get(k) {
                    None => return Parse::Open,
                    Some(b'\\') => {
                        k += 2;
                        continue;
                    }
                    Some(b']') => return image(k + 1, None),
                    // Not a reference label: a shortcut reference.
                    Some(b'[') => return image(close + 1, None),
                    _ => {}
                }
                k += 1;
            }
        }
        Some(_) => image(close + 1, None),
    }
}

/// The inline destination opened by the `(` at `open`: the end of the
/// whole `(…)` and the target as written (`<…>` without the brackets).
pub(crate) fn destination(text: &str, open: usize, budget: &mut Budget) -> Parse<(usize, String)> {
    let b = text.as_bytes();
    let mut k = open + 1;
    while b.get(k).is_some_and(u8::is_ascii_whitespace) {
        k += 1;
    }
    let target;
    if b.get(k) == Some(&b'<') {
        let s = k + 1;
        k = s;
        loop {
            if !budget.take() {
                return Parse::Unread;
            }
            match b.get(k) {
                None => return Parse::Open,
                Some(b'\\') => {
                    k += 2;
                    continue;
                }
                Some(b'>') => break,
                _ => {}
            }
            k += 1;
        }
        target = text[s..k].to_string();
        k += 1;
    } else {
        let s = k;
        let mut depth = 0usize;
        loop {
            if !budget.take() {
                return Parse::Unread;
            }
            match b.get(k) {
                None => return Parse::Open,
                Some(b'\\') => {
                    k += 2;
                    continue;
                }
                Some(b'(') => depth += 1,
                Some(b')') if depth == 0 => break,
                Some(b')') => depth -= 1,
                Some(c) if c.is_ascii_whitespace() || c.is_ascii_control() => break,
                _ => {}
            }
            k += 1;
        }
        target = text[s..k].to_string();
    }
    // The closing `)`, after a title if there is one.
    loop {
        if !budget.take() {
            return Parse::Unread;
        }
        match b.get(k) {
            None => return Parse::Open,
            Some(b'\\') => {
                k += 2;
                continue;
            }
            Some(b')') => return Parse::Done((k + 1, target)),
            _ => {}
        }
        k += 1;
    }
}

/// The end of the destination of a reference definition whose `:` is at
/// `colon` (`[ref]: target`, the target possibly on the next line).
fn definition(text: &str, colon: usize, budget: &mut Budget) -> Parse<usize> {
    let b = text.as_bytes();
    let mut k = colon + 1;
    while matches!(b.get(k), Some(b' ' | b'\t')) {
        k += 1;
    }
    if b.get(k) == Some(&b'\r') {
        k += 1;
    }
    if b.get(k) == Some(&b'\n') {
        k += 1;
    }
    while matches!(b.get(k), Some(b' ' | b'\t')) {
        k += 1;
    }
    let angle = b.get(k) == Some(&b'<');
    loop {
        if !budget.take() {
            return Parse::Unread;
        }
        match b.get(k) {
            None => return Parse::Open,
            Some(b'\\') => {
                k += 2;
                continue;
            }
            Some(b'>') if angle => return Parse::Done(k + 1),
            Some(c) if !angle && c.is_ascii_whitespace() => return Parse::Done(k),
            _ => {}
        }
        k += 1;
    }
}

/// An HTML start tag.
pub(crate) struct Tag {
    pub(crate) end: usize,
    /// Lower case.
    pub(crate) name: String,
    /// `(name in lower case, value as written)`, every one (also repeated
    /// names, which browsers drop but other readers may not).
    pub(crate) attrs: Vec<(String, String)>,
}

/// Whether an HTML start tag begins at `i`.
pub(crate) fn tag_start(text: &str, i: usize) -> bool {
    let b = text.as_bytes();
    b[i] == b'<' && b.get(i + 1).is_some_and(u8::is_ascii_alphabetic)
}

fn html_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

/// The HTML start tag at `start`, read like the HTML tokenizer does
/// (quoted values may hold `>`, a `src=` inside another value is part of
/// that value).
pub(crate) fn tag(text: &str, start: usize, budget: &mut Budget) -> Parse<Tag> {
    #[derive(Clone, Copy)]
    enum S {
        BeforeName,
        Name,
        AfterName,
        BeforeValue,
        Double,
        Single,
        Unquoted,
        AfterQuoted,
        SelfClosing,
    }
    let b = text.as_bytes();
    let mut i = start + 1;
    while let Some(&c) = b.get(i) {
        if !budget.take() {
            return Parse::Unread;
        }
        if html_space(c) || c == b'/' || c == b'>' {
            break;
        }
        i += 1;
    }
    if i >= b.len() {
        return Parse::Open;
    }
    let name = text[start + 1..i].to_ascii_lowercase();
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut state = S::BeforeName;
    let mut name_at = 0;
    let mut attr = String::new();
    let mut value_at = 0;
    loop {
        if !budget.take() {
            return Parse::Unread;
        }
        let Some(&c) = b.get(i) else {
            return Parse::Open;
        };
        let done = |attrs| {
            Parse::Done(Tag {
                end: i + 1,
                name: name.clone(),
                attrs,
            })
        };
        state = match state {
            S::BeforeName | S::SelfClosing | S::AfterQuoted if html_space(c) => S::BeforeName,
            S::BeforeName | S::SelfClosing | S::AfterQuoted if c == b'/' => S::SelfClosing,
            S::BeforeName | S::SelfClosing | S::AfterQuoted if c == b'>' => return done(attrs),
            S::BeforeName | S::SelfClosing | S::AfterQuoted => {
                name_at = i;
                S::Name
            }
            S::Name => {
                if html_space(c) || c == b'/' || c == b'>' || c == b'=' {
                    attr = text[name_at..i].to_ascii_lowercase();
                }
                match c {
                    _ if html_space(c) => S::AfterName,
                    b'/' => {
                        attrs.push((std::mem::take(&mut attr), String::new()));
                        S::SelfClosing
                    }
                    b'>' => {
                        attrs.push((std::mem::take(&mut attr), String::new()));
                        return done(attrs);
                    }
                    b'=' => S::BeforeValue,
                    _ => S::Name,
                }
            }
            S::AfterName => match c {
                _ if html_space(c) => S::AfterName,
                b'=' => S::BeforeValue,
                b'/' => {
                    attrs.push((std::mem::take(&mut attr), String::new()));
                    S::SelfClosing
                }
                b'>' => {
                    attrs.push((std::mem::take(&mut attr), String::new()));
                    return done(attrs);
                }
                _ => {
                    attrs.push((std::mem::take(&mut attr), String::new()));
                    name_at = i;
                    S::Name
                }
            },
            S::BeforeValue => match c {
                _ if html_space(c) => S::BeforeValue,
                b'"' => {
                    value_at = i + 1;
                    S::Double
                }
                b'\'' => {
                    value_at = i + 1;
                    S::Single
                }
                b'>' => {
                    attrs.push((std::mem::take(&mut attr), String::new()));
                    return done(attrs);
                }
                _ => {
                    value_at = i;
                    S::Unquoted
                }
            },
            S::Double | S::Single => {
                let quote = if matches!(state, S::Double) {
                    b'"'
                } else {
                    b'\''
                };
                if c == quote {
                    attrs.push((std::mem::take(&mut attr), text[value_at..i].to_string()));
                    S::AfterQuoted
                } else {
                    state
                }
            }
            S::Unquoted => match c {
                _ if html_space(c) => {
                    attrs.push((std::mem::take(&mut attr), text[value_at..i].to_string()));
                    S::BeforeName
                }
                b'>' => {
                    attrs.push((std::mem::take(&mut attr), text[value_at..i].to_string()));
                    return done(attrs);
                }
                _ => S::Unquoted,
            },
        };
        i += 1;
    }
}

/// Ranges of a text where a placeholder must not be put back: Markdown link
/// and image destinations (`](…)`, also `<…>` with spaces), reference
/// definitions (`[ref]: …`) and whole HTML tags (every attribute value).
/// A destination or definition the text ends in runs to the end; what the
/// budget does not cover counts as a link too.
pub(crate) fn link_ranges(text: &str) -> Vec<Range<usize>> {
    let b = text.as_bytes();
    let mut budget = Budget::for_text(text);
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !budget.take() {
            out.push(i..b.len());
            break;
        }
        if tag_start(text, i) {
            match tag(text, i, &mut budget) {
                Parse::Done(t) => {
                    out.push(i..t.end);
                    i = t.end;
                    continue;
                }
                Parse::Open => {}
                Parse::Unread => {
                    out.push(i..b.len());
                    break;
                }
            }
        } else if b[i] == b']' && !escaped(text, i) {
            let end = match b.get(i + 1) {
                Some(b'(') => match destination(text, i + 1, &mut budget) {
                    Parse::Done((end, _)) => Some(end),
                    _ => None,
                },
                Some(b':') => match definition(text, i + 1, &mut budget) {
                    Parse::Done(end) => Some(end),
                    _ => None,
                },
                _ => {
                    i += 1;
                    continue;
                }
            };
            match end {
                Some(end) => {
                    out.push(i..end);
                    i = end;
                    continue;
                }
                None => {
                    out.push(i..b.len());
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// How a construct still open at the end of a stream is made harmless
/// when it grows too long to hold.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Defuse {
    /// Insert a backslash here (Markdown: `\![`, `]\(`, `]\:`).
    Escape(usize),
    /// Write the `<` here as `&lt;` (HTML tag).
    Lt(usize),
    /// A single character at the end: nothing to defuse yet.
    Wait,
}

/// The earliest construct a stream's held text ends inside (an image, a
/// link destination, a reference definition, an HTML tag, or a last
/// character that may begin one), with how to defuse it.
pub(crate) fn open_construct(text: &str) -> Option<(usize, Defuse)> {
    let b = text.as_bytes();
    let mut budget = Budget::for_text(text);
    let mut i = 0;
    while i < b.len() {
        if !budget.take() {
            return Some((i, Defuse::Wait));
        }
        let open = if b[i] == b'!' && b.get(i + 1) == Some(&b'[') && !escaped(text, i) {
            match md_image(text, i, &mut budget) {
                Parse::Done(_) => None,
                Parse::Open | Parse::Unread => Some(Defuse::Escape(i)),
            }
        } else if tag_start(text, i) {
            match tag(text, i, &mut budget) {
                Parse::Done(t) => {
                    i = t.end;
                    continue;
                }
                Parse::Open | Parse::Unread => Some(Defuse::Lt(i)),
            }
        } else if b[i] == b']' && !escaped(text, i) {
            match b.get(i + 1) {
                Some(b'(') => match destination(text, i + 1, &mut budget) {
                    Parse::Done(_) => None,
                    _ => Some(Defuse::Escape(i + 1)),
                },
                Some(b':') => match definition(text, i + 1, &mut budget) {
                    Parse::Done(_) => None,
                    _ => Some(Defuse::Escape(i + 1)),
                },
                _ => None,
            }
        } else {
            None
        };
        if let Some(defuse) = open {
            return Some((i, defuse));
        }
        i += 1;
    }
    match b.last() {
        Some(b'!' | b']' | b'<' | b'\\') => Some((b.len() - 1, Defuse::Wait)),
        _ => None,
    }
}

/// Defuses constructs open at the end of a stream's held text that began
/// more than `max` bytes ago, so they go out as text: a renderer can no
/// longer join them with what follows into an image, tag or link.
pub(crate) fn neutralise_long(held: &mut String, max: usize) {
    for _ in 0..64 {
        let Some((start, defuse)) = open_construct(held) else {
            return;
        };
        if held.len() - start <= max {
            return;
        }
        match defuse {
            Defuse::Escape(at) => held.insert(at, '\\'),
            Defuse::Lt(at) => held.replace_range(at..at + 1, "&lt;"),
            Defuse::Wait => return,
        }
    }
}

/// Named character references that may change how a URL reads; any other
/// named reference makes a target unreadable.
const ENTITIES: [(&str, &str); 52] = [
    ("amp", "&"),
    ("lt", "<"),
    ("gt", ">"),
    ("quot", "\""),
    ("apos", "'"),
    ("nbsp", "\u{a0}"),
    ("colon", ":"),
    ("sol", "/"),
    ("bsol", "\\"),
    ("Tab", "\t"),
    ("NewLine", "\n"),
    ("period", "."),
    ("commat", "@"),
    ("quest", "?"),
    ("num", "#"),
    ("percnt", "%"),
    ("excl", "!"),
    ("lpar", "("),
    ("rpar", ")"),
    ("lsqb", "["),
    ("lbrack", "["),
    ("rsqb", "]"),
    ("rbrack", "]"),
    ("equals", "="),
    ("plus", "+"),
    ("comma", ","),
    ("semi", ";"),
    ("ast", "*"),
    ("midast", "*"),
    ("dollar", "$"),
    ("lowbar", "_"),
    ("UnderBar", "_"),
    ("verbar", "|"),
    ("vert", "|"),
    ("VerticalLine", "|"),
    ("grave", "`"),
    ("DiacriticalGrave", "`"),
    ("Hat", "^"),
    ("lcub", "{"),
    ("lbrace", "{"),
    ("rcub", "}"),
    ("rbrace", "}"),
    ("hyphen", "\u{2010}"),
    ("dash", "\u{2010}"),
    ("tilde", "\u{2dc}"),
    ("AMP", "&"),
    ("LT", "<"),
    ("GT", ">"),
    ("QUOT", "\""),
    ("copy", "\u{a9}"),
    ("reg", "\u{ae}"),
    ("ZeroWidthSpace", "\u{200b}"),
];

/// The text with character references (`&#58;`, `&#x2F;`, `&colon;`)
/// decoded once, as a browser or a CommonMark renderer does (with
/// `markdown`, backslash escapes of ASCII punctuation are taken out in the
/// same pass). `None` when it holds a named reference this reader does not
/// know.
fn decode(text: &str, markdown: bool) -> Option<String> {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        if markdown && b[i] == b'\\' && b.get(i + 1).is_some_and(u8::is_ascii_punctuation) {
            out.push_str(&text[last..i]);
            out.push(b[i + 1] as char);
            i += 2;
            last = i;
            continue;
        }
        if b[i] != b'&' {
            i += 1;
            continue;
        }
        let rest = &text[i + 1..];
        if let Some(num) = rest.strip_prefix('#') {
            let (hex, digits) = match num.strip_prefix(['x', 'X']) {
                Some(h) => (true, h),
                None => (false, num),
            };
            let n = digits
                .bytes()
                .take_while(|c| {
                    if hex {
                        c.is_ascii_hexdigit()
                    } else {
                        c.is_ascii_digit()
                    }
                })
                .count();
            if n == 0 {
                i += 1;
                continue;
            }
            let value = u32::from_str_radix(&digits[..n.min(8)], if hex { 16 } else { 10 })
                .ok()
                .filter(|_| n <= 8)
                .and_then(char::from_u32)
                .filter(|c| *c != '\0')
                .unwrap_or('\u{fffd}');
            let mut end = i + 1 + 1 + usize::from(hex) + n;
            if b.get(end) == Some(&b';') {
                end += 1;
            }
            out.push_str(&text[last..i]);
            out.push(value);
            i = end;
            last = i;
            continue;
        }
        let n = rest.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if n > 0 && rest.as_bytes().get(n) == Some(&b';') {
            let name = &rest[..n];
            let value = ENTITIES.iter().find(|(k, _)| *k == name)?.1;
            out.push_str(&text[last..i]);
            out.push_str(value);
            i += 1 + n + 1;
            last = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&text[last..]);
    Some(out)
}

/// Every way a frontend may read a target or attribute value: as written,
/// decoded once (with Markdown escapes for Markdown), and decoded until
/// nothing changes (for a frontend that decodes twice). `None` when one of
/// them cannot be read.
pub(crate) fn readings(raw: &str, markdown: bool) -> Option<Vec<String>> {
    let mut out = vec![raw.to_string()];
    let once = decode(raw, markdown)?;
    let mut fixed = once.clone();
    out.push(once);
    if markdown {
        out.push(decode(raw, false)?);
    }
    for _ in 0..4 {
        let next = decode(&fixed, markdown)?;
        if next == fixed {
            out.push(fixed);
            return Some(out);
        }
        fixed = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn character_references_are_decoded() {
        assert_eq!(
            decode("https&#58;&#x2F;&#47;e", false).unwrap(),
            "https://e"
        );
        assert_eq!(decode("a&colon;b&sol;c&bsol;", false).unwrap(), "a:b/c\\");
        assert_eq!(decode("&#58x", false).unwrap(), ":x");
        assert_eq!(decode("q?a=1&b=2", false).unwrap(), "q?a=1&b=2");
        assert!(decode("&unknownname;", false).is_none());
        assert_eq!(decode("\\/\\/e", true).unwrap(), "//e");
        assert_eq!(decode("\\&#58;", true).unwrap(), "&#58;");
        let r = readings("&amp;#58;", false).unwrap();
        assert!(r.contains(&"&#58;".to_string()) && r.contains(&":".to_string()));
    }

    #[test]
    fn tags_are_read_like_a_browser_does() {
        let text = "<img alt='x src=/ok.png' src = \"https://e/p\" \n/>";
        let Parse::Done(t) = tag(text, 0, &mut Budget::for_text(text)) else {
            panic!("no tag");
        };
        assert_eq!(t.end, text.len());
        assert_eq!(t.name, "img");
        assert_eq!(
            t.attrs,
            [
                ("alt".to_string(), "x src=/ok.png".to_string()),
                ("src".to_string(), "https://e/p".to_string())
            ]
        );
        let text = "<a title=\"x>y\" b c=d>";
        let Parse::Done(t) = tag(text, 0, &mut Budget::for_text(text)) else {
            panic!("no tag");
        };
        assert_eq!(t.end, text.len());
        assert_eq!(t.attrs.len(), 3);
        assert!(matches!(
            tag("<img src=\"x", 0, &mut Budget::for_text("")),
            Parse::Open
        ));
    }

    #[test]
    fn link_ranges_cover_destinations_and_tags() {
        let text = "a [x](<https://e/? y>) b [r]: <https://e/? z> c <a href=\"h? i\">j</a> k";
        let ranges = link_ranges(text);
        let covered = |s: &str| {
            let at = text.find(s).unwrap();
            ranges.iter().any(|r| r.contains(&at))
        };
        for s in [" y", " z", " i"] {
            assert!(covered(s), "{s}");
        }
        for s in ["a ", " b", " c", "j<", " k"] {
            assert!(!covered(s), "{s}");
        }
    }

    #[test]
    fn open_constructs_are_found_and_defused() {
        assert_eq!(open_construct("a ![x](ht"), Some((2, Defuse::Escape(2))));
        assert_eq!(open_construct("a [x](ht"), Some((4, Defuse::Escape(5))));
        assert_eq!(open_construct("a <img src"), Some((2, Defuse::Lt(2))));
        assert_eq!(open_construct("a !"), Some((2, Defuse::Wait)));
        assert_eq!(open_construct("a <b>c</b> ![x](/y) d"), None);
        let mut held = format!("a <img alt=\"{}", "x ".repeat(3000));
        neutralise_long(&mut held, MAX_OPEN);
        assert!(held.starts_with("a &lt;img"));
        assert_eq!(open_construct(&held), None);
        let mut held = format!("a ![{}", "x ".repeat(3000));
        neutralise_long(&mut held, MAX_OPEN);
        assert!(held.starts_with("a \\![x"));
    }

    #[test]
    fn reading_is_linear() {
        for text in [
            "![".repeat(200_000),
            "<a ".repeat(130_000),
            "<a x=\"".repeat(60_000),
            "](".repeat(200_000),
        ] {
            let started = std::time::Instant::now();
            let _ = link_ranges(&text);
            let _ = open_construct(&text);
            assert!(started.elapsed().as_secs() < 5);
        }
    }
}

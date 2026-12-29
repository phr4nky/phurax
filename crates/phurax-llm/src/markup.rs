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
    /// A renderer may read it otherwise: the image text holds a nested
    /// link or image, a bracket, a code span, raw HTML or a math span (so
    /// the image may end elsewhere, see [`image_text`]), or the inline part is
    /// not exactly what CommonMark accepts (a line break, a table cell
    /// separator, text after the title, deep parentheses...), and then a
    /// renderer reads `![text]` as a reference to a definition.
    pub(crate) ambiguous: bool,
}

/// Whether `s` (from `(` to `)`) is an inline destination and title exactly
/// as CommonMark reads them, on one line.
fn inline_exact(s: &[u8]) -> bool {
    let Some(inner) = s.strip_prefix(b"(").and_then(|s| s.strip_suffix(b")")) else {
        return false;
    };
    let punct = |k: usize| inner.get(k).is_some_and(u8::is_ascii_punctuation);
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let mut k = inner.iter().take_while(|c| blank(c)).count();
    if inner.get(k) == Some(&b'<') {
        k += 1;
        loop {
            match inner.get(k) {
                Some(b'\\') if punct(k + 1) => k += 2,
                Some(b'>') => break,
                None | Some(b'<' | b'\n' | b'\r') => return false,
                Some(_) => k += 1,
            }
        }
        k += 1;
    } else {
        let mut depth = 0usize;
        while let Some(&c) = inner.get(k) {
            match c {
                b'\\' if punct(k + 1) => {
                    k += 2;
                    continue;
                }
                _ if c.is_ascii_control() || c == b' ' => break,
                b'(' => {
                    depth += 1;
                    if depth > 8 {
                        return false;
                    }
                }
                b')' if depth == 0 => return false,
                b')' => depth -= 1,
                _ => {}
            }
            k += 1;
        }
        if depth != 0 {
            return false;
        }
    }
    let space = inner[k..].iter().take_while(|c| blank(c)).count();
    k += space;
    if k == inner.len() {
        return true;
    }
    let close = match inner[k] {
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return false,
    };
    if space == 0 {
        return false;
    }
    k += 1;
    loop {
        match inner.get(k) {
            Some(b'\\') if punct(k + 1) => k += 2,
            Some(&c) if c == close => break,
            None | Some(b'\n' | b'\r') => return false,
            Some(b'(') if close == b')' => return false,
            Some(_) => k += 1,
        }
    }
    k += 1;
    inner[k..].iter().all(blank)
}

/// The text of the image at `start` (where the text has `![`): the `]`
/// that ends it for a bracket count, and whether a renderer may end it
/// elsewhere. A link or image nested in it hides brackets, parentheses
/// and quotes in its destination and title (`![a [b](/x "](/ok.png)") c]`
/// ends after `c` for CommonMark), a code span, raw HTML or autolink hides
/// what is inside it, and a math span (`$…$`, rendered by many chat
/// frontends, also as `\[…\]` and `\(…\)`) hides brackets too. So any
/// bracket inside the text (escaped or not), an escaped parenthesis, a
/// backtick, `<` or `$` makes it ambiguous: the image is withheld whole,
/// never judged by a target a renderer may not read.
fn image_text(text: &str, start: usize, budget: &mut Budget) -> Parse<(usize, bool)> {
    let b = text.as_bytes();
    let mut j = start + 2;
    let mut depth = 0usize;
    let mut nested = false;
    loop {
        if !budget.take() {
            return Parse::Unread;
        }
        let Some(&c) = b.get(j) else {
            return Parse::Open;
        };
        match c {
            b'\\' => {
                // `\[ … \]` and `\( … \)` are math for KaTeX and
                // markdown-it frontends: brackets inside are not structure.
                nested |= matches!(b.get(j + 1), Some(b'[' | b']' | b'(' | b')'));
                j += 2;
                continue;
            }
            b'[' => {
                depth += 1;
                nested = true;
            }
            b']' if depth == 0 => break,
            b']' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    let label = &text[start + 2..j];
    let ambiguous = nested || label.contains("](") || label.contains(['`', '<', '$']);
    Parse::Done((j, ambiguous))
}

/// The Markdown image at `start` (where the text has `![`).
pub(crate) fn md_image(text: &str, start: usize, budget: &mut Budget) -> Parse<MdImage> {
    let b = text.as_bytes();
    let (close, ambiguous) = match image_text(text, start, budget) {
        Parse::Done(found) => found,
        Parse::Open => return Parse::Open,
        Parse::Unread => return Parse::Unread,
    };
    let image = |end, target, exact: bool| {
        Parse::Done(MdImage {
            end,
            target,
            ambiguous: ambiguous || !exact,
        })
    };
    match b.get(close + 1) {
        // `![ref]` at the end of the text is a reference image too, but a
        // stream may still add `(target)`: the caller decides.
        None => Parse::Open,
        Some(b'(') => match destination(text, close + 1, budget) {
            Parse::Done((end, target)) => {
                let exact = !text[start..end].contains(['\n', '\r', '|'])
                    && inline_exact(&b[close + 1..end]);
                image(end, Some(target), exact)
            }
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
                    Some(b']') => return image(k + 1, None, true),
                    // Not a reference label: a shortcut reference.
                    Some(b'[') => return image(close + 1, None, true),
                    _ => {}
                }
                k += 1;
            }
        }
        Some(_) => image(close + 1, None, true),
    }
}

/// Whether the Markdown image at `start` (where the text has `![`) is a
/// reference (`![r]`, `![r][]`, `![x][r]`), complete or still open at the
/// end of the text: one that loads only through a definition. An inline
/// image, and one the budget does not cover, is not.
pub(crate) fn reference_image(text: &str, start: usize, budget: &mut Budget) -> bool {
    if !text[start..].starts_with("![") {
        return false;
    }
    match md_image(text, start, budget) {
        // An image text a renderer may read otherwise is no harmless
        // reference.
        Parse::Done(image) => image.target.is_none() && !image.ambiguous,
        Parse::Unread => false,
        // Open: the label, a `[ref]` or a destination runs to the end.
        // Only a closed, unambiguous label not followed by `(` is a
        // reference.
        Parse::Open => match image_text(text, start, budget) {
            Parse::Done((close, ambiguous)) => {
                !ambiguous && text.as_bytes().get(close + 1) != Some(&b'(')
            }
            Parse::Open | Parse::Unread => false,
        },
    }
}

/// The inline destination opened by the `(` at `open`: the end of the
/// whole `(…)` and the target as written (`<…>` without the brackets).
pub(crate) fn destination(text: &str, open: usize, budget: &mut Budget) -> Parse<(usize, String)> {
    let b = text.as_bytes();
    let mut k = open + 1;
    while b.get(k).is_some_and(|c| md_space(*c)) {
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

/// The end and the target of a reference definition whose `:` is at
/// `colon` (`[ref]: target`, the target possibly on the next line).
pub(crate) fn definition(text: &str, colon: usize, budget: &mut Budget) -> Parse<(usize, String)> {
    let b = text.as_bytes();
    let (mut k, angle) = definition_start(text, colon);
    let s = k + usize::from(angle);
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
            Some(b'>') if angle => return Parse::Done((k + 1, text[s..k].to_string())),
            Some(c) if !angle && c.is_ascii_whitespace() => {
                return Parse::Done((k, text[s..k].to_string()));
            }
            _ => {}
        }
        k += 1;
    }
}

/// Where the target of a reference definition whose `:` is at `colon`
/// begins, and whether it is written in `<…>`.
pub(crate) fn definition_start(text: &str, colon: usize) -> (usize, bool) {
    let b = text.as_bytes();
    let mut k = colon + 1;
    let blank = |c: Option<&u8>| c.is_some_and(|c| md_space(*c) && !matches!(c, b'\n' | b'\r'));
    while blank(b.get(k)) {
        k += 1;
    }
    // A line ending: LF, CRLF or a lone CR.
    let eol = match (b.get(k), b.get(k + 1)) {
        (Some(b'\r'), Some(b'\n')) => 2,
        (Some(b'\r' | b'\n'), _) => 1,
        _ => 0,
    };
    if eol > 0 {
        k += eol;
        // Block quote markers of the next line.
        while blank(b.get(k)) || b.get(k) == Some(&b'>') {
            k += 1;
        }
    }
    while blank(b.get(k)) {
        k += 1;
    }
    (k, b.get(k) == Some(&b'<'))
}

/// Whitespace as CommonMark renderers skip it between the parts of a link
/// or definition: ASCII whitespace and also the vertical tab (pulldown-cmark,
/// CommonMark up to 0.30), which Rust's `is_ascii_whitespace` leaves out.
pub(crate) fn md_space(c: u8) -> bool {
    matches!(c, b'\t'..=b'\r' | b' ')
}

/// An HTML start tag.
pub(crate) struct Tag {
    pub(crate) end: usize,
    /// Lower case.
    pub(crate) name: String,
    /// `(name in lower case, value as written)`, every one (also repeated
    /// names, which browsers drop but other readers may not).
    pub(crate) attrs: Vec<(String, String)>,
    /// A quoted value holds a line break. A Markdown renderer may end the
    /// HTML block there (at a blank line, at the end of a list item, after
    /// the line that closes a comment) and render what follows as
    /// Markdown: a quote becomes `&quot;`, or `&quot;` a quote, so a browser
    /// may read the rest of the tag otherwise than this reader does. Such a
    /// tag cannot be read whole; callers treat it as unsafe.
    pub(crate) multiline_value: bool,
}

/// Whether an HTML start tag begins at `i`.
pub(crate) fn tag_start(text: &str, i: usize) -> bool {
    let b = text.as_bytes();
    b[i] == b'<' && b.get(i + 1).is_some_and(u8::is_ascii_alphabetic)
}

/// Whether a `<` at `i` begins something an HTML block may start with
/// other than a start tag (`</`, `<!`, `<?`): a renderer passes it on as
/// HTML, and it may be read as the rest of a tag before it whose `>`
/// a renderer took away (a reference definition it drops).
pub(crate) fn markup_start(text: &str, i: usize) -> bool {
    let b = text.as_bytes();
    b[i] == b'<'
        && b.get(i + 1)
            .is_some_and(|c| matches!(c, b'/' | b'!' | b'?'))
}

fn html_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

/// Whether a line of `text[range]` after the first begins with `>`: in a
/// block quote CommonMark takes that `>` away before it reads the HTML, so
/// a tag may end elsewhere than this reader sees.
pub(crate) fn quote_marker_inside(text: &str, range: Range<usize>) -> bool {
    // CommonMark ends a line at LF, CRLF and a lone CR. Split on one
    // character at a time: a single-character split is a fast byte
    // search, and this runs for every tag start.
    let mut first = true;
    for line in text[range].split('\n') {
        for part in line.split('\r') {
            if !first && part.trim_start_matches([' ', '\t']).starts_with('>') {
                return true;
            }
            first = false;
        }
    }
    false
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
    let mut multiline_value = false;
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
                multiline_value,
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
                    multiline_value |= matches!(c, b'\n' | b'\r');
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

/// The candidate URLs of a `srcset` (also `imagesrcset`), split as the
/// HTML spec does: a URL is a run up to ASCII whitespace (a comma in it, or
/// Unicode whitespace, does not end it; trailing commas are dropped), then
/// descriptors up to a comma outside parentheses.
pub(crate) fn srcset_urls(set: &str) -> Vec<&str> {
    let b = set.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        while b.get(i).is_some_and(|c| html_space(*c) || *c == b',') {
            i += 1;
        }
        if i >= b.len() {
            return out;
        }
        let start = i;
        while b.get(i).is_some_and(|c| !html_space(*c)) {
            i += 1;
        }
        let url = set[start..i].trim_end_matches(',');
        out.push(url);
        if url.len() < i - start {
            // Trailing commas end the candidate: no descriptors.
            continue;
        }
        let mut parens = false;
        while let Some(&c) = b.get(i) {
            i += 1;
            match c {
                b'(' => parens = true,
                b')' => parens = false,
                b',' if !parens => break,
                _ => {}
            }
        }
    }
}

/// Ranges of a text where a placeholder must not be put back: Markdown link
/// and image destinations (`](…)`, also `<…>` with spaces), reference
/// definitions (`[ref]: …`), autolinks (`<…@…>`) and whole HTML tags (every
/// attribute value; also what a placeholder put back after `<` makes one). A destination or definition the text ends in runs to
/// the end, and so does a tag in a block quote or with a quoted value
/// across lines (a renderer may end it later than this reader does). The
/// text of a `<style>` or `<script>` element is a link up to its end tag:
/// CSS `url()` (also escaped, `url(https\3a\2f\2f …)`) and scripts load
/// and send. What the budget does not cover counts as a link too.
///
/// Every position where a renderer may begin one is read, also inside a
/// construct already found (ranges overlap): a code span, comment, CDATA
/// section or HTML block can make a renderer skip what this reader took
/// for a tag or destination, and the real one may begin inside it.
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
                // In a block quote, or after a value across lines, the tag
                // may go on after this end.
                Parse::Done(t) if t.multiline_value || quote_marker_inside(text, i..t.end) => {
                    out.push(i..b.len());
                }
                // CSS and scripts load and send: the element's text is a
                // link up to its end tag (the end of the text without one).
                Parse::Done(t) if matches!(t.name.as_str(), "style" | "script") => {
                    let name = t.name.as_bytes();
                    let mut k = t.end;
                    let end = loop {
                        if !budget.take() {
                            break None;
                        }
                        if k >= b.len() {
                            break Some(b.len());
                        }
                        // A browser ends the element only at `</name`
                        // followed by whitespace, `/` or `>` (`</stylex>`
                        // does not). A script may also go on past such an
                        // end tag (its escaped states): it runs to the end.
                        if t.name == "style"
                            && b[k] == b'<'
                            && b.get(k + 1) == Some(&b'/')
                            && b.get(k + 2..k + 2 + name.len())
                                .is_some_and(|n| n.eq_ignore_ascii_case(name))
                            && b.get(k + 2 + name.len())
                                .is_some_and(|c| html_space(*c) || matches!(c, b'/' | b'>'))
                        {
                            break Some(k);
                        }
                        k += 1;
                    };
                    match end {
                        Some(end) => out.push(i..end),
                        None => {
                            out.push(i..b.len());
                            break;
                        }
                    }
                }
                Parse::Done(t) => out.push(i..t.end),
                // A tag the text ends in: a renderer closes it with its own
                // markup, everything up to the end is in it.
                Parse::Open => out.push(i..b.len()),
                Parse::Unread => {
                    out.push(i..b.len());
                    break;
                }
            }
        } else if b[i] == b'<' {
            // A placeholder put back right after `<` makes a tag
            // (`<[EMAIL_1] style=…>` becomes `<ada@… style=…>`).
            if b.get(i + 1).is_some_and(|c| !html_space(*c)) {
                match tag(text, i, &mut budget) {
                    Parse::Done(t) if t.multiline_value || quote_marker_inside(text, i..t.end) => {
                        out.push(i..b.len());
                    }
                    Parse::Done(t) => out.push(i..t.end),
                    // A stream holds it (a tag that begins with a letter
                    // is held by `open_construct`).
                    Parse::Open => out.push(i..b.len()),
                    Parse::Unread => {
                        out.push(i..b.len());
                        break;
                    }
                }
            }
            // An autolink such as `<x.[EMAIL_1].evil.example>`.
            let mut k = i + 1;
            while let Some(&c) = b.get(k) {
                if !budget.take() {
                    out.push(i..b.len());
                    return out;
                }
                if c.is_ascii_whitespace() || c == b'<' || c == b'>' {
                    break;
                }
                k += 1;
            }
            match b.get(k) {
                Some(b'>') => out.push(i..k + 1),
                // The text ends inside it.
                None => out.push(i..k),
                Some(_) => {}
            }
        } else if b[i] == b']' {
            // Escaped or not: in a code span a backslash is text.
            let end = match b.get(i + 1) {
                Some(b'(') => match destination(text, i + 1, &mut budget) {
                    Parse::Done((end, _)) => Some(end),
                    _ => None,
                },
                Some(b':') => match definition(text, i + 1, &mut budget) {
                    Parse::Done((end, _)) => Some(end),
                    _ => None,
                },
                _ => {
                    i += 1;
                    continue;
                }
            };
            match end {
                Some(end) => out.push(i..end),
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
        } else if tag_start(text, i) || markup_start(text, i) {
            // A complete tag is not skipped: a renderer may read it as
            // text (in a code span or comment) and a tag or image that
            // begins inside it as the real one.
            match tag(text, i, &mut budget) {
                Parse::Done(_) => None,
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

/// The start of the earliest image or tag of `text` that begins before
/// `cut` and ends after it (complete or not): a stream cut there would send
/// the construct in two pieces, and what the guard withholds from the
/// second (a `](` or `>` in a leak) could make it end elsewhere, past an
/// address the whole construct never had. Text the budget does not cover
/// counts as such a construct.
pub(crate) fn construct_across(text: &str, cut: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut budget = Budget::for_text(text);
    let mut i = 0;
    while i < cut.min(b.len()) {
        if !budget.take() {
            return Some(i);
        }
        let end = if b[i] == b'!' && b.get(i + 1) == Some(&b'[') && !escaped(text, i) {
            match md_image(text, i, &mut budget) {
                Parse::Done(m) => Some(m.end),
                Parse::Open | Parse::Unread => Some(b.len()),
            }
        } else if tag_start(text, i) || markup_start(text, i) {
            match tag(text, i, &mut budget) {
                Parse::Done(t) => Some(t.end),
                Parse::Open | Parse::Unread => Some(b.len()),
            }
        } else {
            None
        };
        if end.is_some_and(|end| end > cut) {
            return Some(i);
        }
        i += 1;
    }
    None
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

/// Text with every `[`, `]`, `\` and `<` made inert (`\[`, `\]`, `\\`,
/// `&lt;`): no image, link, definition or tag can begin or end in it, also
/// joined with what follows (for text a stream can hold no longer).
pub(crate) fn defuse_all(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    for c in text.chars() {
        match c {
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("&lt;"),
            c => out.push(c),
        }
    }
    out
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

/// The named character references HTML decodes without a `;` (the legacy
/// ones of the HTML spec's table), with their characters.
const LEGACY: [(&str, char); 106] = [
    ("AElig", '\u{c6}'),
    ("AMP", '&'),
    ("Aacute", '\u{c1}'),
    ("Acirc", '\u{c2}'),
    ("Agrave", '\u{c0}'),
    ("Aring", '\u{c5}'),
    ("Atilde", '\u{c3}'),
    ("Auml", '\u{c4}'),
    ("COPY", '\u{a9}'),
    ("Ccedil", '\u{c7}'),
    ("ETH", '\u{d0}'),
    ("Eacute", '\u{c9}'),
    ("Ecirc", '\u{ca}'),
    ("Egrave", '\u{c8}'),
    ("Euml", '\u{cb}'),
    ("GT", '>'),
    ("Iacute", '\u{cd}'),
    ("Icirc", '\u{ce}'),
    ("Igrave", '\u{cc}'),
    ("Iuml", '\u{cf}'),
    ("LT", '<'),
    ("Ntilde", '\u{d1}'),
    ("Oacute", '\u{d3}'),
    ("Ocirc", '\u{d4}'),
    ("Ograve", '\u{d2}'),
    ("Oslash", '\u{d8}'),
    ("Otilde", '\u{d5}'),
    ("Ouml", '\u{d6}'),
    ("QUOT", '"'),
    ("REG", '\u{ae}'),
    ("THORN", '\u{de}'),
    ("Uacute", '\u{da}'),
    ("Ucirc", '\u{db}'),
    ("Ugrave", '\u{d9}'),
    ("Uuml", '\u{dc}'),
    ("Yacute", '\u{dd}'),
    ("aacute", '\u{e1}'),
    ("acirc", '\u{e2}'),
    ("acute", '\u{b4}'),
    ("aelig", '\u{e6}'),
    ("agrave", '\u{e0}'),
    ("amp", '&'),
    ("aring", '\u{e5}'),
    ("atilde", '\u{e3}'),
    ("auml", '\u{e4}'),
    ("brvbar", '\u{a6}'),
    ("ccedil", '\u{e7}'),
    ("cedil", '\u{b8}'),
    ("cent", '\u{a2}'),
    ("copy", '\u{a9}'),
    ("curren", '\u{a4}'),
    ("deg", '\u{b0}'),
    ("divide", '\u{f7}'),
    ("eacute", '\u{e9}'),
    ("ecirc", '\u{ea}'),
    ("egrave", '\u{e8}'),
    ("eth", '\u{f0}'),
    ("euml", '\u{eb}'),
    ("frac12", '\u{bd}'),
    ("frac14", '\u{bc}'),
    ("frac34", '\u{be}'),
    ("gt", '>'),
    ("iacute", '\u{ed}'),
    ("icirc", '\u{ee}'),
    ("iexcl", '\u{a1}'),
    ("igrave", '\u{ec}'),
    ("iquest", '\u{bf}'),
    ("iuml", '\u{ef}'),
    ("laquo", '\u{ab}'),
    ("lt", '<'),
    ("macr", '\u{af}'),
    ("micro", '\u{b5}'),
    ("middot", '\u{b7}'),
    ("nbsp", '\u{a0}'),
    ("not", '\u{ac}'),
    ("ntilde", '\u{f1}'),
    ("oacute", '\u{f3}'),
    ("ocirc", '\u{f4}'),
    ("ograve", '\u{f2}'),
    ("ordf", '\u{aa}'),
    ("ordm", '\u{ba}'),
    ("oslash", '\u{f8}'),
    ("otilde", '\u{f5}'),
    ("ouml", '\u{f6}'),
    ("para", '\u{b6}'),
    ("plusmn", '\u{b1}'),
    ("pound", '\u{a3}'),
    ("quot", '"'),
    ("raquo", '\u{bb}'),
    ("reg", '\u{ae}'),
    ("sect", '\u{a7}'),
    ("shy", '\u{ad}'),
    ("sup1", '\u{b9}'),
    ("sup2", '\u{b2}'),
    ("sup3", '\u{b3}'),
    ("szlig", '\u{df}'),
    ("thorn", '\u{fe}'),
    ("times", '\u{d7}'),
    ("uacute", '\u{fa}'),
    ("ucirc", '\u{fb}'),
    ("ugrave", '\u{f9}'),
    ("uml", '\u{a8}'),
    ("uuml", '\u{fc}'),
    ("yacute", '\u{fd}'),
    ("yen", '\u{a5}'),
    ("yuml", '\u{ff}'),
];

/// The text with character references (`&#58;`, `&#x2F;`, `&colon;`,
/// and without `;` the legacy names HTML reads so: `&amp#58;`) decoded once, as a browser or a CommonMark renderer does (with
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
            let mut end = i + 1 + 1 + usize::from(hex) + n;
            let semicolon = b.get(end) == Some(&b';');
            if semicolon {
                end += 1;
            }
            // CommonMark reads at most 7 decimal or 6 hex digits and needs
            // the `;`, HTML reads any number of digits (leading zeros) and
            // none: a reference the two read differently is unreadable.
            if markdown && (!semicolon || n > if hex { 6 } else { 7 }) {
                return None;
            }
            out.push_str(&text[last..i]);
            out.push(numeric(&digits[..n], if hex { 16 } else { 10 }));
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
        // HTML also reads the legacy names without `;` (`&amp#58;` is
        // `&#58;`); in an attribute value not before `=` or a letter or
        // digit, which a name read whole cannot be followed by. CommonMark
        // needs the `;`.
        if !markdown && n > 0 && rest.as_bytes().get(n) != Some(&b'=') {
            let name = &rest[..n];
            if let Some((_, value)) = LEGACY.iter().find(|(k, _)| *k == name) {
                out.push_str(&text[last..i]);
                out.push(*value);
                i += 1 + n;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[last..]);
    Some(out)
}

/// The character of a numeric character reference with these digits, as
/// the HTML tokenizer decodes it (any number of leading zeros; zero, too
/// large and surrogates become U+FFFD; 0x80–0x9F are read as
/// windows-1252). CommonMark decodes the references it accepts the same
/// way.
fn numeric(digits: &str, radix: u32) -> char {
    const C1: [char; 32] = [
        '\u{20AC}', '\u{81}', '\u{201A}', '\u{192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{2C6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8D}', '\u{17D}',
        '\u{8F}', '\u{90}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}',
        '\u{2014}', '\u{2DC}', '\u{2122}', '\u{161}', '\u{203A}', '\u{153}', '\u{9D}', '\u{17E}',
        '\u{178}',
    ];
    let mut value: u32 = 0;
    for d in digits.chars() {
        let d = d.to_digit(radix).unwrap_or(0);
        value = value.saturating_mul(radix).saturating_add(d).min(0x11_0000);
    }
    match value {
        0x80..=0x9F => C1[(value - 0x80) as usize],
        _ => char::from_u32(value)
            .filter(|c| *c != '\0')
            .unwrap_or('\u{fffd}'),
    }
}

/// Every way a frontend may read a target or attribute value: as written,
/// decoded once (with Markdown escapes for Markdown), and decoded until
/// nothing changes (for a frontend that decodes twice; a Markdown target
/// also as HTML, whose legacy names need no `;`). `None` when one of them
/// cannot be read.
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
            // A frontend that decodes a Markdown target again decodes it
            // as HTML (legacy names without `;` too).
            if markdown {
                out.push(html_fixed(out[1].clone())?);
            }
            return Some(out);
        }
        fixed = next;
    }
    None
}

/// `text` decoded as HTML until nothing changes (`None`: not within a
/// few rounds, or unreadable).
fn html_fixed(mut text: String) -> Option<String> {
    for _ in 0..4 {
        let next = decode(&text, false)?;
        if next == text {
            return Some(text);
        }
        text = next;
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
        // F-046: leading zeros as the HTML tokenizer reads them; a
        // reference CommonMark reads otherwise is unreadable in Markdown.
        assert_eq!(decode("&#x0000000003a;", false).unwrap(), ":");
        assert_eq!(decode("&#00000000058;x", false).unwrap(), ":x");
        assert_eq!(
            decode("&#x80;&#0;&#xD800;", false).unwrap(),
            "\u{20AC}\u{fffd}\u{fffd}"
        );
        assert_eq!(
            decode("&#99999999999999999999;", false).unwrap(),
            "\u{fffd}"
        );
        assert_eq!(decode("&#x3a;&#0000058;", true).unwrap(), "::");
        assert!(decode("&#x000003a;", true).is_none());
        assert!(decode("&#00000058;", true).is_none());
        assert!(decode("&#58", true).is_none());
        let r = readings("&amp;#58;", false).unwrap();
        assert!(r.contains(&"&#58;".to_string()) && r.contains(&":".to_string()));
    }

    /// K17: the legacy named references HTML decodes without `;` (`&amp`,
    /// `&lt`, `&quot`, `&nbsp`, …), as in an attribute value: not before
    /// `=` or a letter or digit. CommonMark needs the `;`.
    #[test]
    fn legacy_references_are_decoded_as_in_attributes() {
        assert_eq!(decode("&amp#58;", false).unwrap(), "&#58;");
        assert_eq!(
            decode("a&lt b&gt c&quot d&nbsp;e&copy", false).unwrap(),
            "a< b> c\" d\u{a0}e\u{a9}"
        );
        assert_eq!(decode("&AMP#47;&QUOT", false).unwrap(), "&#47;\"");
        // Before `=`, a letter or a digit an attribute keeps it as written.
        for kept in ["?a=1&amp=2", "&ampx", "&amp1", "&notit", "&lt="] {
            assert_eq!(decode(kept, false).unwrap(), kept);
        }
        assert_eq!(decode("&amp#58;", true).unwrap(), "&amp#58;");
        for markdown in [false, true] {
            let r = readings("https&amp#58;&amp#47;&amp#47;attacker.example/p", markdown).unwrap();
            assert!(
                r.contains(&"https://attacker.example/p".to_string()),
                "{markdown}: {r:?}"
            );
        }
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
            "<style>".repeat(100_000),
            "](".repeat(200_000),
        ] {
            let started = std::time::Instant::now();
            let _ = link_ranges(&text);
            let _ = open_construct(&text);
            assert!(started.elapsed().as_secs() < 5);
        }
    }
}

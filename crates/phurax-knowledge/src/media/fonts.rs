//! The font streams that pdf-extract (0.12) reads with parsers of its own,
//! measured before it runs.
//!
//! `/ToUnicode` CMaps (of every font) and the `/Encoding` CMap of a Type0
//! font go through `adobe-cmap-parser` 0.4, a Type1 font's `/FontFile`
//! through `type1-encoding-parser` 0.1. Both are pom combinators that
//! recurse once for every `[`, `(`, `<<` (and `{` in Type1) they enter: a
//! CMap of a few thousand `[` or `(` overflows the parser thread's stack,
//! and a stack overflow aborts the whole process (it cannot be caught like
//! a panic). Neither has a limit of its own: every value nested in an array
//! or a dictionary builds the parser again (about 2 µs each), and
//! `get_unicode_map` inserts a map entry for every code of a
//! `beginbfrange` (one range `<00000000> <FFFFFFFF>` is four billion
//! entries), which pdf-extract then copies into a second map. pdf-extract
//! parses these streams again on every page that selects the font.
//!
//! `scan` reads a stream the way these parsers read it (the same tokens, the
//! same nesting, stopping no earlier than they stop) and returns how deep
//! it nests, what parsing it costs and how many codes its ranges map, so
//! that a stream nested deeper than `MAX_NESTING` is refused before any
//! parser sees it and the rest is charged to `max_pdf_work_bytes`.

/// How deep a font stream may nest arrays, dictionaries, procedures and
/// strings (each level is one recursion of the parser: about 1–2 KiB of
/// stack in release builds, up to about 5 KiB in debug builds). Real CMaps
/// and Type1 programs nest a few levels.
pub(super) const MAX_NESTING: usize = 64;

/// What a value at the top level of a stream costs to parse (the parser's
/// value of about 80 bytes and its time, in bytes of work).
const VALUE_WORK: usize = 256;

/// What a value inside an array, dictionary or procedure costs to parse:
/// the parser is built again for each (about 2 µs and 100 bytes).
const NESTED_VALUE_WORK: usize = 2048;

/// What a byte of a literal string costs besides its nesting: each escape
/// is a vector of its own, each nested string is copied into its parent.
const STRING_BYTE_WORK: usize = 8;

/// The memory one code of a `/ToUnicode` CMap takes while its font is
/// loaded: an entry of adobe-cmap-parser's map and one of pdf-extract's
/// (measured: 220 bytes).
pub(super) const CODE_BYTES: usize = 256;

/// The work of inserting one code into both maps (about 60–100 ns).
pub(super) const CODE_WORK: usize = 64;

/// Which parser reads the stream.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum Grammar {
    /// adobe-cmap-parser: `/ToUnicode`, a Type0 font's `/Encoding`.
    CMap,
    /// type1-encoding-parser: a Type1 font's `/FontFile`.
    Type1,
}

/// What parsing a font stream costs.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Parse {
    /// The deepest nesting the parser reaches (more than `MAX_NESTING`:
    /// the scan stopped there).
    pub(super) depth: usize,
    /// The work of parsing it, in bytes.
    pub(super) work: usize,
    /// The codes `get_unicode_map` inserts (`beginbfchar` entries and every
    /// code of each `beginbfrange`), if the stream is a `/ToUnicode` CMap.
    pub(super) codes: u64,
    /// The code ranges `get_byte_mapping` keeps (`begincodespacerange`,
    /// `begincidrange`) if it is a Type0 `/Encoding`: pdf-extract walks
    /// all of them for every character it decodes with the font.
    pub(super) ranges: usize,
}

impl Parse {
    /// Nested deeper than the parser's stack allows.
    pub(super) fn too_deep(&self) -> bool {
        self.depth > MAX_NESTING
    }
}

/// An open array, dictionary or procedure, with the values in it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    Array(usize),
    Dict,
    Proc,
}

/// A complete value at the top level, as the CMap functions see it.
#[derive(Clone, Copy)]
enum Token<'a> {
    Int(i64),
    /// A literal or hexadecimal string: its code (`as_code`) and length.
    Str(u32, usize),
    /// An array and the number of values in it.
    Array(usize),
    Op(&'a [u8]),
    Other,
}

/// Bytes the parsers skip between values (pom's `space` and `multispace`
/// together: reading more as space can only make the scan go further).
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\0' | b'\x0C')
}

/// Bytes that end a name.
fn ends_name(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b'\x0C'
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
            | b'#'
    )
}

/// Reads `data` as the parser of `grammar` reads it; see the module.
pub(super) fn scan(data: &[u8], grammar: Grammar) -> Parse {
    let mut out = Parse::default();
    let mut stack: Vec<Frame> = Vec::new();
    let mut maps = Maps::default();
    let mut at = 0;
    loop {
        // Between values: spaces, and comments at the top level only.
        while at < data.len() {
            if is_space(data[at]) {
                at += 1;
            } else if data[at] == b'%' && stack.is_empty() {
                while at < data.len() && data[at] != b'\n' && data[at] != b'\r' {
                    at += 1;
                }
            } else {
                break;
            }
        }
        let Some(&b) = data.get(at) else {
            break;
        };
        let nested = !stack.is_empty();
        let value_work = if nested {
            NESTED_VALUE_WORK
        } else {
            VALUE_WORK
        };
        out.work = out.work.saturating_add(value_work);
        let opens = match b {
            b'[' => Some((Frame::Array(0), 1)),
            b'<' if data.get(at + 1) == Some(&b'<') => Some((Frame::Dict, 2)),
            b'{' if grammar == Grammar::Type1 => Some((Frame::Proc, 1)),
            _ => None,
        };
        if let Some((frame, len)) = opens {
            stack.push(frame);
            out.depth = out.depth.max(stack.len());
            if out.too_deep() {
                return out;
            }
            at += len;
            continue;
        }
        let closes = match (b, stack.last()) {
            (b']', Some(Frame::Array(_))) | (b'}', Some(Frame::Proc)) => Some(1),
            (b'>', Some(Frame::Dict)) if data.get(at + 1) == Some(&b'>') => Some(2),
            _ => None,
        };
        let token = if let Some(len) = closes {
            at += len;
            match stack.pop() {
                Some(Frame::Array(n)) => Token::Array(n),
                _ => Token::Other,
            }
        } else {
            let Some((token, next)) = value(data, at, stack.len(), &mut out) else {
                // The parser fails here: it stops, at every level.
                break;
            };
            if out.too_deep() {
                return out;
            }
            at = next;
            token
        };
        match stack.last_mut() {
            Some(Frame::Array(n)) => *n += 1,
            Some(_) => {}
            None if grammar == Grammar::CMap => maps.next(token, &mut out),
            None => {}
        }
    }
    out
}

/// The value starting at `at` (not an array, dictionary or procedure, nor
/// the end of one): the token and where the next value may start; `None`
/// where the parser fails. `depth`: the containers open around it.
fn value<'a>(
    data: &'a [u8],
    at: usize,
    depth: usize,
    out: &mut Parse,
) -> Option<(Token<'a>, usize)> {
    let b = data[at];
    let rest = &data[at..];
    if rest.starts_with(b"true") {
        return Some((Token::Other, at + 4));
    }
    if rest.starts_with(b"false") {
        return Some((Token::Other, at + 5));
    }
    match b {
        b'0'..=b'9' | b'+' | b'-' | b'.' => number(data, at),
        b'/' => {
            let mut i = at + 1;
            while i < data.len() {
                if data[i] == b'#' {
                    let hex = data.get(i + 1..i + 3)?;
                    if !hex.iter().all(u8::is_ascii_hexdigit) {
                        break;
                    }
                    i += 3;
                } else if ends_name(data[i]) {
                    break;
                } else {
                    i += 1;
                }
            }
            Some((Token::Other, i))
        }
        b'a'..=b'z' | b'A'..=b'Z' | b'*' | b'\'' | b'"' => {
            let mut i = at;
            while i < data.len()
                && matches!(data[i], b'a'..=b'z' | b'A'..=b'Z' | b'*' | b'\'' | b'"')
            {
                i += 1;
            }
            Some((Token::Op(&data[at..i]), i))
        }
        b'(' => literal(data, at, depth, out),
        b'<' => {
            // A hexadecimal string (CMaps allow spaces in it); its code is
            // `as_code` over its bytes (the last four count).
            let mut code = 0u32;
            let mut len = 0usize;
            let mut high = None;
            let mut i = at + 1;
            loop {
                let c = *data.get(i)?;
                i += 1;
                if c == b'>' {
                    break;
                }
                if is_space(c) {
                    continue;
                }
                let d = char::from(c).to_digit(16)?;
                match high.take() {
                    None => high = Some(d),
                    Some(h) => {
                        code = (code << 8) | (h << 4) | d;
                        len += 1;
                    }
                }
            }
            Some((Token::Str(code, len), i))
        }
        _ => None,
    }
}

/// An integer or a real (`[+-]?\d+`, `[+-]?\.\d+`): an integer that fits
/// an `i64` is a count.
fn number(data: &[u8], at: usize) -> Option<(Token<'_>, usize)> {
    let mut i = at;
    if matches!(data[i], b'+' | b'-') {
        i += 1;
    }
    let digits = data[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 {
        let end = i + digits;
        let token = std::str::from_utf8(&data[at..end])
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .map_or(Token::Other, Token::Int);
        return Some((token, end));
    }
    if data.get(i) == Some(&b'.') {
        let after = data[i + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if after > 0 {
            return Some((Token::Other, i + 1 + after));
        }
    }
    None
}

/// A literal string at `at` (its `(`), nested strings and escapes as the
/// parsers read them; each nested `(` is one more recursion.
fn literal(
    data: &[u8],
    at: usize,
    depth: usize,
    out: &mut Parse,
) -> Option<(Token<'static>, usize)> {
    let mut open = 1usize;
    let mut code = 0u32;
    let mut len = 0usize;
    let mut push = |b: u8| {
        code = (code << 8) | u32::from(b);
        len += 1;
    };
    out.depth = out.depth.max(depth + open);
    if out.too_deep() {
        return Some((Token::Other, at + 1));
    }
    let mut i = at + 1;
    loop {
        let c = *data.get(i)?;
        out.work = out
            .work
            .saturating_add(STRING_BYTE_WORK.saturating_add(open));
        match c {
            b'\\' => {
                let next = data.get(i + 1).copied();
                match next {
                    Some(e @ (b'\\' | b'(' | b')')) => {
                        push(e);
                        i += 2;
                    }
                    Some(e @ (b'n' | b'r' | b't' | b'b' | b'f')) => {
                        push(match e {
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            b'b' => 0x08,
                            _ => 0x0C,
                        });
                        i += 2;
                    }
                    Some(b'0'..=b'7') => {
                        let n = data[i + 1..]
                            .iter()
                            .take(3)
                            .take_while(|d| (b'0'..=b'7').contains(d))
                            .count();
                        let digits = &data[i + 1..i + 1 + n];
                        let v = digits.iter().fold(0u32, |v, d| v * 8 + u32::from(d - b'0'));
                        if v <= 255 {
                            push(v as u8);
                            i += 1 + n;
                        } else {
                            // Not a byte: the backslash alone is dropped.
                            i += 1;
                        }
                    }
                    Some(b'\r') if data.get(i + 2) == Some(&b'\n') => i += 3,
                    Some(b'\r' | b'\n') => i += 2,
                    _ => i += 1,
                }
            }
            b'(' => {
                push(c);
                open += 1;
                out.depth = out.depth.max(depth + open);
                if out.too_deep() {
                    return Some((Token::Other, i + 1));
                }
                i += 1;
            }
            b')' => {
                open -= 1;
                i += 1;
                if open == 0 {
                    break;
                }
                push(c);
            }
            _ => {
                push(c);
                i += 1;
            }
        }
    }
    Some((Token::Str(code, len), i))
}

/// The two functions of adobe-cmap-parser that read the parsed CMap,
/// followed token by token: `get_unicode_map` (codes) and
/// `get_byte_mapping` (ranges). Both walk the values, and at a `begin…`
/// operator take the count from the value before it, then read that many
/// groups of values and skip one more.
#[derive(Default)]
struct Maps {
    /// The value before the current one.
    last: Option<Count>,
    unicode: Reader,
    bytes: Reader,
}

#[derive(Clone, Copy)]
enum Count {
    Int(i64),
    Other,
}

/// One reader's state.
#[derive(Default)]
enum Reader {
    /// Looking for operators.
    #[default]
    Scan,
    /// Reading `left` more groups of an operator; `got` holds the first
    /// values of the current group, `n` of them.
    Groups {
        op: Op,
        left: i64,
        got: [u32; 2],
        n: usize,
    },
    /// Skipping one value after the groups.
    Skip,
    /// The function failed (pdf-extract then panics): no more entries.
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    BfChar,
    BfRange,
    CodeSpace,
    /// `begincidrange` reads (start, end, offset) but steps by two, so a
    /// second range starts at the offset (not a string) and fails: read as
    /// pairs, the offset is the next pair's (failing) start or the value
    /// skipped after the last group.
    CidRange,
}

impl Maps {
    fn next(&mut self, token: Token<'_>, out: &mut Parse) {
        let last = self.last;
        let unicode = |op: &[u8]| match op {
            b"beginbfchar" => Some(Op::BfChar),
            b"beginbfrange" => Some(Op::BfRange),
            _ => None,
        };
        let bytes = |op: &[u8]| match op {
            b"begincodespacerange" => Some(Op::CodeSpace),
            b"begincidrange" => Some(Op::CidRange),
            _ => None,
        };
        self.unicode.next(token, last, unicode, out);
        self.bytes.next(token, last, bytes, out);
        self.last = Some(match token {
            Token::Int(n) => Count::Int(n),
            _ => Count::Other,
        });
    }
}

impl Reader {
    fn next(
        &mut self,
        token: Token<'_>,
        last: Option<Count>,
        ops: impl Fn(&[u8]) -> Option<Op>,
        out: &mut Parse,
    ) {
        match self {
            Reader::Failed => {}
            Reader::Skip => *self = Reader::Scan,
            Reader::Scan => {
                let Token::Op(name) = token else {
                    return;
                };
                let Some(op) = ops(name) else {
                    return;
                };
                *self = match last {
                    Some(Count::Int(n)) if n > 0 => Reader::Groups {
                        op,
                        left: n,
                        got: [0; 2],
                        n: 0,
                    },
                    // No groups: the value after it is skipped.
                    Some(Count::Int(_)) => Reader::Skip,
                    // No count before it: an error (or an index panic).
                    _ => Reader::Failed,
                };
            }
            Reader::Groups { op, left, got, n } => {
                let size = if *op == Op::BfRange { 3 } else { 2 };
                if *n < 2 {
                    // The first two values of a group are strings.
                    let Token::Str(code, _) = token else {
                        *self = Reader::Failed;
                        return;
                    };
                    got[*n] = code;
                    *n += 1;
                    if *n < size {
                        return;
                    }
                }
                let [lo, hi] = *got;
                match op {
                    Op::BfChar => out.codes = out.codes.saturating_add(1),
                    Op::CodeSpace | Op::CidRange => out.ranges = out.ranges.saturating_add(1),
                    Op::BfRange => {
                        // `lo..=hi`, each code an entry; an array must have
                        // one value per code.
                        let span = u64::from(hi.wrapping_sub(lo)) + 1;
                        let codes = match token {
                            Token::Str(_, 2 | 4) if hi >= lo => span,
                            Token::Array(len) if hi >= lo && span == len as u64 => span,
                            _ => {
                                *self = Reader::Failed;
                                return;
                            }
                        };
                        out.codes = out.codes.saturating_add(codes);
                    }
                }
                *left -= 1;
                *n = 0;
                if *left == 0 {
                    *self = Reader::Skip;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmap(text: &str) -> Parse {
        scan(text.as_bytes(), Grammar::CMap)
    }

    /// Each `[`, `(`, `<<` (and `{` in a Type1 program) is one recursion of
    /// the parsers; escaped parentheses, comments and what follows the
    /// place where the parser stops are not.
    #[test]
    fn nesting_is_counted_as_the_parsers_recurse() {
        assert_eq!(cmap("[[[ ]]]").depth, 3);
        assert_eq!(cmap("((()))").depth, 3);
        assert_eq!(cmap("<</a <</b [(x)]>>>>").depth, 4);
        assert_eq!(cmap("[] [] [[]]").depth, 2);
        assert_eq!(cmap(r"(\(\(\( \\)").depth, 1);
        assert_eq!(cmap("% [[[[\n[]").depth, 1);
        assert_eq!(scan(b"{{{}}}", Grammar::Type1).depth, 3);
        // The CMap parser has no procedures: it stops at `{`.
        assert_eq!(cmap("{[[[").depth, 0);
        // It stops at a byte no value starts with, at any level.
        assert_eq!(scan(b"[] \x80 [[[[", Grammar::CMap).depth, 1);
        assert_eq!(cmap("[ % [[[[").depth, 1);
        assert_eq!(cmap("[ ) [[[[").depth, 1);
        // Too deep stops the scan at once.
        let deep = "[".repeat(1_000_000);
        let parse = cmap(&deep);
        assert!(parse.too_deep());
        assert!(parse.work < 1 << 20, "{}", parse.work);
        assert!(cmap(&"(".repeat(MAX_NESTING + 1)).too_deep());
        assert!(!cmap(&"(".repeat(MAX_NESTING)).too_deep());
    }

    /// The codes match what `get_unicode_map` inserts, and the ranges what
    /// `get_byte_mapping` keeps.
    #[test]
    fn codes_and_ranges_are_counted_as_the_cmap_is_read() {
        let maps = [
            "2 beginbfchar <01> <0041> <02> <0042> endbfchar",
            "1 beginbfrange <0000> <00FF> <0041> endbfrange",
            "1 beginbfrange <10> <13> [<0041> <0042> <0043> <0044>] endbfrange",
            "%c\n2 beginbfrange <00> <0F> <0041> <20> <2F> <0061> endbfrange 1 beginbfchar <99> <0030> endbfchar",
            // The count limits the groups read; the next value is skipped.
            "1 beginbfchar <01> <0041> <02> <0042> 1 beginbfchar <03> <0043> endbfchar",
            // `true` and `false` end where they end.
            "truefalse1 beginbfchar <01> <0041> endbfchar",
            "(\\001) (\\003) 1 beginbfrange (\\001) (\\003) <0041> endbfrange",
            "<0000 01  00> <0000 0100> 1 beginbfrange <000000> <000100> <0041> endbfrange",
        ];
        for text in maps {
            let real = adobe_cmap_parser::get_unicode_map(text.as_bytes()).unwrap();
            assert_eq!(cmap(text).codes, real.len() as u64, "{text}");
        }
        let ranges = [
            "2 begincodespacerange <00> <7F> <8000> <FFFF> endcodespacerange",
            "1 begincidrange <0000> <FFFF> 0 endcidrange",
            "1 begincodespacerange <00> <FF> endcodespacerange 1 begincidrange <00> <FF> 1 endcidrange",
        ];
        for text in ranges {
            let real = adobe_cmap_parser::get_byte_mapping(text.as_bytes()).unwrap();
            assert_eq!(
                cmap(text).ranges,
                real.codespace.len() + real.cid.len(),
                "{text}"
            );
        }
        // Four billion codes from one range.
        let huge = "1 beginbfrange <00000000> <FFFFFFFF> <0041> endbfrange";
        assert_eq!(cmap(huge).codes, 1 << 32);
        // A range the function refuses inserts nothing after it.
        let bad = "2 beginbfrange <00> <01> /x <00> <FF> <0041> endbfrange";
        assert_eq!(cmap(bad).codes, 0);
    }

    /// Values inside arrays and dictionaries build the parser again: they
    /// cost more than values at the top level.
    #[test]
    fn parsing_work_is_counted_per_value() {
        let top = cmap(&"0 ".repeat(1000)).work;
        let nested = cmap(&format!("[{}]", "0 ".repeat(1000))).work;
        assert!(top >= 1000 * VALUE_WORK);
        assert!(nested >= 1000 * NESTED_VALUE_WORK);
    }
}

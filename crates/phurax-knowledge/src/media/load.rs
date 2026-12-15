//! What lopdf's loader does to a file before any check on the loaded
//! document can run, measured before it runs.
//!
//! `Document::load_mem` (lopdf 0.42) decodes cross-reference streams and
//! object streams (all filter stages, PNG predictor rows included), copies
//! every stream's data, follows `/Length` references (through object
//! streams, decoding them again at each lookup) and parses every object of
//! every object stream, with no limit of its own: a small file can make it
//! allocate gigabytes (the process aborts) or recurse until the stack
//! overflows. Searching the raw bytes for keywords cannot tell what it will
//! do (names may be written with `#xx` escapes, `stream` may be followed by
//! spaces, filters may be chained, the encrypted path ignores `/Type`).
//!
//! `preflight` therefore walks the file the way the loader will: the same
//! cross-reference chain (`startxref`, `/Prev`, `/XRefStm`), the same
//! entries, each object parsed by lopdf's own parser (so names are decoded
//! as the loader decodes them) but without letting it resolve references or
//! decode anything. Every decode the loader will do is done here first with
//! a bounded decoder, and every byte it will decode, copy or parse is
//! charged to the budget (`max_pdf_decompressed_bytes` for what streams
//! decompress to, `max_pdf_work_bytes` for all the work, repeats included).
//! Only a file whose load fits runs through `load_mem`; what does not, or
//! what the walk cannot follow, is refused.

use std::collections::{BTreeMap, HashMap, HashSet};

use pdf_extract::xref::{Xref, XrefEntry, XrefType};
use pdf_extract::{Dictionary, Document, Object, ObjectId, ObjectStream, Reader, Stream};

use super::{Refused, decode};

/// `/Length` references the loader may follow in a row (a stream's length
/// in another object is one; a longer chain is only found in hostile files,
/// and the loader follows it by recursion).
const MAX_LENGTH_HOPS: usize = 4;

/// Cross-reference sections (`/Prev` chain) of one file.
const MAX_XREF_SECTIONS: usize = 1024;

/// Bytes counted for parsing an object besides its text (its header, the
/// map entry it becomes).
const OBJECT_BYTES: usize = 64;

/// Bytes counted for each comment the parser reads besides its text: a
/// run of `%` lines costs lopdf's `space` about 15 times as much as the
/// same number of bytes of white space (measured against lopdf 0.42).
const COMMENT_BYTES: usize = 32;

/// What lopdf's parser builds is much larger than the text it reads: an
/// `Object` (`size_of` 120 bytes in lopdf 0.42) for each number or name of
/// two bytes, and nom's `many0` reserves room for four of them for every
/// array and every content stream operation. The sizes below were measured
/// against lopdf 0.42 (peak memory per parsed item, `parsed_size`).
const PARSED_OBJECT: usize = std::mem::size_of::<Object>();

/// A number, name, string or keyword: its `Object` and a small allocation.
const TOKEN_BYTES: usize = PARSED_OBJECT + 32;

/// An array (`[`: its `Object` plus room for four) or a dictionary (`<<`:
/// its map, which also starts with room for a few entries).
const CONTAINER_BYTES: usize = 6 * PARSED_OBJECT;

/// A content stream operation: its operator, its operand vector (room for
/// four) and its place in the list of operations.
const OPERATION_BYTES: usize = 5 * PARSED_OBJECT;

/// Bytes counted for each cross-reference entry (the loader's map and the
/// copies the preflight and the loader make of it).
const XREF_ENTRY_BYTES: usize = 64;

/// Cross-reference entries that may point at no object. lopdf logs an
/// error for each one at every load; a file with more is refused.
pub(super) const MAX_BROKEN_ENTRIES: usize = 4096;

/// How many references the loader follows to find a stream's length after
/// the load (`Document::dereference`).
const DEREF_LIMIT: usize = 128;

/// What the loader and the parser may still decode and do.
#[derive(Debug)]
pub(super) struct Budget {
    decompressed: usize,
    max_decompressed: usize,
    work: usize,
    max_work: usize,
    /// Cross-reference entries the loader will fail to read.
    broken: usize,
}

impl Budget {
    pub(super) fn new(max_decompressed: usize, max_work: usize) -> Self {
        Self {
            decompressed: 0,
            max_decompressed,
            work: 0,
            max_work,
            broken: 0,
        }
    }

    /// One more entry the loader fails to read (and logs).
    fn broken(&mut self) -> Result<(), Refused> {
        self.broken += 1;
        if self.broken > MAX_BROKEN_ENTRIES {
            return Err(unreadable(
                "too many cross-reference entries point at no object",
            ));
        }
        Ok(())
    }

    /// The work charged so far.
    pub(super) fn work(&self) -> usize {
        self.work
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Refused> {
        self.work = self.work.saturating_add(bytes);
        if self.work > self.max_work {
            return Err(Refused::Work(self.max_work));
        }
        Ok(())
    }

    /// Bytes a stream decompressed to, counted once per stream.
    fn decompressed(&mut self, bytes: usize) -> Result<(), Refused> {
        self.decompressed = self.decompressed.saturating_add(bytes);
        if self.decompressed > self.max_decompressed {
            return Err(Refused::Decompressed(self.max_decompressed));
        }
        Ok(())
    }

    /// The most a single decode may still produce.
    fn room(&self) -> usize {
        self.max_decompressed
            .saturating_sub(self.decompressed)
            .min(self.max_work.saturating_sub(self.work))
    }

    /// The refusal for a decode above `room`.
    fn over(&self) -> Refused {
        if self.max_decompressed.saturating_sub(self.decompressed)
            <= self.max_work.saturating_sub(self.work)
        {
            Refused::Decompressed(self.max_decompressed)
        } else {
            Refused::Work(self.max_work)
        }
    }

    /// Decodes `data` with the filters of `dict` within the budget, the
    /// cost charged as work; `first` also counts it as decompressed bytes.
    fn decode<'d>(
        &mut self,
        dict: &Dictionary,
        data: &'d [u8],
        first: bool,
    ) -> Result<Option<std::borrow::Cow<'d, [u8]>>, Refused> {
        let decoded = decode(dict, data, self.room()).ok_or_else(|| self.over())?;
        if first {
            self.decompressed(decoded.cost)?;
        }
        self.charge(decoded.cost)?;
        Ok(decoded.data)
    }
}

fn unreadable(why: &str) -> Refused {
    Refused::Unreadable(why.to_string())
}

/// Walks `bytes` as lopdf's loader will and charges what it does to
/// `budget`; refuses what does not fit or cannot be followed.
pub(super) fn preflight(bytes: &[u8], budget: &mut Budget) -> Result<(), Refused> {
    // The loader starts at the header wherever it is.
    let at = bytes.windows(5).position(|w| w == b"%PDF-").unwrap_or(0);
    let buf = &bytes[at..];
    let start = xref_start(buf).ok_or_else(|| unreadable("no startxref"))?;
    if start > buf.len() {
        return Err(unreadable("startxref after the end"));
    }
    let mut walk = Walk {
        buf,
        xref: Xref::new(0, XrefType::CrossReferenceTable),
        parsed: HashMap::new(),
        broken: HashMap::new(),
        extents: HashMap::new(),
        streams: HashMap::new(),
        containers: HashSet::new(),
    };

    // The cross-reference chain, as `Reader::read` follows it.
    let (mut xref, mut trailer) = walk.section(start, budget)?;
    let mut seen = HashSet::new();
    let mut prev = trailer.remove(b"Prev");
    while let Some(p) = prev.and_then(|o| o.as_i64().ok()) {
        if !seen.insert(p) {
            break;
        }
        if seen.len() > MAX_XREF_SECTIONS {
            return Err(unreadable("too many cross-reference sections"));
        }
        let p = usize::try_from(p)
            .ok()
            .filter(|&p| p <= buf.len())
            .ok_or_else(|| unreadable("/Prev outside the file"))?;
        let (prev_xref, prev_trailer) = walk.section(p, budget)?;
        xref.merge(prev_xref);
        if let Some(s) = trailer.remove(b"XRefStm").and_then(|o| o.as_i64().ok()) {
            let s = usize::try_from(s)
                .ok()
                .filter(|&s| s <= buf.len())
                .ok_or_else(|| unreadable("/XRefStm outside the file"))?;
            let (stm_xref, _) = walk.section(s, budget)?;
            xref.merge(stm_xref);
        }
        prev = prev_trailer.get(b"Prev").cloned().ok();
    }
    walk.containers = xref
        .entries
        .values()
        .filter_map(|e| match e {
            XrefEntry::Compressed { container, .. } => Some(*container),
            _ => None,
        })
        .collect();
    walk.xref = xref;

    if trailer.get(b"Encrypt").is_ok() {
        walk.encrypted(budget)
    } else {
        walk.plain(budget)
    }
}

/// `Reader::get_xref_start`: the number after the last `startxref` before
/// the last `%%EOF` in the final 512 bytes.
fn xref_start(buf: &[u8]) -> Option<usize> {
    fn rfind(buf: &[u8], pattern: &[u8], from: usize) -> Option<usize> {
        buf.get(from..)?
            .windows(pattern.len())
            .rposition(|w| w == pattern)
            .map(|p| p + from)
    }
    let seek = buf.len() - buf.len().min(512);
    let eof = rfind(buf, b"%%EOF", seek).filter(|&e| e > 25)?;
    let at = rfind(&buf[..eof], b"startxref", eof - 25)?;
    // "startxref" [" "] eol spaces integer spaces eol "%%EOF"
    let mut i = at + b"startxref".len();
    if buf.get(i) == Some(&b' ') {
        i += 1;
    }
    i = eol(buf, i)?;
    while buf.get(i) == Some(&b' ') {
        i += 1;
    }
    let digits = i + usize::from(matches!(buf.get(i), Some(b'+' | b'-')));
    let end = digits
        + buf[digits.min(buf.len())..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
    if end == digits {
        return None;
    }
    let n: i64 = std::str::from_utf8(&buf[i..end]).ok()?.parse().ok()?;
    let mut j = end;
    while buf.get(j) == Some(&b' ') {
        j += 1;
    }
    let j = eol(buf, j)?;
    if !buf[j..].starts_with(b"%%EOF") {
        return None;
    }
    // A negative number becomes a huge offset in the loader (refused).
    Some(usize::try_from(n).unwrap_or(usize::MAX))
}

/// The end of an end of line at `i`.
fn eol(buf: &[u8], i: usize) -> Option<usize> {
    match buf.get(i..)? {
        [b'\r', b'\n', ..] => Some(i + 2),
        [b'\n' | b'\r', ..] => Some(i + 1),
        _ => None,
    }
}

fn is_space(c: u8) -> bool {
    b" \t\n\r\0\x0C".contains(&c)
}

fn is_delimiter(c: u8) -> bool {
    b"()<>[]{}/%".contains(&c)
}

fn is_regular(c: u8) -> bool {
    !is_space(c) && !is_delimiter(c)
}

/// lopdf's `space`: white space and comments.
fn skip_space(buf: &[u8], mut i: usize) -> usize {
    loop {
        match buf.get(i) {
            Some(&c) if is_space(c) => i += 1,
            Some(b'%') => {
                let rest = &buf[i..];
                match rest.iter().position(|c| b"\r\n".contains(c)) {
                    Some(p) => i = eol(buf, i + p).unwrap_or(i + p),
                    // A comment without an end of line is not one.
                    None => return i,
                }
            }
            _ => return i,
        }
    }
}

/// An unsigned number at `i` and where it ends.
fn number<T: std::str::FromStr>(buf: &[u8], i: usize) -> Option<(T, usize)> {
    let n = buf
        .get(i..)?
        .iter()
        .take_while(|c| c.is_ascii_digit())
        .count();
    if n == 0 {
        return None;
    }
    let value = std::str::from_utf8(&buf[i..i + n]).ok()?.parse().ok()?;
    Some((value, i + n))
}

/// The id in the `N G obj` header at `at` and where the object starts.
fn header(buf: &[u8], at: usize) -> Option<(ObjectId, usize)> {
    let i = skip_space(buf, at);
    let (num, i) = number::<u32>(buf, i)?;
    let i = skip_space(buf, i);
    let (generation, i) = number::<u16>(buf, i)?;
    let i = skip_space(buf, i);
    buf.get(i..)?
        .starts_with(b"obj")
        .then_some(((num, generation), i + 3))
}

/// Where the digits at `i` end.
fn digits_end(buf: &[u8], i: usize) -> usize {
    i + buf
        .get(i..)
        .map_or(0, |b| b.iter().take_while(|c| c.is_ascii_digit()).count())
}

/// Where lopdf's `space` at `i` stops, and how far it reads: a comment
/// without an end of line ends it, but only after it was read to the end
/// of `buf`.
fn space_reach(buf: &[u8], i: usize) -> (usize, usize) {
    let stop = skip_space(buf, i);
    let reach = if buf.get(stop) == Some(&b'%') {
        buf.len()
    } else {
        stop
    };
    (stop, reach)
}

/// What lopdf's parser pays to read `buf[from..to]` once: every byte, each
/// comment more (`COMMENT_BYTES`).
fn scan_cost(buf: &[u8], from: usize, to: usize) -> usize {
    let span = buf.get(from..to.min(buf.len())).unwrap_or(&[]);
    let comments = span.iter().filter(|&&c| c == b'%').count();
    span.len()
        .saturating_add(comments.saturating_mul(COMMENT_BYTES))
}

/// How far lopdf's parser reads trying the `N G obj` header at `at`
/// (`space`, a number, `space`, a number, `space`, `obj`), whether it
/// succeeds or not: runs of white space, comments or digits before it
/// fails are read at every try.
fn header_reach(buf: &[u8], at: usize) -> usize {
    let (i, reach) = space_reach(buf, at);
    let d = digits_end(buf, i);
    if d == i {
        return reach.max(i + 1).min(buf.len());
    }
    let (j, reach) = space_reach(buf, d);
    let e = digits_end(buf, j);
    if e == j {
        return reach.max(j + 1).min(buf.len());
    }
    let (k, reach) = space_reach(buf, e);
    reach.max(k + 3).min(buf.len())
}

/// What one try of the header at `at` costs the parser.
fn header_cost(buf: &[u8], at: usize) -> usize {
    scan_cost(buf, at, header_reach(buf, at)).saturating_add(OBJECT_BYTES)
}

/// What lopdf's parser pays after an object that ends at `end`, at every
/// parse: the white space and comments after it (read twice: an integer is
/// first tried as `N G R`, which also reads on over a second number and the
/// space after it), then `endobj` and the space after that.
fn tail_cost(buf: &[u8], end: usize) -> usize {
    let (e, mut reach) = space_reach(buf, end);
    let mut ends = vec![e];
    let d = digits_end(buf, e);
    if d > e {
        let (f, r) = space_reach(buf, d);
        reach = reach.max(r);
        if buf.get(f) == Some(&b'R') {
            let (g, r) = space_reach(buf, f + 1);
            reach = reach.max(r);
            ends.push(g);
        }
    }
    for e in ends {
        if buf.get(e..).is_some_and(|b| b.starts_with(b"endobj")) {
            reach = reach.max(space_reach(buf, e + b"endobj".len()).1);
        }
    }
    scan_cost(buf, end, reach).saturating_mul(2)
}

/// Where the data of the stream whose dictionary starts at `body` starts
/// (`dictionary`, `space`, `stream`, spaces or tabs, an end of line).
fn stream_start(buf: &[u8], body: usize) -> Option<usize> {
    let (end, _) = object_span(buf, body);
    let i = skip_space(buf, end);
    if !buf.get(i..)?.starts_with(b"stream") {
        return None;
    }
    let mut i = i + b"stream".len();
    while matches!(buf.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    eol(buf, i)
}

/// What lopdf's parser pays after a stream's data of `len` bytes at
/// `start` (an end of line, `endstream`, then as after any object).
fn stream_tail_cost(buf: &[u8], start: usize, len: usize) -> usize {
    let end = start.saturating_add(len);
    let e = eol(buf, end).unwrap_or(end);
    if buf.get(e..).is_some_and(|b| b.starts_with(b"endstream")) {
        tail_cost(buf, e + b"endstream".len())
    } else {
        // Not where the parser ends it: whatever it reads, never more
        // than the rest of the file.
        scan_cost(buf, end, buf.len()).saturating_mul(2)
    }
}

/// The end of the direct object at `start`, never before where lopdf's
/// parser stops reading it (unterminated: the end of `buf`).
pub(super) fn object_end(buf: &[u8], start: usize) -> usize {
    match object_span(buf, start) {
        // A name, number or keyword; `N G R` spans three tokens.
        (end, true) => (end + 32).min(buf.len()),
        (end, false) => end,
    }
}

/// Where the direct object at `start` ends (its first token for a number,
/// name or keyword: `true`), never before where lopdf's parser stops
/// reading it (unterminated: the end of `buf`).
fn object_span(buf: &[u8], start: usize) -> (usize, bool) {
    let len = buf.len();
    let mut depth = 0usize;
    let mut i = start;
    while i < len {
        match buf[i] {
            b'%' => {
                while i < len && !b"\r\n".contains(&buf[i]) {
                    i += 1;
                }
            }
            b'(' => {
                let mut parens = 0usize;
                while i < len {
                    match buf[i] {
                        b'\\' => i += 1,
                        b'(' => parens += 1,
                        b')' => {
                            parens -= 1;
                            if parens == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                i = (i + 1).min(len);
                if depth == 0 {
                    return (i, false);
                }
            }
            b'<' if buf.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'<' => {
                i = buf[i..]
                    .iter()
                    .position(|&c| c == b'>')
                    .map_or(len, |p| i + p + 1);
                if depth == 0 {
                    return (i, false);
                }
            }
            b'>' if buf.get(i + 1) == Some(&b'>') && depth > 0 => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return (i, false);
                }
            }
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' if depth > 0 => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return (i, false);
                }
            }
            c if is_space(c) => i += 1,
            _ => {
                i += 1;
                while i < len && is_regular(buf[i]) {
                    i += 1;
                }
                if depth == 0 {
                    return (i, true);
                }
            }
        }
    }
    (len, false)
}

/// What the loader keeps of an object, for `/Length` lookups.
#[derive(Clone, Copy, Debug)]
enum Value {
    Int(i64),
    Ref(ObjectId),
    /// A stream whose `/Length` (this reference) the parser could not
    /// resolve: no data, and where its data starts. `read_stream_content`
    /// copies data from there for it.
    Unread(ObjectId, usize),
    Other,
}

impl Value {
    fn of(object: &Object) -> Self {
        match object {
            Object::Integer(n) => Value::Int(*n),
            Object::Reference(r) => Value::Ref(*r),
            _ => Value::Other,
        }
    }
}

/// A stream as the loader's parser reads it at its offset.
struct StreamInfo {
    dict: Dictionary,
    /// Its data, when its `/Length` is direct (kept only for streams the
    /// loader decodes: object streams).
    data: Option<Vec<u8>>,
    /// Its data's length, when its `/Length` is direct.
    len: Option<usize>,
    /// Its `/Length` reference, resolved while the loader parses.
    length_ref: Option<ObjectId>,
    /// Where its data starts, when its `/Length` is a reference.
    start: Option<usize>,
}

/// An object as the loader's parser reads it at its offset.
struct Parsed {
    id: ObjectId,
    value: Value,
    stream: Option<StreamInfo>,
    /// What parsing it costs the parser, at every parse: the bytes of its
    /// text it reads (its data excluded when the length is a reference),
    /// the white space and comments around it, what it builds.
    text: usize,
    /// What reading only its header costs (a lookup that expects another
    /// id stops there).
    head: usize,
}

/// A stream's data as the loader parses it.
struct Data {
    /// What finding its length costs.
    cost: usize,
    /// The bytes it gets.
    len: usize,
    state: State,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// A stream with its data.
    Stream,
    /// A stream without data (its length not found while parsing).
    Unresolved,
    /// Not read as a stream.
    NotStream,
}

/// An object stream: what each use costs, the objects it holds.
struct Objects {
    cost: usize,
    values: BTreeMap<ObjectId, Value>,
    /// `ObjectStream::new` fails on it (data, but no valid index): the
    /// loader leaves the object stream itself out of the document.
    dropped: bool,
}

struct Walk<'a> {
    buf: &'a [u8],
    xref: Xref,
    /// Objects by offset (`None`: the parser fails there).
    parsed: HashMap<usize, Option<Parsed>>,
    /// What trying to parse an object costs where the parser fails.
    broken: HashMap<usize, usize>,
    /// Raw object extents by offset (encrypted files; `Err`: what the
    /// loader reads before it fails there).
    extents: HashMap<usize, Result<(ObjectId, usize), usize>>,
    /// Object streams by offset.
    streams: HashMap<usize, Objects>,
    /// Object numbers named as containers by compressed entries.
    containers: HashSet<u32>,
}

impl Walk<'_> {
    /// One cross-reference section at `at`: a table and its trailer, or a
    /// cross-reference stream (`parser::xref_and_trailer`).
    fn section(&mut self, at: usize, budget: &mut Budget) -> Result<(Xref, Dictionary), Refused> {
        if let Some(table) = self.table(at, budget)? {
            return Ok(table);
        }
        // While the chain is read, the loader resolves no reference: a
        // stream with an indirect `/Length` has no data.
        let (_, object, _) = self
            .parse(at, budget)?
            .map_err(|_| unreadable("no cross-reference section at startxref"))?;
        let Object::Stream(stream) = object else {
            return Err(unreadable("the cross-reference section is not a stream"));
        };
        let data = budget
            .decode(&stream.dict, &stream.content, true)?
            .ok_or_else(|| unreadable("the cross-reference stream does not decode"))?;
        // `decode_xref_stream` allocates each field's width and loops over
        // `/Index` until the data ends: each entry must read a byte.
        let widths: Vec<i64> = stream
            .dict
            .get(b"W")
            .and_then(Object::as_array)
            .map(|w| w.iter().filter_map(|n| n.as_i64().ok()).collect())
            .map_err(|_| unreadable("cross-reference stream without /W"))?;
        if widths.len() < 3
            || widths.iter().any(|w| !(0..=8).contains(w))
            || widths[..3].iter().sum::<i64>() == 0
            || (widths[0] == 0 && widths[1] + widths[2] == 0)
        {
            return Err(unreadable("cross-reference stream with invalid /W"));
        }
        let mut dict = stream.dict.clone();
        dict.remove(b"Filter");
        dict.remove(b"DecodeParms");
        // Each entry reads `W` bytes (one at least) and becomes a map entry
        // here and in the loader.
        let width = usize::try_from(widths[..3].iter().sum::<i64>())
            .unwrap_or(1)
            .max(1);
        budget.charge(data.len())?;
        budget.charge((data.len() / width).saturating_mul(XREF_ENTRY_BYTES))?;
        pdf_extract::xref::decode_xref_stream(Stream::new(dict, data.into_owned()))
            .map_err(|e| Refused::Unreadable(e.to_string()))
    }

    /// A cross-reference table and its trailer at `at` (`None`: not one).
    fn table(&self, at: usize, budget: &mut Budget) -> Result<Option<(Xref, Dictionary)>, Refused> {
        let buf = self.buf;
        if !buf[at..].starts_with(b"xref") {
            return Ok(None);
        }
        let mut i = at + 4;
        if buf.get(i) == Some(&b' ') {
            i += 1;
        }
        let Some(mut i) = eol(buf, i) else {
            return Ok(None);
        };
        let mut xref = Xref::new(0, XrefType::CrossReferenceTable);
        let mut sections = 0;
        // Sections: "start count" [" "] eol, then entries.
        while let Some((first, j)) = number::<usize>(buf, i) {
            if buf.get(j) != Some(&b' ') {
                break;
            }
            let Some((_count, mut j)) = number::<u32>(buf, j + 1) else {
                break;
            };
            if buf.get(j) == Some(&b' ') {
                j += 1;
            }
            let Some(mut j) = eol(buf, j) else {
                break;
            };
            sections += 1;
            let mut index = 0usize;
            // "offset generation n|f" then " \r", " \n" or "\r\n".
            while let Some((offset, k)) = number::<u32>(buf, j) {
                let Some((generation, k)) = (buf.get(k) == Some(&b' '))
                    .then(|| number::<u32>(buf, k + 1))
                    .flatten()
                else {
                    break;
                };
                if buf.get(k) != Some(&b' ') {
                    break;
                }
                let Some(&kind @ (b'n' | b'f')) = buf.get(k + 1) else {
                    break;
                };
                let end = match buf.get(k + 2..k + 4) {
                    Some(b" \r" | b" \n" | b"\r\n") => k + 4,
                    _ => break,
                };
                if kind == b'n'
                    && let Ok(generation) = u16::try_from(generation)
                {
                    let id = first.wrapping_add(index) as u32;
                    budget.charge(XREF_ENTRY_BYTES)?;
                    xref.insert(id, XrefEntry::Normal { offset, generation });
                }
                index += 1;
                j = end;
            }
            i = j;
        }
        if sections == 0 {
            return Ok(None);
        }
        let i = skip_space(buf, i);
        if !buf[i..].starts_with(b"trailer") {
            return Ok(None);
        }
        let d = skip_space(buf, i + b"trailer".len());
        let end = object_end(buf, d);
        budget.charge(end.saturating_sub(at))?;
        budget.charge(object_size(buf, d, end))?;
        // The trailer parsed by lopdf's own parser (names decoded as the
        // loader decodes them).
        let mut text = b"1 0 obj\n".to_vec();
        text.extend_from_slice(&buf[d..end]);
        text.extend_from_slice(b"\nendobj\n");
        let trailer = match parse_alone(&text, (1, 0), 0) {
            Some(Object::Dictionary(d)) => d,
            _ => return Err(unreadable("the trailer does not parse")),
        };
        // The loader fails on a trailer without /Size.
        trailer
            .get(b"Size")
            .and_then(Object::as_i64)
            .map_err(|_| unreadable("trailer without /Size"))?;
        Ok(Some((xref, trailer)))
    }

    /// The object at `at` parsed by lopdf without resolving references,
    /// and what parsing it costs (its text, what the parser builds of it,
    /// its data), charged before lopdf parses it. `Err`: no object there,
    /// with what the attempt costs.
    ///
    /// Everything lopdf reads at each parse is in the cost, the runs of
    /// white space, comments or digits before a header that fails and
    /// after an object included: the loader parses an offset again for
    /// every entry and every `/Length` lookup that names it, and reads
    /// those runs again each time.
    fn parse(
        &self,
        at: usize,
        budget: &mut Budget,
    ) -> Result<Result<(ObjectId, Object, usize), usize>, Refused> {
        let head = header_cost(self.buf, at);
        let Some((id, body)) = header(self.buf, at) else {
            budget.charge(head)?;
            return Ok(Err(head));
        };
        let body = skip_space(self.buf, body);
        let end = object_end(self.buf, body);
        let text = scan_cost(self.buf, at, end)
            .saturating_add(OBJECT_BYTES)
            .saturating_add(object_size(self.buf, body, end));
        budget.charge(text)?;
        let Some(object) = parse_alone(self.buf, id, at) else {
            return Ok(Err(text));
        };
        let (data, tail) = match &object {
            // Its data, then what follows `endstream`.
            Object::Stream(s) if s.start_position.is_none() => (
                s.content.len(),
                stream_start(self.buf, body).map_or_else(
                    || scan_cost(self.buf, body, self.buf.len()).saturating_mul(2),
                    |start| stream_tail_cost(self.buf, start, s.content.len()),
                ),
            ),
            // Its /Length found only by the loader: `stream_data`.
            Object::Stream(_) => (0, 0),
            _ => (0, tail_cost(self.buf, object_span(self.buf, body).0)),
        };
        budget.charge(data)?;
        budget.charge(tail)?;
        Ok(Ok((
            id,
            object,
            text.saturating_add(data).saturating_add(tail),
        )))
    }

    /// The object at `at`, parsed once (`None`: no object there; what the
    /// attempt costs is in `broken`).
    fn parsed(&mut self, at: usize, budget: &mut Budget) -> Result<Option<&Parsed>, Refused> {
        if !self.parsed.contains_key(&at) {
            let parsed = match self.parse(at, budget)? {
                Ok(parsed) => Some(parsed),
                Err(cost) => {
                    self.broken.insert(at, cost);
                    None
                }
            };
            let parsed = parsed.map(|(id, object, text)| {
                let value = Value::of(&object);
                let stream = match object {
                    Object::Stream(s) => {
                        let length_ref = s.dict.get(b"Length").and_then(Object::as_reference).ok();
                        let keep = s.dict.has_type(b"ObjStm") || self.containers.contains(&id.0);
                        Some(match (s.start_position, length_ref) {
                            // The parser could not resolve its /Length.
                            (Some(start), Some(r)) if s.content.is_empty() => StreamInfo {
                                dict: s.dict,
                                data: None,
                                len: None,
                                length_ref: Some(r),
                                start: Some(start),
                            },
                            _ => StreamInfo {
                                len: Some(s.content.len()),
                                data: keep.then_some(s.content),
                                dict: s.dict,
                                length_ref: None,
                                start: None,
                            },
                        })
                    }
                    _ => None,
                };
                Parsed {
                    id,
                    value,
                    stream,
                    text,
                    head: header_cost(self.buf, at),
                }
            });
            self.parsed.insert(at, parsed);
        }
        Ok(self.parsed[&at].as_ref())
    }

    /// What the parser pays to fail on the object at `at` (parsed before).
    fn broken_cost(&self, at: usize) -> usize {
        self.broken.get(&at).copied().unwrap_or(OBJECT_BYTES)
    }

    /// What the loader pays to look up object `id` while it parses (a
    /// stream's `/Length`), and the integer it finds.
    fn lookup(
        &mut self,
        id: ObjectId,
        hops: usize,
        budget: &mut Budget,
    ) -> Result<(usize, Option<i64>), Refused> {
        if hops > MAX_LENGTH_HOPS {
            return Err(unreadable("/Length references nest too deep"));
        }
        match self.xref.get(id.0).cloned() {
            Some(XrefEntry::Normal { offset, generation }) if generation == id.1 => {
                let at = offset as usize;
                // A target the parser fails on, or whose header names
                // another object, is parsed again (as far as it fails) at
                // every lookup.
                let (pid, value, text, head) = match self.parsed(at, budget)? {
                    Some(p) => (p.id, p.value, p.text, p.head),
                    None => return Ok((self.broken_cost(at), None)),
                };
                if pid != id {
                    return Ok((head, None));
                }
                let data = self.stream_data(at, hops + 1, budget)?;
                // Parsed, and decrypted in an encrypted file.
                let cost = text
                    .saturating_add(data.cost)
                    .saturating_add(data.len.saturating_mul(2));
                Ok((
                    cost,
                    if let Value::Int(n) = value {
                        Some(n)
                    } else {
                        None
                    },
                ))
            }
            Some(XrefEntry::Compressed { container, .. }) => {
                let at = match self.xref.get(container) {
                    Some(XrefEntry::Normal {
                        offset,
                        generation: 0,
                    }) => *offset as usize,
                    // The loader looks a compressed container up in its own
                    // container, again and again if they name each other.
                    Some(XrefEntry::Compressed { .. }) => {
                        return Err(unreadable("an object stream inside an object stream"));
                    }
                    _ => return Ok((OBJECT_BYTES, None)),
                };
                let text = match self.parsed(at, budget)? {
                    Some(p) if p.id == (container, 0) && p.stream.is_some() => p.text,
                    Some(p) if p.id != (container, 0) => return Ok((p.head, None)),
                    Some(p) => return Ok((p.text, None)),
                    None => return Ok((self.broken_cost(at), None)),
                };
                let data = self.stream_data(at, hops + 1, budget)?;
                if data.state != State::Stream {
                    return Ok((text.saturating_add(data.cost), None));
                }
                let objects = self.objects(at, hops + 1, budget)?;
                // Parsed, copied, decoded and all its objects parsed again
                // at every lookup.
                let cost = text
                    .saturating_add(data.cost)
                    .saturating_add(data.len.saturating_mul(2))
                    .saturating_add(objects.cost);
                let value = objects.values.get(&id).and_then(|v| match v {
                    Value::Int(n) => Some(*n),
                    _ => None,
                });
                Ok((cost, value))
            }
            _ => Ok((OBJECT_BYTES, None)),
        }
    }

    /// The data the loader gives the stream at `at` while it parses (its
    /// `/Length` resolved).
    fn stream_data(
        &mut self,
        at: usize,
        hops: usize,
        budget: &mut Budget,
    ) -> Result<Data, Refused> {
        let Some(info) = self
            .parsed
            .get(&at)
            .and_then(|p| p.as_ref()?.stream.as_ref())
        else {
            return Ok(Data {
                cost: 0,
                len: 0,
                state: State::NotStream,
            });
        };
        let (Some(target), Some(start)) = (info.length_ref, info.start) else {
            return Ok(Data {
                cost: 0,
                len: info.len.unwrap_or(0),
                state: State::Stream,
            });
        };
        let (cost, value) = self.lookup(target, hops, budget)?;
        let Some(n) = value else {
            // The parser goes on reading space where the data starts.
            return Ok(Data {
                cost: cost.saturating_add(tail_cost(self.buf, start)),
                len: 0,
                state: State::Unresolved,
            });
        };
        // A negative length fails the object; data not followed by
        // `endstream` makes it a dictionary.
        let fits = usize::try_from(n).ok().filter(|&n| {
            let end = start.saturating_add(n);
            end <= self.buf.len() && {
                let e = eol(self.buf, end).unwrap_or(end);
                self.buf[e..].starts_with(b"endstream")
            }
        });
        Ok(match fits {
            Some(len) => Data {
                cost: cost.saturating_add(stream_tail_cost(self.buf, start, len)),
                len,
                state: State::Stream,
            },
            None => Data {
                cost,
                len: 0,
                state: State::NotStream,
            },
        })
    }

    /// The bytes of the stream at `at` the loader decodes (`len`: its
    /// resolved length).
    fn raw_data(&self, at: usize, len: usize) -> &[u8] {
        let Some(info) = self
            .parsed
            .get(&at)
            .and_then(|p| p.as_ref()?.stream.as_ref())
        else {
            return &[];
        };
        match (&info.data, info.start) {
            (Some(data), _) => data,
            (None, Some(start)) => self
                .buf
                .get(start..start.saturating_add(len))
                .unwrap_or(&[]),
            _ => &[],
        }
    }

    /// The object stream at `at` (`ObjectStream::new`): decoded within the
    /// budget, what parsing its objects costs counted before lopdf parses
    /// them; what each use costs and the objects it holds.
    fn objects(
        &mut self,
        at: usize,
        hops: usize,
        budget: &mut Budget,
    ) -> Result<&Objects, Refused> {
        if !self.streams.contains_key(&at) {
            let data = self.stream_data(at, hops, budget)?;
            let len = if data.state == State::Stream {
                data.len
            } else {
                0
            };
            let dict = self
                .parsed
                .get(&at)
                .and_then(|p| p.as_ref()?.stream.as_ref())
                .map(|i| i.dict.clone())
                .ok_or_else(|| unreadable("an object stream is not a stream"))?;
            let raw = if len == 0 {
                &[][..]
            } else {
                self.raw_data(at, len)
            };
            let before = budget.work();
            // The loader keeps the raw data when a filter fails.
            let decoded = budget.decode(&dict, raw, true)?;
            let content: &[u8] = decoded.as_deref().unwrap_or(raw);
            let index = index_cost(&dict, content, budget)?;
            let dropped = index.is_none() && !content.is_empty();
            let values = match index {
                None => BTreeMap::new(),
                Some(_) => {
                    let mut plain = dict.clone();
                    plain.remove(b"Filter");
                    plain.remove(b"DecodeParms");
                    let mut stream = Stream::new(plain, content.to_vec());
                    ObjectStream::new(&mut stream)
                        .map(|s| {
                            s.objects
                                .iter()
                                .map(|(id, o)| (*id, Value::of(o)))
                                .collect()
                        })
                        .unwrap_or_default()
                }
            };
            let cost = budget.work().saturating_sub(before);
            self.streams.insert(
                at,
                Objects {
                    cost,
                    values,
                    dropped,
                },
            );
        }
        Ok(&self.streams[&at])
    }

    /// `load_objects_raw`: every entry parsed (its `/Length` resolved),
    /// object streams decoded and parsed, streams without data copied
    /// again after the load.
    ///
    /// Objects are kept by the number in their header, not by their entry:
    /// of several entries whose objects have one number, the loader keeps
    /// the last one it loads (an object stream it cannot read is not
    /// loaded and replaces nothing), and for every entry whose stream had
    /// no data it copies the data of the object kept under that number
    /// (`read_stream_content` reads `/Length` and start from
    /// `get_object(id)`). Both are mirrored here, so that 64 entries of one
    /// number cost 64 copies of the kept stream's data (V-S07).
    fn plain(&mut self, budget: &mut Budget) -> Result<(), Refused> {
        let entries: Vec<(u32, XrefEntry)> = self
            .xref
            .entries
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let owner: HashMap<u32, u32> = entries
            .iter()
            .filter_map(|(k, e)| match e {
                XrefEntry::Compressed { container, .. } => Some((*k, *container)),
                _ => None,
            })
            .collect();
        let mut values: HashMap<ObjectId, Value> = HashMap::new();
        let mut from_streams: Vec<(ObjectId, Value)> = Vec::new();
        // The numbers of the streams loaded without data, once per entry.
        let mut empty: Vec<ObjectId> = Vec::new();
        let mut measured = HashSet::new();
        for (_, entry) in entries {
            let XrefEntry::Normal { offset, .. } = entry else {
                continue;
            };
            let at = offset as usize;
            let Some((id, value, text, stream)) = self
                .parsed(at, budget)?
                .map(|p| (p.id, p.value, p.text, p.stream.is_some()))
            else {
                // The loader tries (and logs) it for every entry.
                budget.charge(self.broken_cost(at))?;
                budget.broken()?;
                continue;
            };
            budget.charge(text)?;
            if !stream {
                values.insert(id, value);
                continue;
            }
            let data = self.stream_data(at, 1, budget)?;
            budget.charge(data.cost.saturating_add(data.len))?;
            if data.state == State::NotStream {
                values.insert(id, Value::Other);
                continue;
            }
            let Some((objstm, start, length_ref)) = self.parsed[&at]
                .as_ref()
                .and_then(|p| p.stream.as_ref())
                .map(|i| (i.dict.has_type(b"ObjStm"), i.start, i.length_ref))
            else {
                values.insert(id, Value::Other);
                continue;
            };
            // What `get_object(id)` finds after the load, if this entry is
            // the last of its number.
            let kept = match (data.state, start, length_ref) {
                (State::Unresolved, Some(start), Some(r)) => Value::Unread(r, start),
                _ => Value::Other,
            };
            if objstm {
                if data.state == State::Unresolved {
                    // No data: no objects, but the (empty) stream is kept.
                    values.insert(id, kept);
                    continue;
                }
                let first = measured.insert(at);
                let objects = self.objects(at, 1, budget)?;
                let (cost, dropped) = (objects.cost, objects.dropped);
                from_streams.extend(
                    objects
                        .values
                        .iter()
                        .filter(|(oid, _)| owner.get(&oid.0).is_none_or(|&c| c == id.0))
                        .map(|(k, v)| (*k, *v)),
                );
                // Measuring it charged its first decode.
                if !first {
                    budget.charge(cost)?;
                }
                if !dropped {
                    values.insert(id, kept);
                }
                continue;
            }
            values.insert(id, kept);
            if data.state == State::Unresolved || data.len == 0 {
                empty.push(id);
            }
        }
        for (id, value) in from_streams {
            values.entry(id).or_insert(value);
        }
        // `read_stream_content`, once for every stream loaded without
        // data: the stream kept under its number (through references, as
        // `get_object` follows them) gets its /Length from the loaded
        // objects and that many bytes copied from where its data starts.
        let deref = |mut value: Value| {
            for _ in 0..=DEREF_LIMIT {
                match value {
                    Value::Ref(r) => value = values.get(&r).copied().unwrap_or(Value::Other),
                    _ => break,
                }
            }
            value
        };
        for id in empty {
            let Value::Unread(length, start) = deref(Value::Ref(id)) else {
                continue;
            };
            if let Value::Int(n) = deref(Value::Ref(length))
                && let Ok(n) = usize::try_from(n)
                && start.saturating_add(n) <= self.buf.len()
            {
                budget.charge(n)?;
            }
        }
        Ok(())
    }

    /// `load_encrypted_document`: every entry's raw bytes copied, parsed
    /// (its `/Length` resolved) and decrypted. Compressed objects are
    /// refused: the loader decrypts and decodes every container they name,
    /// whatever its `/Type`, before anything can measure it.
    fn encrypted(&mut self, budget: &mut Budget) -> Result<(), Refused> {
        if self.xref.entries.values().any(XrefEntry::is_compressed) {
            return Err(Refused::EncryptedObjectStreams);
        }
        let offsets: Vec<usize> = self
            .xref
            .entries
            .values()
            .filter_map(|e| match e {
                XrefEntry::Normal { offset, .. } => Some(*offset as usize),
                _ => None,
            })
            .collect();
        let mut raw: BTreeMap<ObjectId, usize> = BTreeMap::new();
        for at in offsets {
            let extent = *self
                .extents
                .entry(at)
                .or_insert_with(|| raw_extent(self.buf, at));
            budget.charge(OBJECT_BYTES)?;
            match extent {
                Ok((id, len)) => {
                    budget.charge(len)?;
                    raw.insert(id, at);
                }
                Err(read) => {
                    budget.charge(read)?;
                    budget.broken()?;
                }
            }
        }
        for (_, at) in raw {
            let len = self.extents[&at].map_or(0, |e| e.1);
            // Parsed and decrypted.
            budget.charge(len.saturating_mul(2))?;
            if self.parsed(at, budget)?.is_some_and(|p| p.stream.is_some()) {
                let data = self.stream_data(at, 1, budget)?;
                budget.charge(data.cost)?;
            }
        }
        Ok(())
    }
}

/// `Reader::extract_raw_object`: the header's id and the bytes up to the
/// first `endobj` after it; `Err`: no header, with the bytes read before
/// the loader gives up (read again for every entry).
fn raw_extent(buf: &[u8], at: usize) -> Result<(ObjectId, usize), usize> {
    let Some(slice) = buf.get(at..) else {
        return Err(0);
    };
    let skip = |mut i: usize| {
        while i < slice.len() && slice[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let digits = |i: usize| i + slice[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    fn parse<T: std::str::FromStr>(digits: &[u8]) -> Option<T> {
        std::str::from_utf8(digits).ok()?.parse().ok()
    }
    let i = skip(0);
    let j = digits(i);
    let num: u32 = parse(&slice[i..j]).ok_or(j)?;
    let i = skip(j);
    let j = digits(i);
    let generation: u16 = parse(&slice[i..j]).ok_or(j)?;
    let i = skip(j);
    if !slice[i..].starts_with(b"obj") {
        return Err(i);
    }
    let body = i + 3;
    let end = slice[body..]
        .windows(6)
        .position(|w| w == b"endobj")
        .map_or(slice.len(), |p| body + p + 6);
    Ok(((num, generation), end))
}

/// At most what lopdf's parser builds of the direct object at `start` that
/// ends at `end` (see `object_end`): an array or a dictionary is all it
/// holds; anything else is one object (`N G R` included).
fn object_size(buf: &[u8], start: usize, end: usize) -> usize {
    match buf.get(start..end) {
        Some(text @ ([b'[', ..] | [b'<', b'<', ..])) => parsed_size(text, false),
        _ => TOKEN_BYTES,
    }
}

/// At most the bytes lopdf's parser allocates for the objects it builds
/// from `text` (`content`: a content stream, whose operators become
/// operations).
///
/// Every place an object can start is counted: digits, signs and dots,
/// `/`, `(`, `<`, `[` and letters (operators, `true`, `false`, `null`,
/// `R`). Object text (bounded by `object_end`) is counted whole, inside
/// strings and comments too, where the parser builds nothing. A content
/// stream is parsed until the first byte no operation can start with (the
/// data of an image XObject, which the parser also reads as content, ends
/// it at once): strings and comments are skipped as the parser skips them
/// and the count stops there. After an inline image (`BI`), whose data the
/// parser skips by a length the count does not know, everything is
/// counted, so the count is never lower than what the parser builds,
/// whichever way it reads the text.
pub(super) fn parsed_size(text: &[u8], content: bool) -> usize {
    let len = text.len();
    let mut size = 0usize;
    // Count everything (no string, comment or end is trusted).
    let mut whole = !content;
    let mut i = 0;
    while i < len {
        match text[i] {
            b'[' => {
                size = size.saturating_add(CONTAINER_BYTES);
                i += 1;
            }
            b'<' if text.get(i + 1) == Some(&b'<') => {
                size = size.saturating_add(CONTAINER_BYTES);
                i += 2;
            }
            b'<' => {
                // A hex string: the parser stops at anything but hex
                // digits and white space.
                size = size.saturating_add(TOKEN_BYTES);
                i += 1;
                while i < len && (text[i].is_ascii_hexdigit() || is_space(text[i])) {
                    i += 1;
                }
            }
            b'(' => {
                size = size.saturating_add(TOKEN_BYTES);
                i = if whole { i + 1 } else { string_end(text, i) };
            }
            b'%' if !whole => {
                while i < len && !b"\r\n".contains(&text[i]) {
                    i += 1;
                }
            }
            b'/' => {
                // A name takes all regular characters (or stops the parser).
                size = size.saturating_add(TOKEN_BYTES);
                i += 1;
                while i < len && is_regular(text[i]) {
                    i += 1;
                }
            }
            c if starts_token(c) => {
                let run = i;
                while i < len && starts_token(text[i]) {
                    i += 1;
                }
                let run = &text[run..i];
                if content && run.starts_with(b"BI") {
                    whole = true;
                }
                size = size.saturating_add(run_size(run, content));
            }
            // White space and closing delimiters (the parser may stop at
            // them: counting on is never less).
            c if is_space(c) || b")]>{}%".contains(&c) => i += 1,
            // No object starts here: the content parser stops.
            _ if !whole => break,
            _ => i += 1,
        }
    }
    size
}

/// Bytes a number, keyword or operator can be made of.
fn starts_token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"+-.*'\"".contains(&c)
}

/// The end of the literal string at `start` (`(`), as the parser reads
/// it: nested parentheses, a backslash escaping the next byte; unterminated:
/// the end of `text`.
fn string_end(text: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < text.len() {
        match text[i] {
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    text.len()
}

/// The objects lopdf reads from number and keyword characters without a
/// separator: `null`, `true`, `false`, numbers (`1-1.5.5` is three) and
/// operators (in content: operations).
fn run_size(run: &[u8], content: bool) -> usize {
    let operator = if content {
        OPERATION_BYTES
    } else {
        TOKEN_BYTES
    };
    let digits = |from: usize| {
        run[from.min(run.len())..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let mut size = 0usize;
    let mut i = 0;
    while i < run.len() {
        let rest = &run[i..];
        if rest.starts_with(b"null") || rest.starts_with(b"true") {
            size = size.saturating_add(TOKEN_BYTES);
            i += 4;
            continue;
        }
        if rest.starts_with(b"false") {
            size = size.saturating_add(TOKEN_BYTES);
            i += 5;
            continue;
        }
        // sign? (digits ('.' digits*)? | '.' digits+), as lopdf's `real`
        // and `integer`.
        let sign = usize::from(matches!(rest[0], b'+' | b'-'));
        let whole = digits(i + sign);
        let number = if whole > 0 {
            let mut n = sign + whole;
            if rest.get(n) == Some(&b'.') {
                n += 1 + digits(i + n + 1);
            }
            n
        } else if rest.get(sign) == Some(&b'.') && digits(i + sign + 1) > 0 {
            sign + 1 + digits(i + sign + 1)
        } else {
            0
        };
        if number > 0 {
            size = size.saturating_add(TOKEN_BYTES);
            i += number;
            continue;
        }
        // An operator (or a lone sign or dot, where the parser stops).
        let word = rest
            .iter()
            .take_while(|c| c.is_ascii_alphabetic() || b"*'\"".contains(c))
            .count();
        size = size.saturating_add(operator);
        i += word.max(1);
    }
    size
}

/// The object at `at` in `buf` with header `id`, parsed by lopdf's parser
/// with no other object known (no reference is resolved, nothing decoded).
fn parse_alone(buf: &[u8], id: ObjectId, at: usize) -> Option<Object> {
    let mut document = Document::new();
    document.reference_table.insert(
        id.0,
        XrefEntry::Normal {
            offset: u32::try_from(at).ok()?,
            generation: id.1,
        },
    );
    let reader = Reader {
        buffer: buf,
        document,
        encryption_state: None,
        raw_objects: BTreeMap::new(),
        password: None,
        strict: false,
    };
    reader.get_object(id, &mut HashSet::new()).ok()
}

/// What `ObjectStream::new` parses: each object of the index from its
/// offset to where it ends (objects at the same or overlapping offsets
/// counted each time). `None`: lopdf refuses the stream (no objects).
fn index_cost(
    dict: &Dictionary,
    data: &[u8],
    budget: &mut Budget,
) -> Result<Option<usize>, Refused> {
    if data.is_empty() {
        return Ok(None);
    }
    let Some(first) = dict
        .get(b"First")
        .and_then(Object::as_i64)
        .ok()
        .and_then(|f| usize::try_from(f).ok())
        .filter(|&f| f <= data.len())
    else {
        return Ok(None);
    };
    let Ok(index) = std::str::from_utf8(&data[..first]) else {
        return Ok(None);
    };
    if dict.get(b"N").and_then(Object::as_i64).is_err() {
        return Ok(None);
    }
    let numbers: Vec<Option<u32>> = index.split_whitespace().map(|n| n.parse().ok()).collect();
    budget.charge(numbers.len().saturating_mul(8))?;
    // By offset: where the white space before the object there ends.
    let mut starts: HashMap<usize, usize> = HashMap::new();
    // By start: what parsing the object there costs (its text, the space
    // after it, what lopdf builds of it).
    let mut costs: HashMap<usize, usize> = HashMap::new();
    let mut total = 0usize;
    for [num, off] in numbers.as_chunks::<2>().0 {
        let (Some(_), Some(off)) = (num, *off) else {
            continue;
        };
        let offset = first.saturating_add(off as usize).min(data.len());
        let start = *starts.entry(offset).or_insert_with(|| {
            offset
                + data[offset..]
                    .iter()
                    .take_while(|c| c.is_ascii_whitespace())
                    .count()
        });
        // The white space before it is skipped again for every entry.
        let skipped = start - offset;
        if start >= data.len() {
            // Skipped (and logged) at every parse of the stream.
            let cost = skipped.saturating_add(OBJECT_BYTES);
            total = total.saturating_add(cost);
            budget.charge(cost)?;
            continue;
        }
        // Every entry is parsed into an object of its own, entries at the
        // same offset included, and the space after it read each time.
        let cost = *costs.entry(start).or_insert_with(|| {
            let (span, _) = object_span(data, start);
            let end = object_end(data, start);
            scan_cost(data, start, end)
                .saturating_add(OBJECT_BYTES)
                .saturating_add(object_size(data, start, end))
                .saturating_add(tail_cost(data, span))
        });
        let cost = cost.saturating_add(skipped);
        total = total.saturating_add(cost);
        budget.charge(cost)?;
    }
    Ok(Some(total))
}

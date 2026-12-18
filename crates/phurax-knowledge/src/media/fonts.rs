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
//!
//! The scan is never more lenient than the parsers: where it reads a
//! stream differently, it reads further than they do, and where it cannot
//! tell what they insert (after a place where it expects them to fail) it
//! counts an upper bound of what any reading could insert. Tests check this
//! against the real parsers on random streams, well-formed and broken.
//!
//! A simple font's CFF program (`/FontFile3` of `/Subtype /Type1C`) goes
//! through `cff-parser` 0.2, which does not recurse but expands the
//! program's charset and encoding on every build; `cff` charges that from
//! the program's header.

/// How deep a font stream may nest arrays, dictionaries, procedures and
/// strings (each level is one recursion of the parser: about 1–2 KiB of
/// stack in release builds, up to about 5 KiB in debug builds). Real CMaps
/// and Type1 programs nest a few levels.
pub(super) const MAX_NESTING: usize = 64;

// What parsing costs, in bytes of work: about one per nanosecond of the
// parser's time (measured on pdf-extract's parsers, release build, the
// slowest shape of each kind; `parsing_work_covers_the_measured_cost`).
// pdf-extract parses a font's streams again on every page that loads it.

/// A value at the top level of a stream: the parser tries its kinds of
/// value one after the other and allocates the result (measured up to
/// 1.05 µs, for a short hexadecimal string; 3.3 µs for `[]` with its
/// closing bracket, charged as a nested value).
const VALUE_WORK: usize = 1024;

/// A value inside an array, dictionary or procedure, or the end of one:
/// the parser is built again for each (measured 2.0–2.7 µs).
const NESTED_VALUE_WORK: usize = 3072;

/// A byte of a hexadecimal string: each pair of digits is a vector and a
/// string of its own (measured 50 ns per byte).
const HEX_BYTE_WORK: usize = 64;

/// A byte of a name, an operator or a number (measured up to 4 ns).
const TOKEN_BYTE_WORK: usize = 8;

/// A `#xx` escape in a name (measured 64 ns).
const NAME_ESCAPE_WORK: usize = 64;

/// A byte of space or of a comment between values (measured up to 4 ns).
const SPACE_BYTE_WORK: usize = 8;

/// A comment (measured 68 ns).
const COMMENT_WORK: usize = 128;

/// What a byte of a literal string costs besides its nesting (each nested
/// string is copied into its parent: one more per level).
const STRING_BYTE_WORK: usize = 8;

/// A piece of a literal string: an escape, or a run of plain bytes after
/// one (each is a vector of its own; measured up to 260 ns).
const STRING_PIECE_WORK: usize = 512;

/// A string nested in a literal string (measured 630 ns).
const NESTED_STRING_WORK: usize = 1024;

/// The memory one code of a `/ToUnicode` CMap takes while its font is
/// loaded: an entry of adobe-cmap-parser's map and one of pdf-extract's
/// (measured: 220 bytes).
pub(super) const CODE_BYTES: usize = 256;

/// The work of inserting one code into both maps (about 60–100 ns).
pub(super) const CODE_WORK: usize = 64;

/// The work of one entry of a simple font's width map that pdf-extract
/// collects and sorts for a character whose code has no width (measured
/// 5–6 ns per entry for 95 and 255 entries).
pub(super) const WIDTH_WORK: usize = 8;

/// The memory one entry of a font's width map takes (pdf-extract's
/// `HashMap<CharCode, f64>`: 16 bytes and a control byte per bucket, at
/// most 7/8 full and doubled as it grows; measured about 37 bytes per
/// entry).
pub(super) const WIDTH_ENTRY_BYTES: usize = 40;

/// The work of putting one element of a CIDFont's `/W` arrays into its
/// width map (read as a number, hashed, inserted, the map grown: measured
/// about 37 ns per entry for 4 million entries).
pub(super) const WIDTH_ENTRY_WORK: usize = 64;

/// The core fonts whose built-in metrics have a width for every printable
/// ASCII code (not `Symbol` and `ZapfDingbats`).
/// Compared with the `/BaseFont` as pdf-extract reads it (`name_text`).
pub(super) const LATIN_CORE_FONTS: [&str; 12] = [
    "Courier",
    "Courier-Bold",
    "Courier-BoldOblique",
    "Courier-Oblique",
    "Helvetica",
    "Helvetica-Bold",
    "Helvetica-BoldOblique",
    "Helvetica-Oblique",
    "Times-Bold",
    "Times-BoldItalic",
    "Times-Italic",
    "Times-Roman",
];

/// A PDF name as pdf-extract 0.12 reads it where it decides by it
/// (`get_name_string`, `pdf_to_utf8`): a font's `/Subtype` (`Type0`,
/// `Type3`, `TrueType`, ...), its `/BaseFont`, a `/FontFile3`'s
/// `/Subtype` (`Type1C`), a Type0 `/Encoding` (`Identity-H`). lopdf keeps
/// a name's bytes as written (`#xx` resolved), so `/#FE#FF#00T#00y#00p#00e#000`
/// is the bytes `FE FF 00 54 ...`, not `Type0`, but pdf-extract decodes it
/// to `Type0`: more than two bytes that start with `FE FF` are UTF-16BE,
/// any others PDFDocEncoding. Every check that mirrors such a decision
/// compares this text, never the raw bytes, or a font the parser builds
/// as one kind is charged as another. `None` where pdf-extract fails
/// (panics) decoding it: UTF-16 of an odd length or with an unpaired
/// surrogate.
pub(super) fn name_text(raw: &[u8]) -> Option<String> {
    if let [0xfe, 0xff, rest @ ..] = raw
        && !rest.is_empty()
    {
        let (units, []) = rest.as_chunks::<2>() else {
            return None;
        };
        let units = units.iter().map(|&u| u16::from_be_bytes(u));
        return char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .ok();
    }
    raw.iter()
        .map(|&b| char::from_u32(u32::from(PDF_DOC_ENCODING[usize::from(b)])))
        .collect()
}

/// pdf-extract 0.12's PDFDocEncoding table (byte to UTF-16 code unit, none
/// of them a surrogate; unassigned bytes are 0).
const PDF_DOC_ENCODING: [u16; 256] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000a, 0x000b,
    0x000c, 0x000d, 0x000e, 0x000f, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017,
    0x02d8, 0x02c7, 0x02c6, 0x02d9, 0x02dd, 0x02db, 0x02da, 0x02dc, 0x0020, 0x0021, 0x0022, 0x0023,
    0x0024, 0x0025, 0x0026, 0x0027, 0x0028, 0x0029, 0x002a, 0x002b, 0x002c, 0x002d, 0x002e, 0x002f,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037, 0x0038, 0x0039, 0x003a, 0x003b,
    0x003c, 0x003d, 0x003e, 0x003f, 0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004a, 0x004b, 0x004c, 0x004d, 0x004e, 0x004f, 0x0050, 0x0051, 0x0052, 0x0053,
    0x0054, 0x0055, 0x0056, 0x0057, 0x0058, 0x0059, 0x005a, 0x005b, 0x005c, 0x005d, 0x005e, 0x005f,
    0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006a, 0x006b,
    0x006c, 0x006d, 0x006e, 0x006f, 0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007a, 0x007b, 0x007c, 0x007d, 0x007e, 0x0000, 0x2022, 0x2020, 0x2021, 0x2026,
    0x2014, 0x2013, 0x0192, 0x2044, 0x2039, 0x203a, 0x2212, 0x2030, 0x201e, 0x201c, 0x201d, 0x2018,
    0x2019, 0x201a, 0x2122, 0xfb01, 0xfb02, 0x0141, 0x0152, 0x0160, 0x0178, 0x017d, 0x0131, 0x0142,
    0x0153, 0x0161, 0x017e, 0x0000, 0x20ac, 0x00a1, 0x00a2, 0x00a3, 0x00a4, 0x00a5, 0x00a6, 0x00a7,
    0x00a8, 0x00a9, 0x00aa, 0x00ab, 0x00ac, 0x0000, 0x00ae, 0x00af, 0x00b0, 0x00b1, 0x00b2, 0x00b3,
    0x00b4, 0x00b5, 0x00b6, 0x00b7, 0x00b8, 0x00b9, 0x00ba, 0x00bb, 0x00bc, 0x00bd, 0x00be, 0x00bf,
    0x00c0, 0x00c1, 0x00c2, 0x00c3, 0x00c4, 0x00c5, 0x00c6, 0x00c7, 0x00c8, 0x00c9, 0x00ca, 0x00cb,
    0x00cc, 0x00cd, 0x00ce, 0x00cf, 0x00d0, 0x00d1, 0x00d2, 0x00d3, 0x00d4, 0x00d5, 0x00d6, 0x00d7,
    0x00d8, 0x00d9, 0x00da, 0x00db, 0x00dc, 0x00dd, 0x00de, 0x00df, 0x00e0, 0x00e1, 0x00e2, 0x00e3,
    0x00e4, 0x00e5, 0x00e6, 0x00e7, 0x00e8, 0x00e9, 0x00ea, 0x00eb, 0x00ec, 0x00ed, 0x00ee, 0x00ef,
    0x00f0, 0x00f1, 0x00f2, 0x00f3, 0x00f4, 0x00f5, 0x00f6, 0x00f7, 0x00f8, 0x00f9, 0x00fa, 0x00fb,
    0x00fc, 0x00fd, 0x00fe, 0x00ff,
];

/// Building a simple font, with its widths read (measured 0.8–3 µs).
const SIMPLE_FONT_WORK: usize = 4096;

/// A table of 256 codes from a named encoding (each glyph name looked up:
/// measured about 14 µs).
const ENCODING_TABLE_WORK: usize = 16 << 10;

/// Widths from the built-in metrics of a core font (no `/Widths`): all 14
/// fonts' metrics are built (measured about 13 µs), and with a table to
/// match them against every glyph is compared with every code (about
/// 65 µs in all).
const CORE_METRICS_WORK: usize = 16 << 10;
const CORE_METRICS_MATCHED_WORK: usize = 64 << 10;

/// An element of `/Differences` (a glyph name looked up and the maps
/// updated: measured about 20 ns per element) or of `/Widths` (read again
/// as a number: about 20 ns).
const DIFFERENCE_WORK: usize = 32;
const WIDTH_READ_WORK: usize = 32;

/// A byte of a name or string pdf-extract turns into text (`pdf_to_utf8`:
/// a vector for each byte, then decoded as UTF-16; measured 8 to 17 ns per
/// byte), or compares (a `/BaseFont` searched for `FontAwesome`). What it
/// holds meanwhile (up to five bytes per byte) is less than this.
pub(super) const TEXT_BYTE_WORK: usize = 16;

/// A byte of a `/ToUnicode` entry that pdf-extract normalises (NFKC) to
/// compare it with the glyph a `/Differences` name gives the same code
/// (measured up to about 4 ns per byte, for combining marks it must
/// collect and order).
pub(super) const NORMALIZE_BYTE_WORK: usize = 8;

/// What pdf-extract does each time it builds a simple font (once for every
/// name a page selects it by): `named_table` when it makes a table from a
/// named encoding; `core` when the widths come from the core metrics
/// (`Some(true)`: matched against a table); `differences` and `widths`:
/// the elements of those arrays; `text`: the bytes of names it turns into
/// text (`TEXT_BYTE_WORK`), every `/Differences` name counted at each
/// element that names it, however many elements refer to one object
/// (F-009).
pub(super) fn simple_font_work(
    named_table: bool,
    core: Option<bool>,
    differences: usize,
    widths: usize,
    text: usize,
) -> usize {
    let table = if named_table { ENCODING_TABLE_WORK } else { 0 };
    let core = match core {
        Some(true) => CORE_METRICS_MATCHED_WORK,
        Some(false) => CORE_METRICS_WORK,
        None => 0,
    };
    SIMPLE_FONT_WORK
        .saturating_add(table)
        .saturating_add(core)
        .saturating_add(differences.saturating_mul(DIFFERENCE_WORK))
        .saturating_add(widths.saturating_mul(WIDTH_READ_WORK))
        .saturating_add(text.saturating_mul(TEXT_BYTE_WORK))
}

/// A CFF font program (`/FontFile3` of `/Subtype /Type1C`) read by
/// cff-parser 0.2 and turned into pdf-extract's map: the table parsed, and
/// up to 256 codes each with its glyph name looked up (measured 15–30 µs).
const CFF_WORK: usize = 32 << 10;

/// A glyph of a CFF program: its charset is walked when the table is
/// parsed and copied into a table of glyph names (`Charset::get_table`;
/// measured about 1 ns per glyph).
const CFF_GLYPH_WORK: usize = 2;

/// A code of a CFF program's encoding: pushed into a vector and inserted
/// into a map (`Encoding::get_code_to_sid_table`; measured about 4 ns per
/// code).
const CFF_CODE_WORK: usize = 8;

/// The most glyphs a CFF program has (its CharStrings count is a `u16`) and
/// the most codes its encoding can list (255 ranges of 256 codes).
const CFF_MAX_GLYPHS: usize = u16::MAX as usize;
const CFF_MAX_CODES: usize = 255 * 256;

/// A byte of a String INDEX entry that cff-parser checks to be UTF-8
/// (`string_by_id`): 0.02 ns per byte of ASCII measured, charged as
/// generously as text of multi-byte characters costs (glyph names are
/// short).
const CFF_STRING_BYTE_WORK: usize = 1;

/// The codes of a CFF program pdf-extract looks up a glyph name for: its
/// code-to-string map has a `u8` key.
const CFF_NAMED_CODES: usize = 256;

/// What pdf-extract does with a CFF font program each time it builds the
/// font (once for every name a page selects it by): cff-parser's
/// `Table::parse` walks the charset (one step per glyph), and
/// `get_code_to_sid_table` copies the charset into a vector, expands the
/// encoding into one and inserts every code into a map. Neither has a
/// limit: 65,535 glyphs and an encoding of 255 ranges of 256 codes take
/// milliseconds per build. Then the glyph name of each of up to 256 codes
/// is checked to be UTF-8 (`string_by_id`, the whole String INDEX entry
/// at every code that names it: 256 codes naming one entry of megabytes
/// check it 256 times), charged at the longest entry for every code
/// (F-018). The glyphs, codes and entries are read from the program's
/// header (`cff_counts`); one this reader cannot follow (which cff-parser
/// then fails on, or reads with numbers no real font uses) is charged as
/// the largest program could cost, an entry as long as the program.
pub(super) fn cff(data: &[u8]) -> Parse {
    let (glyphs, codes, longest) =
        cff_counts(data).unwrap_or((CFF_MAX_GLYPHS, CFF_MAX_CODES, data.len()));
    let named = codes.min(CFF_NAMED_CODES);
    Parse {
        work: CFF_WORK
            .saturating_add(glyphs.saturating_mul(CFF_GLYPH_WORK))
            .saturating_add(codes.saturating_mul(CFF_CODE_WORK))
            .saturating_add(
                named
                    .saturating_mul(longest)
                    .saturating_mul(CFF_STRING_BYTE_WORK),
            ),
        ..Parse::default()
    }
}

/// An INDEX of a CFF program at `at`: its entries and where it ends.
struct CffIndex {
    count: usize,
    /// Where the offsets start, and their size.
    offsets: usize,
    size: usize,
    /// Where the data starts (offsets count from one byte before it).
    data: usize,
    end: usize,
}

impl CffIndex {
    /// Read as cff-parser reads it (`parse_index::<u16>`).
    fn read(data: &[u8], at: usize) -> Option<Self> {
        let count = be(data, at, 2)?;
        if count == 0 {
            let end = at + 2;
            return Some(CffIndex {
                count,
                offsets: end,
                size: 1,
                data: end,
                end,
            });
        }
        let size = usize::from(*data.get(at + 2)?);
        if !(1..=4).contains(&size) {
            return None;
        }
        let offsets = at + 3;
        let start = offsets.checked_add((count + 1) * size)?;
        if start > data.len() {
            return None;
        }
        let mut index = CffIndex {
            count,
            offsets,
            size,
            data: start,
            end: start,
        };
        // An offset of 0 is none (cff-parser then sees an empty INDEX).
        match index.offset(data, count) {
            Some(last) => index.end = start.checked_add(last).filter(|&e| e <= data.len())?,
            None => index.count = 0,
        }
        Some(index)
    }

    /// The offset of entry `i` from the start of the data.
    fn offset(&self, data: &[u8], i: usize) -> Option<usize> {
        be(data, self.offsets + i * self.size, self.size)?.checked_sub(1)
    }

    /// The bytes of entry `i`.
    fn get<'d>(&self, data: &'d [u8], i: usize) -> Option<&'d [u8]> {
        if i >= self.count {
            return None;
        }
        let (from, to) = (self.offset(data, i)?, self.offset(data, i + 1)?);
        if from > to || self.data + to > self.end {
            return None;
        }
        data.get(self.data + from..self.data + to)
    }
}

/// A big-endian number of `size` bytes at `at`.
fn be(data: &[u8], at: usize, size: usize) -> Option<usize> {
    let bytes = data.get(at..at.checked_add(size)?)?;
    Some(bytes.iter().fold(0, |n, &b| (n << 8) | usize::from(b)))
}

/// The glyphs (the CharStrings count), the codes of the encoding and the
/// longest String INDEX entry (bytes) its encoding can name (none for the
/// standard and expert encodings) of a CFF program, read as
/// cff-parser 0.2 reads them: the header, the Name INDEX skipped, the
/// first Top DICT (the last charset, encoding and CharStrings offsets in
/// it, each a single integer), the String and Global Subrs INDEXes, the
/// CharStrings INDEX and the encoding (the standard encoding: 255 codes;
/// format 0: its codes; format 1: every code of its ranges). `None` where
/// cff-parser fails or this reader does not follow it (an offset written
/// as a real).
fn cff_counts(data: &[u8]) -> Option<(usize, usize, usize)> {
    if *data.first()? != 1 {
        return None;
    }
    let header = usize::from(*data.get(2)?).max(4);
    let names = CffIndex::read(data, header)?;
    let top = CffIndex::read(data, names.end)?;
    let dict = top.get(data, 0)?;
    let (mut encoding, mut char_strings) = (None, None);
    let mut operands: Vec<Option<i64>> = Vec::new();
    let mut at = 0;
    while let Some(&b) = dict.get(at) {
        at += 1;
        let number = match b {
            28 => {
                let n = be(dict, at, 2)?;
                at += 2;
                Some(i64::from(n as u16 as i16))
            }
            29 => {
                let n = be(dict, at, 4)?;
                at += 4;
                Some(i64::from(n as u32 as i32))
            }
            30 => {
                // A real: nibbles up to the one that ends it.
                while let Some(&b) = dict.get(at) {
                    at += 1;
                    if b >> 4 == 0xf || b & 0xf == 0xf {
                        break;
                    }
                }
                None
            }
            32..=246 => Some(i64::from(b) - 139),
            247..=250 => {
                let b1 = i64::from(*dict.get(at)?);
                at += 1;
                Some((i64::from(b) - 247) * 256 + b1 + 108)
            }
            251..=254 => {
                let b1 = i64::from(*dict.get(at)?);
                at += 1;
                Some(-(i64::from(b) - 251) * 256 - b1 - 108)
            }
            // An operator (12: of two bytes).
            _ => {
                if b == 12 {
                    if dict.get(at).is_none() {
                        break;
                    }
                    at += 1;
                }
                // An offset is a single integer (`None` otherwise); one
                // written as a real is not followed.
                let offset = || match operands.as_slice() {
                    [Some(n)] => Some(usize::try_from(*n).ok()),
                    [None] => None,
                    _ => Some(None),
                };
                match b {
                    16 => encoding = offset()?,
                    17 => char_strings = Some(offset()??),
                    _ => {}
                }
                operands.clear();
                continue;
            }
        };
        operands.push(number);
    }
    let char_strings = char_strings.filter(|&o| o != 0)?;
    let strings = CffIndex::read(data, top.end)?;
    // An entry cff-parser cannot find is never checked (pdf-extract fails).
    let longest = (0..strings.count)
        .filter_map(|i| strings.get(data, i).map(<[u8]>::len))
        .max()
        .unwrap_or(0);
    CffIndex::read(data, strings.end)?;
    let glyphs = CffIndex::read(data, char_strings)?.count;
    if glyphs == 0 {
        return None;
    }
    let codes = match encoding {
        // The standard and expert encodings name only standard strings.
        None | Some(0 | 1) => return Some((glyphs, 255, 0)),
        Some(at) => {
            let format = *data.get(at)? & 0x7f;
            let count = usize::from(*data.get(at + 1)?);
            let ranges = data.get(at + 2..)?;
            match format {
                0 if ranges.len() >= count => count,
                1 if ranges.len() >= count * 2 => ranges[..count * 2]
                    .chunks(2)
                    .map(|r| usize::from(r[0].saturating_add(r[1]) - r[0]) + 1)
                    .sum(),
                _ => return None,
            }
        }
    };
    Some((glyphs, codes, longest))
}

/// Which parser reads the stream.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum Grammar {
    /// adobe-cmap-parser: `/ToUnicode`, a Type0 font's `/Encoding`.
    CMap,
    /// type1-encoding-parser: a Type1 font's `/FontFile`.
    Type1,
    /// cff-parser: a simple font's `/FontFile3` of `/Subtype /Type1C`
    /// (see `cff`).
    Cff,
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
    /// The values read, at every level.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) values: usize,
    /// The bytes of its longest string, at any level: no entry of a
    /// `/ToUnicode` map is longer (`NORMALIZE_BYTE_WORK`).
    pub(super) longest: usize,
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
        let from = at;
        while at < data.len() {
            if is_space(data[at]) {
                at += 1;
            } else if data[at] == b'%' && stack.is_empty() {
                out.work = out.work.saturating_add(COMMENT_WORK);
                while at < data.len() && data[at] != b'\n' && data[at] != b'\r' {
                    at += 1;
                }
            } else {
                break;
            }
        }
        out.work = out
            .work
            .saturating_add((at - from).saturating_mul(SPACE_BYTE_WORK));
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
        out.values += 1;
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
            if let Token::Str(_, len) = token {
                out.longest = out.longest.max(len);
            }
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
        b'0'..=b'9' | b'+' | b'-' | b'.' => {
            let (token, next) = number(data, at)?;
            out.work = out
                .work
                .saturating_add((next - at).saturating_mul(TOKEN_BYTE_WORK));
            Some((token, next))
        }
        b'/' => {
            // `#` and two hexadecimal digits, or a byte that ends no name;
            // a `#` without them ends the name (and fails the next value).
            let mut i = at + 1;
            while i < data.len() {
                if data[i] == b'#' {
                    let Some(hex) = data.get(i + 1..i + 3) else {
                        break;
                    };
                    if !hex.iter().all(u8::is_ascii_hexdigit) {
                        break;
                    }
                    out.work = out.work.saturating_add(NAME_ESCAPE_WORK);
                    i += 3;
                } else if ends_name(data[i]) {
                    break;
                } else {
                    i += 1;
                }
            }
            out.work = out
                .work
                .saturating_add((i - at).saturating_mul(TOKEN_BYTE_WORK));
            Some((Token::Other, i))
        }
        b'a'..=b'z' | b'A'..=b'Z' | b'*' | b'\'' | b'"' => {
            let mut i = at;
            while i < data.len()
                && matches!(data[i], b'a'..=b'z' | b'A'..=b'Z' | b'*' | b'\'' | b'"')
            {
                i += 1;
            }
            out.work = out
                .work
                .saturating_add((i - at).saturating_mul(TOKEN_BYTE_WORK));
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
                out.work = out.work.saturating_add(HEX_BYTE_WORK);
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
    // Inside a run of plain bytes (one piece of the string).
    let mut run = false;
    loop {
        let c = *data.get(i)?;
        out.work = out
            .work
            .saturating_add(STRING_BYTE_WORK.saturating_add(open));
        let plain = !matches!(c, b'\\' | b'(' | b')');
        if !plain || !run {
            out.work = out.work.saturating_add(STRING_PIECE_WORK);
        }
        run = plain;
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
                out.work = out.work.saturating_add(NESTED_STRING_WORK);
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
///
/// Where a function fails (it returns an error, which pdf-extract unwraps,
/// or panics) the font cannot be loaded, and nothing more is inserted. The
/// scan does not rely on that: from there on it counts a group at every
/// value where one could start (`Reader::Bound`), more than any reading of
/// the rest can insert. Only a file whose font fails to load anyway pays
/// for that.
#[derive(Default)]
struct Maps {
    /// The two values before the current one, the last one second.
    before: [Seen; 2],
    unicode: Reader,
    bytes: Reader,
}

/// A value the readers look back at.
#[derive(Clone, Copy, Default)]
enum Seen {
    /// Nothing (before the first value), or a value no group starts with.
    #[default]
    Other,
    Int(i64),
    /// A string: its code and length.
    Str(u32, usize),
    /// An array and the number of values in it.
    Array(usize),
}

impl Seen {
    fn of(token: Token<'_>) -> Self {
        match token {
            Token::Int(n) => Seen::Int(n),
            Token::Str(code, len) => Seen::Str(code, len),
            Token::Array(len) => Seen::Array(len),
            Token::Op(_) | Token::Other => Seen::Other,
        }
    }
}

/// Which function a reader follows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Function {
    /// `get_unicode_map`: `beginbfchar` and `beginbfrange`, codes.
    Unicode,
    /// `get_byte_mapping`: `begincodespacerange` and `begincidrange`,
    /// ranges.
    Bytes,
}

impl Function {
    fn op(self, name: &[u8]) -> Option<Op> {
        match (self, name) {
            (Function::Unicode, b"beginbfchar") => Some(Op::BfChar),
            (Function::Unicode, b"beginbfrange") => Some(Op::BfRange),
            (Function::Bytes, b"begincodespacerange") => Some(Op::CodeSpace),
            (Function::Bytes, b"begincidrange") => Some(Op::CidRange),
            _ => None,
        }
    }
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
    /// The function failed: every place a group could start is counted
    /// (see `Maps`).
    Bound,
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

/// The codes `get_unicode_map` inserts for a `beginbfrange` group
/// `lo hi dest`; `None` where it fails (an error or a panic).
fn range_codes(lo: u32, hi: u32, dest: Seen) -> Option<u64> {
    // `for c in lo..=hi`: no codes when hi < lo, and the function goes on.
    let codes = if hi >= lo { u64::from(hi - lo) + 1 } else { 0 };
    match dest {
        // A destination of another length panics.
        Seen::Str(_, 2 | 4) => Some(codes),
        // `(hi - lo + 1) as usize` values: in a release build this wraps,
        // so `hi = lo - 1` takes `[]` and goes on (a debug build panics).
        Seen::Array(len) => (usize::try_from(hi.wrapping_sub(lo).wrapping_add(1)).ok()
            == Some(len))
        .then_some(codes),
        Seen::Str(..) | Seen::Int(_) | Seen::Other => None,
    }
}

impl Maps {
    fn next(&mut self, token: Token<'_>, out: &mut Parse) {
        let seen = Seen::of(token);
        self.unicode
            .next(Function::Unicode, token, seen, self.before, out);
        self.bytes
            .next(Function::Bytes, token, seen, self.before, out);
        self.before = [self.before[1], seen];
    }
}

impl Reader {
    fn next(
        &mut self,
        function: Function,
        token: Token<'_>,
        seen: Seen,
        before: [Seen; 2],
        out: &mut Parse,
    ) {
        match self {
            Reader::Bound => Self::bound(function, before, seen, out),
            Reader::Skip => *self = Reader::Scan,
            Reader::Scan => {
                let Token::Op(name) = token else {
                    return;
                };
                let Some(op) = function.op(name) else {
                    return;
                };
                *self = match before[1] {
                    Seen::Int(n) if n > 0 => Reader::Groups {
                        op,
                        left: n,
                        got: [0; 2],
                        n: 0,
                    },
                    // No groups: the value after it is skipped.
                    Seen::Int(_) => Reader::Skip,
                    // No count before it: an error (or an index panic).
                    _ => return self.fail(function, before, seen, out),
                };
            }
            Reader::Groups { op, left, got, n } => {
                let size = if *op == Op::BfRange { 3 } else { 2 };
                if *n < 2 {
                    // The first two values of a group are strings.
                    let Seen::Str(code, _) = seen else {
                        return self.fail(function, before, seen, out);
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
                        let Some(codes) = range_codes(lo, hi, seen) else {
                            return self.fail(function, before, seen, out);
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

    /// The function fails at the value `seen`: from here on, `Bound`.
    fn fail(&mut self, function: Function, before: [Seen; 2], seen: Seen, out: &mut Parse) {
        *self = Reader::Bound;
        Self::bound(function, before, seen, out);
    }

    /// Counts the groups that could end at the value `seen`: a
    /// `beginbfchar` pair or a code range (two strings), a `beginbfrange`
    /// group (two strings and a destination).
    fn bound(function: Function, before: [Seen; 2], seen: Seen, out: &mut Parse) {
        let Seen::Str(..) = before[1] else {
            return;
        };
        match function {
            Function::Bytes => {
                if let Seen::Str(..) = seen {
                    out.ranges = out.ranges.saturating_add(1);
                }
            }
            Function::Unicode => {
                if let Seen::Str(..) = seen {
                    out.codes = out.codes.saturating_add(1);
                }
                if let (Seen::Str(lo, _), Seen::Str(hi, _)) = (before[0], before[1]) {
                    let codes = range_codes(lo, hi, seen).unwrap_or(0);
                    out.codes = out.codes.saturating_add(codes);
                }
            }
        }
    }
}

/// A CFF font program for tests: `glyphs` glyphs (at least 2, empty
/// charstrings) named by a format 2 charset that repeats the standard
/// names 1 to 300, and the standard encoding (`ranges` 0) or a format 1
/// encoding of `ranges` ranges of all 256 codes. cff-parser and
/// pdf-extract read it without failing.
#[cfg(test)]
pub(super) fn cff_program(glyphs: u16, ranges: u8) -> Vec<u8> {
    cff_program_named(glyphs, ranges, 0)
}

/// `cff_program`, with `name` > 0: every glyph named by a format 0
/// charset as the one String INDEX entry, `name` bytes of `q` (an unknown
/// glyph name).
#[cfg(test)]
pub(super) fn cff_program_named(glyphs: u16, ranges: u8, name: usize) -> Vec<u8> {
    let int = |n: usize| {
        let mut v = vec![29];
        v.extend_from_slice(&i32::try_from(n).unwrap().to_be_bytes());
        v
    };
    // The String INDEX: empty, or one entry (offsets of 4 bytes).
    let mut strings = vec![0u8, 0];
    if name > 0 {
        strings = vec![0, 1, 4];
        strings.extend_from_slice(&1u32.to_be_bytes());
        strings.extend_from_slice(&u32::try_from(name + 1).unwrap().to_be_bytes());
        strings.extend(std::iter::repeat_n(b'q', name));
    }
    // The header, the Name INDEX ("Foo"), the Top DICT INDEX (three
    // offsets of 5 bytes and their operators), the String INDEX and the
    // empty Global Subrs INDEX.
    let charset_at = 4 + 8 + 23 + strings.len() + 2;
    let mut charset = Vec::new();
    if name > 0 {
        charset.push(0);
        for _ in 1..glyphs {
            charset.extend_from_slice(&391u16.to_be_bytes());
        }
    } else {
        charset.push(2);
        let mut left = usize::from(glyphs) - 1;
        while left > 0 {
            let n = left.min(300);
            charset.extend_from_slice(&1u16.to_be_bytes());
            charset.extend_from_slice(&u16::try_from(n - 1).unwrap().to_be_bytes());
            left -= n;
        }
    }
    let encoding_at = charset_at + charset.len();
    let mut encoding = Vec::new();
    if ranges > 0 {
        encoding.extend_from_slice(&[1, ranges]);
        for _ in 0..ranges {
            encoding.extend_from_slice(&[0, 255]);
        }
    }
    let char_strings_at = encoding_at + encoding.len();
    let mut dict = int(charset_at);
    dict.push(15);
    dict.extend(int(if ranges > 0 { encoding_at } else { 0 }));
    dict.push(16);
    dict.extend(int(char_strings_at));
    dict.push(17);
    let mut out = vec![1, 0, 4, 1];
    out.extend_from_slice(&[0, 1, 1, 1, 4]);
    out.extend_from_slice(b"Foo");
    out.extend_from_slice(&[0, 1, 1, 1, 1 + u8::try_from(dict.len()).unwrap()]);
    out.extend(dict);
    out.extend(strings);
    out.extend_from_slice(&[0, 0]);
    assert_eq!(out.len(), charset_at);
    out.extend(charset);
    out.extend(encoding);
    out.extend_from_slice(&glyphs.to_be_bytes());
    out.push(1);
    out.extend(std::iter::repeat_n(1u8, usize::from(glyphs) + 1));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-014: names are read as pdf-extract's `pdf_to_utf8` reads them.
    #[test]
    fn names_are_decoded_like_pdf_extract() {
        let text = |raw: &[u8]| name_text(raw);
        assert_eq!(text(b"Type0").as_deref(), Some("Type0"));
        assert_eq!(
            text(b"\xfe\xff\x00T\x00y\x00p\x00e\x000").as_deref(),
            Some("Type0")
        );
        assert_eq!(
            text(b"\xfe\xff\x00T\x00y\x00p\x00e\x001\x00C").as_deref(),
            Some("Type1C")
        );
        // Two bytes alone are PDFDocEncoding, not an empty UTF-16 text.
        assert_eq!(text(b"\xfe\xff").as_deref(), Some("\u{fe}\u{ff}"));
        // PDFDocEncoding: no byte but the ASCII ones becomes ASCII text.
        assert_eq!(text(b"\x80\x18\x7f").as_deref(), Some("\u{2022}\u{2d8}\0"));
        for b in 0..=u8::MAX {
            let c = text(&[b]).unwrap();
            assert_eq!(
                c.is_ascii() && c != "\0",
                (0x20..0x7f).contains(&b) || b < 0x18 && b > 0
            );
        }
        // pdf-extract fails on these (odd length, unpaired surrogate).
        assert_eq!(text(b"\xfe\xff\x00T\x00"), None);
        assert_eq!(text(b"\xfe\xff\xd8\x00"), None);
    }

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
        // After a group the function fails at (pdf-extract panics), every
        // group that could follow is counted all the same.
        let bad = "2 beginbfrange <00> <01> /x <00> <FF> <0041> endbfrange";
        assert!(cmap(bad).codes >= 256);
    }

    /// F-045 bypass: a group with hi < lo inserts nothing, and the
    /// function goes on with the next group (in a release build also with
    /// `[]` for hi = lo - 1); the codes after it are counted.
    #[test]
    fn reversed_ranges_do_not_stop_the_count() {
        let after = "2 beginbfrange <0001> <0000> <0041> <000000> <FFFFFF> <0041> endbfrange";
        assert_eq!(cmap(after).codes, 1 << 24);
        let array = "2 beginbfrange <0001> <0000> [] <000000> <FFFFFF> <0041> endbfrange";
        assert_eq!(cmap(array).codes, 1 << 24);
        // A reversed group alone inserts nothing.
        let alone = "1 beginbfrange <0001> <0000> <0041> endbfrange";
        assert_eq!(cmap(alone).codes, 0);
        // As the real function does (checked where it returns).
        for text in [
            "2 beginbfrange <0001> <0000> <0041> <0000> <00FF> <0041> endbfrange",
            "3 beginbfrange <FF> <00> <0041> <05> <04> <00000041> <10> <1F> <0041> endbfrange",
        ] {
            let real = adobe_cmap_parser::get_unicode_map(text.as_bytes()).unwrap();
            assert_eq!(cmap(text).codes, real.len() as u64, "{text}");
        }
        // Ranges of code spaces after a group that fails are counted too.
        let ranges = "2 begincodespacerange <00> /x <00> <FF> <0000> <FFFF> endcodespacerange";
        assert!(cmap(ranges).ranges >= 2);
    }

    /// The calibration of the work constants: for the costliest shapes of
    /// each kind of value, the work the scan charges against the time the
    /// real parsers take (about one byte of work per nanosecond). Timing
    /// depends on the machine and its load, so this is not run by default:
    /// `cargo test --release -p phurax-knowledge --lib parsing_work_covers
    /// -- --ignored --nocapture` (a debug build of the parsers is several
    /// times slower than the release build the costs are measured on).
    #[test]
    #[ignore = "timing; run with --release"]
    fn parsing_work_covers_the_measured_cost() {
        use std::time::Instant;
        fn repeat(unit: &str, n: usize) -> String {
            unit.repeat(n / unit.len())
        }
        let n = 1 << 20;
        let shapes = [
            format!("<{}>", repeat("41", n)),
            format!("<{}>", repeat("41 ", n)),
            repeat("<41>", n),
            repeat("<0041> ", n),
            format!("/{}", repeat("#41", n)),
            repeat("/a", n),
            repeat("a ", n),
            format!("({})", repeat("\\x", n)),
            format!("({})", repeat("\\101", n)),
            format!("({})", repeat("()", n)),
            repeat("()", n),
            repeat("1 ", n),
            repeat("11111111111111111111 ", n),
            repeat("1.5 ", n),
            repeat("%\n", n) + "1",
            format!("[{}]", repeat("1 ", n)),
            format!("[{}]", repeat("<41>", n)),
            repeat("[]", n),
            repeat("[1]", n),
            format!("<<{}>>", repeat("/a 1 ", n)),
            repeat("<<>>", n),
            format!(
                "{} beginbfchar {} endbfchar",
                n / 12,
                repeat("<01> <0041> ", n)
            ),
        ];
        let time = |f: &dyn Fn()| {
            (0..5)
                .map(|_| {
                    let started = Instant::now();
                    f();
                    started.elapsed().as_nanos()
                })
                .min()
                .unwrap_or(0)
        };
        let mut worst = f64::MAX;
        for shape in &shapes {
            let data = shape.as_bytes();
            let cmap = time(&|| {
                let _ = std::panic::catch_unwind(|| {
                    adobe_cmap_parser::get_unicode_map(data).map(|m| m.len())
                });
            });
            let type1 = time(&|| {
                let _ = std::panic::catch_unwind(|| {
                    type1_encoding_parser::get_encoding_map(data).map(|m| m.len())
                });
            });
            for (grammar, nanos) in [(Grammar::CMap, cmap), (Grammar::Type1, type1)] {
                let work = scan(data, grammar).work;
                let ratio = work as f64 / nanos.max(1) as f64;
                worst = worst.min(ratio);
                println!(
                    "{grammar:?} {:>24} {:>6.1} ns/byte, {ratio:>5.2} work/ns",
                    String::from_utf8_lossy(&data[..data.len().min(24)]),
                    nanos as f64 / data.len() as f64
                );
            }
        }
        println!("lowest: {worst:.2} work bytes per ns");
        assert!(worst >= 0.5, "{worst}");
    }

    /// What adobe-cmap-parser 0.4.1 inserts, replayed on the values its own
    /// parser returns, line by line of its source with a release build's
    /// arithmetic (which inserts the most): the codes `get_unicode_map`
    /// inserts and the ranges `get_byte_mapping` pushes, up to where each
    /// fails, and whether each returns.
    fn replay(lexed: &[adobe_cmap_parser::Value]) -> ((u64, bool), (usize, bool)) {
        use adobe_cmap_parser::Value;
        let string = |i: usize| match lexed.get(i) {
            Some(Value::LiteralString(s)) => Some(s.as_slice()),
            _ => None,
        };
        let code = |s: &[u8]| s.iter().fold(0u32, |c, b| (c << 8) | u32::from(*b));
        let count = |i: usize| match i.checked_sub(1).and_then(|j| lexed.get(j)) {
            Some(Value::Integer(n)) => Some(*n),
            _ => None,
        };
        let unicode = 'f: {
            let (mut i, mut codes) = (0, 0u64);
            while i < lexed.len() {
                let op = match &lexed[i] {
                    Value::Operator(o) if o == "beginbfchar" || o == "beginbfrange" => o,
                    _ => {
                        i += 1;
                        continue;
                    }
                };
                let Some(n) = count(i) else {
                    break 'f (codes, false);
                };
                i += 1;
                for _ in 0..n {
                    let (Some(lo), Some(hi)) = (string(i), string(i + 1)) else {
                        break 'f (codes, false);
                    };
                    if op == "beginbfchar" {
                        codes += 1;
                        i += 2;
                        continue;
                    }
                    let (lo, hi) = (code(lo), code(hi));
                    let span = if hi >= lo { u64::from(hi - lo) + 1 } else { 0 };
                    match lexed.get(i + 2) {
                        Some(Value::LiteralString(d)) if d.len() == 2 || d.len() == 4 => {
                            codes += span;
                        }
                        Some(Value::Array(values)) => {
                            if hi.wrapping_sub(lo).wrapping_add(1) as usize != values.len() {
                                break 'f (codes, false);
                            }
                            for k in 0..span {
                                match values.get(k as usize) {
                                    Some(Value::LiteralString(_)) => codes += 1,
                                    _ => break 'f (codes, false),
                                }
                            }
                        }
                        _ => break 'f (codes, false),
                    }
                    i += 3;
                }
                i += 1;
            }
            (codes, true)
        };
        let bytes = 'f: {
            let (mut i, mut ranges) = (0, 0usize);
            while i < lexed.len() {
                let op = match &lexed[i] {
                    Value::Operator(o) if o == "begincodespacerange" || o == "begincidrange" => o,
                    _ => {
                        i += 1;
                        continue;
                    }
                };
                let Some(n) = count(i) else {
                    break 'f (ranges, false);
                };
                i += 1;
                for _ in 0..n {
                    let (Some(start), Some(end)) = (string(i), string(i + 1)) else {
                        break 'f (ranges, false);
                    };
                    let fails = if op == "begincodespacerange" {
                        start.len() != end.len()
                    } else {
                        !matches!(lexed.get(i + 2), Some(Value::Integer(_)))
                    };
                    if fails {
                        break 'f (ranges, false);
                    }
                    ranges += 1;
                    i += 2;
                }
                i += 1;
            }
            (ranges, true)
        };
        (unicode, bytes)
    }

    /// All values, nested ones included, and how deep arrays and
    /// dictionaries nest.
    fn values_and_depth(lexed: &[adobe_cmap_parser::Value]) -> (usize, usize) {
        use adobe_cmap_parser::Value;
        lexed.iter().fold((0, 0), |(n, d), v| {
            let (inner, depth) = match v {
                Value::Array(a) => {
                    let (i, e) = values_and_depth(a);
                    (i, e + 1)
                }
                Value::Dictionary(m) => m.values().fold((0, 1), |(n, d), v| {
                    let (i, e) = values_and_depth(std::slice::from_ref(v));
                    (n + i, d.max(e + 1))
                }),
                _ => (0, 0),
            };
            (n + 1 + inner, d.max(depth))
        })
    }

    /// Small random CMaps, well-formed and broken: counts, ranges in
    /// groups (reversed ones often), destinations of every length, arrays
    /// of the right and wrong size, operand counts too small, too large
    /// and missing, nested and unclosed `begin…`/`end…`, comments, odd and
    /// spaced hexadecimal strings, literal strings, dictionaries, stray
    /// bytes.
    fn random_cmap(rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        let hex = |rng: &mut Rng, out: &mut Vec<u8>| {
            let len = [0, 1, 1, 2, 2, 2, 3, 4, 5][rng.below(9)];
            let wide = rng.below(8) == 0;
            out.push(b'<');
            for k in 0..len {
                // Mostly small codes, so ranges stay small.
                let byte = if k + 1 < len && !wide {
                    [0u8, 0, 0, 1, 0xFF][rng.below(5)]
                } else {
                    rng.below(256) as u8
                };
                out.extend_from_slice(format!("{byte:02X}").as_bytes());
                match rng.below(12) {
                    0 => out.push(b' '),
                    1 => out.push(b'0'),
                    _ => {}
                }
            }
            if rng.below(16) == 0 {
                out.push(b'A');
            }
            out.push(b'>');
        };
        let words: &[&[u8]] = &[
            b"beginbfchar",
            b"endbfchar",
            b"beginbfrange",
            b"endbfrange",
            b"begincodespacerange",
            b"endcodespacerange",
            b"begincidrange",
            b"endcidrange",
            b"begincmap",
            b"endcmap",
            b"def",
            b"true",
            b"false",
            b"0",
            b"1",
            b"2",
            b"3",
            b"-1",
            b"+2",
            b"1.5",
            b".5",
            b"99999999999999999999",
            b"[",
            b"]",
            b"[]",
            b"<<",
            b">>",
            b"/a",
            b"/a#41",
            b"/a#4",
            b"%c\n",
            b"%c",
            b"(a)",
            b"(\\001)",
            b"()",
            b"(\\()",
            b"(()",
            b")",
            b"{",
            b"x",
            b"\0",
            b"\r",
            b"<",
            b">",
        ];
        for _ in 0..1 + rng.below(12) {
            match rng.below(10) {
                // A group of operands as the functions read them.
                0..=3 => {
                    let op: &[u8] = [
                        b"beginbfrange" as &[u8],
                        b"beginbfchar",
                        b"begincodespacerange",
                        b"begincidrange",
                    ][rng.below(4)];
                    let n = rng.below(4);
                    out.extend_from_slice(format!("{} ", n + rng.below(2)).as_bytes());
                    out.extend_from_slice(op);
                    for _ in 0..n {
                        out.push(b' ');
                        hex(rng, &mut out);
                        out.push(b' ');
                        hex(rng, &mut out);
                        out.push(b' ');
                        match rng.below(5) {
                            0 => {
                                out.push(b'[');
                                for _ in 0..rng.below(4) {
                                    hex(rng, &mut out);
                                }
                                out.push(b']');
                            }
                            1 => out.extend_from_slice(b"7"),
                            _ => hex(rng, &mut out),
                        }
                    }
                    if rng.below(3) != 0 {
                        out.extend_from_slice(b" end");
                    }
                }
                4..=5 => hex(rng, &mut out),
                6 => out.push(rng.below(256) as u8),
                _ => out.extend_from_slice(words[rng.below(words.len())]),
            }
            out.extend_from_slice([b" " as &[u8], b"\n", b"", b"\t", b"\0", b"%x\n"][rng.below(6)]);
        }
        out
    }

    /// A small deterministic generator (xorshift).
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    /// The root-cause check of F-045: for random CMaps, well-formed and
    /// broken, the scan counts at least the codes and ranges that
    /// adobe-cmap-parser inserts, reads at least the values its parser
    /// reads and nests at least as deep. The replay of its functions is
    /// checked against the real ones wherever they return. More cases:
    /// `PHURAX_FONT_CASES`, another seed: `PHURAX_FONT_SEED`.
    #[test]
    fn the_scan_never_counts_less_than_the_parser() {
        let var = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(default)
        };
        let cases = var("PHURAX_FONT_CASES", 20_000);
        let mut rng = Rng(var("PHURAX_FONT_SEED", 0x5eed_f045) | 1);
        let mut checked = 0;
        for _ in 0..cases {
            let data = random_cmap(&mut rng);
            let text = String::from_utf8_lossy(&data);
            let parse = scan(&data, Grammar::CMap);
            if parse.too_deep() {
                continue;
            }
            // The parser panics on some names (not UTF-8): nothing inserted.
            let lexed = match std::panic::catch_unwind(|| adobe_cmap_parser::parse(&data)) {
                Ok(Ok(lexed)) => lexed,
                _ => continue,
            };
            let ((codes, unicode_ok), (ranges, bytes_ok)) = replay(&lexed);
            assert!(
                parse.codes >= codes,
                "codes {} < {codes}: {text:?}",
                parse.codes
            );
            assert!(
                parse.ranges >= ranges,
                "ranges {} < {ranges}: {text:?}",
                parse.ranges
            );
            let (values, depth) = values_and_depth(&lexed);
            assert!(
                parse.values >= values,
                "values {} < {values}: {text:?}",
                parse.values
            );
            assert!(
                parse.depth >= depth,
                "depth {} < {depth}: {text:?}",
                parse.depth
            );
            // The replay against the real functions (a debug build panics
            // on overflows a release build wraps, so it may fail earlier).
            if codes <= 1 << 20 {
                let real = std::panic::catch_unwind(|| adobe_cmap_parser::get_unicode_map(&data));
                if let Ok(Ok(map)) = real {
                    assert!(unicode_ok, "replay fails, real returns: {text:?}");
                    assert!(
                        map.len() as u64 <= codes,
                        "{} > {codes}: {text:?}",
                        map.len()
                    );
                    checked += 1;
                }
            }
            let real = std::panic::catch_unwind(|| adobe_cmap_parser::get_byte_mapping(&data));
            if let Ok(Ok(map)) = real {
                assert!(bytes_ok, "replay fails, real returns: {text:?}");
                assert_eq!(map.codespace.len() + map.cid.len(), ranges, "{text:?}");
            }
        }
        assert!(checked > cases / 10, "{checked} of {cases} returned");
    }

    /// The Type1 parser: the scan reads at least the values it reads and
    /// nests at least as deep.
    #[test]
    fn the_type1_scan_reads_at_least_what_the_parser_reads() {
        use type1_encoding_parser::Value;
        fn count(values: &[Value]) -> (usize, usize) {
            values.iter().fold((0, 0), |(n, d), v| {
                let (inner, depth) = match v {
                    Value::Array(a) | Value::Procedure(a) => {
                        let (i, e) = count(a);
                        (i, e + 1)
                    }
                    Value::Dictionary(m) => m.values().fold((0, 1), |(n, d), v| {
                        let (i, e) = count(std::slice::from_ref(v));
                        (n + i, d.max(e + 1))
                    }),
                    _ => (0, 0),
                };
                (n + 1 + inner, d.max(depth))
            })
        }
        let mut rng = Rng(0x7e1 | 1);
        for _ in 0..20_000 {
            let mut data = random_cmap(&mut rng);
            if rng.below(3) == 0 {
                data.extend_from_slice(b" {1 {/a} [2]} dup 0 /a put");
            }
            let parse = scan(&data, Grammar::Type1);
            if parse.too_deep() {
                continue;
            }
            let Ok(Ok(lexed)) = std::panic::catch_unwind(|| type1_encoding_parser::parse(&data))
            else {
                continue;
            };
            let (values, depth) = count(&lexed);
            let text = String::from_utf8_lossy(&data);
            assert!(
                parse.values >= values,
                "values {} < {values}: {text:?}",
                parse.values
            );
            assert!(
                parse.depth >= depth,
                "depth {} < {depth}: {text:?}",
                parse.depth
            );
        }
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

    /// F-010: the glyphs and codes of a CFF program are read from its
    /// header as cff-parser reads them; one it cannot follow is charged as
    /// the largest program.
    #[test]
    fn cff_programs_are_counted_from_their_header() {
        assert_eq!(cff_counts(&cff_program(300, 0)), Some((300, 255, 0)));
        assert_eq!(cff_counts(&cff_program(1000, 3)), Some((1000, 3 * 256, 0)));
        assert_eq!(
            cff_counts(&cff_program(u16::MAX, 255)),
            Some((CFF_MAX_GLYPHS, CFF_MAX_CODES, 0))
        );
        // A format 1 range ends at code 255.
        let mut data = cff_program(1000, 1);
        let at = data.len() - (1000 + 1) - 3 - 2;
        assert_eq!(&data[at..at + 2], &[0, 255]);
        data[at] = 200;
        assert_eq!(cff_counts(&data), Some((1000, 56, 0)));
        // Cut short, not CFF, or empty: the largest program.
        let largest = cff(&[]).work;
        let program = cff_program(300, 0);
        for data in [
            &program[..program.len() - 10],
            &b"\x02\x00\x04\x01"[..],
            &[],
        ] {
            assert_eq!(cff_counts(data), None);
            // Its strings as long as the program.
            assert_eq!(cff(data).work, largest + 256 * data.len());
        }
        assert!(cff(&program).work < largest / 16);
    }

    /// F-018: pdf-extract checks the String INDEX entry a code names to be
    /// UTF-8 at every code (up to 256): one entry of megabytes named by
    /// every glyph is charged for each code.
    #[test]
    fn cff_string_entries_are_charged_per_code() {
        let named = cff_program_named(300, 1, 1 << 20);
        assert_eq!(cff_counts(&named), Some((300, 256, 1 << 20)));
        assert!(cff(&named).work >= 256 << 20);
        // The standard encoding names only standard strings.
        let standard = cff_program_named(300, 0, 1 << 20);
        assert_eq!(cff_counts(&standard), Some((300, 255, 0)));
        // Short glyph names cost little.
        assert!(
            cff(&cff_program_named(300, 1, 16)).work < cff(&cff_program(300, 1)).work + (8 << 10)
        );
    }

    /// F-009: the longest string of a CMap bounds what a `/ToUnicode`
    /// entry pdf-extract normalises can hold.
    #[test]
    fn the_longest_string_is_counted() {
        let long = format!("<{}>", "0301".repeat(1000));
        let text = format!(
            "1 beginbfchar <41> {long} endbfchar 1 beginbfrange <42> <43> [<0041> {long}] endbfrange"
        );
        assert_eq!(cmap(&text).longest, 2000);
        assert_eq!(cmap("1 beginbfchar <41> (AB) endbfchar").longest, 2);
    }
}

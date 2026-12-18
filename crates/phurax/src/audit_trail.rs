//! The audit trail: every `phurax::audit` event (`#[audited]` endpoints,
//! denied policies, MCP tools, LLM switches, your own
//! `tracing::info!(target: "phurax::audit", …)`) is also logged as a
//! hash-chained record, and checkpoints are signed with ML-DSA-65.
//! `cargo-phurax audit-trail verify` proves that no record of an exported log
//! was altered, removed, inserted or reordered up to its last signed record;
//! records cut after that and whole chains left out are only found against
//! expectations from outside the log ([`Expect`]). See [`phurax_trail`] for
//! the format.
//!
//! ```toml
//! [audit_trail]
//! key_id = "a2026"
//! # signing_key from PHURAX_AUDIT_TRAIL__SIGNING_KEY (`cargo-phurax audit-trail key a2026`)
//! checkpoint_secs = 60
//! checkpoint_every = 1000
//! ```
//!
//! Events wait for the writer in a queue of [`QUEUE`] events; strings
//! longer than [`MAX_FIELD_BYTES`] (a request path, a message) are cut
//! first and end with `…`, so the queue's memory is bounded too. Refusals,
//! failures and events that name no caller (no `subject`: anything an
//! anonymous client can provoke cheaply: refused requests and logins, rate
//! limits, denied policies, anonymous calls) take at most [`REFUSALS`]
//! places of it, so a flood of them cannot crowd out the successful actions
//! of authenticated callers (`#[audited]` changes, approvals) logged
//! meanwhile. Log your own events with a `subject` to keep them out of
//! that quota. Half of those places are kept for the first refusal
//! of each source (client address, an IPv6 client by its `/64`; else the
//! subject) and action in a minute, so a flood of cheap `401`s does not
//! hide the first refused login or API key of the same or another client.
//! An eighth of those is kept for the first refusal of each caller the
//! event names (`subject`) and action in a minute ([`CALLER_SEEN`] of
//! them), which refusals from many networks cannot use up.
//! Other events (those of authenticated callers) take at most
//! [`PER_PRINCIPAL`] places per caller and [`PRINCIPAL_EVENTS`] together,
//! an eighth of which is kept for callers with fewer than
//! [`FEW_PER_PRINCIPAL`] events waiting: accounts that collude to fill the
//! queue still leave room for the actions of about a thousand others.
//! A flood beyond that never blocks the request that logs an event: the
//! event is dropped and counted (`audit_trail_dropped_total`), and the next
//! record of the chain is an `audit_trail.dropped` event with the count
//! and, for dropped refusals, the counts per action and per source and
//! action (the most frequent [`DROPPED_SOURCES`]), so the gap and who
//! caused it are in the signed trail itself.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use phurax_core::{Config, Container, Error, Result};
use phurax_trail::{FIELD, SigningKey, Writer};

/// Checks exported trails (what `cargo-phurax audit-trail verify` runs).
pub use phurax_trail::{Expect, Report, Start, verify, verify_from, verify_with};
use serde_json::{Map, Value};
use tokio::sync::{mpsc, oneshot};

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrailConfig {
    key_id: Option<String>,
    signing_key: Option<String>,
    checkpoint_secs: u64,
    checkpoint_every: u64,
}

impl Default for TrailConfig {
    fn default() -> Self {
        Self {
            key_id: None,
            signing_key: None,
            checkpoint_secs: 60,
            checkpoint_every: 1000,
        }
    }
}

/// Most events waiting for the writer.
pub const QUEUE: usize = 65_536;

/// Most refusals and failures waiting for the writer: the rest of
/// [`QUEUE`] stays free for other events. Half of them are kept for the
/// first refusal of a source and action in a minute.
pub const REFUSALS: usize = QUEUE / 2;

/// Most events of one caller (`subject` or `principal`) that are not
/// refusals waiting for the writer: one caller flooding an `#[audited]`
/// endpoint cannot crowd out the actions of others.
pub const PER_PRINCIPAL: usize = QUEUE / 16;

/// Most events that are not refusals waiting for the writer (the places
/// [`REFUSALS`] leaves). An eighth of them is kept for callers with fewer
/// than [`FEW_PER_PRINCIPAL`] events waiting, so callers that together
/// fill the rest (several accounts at their share) still leave room for
/// the actions of about a thousand others.
pub const PRINCIPAL_EVENTS: usize = QUEUE - REFUSALS;

/// Events a caller may have waiting and still get one of the kept places.
pub const FEW_PER_PRINCIPAL: usize = 4;

/// Longest string of a queued event in bytes: longer ones (a request path,
/// a message: chosen by whoever sends the request) are cut and end with
/// `…`, so the cap on events also bounds the memory of the queue.
pub const MAX_FIELD_BYTES: usize = 2048;

/// Most (source, action) pairs of dropped refusals an
/// `audit_trail.dropped` record names; the rest are counted together.
pub const DROPPED_SOURCES: usize = 1000;

/// How long a (source, action) pair counts as seen.
const WINDOW: Duration = Duration::from_secs(60);
/// Most pairs remembered per window (past that, none counts as first).
/// Past half of it, new pairs count per network (an IPv6 `/48`, an IPv4
/// `/24`) and action, so many addresses of one network cannot use it up.
const SEEN: usize = 16_384;
/// Most (caller, action) pairs of refusals that name a caller (`subject`)
/// remembered per window for the places kept for them; past that, none
/// counts as first there.
pub const CALLER_SEEN: usize = 2048;
/// Most actions counted separately in a gap record.
const DROPPED_ACTIONS: usize = 100;

/// The refusals of the sink: how many wait for the writer, the (source,
/// action) pairs seen in this window, and what was dropped.
struct Refusals {
    waiting: AtomicUsize,
    /// Most refusals waiting.
    max: usize,
    /// Most refusals waiting that are not the first of their pair.
    max_repeated: usize,
    /// Most first refusals of one network (all its actions together) under
    /// pressure: a 128th of the places left then (at least 1).
    network_firsts: usize,
    /// Places of the first-refusal half kept for the first refusal of a
    /// caller the event names: an eighth. Refusals that only
    /// a client address tells apart, from however many networks, cannot
    /// take them (F-020).
    caller_firsts: usize,
    tally: Mutex<Tally>,
    /// Most events of one caller waiting (events that are no refusals).
    per_principal: usize,
    /// Most events that are not refusals waiting, of all callers.
    principal_events: usize,
    /// Events waiting per caller (callers with none are removed), and in
    /// total.
    principals: Mutex<(HashMap<String, usize>, usize)>,
}

#[derive(Default)]
struct Tally {
    window: Option<Instant>,
    seen: HashSet<(String, String)>,
    /// The (caller, action) pairs that took a place kept for callers in
    /// this window, at most [`CALLER_SEEN`].
    callers: HashSet<(String, String)>,
    /// First refusals per network under pressure, in this window.
    firsts: HashMap<String, usize>,
    /// Dropped refusals per action, per (source, action), and once that is
    /// full per (network, action).
    by_action: HashMap<String, u64>,
    by_source: HashMap<(String, String), u64>,
    by_network: HashMap<(String, String), u64>,
    /// Dropped refusals of pairs past the limits.
    other: u64,
    /// Dropped refusals of actions past [`DROPPED_ACTIONS`].
    other_actions: u64,
    /// Events dropped per caller over its share, up to
    /// [`DROPPED_SOURCES`] callers; the rest counted together.
    by_principal: HashMap<String, u64>,
    other_principals: u64,
}

/// The network of a refusal's source (see [`source_of`]): an IPv6 `/64` by
/// its `/48`, an IPv4 address by its `/24`; a subject (or nobody) is its
/// own.
fn network_of(source: &str) -> String {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if let Some(net) = source
        .strip_suffix("/64")
        .and_then(|n| n.parse::<Ipv6Addr>().ok())
    {
        let net = Ipv6Addr::from(u128::from(net) & (u128::MAX << 80));
        return format!("{net}/48");
    }
    if let Ok(v4) = source.parse::<Ipv4Addr>() {
        let net = Ipv4Addr::from(u32::from(v4) & 0xffff_ff00);
        return format!("{net}/24");
    }
    source.to_string()
}

impl Refusals {
    fn new(max: usize) -> Self {
        Self {
            waiting: AtomicUsize::new(0),
            max,
            max_repeated: max - max / 2,
            network_firsts: (max / 2 - max / 4).div_ceil(128).max(1),
            caller_firsts: max / 2 / 8,
            tally: Mutex::new(Tally::default()),
            per_principal: PER_PRINCIPAL,
            principal_events: PRINCIPAL_EVENTS,
            principals: Mutex::new((HashMap::new(), 0)),
        }
    }

    /// Takes a place for an event of `principal`, if it has fewer than
    /// `per_principal` waiting and there is room: in the open places, or
    /// in the eighth kept for callers with fewer than
    /// [`FEW_PER_PRINCIPAL`] waiting.
    fn take_principal(&self, principal: &str) -> bool {
        let mut guard = self.principals.lock().unwrap_or_else(|e| e.into_inner());
        let (waiting, total) = &mut *guard;
        let n = waiting.get(principal).copied().unwrap_or(0);
        if n >= self.per_principal {
            return false;
        }
        let open = self.principal_events - self.principal_events / 8;
        if *total >= open && !(n < FEW_PER_PRINCIPAL && *total < self.principal_events) {
            return false;
        }
        *waiting.entry(principal.to_string()).or_default() += 1;
        *total += 1;
        true
    }

    /// Gives back the place of an event of `principal`.
    fn release_principal(&self, principal: &str) {
        let mut guard = self.principals.lock().unwrap_or_else(|e| e.into_inner());
        let (waiting, total) = &mut *guard;
        if let Some(n) = waiting.get_mut(principal) {
            *n = n.saturating_sub(1);
            *total = total.saturating_sub(1);
            if *n == 0 {
                waiting.remove(principal);
            }
        }
    }

    /// Gives back the places of an event the writer took (or that found
    /// no place in the channel).
    fn release(&self, quota: &Quota) {
        match quota {
            Quota::Refusal => {
                self.waiting.fetch_sub(1, Ordering::Relaxed);
            }
            Quota::Principal(p) => self.release_principal(p),
        }
    }

    /// Counts an event of `principal` dropped over its share.
    fn dropped_principal(&self, principal: &str) {
        let mut t = self.tally();
        if t.by_principal.contains_key(principal) || t.by_principal.len() < DROPPED_SOURCES {
            *t.by_principal.entry(principal.to_string()).or_default() += 1;
        } else {
            t.other_principals += 1;
        }
    }

    /// The callers whose events were dropped over their share, for a gap
    /// record; they start again.
    fn take_principals(&self) -> Option<Value> {
        let mut t = self.tally();
        if t.by_principal.is_empty() && t.other_principals == 0 {
            return None;
        }
        let mut list: Vec<_> = std::mem::take(&mut t.by_principal).into_iter().collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let by_principal: Vec<Value> = list
            .into_iter()
            .map(|(who, n)| serde_json::json!({ "principal": who, "count": n }))
            .collect();
        Some(serde_json::json!({
            "by_principal": by_principal,
            "other": std::mem::take(&mut t.other_principals),
        }))
    }

    /// The same with `n` places per caller.
    #[cfg(test)]
    fn with_share(mut self, n: usize) -> Self {
        self.per_principal = n;
        self
    }

    /// The same with `n` places for events that are not refusals.
    #[cfg(test)]
    fn with_principal_events(mut self, n: usize) -> Self {
        self.principal_events = n;
        self
    }

    fn tally(&self) -> std::sync::MutexGuard<'_, Tally> {
        self.tally.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `pair` is new in this window (and remembers it), with
    /// `waiting` refusals queued. Under pressure (half of [`SEEN`] used, or
    /// half of the places kept for first refusals taken), a pair is new
    /// only if its network and action are too, and those are remembered
    /// instead, and one network (all its actions together) gets at most
    /// `network_firsts` of them: a flood from many addresses or actions of
    /// one network gets a few first refusals, not thousands, and the rest
    /// of the reservation needs at least 128 networks. The last
    /// `caller_firsts` places are only for the first refusal of a `caller`
    /// (the `subject` it names) and action, so a flood from many networks
    /// that uses up [`SEEN`] and the other places still leaves an
    /// authenticated caller's first refusal a place (F-020).
    fn first(&self, pair: &(String, String), caller: Option<&str>, waiting: usize) -> bool {
        let now = Instant::now();
        let mut t = self.tally();
        if t.window.is_none_or(|w| now.duration_since(w) >= WINDOW) {
            t.window = Some(now);
            t.seen.clear();
            t.callers.clear();
            t.firsts.clear();
        }
        let by_source =
            waiting < self.max - self.caller_firsts && self.first_of_source(&mut t, pair, waiting);
        let Some(caller) = caller else {
            return by_source;
        };
        if t.callers.len() >= CALLER_SEEN {
            return by_source;
        }
        // Remembered also when its source had a place: one first per caller
        // and action, not one of each kind.
        t.callers.insert((caller.to_string(), pair.1.clone())) || by_source
    }

    /// [`Refusals::first`] by the refusal's source (its client address or
    /// network).
    fn first_of_source(&self, t: &mut Tally, pair: &(String, String), waiting: usize) -> bool {
        if t.seen.contains(pair) || t.seen.len() >= SEEN {
            return false;
        }
        let reserved_half = self.max_repeated + (self.max - self.max_repeated) / 2;
        if t.seen.len() >= SEEN / 2 || waiting >= reserved_half {
            let network = network_of(&pair.0);
            let taken = t.firsts.get(&network).copied().unwrap_or(0);
            if taken >= self.network_firsts || !t.seen.insert((network.clone(), pair.1.clone())) {
                return false;
            }
            *t.firsts.entry(network).or_default() += 1;
            return true;
        }
        t.seen.insert(pair.clone());
        true
    }

    /// Counts a dropped refusal of `pair`.
    fn dropped(&self, pair: (String, String)) {
        let mut t = self.tally();
        let action_known = t.by_action.contains_key(&pair.1) || t.by_action.len() < DROPPED_ACTIONS;
        if action_known {
            *t.by_action.entry(pair.1.clone()).or_default() += 1;
        } else {
            t.other_actions += 1;
        }
        if t.by_source.contains_key(&pair) || t.by_source.len() < DROPPED_SOURCES {
            *t.by_source.entry(pair).or_default() += 1;
            return;
        }
        // Many sources: counted per network from now on.
        let network = (network_of(&pair.0), pair.1);
        if t.by_network.contains_key(&network) || t.by_network.len() < DROPPED_SOURCES {
            *t.by_network.entry(network).or_default() += 1;
        } else {
            t.other += 1;
        }
    }

    /// The counts of dropped refusals so far, for a gap record; they start
    /// again.
    fn take(&self) -> Option<Value> {
        let mut t = self.tally();
        if t.by_source.is_empty() && t.by_network.is_empty() && t.other == 0 {
            return None;
        }
        let by_action: Map<String, Value> = std::mem::take(&mut t.by_action)
            .into_iter()
            .map(|(a, n)| (a, n.into()))
            .collect();
        let sorted = |map: HashMap<(String, String), u64>, name: &str| -> Vec<Value> {
            let mut list: Vec<_> = map.into_iter().collect();
            list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            list.into_iter()
                .map(|((who, action), n)| serde_json::json!({ name: who, "action": action, "count": n }))
                .collect()
        };
        let by_source = sorted(std::mem::take(&mut t.by_source), "source");
        let by_network = sorted(std::mem::take(&mut t.by_network), "network");
        let other = std::mem::take(&mut t.other);
        let other_actions = std::mem::take(&mut t.other_actions);
        Some(serde_json::json!({
            "by_action": by_action,
            "other_actions": other_actions,
            "by_source": by_source,
            "by_network": by_network,
            "other": other,
        }))
    }
}

/// Who a refusal is counted against: its client address (an IPv6 client by
/// its `/64`), else its subject, else nobody (`""`).
fn source_of(fields: &Map<String, Value>) -> String {
    use std::net::IpAddr;
    let ip = fields
        .get("client_ip")
        .and_then(Value::as_str)
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical());
    match ip {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let net = std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64));
            format!("{net}/64")
        }
        None => fields
            .get("subject")
            .and_then(Value::as_str)
            .map(|s| format!("subject:{s}"))
            .unwrap_or_default(),
    }
}

enum Message {
    /// Level, fields, time, and the place it holds.
    Event(String, Map<String, Value>, String, Quota),
    Stop(oneshot::Sender<()>),
}

/// The place a queued event holds until the writer takes it.
#[derive(Debug, PartialEq)]
enum Quota {
    /// One of [`REFUSALS`].
    Refusal,
    /// One of its caller's [`PER_PRINCIPAL`].
    Principal(String),
}

fn now() -> String {
    jiff::Timestamp::now().to_string()
}

fn config_error(msg: impl std::fmt::Display) -> Error {
    Error::config(format!("audit_trail: {msg}"))
}

/// The signing key from `[audit_trail]`; in dev and test without one, a key
/// for this run only.
fn signing_key(config: &Config, cfg: &TrailConfig) -> Result<(SigningKey, bool)> {
    match (&cfg.key_id, &cfg.signing_key) {
        (Some(id), Some(seed)) => {
            let seed = B64.decode(seed.trim()).map_err(|_| {
                config_error(
                    "signing_key (PHURAX_AUDIT_TRAIL__SIGNING_KEY) is not base64url; create one \
                     with `cargo-phurax audit-trail key <id>`",
                )
            })?;
            let key = SigningKey::from_seed(id, &seed).map_err(|e| {
                config_error(format!(
                    "{e}; create the key with `cargo-phurax audit-trail key <id>`"
                ))
            })?;
            Ok((key, false))
        }
        (None, None) if config.profile().is_dev_or_test() => {
            let seed = phurax_trail::generate_seed().map_err(config_error)?;
            Ok((
                SigningKey::from_seed("dev", &seed).map_err(config_error)?,
                true,
            ))
        }
        _ => Err(config_error(
            "set key_id and signing_key (PHURAX_AUDIT_TRAIL__SIGNING_KEY, from the environment or \
             [secrets]): `cargo-phurax audit-trail key a1` prints both",
        )),
    }
}

/// Starts the trail with the application and closes it with a signed stop
/// record at shutdown.
#[derive(Default)]
pub(crate) struct AuditTrailExtension {
    running: Mutex<Option<(phurax_core::audit::AuditSink, mpsc::Sender<Message>)>>,
}

/// The public key (base64url) of a signing key seed: what verifiers trust.
pub fn public_key(key_id: &str, seed: &[u8]) -> Result<String> {
    SigningKey::from_seed(key_id, seed)
        .map(|k| k.public_key())
        .map_err(config_error)
}

/// The last records, kept in dev and test (Dev UI, tests).
static RECENT: Mutex<std::collections::VecDeque<String>> =
    Mutex::new(std::collections::VecDeque::new());
static KEEP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const KEPT: usize = 1000;

/// The last 1000 records written in this process, oldest first; only in dev
/// and test (empty in prod: the log is the trail). Past 1000 records the
/// chain's start record is no longer among them: verify those with
/// [`verify_from`] and [`Start::allow_partial`].
pub fn recent() -> Vec<String> {
    RECENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}

fn emit(record: &str) {
    metrics::counter!("audit_trail_records_total").increment(1);
    tracing::info!(target: "phurax::audit_trail", audit_trail = record, "audit trail");
    if KEEP.load(std::sync::atomic::Ordering::Relaxed) {
        let mut kept = RECENT.lock().unwrap_or_else(|e| e.into_inner());
        if kept.len() == KEPT {
            kept.pop_front();
        }
        kept.push_back(record.to_string());
    }
}

#[async_trait::async_trait]
impl phurax_core::Extension for AuditTrailExtension {
    fn name(&self) -> &'static str {
        "audit-trail"
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        debug_assert_eq!(FIELD, "audit_trail");
        let config = container.config();
        let cfg: TrailConfig = config.get_section("audit_trail")?;
        if !(1..=3600).contains(&cfg.checkpoint_secs) {
            return Err(config_error("checkpoint_secs: use 1 to 3600"));
        }
        if !(1..=100_000).contains(&cfg.checkpoint_every) {
            return Err(config_error("checkpoint_every: use 1 to 100000"));
        }
        let (key, ephemeral) = signing_key(config, &cfg)?;
        KEEP.store(
            config.profile().is_dev_or_test(),
            std::sync::atomic::Ordering::Relaxed,
        );
        let app: String = config.get_or("app.name", "phurax".to_string())?;
        let mut id = [0u8; 8];
        aws_lc_rs::rand::fill(&mut id)
            .map_err(|_| Error::internal(std::io::Error::other("no randomness")))?;
        let chain = format!(
            "{app}/{}",
            id.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        let fingerprint = phurax_trail::hash(&key.public_key());
        let key_id = key.id().to_string();
        let mut writer = Writer::new(chain.clone(), key);
        let mut info = Map::new();
        info.insert("app".into(), app.into());
        info.insert("version".into(), env!("CARGO_PKG_VERSION").into());
        info.insert(
            "profile".into(),
            format!("{:?}", config.profile()).to_lowercase().into(),
        );
        emit(&writer.start(&now(), info).map_err(config_error)?);
        if ephemeral {
            tracing::warn!(
                chain,
                "audit trail: no [audit_trail] signing_key, signed with a key for this run only \
                 (dev/test)"
            );
        } else {
            tracing::info!(chain, key = key_id, fingerprint, "audit trail started");
        }

        let (tx, mut rx) = mpsc::channel::<Message>(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(REFUSALS));
        let sink = queue_sink(tx.clone(), dropped.clone(), refusals.clone());
        let every = cfg.checkpoint_every;
        let period = Duration::from_secs(cfg.checkpoint_secs);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.tick().await;
            let fail = |e: String| tracing::error!(error = e, "audit trail: record failed");
            loop {
                tokio::select! {
                    message = rx.recv() => match message {
                        Some(Message::Event(level, mut fields, at, quota)) => {
                            refusals.release(&quota);
                            if let Some(r) = note_dropped(&mut writer, &dropped, &refusals) {
                                match r {
                                    Ok(r) => emit(&r),
                                    Err(e) => fail(e),
                                }
                            }
                            fields.insert("level".into(), level.to_lowercase().into());
                            match writer.event(&at, Value::Object(fields)) {
                                Ok(r) => emit(&r),
                                Err(e) => fail(e),
                            }
                            if writer.unsigned() >= every {
                                match writer.checkpoint(&now()) {
                                    Ok(r) => emit(&r),
                                    Err(e) => fail(e),
                                }
                            }
                        }
                        Some(Message::Stop(done)) => {
                            if let Some(r) = note_dropped(&mut writer, &dropped, &refusals) {
                                match r {
                                    Ok(r) => emit(&r),
                                    Err(e) => fail(e),
                                }
                            }
                            match writer.stop(&now()) {
                                Ok(r) => emit(&r),
                                Err(e) => fail(e),
                            }
                            let _ = done.send(());
                            return;
                        }
                        None => return,
                    },
                    _ = tick.tick() => {
                        if let Some(r) = note_dropped(&mut writer, &dropped, &refusals) {
                            match r {
                                Ok(r) => emit(&r),
                                Err(e) => fail(e),
                            }
                        }
                        if writer.unsigned() > 0 {
                            match writer.checkpoint(&now()) {
                                Ok(r) => emit(&r),
                                Err(e) => fail(e),
                            }
                        }
                    }
                }
            }
        });
        phurax_core::audit::add_sink(sink.clone());
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = Some((sink, tx));
        Ok(())
    }

    async fn on_stop(&self) {
        let running = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some((sink, tx)) = running {
            phurax_core::audit::clear_sink(&sink);
            let (done, wait) = oneshot::channel();
            let _ = tokio::time::timeout(Duration::from_secs(5), async move {
                if tx.send(Message::Stop(done)).await.is_ok() {
                    let _ = wait.await;
                }
            })
            .await;
        }
    }
}

/// Whether an event counts against [`REFUSALS`]: a refusal or failure, or
/// any event that names no caller: the kinds an anonymous client can
/// provoke in bulk (a logout or a public `#[audited]` endpoint called
/// anonymously would otherwise take places kept for authenticated
/// actions). The outcomes are those `security_events` maps to OCSF
/// `Failure` (keep the two lists the same; the caller rule is this queue's
/// own).
fn refusal(fields: &Map<String, Value>) -> bool {
    let action = fields.get("action").and_then(Value::as_str).unwrap_or("");
    anonymous(fields)
        || matches!(
            fields.get("outcome").and_then(Value::as_str),
            Some("failure" | "denied" | "anonymous" | "refused" | "cancelled")
        )
        || fields
            .get("status")
            .and_then(Value::as_u64)
            .is_some_and(|s| s >= 400)
        || action.ends_with("refused")
        || action.ends_with("failed")
        || matches!(action, "rate_limit" | "policy.denied" | "passkey.cloned")
}

/// The caller an event names (`subject`, else `principal`), unless it is
/// [`anonymous`].
fn principal_of(fields: &Map<String, Value>) -> Option<String> {
    ["subject", "principal"].iter().find_map(|k| {
        fields
            .get(*k)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty() && *s != "anonymous")
            .map(String::from)
    })
}

/// Whether an event names no caller: no `subject` or `principal`, or an
/// empty one, or `anonymous` (what `#[audited]` records without one).
fn anonymous(fields: &Map<String, Value>) -> bool {
    !["subject", "principal"].iter().any(|k| {
        fields
            .get(*k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty() && s != "anonymous")
    })
}

/// The sink of `phurax::audit`: queues an event for the writer without
/// ever waiting. Refusals take at most `refusals.max` places (counted in
/// `refusals.waiting` until the writer takes them), half of them only for
/// the first refusal of a (source, action) pair in a window; any other
/// event takes at most `refusals.per_principal` places per caller. An event
/// that finds no place is counted in `dropped` (a refusal also per pair, an
/// event over its caller's share also per caller).
fn queue_sink(
    tx: mpsc::Sender<Message>,
    dropped: Arc<AtomicU64>,
    refusals: Arc<Refusals>,
) -> phurax_core::audit::AuditSink {
    Arc::new(move |level, mut fields| {
        fields.values_mut().for_each(cut_long_strings);
        // No logging here (inside the subscriber): the writer reports the
        // gap with the next record.
        let drop_one = || {
            dropped.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("audit_trail_dropped_total").increment(1);
        };
        let is_refusal = refusal(&fields);
        let pair = is_refusal.then(|| {
            let action = fields.get("action").and_then(Value::as_str).unwrap_or("");
            (source_of(&fields), action.to_string())
        });
        if let Some(pair) = &pair {
            let waiting = refusals.waiting.fetch_add(1, Ordering::Relaxed);
            let caller = principal_of(&fields);
            let room = waiting < refusals.max_repeated
                || (waiting < refusals.max && refusals.first(pair, caller.as_deref(), waiting));
            if !room {
                refusals.waiting.fetch_sub(1, Ordering::Relaxed);
                refusals.dropped(pair.clone());
                drop_one();
                return;
            }
        }
        let quota = match &pair {
            Some(_) => Quota::Refusal,
            // Not a refusal, so it names a caller.
            None => {
                let principal = principal_of(&fields).unwrap_or_default();
                if !refusals.take_principal(&principal) {
                    refusals.dropped_principal(&principal);
                    drop_one();
                    return;
                }
                Quota::Principal(principal)
            }
        };
        if let Err(e) = tx.try_send(Message::Event(level.to_string(), fields, now(), quota)) {
            let (mpsc::error::TrySendError::Full(Message::Event(.., quota))
            | mpsc::error::TrySendError::Closed(Message::Event(.., quota))) = &e
            else {
                return;
            };
            refusals.release(quota);
            if let mpsc::error::TrySendError::Full(_) = e {
                // Counted against its source or caller, so the gap record
                // names whose events were dropped.
                match (pair, quota) {
                    (Some(pair), _) => refusals.dropped(pair),
                    (None, Quota::Principal(p)) => refusals.dropped_principal(p),
                    (None, Quota::Refusal) => {}
                }
                drop_one();
            }
        }
    })
}

/// Cuts every string in `value` to [`MAX_FIELD_BYTES`] (as
/// `security_events` does for its queue).
fn cut_long_strings(value: &mut Value) {
    match value {
        Value::String(s) if s.len() > MAX_FIELD_BYTES => {
            let mut end = MAX_FIELD_BYTES;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
            s.push('…');
        }
        Value::Array(items) => items.iter_mut().for_each(cut_long_strings),
        Value::Object(map) => map.values_mut().for_each(cut_long_strings),
        _ => {}
    }
}

/// An `audit_trail.dropped` event with the number of events dropped since
/// the last one, if any were, and the dropped refusals per action and per
/// source and action.
fn note_dropped(
    writer: &mut Writer,
    dropped: &AtomicU64,
    refusals: &Refusals,
) -> Option<std::result::Result<String, String>> {
    let n = dropped.swap(0, Ordering::Relaxed);
    (n > 0).then(|| {
        let tally = refusals.take();
        let top: Vec<String> = tally
            .as_ref()
            .and_then(|t| t["by_source"].as_array())
            .map(|a| {
                a.iter()
                    .take(5)
                    .map(|e| format!("{} {} x{}", e["source"], e["action"], e["count"]))
                    .collect()
            })
            .unwrap_or_default();
        tracing::warn!(
            count = n,
            queue = QUEUE,
            top_refusals = ?top,
            "audit trail: the queue was full and audit events were dropped; an \
             audit_trail.dropped record marks the gap and counts the dropped refusals per source"
        );
        let mut event = serde_json::json!({
            "action": "audit_trail.dropped",
            "count": n,
            "level": "error",
            "message": "audit events dropped: the audit trail queue was full",
        });
        if let Some(t) = tally {
            event["refusals"] = t;
        }
        if let Some(p) = refusals.take_principals() {
            event["principals"] = p;
        }
        writer.event(&now(), event)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    fn key(toml: &str, profile: Profile) -> Result<(SigningKey, bool)> {
        let config = Config::from_toml_str(toml, profile).unwrap();
        let cfg: TrailConfig = config.get_section("audit_trail").unwrap();
        signing_key(&config, &cfg)
    }

    #[test]
    fn keys() {
        let err = |toml: &str| match key(toml, Profile::Prod) {
            Ok(_) => panic!("accepted {toml}"),
            Err(e) => e.to_string(),
        };
        assert!(err("").contains("cargo-phurax audit-trail key"));
        assert!(err("[audit_trail]\nkey_id = \"a1\"\n").contains("signing_key"));
        assert!(
            err("[audit_trail]\nkey_id = \"a1\"\nsigning_key = \"%%\"\n").contains("base64url")
        );
        assert!(err("[audit_trail]\nkey_id = \"a1\"\nsigning_key = \"AAAA\"\n").contains("32"));
        assert!(
            err(&format!(
                "[audit_trail]\nkey_id = \"A1\"\nsigning_key = \"{}\"\n",
                B64.encode([1u8; 32])
            ))
            .contains("key id")
        );
        let (k, ephemeral) = key(
            &format!(
                "[audit_trail]\nkey_id = \"a1\"\nsigning_key = \"{}\"\n",
                B64.encode([1u8; 32])
            ),
            Profile::Prod,
        )
        .unwrap();
        assert!(!ephemeral && k.id() == "a1");
        let (k, ephemeral) = key("", Profile::Test).unwrap();
        assert!(ephemeral && k.id() == "dev");
    }

    #[tokio::test]
    async fn a_flood_is_bounded_counted_and_recorded() {
        let (tx, mut rx) = mpsc::channel::<Message>(4);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        // Never blocks, never grows past the queue.
        for i in 0..1000 {
            let mut fields = Map::new();
            fields.insert("action".into(), format!("flood.{i}").into());
            fields.insert("subject".into(), "TEST-user".into());
            sink("INFO", fields);
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 996);
        let mut queued = 0;
        while rx.try_recv().is_ok() {
            queued += 1;
        }
        assert_eq!(queued, 4);
        // The gap becomes a record of the chain, then the count restarts.
        let (key, _) = key("", Profile::Test).unwrap();
        let mut writer = Writer::new("t/1", key);
        writer.start(&now(), Map::new()).unwrap();
        let record = note_dropped(&mut writer, &dropped, &refusals)
            .unwrap()
            .unwrap();
        assert!(record.contains("audit_trail.dropped"), "{record}");
        assert!(record.contains("\"count\":996"), "{record}");
        assert!(!record.contains("refusals"), "{record}");
        assert!(note_dropped(&mut writer, &dropped, &refusals).is_none());
    }

    /// Strings a client chooses (a request path, a message) are cut before
    /// they wait, so the cap on events also bounds the queue's memory.
    #[tokio::test]
    async fn long_strings_are_cut_before_they_wait() {
        let (tx, mut rx) = mpsc::channel::<Message>(4);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4));
        let sink = queue_sink(tx, dropped, refusals);
        let mut fields = event("http.refused", 404, Some("203.0.113.9"));
        fields.insert("path".into(), format!("/{}", "é".repeat(500_000)).into());
        fields.insert(
            "details".into(),
            serde_json::json!({ "items": ["x".repeat(100_000)] }),
        );
        sink("WARN", fields);
        let Ok(Message::Event(_, fields, _, _)) = rx.try_recv() else {
            panic!("the event waits");
        };
        let path = fields["path"].as_str().unwrap();
        assert!(
            path.len() <= MAX_FIELD_BYTES + '…'.len_utf8(),
            "{}",
            path.len()
        );
        assert!(path.ends_with('…'));
        let item = fields["details"]["items"][0].as_str().unwrap();
        assert!(item.len() <= MAX_FIELD_BYTES + '…'.len_utf8());
        assert_eq!(fields["action"], "http.refused");
    }

    fn event(action: &str, status: u64, ip: Option<&str>) -> Map<String, Value> {
        let mut fields = Map::new();
        fields.insert("action".into(), action.into());
        fields.insert("status".into(), status.into());
        if let Some(ip) = ip {
            fields.insert("client_ip".into(), ip.into());
        }
        fields
    }

    fn by(subject: &str, mut fields: Map<String, Value>) -> Map<String, Value> {
        fields.insert("subject".into(), subject.into());
        fields
    }

    /// Takes what waits, as the writer does.
    fn drain(rx: &mut mpsc::Receiver<Message>, refusals: &Refusals) -> Vec<String> {
        let mut actions = Vec::new();
        while let Ok(Message::Event(_, fields, _, quota)) = rx.try_recv() {
            refusals.release(&quota);
            actions.push(fields["action"].as_str().unwrap().to_string());
        }
        actions
    }

    #[tokio::test]
    async fn a_flood_of_refusals_leaves_room_for_other_events() {
        let (tx, mut rx) = mpsc::channel::<Message>(8);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        // An anonymous flood of refused requests from one address takes
        // only its share: the two shared places, and one kept for its
        // first refusal.
        for _ in 0..1000 {
            sink("WARN", event("http.refused", 401, Some("203.0.113.9")));
        }
        assert_eq!(refusals.waiting.load(Ordering::Relaxed), 3);
        // A privileged action logged during the flood still gets a place.
        sink(
            "INFO",
            by("TEST-admin", event("OrderController::delete", 204, None)),
        );
        sink(
            "INFO",
            by("TEST-admin", event("api_key.created", 201, None)),
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 997);
        assert_eq!(
            drain(&mut rx, &refusals),
            [
                "http.refused",
                "http.refused",
                "http.refused",
                "OrderController::delete",
                "api_key.created"
            ]
        );
        // Taken by the writer: refusals have their places again.
        assert_eq!(refusals.waiting.load(Ordering::Relaxed), 0);
        sink("WARN", event("login.refused", 401, None));
        assert!(matches!(
            rx.try_recv(),
            Ok(Message::Event(_, _, _, Quota::Refusal))
        ));
    }

    /// Successful events of authenticated callers: one caller flooding an
    /// `#[audited]` endpoint takes at most its share of the queue, other
    /// callers' actions still get places, and the gap record names the
    /// caller whose events were dropped.
    #[tokio::test]
    async fn one_caller_takes_at_most_its_share_of_the_queue() {
        let (tx, mut rx) = mpsc::channel::<Message>(16);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4).with_share(3));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        for _ in 0..1000 {
            sink(
                "INFO",
                by("TEST-flooder", event("report.export", 200, None)),
            );
        }
        sink(
            "INFO",
            by("TEST-admin", event("api_key.created", 201, None)),
        );
        // `principal` names the caller too (a service client).
        let mut service = event("job.run", 200, None);
        service.insert("principal".into(), "TEST-service".into());
        sink("INFO", service);
        assert_eq!(dropped.load(Ordering::Relaxed), 997);
        assert_eq!(
            drain(&mut rx, &refusals),
            [
                "report.export",
                "report.export",
                "report.export",
                "api_key.created",
                "job.run"
            ]
        );
        let (key, _) = key("", Profile::Test).unwrap();
        let mut writer = Writer::new("t/1", key);
        writer.start(&now(), Map::new()).unwrap();
        let record = note_dropped(&mut writer, &dropped, &refusals)
            .unwrap()
            .unwrap();
        assert!(record.contains("TEST-flooder"), "{record}");
        assert!(record.contains("997"), "{record}");
        // Taken by the writer: the caller has its places again.
        sink(
            "INFO",
            by("TEST-flooder", event("report.export", 200, None)),
        );
        assert_eq!(drain(&mut rx, &refusals), ["report.export"]);
    }

    /// K68: callers that together fill the places of events that are not
    /// refusals (several accounts at their share) still leave the kept
    /// places to others, and an event dropped because the queue is full is
    /// named in the gap record under its caller.
    #[tokio::test]
    async fn colluding_callers_leave_room_for_others() {
        // A queue of 64 places, 16 per caller: four colluders fill it.
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4).with_share(16).with_principal_events(64));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        for who in 0..4 {
            for _ in 0..100 {
                sink(
                    "INFO",
                    by(
                        &format!("TEST-colluder{who}"),
                        event("report.export", 200, None),
                    ),
                );
            }
        }
        for who in 0..8 {
            sink(
                "INFO",
                by(
                    &format!("TEST-victim{who}"),
                    event("payment.refund", 200, None),
                ),
            );
        }
        let got = drain(&mut rx, &refusals);
        assert_eq!(got.len(), 64);
        assert_eq!(got.iter().filter(|a| *a == "payment.refund").count(), 8);

        // The channel itself full: the dropped events are attributed.
        let (tx, mut rx) = mpsc::channel::<Message>(4);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        for _ in 0..10 {
            sink(
                "INFO",
                by("TEST-flooder", event("report.export", 200, None)),
            );
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 6);
        let (key, _) = key("", Profile::Test).unwrap();
        let mut writer = Writer::new("t/1", key);
        writer.start(&now(), Map::new()).unwrap();
        let record = note_dropped(&mut writer, &dropped, &refusals)
            .unwrap()
            .unwrap();
        assert!(record.contains("TEST-flooder"), "{record}");
        assert_eq!(drain(&mut rx, &refusals).len(), 4);
    }

    /// Refused and cancelled outcomes (LLM refusals, mTLS
    /// cross-site refusals, cancelled streams) are refusals, not successes.
    #[tokio::test]
    async fn refused_and_cancelled_outcomes_count_toward_the_refusal_cap() {
        let outcome = |action: &str, outcome: &str| {
            let mut fields = Map::new();
            fields.insert("action".into(), action.into());
            fields.insert("outcome".into(), outcome.into());
            fields.insert("client_ip".into(), "203.0.113.9".into());
            fields.insert("subject".into(), "TEST-user".into());
            fields
        };
        assert!(refusal(&outcome("llm", "refused")));
        assert!(refusal(&outcome("mtls.cross_site", "refused")));
        assert!(refusal(&outcome("llm", "cancelled")));
        assert!(!refusal(&outcome("llm", "success")));
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        for _ in 0..1000 {
            sink("WARN", outcome("llm", "refused"));
        }
        assert_eq!(refusals.waiting.load(Ordering::Relaxed), 3);
        assert_eq!(dropped.load(Ordering::Relaxed), 997);
        sink("INFO", outcome("llm", "success"));
        let kept = drain(&mut rx, &refusals);
        assert_eq!(kept.len(), 4);
    }

    /// Events that name no caller (an anonymous logout, a public
    /// `#[audited]` endpoint called anonymously) count as refusals: a flood
    /// of them cannot crowd out authenticated actions.
    #[tokio::test]
    async fn events_without_a_caller_count_toward_the_refusal_cap() {
        let logout = || event("logout", 200, Some("203.0.113.9"));
        assert!(refusal(&logout()));
        assert!(refusal(&by("anonymous", logout())));
        assert!(refusal(&by(" ", logout())));
        let mut null_subject = logout();
        null_subject.insert("subject".into(), Value::Null);
        assert!(refusal(&null_subject));
        assert!(!refusal(&by("alice", logout())));
        let mut principal = logout();
        principal.insert("principal".into(), "svc:billing".into());
        assert!(!refusal(&principal));
        // An authenticated failure is still a refusal.
        assert!(refusal(&by("alice", event("login.refused", 401, None))));

        let (tx, mut rx) = mpsc::channel::<Message>(16);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(4));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        for _ in 0..1000 {
            sink("INFO", logout());
            sink(
                "INFO",
                by("anonymous", event("Shop::order", 200, Some("203.0.113.9"))),
            );
        }
        assert_eq!(refusals.waiting.load(Ordering::Relaxed), 4);
        assert_eq!(dropped.load(Ordering::Relaxed), 1996);
        // Authenticated actions logged during the flood keep their places.
        for _ in 0..10 {
            sink(
                "INFO",
                by("alice", event("Orders::ship", 200, Some("192.0.2.5"))),
            );
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 1996);
        let kept = drain(&mut rx, &refusals);
        assert_eq!(kept.iter().filter(|a| *a == "Orders::ship").count(), 10);
        assert_eq!(kept.len(), 14);
        // The dropped anonymous events are named in the signed gap record.
        let tally = refusals.take().unwrap().to_string();
        assert!(tally.contains("logout"), "{tally}");
    }

    #[tokio::test]
    async fn a_flood_of_401s_does_not_hide_the_first_refused_login() {
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(8));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        // Cheap 401s fill the refusal places, then the attacker (same
        // address) guesses passwords, and a user elsewhere is refused.
        for _ in 0..1000 {
            sink("WARN", event("http.refused", 401, Some("2001:db8:1:2::1")));
        }
        for _ in 0..50 {
            sink(
                "WARN",
                event("login.refused", 401, Some("2001:db8:1:2::77")),
            );
        }
        sink("WARN", event("api_key.refused", 401, Some("198.51.100.4")));
        let kept = drain(&mut rx, &refusals);
        assert_eq!(kept.iter().filter(|a| *a == "http.refused").count(), 5);
        // The first refused login of the attacker's network and the other
        // client's refusal are in the trail.
        assert_eq!(kept.iter().filter(|a| *a == "login.refused").count(), 1);
        assert!(kept.iter().any(|a| a == "api_key.refused"));
        // The dropped ones are counted per source and action.
        let (key, _) = key("", Profile::Test).unwrap();
        let mut writer = Writer::new("t/1", key);
        writer.start(&now(), Map::new()).unwrap();
        let record = note_dropped(&mut writer, &dropped, &refusals)
            .unwrap()
            .unwrap();
        let v: Value = serde_json::from_str(&record).unwrap();
        let body = v
            .as_object()
            .and_then(|o| o.values().find(|x| x.get("refusals").is_some()))
            .cloned()
            .unwrap_or(v.clone());
        let r = &body["refusals"];
        assert_eq!(r["by_action"]["http.refused"], 995, "{record}");
        assert_eq!(r["by_action"]["login.refused"], 49, "{record}");
        assert_eq!(r["by_source"][0]["source"], "2001:db8:1:2::/64", "{record}");
        assert_eq!(r["by_source"][0]["action"], "http.refused", "{record}");
        assert_eq!(r["by_source"][1]["action"], "login.refused", "{record}");
        assert_eq!(r["by_source"][1]["count"], 49, "{record}");
    }

    /// r8: a few networks times many actions cannot use up the places
    /// kept for first refusals either: each network gets a few.
    #[tokio::test]
    async fn a_few_networks_with_many_actions_cannot_use_up_the_first_refusal_places() {
        let (tx, mut rx) = mpsc::channel::<Message>(1 << 16);
        let dropped = Arc::new(AtomicU64::new(0));
        // 512 places for repeated refusals, 512 for firsts; pressure
        // after 768, then two per network.
        let refusals = Arc::new(Refusals::new(1024));
        assert_eq!(refusals.network_firsts, 2);
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        // The writer stalls; refusals from 768 addresses fill the places
        // up to the pressure mark.
        for i in 0..768 {
            let ip = format!("10.{}.{}.1", i >> 8, i & 255);
            sink("WARN", event("http.refused", 401, Some(&ip)));
        }
        assert_eq!(refusals.waiting.load(Ordering::Relaxed), 768);
        // 16 /24s, 20 actions, 4 addresses each.
        for net in 0..16 {
            for a in 0..20 {
                for host in 0..4 {
                    let ip = format!("203.0.{net}.{host}");
                    sink("WARN", event(&format!("x{a}.refused"), 401, Some(&ip)));
                }
            }
        }
        assert!(refusals.waiting.load(Ordering::Relaxed) <= 768 + 16 * 2);
        // The victim's first refused login still gets a place.
        sink("WARN", event("login.refused", 401, Some("198.51.100.4")));
        let kept = drain(&mut rx, &refusals);
        assert!(kept.iter().any(|a| a == "login.refused"), "{kept:?}");
    }

    #[tokio::test]
    async fn many_networks_cannot_use_up_the_first_refusal_places() {
        let (tx, mut rx) = mpsc::channel::<Message>(1 << 16);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(64));
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        let flood = |from: u32, to: u32| {
            for i in from..to {
                let ip = format!("2001:db8:1:{:x}::1", i + 3);
                sink("WARN", event("http.refused", 401, Some(&ip)));
            }
        };
        // While the writer keeps up, refusals from 20000 /64s of one /48
        // (more than `SEEN`) are remembered per /64 only up to half of it,
        // then per network.
        for chunk in 0..400 {
            flood(chunk * 50, chunk * 50 + 50);
            drain(&mut rx, &refusals);
        }
        assert!(refusals.tally().seen.len() <= SEEN / 2 + 1);
        // A new window: the writer stalls. Cheap 401s fill the repeated
        // half, then refusals from 2000 more /64s of the /48: they take at
        // most half of the places kept for first refusals, plus one for
        // their network.
        refusals.tally().window = None;
        for _ in 0..100 {
            sink("WARN", event("http.refused", 401, Some("2001:db8:1:2::1")));
        }
        flood(30_000, 32_000);
        assert!(refusals.waiting.load(Ordering::Relaxed) <= 32 + 16 + 1);
        // The victim's first refused login (another network) still gets a
        // place; the attacker's network has used its share of firsts (one
        // here, a 128th of the places under pressure).
        sink(
            "WARN",
            event("login.refused", 401, Some("2001:db8:99:1::5")),
        );
        sink(
            "WARN",
            event("login.refused", 401, Some("2001:db8:1:ffff::5")),
        );
        sink(
            "WARN",
            event("login.refused", 401, Some("2001:db8:1:fffe::5")),
        );
        sink("WARN", event("api_key.refused", 401, Some("198.51.100.4")));
        let kept = drain(&mut rx, &refusals);
        assert_eq!(
            kept.iter().filter(|a| *a == "login.refused").count(),
            1,
            "{kept:?}"
        );
        assert!(kept.iter().any(|a| a == "api_key.refused"));
        // Past `DROPPED_SOURCES` the dropped refusals are counted per
        // network, and every one per action.
        let r = refusals.take().unwrap();
        let total: u64 = r["by_action"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap())
            .sum();
        assert_eq!(total, dropped.load(Ordering::Relaxed));
        assert_eq!(r["by_source"].as_array().unwrap().len(), DROPPED_SOURCES);
        assert_eq!(r["by_network"][0]["network"], "2001:db8:1::/48", "{r}");
        assert_eq!(r["by_network"][0]["action"], "http.refused", "{r}");
        assert_eq!(r["other"], 0);
    }

    /// F-020: refusals from many IPv6 networks that use up the places kept
    /// for first refusals (and [`SEEN`]) while the writer stalls still
    /// leave the first refusal of each authenticated caller and action a
    /// place; the anonymous ones are counted in the gap record.
    #[tokio::test]
    async fn many_networks_cannot_use_up_the_places_kept_for_callers() {
        let (tx, mut rx) = mpsc::channel::<Message>(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(Refusals::new(REFUSALS));
        assert_eq!(refusals.caller_firsts, REFUSALS / 16);
        let sink = queue_sink(tx, dropped.clone(), refusals.clone());
        // The writer stalls: cheap 401s fill the repeated half, refusals
        // from 8192 /64s of one /48 the first half of `SEEN`, then 130 /48s
        // with 64 actions each take every first they can.
        for _ in 0..REFUSALS / 2 {
            sink("WARN", event("http.refused", 401, Some("2001:db8:1:1::1")));
        }
        for i in 0..SEEN / 2 {
            let ip = format!("2001:db8:1:{:x}::1", i + 2);
            sink("WARN", event("http.refused", 401, Some(&ip)));
        }
        for net in 0..130 {
            for a in 0..64 {
                let ip = format!("2001:db9:{net:x}:{a:x}::1");
                sink("WARN", event(&format!("x{a}.refused"), 401, Some(&ip)));
            }
        }
        let waiting = refusals.waiting.load(Ordering::Relaxed);
        assert_eq!(waiting, REFUSALS - refusals.caller_firsts);
        // An anonymous client's first refusal finds no place (it is
        // counted); an authenticated caller's does, once per action, from
        // anywhere.
        let before = dropped.load(Ordering::Relaxed);
        sink("WARN", event("api_key.refused", 401, Some("198.51.100.4")));
        assert_eq!(dropped.load(Ordering::Relaxed), before + 1);
        let denied = || by("alice", event("policy.denied", 403, None));
        sink("WARN", denied());
        sink("WARN", denied());
        sink(
            "WARN",
            by(
                "bob",
                event("websocket.refused", 403, Some("2001:db9:1:1::9")),
            ),
        );
        let kept = drain(&mut rx, &refusals);
        assert_eq!(kept.iter().filter(|a| *a == "policy.denied").count(), 1);
        assert!(kept.iter().any(|a| a == "websocket.refused"), "kept");
        assert!(!kept.iter().any(|a| a == "api_key.refused"));
        assert_eq!(dropped.load(Ordering::Relaxed), before + 2);
        // The places kept for callers are bounded per window as well.
        assert!(refusals.tally().callers.len() <= CALLER_SEEN);
    }
}

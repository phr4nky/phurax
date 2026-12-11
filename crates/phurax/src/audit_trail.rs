//! The audit trail: every `phurax::audit` event (`#[audited]` endpoints,
//! denied policies, MCP tools, LLM switches, your own
//! `tracing::info!(target: "phurax::audit", …)`) is also logged as a
//! hash-chained record, and checkpoints are signed with ML-DSA-65.
//! `cargo phurax audit-trail verify` proves that no record of an exported log
//! was altered, removed, inserted or reordered up to its last signed record;
//! records cut after that and whole chains left out are only found against
//! expectations from outside the log ([`Expect`]). See [`phurax_trail`] for
//! the format.
//!
//! ```toml
//! [audit_trail]
//! key_id = "a2026"
//! # signing_key from PHURAX_AUDIT_TRAIL__SIGNING_KEY (`cargo phurax audit-trail key a2026`)
//! checkpoint_secs = 60
//! checkpoint_every = 1000
//! ```
//!
//! Events wait for the writer in a queue of [`QUEUE`] events. Refusals and
//! failures (anything an anonymous client can provoke cheaply: refused
//! requests and logins, rate limits, denied policies) take at most
//! [`REFUSALS`] places of it, so a flood of them cannot crowd out the
//! successful actions (`#[audited]` changes, approvals, key changes)
//! logged meanwhile. Half of those places are kept for the first refusal
//! of each source (client address, an IPv6 client by its `/64`; else the
//! subject) and action in a minute, so a flood of cheap `401`s does not
//! hide the first refused login or API key of the same or another client.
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

/// Checks exported trails (what `cargo phurax audit-trail verify` runs).
pub use phurax_trail::{Expect, Report, verify, verify_with};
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

/// Most (source, action) pairs of dropped refusals an
/// `audit_trail.dropped` record names; the rest are counted together.
pub const DROPPED_SOURCES: usize = 1000;

/// How long a (source, action) pair counts as seen.
const WINDOW: Duration = Duration::from_secs(60);
/// Most pairs remembered per window (past that, none counts as first).
const SEEN: usize = 16_384;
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
    tally: Mutex<Tally>,
}

#[derive(Default)]
struct Tally {
    window: Option<Instant>,
    seen: HashSet<(String, String)>,
    /// Dropped refusals per action, and per (source, action).
    by_action: HashMap<String, u64>,
    by_source: HashMap<(String, String), u64>,
    /// Dropped refusals of pairs (or actions) past the limits.
    other: u64,
}

impl Refusals {
    fn new(max: usize) -> Self {
        Self {
            waiting: AtomicUsize::new(0),
            max,
            max_repeated: max - max / 2,
            tally: Mutex::new(Tally::default()),
        }
    }

    fn tally(&self) -> std::sync::MutexGuard<'_, Tally> {
        self.tally.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `pair` is new in this window (and remembers it).
    fn first(&self, pair: &(String, String)) -> bool {
        let now = Instant::now();
        let mut t = self.tally();
        if t.window.is_none_or(|w| now.duration_since(w) >= WINDOW) {
            t.window = Some(now);
            t.seen.clear();
        }
        if t.seen.contains(pair) || t.seen.len() >= SEEN {
            return false;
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
        }
        if t.by_source.contains_key(&pair) || t.by_source.len() < DROPPED_SOURCES {
            *t.by_source.entry(pair).or_default() += 1;
        } else {
            t.other += 1;
        }
    }

    /// The counts of dropped refusals so far, for a gap record; they start
    /// again.
    fn take(&self) -> Option<Value> {
        let mut t = self.tally();
        if t.by_source.is_empty() && t.other == 0 {
            return None;
        }
        let by_action: Map<String, Value> = std::mem::take(&mut t.by_action)
            .into_iter()
            .map(|(a, n)| (a, n.into()))
            .collect();
        let mut by_source: Vec<_> = std::mem::take(&mut t.by_source).into_iter().collect();
        by_source.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let by_source: Vec<Value> = by_source
            .into_iter()
            .map(|((source, action), n)| {
                serde_json::json!({ "source": source, "action": action, "count": n })
            })
            .collect();
        let other = std::mem::take(&mut t.other);
        Some(serde_json::json!({
            "by_action": by_action,
            "by_source": by_source,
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
    /// Level, fields, time, and whether it counts against [`REFUSALS`].
    Event(String, Map<String, Value>, String, bool),
    Stop(oneshot::Sender<()>),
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
                     with `cargo phurax audit-trail key <id>`",
                )
            })?;
            let key = SigningKey::from_seed(id, &seed).map_err(|e| {
                config_error(format!(
                    "{e}; create the key with `cargo phurax audit-trail key <id>`"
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
             [secrets]): `cargo phurax audit-trail key a1` prints both",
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
/// and test (empty in prod: the log is the trail).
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
                        Some(Message::Event(level, mut fields, at, refusal)) => {
                            if refusal {
                                refusals.waiting.fetch_sub(1, Ordering::Relaxed);
                            }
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

/// Whether an event is a refusal or failure: the kind an anonymous client
/// can provoke in bulk.
fn refusal(fields: &Map<String, Value>) -> bool {
    let action = fields.get("action").and_then(Value::as_str).unwrap_or("");
    matches!(
        fields.get("outcome").and_then(Value::as_str),
        Some("failure" | "denied" | "anonymous")
    ) || fields
        .get("status")
        .and_then(Value::as_u64)
        .is_some_and(|s| s >= 400)
        || action.ends_with("refused")
        || action.ends_with("failed")
        || matches!(action, "rate_limit" | "policy.denied")
}

/// The sink of `phurax::audit`: queues an event for the writer without
/// ever waiting. Refusals take at most `refusals.max` places (counted in
/// `refusals.waiting` until the writer takes them), half of them only for
/// the first refusal of a (source, action) pair in a window; an event that
/// finds no place is counted in `dropped` (a refusal also per pair).
fn queue_sink(
    tx: mpsc::Sender<Message>,
    dropped: Arc<AtomicU64>,
    refusals: Arc<Refusals>,
) -> phurax_core::audit::AuditSink {
    Arc::new(move |level, fields| {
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
            let room =
                waiting < refusals.max_repeated || (waiting < refusals.max && refusals.first(pair));
            if !room {
                refusals.waiting.fetch_sub(1, Ordering::Relaxed);
                refusals.dropped(pair.clone());
                drop_one();
                return;
            }
        }
        if let Err(e) = tx.try_send(Message::Event(level.to_string(), fields, now(), is_refusal)) {
            if is_refusal {
                refusals.waiting.fetch_sub(1, Ordering::Relaxed);
            }
            if let mpsc::error::TrySendError::Full(_) = e {
                if let Some(pair) = pair {
                    refusals.dropped(pair);
                }
                drop_one();
            }
        }
    })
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
        assert!(err("").contains("cargo phurax audit-trail key"));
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

    fn event(action: &str, status: u64, ip: Option<&str>) -> Map<String, Value> {
        let mut fields = Map::new();
        fields.insert("action".into(), action.into());
        fields.insert("status".into(), status.into());
        if let Some(ip) = ip {
            fields.insert("client_ip".into(), ip.into());
        }
        fields
    }

    /// Takes what waits, as the writer does.
    fn drain(rx: &mut mpsc::Receiver<Message>, refusals: &Refusals) -> Vec<String> {
        let mut actions = Vec::new();
        while let Ok(Message::Event(_, fields, _, is_refusal)) = rx.try_recv() {
            if is_refusal {
                refusals.waiting.fetch_sub(1, Ordering::Relaxed);
            }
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
        sink("INFO", event("OrderController::delete", 204, None));
        sink("INFO", event("api_key.created", 201, None));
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
        assert!(matches!(rx.try_recv(), Ok(Message::Event(_, _, _, true))));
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
}

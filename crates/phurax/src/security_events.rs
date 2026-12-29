//! Security events for SIEMs: every `phurax::audit` event (logins and
//! refused logins, refused requests, rate limits, policy denials, agent tool
//! approvals, API keys, passkeys, your own
//! `tracing::warn!(target: "phurax::audit", action = "…", …)`) as an
//! [OCSF](https://schema.ocsf.io) 1.3 event, written to the log or sent in
//! batches to a collector over HTTPS.
//!
//! ```toml
//! [security_events]
//! sink = "http"                          # or "log" (default)
//! url = "https://collector.internal:8088/ocsf"
//! # token from PHURAX_SECURITY_EVENTS__TOKEN, sent as `Authorization: Bearer`
//! exclude = ["llm"]                      # actions (and their `llm.*` children) left out
//! ```
//!
//! Events carry the client address (`src_endpoint.ip`) when they come from a
//! request. 401, 403 and 429 responses no endpoint or layer reported become
//! `http.refused` events, one per client and status a minute.
//!
//! While the collector is down, up to `queue` events wait for it.
//! Failures and events that name no caller, below high severity (refused
//! requests and logins, rate limits, public `#[audited]` endpoints called
//! anonymously: what an anonymous client provokes cheaply) hold at most
//! half of the queue, so the other half stays for the rest (successful logins, account
//! changes, high-severity events). Each half only makes room within
//! itself: those other events never push out queued failures, not even
//! the failures of their own source. Within each half, each network gets a
//! fair share: a source is its client address (an IPv6 client by its
//! `/64`), without one its user, without either its action, and the
//! sources of one IPv6 `/48` or IPv4 `/24` share one network. When a half
//! is full, the heaviest source of a network holding at least two more
//! events than the new event's network (and more than 8) loses its oldest
//! one, else the heaviest source of the new event's own network, and a new
//! network when all hold about as many is dropped itself. So a flood from
//! one network (however many addresses) pushes out only its own older
//! events, and a flood from many networks leaves each network queued before
//! it at least 8 of its events (fewer in a small queue). Dropped events are
//! counted (`security_events_dropped_total`), and a
//! `security_events.dropped` event with the count follows as soon as there
//! is room again, so the SIEM sees the gap.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax_core::{Config, Container, Error, Result};
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, mpsc, oneshot};

/// The OCSF schema version the events follow.
pub const OCSF_VERSION: &str = "1.3.0";

#[derive(serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EventsConfig {
    sink: String,
    url: Option<String>,
    token: Option<String>,
    exclude: Vec<String>,
    batch_size: usize,
    flush_secs: u64,
    queue: usize,
    timeout_secs: u64,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            sink: "log".into(),
            url: None,
            token: None,
            exclude: Vec::new(),
            batch_size: 100,
            flush_secs: 5,
            queue: 10_000,
            timeout_secs: 10,
        }
    }
}

fn config_error(msg: impl std::fmt::Display) -> Error {
    Error::config(format!("security_events: {msg}"))
}

/// Where the events go.
enum Sink {
    Log,
    Http {
        client: reqwest::Client,
        url: reqwest::Url,
        token: Option<String>,
    },
}

fn sink(config: &Config, cfg: &EventsConfig) -> Result<Sink> {
    match cfg.sink.as_str() {
        "log" => {
            if cfg.url.is_some() {
                return Err(config_error(
                    "url is set but sink = \"log\": add sink = \"http\" to send events to it",
                ));
            }
            Ok(Sink::Log)
        }
        "http" => {
            let raw = cfg.url.as_deref().ok_or_else(|| {
                config_error("sink = \"http\" needs url, the collector's HTTPS endpoint")
            })?;
            let url = reqwest::Url::parse(raw)
                .map_err(|e| config_error(format!("url `{raw}` is not a URL: {e}")))?;
            let dev = config.profile().is_dev_or_test();
            if url.scheme() != "https" && !(dev && url.scheme() == "http") {
                return Err(config_error(
                    "url must use https (plain http only in dev and test): security events name \
                     users and addresses",
                ));
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err(config_error(
                    "url must not carry credentials: set token (PHURAX_SECURITY_EVENTS__TOKEN)",
                ));
            }
            if !(1..=60).contains(&cfg.timeout_secs) {
                return Err(config_error("timeout_secs: use 1 to 60"));
            }
            let network = phurax_core::NetworkConfig::load(config)?;
            let builder = reqwest::Client::builder()
                .https_only(!dev)
                // A redirect would carry the token and the events elsewhere.
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(cfg.timeout_secs))
                .user_agent("phurax-security-events");
            let client = network
                .apply(builder)?
                .build()
                .map_err(|e| config_error(format!("HTTP client: {e}")))?;
            let token = cfg.token.clone().filter(|t| !t.trim().is_empty());
            if let Some(t) = &token
                && reqwest::header::HeaderValue::from_str(&format!("Bearer {t}")).is_err()
            {
                return Err(config_error("token holds characters a header cannot carry"));
            }
            Ok(Sink::Http { client, url, token })
        }
        other => Err(config_error(format!(
            "sink `{other}` is not known: use \"log\" or \"http\""
        ))),
    }
}

/// Whether `action` is left out by `exclude` (the entry itself or a child:
/// `llm` covers `llm.embed`).
fn excluded(exclude: &[String], action: &str) -> bool {
    exclude.iter().any(|e| {
        action == e
            || action
                .strip_prefix(e.as_str())
                .is_some_and(|rest| rest.starts_with('.') || rest.starts_with(' '))
    })
}

// OCSF classes (category 3: identity and access management, 6: application
// activity).
const AUTHENTICATION: u64 = 3002;
const ACCOUNT_CHANGE: u64 = 3001;
const API_ACTIVITY: u64 = 6003;

/// The class and activity of an action: (class, activity id, activity name).
fn classify(action: &str, fields: &Map<String, Value>) -> (u64, u64, &'static str) {
    let status = fields.get("status").and_then(Value::as_u64);
    match action {
        "login"
        | "login.refused"
        | "passkey.refused"
        | "api_key.refused"
        | "signed_url.refused"
        | "mtls.unknown_client" => (AUTHENTICATION, 1, "Logon"),
        "http.refused" if status == Some(401) => (AUTHENTICATION, 1, "Logon"),
        "logout" => (AUTHENTICATION, 2, "Logoff"),
        "session.refresh_refused" => (AUTHENTICATION, 99, "Other"),
        "passkey.registered" => (ACCOUNT_CHANGE, 10, "MFA Factor Enable"),
        "passkey.removed" => (ACCOUNT_CHANGE, 11, "MFA Factor Disable"),
        "api_key.issued" | "api_key.revoked" => (ACCOUNT_CHANGE, 99, "Other"),
        _ => {
            let method = fields.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "POST" => (API_ACTIVITY, 1, "Create"),
                "GET" | "HEAD" => (API_ACTIVITY, 2, "Read"),
                "PUT" | "PATCH" => (API_ACTIVITY, 3, "Update"),
                "DELETE" => (API_ACTIVITY, 4, "Delete"),
                _ => (API_ACTIVITY, 99, "Other"),
            }
        }
    }
}

/// Whether an event is a failure (OCSF `Failure`). The outcomes are those
/// the audit trail counts as refusals (keep the two lists the same).
fn failed(action: &str, fields: &Map<String, Value>) -> bool {
    let outcome = fields.get("outcome").and_then(Value::as_str);
    matches!(
        outcome,
        Some("failure" | "denied" | "anonymous" | "refused" | "cancelled")
    ) || fields
        .get("status")
        .and_then(Value::as_u64)
        .is_some_and(|s| s >= 400)
        || action.ends_with("refused")
        || action.ends_with("failed")
        || matches!(action, "rate_limit" | "policy.denied" | "passkey.cloned")
}

/// Longest string of an event in bytes: longer ones (a request path, a
/// message: chosen by whoever sends the request) are cut and end with `…`,
/// so the queue's cap on events also bounds its memory.
const MAX_FIELD_BYTES: usize = 2048;

/// Cuts every string in `value` to [`MAX_FIELD_BYTES`].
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

/// One `phurax::audit` event as an OCSF event. `time` is in milliseconds
/// since the epoch; fields the schema has no place for stay under
/// `unmapped`. Strings longer than 2048 bytes are cut.
pub fn to_ocsf(level: &str, mut fields: Map<String, Value>, time: i64, app: &str) -> Value {
    fields.values_mut().for_each(cut_long_strings);
    let action = match fields.remove("action") {
        Some(Value::String(a)) => a,
        Some(other) => other.to_string(),
        None => "audit".into(),
    };
    let (class, activity, activity_name) = classify(&action, &fields);
    let category = class / 1000;
    let severity = match level.to_ascii_uppercase().as_str() {
        "ERROR" => (4, "High"),
        "WARN" => (3, "Medium"),
        _ => (1, "Informational"),
    };
    let failure = failed(&action, &fields);
    let mut event = json!({
        "category_uid": category,
        "class_uid": class,
        "activity_id": activity,
        "activity_name": activity_name,
        "type_uid": class * 100 + activity,
        "severity_id": severity.0,
        "severity": severity.1,
        "status_id": if failure { 2 } else { 1 },
        "status": if failure { "Failure" } else { "Success" },
        "time": time,
        "metadata": {
            "version": OCSF_VERSION,
            "uid": uuid::Uuid::new_v4().to_string(),
            "log_name": "phurax::audit",
            "product": {
                "name": app,
                "vendor_name": "Phurax",
                "version": env!("CARGO_PKG_VERSION"),
            },
        },
    });
    let message = fields
        .remove("message")
        .and_then(|m| m.as_str().map(String::from));
    let take = |fields: &mut Map<String, Value>, key: &str| {
        fields
            .remove(key)
            .and_then(|v| v.as_str().map(String::from))
            .filter(|s| !s.is_empty())
    };
    let subject = take(&mut fields, "subject").filter(|s| s != "anonymous");
    let tenant = take(&mut fields, "tenant");
    let mut user = Map::new();
    match &subject {
        Some(s) => user.insert("uid".into(), s.clone().into()),
        None => user.insert("name".into(), "anonymous".into()),
    };
    if let Some(t) = tenant {
        user.insert("org".into(), json!({ "uid": t }));
    }
    let ip = take(&mut fields, "client_ip").or_else(|| take(&mut fields, "remote"));
    // `remote` is an address with a port (WebTransport).
    let src = match ip {
        Some(ip) => match ip.parse::<std::net::SocketAddr>() {
            Ok(addr) => json!({ "ip": addr.ip().to_string(), "port": addr.port() }),
            Err(_) => json!({ "ip": ip }),
        },
        None => json!({}),
    };
    let method = fields
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| m.chars().all(|c| c.is_ascii_uppercase()))
        .map(String::from);
    if method.is_some() {
        fields.remove("method");
    }
    let path = take(&mut fields, "route").or_else(|| take(&mut fields, "path"));
    let status = fields.get("status").and_then(Value::as_u64);
    if status.is_some() && method.is_some() {
        fields.remove("status");
    }
    let obj = event.as_object_mut().expect("an object");
    if let Some(m) = &message {
        obj.insert("message".into(), m.clone().into());
    }
    if failure && let Some(why) = take(&mut fields, "reason").or_else(|| message.clone()) {
        obj.insert("status_detail".into(), why.into());
    }
    if let Some(s) = status.filter(|_| method.is_some()) {
        obj.insert("status_code".into(), s.to_string().into());
    }
    obj.insert("src_endpoint".into(), src);
    if let Some(m) = &method {
        let mut req = json!({ "http_method": m });
        if let Some(p) = &path {
            req["url"] = json!({ "path": p });
        }
        obj.insert("http_request".into(), req);
    } else if let Some(p) = &path {
        fields.insert("path".into(), p.clone().into());
    }
    match class {
        API_ACTIVITY => {
            obj.insert("actor".into(), json!({ "user": user }));
            obj.insert(
                "api".into(),
                json!({ "operation": action, "service": { "name": app } }),
            );
        }
        _ => {
            obj.insert("user".into(), Value::Object(user));
            obj.insert("service".into(), json!({ "name": app }));
            fields.insert("action".into(), action.into());
        }
    }
    if !fields.is_empty() {
        obj.insert("unmapped".into(), Value::Object(fields));
    }
    event
}

/// Asks the sender task to deliver what waits and stop.
type Stop = oneshot::Sender<()>;

/// Streams `phurax::audit` events as OCSF events while the application runs.
#[derive(Default)]
pub(crate) struct SecurityEventsExtension {
    running: Mutex<Option<(phurax_core::audit::AuditSink, mpsc::Sender<Stop>)>>,
}

fn emit_log(event: &Value) {
    tracing::info!(target: "phurax::security_events", ocsf = %event, "security event");
}

/// Events of each network a flood of new networks never pushes out (at
/// most an eighth of the part each, at least 1): a flood of one event each
/// from thousands of networks leaves every earlier network this much of its
/// detail, not only its newest event.
const KEPT_PER_NETWORK: usize = 8;

/// The network a source (tagged by [`source_of`]) shares its fair share
/// with: an IPv6 `/64` by its `/48`, an IPv4 address by its `/24`, as the
/// idempotency store groups anonymous callers; any other source (a user,
/// an action) is its own network. One holder of a `/48` (65,536 `/64`s)
/// thus competes as one source, not as thousands.
fn network_of(source: &str) -> String {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut chars = source.chars();
    let (Some(tag), rest) = (chars.next(), chars.as_str()) else {
        return source.to_string();
    };
    let Some(ip) = rest.strip_prefix("ip:") else {
        return source.to_string();
    };
    if let Some(v6) = ip
        .strip_suffix("/64")
        .and_then(|n| n.parse::<Ipv6Addr>().ok())
    {
        let net = Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80));
        return format!("{tag}net:{net}/48");
    }
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        let net = Ipv4Addr::from(u32::from(v4) & 0xffff_ff00);
        return format!("{tag}net:{net}/24");
    }
    source.to_string()
}

/// The sources of one network in one part of the queue.
#[derive(Default)]
struct Network {
    /// Waiting events of all its sources.
    held: usize,
    /// Its sources by number of waiting events; the last is the heaviest.
    by_count: BTreeSet<(usize, String)>,
}

/// The source of `security_events.dropped` events: never evicted.
const GAP_SOURCE: &str = "\0gap";

/// The two parts of the queue. Failures (refused requests, logins, rate
/// limits) and events that name no caller (a public `#[audited]` endpoint
/// called anonymously), below high severity, are what an anonymous client
/// provokes cheaply: they hold at most half of the queue, so they never
/// push out the rest (successful logins, account changes, high-severity
/// events), which hold at most the other half, so failures always have
/// room. (The audit trail counts the same events as refusals.)
#[derive(Clone, Copy, PartialEq, Debug)]
enum Part {
    Cheap = 0,
    Reserved = 1,
}

impl Part {
    fn of(event: &Value) -> Part {
        let failure = event["status_id"].as_u64() == Some(2);
        let high = event["severity_id"].as_u64().is_some_and(|s| s >= 4);
        if (failure || anonymous(event)) && !high {
            Part::Cheap
        } else {
            Part::Reserved
        }
    }

    fn tag(self) -> char {
        match self {
            Part::Cheap => 'c',
            Part::Reserved => 'r',
        }
    }

    /// The part a source (tagged by [`source_of`]) is in.
    fn of_source(source: &str) -> Option<Part> {
        match source.as_bytes().first() {
            Some(b'c') => Some(Part::Cheap),
            Some(b'r') => Some(Part::Reserved),
            _ => None,
        }
    }
}

/// Whether an OCSF event names no caller: no user id (`subject`) and no
/// `principal`, or only an empty one or `anonymous`, as the audit trail's
/// `anonymous` decides.
fn anonymous(event: &Value) -> bool {
    let named = |v: &Value| {
        v.as_str()
            .is_some_and(|s| !s.trim().is_empty() && s != "anonymous")
    };
    !(named(&event["user"]["uid"])
        || named(&event["actor"]["user"]["uid"])
        || named(&event["unmapped"]["principal"]))
}

/// Who an event is counted against, within its part: its client address
/// (an IPv6 client by its `/64`); without one, its user; without either,
/// its action. So events from background tasks or of other users never
/// share one source with an attacker's address-less events.
fn source_of(event: &Value, part: Part) -> String {
    use std::net::IpAddr;
    let who = match event["src_endpoint"]["ip"]
        .as_str()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
    {
        Some(IpAddr::V4(v4)) => format!("ip:{v4}"),
        Some(IpAddr::V6(v6)) => {
            let net = std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64));
            format!("ip:{net}/64")
        }
        None => {
            let user = event["user"]["uid"]
                .as_str()
                .or_else(|| event["actor"]["user"]["uid"].as_str());
            match user {
                Some(u) => format!("user:{u}"),
                None => {
                    let action = event["api"]["operation"]
                        .as_str()
                        .or_else(|| event["unmapped"]["action"].as_str())
                        .unwrap_or("");
                    format!("action:{action}")
                }
            }
        }
    };
    format!("{}{who}", part.tag())
}

/// Events waiting for the collector: at most `cap`, of which cheap failures
/// (see [`Part`]) hold at most half.
///
/// When a part is full, the rule works per network (see [`network_of`]):
/// the heaviest source of a network holding at least two more events than
/// the new event's network, and more than [`KEPT_PER_NETWORK`], loses its
/// oldest one; else the heaviest source of the new event's own network; a
/// new network when every network holds about as many as it does is
/// dropped itself. So a flood from one network (thousands of `/64`s of one
/// `/48`) pushes out only its own older events, and a flood from many
/// networks (one event each) leaves every earlier network
/// [`KEPT_PER_NETWORK`] events: the rest of the flood is dropped and
/// counted. The rule is the same for both parts, a part only ever makes
/// room within itself, and each part holds at most half of the queue: a
/// flood of successes or audited actions (reserved) never pushes out queued
/// failures, even of its own source, and never takes the half kept for
/// failures that come later; cheap failures never take the other half.
struct Pending {
    /// By arrival: the source and the event.
    events: BTreeMap<u64, (String, Value)>,
    /// Per source: its events, oldest first.
    sources: HashMap<String, VecDeque<u64>>,
    /// Networks (see [`network_of`]) by number of waiting events, per
    /// part; the last is the heaviest.
    by_count: [BTreeSet<(usize, String)>; 2],
    /// Per network: its waiting events and sources.
    networks: HashMap<String, Network>,
    /// Waiting events per part.
    held: [usize; 2],
    next: u64,
    cap: usize,
    /// Most cheap events.
    cheap_cap: usize,
    /// Most reserved events: the other half.
    reserved_cap: usize,
    /// Events dropped since the last `security_events.dropped` event.
    dropped: u64,
    app: String,
}

impl Pending {
    fn new(cap: usize, app: String) -> Self {
        let cap = cap.max(1);
        Self {
            events: BTreeMap::new(),
            sources: HashMap::new(),
            by_count: [BTreeSet::new(), BTreeSet::new()],
            networks: HashMap::new(),
            held: [0, 0],
            next: 0,
            cap,
            cheap_cap: (cap / 2).max(1),
            reserved_cap: (cap - cap / 2).max(1),
            dropped: 0,
            app,
        }
    }

    fn len(&self) -> usize {
        self.events.len()
    }

    fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    fn count_of(&self, source: &str) -> usize {
        self.sources.get(source).map_or(0, VecDeque::len)
    }

    fn reindex(&mut self, source: &str, before: usize) {
        let Some(part) = Part::of_source(source) else {
            return;
        };
        let now = self.sources.get(source).map_or(0, VecDeque::len);
        let name = network_of(source);
        let net = self.networks.entry(name.clone()).or_default();
        let net_before = net.held;
        if before > 0 {
            net.by_count.remove(&(before, source.to_string()));
        }
        if now > 0 {
            net.by_count.insert((now, source.to_string()));
        }
        net.held = net.held + now - before;
        let net_now = net.held;
        if net_now == 0 {
            self.networks.remove(&name);
        }
        let index = &mut self.by_count[part as usize];
        if net_before > 0 {
            index.remove(&(net_before, name.clone()));
        }
        if net_now > 0 {
            index.insert((net_now, name));
        }
    }

    fn network_held(&self, network: &str) -> usize {
        self.networks.get(network).map_or(0, |n| n.held)
    }

    /// The heaviest source of `network`.
    fn heaviest_in(&self, network: &str) -> Option<String> {
        self.networks
            .get(network)
            .and_then(|n| n.by_count.last())
            .map(|(_, source)| source.clone())
    }

    fn insert(&mut self, source: String, event: Value) {
        let before = self.count_of(&source);
        self.next += 1;
        let id = self.next;
        self.sources
            .entry(source.clone())
            .or_default()
            .push_back(id);
        if let Some(part) = Part::of_source(&source) {
            self.held[part as usize] += 1;
        }
        self.events.insert(id, (source.clone(), event));
        self.reindex(&source, before);
    }

    fn remove(&mut self, id: u64) {
        let Some((source, _)) = self.events.remove(&id) else {
            return;
        };
        let before = self.count_of(&source);
        if let Some(ids) = self.sources.get_mut(&source) {
            if ids.front() == Some(&id) {
                ids.pop_front();
            } else {
                ids.retain(|i| *i != id);
            }
            if ids.is_empty() {
                self.sources.remove(&source);
            }
        }
        if let Some(part) = Part::of_source(&source) {
            self.held[part as usize] -= 1;
        }
        self.reindex(&source, before);
    }

    /// Drops (and counts) the oldest event of `source`.
    fn drop_oldest(&mut self, source: &str) -> bool {
        let Some(id) = self
            .sources
            .get(source)
            .and_then(|ids| ids.front().copied())
        else {
            return false;
        };
        self.remove(id);
        self.count_drop();
        true
    }

    fn count_drop(&mut self) {
        self.dropped += 1;
        metrics::counter!("security_events_dropped_total").increment(1);
    }

    /// Makes room in `part` for an event of `source` (of that part), by
    /// network (see [`network_of`]): the heaviest source of a network
    /// holding at least two more than `source`'s network, and more than
    /// [`KEPT_PER_NETWORK`], loses its oldest event; else the heaviest
    /// source of `source`'s own network; `false` when neither (drop the new
    /// event).
    fn evict_fair(&mut self, part: Part, source: &str) -> bool {
        let part_cap = match part {
            Part::Cheap => self.cheap_cap,
            Part::Reserved => self.reserved_cap,
        };
        let floor = KEPT_PER_NETWORK.min(part_cap / 8).max(1);
        let own_network = network_of(source);
        let own = self.network_held(&own_network);
        let heavier = match self.by_count[part as usize].last() {
            Some((held, other)) if *other != own_network && *held > (own + 1).max(floor) => {
                Some(other.clone())
            }
            _ => None,
        };
        let victim = match heavier {
            Some(other) => self.heaviest_in(&other),
            None if own > 0 => self.heaviest_in(&own_network),
            None => None,
        };
        victim.is_some_and(|v| self.drop_oldest(&v))
    }

    /// Queues `event` after the report of an earlier gap; when the queue
    /// (or the cheap part) is full, see [`Pending`] for what makes room.
    fn push(&mut self, event: Value) {
        self.note_gap();
        let part = Part::of(&event);
        let source = source_of(&event, part);
        loop {
            let part_cap = match part {
                Part::Cheap => self.cheap_cap,
                Part::Reserved => self.reserved_cap,
            };
            // (The gap report is in neither part: at most one more.)
            let room = if self.held[part as usize] >= part_cap {
                // Only the event's own part makes room, by the same fairness
                // rule for every kind, and each part holds at most its half:
                // successes and audited actions never push out or crowd out
                // failures, and cheap failures never crowd out the rest.
                self.evict_fair(part, &source)
            } else {
                break;
            };
            if !room {
                self.count_drop();
                return;
            }
        }
        self.insert(source, event);
    }

    /// Queues the `security_events.dropped` event once there is room (one
    /// at a time: the count goes on until the waiting one is delivered).
    fn note_gap(&mut self) {
        if self.len() < self.cap
            && self.count_of(GAP_SOURCE) == 0
            && let Some(gap) = self.gap_event()
        {
            self.insert(GAP_SOURCE.to_string(), gap);
        }
    }

    /// The first `n` waiting events with their ids (for [`Self::delivered`]).
    fn batch(&self, n: usize) -> (Vec<u64>, Vec<Value>) {
        self.events
            .iter()
            .take(n)
            .map(|(id, (_, e))| (*id, e.clone()))
            .unzip()
    }

    /// Removes delivered events (those still waiting: some may have been
    /// dropped meanwhile).
    fn delivered(&mut self, ids: &[u64]) {
        for id in ids {
            self.remove(*id);
        }
    }

    /// Every waiting event, oldest first, after the report of a gap.
    fn take_all(&mut self) -> Vec<Value> {
        let mut out: Vec<Value> = self.gap_event().into_iter().collect();
        out.extend(
            std::mem::take(&mut self.events)
                .into_values()
                .map(|(_, e)| e),
        );
        self.sources.clear();
        self.by_count = [BTreeSet::new(), BTreeSet::new()];
        self.networks.clear();
        self.held = [0, 0];
        out
    }

    /// The `security_events.dropped` event for the events dropped so far,
    /// if any; the count starts again.
    fn gap_event(&mut self) -> Option<Value> {
        if self.dropped == 0 {
            return None;
        }
        let count = std::mem::take(&mut self.dropped);
        let mut fields = Map::new();
        fields.insert("action".into(), "security_events.dropped".into());
        fields.insert("count".into(), count.into());
        fields.insert(
            "message".into(),
            format!("{count} security events were dropped: the queue was full").into(),
        );
        Some(to_ocsf(
            "ERROR",
            fields,
            jiff::Timestamp::now().as_millisecond(),
            &self.app,
        ))
    }
}

fn lock(p: &Mutex<Pending>) -> std::sync::MutexGuard<'_, Pending> {
    p.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sends one batch; `Err` keeps it for the next attempt.
async fn send(
    client: &reqwest::Client,
    url: &reqwest::Url,
    token: Option<&str>,
    batch: &[Value],
) -> std::result::Result<(), String> {
    let mut req = client.post(url.clone()).json(batch);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    match req.send().await {
        Ok(res) if res.status().is_success() => Ok(()),
        Ok(res) => Err(format!("the collector answered {}", res.status())),
        Err(e) if e.is_timeout() => Err("the collector did not answer in time".into()),
        Err(e) if e.is_connect() => Err("the collector is not reachable".into()),
        Err(_) => Err("the request to the collector failed".into()),
    }
}

#[async_trait::async_trait]
impl phurax_core::Extension for SecurityEventsExtension {
    fn name(&self) -> &'static str {
        "security-events"
    }

    async fn on_start(&self, container: &Arc<Container>) -> Result<()> {
        let config = container.config();
        let cfg: EventsConfig = config.get_section("security_events")?;
        if !(1..=10_000).contains(&cfg.batch_size) {
            return Err(config_error("batch_size: use 1 to 10000"));
        }
        if !(1..=3600).contains(&cfg.flush_secs) {
            return Err(config_error("flush_secs: use 1 to 3600"));
        }
        if !(cfg.batch_size..=1_000_000).contains(&cfg.queue) {
            return Err(config_error("queue: use batch_size to 1000000"));
        }
        let sink = sink(config, &cfg)?;
        let app: String = config.get_or("app.name", "phurax".to_string())?;
        let exclude = cfg.exclude.clone();
        let (tx, mut rx) = mpsc::channel::<Stop>(1);
        let name = app.clone();
        let (batch_size, queue) = (cfg.batch_size, cfg.queue);
        // The sink queues events itself (fair eviction, never waiting), so
        // a flood while a delivery is under way meets the same rules.
        let pending = Arc::new(Mutex::new(Pending::new(queue, app.clone())));
        let wake = Arc::new(Notify::new());
        let log_sink = matches!(sink, Sink::Log);
        let (queued, woken) = (pending.clone(), wake.clone());
        let audit: phurax_core::audit::AuditSink = Arc::new(move |level, fields| {
            let action = fields
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("audit");
            if excluded(&exclude, action) {
                return;
            }
            let time = jiff::Timestamp::now().as_millisecond();
            let event = to_ocsf(level, fields, time, &name);
            metrics::counter!("security_events_total").increment(1);
            let ready = {
                let mut p = queued.lock().unwrap_or_else(|e| e.into_inner());
                p.push(event);
                log_sink || p.len() >= batch_size
            };
            if ready {
                woken.notify_one();
            }
        });
        let period = Duration::from_secs(cfg.flush_secs);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.tick().await;
            let mut backoff = Duration::ZERO;
            let mut retry_at = tokio::time::Instant::now();
            let mut stop: Option<Stop> = None;
            loop {
                let flush = tokio::select! {
                    () = wake.notified(), if stop.is_none() => true,
                    message = rx.recv(), if stop.is_none() => match message {
                        Some(done) => {
                            stop = Some(done);
                            true
                        }
                        None => return,
                    },
                    _ = tick.tick() => {
                        let mut p = lock(&pending);
                        p.note_gap();
                        !p.is_empty()
                    }
                };
                let Sink::Http { client, url, token } = &sink else {
                    // Emitted here, outside the subscriber that queued them.
                    let events = lock(&pending).take_all();
                    for event in &events {
                        emit_log(event);
                    }
                    if let Some(done) = stop.take() {
                        let _ = done.send(());
                        return;
                    }
                    continue;
                };
                // At shutdown: one last attempt, even while backing off.
                if flush && (stop.is_some() || tokio::time::Instant::now() >= retry_at) {
                    loop {
                        let (ids, batch) = lock(&pending).batch(batch_size);
                        if batch.is_empty() {
                            break;
                        }
                        match send(client, url, token.as_deref(), &batch).await {
                            Ok(()) => {
                                lock(&pending).delivered(&ids);
                                backoff = Duration::ZERO;
                            }
                            Err(why) => {
                                metrics::counter!("security_events_failed_total").increment(1);
                                backoff = (backoff * 2)
                                    .clamp(Duration::from_secs(1), Duration::from_secs(60));
                                retry_at = tokio::time::Instant::now() + backoff;
                                let waiting = lock(&pending).len();
                                tracing::warn!(
                                    error = why,
                                    pending = waiting,
                                    retry_in = ?backoff,
                                    "security events: delivery failed, kept for the next attempt"
                                );
                                break;
                            }
                        }
                    }
                }
                if let Some(done) = stop.take() {
                    let _ = done.send(());
                    return;
                }
            }
        });
        phurax_core::audit::add_sink(audit.clone());
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = Some((audit, tx));
        tracing::info!(
            sink = cfg.sink,
            ocsf = OCSF_VERSION,
            "security event stream started"
        );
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
            if tx.send(done).await.is_ok() {
                let _ = tokio::time::timeout(Duration::from_secs(5), wait).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    #[test]
    fn a_flood_pushes_out_only_the_flooding_sources_events() {
        // Six places for these (reserved) events.
        let mut p = Pending::new(12, "shop".into());
        let event = |a: &str, ip: Option<&str>| match ip {
            Some(ip) => json!({ "unmapped": { "action": a }, "src_endpoint": { "ip": ip } }),
            None => json!({ "unmapped": { "action": a } }),
        };
        p.push(event("genuine.1", Some("198.51.100.1")));
        p.push(event("genuine.2", None));
        p.push(event("genuine.3", Some("2001:db8:1:2::1")));
        // An attacker's flood while the collector is down, then the
        // attack itself.
        for i in 0..100 {
            p.push(event(&format!("flood.{i}"), Some("203.0.113.9")));
        }
        p.push(event("attack", Some("203.0.113.9")));
        // A second address of the same IPv6 /64 counts as the same source.
        p.push(event("v6.again", Some("2001:db8:1:2::2")));
        let actions = |p: &Pending| -> Vec<String> {
            p.events
                .values()
                .map(|(_, e)| {
                    e["unmapped"]["action"]
                        .as_str()
                        .unwrap_or("gap")
                        .to_string()
                })
                .collect()
        };
        assert_eq!(
            actions(&p),
            [
                "genuine.1",
                "genuine.2",
                "genuine.3",
                "gap",
                "flood.99",
                "attack",
                "v6.again"
            ]
        );
        // 99 dropped: the first in the waiting gap report.
        assert_eq!(p.dropped, 98);
        // Delivered: the next gap is reported first, then new events follow.
        let (ids, batch) = p.batch(7);
        assert_eq!(batch.len(), 7);
        p.delivered(&ids);
        assert!(p.is_empty() && p.by_count.iter().all(BTreeSet::is_empty) && p.sources.is_empty());
        assert_eq!(p.held, [0, 0]);
        p.push(event("later", None));
        let (_, batch) = p.batch(10);
        assert_eq!(batch[0]["unmapped"]["count"], 98, "{}", batch[0]);
        assert_eq!(batch[0]["severity_id"], 4);
        assert_eq!(batch[1]["unmapped"]["action"], "later");
        assert_eq!(p.dropped, 0);
    }

    fn actions(p: &Pending) -> Vec<String> {
        p.events
            .values()
            .map(|(_, e)| {
                e["unmapped"]["action"]
                    .as_str()
                    .or_else(|| e["api"]["operation"].as_str())
                    .unwrap_or("gap")
                    .to_string()
            })
            .collect()
    }

    /// An audit event as the sink gets it.
    fn audit(level: &str, action: &str, ip: Option<&str>, subject: Option<&str>) -> Value {
        let mut f = Map::new();
        f.insert("action".into(), action.into());
        if let Some(ip) = ip {
            f.insert("client_ip".into(), ip.into());
        }
        if let Some(s) = subject {
            f.insert("subject".into(), s.into());
        }
        to_ocsf(level, f, 0, "shop")
    }

    #[test]
    fn a_flood_from_many_networks_keeps_the_events_queued_before_it() {
        let mut p = Pending::new(8, "shop".into());
        p.push(audit("WARN", "login.refused", Some("198.51.100.1"), None));
        p.push(audit("INFO", "login", Some("198.51.100.2"), Some("alice")));
        p.push(audit("WARN", "api_key.refused", None, Some("bob")));
        // Refusals from 1000 IPv6 /64s, one each.
        for i in 0..1000 {
            let ip = format!("2001:db8:{:x}:{:x}::1", i / 256, i % 256);
            p.push(audit("WARN", "http.refused", Some(&ip), None));
        }
        let kept = actions(&p);
        // The genuine events are all still there; the flood holds at most
        // the cheap half.
        for a in ["login.refused", "login", "api_key.refused"] {
            assert!(kept.iter().any(|k| k == a), "{a}: {kept:?}");
        }
        assert!(p.held[Part::Cheap as usize] <= 4);
        assert_eq!(p.dropped as usize + p.len(), 1003);
        // One gap report waits, not one per drop.
        assert_eq!(p.count_of(GAP_SOURCE), 1);
        // Successful logins (reserved) still get in, into the reserved
        // half (4 places), never in place of queued refusals.
        for i in 0..3 {
            p.push(audit(
                "INFO",
                "login",
                Some("192.0.2.7"),
                Some(&format!("u{i}")),
            ));
        }
        let logins = actions(&p).iter().filter(|a| *a == "login").count();
        assert_eq!(logins, 4, "{:?}", actions(&p));
        assert_eq!(p.held, [4, 4]);
        // Once it is full, by the fairness rule within it (here their
        // source's own oldest).
        p.push(audit("INFO", "login", Some("192.0.2.7"), Some("u3")));
        assert_eq!(p.held, [4, 4]);
        assert_eq!(p.len(), 9, "and the gap report");
        for a in ["login.refused", "api_key.refused"] {
            assert!(actions(&p).iter().any(|k| k == a), "{a}");
        }
    }

    /// K33: a flood of one refusal each from thousands of `/64`s (one
    /// IPv6 `/48`) while the collector is down cut every earlier source's
    /// queued events down to one. Sources share fairness per network (an
    /// IPv6 `/48`, an IPv4 `/24`), so such a flood competes as one source;
    /// and a flood from many networks leaves each earlier network at least
    /// [`KEPT_PER_NETWORK`] of its events.
    #[test]
    fn a_flood_from_one_network_keeps_earlier_sources_detail() {
        // 80 places for cheap events.
        let mut p = Pending::new(160, "shop".into());
        let count = |p: &Pending, a: &str| actions(p).iter().filter(|k| *k == a).count();
        // A brute force from one address, and refused API keys of a user.
        for _ in 0..30 {
            p.push(audit("WARN", "login.refused", Some("198.51.100.1"), None));
        }
        for _ in 0..10 {
            p.push(audit("WARN", "api_key.refused", None, Some("bob")));
        }
        // 5000 /64s of one /48, one refusal each.
        for i in 0..5000 {
            let ip = format!("2001:db8:ff:{:x}::1", i);
            p.push(audit("WARN", "http.refused", Some(&ip), None));
        }
        assert_eq!(p.held[Part::Cheap as usize], 80);
        // The /48 counts as one source: it takes the room that was free,
        // then pushes out only its own events, not all but one event of
        // each earlier source.
        assert_eq!(count(&p, "login.refused"), 30);
        assert_eq!(count(&p, "api_key.refused"), 10);
        assert_eq!(count(&p, "http.refused"), 40);

        // A flood from 5000 /48s (one event each): every earlier network
        // keeps at least KEPT_PER_NETWORK events.
        let mut p = Pending::new(160, "shop".into());
        for _ in 0..30 {
            p.push(audit("WARN", "login.refused", Some("198.51.100.1"), None));
        }
        for _ in 0..30 {
            p.push(audit("WARN", "login.refused", Some("192.0.2.1"), None));
        }
        for _ in 0..5 {
            p.push(audit("WARN", "api_key.refused", None, Some("bob")));
        }
        for i in 0..5000 {
            let ip = format!("2001:db8:{:x}:{:x}::1", 1 + i / 256, i % 256);
            p.push(audit("WARN", "http.refused", Some(&ip), None));
        }
        assert_eq!(p.held[Part::Cheap as usize], 80);
        assert!(
            count(&p, "login.refused") >= 2 * KEPT_PER_NETWORK,
            "{:?}",
            actions(&p)
        );
        assert_eq!(count(&p, "api_key.refused"), 5);
        assert_eq!(p.count_of(GAP_SOURCE), 1);
    }

    /// K65: anonymous successes (a public `#[audited]` endpoint) are cheap,
    /// as the audit trail counts them as refusals: a flood of them from
    /// many networks never pushes out or crowds out logins and account
    /// changes.
    #[test]
    fn anonymous_successes_never_crowd_out_logins() {
        let anon = |ip: &str| {
            let mut f = Map::new();
            f.insert("action".into(), "Shop::catalog".into());
            f.insert("method".into(), "GET".into());
            f.insert("status".into(), 200.into());
            f.insert("subject".into(), "anonymous".into());
            f.insert("client_ip".into(), ip.into());
            to_ocsf("INFO", f, 0, "shop")
        };
        let e = anon("203.0.113.9");
        assert_eq!(e["status_id"], 1);
        assert_eq!(Part::of(&e), Part::Cheap);
        let mut named = audit("INFO", "login", None, Some("alice"));
        assert_eq!(Part::of(&named), Part::Reserved);
        named["unmapped"]["principal"] = "svc-MARKER".into();
        named["user"]["uid"] = Value::Null;
        assert_eq!(Part::of(&named), Part::Reserved, "a principal names one");
        // An anonymous high-severity event stays reserved.
        assert_eq!(
            Part::of(&audit("ERROR", "audit", None, None)),
            Part::Reserved
        );

        let mut p = Pending::new(10, "shop".into());
        p.push(audit("INFO", "login", Some("198.51.100.2"), Some("alice")));
        p.push(audit("INFO", "password.changed", None, Some("bob")));
        for i in 0..1000 {
            p.push(anon(&format!("2001:db8:{:x}:{:x}::1", i / 256, i % 256)));
        }
        let kept = actions(&p);
        for a in ["login", "password.changed"] {
            assert!(kept.iter().any(|k| k == a), "{a}: {kept:?}");
        }
        assert_eq!(p.held[Part::Reserved as usize], 2);
        // Later logins still find the reserved half free.
        for i in 0..3 {
            p.push(audit(
                "INFO",
                "login",
                Some("192.0.2.7"),
                Some(&format!("u{i}")),
            ));
        }
        assert_eq!(p.held[Part::Reserved as usize], 5, "{:?}", actions(&p));
    }

    #[test]
    fn successes_never_push_out_queued_failures() {
        let mut p = Pending::new(10, "shop".into());
        // A brute force while the collector is down: its refused logins
        // fill the cheap half (5); the rest is dropped and counted.
        for _ in 0..20 {
            p.push(audit(
                "WARN",
                "login.refused",
                Some("2001:db8:1:2::9"),
                None,
            ));
        }
        let refused = |p: &Pending| actions(p).iter().filter(|a| *a == "login.refused").count();
        assert_eq!(refused(&p), 5);
        // Then 5000 successful logins and audited actions from the same
        // /64, and one each from 1000 other networks: none of them takes
        // the place of a queued refusal.
        for i in 0..5000 {
            let action = if i % 2 == 0 { "login" } else { "orders.create" };
            p.push(audit(
                "INFO",
                action,
                Some("2001:db8:1:2::7"),
                Some(&format!("u{i}")),
            ));
        }
        assert_eq!(refused(&p), 5, "{:?}", actions(&p));
        for i in 0..1000 {
            let ip = format!("2001:db8:{:x}:{:x}::1", 100 + i / 256, i % 256);
            p.push(audit("INFO", "login", Some(&ip), Some("x")));
        }
        assert_eq!(refused(&p), 5, "{:?}", actions(&p));
        assert_eq!(p.held, [5, 5]);
        assert_eq!(p.len(), 11, "and the gap report");
        assert_eq!(p.count_of(GAP_SOURCE), 1);
    }

    /// r8: successes and audited actions that come first never take the
    /// half kept for failures, so later refused logins still get in.
    #[test]
    fn successes_never_crowd_out_later_failures() {
        let mut p = Pending::new(10, "shop".into());
        for i in 0..5000 {
            let action = if i % 2 == 0 { "login" } else { "orders.create" };
            let ip = format!("2001:db8:{:x}:{:x}::1", 100 + i / 256, i % 256);
            p.push(audit("INFO", action, Some(&ip), Some(&format!("u{i}"))));
        }
        assert_eq!(p.held[Part::Reserved as usize], 5);
        for _ in 0..20 {
            p.push(audit("WARN", "login.refused", Some("198.51.100.9"), None));
        }
        let refused = actions(&p).iter().filter(|a| *a == "login.refused").count();
        assert_eq!(refused, 5, "{:?}", actions(&p));
        assert!(p.len() <= 11);
    }

    #[test]
    fn events_without_an_address_are_counted_per_user_or_action() {
        let mut p = Pending::new(12, "shop".into());
        p.push(audit("WARN", "credentials.rotated", None, None));
        p.push(audit("WARN", "secret.changed", None, Some("ops")));
        // A flood of address-less events of one user (a background task's
        // `websocket.expired`): only its own older events go.
        for _ in 0..100 {
            p.push(audit("INFO", "websocket.expired", None, Some("mallory")));
        }
        let kept = actions(&p);
        assert_eq!(kept[0], "credentials.rotated");
        assert_eq!(kept[1], "secret.changed");
        // Naming no caller, `credentials.rotated` is cheap (K65): the
        // reserved half (6) holds `ops` and `mallory`.
        assert_eq!(p.count_of("caction:credentials.rotated"), 1);
        assert_eq!(p.count_of("ruser:ops"), 1);
        assert_eq!(p.count_of("ruser:mallory"), 5);
    }

    #[test]
    fn events_dropped_during_a_delivery_are_not_delivered_twice() {
        let mut p = Pending::new(4, "shop".into());
        let event = |a: &str| json!({ "unmapped": { "action": a }, "src_endpoint": { "ip": "203.0.113.9" } });
        p.push(event("a"));
        p.push(event("b"));
        let (ids, _) = p.batch(2);
        // While the batch is on its way, a flood evicts `a`.
        p.push(event("c"));
        p.delivered(&ids);
        let (_, left) = p.batch(10);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0]["unmapped"]["action"], "c");
        assert_eq!(p.take_all().len(), 2, "the gap and `c`");
        assert!(p.is_empty());
    }

    fn fields(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn refused_logins_are_failed_authentications() {
        let e = to_ocsf(
            "WARN",
            fields(json!({
                "action": "login.refused",
                "reason": "state does not match",
                "message": "login refused: state does not match this browser",
                "client_ip": "203.0.113.9",
            })),
            1_700_000_000_000,
            "shop",
        );
        assert_eq!(e["class_uid"], 3002);
        assert_eq!(e["category_uid"], 3);
        assert_eq!(e["type_uid"], 300201);
        assert_eq!(e["status_id"], 2);
        assert_eq!(e["severity_id"], 3);
        assert_eq!(e["status_detail"], "state does not match");
        assert_eq!(e["src_endpoint"]["ip"], "203.0.113.9");
        assert_eq!(e["user"]["name"], "anonymous");
        assert_eq!(e["metadata"]["version"], OCSF_VERSION);
        assert_eq!(e["metadata"]["product"]["name"], "shop");
        assert_eq!(e["time"], 1_700_000_000_000i64);
    }

    #[test]
    fn audited_endpoints_are_api_activity() {
        let e = to_ocsf(
            "INFO",
            fields(json!({
                "action": "OrderController::delete",
                "method": "DELETE",
                "route": "/api/orders/{id}",
                "subject": "alice",
                "tenant": "acme",
                "status": 403,
                "outcome": "failure",
            })),
            0,
            "shop",
        );
        assert_eq!(e["class_uid"], 6003);
        assert_eq!(e["activity_id"], 4);
        assert_eq!(e["status_id"], 2);
        assert_eq!(e["status_code"], "403");
        assert_eq!(e["actor"]["user"]["uid"], "alice");
        assert_eq!(e["actor"]["user"]["org"]["uid"], "acme");
        assert_eq!(e["api"]["operation"], "OrderController::delete");
        assert_eq!(e["http_request"]["http_method"], "DELETE");
        assert_eq!(e["http_request"]["url"]["path"], "/api/orders/{id}");
        assert_eq!(e["unmapped"]["outcome"], "failure");
    }

    /// An event with outcome `refused` or `cancelled` is not a
    /// success.
    #[test]
    fn refused_and_cancelled_outcomes_are_failures() {
        for outcome in ["refused", "cancelled"] {
            for action in ["llm", "mtls.cross_site"] {
                let e = to_ocsf(
                    "WARN",
                    fields(json!({ "action": action, "outcome": outcome })),
                    0,
                    "shop",
                );
                assert_eq!(e["status_id"], 2, "{action} {outcome}: {e}");
                assert_eq!(e["status"], "Failure", "{action} {outcome}: {e}");
                assert_eq!(Part::of(&e), Part::Cheap, "{action} {outcome}");
            }
        }
        let ok = to_ocsf(
            "INFO",
            fields(json!({ "action": "llm", "outcome": "success" })),
            0,
            "shop",
        );
        assert_eq!(ok["status_id"], 1);
        // K82: an action named `….failed` is a failure, as in the audit
        // trail, whatever its other fields.
        for action in ["mail.failed", "webhook.delivery_failed", "outbox.failed"] {
            let e = to_ocsf(
                "WARN",
                fields(json!({ "action": action, "subject": "TEST-user" })),
                0,
                "shop",
            );
            assert_eq!(e["status"], "Failure", "{action}: {e}");
        }
    }

    #[test]
    fn unreported_401s_are_authentications_and_429s_api_activity() {
        let refused = |status: u16| {
            to_ocsf(
                "WARN",
                fields(
                    json!({ "action": "http.refused", "method": "GET", "path": "/api/x", "status": status, "outcome": "failure" }),
                ),
                0,
                "shop",
            )
        };
        assert_eq!(refused(401)["class_uid"], 3002);
        let limited = refused(429);
        assert_eq!(limited["class_uid"], 6003);
        assert_eq!(limited["status_id"], 2);
        assert_eq!(limited["api"]["operation"], "http.refused");
    }

    /// Strings an attacker chooses (a request path of 64 KB) are cut, so
    /// the queue's cap on events also bounds its memory.
    #[test]
    fn long_fields_are_cut() {
        let refused = |path: &str, extra: &str| {
            to_ocsf(
                "WARN",
                fields(json!({
                    "action": "http.refused", "method": "GET", "path": path, "status": 401,
                    "outcome": "failure", "note": extra, "list": [extra], "nested": { "x": extra },
                })),
                0,
                "shop",
            )
        };
        let long = format!("/api/{}", "ä".repeat(32 * 1024));
        let event = refused(&long, &long);
        let size = serde_json::to_vec(&event).unwrap().len();
        assert!(size < 16 * 1024, "{size} bytes");
        let path = event["http_request"]["url"]["path"].as_str().unwrap();
        assert!(path.starts_with("/api/ää") && path.ends_with('…'), "{path}");
        assert!(path.len() <= MAX_FIELD_BYTES + '…'.len_utf8());
        // Ordinary values stay as they are.
        let event = refused("/api/orders/7", "marker");
        assert_eq!(event["http_request"]["url"]["path"], "/api/orders/7");
        assert_eq!(event["unmapped"]["note"], "marker");
    }

    #[test]
    fn approvals_and_unknown_events_keep_their_fields() {
        let e = to_ocsf(
            "INFO",
            fields(json!({
                "action": "support",
                "method": "agent",
                "route": "agent.auto_approval refund",
                "subject": "bob",
                "status": 200,
                "outcome": "success",
            })),
            0,
            "shop",
        );
        assert_eq!(e["class_uid"], 6003);
        assert_eq!(e["activity_id"], 99);
        assert_eq!(e["status_id"], 1);
        // Not an HTTP method: no http_request, the details stay.
        assert!(e.get("http_request").is_none());
        assert_eq!(e["unmapped"]["method"], "agent");
        assert_eq!(e["unmapped"]["path"], "agent.auto_approval refund");
        let cloned = to_ocsf(
            "ERROR",
            fields(json!({ "action": "passkey.cloned", "subject": "eve" })),
            0,
            "a",
        );
        assert_eq!(cloned["severity_id"], 4);
        assert_eq!(cloned["status_id"], 2);
        let own = to_ocsf("INFO", fields(json!({ "amount": 120 })), 0, "a");
        assert_eq!(own["api"]["operation"], "audit");
        assert_eq!(own["unmapped"]["amount"], 120);
    }

    #[test]
    fn account_changes() {
        let e = to_ocsf(
            "INFO",
            fields(json!({ "action": "passkey.registered", "subject": "carol" })),
            0,
            "a",
        );
        assert_eq!(
            (e["class_uid"].as_u64(), e["activity_id"].as_u64()),
            (Some(3001), Some(10))
        );
        assert_eq!(e["user"]["uid"], "carol");
        assert_eq!(e["unmapped"]["action"], "passkey.registered");
    }

    #[test]
    fn exclusions_cover_children_only() {
        let ex = vec!["llm".to_string()];
        assert!(excluded(&ex, "llm"));
        assert!(excluded(&ex, "llm.embed"));
        assert!(!excluded(&ex, "llmx"));
        assert!(!excluded(&ex, "login"));
    }

    fn start(toml: &str, profile: Profile) -> Result<Sink> {
        let config = Config::from_toml_str(toml, profile).unwrap();
        let cfg: EventsConfig = config.get_section("security_events")?;
        sink(&config, &cfg)
    }

    #[test]
    fn sinks_are_checked() {
        let err = |toml: &str, profile| match start(toml, profile) {
            Ok(_) => panic!("accepted {toml}"),
            Err(e) => e.to_string(),
        };
        assert!(matches!(start("", Profile::Prod), Ok(Sink::Log)));
        assert!(err("[security_events]\nsink = \"kafka\"\n", Profile::Prod).contains("\"http\""));
        assert!(err("[security_events]\nsink = \"http\"\n", Profile::Prod).contains("needs url"));
        assert!(
            err(
                "[security_events]\nurl = \"https://c.example\"\n",
                Profile::Prod
            )
            .contains("add sink")
        );
        let plain = "[security_events]\nsink = \"http\"\nurl = \"http://c.example/ingest\"\n";
        assert!(err(plain, Profile::Prod).contains("https"));
        assert!(start(plain, Profile::Dev).is_ok());
        assert!(
            err(
                "[security_events]\nsink = \"http\"\nurl = \"https://u:p@c.example/\"\n",
                Profile::Prod
            )
            .contains("credentials")
        );
        assert!(
            err(
                "[security_events]\nsink = \"http\"\nurl = \"https://c.example/\"\ntoken = \"a\\nb\"\n",
                Profile::Prod
            )
            .contains("header")
        );
        assert!(matches!(
            start(
                "[security_events]\nsink = \"http\"\nurl = \"https://c.example/\"\ntoken = \"t\"\n",
                Profile::Prod
            ),
            Ok(Sink::Http { .. })
        ));
    }
}

//! Requests from a tool to the MCP client that called it: elicitation (ask
//! the user) and sampling (ask the client's model).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax_core::{Error, Result};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::ProgressSink;
use crate::guard;

/// How long the user has to answer.
const USER_TIMEOUT: Duration = Duration::from_secs(600);
/// How long the client's model has to answer.
const MODEL_TIMEOUT: Duration = Duration::from_secs(120);
/// Open requests per caller, of all anonymous callers together, and in
/// all. When a share is full, the oldest request of the caller with the
/// most open requests in it gives way: new callers are never refused.
const PER_CALLER: usize = 8;
const ANONYMOUS: usize = IN_ALL / 2;
const IN_ALL: usize = 10_000;
/// Field names that ask for a secret: elicitation must not (MCP spec).
const SECRETS: [&str; 10] = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "pin",
    "otp",
    "cvv",
    "credential",
];

/// Requests the server sent and is waiting for, by id: the caller, the
/// waiting tool, and the order they were opened in.
pub(crate) struct Pending {
    waiting: Mutex<Waiting>,
    /// The room of anonymous callers together, and in all.
    anonymous: usize,
    in_all: usize,
}

impl Default for Pending {
    fn default() -> Self {
        Self {
            waiting: Mutex::default(),
            anonymous: ANONYMOUS,
            in_all: IN_ALL,
        }
    }
}

#[derive(Default)]
struct Waiting {
    open: HashMap<String, (String, oneshot::Sender<Value>, u64)>,
    /// Each caller's open requests, oldest first.
    by_caller: HashMap<String, BTreeMap<u64, String>>,
    /// The callers by open requests (most first), then by their oldest
    /// request: all of them, and the anonymous ones. Kept as requests come
    /// and go, so neither opening nor evicting walks the table.
    heaviest: BTreeSet<Rank>,
    heaviest_anonymous: BTreeSet<Rank>,
    /// Open requests of anonymous callers.
    anonymous_open: usize,
    next: u64,
}

/// A caller's place in [`Waiting::heaviest`]: open requests (most first),
/// its oldest request, the caller.
type Rank = (Reverse<usize>, u64, String);

fn anonymous(caller: &str) -> bool {
    caller == "anonymous" || caller.starts_with("anonymous:")
}

impl Waiting {
    fn mine(&self, caller: &str) -> usize {
        self.by_caller.get(caller).map_or(0, BTreeMap::len)
    }

    /// Takes `caller` out of the rankings (before its requests change).
    fn unrank(&mut self, caller: &str) {
        if let Some(rank) = self.rank(caller) {
            if anonymous(caller) {
                self.heaviest_anonymous.remove(&rank);
            }
            self.heaviest.remove(&rank);
        }
    }

    /// Puts `caller` back into the rankings (after its requests changed).
    fn rerank(&mut self, caller: &str) {
        if let Some(rank) = self.rank(caller) {
            if anonymous(caller) {
                self.heaviest_anonymous.insert(rank.clone());
            }
            self.heaviest.insert(rank);
        }
    }

    fn rank(&self, caller: &str) -> Option<Rank> {
        let mine = self.by_caller.get(caller)?;
        let (&oldest, _) = mine.first_key_value()?;
        Some((Reverse(mine.len()), oldest, caller.to_string()))
    }

    fn insert(&mut self, id: String, caller: &str, tx: oneshot::Sender<Value>) {
        let n = self.next;
        self.next += 1;
        self.unrank(caller);
        self.by_caller
            .entry(caller.to_string())
            .or_default()
            .insert(n, id.clone());
        self.rerank(caller);
        if anonymous(caller) {
            self.anonymous_open += 1;
        }
        self.open.insert(id, (caller.to_string(), tx, n));
    }

    fn remove(&mut self, id: &str) -> Option<(String, oneshot::Sender<Value>, u64)> {
        let (caller, tx, n) = self.open.remove(id)?;
        self.unrank(&caller);
        if let Some(mine) = self.by_caller.get_mut(&caller) {
            mine.remove(&n);
            if mine.is_empty() {
                self.by_caller.remove(&caller);
            }
        }
        self.rerank(&caller);
        if anonymous(&caller) {
            self.anonymous_open -= 1;
        }
        Some((caller, tx, n))
    }

    /// Ends the oldest request of the caller with the most open requests
    /// (of those, the one with the oldest request), among the anonymous
    /// callers or all (its tool sees the client not answer).
    fn evict(&mut self, only_anonymous: bool) {
        let ranks = if only_anonymous {
            &self.heaviest_anonymous
        } else {
            &self.heaviest
        };
        let Some((_, _, caller)) = ranks.first() else {
            return;
        };
        let oldest = self
            .by_caller
            .get(caller)
            .and_then(|mine| mine.first_key_value())
            .map(|(_, id)| id.clone());
        if let Some(id) = oldest {
            self.remove(&id);
        }
    }
}

impl Pending {
    pub(crate) fn open(&self, caller: &str) -> Result<(String, oneshot::Receiver<Value>)> {
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        if waiting.mine(caller) >= PER_CALLER {
            return Err(Error::bad_request(
                "too many open requests to the client: answer those first",
            ));
        }
        // Anonymous callers (one per address) share half the room, so
        // many addresses cannot crowd out those who logged in.
        if anonymous(caller) && waiting.anonymous_open >= self.anonymous {
            waiting.evict(true);
        }
        if waiting.open.len() >= self.in_all {
            waiting.evict(false);
        }
        let id = format!("phurax-{}", uuid::Uuid::new_v4().simple());
        let (tx, rx) = oneshot::channel();
        waiting.insert(id.clone(), caller, tx);
        Ok((id, rx))
    }

    fn close(&self, id: &str) {
        self.waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    /// Hands a client's response to the waiting tool. Only the caller who
    /// was asked may answer; anything else is ignored.
    pub(crate) fn answer(&self, caller: &str, response: Value) -> bool {
        let Some(id) = response["id"].as_str() else {
            return false;
        };
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        if waiting
            .open
            .get(id)
            .is_none_or(|(owner, _, _)| owner != caller)
        {
            return false;
        }
        let Some((_, tx, _)) = waiting.remove(id) else {
            return false;
        };
        tx.send(response).is_ok()
    }
}

/// Removes the request when the tool stops waiting, however it stops.
struct Open<'a>(&'a Pending, String);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.close(&self.1);
    }
}

/// A wait for the client's answer: it does not count against the call's
/// time limit (`http.request_timeout_secs`).
struct ClientWait<'a>(&'a ProgressSink);

impl<'a> ClientWait<'a> {
    fn begin(sink: &'a ProgressSink) -> Self {
        sink.begin_wait();
        ClientWait(sink)
    }
}

impl Drop for ClientWait<'_> {
    fn drop(&mut self) {
        self.0.end_wait();
    }
}

/// Asks the MCP client that called a tool: the user (elicitation) or its
/// model (sampling). A tool takes it as a parameter (`ask: Ask`); its calls
/// are then answered as a Server-Sent Events stream, over which the requests
/// go.
///
/// ```ignore
/// #[derive(Deserialize, JsonSchema)]
/// struct Confirm { confirm: bool, seats: Option<u32> }
///
/// #[tool(destructive)]
/// #[roles_allowed("agent")]
/// async fn book(&self, args: Flight, ask: Ask) -> Result<String> {
///     match ask.user::<Confirm>("Book LH 400 for 2 seats?").await? {
///         Elicited::Accepted(c) if c.confirm => …,
///         _ => Ok("not booked".into()),
///     }
/// }
/// ```
///
/// - Only the user who made the call can answer it (ids are random, and
///   checked against the caller).
/// - Elicitation asks for a flat form (strings, numbers, booleans, enums),
///   never for secrets: fields named like `password` or `token` are refused.
///   Answers are checked by deserializing them into `T`.
/// - Sampled text is the client's model output: data, not instructions
///   (invisible characters are removed).
/// - A client that does not accept `text/event-stream`, or does not support
///   the request, makes it fail with a `400` the agent can read.
#[derive(Clone, Default)]
pub struct Ask(pub(crate) Option<Arc<ProgressSink>>);

/// The user's answer to [`Ask::user`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Elicited<T> {
    /// The user filled in the form.
    Accepted(T),
    /// The user said no.
    Declined,
    /// The user dismissed it.
    Cancelled,
}

/// The client's model's answer to [`Ask::model`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sampled {
    /// The text (untrusted data).
    pub text: String,
    /// The model the client used, as it says.
    pub model: String,
}

impl Ask {
    /// Asks the user to fill in `T` (a struct of strings, numbers, booleans
    /// and enums), with `message` as the question.
    pub async fn user<T: DeserializeOwned + JsonSchema>(
        &self,
        message: &str,
    ) -> Result<Elicited<T>> {
        let schema =
            form_schema(serde_json::to_value(schemars::schema_for!(T)).unwrap_or_default())?;
        let answer = self
            .request(
                "elicitation/create",
                json!({ "message": message, "requestedSchema": schema }),
                USER_TIMEOUT,
            )
            .await?;
        match answer["action"].as_str() {
            Some("accept") => {
                let content = answer.get("content").cloned().unwrap_or(json!({}));
                serde_json::from_value(content)
                    .map(Elicited::Accepted)
                    .map_err(|e| {
                        Error::bad_request(format!("the user's answer does not fit the form: {e}"))
                    })
            }
            Some("decline") => Ok(Elicited::Declined),
            Some("cancel") => Ok(Elicited::Cancelled),
            _ => Err(Error::bad_request(
                "the client answered the elicitation without an action",
            )),
        }
    }

    /// Asks the client's model: `prompt` as the user message, at most
    /// `max_tokens` (up to 16,384) in the answer.
    pub async fn model(&self, prompt: &str, max_tokens: u32) -> Result<Sampled> {
        let answer = self
            .request(
                "sampling/createMessage",
                json!({
                    "messages": [{ "role": "user", "content": { "type": "text", "text": prompt } }],
                    "maxTokens": max_tokens.clamp(1, 16_384),
                    "includeContext": "none",
                }),
                MODEL_TIMEOUT,
            )
            .await?;
        let text = answer["content"]["text"]
            .as_str()
            .ok_or_else(|| Error::bad_request("the client's model answered without text"))?;
        Ok(Sampled {
            text: guard::sanitize(text),
            model: answer["model"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(128)
                .collect(),
        })
    }

    async fn request(&self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let Some(sink) = self.0.as_ref().filter(|s| !s.tx.is_closed()) else {
            return Err(Error::bad_request(format!(
                "this tool asks the client ({method}): call it with \
                 `Accept: application/json, text/event-stream`"
            )));
        };
        let (id, answer) = sink.pending.open(&sink.caller)?;
        let _open = Open(&sink.pending, id.clone());
        let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let gone = || Error::bad_request(format!("the client did not answer {method}"));
        let _waiting = ClientWait::begin(sink);
        tokio::time::timeout(timeout, sink.tx.send(request))
            .await
            .map_err(|_| gone())?
            .map_err(|_| gone())?;
        let response = tokio::time::timeout(timeout, answer)
            .await
            .map_err(|_| gone())?
            .map_err(|_| gone())?;
        if let Some(error) = response.get("error") {
            if error["code"] == -32601 {
                return Err(Error::bad_request(format!(
                    "the client does not support {method}"
                )));
            }
            let message: String = error["message"]
                .as_str()
                .unwrap_or("refused")
                .chars()
                .take(200)
                .collect();
            return Err(Error::bad_request(format!(
                "the client refused {method}: {}",
                guard::sanitize(&message)
            )));
        }
        Ok(response["result"].clone())
    }
}

/// The flat form MCP elicitation allows, from a JSON Schema.
fn form_schema(schema: Value) -> Result<Value> {
    let bad = |m: String| Error::config(format!("Ask::user: {m}"));
    let properties = schema["properties"]
        .as_object()
        .ok_or_else(|| bad("the form must be a struct with named fields".into()))?;
    let mut required: Vec<Value> = schema["required"].as_array().cloned().unwrap_or_default();
    let mut form = serde_json::Map::new();
    for (name, field) in properties {
        let lower = name.to_ascii_lowercase();
        if SECRETS.iter().any(|s| lower.contains(s)) {
            return Err(bad(format!(
                "`{name}` looks like a secret: elicitation must never ask for passwords, \
                 tokens or keys (use OAuth or the client's own settings)"
            )));
        }
        let mut field = field.clone();
        // An enum of its own type: `{"$ref": "#/$defs/Class"}`, kept with
        // the field's description.
        if let Some(target) = field["$ref"].as_str().and_then(|r| r.strip_prefix("#/")) {
            let mut resolved = target.split('/').fold(&schema, |s, key| &s[key]).clone();
            if let (Some(own), Some(obj)) = (field.get("description"), resolved.as_object_mut()) {
                obj.insert("description".into(), own.clone());
            }
            field = resolved;
        }
        // Option<T>: ["T", "null"] → T, not required.
        if let Some(types) = field["type"].as_array().cloned() {
            let real: Vec<_> = types.iter().filter(|t| *t != "null").cloned().collect();
            if real.len() == 1 {
                field["type"] = real[0].clone();
            }
            if types.len() != real.len() {
                required.retain(|r| r != name);
            }
        }
        let kind = field["type"].as_str().unwrap_or_default();
        let enumerated = field["enum"].is_array();
        if !matches!(kind, "string" | "number" | "integer" | "boolean") && !enumerated {
            return Err(bad(format!(
                "`{name}` must be a string, number, integer, boolean or enum (elicitation \
                 forms are flat)"
            )));
        }
        let mut out = serde_json::Map::new();
        out.insert(
            "type".into(),
            json!(if kind.is_empty() { "string" } else { kind }),
        );
        for key in [
            "title",
            "description",
            "enum",
            "minimum",
            "maximum",
            "minLength",
            "maxLength",
            "format",
            "default",
        ] {
            if let Some(v) = field.get(key).filter(|v| !v.is_null()) {
                out.insert(key.into(), v.clone());
            }
        }
        form.insert(name.clone(), Value::Object(out));
    }
    Ok(json!({ "type": "object", "properties": form, "required": required }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Booking {
        /// Book it?
        confirm: bool,
        seats: Option<u32>,
        class: Class,
    }

    #[derive(serde::Deserialize, JsonSchema)]
    #[allow(dead_code)]
    enum Class {
        Economy,
        Business,
    }

    #[derive(serde::Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Login {
        user: String,
        password: String,
    }

    #[derive(serde::Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Nested {
        address: Address,
    }

    #[derive(serde::Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct Address {
        street: String,
    }

    fn form<T: JsonSchema>() -> Result<Value> {
        form_schema(serde_json::to_value(schemars::schema_for!(T)).unwrap())
    }

    #[test]
    fn forms_are_flat_and_never_ask_for_secrets() {
        let f = form::<Booking>().unwrap();
        assert_eq!(f["properties"]["confirm"]["type"], "boolean");
        assert_eq!(f["properties"]["confirm"]["description"], "Book it?");
        assert_eq!(f["properties"]["seats"]["type"], "integer");
        assert_eq!(
            f["properties"]["class"]["enum"],
            json!(["Economy", "Business"])
        );
        let required = f["required"].as_array().unwrap();
        assert!(required.contains(&json!("confirm")) && !required.contains(&json!("seats")));
        assert!(form::<Login>().is_err());
        assert!(form::<Nested>().is_err());
    }

    #[test]
    fn only_the_caller_who_was_asked_can_answer() {
        let pending = Pending::default();
        let (id, mut rx) = pending.open("alice").unwrap();
        let answer = json!({"jsonrpc": "2.0", "id": id, "result": {"action": "accept"}});
        assert!(!pending.answer("mallory", answer.clone()));
        assert!(rx.try_recv().is_err());
        assert!(!pending.answer("alice", json!({"id": "phurax-guess", "result": {}})));
        assert!(pending.answer("alice", answer.clone()));
        assert_eq!(rx.try_recv().unwrap()["result"]["action"], "accept");
        // Answered once.
        assert!(!pending.answer("alice", answer));
        for _ in 0..PER_CALLER {
            pending.open("bob").unwrap();
        }
        assert!(pending.open("bob").is_err());
        assert!(pending.open("carol").is_ok());
    }

    /// F-020: the counters and rankings kept as requests come and go pick
    /// the same request to end as counting the whole table did, and stay
    /// equal to a recount.
    #[test]
    fn eviction_without_scanning_matches_a_full_count() {
        // The former scan: the oldest request of the caller with the most
        // open requests among those `within` selects.
        fn scan_evict(open: &mut Vec<(String, u64)>, within: impl Fn(&str) -> bool) {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for (c, _) in open.iter() {
                if within(c) {
                    *counts.entry(c.as_str()).or_default() += 1;
                }
            }
            let Some(most) = counts.values().max().copied() else {
                return;
            };
            let oldest = open
                .iter()
                .enumerate()
                .filter(|(_, (c, _))| counts.get(c.as_str()) == Some(&most))
                .min_by_key(|(_, (_, n))| *n)
                .map(|(i, _)| i);
            if let Some(i) = oldest {
                open.remove(i);
            }
        }
        let pending = Pending {
            anonymous: 20,
            in_all: 40,
            ..Pending::default()
        };
        let mut model: Vec<(String, u64)> = Vec::new();
        let mut ids: Vec<String> = Vec::new();
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = 0;
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let k = seed % 23;
            if seed.is_multiple_of(5) && !ids.is_empty() {
                let id = ids.swap_remove((seed as usize >> 8) % ids.len());
                let gone = pending.waiting.lock().unwrap().open.get(&id).map(|e| e.2);
                pending.close(&id);
                model.retain(|(_, n)| Some(*n) != gone);
            } else {
                let caller = if k.is_multiple_of(2) {
                    format!("anonymous:10.0.0.{k}")
                } else {
                    format!("principal:{k}")
                };
                let mine = model.iter().filter(|(c, _)| *c == caller).count();
                let opened = pending.open(&caller);
                if mine >= PER_CALLER {
                    assert!(opened.is_err());
                    continue;
                }
                if anonymous(&caller)
                    && model.iter().filter(|(c, _)| anonymous(c)).count() >= pending.anonymous
                {
                    scan_evict(&mut model, anonymous);
                }
                if model.len() >= pending.in_all {
                    scan_evict(&mut model, |_| true);
                }
                model.push((caller, next));
                next += 1;
                ids.push(opened.unwrap().0);
            }
            let w = pending.waiting.lock().unwrap();
            let mut have: Vec<(String, u64)> =
                w.open.values().map(|(c, _, n)| (c.clone(), *n)).collect();
            have.sort_by_key(|e| e.1);
            let mut want = model.clone();
            want.sort_by_key(|e| e.1);
            assert_eq!(have, want);
            assert_eq!(
                w.anonymous_open,
                w.open.values().filter(|(c, _, _)| anonymous(c)).count()
            );
            assert_eq!(w.heaviest.len(), w.by_caller.len());
            assert_eq!(
                w.by_caller.values().map(BTreeMap::len).sum::<usize>(),
                w.open.len()
            );
        }
    }

    /// K34: anonymous callers from many addresses cannot fill the room of
    /// everyone else; when a share is full, the oldest request of the
    /// heaviest caller gives way instead of new callers being refused.
    #[test]
    fn many_anonymous_addresses_do_not_lock_out_others() {
        let pending = Pending {
            anonymous: 40,
            in_all: 80,
            ..Pending::default()
        };
        let mut first = Vec::new();
        for i in 0..pending.anonymous / PER_CALLER + 5 {
            for _ in 0..PER_CALLER {
                let opened = pending.open(&format!("anonymous:10.0.{}.{}", i / 256, i % 256));
                let (_, rx) = opened.expect("anonymous callers are not refused");
                if i == 0 {
                    first.push(rx);
                }
            }
        }
        let anonymous_open = |p: &Pending| {
            p.waiting
                .lock()
                .unwrap()
                .open
                .values()
                .filter(|(c, _, _)| anonymous(c))
                .count()
        };
        assert_eq!(anonymous_open(&pending), pending.anonymous);
        // The oldest anonymous requests were ended: their tools stop waiting.
        assert!(
            first
                .iter_mut()
                .any(|rx| matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Closed)))
        );
        // Logged-in callers still get room, also once everything is full.
        for i in 0..pending.in_all / PER_CALLER + 3 {
            for _ in 0..PER_CALLER {
                assert!(pending.open(&format!("principal:user{i}")).is_ok());
            }
        }
        assert_eq!(pending.waiting.lock().unwrap().open.len(), pending.in_all);
        assert!(pending.open("principal:late").is_ok());
        assert!(pending.open("anonymous:192.0.2.1").is_ok());
    }
}

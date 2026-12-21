//! Audit logging.
//!
//! Endpoints marked `#[audited]` emit one structured event per request on the
//! tracing target `phurax::audit`: who called what, and with which outcome.
//! Route the target to its own sink with a tracing filter, e.g.
//! `RUST_LOG=info,phurax::audit=info`.

use serde::Serialize;

use crate::Principal;

/// One audit record.
#[derive(Debug, Serialize)]
pub struct AuditEvent<'a> {
    /// The handler, `Type::method`.
    pub action: &'a str,
    /// HTTP method.
    pub method: &'a str,
    /// Route template, e.g. `/api/users/{id}`.
    pub route: &'a str,
    /// The caller's subject, or `anonymous`.
    pub subject: &'a str,
    /// The caller's tenant, if any.
    pub tenant: Option<&'a str>,
    /// Response status code.
    pub status: u16,
}

/// Emits an audit event.
pub fn record(action: &str, method: &str, route: &str, principal: Option<&Principal>, status: u16) {
    let event = AuditEvent {
        action,
        method,
        route,
        subject: principal.map(|p| p.subject.as_str()).unwrap_or("anonymous"),
        tenant: principal.and_then(|p| p.tenant.as_deref()),
        status,
    };
    tracing::info!(
        target: "phurax::audit",
        action = event.action,
        method = event.method,
        route = event.route,
        subject = event.subject,
        tenant = event.tenant,
        status = event.status,
        outcome = if status < 400 { "success" } else { "failure" },
        "audit"
    );
}

tokio::task_local! {
    static REQUEST: Scope;
}

/// The audit context of one request: its client address (and, behind a
/// trusted proxy, the two addresses its forwarding headers disagreed on).
///
/// It lives in a tokio task-local, which a spawned task, a blocking task or
/// a response body that hyper polls after the handler has returned does not
/// see. Capture it with [`Scope::current`] (or use [`spawn`], [`in_scope`])
/// wherever request work leaves the request's own future, so the
/// `phurax::audit` events raised there still name the client.
#[derive(Clone, Debug)]
pub struct Scope(std::sync::Arc<ScopeInner>);

#[derive(Debug)]
struct ScopeInner {
    client_ip: Option<std::net::IpAddr>,
    forwarded_conflict: Option<ForwardedConflict>,
    audited: std::sync::atomic::AtomicBool,
}

/// Behind a trusted proxy, the client addresses `X-Forwarded-For` and
/// `Forwarded` named when they disagreed (one of them was written by the
/// client). The request is attributed to the proxy; audit events carry both
/// candidates and `forwarded_conflict = true`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardedConflict {
    /// The client `X-Forwarded-For` named.
    pub x_forwarded_for: std::net::IpAddr,
    /// The client `Forwarded: for=` named.
    pub forwarded: std::net::IpAddr,
}

impl Scope {
    /// A new request scope for a client address.
    pub fn new(client_ip: Option<std::net::IpAddr>) -> Self {
        Self::with_conflict(client_ip, None)
    }

    /// A new request scope whose forwarding headers disagreed.
    pub fn with_conflict(
        client_ip: Option<std::net::IpAddr>,
        forwarded_conflict: Option<ForwardedConflict>,
    ) -> Self {
        Self(std::sync::Arc::new(ScopeInner {
            client_ip,
            forwarded_conflict,
            audited: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// The scope of the request running on this task, if any.
    pub fn current() -> Option<Self> {
        REQUEST.try_with(Clone::clone).ok()
    }

    /// The client address.
    pub fn client_ip(&self) -> Option<std::net::IpAddr> {
        self.0.client_ip
    }

    /// The forwarding headers' disagreement, if they disagreed.
    pub fn forwarded_conflict(&self) -> Option<ForwardedConflict> {
        self.0.forwarded_conflict
    }

    /// Whether a `phurax::audit` event was raised in this scope (on any
    /// task that entered it).
    pub fn audited(&self) -> bool {
        self.0.audited.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Runs `f` inside this scope: every poll of it sees the scope.
    pub fn enter<F: std::future::Future>(
        self,
        f: F,
    ) -> impl std::future::Future<Output = F::Output> {
        REQUEST.scope(self, f)
    }

    /// Runs the closure inside this scope (for a poll function, e.g. of a
    /// response body, or for blocking work).
    pub fn sync<R>(&self, f: impl FnOnce() -> R) -> R {
        REQUEST.sync_scope(self.clone(), f)
    }
}

/// Runs one request: `phurax::audit` events raised while it runs get the
/// client address (`client_ip`), and the second value says whether any was
/// raised (the HTTP layer reports refusals nobody else reported).
pub async fn request_scope<F: std::future::Future>(
    client_ip: Option<std::net::IpAddr>,
    f: F,
) -> (F::Output, bool) {
    run_scope(Scope::new(client_ip), f).await
}

/// [`request_scope`] with a scope built by the caller (e.g. one that records
/// a forwarding-header conflict).
pub async fn run_scope<F: std::future::Future>(scope: Scope, f: F) -> (F::Output, bool) {
    let out = scope.clone().enter(f).await;
    (out, scope.audited())
}

/// `f` wrapped so it runs inside the current request scope (if any), for a
/// future that is spawned or polled after the request's own future ends.
pub fn in_scope<F: std::future::Future>(f: F) -> impl std::future::Future<Output = F::Output> {
    let scope = Scope::current();
    async move {
        match scope {
            Some(scope) => scope.enter(f).await,
            None => f.await,
        }
    }
}

/// `tokio::spawn` that keeps the current request scope: audit events the
/// task raises still carry the client address. Use it for every task a
/// request starts that can raise `phurax::audit` events.
pub fn spawn<F>(f: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(in_scope(f))
}

/// `tokio::task::spawn_blocking` that keeps the current request scope.
pub fn spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let scope = Scope::current();
    tokio::task::spawn_blocking(move || match scope {
        Some(scope) => scope.sync(f),
        None => f(),
    })
}

/// Notes that the current request raised a `phurax::audit` event (the
/// logging layer calls it for every one).
pub fn note_event() {
    let _ = REQUEST.try_with(|r| {
        r.0.audited
            .store(true, std::sync::atomic::Ordering::Relaxed)
    });
}

/// The client address of the request running on this task, if any.
pub fn client_ip() -> Option<std::net::IpAddr> {
    REQUEST.try_with(|r| r.0.client_ip).ok().flatten()
}

/// Receives every `phurax::audit` event (its level and fields), e.g. to
/// append it to a signed audit trail or to stream it to a SIEM. Called from
/// inside the tracing subscriber: it must not log, block or panic, only hand
/// the event on.
pub type AuditSink =
    std::sync::Arc<dyn Fn(&str, serde_json::Map<String, serde_json::Value>) + Send + Sync>;

static SINKS: std::sync::RwLock<Vec<AuditSink>> = std::sync::RwLock::new(Vec::new());

/// Adds a sink for `phurax::audit` events (the audit trail and the security
/// event stream do at start). Every sink receives every event.
pub fn add_sink(sink: AuditSink) {
    SINKS.write().unwrap_or_else(|e| e.into_inner()).push(sink);
}

/// Removes `sink`, if it is still installed.
pub fn clear_sink(sink: &AuditSink) {
    SINKS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|c| !std::sync::Arc::ptr_eq(c, sink));
}

/// Whether a sink is installed (the subscriber skips collecting fields
/// otherwise).
pub fn has_sink() -> bool {
    !SINKS.read().unwrap_or_else(|e| e.into_inner()).is_empty()
}

/// Hands an event to every sink (the logging layer calls it), with the
/// client address of the current request when the event has none.
pub fn forward(level: &str, mut fields: serde_json::Map<String, serde_json::Value>) {
    if let Some(scope) = Scope::current() {
        if !fields.contains_key("client_ip")
            && let Some(ip) = scope.client_ip()
        {
            fields.insert("client_ip".into(), ip.to_string().into());
        }
        if !fields.contains_key("forwarded_conflict")
            && let Some(c) = scope.forwarded_conflict()
        {
            fields.insert("forwarded_conflict".into(), true.into());
            fields.insert(
                "forwarded_candidates".into(),
                serde_json::json!({
                    "x-forwarded-for": c.x_forwarded_for.to_string(),
                    "forwarded": c.forwarded.to_string(),
                }),
            );
        }
    }
    let sinks = SINKS.read().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some((last, rest)) = sinks.split_last() {
        for sink in rest {
            sink(level, fields.clone());
        }
        last(level, fields);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn every_sink_receives_every_event() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = |name: &'static str| -> AuditSink {
            let seen = seen.clone();
            Arc::new(move |level, fields| {
                if fields.get("marker").is_some() {
                    seen.lock().unwrap().push(format!("{name}:{level}"));
                }
            })
        };
        let (a, b) = (sink("a"), sink("b"));
        add_sink(a.clone());
        add_sink(b.clone());
        let mut fields = serde_json::Map::new();
        fields.insert("marker".into(), true.into());
        forward("WARN", fields.clone());
        clear_sink(&a);
        forward("INFO", fields);
        clear_sink(&b);
        assert_eq!(*seen.lock().unwrap(), ["a:WARN", "b:WARN", "b:INFO"]);
    }

    #[tokio::test]
    async fn requests_add_the_client_address_and_note_events() {
        let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let ((), audited) = request_scope(Some(ip), async {}).await;
        assert!(!audited);
        let (seen, audited) = request_scope(Some(ip), async {
            note_event();
            client_ip()
        })
        .await;
        assert!(audited);
        assert_eq!(seen, Some(ip));
        assert_eq!(client_ip(), None);
        note_event(); // outside a request: nothing to note
    }

    #[tokio::test]
    async fn spawned_work_keeps_the_request_scope() {
        let ip: std::net::IpAddr = "203.0.113.8".parse().unwrap();
        let ((plain, kept, wrapped, blocking), audited) = request_scope(Some(ip), async {
            // A bare tokio::spawn loses the task-local (the bug).
            let plain = tokio::spawn(async { client_ip() }).await.unwrap();
            let kept = spawn(async {
                note_event();
                client_ip()
            })
            .await
            .unwrap();
            let fut = in_scope(async { client_ip() });
            let wrapped = tokio::spawn(fut).await.unwrap();
            let blocking = spawn_blocking(client_ip).await.unwrap();
            (plain, kept, wrapped, blocking)
        })
        .await;
        assert_eq!(plain, None);
        assert_eq!(kept, Some(ip));
        assert_eq!(wrapped, Some(ip));
        assert_eq!(blocking, Some(ip));
        assert!(audited, "an event in a spawned task counts for the request");
        // Outside any request the helpers just run the work.
        assert_eq!(spawn(async { client_ip() }).await.unwrap(), None);
        assert_eq!(spawn_blocking(client_ip).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_captured_scope_is_seen_by_later_polls() {
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let (scope, _) = request_scope(Some(ip), async { Scope::current().unwrap() }).await;
        assert_eq!(client_ip(), None);
        assert_eq!(scope.sync(client_ip), Some(ip));
        assert_eq!(scope.enter(async { client_ip() }).await, Some(ip));
    }

    #[tokio::test]
    async fn a_forwarding_conflict_is_recorded_with_both_candidates() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink: AuditSink = {
            let seen = seen.clone();
            Arc::new(move |_, fields| {
                if fields.get("marker_conflict").is_some() {
                    seen.lock().unwrap().push(fields);
                }
            })
        };
        add_sink(sink.clone());
        let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let conflict = ForwardedConflict {
            x_forwarded_for: "198.51.100.1".parse().unwrap(),
            forwarded: "192.0.2.66".parse().unwrap(),
        };
        let mut fields = serde_json::Map::new();
        fields.insert("marker_conflict".into(), true.into());
        let scope = Scope::with_conflict(Some(proxy), Some(conflict));
        let f = fields.clone();
        run_scope(scope, async move {
            spawn(async move { forward("WARN", f) }).await
        })
        .await
        .0
        .unwrap();
        forward("WARN", fields);
        clear_sink(&sink);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0]["client_ip"], "10.0.0.1");
        assert_eq!(seen[0]["forwarded_conflict"], true);
        assert_eq!(
            seen[0]["forwarded_candidates"]["x-forwarded-for"],
            "198.51.100.1"
        );
        assert_eq!(seen[0]["forwarded_candidates"]["forwarded"], "192.0.2.66");
        assert!(seen[1].get("client_ip").is_none());
        assert!(seen[1].get("forwarded_conflict").is_none());
    }
}

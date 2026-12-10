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
    static REQUEST: RequestScope;
}

struct RequestScope {
    client_ip: Option<std::net::IpAddr>,
    audited: std::sync::atomic::AtomicBool,
}

/// Runs one request: `phurax::audit` events raised while it runs get the
/// client address (`client_ip`), and the second value says whether any was
/// raised (the HTTP layer reports refusals nobody else reported).
pub async fn request_scope<F: std::future::Future>(
    client_ip: Option<std::net::IpAddr>,
    f: F,
) -> (F::Output, bool) {
    let scope = RequestScope {
        client_ip,
        audited: std::sync::atomic::AtomicBool::new(false),
    };
    REQUEST
        .scope(scope, async {
            let out = f.await;
            let audited = REQUEST
                .try_with(|r| r.audited.load(std::sync::atomic::Ordering::Relaxed))
                .unwrap_or(false);
            (out, audited)
        })
        .await
}

/// Notes that the current request raised a `phurax::audit` event (the
/// logging layer calls it for every one).
pub fn note_event() {
    let _ = REQUEST.try_with(|r| r.audited.store(true, std::sync::atomic::Ordering::Relaxed));
}

/// The client address of the request running on this task, if any.
pub fn client_ip() -> Option<std::net::IpAddr> {
    REQUEST.try_with(|r| r.client_ip).ok().flatten()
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
    if !fields.contains_key("client_ip")
        && let Some(ip) = client_ip()
    {
        fields.insert("client_ip".into(), ip.to_string().into());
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
}

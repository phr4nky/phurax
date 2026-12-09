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

/// Receives every `phurax::audit` event (its level and fields), e.g. to
/// append it to a signed audit trail. Called from inside the tracing
/// subscriber: it must not log, block or panic, only hand the event on.
pub type AuditSink =
    std::sync::Arc<dyn Fn(&str, serde_json::Map<String, serde_json::Value>) + Send + Sync>;

static SINK: std::sync::RwLock<Option<AuditSink>> = std::sync::RwLock::new(None);

/// Installs the sink for `phurax::audit` events (the audit trail does at
/// start); replaces an earlier one.
pub fn set_sink(sink: AuditSink) {
    *SINK.write().unwrap_or_else(|e| e.into_inner()) = Some(sink);
}

/// Removes the sink, if it is still `sink`.
pub fn clear_sink(sink: &AuditSink) {
    let mut current = SINK.write().unwrap_or_else(|e| e.into_inner());
    if current
        .as_ref()
        .is_some_and(|c| std::sync::Arc::ptr_eq(c, sink))
    {
        *current = None;
    }
}

/// Whether a sink is installed (the subscriber skips collecting fields
/// otherwise).
pub fn has_sink() -> bool {
    SINK.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Hands an event to the sink (the logging layer calls it).
pub fn forward(level: &str, fields: serde_json::Map<String, serde_json::Value>) {
    let sink = SINK.read().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(sink) = sink {
        sink(level, fields);
    }
}

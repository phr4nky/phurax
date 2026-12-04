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

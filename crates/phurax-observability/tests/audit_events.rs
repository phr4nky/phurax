//! Audit events reach their sinks whatever other libraries ask the logger.
//! In a test binary of its own: the subscriber is global.

use std::sync::{Arc, Mutex};

use phurax_core::{Config, Profile};

/// `log::log_enabled!` on a disabled target must not swallow the audit event
/// that follows on the same thread.
#[test]
fn a_log_enabled_query_does_not_swallow_the_next_audit_event() {
    let config = Config::from_toml_str("", Profile::Test).unwrap();
    phurax_observability::init_logging(&config).unwrap();
    let seen: Arc<Mutex<Vec<u64>>> = Arc::default();
    let sink: phurax_core::audit::AuditSink = {
        let seen = seen.clone();
        Arc::new(move |_level, fields| {
            seen.lock()
                .unwrap()
                .extend(fields.get("round").and_then(|r| r.as_u64()));
        })
    };
    phurax_core::audit::add_sink(sink.clone());
    for round in 0..3u64 {
        tracing::info!(target: "phurax::audit", round, "audit event");
        // Only the question matters here, not the answer.
        let _ = log::log_enabled!(target: "some_library", log::Level::Trace);
    }
    phurax_core::audit::clear_sink(&sink);
    assert_eq!(*seen.lock().unwrap(), [0, 1, 2]);
}

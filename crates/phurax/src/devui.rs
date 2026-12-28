//! The Dev UI at `/q/dev` (profile `dev` only, answering only on localhost).
//!
//! "Localhost" means a loopback peer address and a `Host` naming localhost,
//! checked on every request whatever `server.host` binds (`app.rs`,
//! `local_peer_only`). `[devui] allow_remote = true` lifts the check, e.g.
//! for a dev container reached through a published port; it logs a warning.
//!
//! Every page has a JSON twin (`/q/dev/config.json`, …), so a coding agent can
//! read the same facts a developer sees: configuration (secrets masked),
//! components, Dev Services, health and the security overview.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use phurax_core::config::{Value, env_name, mask_url_password};
use phurax_core::{Access, Container};
use phurax_http::Router;
use phurax_http::response::{Html, IntoResponse};
use phurax_http::routing::get;
use serde_json::{Value as Json, json};

/// What the Dev UI knows about the running application.
pub(crate) struct DevInfo {
    pub container: Arc<Container>,
    pub extensions: Vec<&'static str>,
    pub startup: Duration,
}

pub(crate) fn router(info: DevInfo) -> Router {
    let info = Arc::new(info);
    let page = |f: fn(&DevInfo) -> Json, render: fn(&Json) -> (String, String)| {
        let info = info.clone();
        move || {
            let info = info.clone();
            async move {
                let data = f(&info);
                let (title, body) = render(&data);
                Html(layout(&title, &body)).into_response()
            }
        }
    };
    let json_of = |f: fn(&DevInfo) -> Json| {
        let info = info.clone();
        move || {
            let info = info.clone();
            async move { phurax_web::json(&f(&info)) }
        }
    };
    let health_info = info.clone();
    let health_json_info = info.clone();
    let outbox_info = info.clone();
    let outbox_json_info = info.clone();
    Router::new()
        .route("/q/dev", get(page(overview, render_overview)))
        .route("/q/dev/index.json", get(json_of(overview)))
        .route("/q/dev/config", get(page(config, render_config)))
        .route("/q/dev/config.json", get(json_of(config)))
        .route(
            "/q/dev/components",
            get(page(components, render_components)),
        )
        .route("/q/dev/components.json", get(json_of(components)))
        .route(
            "/q/dev/devservices",
            get(page(devservices, render_devservices)),
        )
        .route("/q/dev/devservices.json", get(json_of(devservices)))
        .route("/q/dev/messaging", get(page(messaging, render_messaging)))
        .route("/q/dev/messaging.json", get(json_of(messaging)))
        .route("/q/dev/tools", get(page(mcp_tools, render_tools)))
        .route("/q/dev/tools.json", get(json_of(mcp_tools)))
        .route("/q/dev/ai", get(page(ai_register, render_ai)))
        .route("/q/dev/ai.json", get(json_of(ai_register)))
        .route("/q/dev/jobs", get(page(jobs, render_jobs)))
        .route("/q/dev/jobs.json", get(json_of(jobs)))
        .route("/q/dev/caches", get(page(caches, render_caches)))
        .route("/q/dev/caches.json", get(json_of(caches)))
        .route("/q/dev/otel", get(page(otel, render_otel)))
        .route("/q/dev/otel.json", get(json_of(otel)))
        .route("/q/dev/graphql", get(page(graphql, render_graphql)))
        .route("/q/dev/graphql.json", get(json_of(graphql)))
        .route("/q/dev/mail", get(page(mail, render_mail)))
        .route("/q/dev/mail.json", get(json_of(mail)))
        .route(
            "/q/dev/outbox",
            get(move || {
                let info = outbox_info.clone();
                async move {
                    let data = outbox(&info).await;
                    let (title, body) = render_outbox(&data);
                    Html(layout(&title, &body)).into_response()
                }
            }),
        )
        .route(
            "/q/dev/outbox.json",
            get(move || {
                let info = outbox_json_info.clone();
                async move { phurax_web::json(&outbox(&info).await) }
            }),
        )
        .route(
            "/q/dev/health",
            get(move || {
                let info = health_info.clone();
                async move {
                    let data = health(&info).await;
                    let (title, body) = render_health(&data);
                    Html(layout(&title, &body)).into_response()
                }
            }),
        )
        .route(
            "/q/dev/health.json",
            get(move || {
                let info = health_json_info.clone();
                async move { phurax_web::json(&health(&info).await) }
            }),
        )
}

// ---------------------------------------------------------------- data

/// Messages waiting in the transactional outbox (no payloads).
#[allow(unused_variables)]
async fn outbox(info: &DevInfo) -> Json {
    #[cfg(all(phurax_db_tx, feature = "messaging"))]
    {
        let active = info.container.try_get::<crate::db::Db>().is_some()
            && phurax_messaging::is_active(info.container.config()).unwrap_or(false);
        if !active {
            return json!({ "available": false, "reason": "the outbox runs when both a database and a message broker are configured" });
        }
        let outbox = match info.container.get::<crate::outbox::Outbox>().await {
            Ok(o) => o,
            Err(e) => return json!({ "available": false, "reason": e.to_string() }),
        };
        let (pending, failed, entries) =
            tokio::join!(outbox.pending(), outbox.failed(), outbox.entries(100));
        match (pending, failed, entries) {
            (Ok(pending), Ok(failed), Ok(entries)) => json!({
                "available": true,
                "pending": pending,
                "failed": failed,
                "entries": entries,
            }),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                json!({ "available": false, "reason": format!("cannot read phurax_outbox: {e}") })
            }
        }
    }
    #[cfg(not(all(phurax_db_tx, feature = "messaging")))]
    json!({ "available": false, "reason": "the outbox needs a database with transactions and a broker (`nats` or `kafka`)" })
}

/// GraphQL root fields with their access rules, and the schema.
#[allow(unused_variables)]
fn graphql(info: &DevInfo) -> Json {
    #[cfg(feature = "graphql")]
    let sdl = crate::graphql::sdl(&info.container);
    #[cfg(not(feature = "graphql"))]
    let sdl: Option<String> = None;
    json!({ "fields": crate::introspect::graphql(), "sdl": sdl })
}

/// Mails kept in memory by the mailer (dev without `mailer.host`).
#[allow(unused_variables)]
fn mail(info: &DevInfo) -> Json {
    #[cfg(feature = "mailer")]
    if let Some(mailer) = info.container.try_get::<crate::mail::Mailer>() {
        return crate::mail::kept_for_dev(&mailer);
    }
    json!({ "mock": false, "mails": [], "reason": "enable the `mailer` feature; without mailer.host, mails in dev are kept and shown here" })
}

/// OpenTelemetry export settings as they take effect (no header values).
fn otel(info: &DevInfo) -> Json {
    let config = info.container.config();
    let get = |key: &str| config.get_opt::<Json>(key).ok().flatten();
    let env = |key: &str| std::env::var(key).ok();
    let endpoint = get("otel.endpoint")
        .and_then(|v| v.as_str().map(String::from))
        .or_else(|| env("OTEL_EXPORTER_OTLP_ENDPOINT"));
    let enabled = get("otel.enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(endpoint.is_some());
    let metrics = enabled
        && get("otel.metrics")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
    #[cfg(feature = "otel")]
    let current: Vec<(String, String)> = phurax_observability::otel::current_trace_headers();
    #[cfg(not(feature = "otel"))]
    let current: Vec<(String, String)> = Vec::new();
    json!({
        "compiled": cfg!(feature = "otel"),
        "traces": enabled,
        "endpoint": endpoint.map(|e| mask_url_password(&e)),
        "service_name": get("otel.service_name")
            .and_then(|v| v.as_str().map(String::from))
            .or_else(|| env("OTEL_SERVICE_NAME"))
            .unwrap_or_else(|| "phurax".into()),
        "sample_ratio": get("otel.sample_ratio").and_then(|v| v.as_f64()).unwrap_or(1.0),
        "metrics": metrics,
        "metrics_interval_secs": get("otel.metrics_interval_secs").and_then(|v| v.as_i64()).unwrap_or(60),
        "metric_names": get("otel.metric_names")
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "semantic".into()),
        // Only whether they are set: they usually hold collector credentials.
        "headers_from_env": env("OTEL_EXPORTER_OTLP_HEADERS").is_some(),
        "traceparent_of_this_page": current
            .iter()
            .find(|(k, _)| k == "traceparent")
            .map(|(_, v)| v.clone()),
    })
}

/// `#[cached]` functions used so far, with hit rates.
fn caches(_info: &DevInfo) -> Json {
    json!({ "caches": crate::cache::stats() })
}

/// Scheduled jobs with their live state (runs, failures, next run).
fn jobs(info: &DevInfo) -> Json {
    let config = info.container.config();
    let live = info
        .container
        .try_get::<phurax_scheduler::Scheduler>()
        .map(|s| s.jobs());
    json!({
        "enabled": config.get_or("scheduler.enabled", true).unwrap_or(true),
        "now": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default(),
        "jobs": match live {
            Some(jobs) => serde_json::to_value(jobs).unwrap_or_default(),
            None => Json::Array(crate::introspect::jobs()),
        },
    })
}

fn overview(info: &DevInfo) -> Json {
    let config = info.container.config();
    let routes = phurax_web::routes();
    let public = routes.iter().filter(|r| r.access == Access::Public).count();
    json!({
        "profile": config.profile().name(),
        "config_file": config.source().map(|p| p.display().to_string()),
        "startup_ms": info.startup.as_millis() as u64,
        "extensions": info.extensions,
        "endpoints": routes.len(),
        "public_endpoints": public,
        "components": info.container.component_names().len(),
        "mcp_tools": crate::introspect::tools().len(),
        "consumers": crate::introspect::consumers(None).len(),
        "jobs": crate::introspect::jobs().len(),
        "phurax_version": env!("CARGO_PKG_VERSION"),
        "pages": {
            "config": "/q/dev/config.json",
            "components": "/q/dev/components.json",
            "devservices": "/q/dev/devservices.json",
            "health": "/q/dev/health.json",
            "messaging": "/q/dev/messaging.json",
            "tools": "/q/dev/tools.json",
            "jobs": "/q/dev/jobs.json",
            "mail": "/q/dev/mail.json",
            "graphql": "/q/dev/graphql.json",
            "security": "/q/dev/security.json",
        },
    })
}

/// Shows a value unless the key or the value looks secret.
#[cfg(test)]
fn display_value(key: &str, value: &Value) -> (String, bool) {
    display_value_with(value, phurax_core::config::is_secret_key(key))
}

/// Shows a value unless it is secret (`secret`) or looks secret.
fn display_value_with(value: &Value, secret: bool) -> (String, bool) {
    if secret {
        return ("***".into(), true);
    }
    match value {
        Value::String(s) => {
            if looks_like_key_material(s) {
                return ("***".into(), true);
            }
            let masked = mask_url_password(s);
            let secret = masked != *s;
            (masked, secret)
        }
        // Lists of URLs (brokers, nodes) each with their own credentials.
        Value::Array(items) if items.iter().any(Value::is_str) => {
            let mut secret = false;
            let shown: Vec<String> = items
                .iter()
                .map(|item| {
                    let (v, s) = display_value_with(item, false);
                    secret |= s;
                    match item {
                        Value::String(_) => format!("{v:?}"),
                        _ => v,
                    }
                })
                .collect();
            (format!("[{}]", shown.join(", ")), secret)
        }
        other => (other.to_string(), false),
    }
}

/// Values that are credentials whatever their key: PEM blocks (private
/// keys), `Bearer`/`Basic` authorization values.
fn looks_like_key_material(value: &str) -> bool {
    let v = value.trim_start();
    v.contains("-----BEGIN")
        || v.get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
        || v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("basic "))
}

/// For an entry of a key ring (`signed_urls.keys.k1`): a short SHA-256
/// fingerprint of the key, so a developer can tell rotated keys apart without
/// the key material being shown. Only for key rings (random keys), never for
/// passwords, where a hash would help guessing.
fn key_fingerprint(key: &str, value: &Value) -> Option<String> {
    use sha2::{Digest, Sha256};
    let Value::String(material) = value else {
        return None;
    };
    if !phurax_core::config::is_key_ring_entry(key) {
        return None;
    }
    let digest = Sha256::digest(material.as_bytes());
    Some(format!(
        "sha256:{}",
        digest[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

fn config(info: &DevInfo) -> Json {
    let entries: Vec<Json> = info
        .container
        .config()
        .entries()
        .into_iter()
        .filter(|(k, _)| !["dev.", "test.", "prod."].iter().any(|p| k.starts_with(p)))
        .map(|(k, v)| {
            let secret = info.container.config().is_secret(&k);
            let (value, masked) = display_value_with(&v, secret);
            let mut entry =
                json!({ "key": k, "value": value, "masked": masked, "env": env_name(&k) });
            if let Some(fp) = key_fingerprint(&k, &v) {
                entry["fingerprint"] = json!(fp);
            }
            entry
        })
        .collect();
    json!({ "profile": info.container.config().profile().name(), "properties": entries })
}

fn components(info: &DevInfo) -> Json {
    let built = info.container.component_names();
    let registered: Vec<&str> = inventory::iter::<phurax_core::container::ComponentRegistration>
        .into_iter()
        .map(|r| r.type_name)
        .collect();
    let list: Vec<Json> = built
        .iter()
        .map(|name| {
            json!({
                "type": name,
                "source": if registered.contains(name) { "application" } else { "extension" },
            })
        })
        .collect();
    json!({ "components": list })
}

#[cfg(feature = "devservices")]
fn devservices(_: &DevInfo) -> Json {
    let list: Vec<Json> = phurax_devservices::started()
        .into_iter()
        .map(|s| {
            json!({
                "name": s.name,
                "image": s.image,
                "address": format!("{}:{}", s.running.host, s.running.port),
                "container_port": s.container_port,
                "container_id": s.running.id.chars().take(12).collect::<String>(),
                "reused": s.running.reused,
            })
        })
        .collect();
    json!({ "enabled": true, "services": list })
}

#[cfg(not(feature = "devservices"))]
fn devservices(_: &DevInfo) -> Json {
    json!({ "enabled": false, "services": [] })
}

fn messaging(info: &DevInfo) -> Json {
    let config = info.container.config();
    let brokers = crate::introspect::brokers();
    #[cfg(feature = "messaging")]
    let active = phurax_messaging::is_active(config).unwrap_or(false);
    #[cfg(not(feature = "messaging"))]
    let active = false;
    let url = config
        .get_opt::<String>("messaging.url")
        .ok()
        .flatten()
        .map(|u| mask_url_password(&u));
    json!({
        "brokers": brokers,
        "active": active,
        "broker": config.get_opt::<String>("messaging.broker").ok().flatten()
            .or_else(|| (brokers.len() == 1).then(|| brokers[0].to_string())),
        "url": url,
        "consumers": crate::introspect::consumers(Some(config)),
    })
}

fn mcp_tools(info: &DevInfo) -> Json {
    let config = info.container.config();
    let tools = crate::introspect::tools();
    let resources = crate::introspect::resources();
    let prompts = crate::introspect::prompts();
    json!({
        "enabled": cfg!(feature = "ai"),
        "path": config.get_or("mcp.path", "/mcp".to_string()).unwrap_or_else(|_| "/mcp".into()),
        "public_tools": tools.iter().filter(|t| t["access"]["kind"] == "public").count(),
        "tools": tools,
        "resources": resources,
        "prompts": prompts,
    })
}

/// The LLM gateway's register: models, declared purposes, controls.
#[allow(unused_variables)]
fn ai_register(info: &DevInfo) -> Json {
    #[cfg(feature = "llm")]
    if let Some(llm) = info.container.try_get::<crate::llm::Llm>() {
        let mut v = serde_json::to_value(llm.register()).unwrap_or(Json::Null);
        v["compiled"] = json!(true);
        return v;
    }
    json!({ "compiled": cfg!(feature = "llm") })
}

async fn health(info: &DevInfo) -> Json {
    let mut checks = Vec::new();
    for check in info.container.health_checks() {
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(5), check.check()).await;
        let (status, error) = match result {
            Ok(Ok(())) => ("UP", None),
            Ok(Err(e)) => ("DOWN", Some(e)),
            Err(_) => ("DOWN", Some("timed out after 5 s".to_string())),
        };
        checks.push(json!({
            "name": check.name(),
            "status": status,
            "error": error,
            "ms": started.elapsed().as_millis() as u64,
        }));
    }
    let up = checks.iter().all(|c| c["status"] == "UP");
    json!({ "status": if up { "UP" } else { "DOWN" }, "checks": checks })
}

// ---------------------------------------------------------------- html

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn text(v: &Json) -> String {
    match v {
        Json::String(s) => escape(s),
        Json::Null => String::new(),
        other => escape(&other.to_string()),
    }
}

fn layout(title: &str, body: &str) -> String {
    const NAV: [(&str, &str); 15] = [
        ("/q/dev", "Overview"),
        ("/q/dev/config", "Config"),
        ("/q/dev/components", "Components"),
        ("/q/dev/devservices", "Dev Services"),
        ("/q/dev/health", "Health"),
        ("/q/dev/messaging", "Messaging"),
        ("/q/dev/jobs", "Jobs"),
        ("/q/dev/caches", "Caches"),
        ("/q/dev/outbox", "Outbox"),
        ("/q/dev/mail", "Mail"),
        ("/q/dev/graphql", "GraphQL"),
        ("/q/dev/otel", "OpenTelemetry"),
        ("/q/dev/tools", "MCP Tools"),
        ("/q/dev/ai", "AI Register"),
        ("/q/dev/security", "Security"),
    ];
    let nav: String = NAV
        .iter()
        .map(|(href, label)| format!("<a href=\"{href}\">{label}</a>"))
        .collect();
    format!(
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>Phurax · {title}</title>\
<style>body{{font:14px system-ui,sans-serif;margin:0;color:#222}}nav{{background:#1f2937;padding:.6rem 2rem}}\
nav a{{color:#e5e7eb;margin-right:1.2rem;text-decoration:none}}nav a:hover{{color:#fff}}main{{margin:1.5rem 2rem}}\
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top}}\
th{{background:#f5f5f5}}code{{font-size:13px}}.muted{{color:#666}}.up{{color:#15803d;font-weight:600}}.down{{color:#b91c1c;font-weight:600}}\
.masked{{color:#b45309}}</style></head><body><nav>{nav}</nav><main><h1>{title}</h1>{body}</main></body></html>"
    )
}

fn json_link(path: &str) -> String {
    format!("<p class=muted>Machine-readable: <a href=\"{path}\">{path}</a></p>")
}

fn render_overview(d: &Json) -> (String, String) {
    let mut b = String::from("<table>");
    let rows = [
        ("Profile", text(&d["profile"])),
        (
            "Configuration file",
            match &d["config_file"] {
                Json::Null => "<span class=muted>none (defaults and environment)</span>".into(),
                v => format!("<code>{}</code>", text(v)),
            },
        ),
        ("Startup", format!("{} ms", d["startup_ms"])),
        (
            "Extensions",
            d["extensions"]
                .as_array()
                .map(|a| a.iter().map(text).collect::<Vec<_>>().join(", "))
                .unwrap_or_default(),
        ),
        (
            "Endpoints",
            format!(
                "{} (<a href=\"/q/dev/security\">{} public</a>)",
                d["endpoints"], d["public_endpoints"]
            ),
        ),
        ("Components", d["components"].to_string()),
        (
            "Agents and messaging",
            format!(
                "<a href=\"/q/dev/tools\">{} MCP tools</a>, <a href=\"/q/dev/messaging\">{} consumers</a>",
                d["mcp_tools"], d["consumers"]
            ),
        ),
        (
            "Scheduled jobs",
            format!("<a href=\"/q/dev/jobs\">{}</a>", d["jobs"]),
        ),
        ("Phurax", text(&d["phurax_version"])),
    ];
    for (k, v) in rows {
        let _ = write!(b, "<tr><th>{k}</th><td>{v}</td></tr>");
    }
    b.push_str("</table>");
    b.push_str(&json_link("/q/dev/index.json"));
    ("Dev UI".into(), b)
}

fn render_config(d: &Json) -> (String, String) {
    let mut b = format!(
        "<p>Effective configuration in profile <b>{}</b>. Secrets are masked.</p>\
<table><tr><th>Property</th><th>Value</th><th>Environment variable</th></tr>",
        text(&d["profile"])
    );
    for p in d["properties"].as_array().into_iter().flatten() {
        let class = if p["masked"] == true {
            " class=masked"
        } else {
            ""
        };
        let fingerprint = match p["fingerprint"].as_str() {
            Some(_) => format!(" <span class=muted>{}</span>", text(&p["fingerprint"])),
            None => String::new(),
        };
        let _ = write!(
            b,
            "<tr><td><code>{}</code></td><td{class}><code>{}</code>{fingerprint}</td><td class=muted><code>{}</code></td></tr>",
            text(&p["key"]),
            text(&p["value"]),
            text(&p["env"])
        );
    }
    b.push_str("</table>");
    b.push_str(&json_link("/q/dev/config.json"));
    ("Configuration".into(), b)
}

fn render_components(d: &Json) -> (String, String) {
    let mut b = String::from(
        "<p>Singletons in the container, in the order they were built.</p>\
<table><tr><th>Type</th><th>Source</th></tr>",
    );
    for c in d["components"].as_array().into_iter().flatten() {
        let _ = write!(
            b,
            "<tr><td><code>{}</code></td><td class=muted>{}</td></tr>",
            text(&c["type"]),
            text(&c["source"])
        );
    }
    b.push_str("</table>");
    b.push_str(&json_link("/q/dev/components.json"));
    ("Components".into(), b)
}

fn render_devservices(d: &Json) -> (String, String) {
    let mut b = String::new();
    let services = d["services"].as_array().cloned().unwrap_or_default();
    if d["enabled"] != true {
        b.push_str(
            "<p>Dev Services are not compiled in: <code>cargo-phurax add devservices</code>.</p>",
        );
    } else if services.is_empty() {
        b.push_str("<p>No Dev Service was needed: every service is configured explicitly.</p>");
    } else {
        b.push_str(
            "<table><tr><th>Service</th><th>Image</th><th>Address</th><th>Container</th><th></th></tr>",
        );
        for s in &services {
            let _ = write!(
                b,
                "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td class=muted>{}</td></tr>",
                text(&s["name"]),
                text(&s["image"]),
                text(&s["address"]),
                text(&s["container_id"]),
                if s["reused"] == true {
                    "reused"
                } else {
                    "started"
                }
            );
        }
        b.push_str("</table><p class=muted>Remove all: <code>docker rm -f $(docker ps -aq --filter label=phurax.devservice)</code></p>");
    }
    b.push_str(&json_link("/q/dev/devservices.json"));
    ("Dev Services".into(), b)
}

fn render_messaging(d: &Json) -> (String, String) {
    let mut b = String::new();
    let brokers = d["brokers"].as_array().cloned().unwrap_or_default();
    if brokers.is_empty() {
        b.push_str("<p>No broker compiled in: <code>cargo-phurax add nats</code> or <code>cargo-phurax add kafka</code>.</p>");
        b.push_str(&json_link("/q/dev/messaging.json"));
        return ("Messaging".into(), b);
    }
    let _ = write!(
        b,
        "<p>Broker: <b>{}</b> · {} · URL <code>{}</code></p>",
        text(&d["broker"]),
        if d["active"] == true {
            "<span class=up>active</span>"
        } else {
            "<span class=muted>inactive (no consumers, no messaging.url)</span>"
        },
        text(&d["url"])
    );
    b.push_str("<table><tr><th>Topic</th><th>Group</th><th>Handler</th><th>Dead letters</th></tr>");
    for c in d["consumers"].as_array().into_iter().flatten() {
        let _ = write!(
            b,
            "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td class=muted><code>{}</code></td></tr>",
            text(&c["topic"]),
            text(&c["group"]),
            text(&c["handler"]),
            text(&c["dead_letter_topic"])
        );
    }
    b.push_str("</table>");
    b.push_str(&json_link("/q/dev/messaging.json"));
    ("Messaging".into(), b)
}

fn render_ai(d: &Json) -> (String, String) {
    let mut b = String::new();
    if d["compiled"] != true {
        b.push_str("<p>The LLM gateway is not compiled in: <code>cargo-phurax add llm</code>.</p>");
        b.push_str(&json_link("/q/dev/ai.json"));
        return ("AI Register".into(), b);
    }
    let on = |v: &Json| {
        if v == true {
            "<span class=up>on</span>"
        } else {
            "<span class=down>off</span>"
        }
    };
    let _ = write!(
        b,
        "<p>Calls: {}. A declared use is required: {}. Personal data: redacted {}, restored {}; kinds {}. Budget per tenant and day: {} tokens ({} store, {} tenants with their own).</p>",
        on(&d["enabled"]),
        on(&d["require_purpose"]),
        on(&d["personal_data"]["redact"]),
        on(&d["personal_data"]["restore"]),
        d["personal_data"]["kinds"]
            .as_array()
            .map(|k| k.iter().map(text).collect::<Vec<_>>().join(", "))
            .unwrap_or_default(),
        if d["budget"]["tokens_per_day"] == 0 {
            "unlimited".to_string()
        } else {
            text(&d["budget"]["tokens_per_day"])
        },
        text(&d["budget"]["store"]),
        d["budget"]["tenants_with_own_budget"],
    );
    let list = |v: &Json| {
        v.as_array()
            .map(|k| k.iter().map(text).collect::<Vec<_>>().join(", "))
            .unwrap_or_default()
    };
    b.push_str("<h2>Models</h2><table><tr><th>Name</th><th>Provider</th><th>Model</th><th>Host</th><th>Fallback</th><th>In service</th></tr>");
    for m in d["models"].as_array().cloned().unwrap_or_default() {
        let _ = write!(
            b,
            "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            text(&m["name"]),
            text(&m["provider"]),
            text(&m["model"]),
            text(&m["host"]),
            list(&m["fallback"]),
            on(&m["enabled"]),
        );
    }
    b.push_str("</table><h2>Declared uses</h2>");
    let purposes = d["purposes"].as_array().cloned().unwrap_or_default();
    if purposes.is_empty() {
        b.push_str("<p class=muted>None declared: add <code>[llm.purposes.&lt;name&gt;]</code> with a description.</p>");
    } else {
        b.push_str("<table><tr><th>Use</th><th>Description</th><th>Owner</th><th>Risk</th><th>Models</th><th>Callers</th><th>Personal data</th><th>Tokens/day</th><th>On</th></tr>");
        for p in purposes {
            let callers = [list(&p["roles"]), list(&p["permissions"])]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" + ");
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                text(&p["name"]),
                text(&p["description"]),
                text(&p["owner"]),
                text(&p["risk"]),
                if p["models"].as_array().is_some_and(|m| !m.is_empty()) {
                    list(&p["models"])
                } else {
                    "any".into()
                },
                if callers.is_empty() {
                    "<span class=masked>anyone</span>".to_string()
                } else {
                    callers
                },
                text(&p["personal_data"]),
                text(&p["tokens_per_day"]),
                on(&p["enabled"]),
            );
        }
        b.push_str("</table>");
    }
    b.push_str("<h2>Agents</h2>");
    let agents = d["agents"].as_array().cloned().unwrap_or_default();
    if agents.is_empty() {
        b.push_str("<p class=muted>None: <code>#[agent]</code> on a unit struct declares one.</p>");
    } else {
        b.push_str("<table><tr><th>Agent</th><th>Instructions</th><th>Use</th><th>Model</th><th>Tools</th><th>Max steps</th></tr>");
        for a in agents {
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                text(&a["name"]),
                text(&a["instructions"]),
                text(&a["purpose"]),
                text(&a["model"]),
                list(&a["tools"]),
                text(&a["max_steps"]),
            );
        }
        b.push_str("</table>");
    }
    let _ = write!(
        b,
        "<p>Tool results that look like a prompt injection: {}.</p>",
        text(&d["tool_output_guard"])
    );
    b.push_str(&json_link("/q/dev/ai.json"));
    ("AI Register".into(), b)
}

fn render_tools(d: &Json) -> (String, String) {
    let mut b = String::new();
    if d["enabled"] != true {
        b.push_str("<p>The MCP server is not compiled in: <code>cargo-phurax add ai</code>.</p>");
        b.push_str(&json_link("/q/dev/tools.json"));
        return ("MCP Tools".into(), b);
    }
    let tools = d["tools"].as_array().cloned().unwrap_or_default();
    let _ = write!(
        b,
        "<p>{} tools at <code>{}</code>, {} callable without login. Agents only see the tools their access rule allows.</p>\
<table><tr><th>Tool</th><th>Access</th><th>Kind</th><th>Handler</th><th>Description</th></tr>",
        tools.len(),
        text(&d["path"]),
        d["public_tools"]
    );
    for t in &tools {
        let access = if t["access"]["kind"] == "public" {
            "<span class=masked>public</span>".to_string()
        } else {
            text(&t["access_text"])
        };
        let kind = if t["destructive"] == true {
            "<span class=down>destructive</span>"
        } else if t["read_only"] == true {
            "read-only"
        } else {
            ""
        };
        let _ = write!(
            b,
            "<tr><td><code>{}</code></td><td>{access}</td><td>{kind}</td><td><code>{}</code></td><td>{}</td></tr>",
            text(&t["name"]),
            text(&t["handler"]),
            text(&t["description"])
        );
    }
    b.push_str("</table>");
    let access_cell = |v: &Json| {
        if v["access"]["kind"] == "public" {
            "<span class=masked>public</span>".to_string()
        } else {
            text(&v["access_text"])
        }
    };
    let resources = d["resources"].as_array().cloned().unwrap_or_default();
    if !resources.is_empty() {
        b.push_str("<h2>Resources</h2><table><tr><th>URI</th><th>Access</th><th>MIME type</th><th>Handler</th><th>Description</th></tr>");
        for r in &resources {
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                text(&r["uri"]),
                access_cell(r),
                text(&r["mime_type"]),
                text(&r["handler"]),
                text(&r["description"])
            );
        }
        b.push_str("</table>");
    }
    let prompts = d["prompts"].as_array().cloned().unwrap_or_default();
    if !prompts.is_empty() {
        b.push_str("<h2>Prompts</h2><table><tr><th>Prompt</th><th>Access</th><th>Arguments</th><th>Handler</th><th>Description</th></tr>");
        for p in &prompts {
            let args: Vec<String> = p["arguments"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| {
                    let name = a["name"].as_str().unwrap_or("");
                    if a["required"] == true {
                        name.to_string()
                    } else {
                        format!("{name}?")
                    }
                })
                .collect();
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                text(&p["name"]),
                access_cell(p),
                escape(&args.join(", ")),
                text(&p["handler"]),
                text(&p["description"])
            );
        }
        b.push_str("</table>");
    }
    b.push_str(&json_link("/q/dev/tools.json"));
    ("MCP Tools".into(), b)
}

fn render_health(d: &Json) -> (String, String) {
    let class = |s: &Json| if *s == "UP" { "up" } else { "down" };
    let mut b = format!(
        "<p>Overall: <span class={}>{}</span></p><table><tr><th>Check</th><th>Status</th><th>Time</th><th>Error</th></tr>",
        class(&d["status"]),
        text(&d["status"])
    );
    for c in d["checks"].as_array().into_iter().flatten() {
        let _ = write!(
            b,
            "<tr><td>{}</td><td class={}>{}</td><td>{} ms</td><td><code>{}</code></td></tr>",
            text(&c["name"]),
            class(&c["status"]),
            text(&c["status"]),
            c["ms"],
            text(&c["error"])
        );
    }
    b.push_str("</table>");
    b.push_str(&json_link("/q/dev/health.json"));
    ("Health".into(), b)
}

fn render_jobs(d: &Json) -> (String, String) {
    let mut b = String::new();
    let jobs = d["jobs"].as_array().cloned().unwrap_or_default();
    if jobs.is_empty() {
        b.push_str("<p>No scheduled jobs. Add <code>#[scheduled]</code> to an impl block with <code>#[every(\"5m\")]</code> or <code>#[cron(\"0 3 * * *\")]</code> methods.</p>");
        b.push_str(&json_link("/q/dev/jobs.json"));
        return ("Jobs".into(), b);
    }
    if d["enabled"] != true {
        b.push_str("<p class=down>The scheduler is disabled (<code>scheduler.enabled = false</code>): jobs only run when triggered.</p>");
    }
    let now = d["now"].as_u64().unwrap_or_default();
    let ago = |v: &Json| match v.as_u64() {
        Some(t) if t <= now => format!("{} s ago", now - t),
        Some(t) => format!("in {} s", t - now),
        None => "–".into(),
    };
    b.push_str("<table><tr><th>Job</th><th>Schedule</th><th>Runs</th><th>Failures</th><th>Last run</th><th>Outcome</th><th>Next run</th><th>Handler</th></tr>");
    for j in &jobs {
        let outcome = match j["last_outcome"].as_str() {
            Some("ok") => "<span class=up>ok</span>".to_string(),
            Some(o) => format!("<span class=down>{}</span>", escape(o)),
            None if j["running"] == true => "running".into(),
            None => "–".into(),
        };
        let mut schedule = if j["enabled"] == false {
            format!("{} <span class=muted>(off)</span>", text(&j["schedule"]))
        } else {
            text(&j["schedule"])
        };
        if j["cluster"] == true {
            let _ = write!(
                schedule,
                "<div class=muted>once per cluster; {} ticks ran elsewhere</div>",
                j["ran_elsewhere"].as_u64().unwrap_or_default()
            );
        }
        let _ = write!(
            b,
            "<tr><td><code>{}</code><div class=muted>{}</div></td><td>{schedule}</td><td>{}</td><td>{}</td><td>{}</td><td>{outcome}</td><td>{}</td><td><code>{}</code></td></tr>",
            text(&j["name"]),
            text(&j["description"]),
            j["runs"].as_u64().unwrap_or_default(),
            j["failures"].as_u64().unwrap_or_default(),
            ago(&j["last_run"]),
            ago(&j["next_run"]),
            text(&j["handler"]),
        );
    }
    b.push_str("</table>");
    b.push_str(&json_link("/q/dev/jobs.json"));
    ("Jobs".into(), b)
}

fn render_outbox(d: &Json) -> (String, String) {
    let mut b = String::new();
    if d["available"] != true {
        let _ = write!(b, "<p class=muted>{}</p>", text(&d["reason"]));
        b.push_str(&json_link("/q/dev/outbox.json"));
        return ("Outbox".into(), b);
    }
    let pending = d["pending"].as_i64().unwrap_or_default();
    let failed = d["failed"].as_i64().unwrap_or_default();
    let _ = write!(
        b,
        "<p>{pending} message(s) not sent yet, <span class={}>{failed} given up</span> (kept in <code>phurax_outbox</code> with their last error).</p>",
        if failed > 0 { "down" } else { "muted" }
    );
    let entries = d["entries"].as_array().cloned().unwrap_or_default();
    if entries.is_empty() {
        b.push_str(
            "<p class=muted>The outbox is empty: every committed message has been sent.</p>",
        );
    } else {
        b.push_str("<table><tr><th>#</th><th>Topic</th><th>Message id</th><th>Bytes</th><th>Recorded</th><th>Attempts</th><th>Next attempt</th><th>Last error</th></tr>");
        for e in &entries {
            let state = if e["given_up"] == true {
                "<span class=down>given up</span>".to_string()
            } else {
                text(&e["next_attempt_at"])
            };
            let _ = write!(
                b,
                "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{state}</td><td>{}</td></tr>",
                text(&e["id"]),
                text(&e["topic"]),
                text(&e["message_id"]),
                text(&e["payload_bytes"]),
                text(&e["created_at"]),
                text(&e["attempts"]),
                text(&e["last_error"]),
            );
        }
        b.push_str("</table>");
        if entries.len() == 100 {
            b.push_str("<p class=muted>The oldest 100 are shown.</p>");
        }
    }
    b.push_str(&json_link("/q/dev/outbox.json"));
    ("Outbox".into(), b)
}

fn render_otel(d: &Json) -> (String, String) {
    let mut b = String::new();
    if d["compiled"] != true {
        b.push_str("<p class=muted>OpenTelemetry is not compiled in: enable the <code>otel</code> feature (<code>cargo-phurax add otel</code>) and set <code>[otel] endpoint</code>.</p>");
        b.push_str(&json_link("/q/dev/otel.json"));
        return ("OpenTelemetry".into(), b);
    }
    let on = |v: &Json| {
        if v == true {
            "<span class=up>exported</span>"
        } else {
            "<span class=muted>off</span>"
        }
    };
    b.push_str("<table>");
    let rows = [
        ("Traces", on(&d["traces"]).to_string()),
        ("Metrics", on(&d["metrics"]).to_string()),
        (
            "Endpoint",
            match &d["endpoint"] {
                Json::Null => "<span class=muted>none: set <code>[otel] endpoint</code> or <code>OTEL_EXPORTER_OTLP_ENDPOINT</code></span>".into(),
                v => format!("<code>{}</code>", text(v)),
            },
        ),
        ("service.name", format!("<code>{}</code>", text(&d["service_name"]))),
        ("Sample ratio", text(&d["sample_ratio"])),
        ("Metric interval", format!("{} s", text(&d["metrics_interval_secs"]))),
        ("Metric names", text(&d["metric_names"])),
        (
            "OTEL_EXPORTER_OTLP_HEADERS",
            if d["headers_from_env"] == true {
                "set (not shown)".into()
            } else {
                "<span class=muted>not set</span>".into()
            },
        ),
        (
            "traceparent of this page",
            match &d["traceparent_of_this_page"] {
                Json::Null => "<span class=muted>none (export off)</span>".into(),
                v => format!("<code>{}</code>", text(v)),
            },
        ),
    ];
    for (k, v) in rows {
        let _ = write!(b, "<tr><th>{k}</th><td>{v}</td></tr>");
    }
    b.push_str("</table>");
    if d["metric_names"] == "semantic" {
        b.push_str("<p>HTTP metrics go to OpenTelemetry as <code>http.server.request.duration</code> and <code>http.client.request.duration</code>; <code>/q/metrics</code> keeps the Prometheus names.</p>");
    }
    b.push_str(&json_link("/q/dev/otel.json"));
    ("OpenTelemetry".into(), b)
}

fn render_caches(d: &Json) -> (String, String) {
    let mut b = String::new();
    let caches = d["caches"].as_array().cloned().unwrap_or_default();
    if caches.is_empty() {
        b.push_str("<p>No cache used yet. <code>#[cached(ttl = \"5m\")]</code> on an <code>async fn … -&gt; Result&lt;T&gt;</code> caches its results; caches appear here after their first call.</p>");
    } else {
        b.push_str("<table><tr><th>Cache</th><th>Store</th><th>Entries</th><th>Hits</th><th>Misses</th><th>Hit rate</th></tr>");
        for c in &caches {
            let hits = c["hits"].as_u64().unwrap_or_default();
            let misses = c["misses"].as_u64().unwrap_or_default();
            let rate = if hits + misses == 0 {
                "–".to_string()
            } else {
                format!("{:.0} %", 100.0 * hits as f64 / (hits + misses) as f64)
            };
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{hits}</td><td>{misses}</td><td>{rate}</td></tr>",
                text(&c["name"]),
                text(&c["store"]),
                if c["store"] == "redis" {
                    "–".to_string()
                } else {
                    c["entries"].as_u64().unwrap_or_default().to_string()
                },
            );
        }
        b.push_str("</table>");
    }
    b.push_str(&json_link("/q/dev/caches.json"));
    ("Caches".into(), b)
}

fn render_graphql(d: &Json) -> (String, String) {
    let mut b = String::new();
    let fields = d["fields"].as_array().cloned().unwrap_or_default();
    if fields.is_empty() {
        b.push_str("<p>No GraphQL fields. Mark an impl block with <code>#[graphql]</code> and its methods with <code>#[query]</code> or <code>#[mutation]</code> (feature <code>graphql</code>).</p>");
    } else {
        b.push_str(
            "<table><tr><th>Field</th><th>Operation</th><th>Access</th><th>Handler</th></tr>",
        );
        for f in &fields {
            let _ = write!(
                b,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                text(&f["name"]),
                text(&f["operation"]),
                text(&f["access_text"]),
                text(&f["handler"]),
            );
        }
        b.push_str("</table>");
    }
    if !d["sdl"].is_null() {
        let _ = write!(b, "<h2>Schema</h2><pre>{}</pre>", text(&d["sdl"]));
    }
    b.push_str(&json_link("/q/dev/graphql.json"));
    ("GraphQL".into(), b)
}

fn render_mail(d: &Json) -> (String, String) {
    let mut b = String::new();
    let mails = d["mails"].as_array().cloned().unwrap_or_default();
    if d["mock"] != true {
        b.push_str("<p>Mails go to an SMTP server (or the <code>mailer</code> feature is off). Without <code>mailer.host</code>, mails in dev are kept in memory and shown here.</p>");
    } else if mails.is_empty() {
        b.push_str("<p>No mail sent yet. <code>mailer.send_now(Mail::new().to(…).subject(…).text(…))</code> or <code>mailer.send(&amp;mut tx, mail)</code>.</p>");
    }
    for m in &mails {
        let list = |v: &Json| {
            v.as_array()
                .map(|a| a.iter().map(text).collect::<Vec<_>>().join(", "))
                .unwrap_or_default()
        };
        let _ = write!(
            b,
            "<h2>{}</h2><table><tr><th>To</th><td>{}</td></tr><tr><th>Cc</th><td>{}</td></tr>\
<tr><th>Bcc</th><td>{}</td></tr><tr><th>From</th><td>{}</td></tr><tr><th>Message-ID</th><td><code>{}</code></td></tr>",
            text(&m["subject"]),
            list(&m["to"]),
            list(&m["cc"]),
            list(&m["bcc"]),
            text(&m["from"]),
            text(&m["message_id"]),
        );
        for a in m["attachments"].as_array().into_iter().flatten() {
            let _ = write!(
                b,
                "<tr><th>Attachment</th><td>{} ({}, {} bytes)</td></tr>",
                text(&a["filename"]),
                text(&a["content_type"]),
                a["bytes"].as_u64().unwrap_or_default()
            );
        }
        b.push_str("</table>");
        // Bodies as source only: HTML from a mail never runs in the Dev UI.
        if !m["text"].is_null() {
            let _ = write!(b, "<pre>{}</pre>", text(&m["text"]));
        }
        if !m["html"].is_null() {
            let _ = write!(
                b,
                "<details><summary>HTML</summary><pre>{}</pre></details>",
                text(&m["html"])
            );
        }
    }
    b.push_str(&json_link("/q/dev/mail.json"));
    ("Mail".into(), b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_bodies_are_never_rendered() {
        let data = json!({ "mock": true, "mails": [{
            "subject": "<img src=x onerror=alert(1)>",
            "to": ["<b>a@example.com</b>"], "cc": [], "bcc": [],
            "from": "app@localhost", "message_id": "<m@localhost>",
            "text": "</pre><script>alert(1)</script>",
            "html": "<script>alert(2)</script>",
            "attachments": [{ "filename": "<x>.txt", "content_type": "text/plain", "bytes": 1 }],
        }]});
        let (_, body) = render_mail(&data);
        assert!(!body.contains("<script>") && !body.contains("<img") && !body.contains("<x>"));
        assert!(body.contains("&lt;script&gt;alert(2)"));
    }

    #[test]
    fn secrets_never_shown() {
        let (v, m) = display_value("auth.oidc.client_secret", &Value::String("abc".into()));
        assert_eq!((v.as_str(), m), ("***", true));
        let (v, m) = display_value("db.url", &Value::String("postgres://u:pw@h/db".into()));
        assert_eq!((v.as_str(), m), ("postgres://u:***@h/db", true));
        let (v, m) = display_value("server.port", &Value::Integer(8080));
        assert_eq!((v.as_str(), m), ("8080", false));
        // Credentials in a URL's query, a password with delimiters, key
        // material under keys without a marker word, lists of URLs.
        for (key, value) in [
            ("db.url", "postgres://h/db?password=MARKER"),
            ("redis.url", "redis://h:6379?token=MARKER"),
            ("db.url", "postgres://app:MARKER/x@db:5432/x"),
            ("messaging.kafka.ssl.key.pem", "MARKER"),
            ("messaging.kafka.\"sasl.jaas.config\"", "MARKER"),
            ("app.signing", "-----BEGIN PRIVATE KEY-----\nMARKER"),
            ("app.upstream_auth", "Bearer MARKER"),
        ] {
            let (v, m) = display_value(key, &Value::String(value.into()));
            assert!(m && !v.contains("MARKER"), "{key}: {v}");
        }
        let brokers = Value::Array(vec![
            Value::String("amqp://u:MARKER@h1".into()),
            Value::String("amqp://h2".into()),
        ]);
        let (v, m) = display_value("messaging.nodes", &brokers);
        assert!(m && !v.contains("MARKER") && v.contains("amqp://h2"), "{v}");
    }

    #[test]
    fn key_rings_show_only_id_and_fingerprint() {
        let material = Value::String("q0ZbQ2x1c3RlcktleU1hdGVyaWFsMzJieXRlcyE=".into());
        for key in [
            "signed_urls.keys.k1",
            "pagination.keys.p1",
            "encryption.keys.2026",
        ] {
            let (v, m) = display_value(key, &material);
            assert_eq!((v.as_str(), m), ("***", true), "{key}");
            let fp = key_fingerprint(key, &material).unwrap();
            assert!(fp.starts_with("sha256:") && fp.len() == 7 + 16, "{fp}");
            assert!(!fp.contains("q0ZbQ2x1"));
        }
        // No fingerprint (a guessing aid) for passwords or plain settings.
        assert!(key_fingerprint("db.password", &Value::String("pw".into())).is_none());
        assert!(key_fingerprint("pagination.current", &Value::String("p1".into())).is_none());
        let (body_title, body) = render_config(&json!({ "profile": "dev", "properties": [
            { "key": "signed_urls.keys.k1", "value": "***", "masked": true,
              "env": "PHURAX_SIGNED_URLS__KEYS__K1", "fingerprint": "sha256:0011223344556677" }
        ]}));
        assert_eq!(body_title, "Configuration");
        assert!(body.contains("sha256:0011223344556677") && body.contains("***"));
    }

    #[test]
    fn html_is_escaped() {
        let (_, body) = render_components(&json!({ "components": [
            { "type": "<script>alert(1)</script>", "source": "application" }
        ]}));
        assert!(!body.contains("<script>"));
        assert!(body.contains("&lt;script&gt;"));
    }
}

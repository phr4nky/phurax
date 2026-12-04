//! The Dev UI at `/q/dev` (profile `dev` only, answering only on localhost).
//!
//! Every page has a JSON twin (`/q/dev/config.json`, …), so a coding agent can
//! read the same facts a developer sees: configuration (secrets masked),
//! components, Dev Services, health and the security overview.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use phurax_core::config::{Value, env_name, is_secret_key, mask_url_password};
use phurax_core::{Access, Container};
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
        .route("/q/dev/jobs", get(page(jobs, render_jobs)))
        .route("/q/dev/jobs.json", get(json_of(jobs)))
        .route("/q/dev/caches", get(page(caches, render_caches)))
        .route("/q/dev/caches.json", get(json_of(caches)))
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
            "security": "/q/dev/security.json",
        },
    })
}

/// Shows a value unless the key or the value looks secret.
fn display_value(key: &str, value: &Value) -> (String, bool) {
    if is_secret_key(key) {
        return ("***".into(), true);
    }
    match value {
        Value::String(s) => {
            let masked = mask_url_password(s);
            let secret = masked != *s;
            (masked, secret)
        }
        other => (other.to_string(), false),
    }
}

fn config(info: &DevInfo) -> Json {
    let entries: Vec<Json> = info
        .container
        .config()
        .entries()
        .into_iter()
        .filter(|(k, _)| !["dev.", "test.", "prod."].iter().any(|p| k.starts_with(p)))
        .map(|(k, v)| {
            let (value, masked) = display_value(&k, &v);
            json!({ "key": k, "value": value, "masked": masked, "env": env_name(&k) })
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
    const NAV: [(&str, &str); 10] = [
        ("/q/dev", "Overview"),
        ("/q/dev/config", "Config"),
        ("/q/dev/components", "Components"),
        ("/q/dev/devservices", "Dev Services"),
        ("/q/dev/health", "Health"),
        ("/q/dev/messaging", "Messaging"),
        ("/q/dev/jobs", "Jobs"),
        ("/q/dev/caches", "Caches"),
        ("/q/dev/tools", "MCP Tools"),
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
        let _ = write!(
            b,
            "<tr><td><code>{}</code></td><td{class}><code>{}</code></td><td class=muted><code>{}</code></td></tr>",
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
            "<p>Dev Services are not compiled in: <code>cargo phurax add devservices</code>.</p>",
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
        b.push_str("<p>No broker compiled in: <code>cargo phurax add nats</code> or <code>cargo phurax add kafka</code>.</p>");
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

fn render_tools(d: &Json) -> (String, String) {
    let mut b = String::new();
    if d["enabled"] != true {
        b.push_str("<p>The MCP server is not compiled in: <code>cargo phurax add ai</code>.</p>");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_never_shown() {
        let (v, m) = display_value("auth.oidc.client_secret", &Value::String("abc".into()));
        assert_eq!((v.as_str(), m), ("***", true));
        let (v, m) = display_value("db.url", &Value::String("postgres://u:pw@h/db".into()));
        assert_eq!((v.as_str(), m), ("postgres://u:***@h/db", true));
        let (v, m) = display_value("server.port", &Value::Integer(8080));
        assert_eq!((v.as_str(), m), ("8080", false));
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

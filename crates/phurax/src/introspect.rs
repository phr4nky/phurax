//! What the application exposes besides HTTP endpoints: MCP tools,
//! resources and prompts, and message consumers. Shared by the Dev UI and `PHURAX_PRINT_ROUTES`
//! (`cargo-phurax routes`).

#[allow(unused_imports)]
use phurax_core::Config;
use serde_json::Value;
#[allow(unused_imports)]
use serde_json::json;

/// GraphQL root fields with their access rules (empty without the
/// `graphql` feature).
pub(crate) fn graphql() -> Vec<Value> {
    #[cfg(feature = "graphql")]
    {
        crate::graphql::fields()
            .into_iter()
            .map(|f| {
                json!({
                    "name": f.name,
                    "operation": match f.operation {
                        crate::graphql::Operation::Query => "query",
                        crate::graphql::Operation::Mutation => "mutation",
                    },
                    "handler": f.handler,
                    "access": f.access,
                    "access_text": f.access.describe(),
                    "description": f.description,
                })
            })
            .collect()
    }
    #[cfg(not(feature = "graphql"))]
    Vec::new()
}

/// MCP tools with their access rules (empty without the `ai` feature).
pub(crate) fn tools() -> Vec<Value> {
    #[cfg(feature = "ai")]
    {
        let mut list: Vec<Value> = phurax_ai::tools()
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "handler": t.handler,
                    "access": t.access,
                    "access_text": t.access.describe(),
                    "read_only": t.read_only,
                    "destructive": t.destructive,
                    "description": t.description,
                })
            })
            .collect();
        list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        list
    }
    #[cfg(not(feature = "ai"))]
    Vec::new()
}

/// MCP resources and resource templates (empty without the `ai` feature).
pub(crate) fn resources() -> Vec<Value> {
    #[cfg(feature = "ai")]
    {
        let mut list: Vec<Value> = phurax_ai::resources()
            .into_iter()
            .map(|r| {
                json!({
                    "uri": r.uri,
                    "template": r.is_template(),
                    "name": r.name,
                    "mime_type": r.mime_type,
                    "handler": r.handler,
                    "access": r.access,
                    "access_text": r.access.describe(),
                    "description": r.description,
                })
            })
            .collect();
        list.sort_by(|a, b| a["uri"].as_str().cmp(&b["uri"].as_str()));
        list
    }
    #[cfg(not(feature = "ai"))]
    Vec::new()
}

/// MCP prompts (empty without the `ai` feature).
pub(crate) fn prompts() -> Vec<Value> {
    #[cfg(feature = "ai")]
    {
        let mut list: Vec<Value> = phurax_ai::prompts()
            .into_iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "handler": p.handler,
                    "access": p.access,
                    "access_text": p.access.describe(),
                    "arguments": phurax_ai::prompt_arguments(&(p.arguments_schema)()),
                    "description": p.description,
                })
            })
            .collect();
        list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        list
    }
    #[cfg(not(feature = "ai"))]
    Vec::new()
}

/// Message consumers (empty without a broker feature). With a
/// configuration, groups that fall back to the default are resolved.
#[allow(unused_variables)]
pub(crate) fn consumers(config: Option<&Config>) -> Vec<Value> {
    #[cfg(feature = "messaging")]
    {
        let default = config.and_then(|c| phurax_messaging::default_group(c).ok());
        let mut list: Vec<Value> = phurax_messaging::registrations()
            .into_iter()
            .map(|r| {
                let group = r.group.map(str::to_string).or_else(|| default.clone());
                json!({
                    "topic": r.topic,
                    "group": group,
                    "handler": r.handler,
                    "dead_letter_topic": format!("{}.dlq", r.topic),
                })
            })
            .collect();
        list.sort_by(|a, b| a["topic"].as_str().cmp(&b["topic"].as_str()));
        list
    }
    #[cfg(not(feature = "messaging"))]
    Vec::new()
}

/// Brokers compiled in.
pub(crate) fn brokers() -> Vec<&'static str> {
    #[cfg(feature = "messaging")]
    {
        phurax_messaging::available_brokers()
    }
    #[cfg(not(feature = "messaging"))]
    Vec::new()
}

/// Scheduled jobs (static: name, schedule as declared, handler).
pub(crate) fn jobs() -> Vec<Value> {
    let mut list: Vec<Value> = phurax_scheduler::registrations()
        .into_iter()
        .map(|j| {
            let schedule = match j.schedule {
                phurax_scheduler::Schedule::Every(e) => format!("every {e}"),
                phurax_scheduler::Schedule::Cron(c) => format!("cron {c} (UTC)"),
            };
            serde_json::json!({
                "name": j.name,
                "handler": j.handler,
                "schedule": schedule,
                "description": j.description,
            })
        })
        .collect();
    list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    list
}

/// The Cargo features of the facade that change the attack surface or its
/// defences, for the threat model.
pub(crate) fn features() -> Vec<&'static str> {
    [
        ("oidc", cfg!(feature = "oidc")),
        ("security", cfg!(feature = "security")),
        ("websockets", cfg!(feature = "websockets")),
        ("uploads", cfg!(feature = "uploads")),
        ("grpc", cfg!(feature = "grpc")),
        ("graphql", cfg!(feature = "graphql")),
        ("ai", cfg!(feature = "ai")),
        ("llm", cfg!(feature = "llm")),
        ("knowledge", cfg!(feature = "knowledge")),
        ("tls", cfg!(feature = "tls")),
        ("http3", cfg!(feature = "http3")),
        ("audit-trail", cfg!(feature = "audit-trail")),
        ("security-events", cfg!(feature = "security-events")),
        ("encryption", cfg!(feature = "encryption")),
        ("redis", cfg!(feature = "redis")),
        ("messaging", cfg!(feature = "messaging")),
        ("webhooks", cfg!(feature = "webhooks")),
        ("rest-client", cfg!(feature = "rest-client")),
        ("mailer", cfg!(feature = "mailer")),
        ("vault", cfg!(feature = "vault")),
        ("postgres", cfg!(feature = "postgres")),
        ("mysql", cfg!(feature = "mysql")),
        ("sqlite", cfg!(feature = "sqlite")),
        ("mssql", cfg!(feature = "mssql")),
        ("oracle", cfg!(feature = "oracle")),
        ("mongodb", cfg!(feature = "mongodb")),
        ("cassandra", cfg!(feature = "cassandra")),
    ]
    .into_iter()
    .filter_map(|(name, on)| on.then_some(name))
    .collect()
}

/// The effective hardening of a configuration (defaults filled in), for
/// `cargo-phurax threat-model`. Only switches, limits, counts and origins:
/// never a secret, URL credential or key.
pub(crate) fn hardening(config: Option<&Config>) -> Value {
    let Some(c) = config else {
        return json!({ "error": "the configuration does not load" });
    };
    let value = |key: &str| c.get_opt::<Value>(key).ok().flatten();
    // Values from PHURAX_* variables may arrive as strings.
    let num = |key: &str, default: u64| {
        value(key)
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()))
            .unwrap_or(default)
    };
    let flag = |key: &str| {
        value(key).and_then(|v| v.as_bool().or_else(|| v.as_str()?.trim().parse().ok()))
    };
    let text = |key: &str| value(key).and_then(|v| v.as_str().map(str::to_string));
    let list = |key: &str| -> Vec<String> {
        value(key)
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    };
    let count = |key: &str| {
        value(key)
            .and_then(|v| v.as_object().map(|o| o.len()))
            .unwrap_or(0)
    };
    let prod = c.profile() == phurax_core::Profile::Prod;
    let headers = flag("http.headers.enabled").unwrap_or(true);
    let uploads_types =
        value("http.uploads.allowed_types").map(|_| list("http.uploads.allowed_types"));
    json!({
        "profile": format!("{:?}", c.profile()).to_lowercase(),
        "http": {
            "max_body_bytes": num("http.max_body_bytes", 1024 * 1024),
            "request_timeout_secs": num("http.request_timeout_secs", 30),
            "security_headers": headers,
            "hsts": headers && flag("http.headers.hsts").unwrap_or(prod),
            "content_security_policy": headers
                && text("http.headers.content_security_policy").is_none_or(|s| !s.trim().is_empty()),
            "cors": {
                "allowed_origins": list("http.cors.allowed_origins"),
                "allow_credentials": flag("http.cors.allow_credentials").unwrap_or(false),
            },
            "rate_limit": {
                "requests_per_minute": num("http.rate_limit.requests_per_minute", 0),
                "per_principal": num("http.rate_limit.per_principal", 0),
                "per_tenant": num("http.rate_limit.per_tenant", 0),
                "store": text("http.rate_limit.store").unwrap_or_else(|| "memory".into()),
                "trusted_proxies": list("http.rate_limit.trusted_proxies").len(),
            },
            "websockets": {
                "allowed_origins": list("http.websockets.allowed_origins"),
                "max_message_bytes": num("http.websockets.max_message_bytes", 64 * 1024),
                "max_connections": num("http.websockets.max_connections", 10_000),
            },
            // `null`: the default list (no active content).
            "uploads": { "allowed_types": uploads_types },
        },
        "auth": {
            "oidc": text("auth.oidc.issuer").is_some(),
            "oidc_audience": text("auth.oidc.audience").is_some(),
            "oidc_issuers": 1 + count("auth.oidc.issuers"),
            "tenant_claim": text("auth.oidc.tenant_claim").is_some(),
            "dpop": text("auth.dpop.mode").unwrap_or_else(|| "allow".into()),
            "api_keys": flag("auth.api_keys.enabled").unwrap_or(false),
            "sessions": flag("auth.session.enabled").unwrap_or(false),
            "session_store": text("auth.session.store").unwrap_or_else(|| "memory".into()),
            "passkeys": flag("auth.passkeys.enabled").unwrap_or(false),
            "mtls_clients": count("auth.mtls.clients"),
        },
        "tls": {
            "enabled": text("server.tls.cert_file").is_some(),
            "client_auth": text("server.tls.client_auth").unwrap_or_else(|| "none".into()),
        },
        "mcp": {
            "path": text("mcp.path").unwrap_or_else(|| "/mcp".into()),
            "enabled": flag("mcp.enabled"),
            "allowed_origins": list("mcp.allowed_origins"),
            "max_calls_per_minute": num("mcp.max_calls_per_minute", 60),
            "output_guard": text("mcp.output_guard")
                .unwrap_or_else(|| if prod { "block" } else { "sanitize" }.into()),
        },
        "graphql": {
            "max_depth": num("graphql.max_depth", 12),
            "max_complexity": num("graphql.max_complexity", 1000),
            "introspection": flag("graphql.introspection").unwrap_or(!prod),
        },
        "network": {
            "post_quantum": text("network.post_quantum"),
            "egress_proxy": value("network.proxy").is_some(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phurax_core::Profile;

    #[test]
    fn hardening_reports_defaults_and_no_secrets() {
        let config = Config::from_toml_str(
            r#"
[db]
url = "postgres://app:db-pass-123@db.example.com/orders"
[auth.oidc]
issuer = "https://idp.example.com"
audience = "orders"
tenant_claim = "tenant"
[auth.session]
enabled = true
client_secret = "session-client-secret-456"
[auth.api_keys]
enabled = true
[auth.api_keys.keys.billing]
hash = "sha256:abcdef0123456789-api-key-hash"
[audit_trail]
signing_key = "trail-signing-key-789"
[security_events]
token = "siem-token-000"
[http.rate_limit]
requests_per_minute = 120
[http.cors]
allowed_origins = ["https://app.example.com"]
"#,
            Profile::Prod,
        )
        .unwrap();
        let report = hardening(Some(&config));
        let text = report.to_string();
        for secret in [
            "db-pass-123",
            "session-client-secret-456",
            "api-key-hash",
            "trail-signing-key-789",
            "siem-token-000",
            "postgres://",
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert_eq!(report["http"]["rate_limit"]["requests_per_minute"], 120);
        assert_eq!(report["http"]["hsts"], true);
        assert_eq!(report["http"]["max_body_bytes"], 1024 * 1024);
        assert_eq!(report["auth"]["tenant_claim"], true);
        assert_eq!(report["auth"]["sessions"], true);
        assert_eq!(report["auth"]["api_keys"], true);
        assert_eq!(report["http"]["uploads"]["allowed_types"], Value::Null);
        assert_eq!(
            report["http"]["cors"]["allowed_origins"][0],
            "https://app.example.com"
        );
        assert!(hardening(None)["error"].is_string());
    }
}

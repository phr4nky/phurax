//! What the application exposes besides HTTP endpoints: MCP tools,
//! resources and prompts, and message consumers. Shared by the Dev UI and `PHURAX_PRINT_ROUTES`
//! (`cargo phurax routes`).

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

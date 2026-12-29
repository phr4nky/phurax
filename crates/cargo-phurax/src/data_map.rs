//! `cargo-phurax data-map`: where personal, sensitive and secret data lives
//! and flows (types, tables, endpoints, LLM uses, third parties), from the
//! application's self-report. A record of processing generated from code,
//! for privacy reviews and impact assessments.
//!
//! The report holds names and classes only: no value of any field.

use anyhow::{Result, bail};
use serde_json::{Value, json};

/// A finding: `error` fails `--check`, `warn` is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub level: &'static str,
    pub subject: String,
    pub message: String,
}

impl Finding {
    fn to_json(&self) -> Value {
        json!({"level": self.level, "subject": self.subject, "message": self.message})
    }
}

/// The data map of an application report: (JSON document, findings).
pub fn build(
    name: &str,
    version: &str,
    profile: &str,
    report: &Value,
) -> Result<(Value, Vec<Finding>)> {
    let data = &report["data"];
    if data.is_null() {
        bail!("this version of phurax reports no classified data: update the phurax dependency");
    }
    // Only the known keys: the map carries names and classes, nothing else.
    let types: Vec<Value> = data["types"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            let fields: Vec<Value> = t["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| {
                    json!({
                        "field": f["field"], "json": f["json"], "class": f["class"],
                        "purpose": f["purpose"], "retention": f["retention"],
                        "subject": f["subject"], "encrypted": f["encrypted"],
                    })
                })
                .collect();
            json!({"name": t["name"], "module": t["module"], "table": t["table"], "fields": fields})
        })
        .collect();
    let fields_of = |name: &str| -> Vec<Value> {
        types
            .iter()
            .filter(|t| t["name"] == name)
            .flat_map(|t| t["fields"].as_array().cloned().unwrap_or_default())
            .collect()
    };
    let class_of = |f: &Value| f["class"].as_str().unwrap_or_default().to_string();
    let mut findings = Vec::new();

    // Endpoints: what they receive and return, by class.
    let mut endpoints = Vec::new();
    for e in data["endpoints"].as_array().into_iter().flatten() {
        let subject = format!(
            "{} {}",
            e["method"].as_str().unwrap_or_default(),
            e["path"].as_str().unwrap_or_default()
        );
        let side = |key: &str| -> Vec<Value> {
            e[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|t| {
                    let fields: Vec<Value> = fields_of(t)
                        .iter()
                        .map(|f| json!({"field": f["json"], "class": f["class"]}))
                        .collect();
                    json!({"type": t, "fields": fields})
                })
                .collect()
        };
        let (receives, returns) = (side("receives"), side("returns"));
        for r in &returns {
            for f in r["fields"].as_array().into_iter().flatten() {
                if f["class"] == "secret" {
                    findings.push(Finding {
                        level: "error",
                        subject: subject.clone(),
                        message: format!(
                            "returns {}.{}, classified secret: return a type without it (a view \
                             without credentials)",
                            r["type"].as_str().unwrap_or_default(),
                            f["field"].as_str().unwrap_or_default()
                        ),
                    });
                }
            }
        }
        endpoints.push(json!({
            "endpoint": subject,
            "handler": e["handler"],
            "access": e["access"],
            "receives": receives,
            "returns": returns,
        }));
    }

    // Stored types: retention and encryption.
    let mut holds_personal = false;
    for t in &types {
        let fields = t["fields"].as_array().cloned().unwrap_or_default();
        if fields.iter().any(|f| class_of(f) != "secret") {
            holds_personal = true;
        }
        let Some(table) = t["table"].as_str() else {
            continue;
        };
        let name = t["name"].as_str().unwrap_or_default();
        let subject = format!("{name} (table {table})");
        let unretained: Vec<&str> = fields
            .iter()
            .filter(|f| class_of(f) != "secret" && f["retention"].is_null())
            .filter_map(|f| f["field"].as_str())
            .collect();
        if !unretained.is_empty() {
            findings.push(Finding {
                level: "warn",
                subject: subject.clone(),
                message: format!(
                    "personal data without a retention period ({}): add retention = \"…\" to \
                     #[data] on the struct or the fields, and delete or anonymize rows after it",
                    unretained.join(", ")
                ),
            });
        }
        for f in fields
            .iter()
            .filter(|f| class_of(f) == "sensitive" && f["encrypted"] != true)
        {
            findings.push(Finding {
                level: "warn",
                subject: subject.clone(),
                message: format!(
                    "{name}.{} is sensitive and stored in plain text: seal it with field \
                     encryption (`Encryption::seal`, or `Erasure` per data subject) and mark it \
                     #[data(sensitive, encrypted)]",
                    f["field"].as_str().unwrap_or_default()
                ),
            });
        }
    }

    // Recipients: LLM uses and third parties.
    let ai = &report["ai"];
    let mut llm = Vec::new();
    for c in ai["components"].as_array().into_iter().flatten() {
        let Some(purpose) = c["bom-ref"]
            .as_str()
            .and_then(|r| r.strip_prefix("purpose:"))
        else {
            continue;
        };
        let personal = property(c, "phurax:personal-data");
        if personal == "allow" && holds_personal {
            findings.push(Finding {
                level: "warn",
                subject: format!("llm purpose {purpose}"),
                message: format!(
                    "sends personal data to the model unredacted (personal_data = \"allow\" in \
                     [llm.purposes.{purpose}]): use \"redact\" unless the model needs it, and \
                     keep the processing agreement with the record"
                ),
            });
        }
        llm.push(json!({
            "purpose": purpose,
            "description": c["description"],
            "personal_data": personal,
            "risk": property(c, "phurax:risk"),
        }));
    }
    let mut third_parties = Vec::new();
    for s in report["third_parties"]["services"]
        .as_array()
        .into_iter()
        .flatten()
    {
        third_parties.push(json!({
            "host": s["name"],
            "kind": s["group"],
            "provider": s["provider"]["name"],
            "location": property(s, "phurax:location"),
            "data": s["data"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|d| d["classification"].as_str())
                .collect::<Vec<_>>(),
        }));
    }

    let map = json!({
        "application": {"name": name, "version": version},
        "profile": profile,
        "types": types,
        "endpoints": endpoints,
        "recipients": {"llm": llm, "third_parties": third_parties},
        "findings": findings.iter().map(Finding::to_json).collect::<Vec<_>>(),
    });
    Ok((map, findings))
}

fn property(c: &Value, key: &str) -> String {
    c["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["name"] == key)
        .and_then(|p| p["value"].as_str())
        .unwrap_or_default()
        .to_string()
}

/// A table cell: no line breaks, `|` escaped.
fn cell(v: &Value) -> String {
    let s = match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn classes(side: &Value) -> String {
    side.as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            let fields: Vec<String> = t["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| format!("{} ({})", cell(&f["field"]), cell(&f["class"])))
                .collect();
            format!("{}: {}", cell(&t["type"]), fields.join(", "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The data map as Markdown.
pub fn markdown(map: &Value) -> String {
    let mut out = format!(
        "# Data map: {} {}\n\nGenerated by `cargo-phurax data-map` from the code and the `{}` \
         configuration: where personal, sensitive and secret data lives and flows. Names and \
         classes only, never values. Review it with the record of processing and the impact \
         assessment.\n\n## Data types\n\n",
        cell(&map["application"]["name"]),
        cell(&map["application"]["version"]),
        cell(&map["profile"]),
    );
    out.push_str("| Type | Stored in | Field | Class | Purpose | Retention | Notes |\n");
    out.push_str("|---|---|---|---|---|---|---|\n");
    for t in map["types"].as_array().into_iter().flatten() {
        let stored = match t["table"].as_str() {
            Some(table) => format!("table `{table}`"),
            None => "—".into(),
        };
        for f in t["fields"].as_array().into_iter().flatten() {
            let mut notes = Vec::new();
            if f["subject"] == true {
                notes.push("data subject");
            }
            if f["encrypted"] == true {
                notes.push("encrypted");
            }
            out.push_str(&format!(
                "| {}::{} | {stored} | {} | {} | {} | {} | {} |\n",
                cell(&t["module"]),
                cell(&t["name"]),
                cell(&f["json"]),
                cell(&f["class"]),
                cell(&f["purpose"]),
                cell(&f["retention"]),
                notes.join(", ")
            ));
        }
    }
    out.push_str(
        "\n## Endpoints\n\n| Endpoint | Access | Receives | Returns |\n|---|---|---|---|\n",
    );
    for e in map["endpoints"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            cell(&e["endpoint"]),
            cell(&e["access"]),
            classes(&e["receives"]),
            classes(&e["returns"])
        ));
    }
    out.push_str("\n## Recipients\n\n### LLM uses\n\n");
    let llm = map["recipients"]["llm"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if llm.is_empty() {
        out.push_str("None declared.\n");
    } else {
        out.push_str("| Use | Description | Personal data | Risk |\n|---|---|---|---|\n");
        for u in &llm {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                cell(&u["purpose"]),
                cell(&u["description"]),
                cell(&u["personal_data"]),
                cell(&u["risk"])
            ));
        }
    }
    out.push_str("\n### Third parties\n\n");
    let parties = map["recipients"]["third_parties"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if parties.is_empty() {
        out.push_str("None in this configuration.\n");
    } else {
        out.push_str("| Host | Kind | Provider | Location | Data |\n|---|---|---|---|---|\n");
        for p in &parties {
            let data: Vec<String> = p["data"]
                .as_array()
                .into_iter()
                .flatten()
                .map(cell)
                .collect();
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                cell(&p["host"]),
                cell(&p["kind"]),
                cell(&p["provider"]),
                cell(&p["location"]),
                data.join(", ")
            ));
        }
    }
    out.push_str("\n## Findings\n\n");
    let findings = map["findings"].as_array().cloned().unwrap_or_default();
    if findings.is_empty() {
        out.push_str("None.\n");
    }
    for f in &findings {
        out.push_str(&format!(
            "- **{}** {}: {}\n",
            cell(&f["level"]).to_uppercase(),
            cell(&f["subject"]),
            cell(&f["message"])
        ));
    }
    out
}

/// The summary for the terminal: findings and counts. Subjects and
/// messages quote what the application reports: each finding is one line
/// with control and bidi characters as visible escapes (`term::safe`).
pub fn summary(map: &Value, findings: &[Finding]) -> String {
    use crate::term::safe;
    let mut out = String::new();
    for f in findings {
        let level = if f.level == "error" { "ERROR" } else { "warn" };
        out.push_str(&format!(
            "  {level:<6} {}: {}\n",
            safe(&f.subject),
            safe(&f.message)
        ));
    }
    let count = |k: &Value| k.as_array().map_or(0, Vec::len);
    out.push_str(&format!(
        "{} classified type(s), {} endpoint(s) with classified data, {} LLM use(s), {} third \
         part(ies); {} error(s), {} warning(s).\n",
        count(&map["types"]),
        count(&map["endpoints"]),
        count(&map["recipients"]["llm"]),
        count(&map["recipients"]["third_parties"]),
        findings.iter().filter(|f| f.level == "error").count(),
        findings.iter().filter(|f| f.level == "warn").count(),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({
            "data": {
                "types": [
                    {
                        "name": "Customer", "module": "shop::customers", "table": "customers",
                        "fields": [
                            {"field": "id", "json": "id", "class": "personal", "purpose": "accounts", "retention": null, "subject": true, "encrypted": false},
                            {"field": "allergies", "json": "allergies", "class": "sensitive", "purpose": "allergy | warnings", "retention": "6m", "subject": false, "encrypted": false},
                            {"field": "password_hash", "json": "passwordHash", "class": "secret", "purpose": null, "retention": null, "subject": false, "encrypted": false}
                        ]
                    },
                    {
                        "name": "Profile", "module": "shop::customers", "table": null,
                        "fields": [
                            {"field": "email", "json": "email", "class": "personal", "purpose": null, "retention": null, "subject": false, "encrypted": false}
                        ]
                    }
                ],
                "endpoints": [
                    {"method": "GET", "path": "/customers/{id}", "handler": "Customers::get", "access": "roles: admin", "receives": [], "returns": ["Customer"]},
                    {"method": "GET", "path": "/me", "handler": "Customers::me", "access": "authenticated", "receives": [], "returns": ["Profile"]}
                ]
            },
            "ai": {
                "components": [
                    {"bom-ref": "model:claude", "type": "machine-learning-model", "name": "claude-opus-5-5"},
                    {"bom-ref": "purpose:support", "name": "support", "description": "answers tickets",
                     "properties": [{"name": "phurax:personal-data", "value": "allow"}, {"name": "phurax:risk", "value": "limited"}]},
                    {"bom-ref": "purpose:summary", "name": "summary", "description": "summaries",
                     "properties": [{"name": "phurax:personal-data", "value": "redact"}]}
                ]
            },
            "third_parties": {
                "services": [
                    {"bom-ref": "llm:claude", "name": "api.anthropic.com", "group": "llm",
                     "provider": {"name": "Anthropic PBC"},
                     "data": [{"flow": "bi-directional", "classification": "prompts"}],
                     "properties": [{"name": "phurax:location", "value": "US"}]}
                ]
            }
        })
    }

    #[test]
    fn findings_from_a_report() {
        let (map, findings) = build("shop", "1.0.0", "prod", &fixture()).unwrap();
        let has = |level: &str, subject: &str, text: &str| {
            findings
                .iter()
                .any(|f| f.level == level && f.subject == subject && f.message.contains(text))
        };
        assert!(has("error", "GET /customers/{id}", "Customer.passwordHash"));
        assert!(has(
            "warn",
            "Customer (table customers)",
            "retention period (id)"
        ));
        assert!(has(
            "warn",
            "Customer (table customers)",
            "Customer.allergies is sensitive"
        ));
        assert!(has("warn", "llm purpose support", "unredacted"));
        // Not stored: no retention finding; a redacting use is fine.
        assert!(!findings.iter().any(|f| f.subject.starts_with("Profile")));
        assert!(!findings.iter().any(|f| f.subject == "llm purpose summary"));
        assert_eq!(findings.len(), 4, "{findings:?}");
        assert_eq!(map["recipients"]["llm"].as_array().unwrap().len(), 2);
        assert_eq!(
            map["recipients"]["third_parties"][0]["provider"],
            "Anthropic PBC"
        );
        assert_eq!(map["findings"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn markdown_lists_everything() {
        let (map, findings) = build("shop", "1.0.0", "prod", &fixture()).unwrap();
        let md = markdown(&map);
        assert!(md.starts_with("# Data map: shop 1.0.0"));
        assert!(
            md.contains(
                "| shop::customers::Customer | table `customers` | passwordHash | secret |"
            )
        );
        assert!(
            md.contains("allergy \\| warnings"),
            "cells are escaped: {md}"
        );
        assert!(md.contains("| GET /customers/{id} | roles: admin |  | Customer: id (personal)"));
        assert!(md.contains("| support | answers tickets | allow | limited |"));
        assert!(md.contains("| api.anthropic.com | llm | Anthropic PBC | US | prompts |"));
        assert!(md.contains("- **ERROR** GET /customers/{id}"));
        let s = summary(&map, &findings);
        assert!(s.contains("1 error(s), 3 warning(s)"), "{s}");
    }

    /// Subjects and messages of findings name what the application
    /// reports: the terminal summary writes control and bidi characters in
    /// them as visible escapes.
    #[test]
    fn the_summary_escapes_what_the_application_reports() {
        let findings = vec![Finding {
            level: "error",
            subject: "GET /x\u{1b}]0;T\u{7}".into(),
            message: "a\u{9b}31m\u{202e}\nforged".into(),
        }];
        let s = summary(&json!({}), &findings);
        for c in ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'] {
            assert!(!s.contains(c), "{s:?}");
        }
        assert!(s.contains("GET /x\\u{1b}]0;T\\u{7}"), "{s}");
        assert_eq!(s.lines().count(), 2, "{s}");
    }

    #[test]
    fn a_clean_report_has_no_findings() {
        let report = json!({"data": {"types": [], "endpoints": []}});
        let (map, findings) = build("shop", "1", "prod", &report).unwrap();
        assert!(findings.is_empty());
        let md = markdown(&map);
        assert!(md.contains("None declared.") && md.contains("None in this configuration."));
        assert!(build("shop", "1", "prod", &json!({})).is_err());
    }

    #[test]
    fn secret_values_never_reach_the_map() {
        // A report is metadata; even if a value slipped into an unknown key,
        // the map copies only known keys of the fields.
        let mut report = fixture();
        report["data"]["types"][0]["fields"][2]["value"] = json!("hunter2");
        report["data"]["endpoints"][0]["example"] = json!("hunter2");
        let (map, _) = build("shop", "1", "prod", &report).unwrap();
        let md = markdown(&map);
        assert!(!md.contains("hunter2"), "{md}");
        let json = map.to_string();
        assert!(!json.contains("hunter2"), "{json}");
    }
}

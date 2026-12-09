//! The AI bill of materials: the [`Register`] as CycloneDX 1.6 (models as
//! `machine-learning-model` components, declared uses and agents as
//! applications that depend on them), and the findings an EU AI Act review
//! asks about first (`cargo phurax aibom --check`).

use serde::Serialize;
use serde_json::{Value, json};

use crate::governance::Register;

/// Something a review of the AI use should look at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// `error` fails `cargo phurax aibom --check`; `note` only informs.
    pub level: &'static str,
    /// What it is about: `llm`, `purpose:<name>` or `agent:<name>`.
    pub subject: String,
    /// What is missing and how to add it.
    pub message: String,
}

impl Finding {
    fn error(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            level: "error",
            subject: subject.into(),
            message: message.into(),
        }
    }

    fn note(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            level: "note",
            subject: subject.into(),
            message: message.into(),
        }
    }
}

/// What the application has besides the gateway.
#[derive(Clone, Copy, Debug, Default)]
pub struct Controls {
    /// Audit events are hash-chained and signed (feature `audit-trail`).
    pub audit_trail: bool,
}

fn property(name: &str, value: impl ToString) -> Value {
    json!({ "name": name, "value": value.to_string() })
}

fn list(values: &[String]) -> String {
    values.join(",")
}

impl Register {
    /// The findings for this register.
    pub fn findings(&self, controls: Controls) -> Vec<Finding> {
        let mut out = Vec::new();
        if self.models.is_empty() {
            return out;
        }
        if !self.require_purpose {
            out.push(Finding::error(
                "llm",
                "calls may name no declared use, so the register is incomplete: declare every \
                 use in [llm.purposes] (require_purpose then defaults to true)",
            ));
        }
        for p in &self.purposes {
            let subject = format!("purpose:{}", p.name);
            match p.risk.as_deref() {
                None => out.push(Finding::error(
                    &subject,
                    format!(
                        "no risk class: set [llm.purposes.{}] risk = \"minimal\", \"limited\" or \
                         \"high\" (EU AI Act Annex III lists the high-risk areas)",
                        p.name
                    ),
                )),
                Some("high") => {
                    if !controls.audit_trail {
                        out.push(Finding::error(
                            &subject,
                            "a high-risk use needs records that cannot be altered unnoticed (Art. \
                             12): `cargo phurax add audit-trail`, and keep the logs at least six \
                             months (Art. 26)",
                        ));
                    }
                    if p.roles.is_empty() && p.permissions.is_empty() {
                        out.push(Finding::error(
                            &subject,
                            format!(
                                "a high-risk use open to every caller: set roles or permissions \
                                 in [llm.purposes.{}]",
                                p.name
                            ),
                        ));
                    }
                    if p.personal_data == crate::governance::PersonalData::Allow {
                        out.push(Finding::note(
                            &subject,
                            "personal data is sent unchanged: keep the processing agreement and \
                             the data protection impact assessment with the record",
                        ));
                    }
                }
                Some("limited") => out.push(Finding::note(
                    &subject,
                    "people must be told they deal with an AI and generated content marked as \
                     such where it is published (Art. 50)",
                )),
                Some(_) => {}
            }
        }
        for a in &self.agents {
            if a.purpose.is_none() && !a.tools.is_empty() {
                out.push(Finding::error(
                    format!("agent:{}", a.name),
                    "an agent with tools runs under no declared use: add purpose = \"…\" to \
                     #[agent]",
                ));
            }
            let high = a.purpose.as_deref().is_some_and(|p| {
                self.purposes
                    .iter()
                    .any(|d| d.name == p && d.risk.as_deref() == Some("high"))
            });
            if high && !a.tools.is_empty() && a.approve.is_empty() {
                out.push(Finding::note(
                    format!("agent:{}", a.name),
                    "a high-risk use whose agent calls tools unreviewed: review consequential \
                     calls (Art. 14), #[agent(approve = [\"…\"])], and name approvers for \
                     the calls the reviewer leaves to a person",
                ));
            }
        }
        out
    }

    /// The register as CycloneDX 1.6 components (with `bom-ref`s and
    /// dependencies), for `cargo phurax aibom`.
    pub fn to_cyclonedx(&self) -> (Vec<Value>, Vec<Value>) {
        let mut components = Vec::new();
        let mut dependencies = Vec::new();
        for m in &self.models {
            let uses: Vec<Value> = self
                .purposes
                .iter()
                .filter(|p| p.models.is_empty() || p.models.contains(&m.name))
                .map(|p| json!(format!("{}: {}", p.name, p.description)))
                .collect();
            let mut properties = vec![
                property("phurax:route", &m.name),
                property("phurax:enabled", m.enabled),
            ];
            if let Some(host) = &m.host {
                properties.push(property("phurax:host", host));
            }
            if !m.fallback.is_empty() {
                properties.push(property("phurax:fallback", list(&m.fallback)));
            }
            components.push(json!({
                "type": "machine-learning-model",
                "bom-ref": format!("model:{}", m.name),
                "name": m.model,
                "group": m.provider,
                "supplier": { "name": m.provider },
                "modelCard": { "considerations": { "useCases": uses } },
                "properties": properties,
            }));
            dependencies.push(json!({
                "ref": format!("model:{}", m.name),
                "dependsOn": m.fallback.iter().map(|f| format!("model:{f}")).collect::<Vec<_>>(),
            }));
        }
        for p in &self.purposes {
            let mut properties = vec![
                property("phurax:risk", p.risk.as_deref().unwrap_or("unclassified")),
                property("phurax:enabled", p.enabled),
                property(
                    "phurax:personal-data",
                    serde_json::to_value(p.personal_data)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_default(),
                ),
            ];
            if let Some(owner) = &p.owner {
                properties.push(property("phurax:owner", owner));
            }
            if !p.roles.is_empty() {
                properties.push(property("phurax:roles", list(&p.roles)));
            }
            if !p.permissions.is_empty() {
                properties.push(property("phurax:permissions", list(&p.permissions)));
            }
            if let Some(t) = p.tokens_per_day {
                properties.push(property("phurax:tokens-per-day", t));
            }
            components.push(json!({
                "type": "application",
                "bom-ref": format!("purpose:{}", p.name),
                "name": p.name,
                "description": p.description,
                "properties": properties,
            }));
            let models: Vec<String> = if p.models.is_empty() {
                self.models
                    .iter()
                    .map(|m| format!("model:{}", m.name))
                    .collect()
            } else {
                p.models.iter().map(|m| format!("model:{m}")).collect()
            };
            dependencies.push(json!({ "ref": format!("purpose:{}", p.name), "dependsOn": models }));
        }
        for a in &self.agents {
            let mut properties = vec![property("phurax:max-steps", a.max_steps)];
            if !a.tools.is_empty() {
                properties.push(property("phurax:tools", list(&a.tools)));
            }
            if !a.mcp.is_empty() {
                properties.push(property("phurax:mcp-servers", list(&a.mcp)));
            }
            if !a.agents.is_empty() {
                properties.push(property("phurax:a2a-agents", list(&a.agents)));
            }
            if !a.approve.is_empty() {
                properties.push(property("phurax:approval-required", list(&a.approve)));
                properties.push(property("phurax:approvers", list(&a.approvers)));
            }
            components.push(json!({
                "type": "application",
                "bom-ref": format!("agent:{}", a.name),
                "name": a.name,
                "description": a.instructions,
                "properties": properties,
            }));
            let mut on: Vec<String> = Vec::new();
            if let Some(p) = &a.purpose {
                on.push(format!("purpose:{p}"));
            }
            if let Some(m) = &a.model {
                on.push(format!("model:{m}"));
            }
            dependencies.push(json!({ "ref": format!("agent:{}", a.name), "dependsOn": on }));
        }
        (components, dependencies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Llm;
    use phurax_core::{Config, Profile};

    fn register(toml: &str) -> Register {
        Llm::from_config(&Config::from_toml_str(toml, Profile::Test).unwrap())
            .unwrap()
            .register()
    }

    const MODELS: &str = "[llm.models.claude]\nprovider = \"mock\"\nmodel = \"m-1\"\n\
                          [llm.models.local]\nprovider = \"mock\"\nmodel = \"m-2\"\n";

    #[test]
    fn findings_name_the_fix() {
        assert!(register("").findings(Controls::default()).is_empty());
        let r = register(&format!("[llm]\ndefault = \"claude\"\n{MODELS}"));
        let f = r.findings(Controls::default());
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("[llm.purposes]"), "{f:?}");

        let r = register(&format!(
            "[llm]\ndefault = \"claude\"\n{MODELS}\
             [llm.purposes.triage]\ndescription = \"Routes tickets\"\n\
             [llm.purposes.credit]\ndescription = \"Scores loans\"\nrisk = \"high\"\nowner = \"risk@x\"\n\
             [llm.purposes.chat]\ndescription = \"Answers questions\"\nrisk = \"limited\"\nroles = [\"user\"]\n"
        ));
        let f = r.findings(Controls::default());
        let errors: Vec<_> = f.iter().filter(|f| f.level == "error").collect();
        assert_eq!(errors.len(), 3, "{f:?}");
        assert!(
            errors
                .iter()
                .any(|f| f.subject == "purpose:triage" && f.message.contains("risk"))
        );
        assert!(errors.iter().any(|f| f.message.contains("audit-trail")));
        assert!(errors.iter().any(|f| f.message.contains("every caller")));
        assert!(
            f.iter()
                .any(|f| f.level == "note" && f.message.contains("Art. 50"))
        );
        let with_trail = r.findings(Controls { audit_trail: true });
        assert!(!with_trail.iter().any(|f| f.message.contains("audit-trail")));
    }

    #[test]
    fn high_risk_agents_acting_alone_are_noted() {
        let mut r = register(&format!(
            "[llm]\ndefault = \"claude\"\n{MODELS}\
             [llm.purposes.credit]\ndescription = \"Scores loans\"\nrisk = \"high\"\nowner = \"risk@x\"\nroles = [\"x\"]\n"
        ));
        let agent = crate::governance::AgentEntry {
            name: "LoanAgent".into(),
            instructions: String::new(),
            purpose: Some("credit".into()),
            model: None,
            tools: vec!["decline".into()],
            mcp: Vec::new(),
            agents: Vec::new(),
            max_steps: 5,
            approve: Vec::new(),
            approvers: Vec::new(),
        };
        r.agents = vec![agent.clone()];
        let alone = |r: &Register| {
            r.findings(Controls { audit_trail: true })
                .iter()
                .any(|f| f.subject == "agent:LoanAgent" && f.message.contains("Art. 14"))
        };
        assert!(alone(&r));
        r.agents = vec![crate::governance::AgentEntry {
            approve: vec!["decline".into()],
            approvers: vec!["officer".into()],
            ..agent
        }];
        assert!(!alone(&r));
        let (components, _) = r.to_cyclonedx();
        assert!(
            components
                .to_vec()
                .iter()
                .any(|c| c.to_string().contains("phurax:approval-required"))
        );
    }

    #[test]
    fn the_bom_links_uses_to_models() {
        let r = register(&format!(
            "[llm]\ndefault = \"claude\"\n{MODELS}\
             [llm.purposes.credit]\ndescription = \"Scores loans\"\nrisk = \"high\"\n\
             owner = \"risk@x\"\nmodels = [\"local\"]\nroles = [\"analyst\"]\n"
        ));
        let (components, dependencies) = r.to_cyclonedx();
        let model = components
            .iter()
            .find(|c| c["bom-ref"] == "model:local")
            .unwrap();
        assert_eq!(model["type"], "machine-learning-model");
        assert_eq!(model["name"], "m-2");
        assert_eq!(
            model["modelCard"]["considerations"]["useCases"][0],
            "credit: Scores loans"
        );
        let claude = components
            .iter()
            .find(|c| c["bom-ref"] == "model:claude")
            .unwrap();
        assert_eq!(claude["modelCard"]["considerations"]["useCases"], json!([]));
        let purpose = components
            .iter()
            .find(|c| c["bom-ref"] == "purpose:credit")
            .unwrap();
        assert!(
            purpose["properties"]
                .as_array()
                .unwrap()
                .contains(&json!({ "name": "phurax:risk", "value": "high" }))
        );
        assert!(
            dependencies
                .contains(&json!({ "ref": "purpose:credit", "dependsOn": ["model:local"] }))
        );
        // Never a key.
        assert!(
            !serde_json::to_string(&components)
                .unwrap()
                .contains("api_key")
        );
    }
}

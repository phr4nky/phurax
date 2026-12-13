//! AI governance: declared purposes, who may use them, which models and
//! data they may use, switches to stop calls, and a register of it all.
//!
//! ```toml
//! [llm]
//! require_purpose = true             # default: true as soon as a purpose is declared
//!
//! [llm.purposes.ticket-triage]
//! description = "Classifies support tickets for routing"
//! owner = "support-platform@example.com"
//! risk = "limited"                   # minimal | limited | high
//! models = ["claude", "local"]       # allowed, the first is the default
//! roles = ["support"]                # the caller needs one of them
//! permissions = ["tickets:read"]     # … and all of these
//! personal_data = "redact"           # redact (default) | block | allow
//! tokens_per_day = 50000             # per tenant, for this purpose
//! ```

use std::collections::BTreeMap;

use phurax_core::{Error, Principal, Result};
use serde::{Deserialize, Serialize};

/// `[llm.purposes.<name>]`: a declared use of language models.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PurposeConfig {
    /// What the models are used for (required).
    pub description: String,
    /// Who answers for it (required for `risk = "high"`).
    pub owner: Option<String>,
    /// `minimal`, `limited` or `high`: documentation for the register.
    pub risk: Option<String>,
    /// Models it may use; the first is its default (empty: any).
    pub models: Vec<String>,
    /// The caller needs one of these roles (empty: no role needed).
    pub roles: Vec<String>,
    /// The caller needs all of these permissions.
    pub permissions: Vec<String>,
    /// `redact` (default), `block` (refuse text with personal data) or
    /// `allow` (send it unchanged, e.g. under a processing agreement).
    pub personal_data: Option<String>,
    /// The most output tokens per request.
    pub max_tokens: Option<u32>,
    /// Tokens per tenant and UTC day for this purpose (on top of the
    /// tenant's overall budget).
    pub tokens_per_day: Option<u64>,
    /// `false` stops it (default true).
    pub enabled: Option<bool>,
}

/// How a purpose treats personal data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PersonalData {
    /// Replaced by placeholders, restored in the answer.
    Redact,
    /// A request containing personal data is refused (`400`).
    Block,
    /// Sent unchanged.
    Allow,
}

/// A declared purpose, checked.
#[derive(Clone, Debug, Serialize)]
pub struct Purpose {
    /// Its name in `[llm.purposes]`.
    pub name: String,
    /// What the models are used for.
    pub description: String,
    /// Who answers for it.
    pub owner: Option<String>,
    /// Its risk class.
    pub risk: Option<String>,
    /// Allowed models (empty: any).
    pub models: Vec<String>,
    /// Roles, one of which the caller needs.
    pub roles: Vec<String>,
    /// Permissions the caller needs.
    pub permissions: Vec<String>,
    /// How personal data is treated.
    pub personal_data: PersonalData,
    /// The most output tokens per request.
    pub max_tokens: Option<u32>,
    /// Tokens per tenant and day.
    pub tokens_per_day: Option<u64>,
    /// Whether it may be used (at startup).
    pub enabled: bool,
}

const RISKS: [&str; 3] = ["minimal", "limited", "high"];

impl Purpose {
    pub(crate) fn from_config(
        name: &str,
        c: &PurposeConfig,
        models: &BTreeMap<String, crate::ModelConfig>,
    ) -> Result<Self> {
        let err = |m: String| Error::config(format!("llm.purposes.{name}: {m}"));
        if c.description.trim().is_empty() {
            return Err(err(
                "description is missing: say what the models are used for (it goes into the AI register)"
                    .into(),
            ));
        }
        if let Some(r) = &c.risk
            && !RISKS.contains(&r.as_str())
        {
            return Err(err(format!(
                "risk `{r}` is unknown (use {}); prohibited uses have no place in [llm.purposes]",
                RISKS.join(", ")
            )));
        }
        if c.risk.as_deref() == Some("high") && c.owner.as_deref().is_none_or(str::is_empty) {
            return Err(err(
                "risk = \"high\" needs an owner: who answers for this use".into(),
            ));
        }
        for m in &c.models {
            if !models.contains_key(m) {
                return Err(err(format!(
                    "models: `{m}` is not in [llm.models] (add [llm.models.{m}])"
                )));
            }
        }
        let personal_data = match c.personal_data.as_deref() {
            None | Some("redact") => PersonalData::Redact,
            Some("block") => PersonalData::Block,
            Some("allow") => PersonalData::Allow,
            Some(other) => {
                return Err(err(format!(
                    "personal_data `{other}` is unknown (use \"redact\", \"block\" or \"allow\")"
                )));
            }
        };
        Ok(Self {
            name: name.to_string(),
            description: c.description.clone(),
            owner: c.owner.clone(),
            risk: c.risk.clone(),
            models: c.models.clone(),
            roles: c.roles.clone(),
            permissions: c.permissions.clone(),
            personal_data,
            max_tokens: c.max_tokens,
            tokens_per_day: c.tokens_per_day.filter(|n| *n > 0),
            enabled: c.enabled.unwrap_or(true),
        })
    }

    /// `403` unless the caller may use this purpose.
    pub(crate) fn check_caller(&self, principal: Option<&Principal>) -> Result<()> {
        if self.roles.is_empty() && self.permissions.is_empty() {
            return Ok(());
        }
        let Some(p) = principal else {
            return Err(Error::forbidden(format!(
                "the AI use `{}` needs a caller (Chat::on_behalf_of)",
                self.name
            )));
        };
        let role_ok = self.roles.is_empty() || self.roles.iter().any(|r| p.has_role(r));
        let perms_ok = self.permissions.iter().all(|perm| p.has_permission(perm));
        if role_ok && perms_ok {
            Ok(())
        } else {
            Err(Error::forbidden(format!(
                "not allowed to use the AI use `{}`",
                self.name
            )))
        }
    }

    /// Whether the purpose may use a model.
    pub(crate) fn allows(&self, model: &str) -> bool {
        self.models.is_empty() || self.models.iter().any(|m| m == model)
    }
}

/// The AI register: every model and declared purpose with its controls, for
/// reviews and records (`/q/dev/ai` in dev, [`crate::Llm::register`]).
#[derive(Clone, Debug, Serialize)]
pub struct Register {
    /// Whether calls are allowed at all (the kill switch).
    pub enabled: bool,
    /// Whether every call must name a declared purpose.
    pub require_purpose: bool,
    /// Regulations whose references the findings add (`[llm] regulations`).
    pub regulations: Vec<String>,
    /// The default model.
    pub default_model: Option<String>,
    /// The models.
    pub models: Vec<ModelEntry>,
    /// The declared purposes.
    pub purposes: Vec<Purpose>,
    /// The agents (`#[agent]`) with their tools.
    pub agents: Vec<AgentEntry>,
    /// What happens to tool results that look like a prompt injection.
    pub tool_output_guard: String,
    /// Personal data handling.
    pub personal_data: PersonalDataEntry,
    /// Token budgets.
    pub budget: BudgetEntry,
    /// Whether the AI-BOM carries the agents' instructions as written
    /// (`[llm] aibom_prompts = true`); otherwise only their SHA-256 and
    /// length.
    pub export_prompts: bool,
}

/// An agent in the register.
#[derive(Clone, Debug, Serialize)]
pub struct AgentEntry {
    /// Its type name.
    pub name: String,
    /// Its instructions (the system prompt).
    pub instructions: String,
    /// The declared use it runs under.
    pub purpose: Option<String>,
    /// Its model, if it names one.
    pub model: Option<String>,
    /// The tools it may call (each still checked against the caller).
    pub tools: Vec<String>,
    /// The `[mcp_clients]` servers whose allowed tools it may call.
    pub mcp: Vec<String>,
    /// The `[a2a_clients]` agents it may ask.
    pub agents: Vec<String>,
    /// The most model turns per run.
    pub max_steps: u32,
    /// Tools whose calls wait for a person's approval.
    pub approve: Vec<String>,
    /// Roles of which the approver needs one.
    pub approvers: Vec<String>,
}

/// A model in the register.
#[derive(Clone, Debug, Serialize)]
pub struct ModelEntry {
    /// Its name in `[llm.models]`.
    pub name: String,
    /// `anthropic`, `openai` or `mock`.
    pub provider: String,
    /// The provider's model id.
    pub model: String,
    /// Where requests go (host only).
    pub host: Option<String>,
    /// Models it falls back to.
    pub fallback: Vec<String>,
    /// Whether it may be called now.
    pub enabled: bool,
}

/// Personal data handling in the register.
#[derive(Clone, Debug, Serialize)]
pub struct PersonalDataEntry {
    /// Whether personal data is replaced before sending (outside purposes
    /// that set their own rule).
    pub redact: bool,
    /// Whether values are put back into answers.
    pub restore: bool,
    /// Kinds replaced: the built-in ones and own pattern labels.
    pub kinds: Vec<String>,
}

/// Budgets in the register.
#[derive(Clone, Debug, Serialize)]
pub struct BudgetEntry {
    /// Tokens per tenant and day (0: none).
    pub tokens_per_day: u64,
    /// Tenants with their own budget.
    pub tenants_with_own_budget: usize,
    /// `memory` or `redis`.
    pub store: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn purpose(c: PurposeConfig) -> Result<Purpose> {
        let models = BTreeMap::from([("claude".to_string(), crate::ModelConfig::default())]);
        Purpose::from_config("triage", &c, &models)
    }

    #[test]
    fn declarations_are_checked() {
        let ok = PurposeConfig {
            description: "Classifies tickets".into(),
            ..Default::default()
        };
        assert!(purpose(ok.clone()).is_ok());
        let e = |c: PurposeConfig| purpose(c).unwrap_err().to_string();
        assert!(e(PurposeConfig::default()).contains("description is missing"));
        assert!(
            e(PurposeConfig {
                risk: Some("unacceptable".into()),
                ..ok.clone()
            })
            .contains("risk `unacceptable`")
        );
        assert!(
            e(PurposeConfig {
                risk: Some("high".into()),
                ..ok.clone()
            })
            .contains("needs an owner")
        );
        assert!(
            e(PurposeConfig {
                models: vec!["gpt".into()],
                ..ok.clone()
            })
            .contains("add [llm.models.gpt]")
        );
        assert!(
            e(PurposeConfig {
                personal_data: Some("keep".into()),
                ..ok
            })
            .contains("personal_data `keep`")
        );
    }

    #[test]
    fn callers_need_the_roles_and_permissions() {
        let p = purpose(PurposeConfig {
            description: "x".into(),
            roles: vec!["support".into(), "admin".into()],
            permissions: vec!["tickets:read".into()],
            ..Default::default()
        })
        .unwrap();
        let mut alice = Principal::new("alice", ["support"]);
        assert_eq!(p.check_caller(Some(&alice)).unwrap_err().status(), 403);
        alice.permissions.insert("tickets:*".into());
        assert!(p.check_caller(Some(&alice)).is_ok());
        let mut bob = Principal::new("bob", ["user"]);
        bob.permissions.insert("tickets:read".into());
        assert_eq!(p.check_caller(Some(&bob)).unwrap_err().status(), 403);
        assert_eq!(p.check_caller(None).unwrap_err().status(), 403);
    }
}

//! Recipe: calling a language model. `cargo phurax add llm`.
//!
//! ```toml
//! [llm.models.claude]
//! provider = "anthropic"           # or "openai" for any OpenAI-compatible API (Ollama, vLLM …)
//! model = "claude-opus-5-5"
//! # The key is a secret: PHURAX_LLM__MODELS__CLAUDE__API_KEY or the file llm.models.claude.api_key
//!
//! [llm.budget]
//! tokens_per_day = 200000          # per tenant
//!
//! # Declare every use: once one is declared, every call must name one.
//! [llm.purposes.support-answer]
//! description = "Drafts answers to support questions"
//! roles = ["support"]
//!
//! [llm.purposes.ticket-triage]
//! description = "Classifies support tickets for routing"
//! roles = ["support"]
//! personal_data = "redact"         # or "block" to refuse text with personal data
//! ```
//!
//! In tests, use `provider = "mock"`: it answers `mock: <last user message>`
//! without a network.
//!
//! Personal data is replaced by placeholders before the request leaves and
//! put back into the answer; tokens are counted against the caller's tenant;
//! every call is audited. Text from users or documents goes into user
//! messages, never into the system prompt. Return what a model wrote as
//! `AiGenerated<T>`: the response says so in the `AI-Disclosure` header.

use phurax::prelude::*;
use serde::{Deserialize, Serialize};

/// A drafted answer.
#[derive(Serialize, schemars::JsonSchema)]
pub struct Draft {
    pub text: String,
}

/// What the model must return: `extract` asks for exactly this JSON.
#[derive(Deserialize, Serialize, schemars::JsonSchema)]
pub struct Triage {
    /// One of: billing, shipping, product, other.
    pub category: String,
    pub urgent: bool,
    /// One sentence for the support agent.
    pub summary: String,
}

#[service]
pub struct Support {
    #[inject]
    llm: Llm,
}

#[controller("/api/support")]
impl Support {
    /// Free text: `chat` returns the answer and its token usage. The
    /// response discloses that a model wrote it (model and provider).
    #[post("/answer")]
    #[roles_allowed("support")]
    async fn answer(&self, principal: Principal, question: String) -> Result<AiGenerated<Draft>> {
        let reply = self
            .llm
            .chat(
                Chat::new()
                    .system("You help support agents answer questions about orders. Be brief.")
                    .user(question)
                    .on_behalf_of(&principal)
                    .purpose("support-answer"),
            )
            .await?;
        let draft = Draft {
            text: reply.text.clone(),
        };
        Ok(AiGenerated::from_reply(&reply, draft))
    }

    /// Structured output: the answer is decoded into `Triage`.
    #[post("/triage")]
    #[roles_allowed("support")]
    async fn triage(&self, principal: Principal, ticket: String) -> Result<Json<Triage>> {
        let triage: Triage = self
            .llm
            .extract(
                Chat::new()
                    .system("Classify the support ticket.")
                    .user(ticket)
                    .on_behalf_of(&principal)
                    .purpose("ticket-triage"),
            )
            .await?;
        Ok(Json(triage))
    }
}

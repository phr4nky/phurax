//! Recipe: answers from your documents (RAG). `cargo-phurax add knowledge`.
//!
//! ```toml
//! [llm]
//! embedding = "voyage"
//!
//! [llm.models.voyage]
//! provider = "voyage"              # tests: provider = "mock"
//! model = "voyage-4"
//!
//! [knowledge]
//! store = "postgres"               # pgvector; dev: devservices.postgres.image = "pgvector/pgvector:pg17"
//! purpose = "handbook-answers"
//! ingest_purpose = "handbook-ingest"
//!
//! [llm.purposes.handbook-answers]
//! description = "Answers employee questions from the handbook"
//! roles = ["employee"]
//!
//! [llm.purposes.handbook-ingest]
//! description = "Embeds handbook pages"
//! ```
//!
//! Every document says who may read it (tenant, roles, permissions or
//! public); answers only use what the caller may read. Never make a document
//! public to get it into answers: give the readers the role.

use phurax::knowledge::Source;
use phurax::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct Page {
    pub id: String,
    pub title: String,
    pub text: String,
    pub url: Option<String>,
}

#[derive(Serialize)]
pub struct HandbookAnswer {
    pub text: String,
    pub sources: Vec<Source>,
}

#[service]
pub struct Handbook {
    #[inject]
    knowledge: Knowledge,
}

#[controller("/api/handbook")]
impl Handbook {
    /// Adds or replaces a page of the caller's tenant, readable by employees.
    #[put("/pages")]
    #[roles_allowed("handbook-editor")]
    async fn put_page(&self, principal: Principal, page: Json<Page>) -> Result<NoContent> {
        let tenant = principal
            .tenant
            .clone()
            .ok_or_else(|| Error::forbidden("a tenant is required"))?;
        let mut doc = Document::new(&page.id, &page.title, &page.text)
            .tenant(&Tenant::new_unchecked(tenant))
            .roles(["employee"]);
        if let Some(url) = &page.url {
            doc = doc.source(url);
        }
        self.knowledge.add(doc).await?;
        Ok(NoContent)
    }

    /// Answers from the pages the caller may read, with sources.
    #[post("/ask")]
    #[roles_allowed("employee")]
    async fn ask(&self, principal: Principal, question: String) -> Result<Json<HandbookAnswer>> {
        let answer = self.knowledge.answer(&principal, &question).await?;
        Ok(Json(HandbookAnswer {
            text: answer.text,
            sources: answer.sources,
        }))
    }
}

//! Recipe: tables, queries and data per tenant. `cargo phurax add postgres`.
//!
//! Schema changes are SQL files in `migrations/`, applied at start in dev
//! and test, e.g. `migrations/20260101000000_create_documents.sql`:
//!
//! ```sql
//! CREATE TABLE documents (
//!     id     UUID PRIMARY KEY,
//!     tenant TEXT NOT NULL,
//!     title  TEXT NOT NULL,
//!     body   TEXT NOT NULL
//! );
//! CREATE INDEX documents_tenant ON documents (tenant);
//! ```
//!
//! In dev and test a Postgres starts in Docker; production sets
//! `PHURAX_DB__URL`.

use phurax::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A row. `#[tenant]` makes the table multi-tenant: it can only be reached
/// through `repo.tenant(&tenant)`, which adds the filter to every statement.
#[derive(Entity, Serialize, Clone)]
#[entity(table = "documents")]
pub struct Document {
    pub id: Uuid,
    #[tenant]
    pub tenant: String,
    pub title: String,
    pub body: String,
}

#[derive(Deserialize, Validate)]
pub struct NewDocument {
    #[validate(length(min = 1, max = 200), not_blank)]
    pub title: String,
    #[validate(length(max = 100_000))]
    pub body: String,
}

#[derive(Deserialize, Validate)]
pub struct Search {
    #[validate(length(min = 1, max = 200))]
    pub title: String,
}

#[service]
pub struct Documents {
    #[inject]
    documents: Repository<Document>,
}

/// The rule on the impl block applies to every endpoint in it. `Tenant` is
/// the tenant of the caller, taken from the login.
#[controller("/api/documents")]
#[authenticated]
impl Documents {
    #[get("/")]
    async fn list(&self, tenant: Tenant) -> Result<Vec<Document>> {
        self.documents.tenant(&tenant).list_all().await
    }

    /// Values are bound, never formatted into the SQL.
    #[get("/search")]
    async fn search(&self, tenant: Tenant, Query(q): Query<Search>) -> Result<Vec<Document>> {
        self.documents
            .tenant(&tenant)
            .find("title = $1")
            .bind(q.title)
            .all()
            .await
    }

    /// 404 when the row does not exist or belongs to another tenant.
    #[get("/{id}")]
    async fn get(&self, id: Uuid, tenant: Tenant) -> Result<Document> {
        self.documents.tenant(&tenant).get(&id).await
    }

    #[post("/")]
    #[audited]
    async fn create(
        &self,
        tenant: Tenant,
        Json(new): Json<NewDocument>,
    ) -> Result<Created<Document>> {
        let document = Document {
            id: Uuid::new_v4(),
            tenant: tenant.id().to_string(),
            title: new.title,
            body: new.body,
        };
        Ok(Created(
            self.documents.tenant(&tenant).persist(&document).await?,
        ))
    }

    #[delete("/{id}")]
    #[audited]
    async fn delete(&self, id: Uuid, tenant: Tenant) -> Result<()> {
        if self.documents.tenant(&tenant).delete_by_id(&id).await? {
            Ok(())
        } else {
            Err(Error::not_found("no such document"))
        }
    }
}

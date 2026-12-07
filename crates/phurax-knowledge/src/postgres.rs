//! Passages in PostgreSQL with pgvector (`[knowledge] store = "postgres"`).
//!
//! One table, `phurax_knowledge`, created at startup with the `vector`
//! extension. Searches compare exactly (cosine distance), filtered by
//! model, tenant and readers in the query, so other tenants' passages are
//! never candidates. Every statement is fixed text with bound parameters.

use async_trait::async_trait;
use phurax_core::{Error, Result};
use phurax_sqlx::sqlx::{self, PgPool, Row};

use crate::store::{Hit, KnowledgeStore, Passage, Query, Readers};

pub(crate) struct PgStore {
    pool: PgPool,
}

const SETUP: [&str; 3] = [
    "CREATE EXTENSION IF NOT EXISTS vector",
    "CREATE TABLE IF NOT EXISTS phurax_knowledge (
        tenant TEXT NOT NULL,
        doc_id TEXT NOT NULL,
        passage INTEGER NOT NULL,
        title TEXT NOT NULL,
        source TEXT,
        body TEXT NOT NULL,
        public BOOLEAN NOT NULL,
        roles TEXT[] NOT NULL,
        permissions TEXT[] NOT NULL,
        model TEXT NOT NULL,
        embedding vector NOT NULL,
        PRIMARY KEY (tenant, doc_id, passage)
    )",
    "CREATE INDEX IF NOT EXISTS phurax_knowledge_model ON phurax_knowledge (model, tenant)",
];

/// `''` stands for documents of every tenant (`NULL` cannot be in a primary
/// key); tenant ids are never empty.
fn tenant_key(tenant: Option<&str>) -> &str {
    tenant.unwrap_or("")
}

fn vector_text(v: &[f32]) -> String {
    let parts: Vec<String> = v.iter().map(|x| format!("{x}")).collect();
    format!("[{}]", parts.join(","))
}

fn db_error(e: sqlx::Error) -> Error {
    Error::internal(anyhow::anyhow!("knowledge store: {e}"))
}

impl PgStore {
    pub(crate) async fn new(pool: PgPool) -> Result<Self> {
        for sql in SETUP {
            sqlx::query(sql).execute(&pool).await.map_err(|e| {
                let missing = e.to_string().contains("vector");
                if missing {
                    Error::config(format!(
                        "knowledge.store = \"postgres\" needs the pgvector extension ({e}): use an \
                         image with it, e.g. devservices.postgres.image = \"pgvector/pgvector:pg17\""
                    ))
                } else {
                    db_error(e)
                }
            })?;
        }
        Ok(Self { pool })
    }
}

#[async_trait]
impl KnowledgeStore for PgStore {
    async fn put(&self, tenant: Option<&str>, doc_id: &str, passages: Vec<Passage>) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        sqlx::query("DELETE FROM phurax_knowledge WHERE tenant = $1 AND doc_id = $2")
            .bind(tenant_key(tenant))
            .bind(doc_id)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        for p in passages {
            sqlx::query(
                "INSERT INTO phurax_knowledge
                 (tenant, doc_id, passage, title, source, body, public, roles, permissions, model, embedding)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::vector)",
            )
            .bind(tenant_key(tenant))
            .bind(&p.doc_id)
            .bind(p.index as i32)
            .bind(&p.title)
            .bind(&p.source)
            .bind(&p.text)
            .bind(p.readers.public)
            .bind(&p.readers.roles)
            .bind(&p.readers.permissions)
            .bind(&p.model)
            .bind(vector_text(&p.vector))
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        }
        tx.commit().await.map_err(db_error)
    }

    async fn remove(&self, tenant: Option<&str>, doc_id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM phurax_knowledge WHERE tenant = $1 AND doc_id = $2")
            .bind(tenant_key(tenant))
            .bind(doc_id)
            .execute(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(done.rows_affected() > 0)
    }

    async fn search(&self, q: Query<'_>) -> Result<Vec<(Hit, Readers)>> {
        let tenant = q.principal.and_then(|p| p.tenant.clone());
        let roles: Vec<String> = q
            .principal
            .map(|p| p.roles.iter().cloned().collect())
            .unwrap_or_default();
        let signed_in = q.principal.is_some();
        // Tenant, public and roles are decided here; permissions (which may
        // be granted by wildcards) in Rust, on a wider candidate set.
        let rows = sqlx::query(
            "SELECT tenant, doc_id, title, source, body, public, roles, permissions,
                    1 - (embedding <=> $1::vector) AS score
             FROM phurax_knowledge
             WHERE model = $2
               AND (tenant = '' OR tenant = $3)
               AND (public OR ($4 AND (roles && $5 OR cardinality(permissions) > 0)))
             ORDER BY embedding <=> $1::vector
             LIMIT $6",
        )
        .bind(vector_text(q.vector))
        .bind(q.model)
        .bind(tenant.unwrap_or_default())
        .bind(signed_in)
        .bind(&roles)
        .bind((q.limit * 4) as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        let mut hits = Vec::new();
        for row in rows {
            let tenant: String = row.try_get("tenant").map_err(db_error)?;
            let readers = Readers {
                tenant: (!tenant.is_empty()).then_some(tenant),
                public: row.try_get("public").map_err(db_error)?,
                roles: row.try_get("roles").map_err(db_error)?,
                permissions: row.try_get("permissions").map_err(db_error)?,
            };
            if !readers.allow(q.principal) {
                continue;
            }
            let score: f64 = row.try_get("score").map_err(db_error)?;
            hits.push((
                Hit {
                    doc_id: row.try_get("doc_id").map_err(db_error)?,
                    title: row.try_get("title").map_err(db_error)?,
                    source: row.try_get("source").map_err(db_error)?,
                    text: row.try_get("body").map_err(db_error)?,
                    score: score as f32,
                },
                readers,
            ));
            if hits.len() == q.limit {
                break;
            }
        }
        Ok(hits)
    }

    async fn len(&self) -> Result<usize> {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM phurax_knowledge")
            .fetch_one(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(n as usize)
    }
}

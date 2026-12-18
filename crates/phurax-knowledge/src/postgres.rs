//! Passages in PostgreSQL with pgvector (`[knowledge] store = "postgres"`).
//!
//! One table, `phurax_knowledge`, created at startup with the `vector`
//! extension. Searches are filtered by model, tenant and readers in the
//! query, so other tenants' passages are never candidates.
//!
//! `index = "hnsw"` (default) keeps an approximate index (cosine) per vector
//! size: pgvector indexes only columns of one size, so each index covers
//! `embedding::vector(n)` of the rows with `dims = n`. Searches scan it
//! iteratively (pgvector 0.8+) until enough passages pass the filters.
//! `index = "exact"` compares every candidate.
//!
//! Full-text search uses the column `tsv` (title and passage, split and
//! stemmed by `text_search`) with a GIN index; when `text_search` changes,
//! the rows are split again at startup.
//!
//! Statements are fixed text with bound parameters; the only values
//! formatted into them are integers (vector sizes, `ef_search`).

use std::collections::BTreeSet;
use std::sync::Mutex;

use async_trait::async_trait;
use phurax_core::{Error, Principal, Result};
use phurax_sqlx::sqlx::{self, PgPool, Row};

use crate::store::{Hit, KnowledgeStore, Passage, Query, Readers};

/// How searches find the nearest passages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Index {
    /// Every candidate is compared.
    Exact,
    /// An HNSW index per vector size.
    Hnsw {
        /// Candidates visited per search.
        ef_search: u32,
    },
}

/// pgvector indexes `vector` columns of at most this many dimensions.
const HNSW_MAX_DIMS: usize = 2000;

pub(crate) struct PgStore {
    pool: PgPool,
    index: Index,
    /// The text search configuration (`regconfig`), always bound.
    text_search: String,
    /// Vector sizes whose index exists.
    indexed: Mutex<BTreeSet<usize>>,
}

const SETUP: [&str; 8] = [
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
    // Tables of earlier versions.
    "ALTER TABLE phurax_knowledge ADD COLUMN IF NOT EXISTS dims INTEGER",
    "UPDATE phurax_knowledge SET dims = vector_dims(embedding) WHERE dims IS NULL",
    "ALTER TABLE phurax_knowledge ADD COLUMN IF NOT EXISTS tsv tsvector",
    "ALTER TABLE phurax_knowledge ADD COLUMN IF NOT EXISTS ts_config TEXT",
    "CREATE INDEX IF NOT EXISTS phurax_knowledge_tsv ON phurax_knowledge USING gin (tsv)",
];

/// Serialises index creation between instances.
const INDEX_LOCK: i64 = 0x7068_7572_6178_6b6e; // "phuraxkn"
/// Serialises the setup between instances that start together.
const SETUP_LOCK: i64 = 0x7068_7572_6178_6b73; // "phuraxks"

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
    pub(crate) async fn new(pool: PgPool, index: Index, text_search: &str) -> Result<Self> {
        // One transaction under the lock: instances that start together
        // would otherwise race on CREATE EXTENSION / TABLE IF NOT EXISTS,
        // which are not safe to run concurrently.
        let mut tx = pool.begin().await.map_err(db_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SETUP_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        for sql in SETUP {
            sqlx::query(sql).execute(&mut *tx).await.map_err(|e| {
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
        // A name PostgreSQL knows, or a clear error now.
        sqlx::query("SELECT $1::regconfig")
            .bind(text_search)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                Error::config(format!(
                    "knowledge.text_search: PostgreSQL has no text search configuration \
                     `{text_search}` ({e}); see SELECT cfgname FROM pg_ts_config"
                ))
            })?;
        let split = sqlx::query(
            "UPDATE phurax_knowledge
             SET tsv = to_tsvector($1::regconfig, title || ' ' || body), ts_config = $1
             WHERE ts_config IS DISTINCT FROM $1",
        )
        .bind(text_search)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if split.rows_affected() > 0 {
            tracing::info!(
                passages = split.rows_affected(),
                text_search,
                "knowledge: passages split for full-text search"
            );
        }
        tx.commit().await.map_err(db_error)?;
        let store = Self {
            pool,
            index,
            text_search: text_search.to_string(),
            indexed: Mutex::new(BTreeSet::new()),
        };
        if index != Index::Exact {
            store.check_version().await?;
            let sizes: Vec<i32> = sqlx::query_scalar(
                "SELECT DISTINCT dims FROM phurax_knowledge WHERE dims IS NOT NULL",
            )
            .fetch_all(&store.pool)
            .await
            .map_err(db_error)?;
            for n in sizes {
                store.ensure_index(n as usize).await?;
            }
        }
        Ok(store)
    }

    /// Iterative index scans need pgvector 0.8.
    async fn check_version(&self) -> Result<()> {
        let version: String =
            sqlx::query_scalar("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
                .fetch_one(&self.pool)
                .await
                .map_err(db_error)?;
        let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
        if (major, minor) < (0, 8) {
            return Err(Error::config(format!(
                "knowledge.index = \"hnsw\" needs pgvector 0.8 or later (found {version}): \
                 update the extension (ALTER EXTENSION vector UPDATE) or set \
                 knowledge.index = \"exact\""
            )));
        }
        Ok(())
    }

    /// Creates the index for vectors of `dims` dimensions once.
    async fn ensure_index(&self, dims: usize) -> Result<()> {
        if self.index == Index::Exact || self.lock_indexed().contains(&dims) {
            return Ok(());
        }
        if dims == 0 || dims > HNSW_MAX_DIMS {
            return Err(Error::config(format!(
                "knowledge.index = \"hnsw\" indexes vectors of up to {HNSW_MAX_DIMS} \
                 dimensions, the embedding model gives {dims}: set [llm.models.<name>] \
                 dimensions (if the model offers a choice) or knowledge.index = \"exact\""
            )));
        }
        // `dims` is an integer: nothing but digits reaches the statement.
        let create = format!(
            "CREATE INDEX IF NOT EXISTS phurax_knowledge_hnsw_{dims} ON phurax_knowledge \
             USING hnsw ((embedding::vector({dims})) vector_cosine_ops) WHERE dims = {dims}"
        );
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(INDEX_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        sqlx::query(sqlx::AssertSqlSafe(create))
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        tracing::info!(dims, "knowledge: hnsw index ready");
        self.lock_indexed().insert(dims);
        Ok(())
    }

    fn lock_indexed(&self) -> std::sync::MutexGuard<'_, BTreeSet<usize>> {
        self.indexed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs the search with the HNSW settings, which apply only inside a
    /// transaction.
    async fn fetch_hnsw(
        &self,
        query: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
        ef_search: u32,
    ) -> Result<Vec<sqlx::postgres::PgRow>> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        // Integers only; SET takes no parameters.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SET LOCAL hnsw.ef_search = {ef_search}"
        )))
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        // Keep scanning until enough rows pass the filters.
        sqlx::query("SET LOCAL hnsw.iterative_scan = relaxed_order")
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        let rows = query.fetch_all(&mut *tx).await.map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(rows)
    }
}

/// The caller's permissions as the statements compare them with a
/// passage's, as `Principal::has_permission` does: a grant covers the
/// same permission (`exact`, a wildcard grant matching itself too), `*`
/// covers every one (`all`), and `documents:*` every longer permission
/// that starts with `documents:` (`prefixes`).
#[derive(Debug, Default, PartialEq, Eq)]
struct Granted {
    exact: Vec<String>,
    all: bool,
    prefixes: Vec<String>,
}

impl Granted {
    fn of(principal: Option<&Principal>) -> Self {
        let mut granted = Granted::default();
        for p in principal.iter().flat_map(|p| &p.permissions) {
            granted.exact.push(p.clone());
            if p == "*" {
                granted.all = true;
            } else if let Some(prefix) = p.strip_suffix('*')
                && prefix.ends_with(':')
            {
                granted.prefixes.push(prefix.to_string());
            }
        }
        granted
    }
}

/// Who may read a passage, as a condition: of no tenant or the caller's
/// (`$3`), public, or for a caller (`$4`) with one of its roles (`$5`) or
/// a permission it has been granted (`Granted`: `$n` exact, `$n+1` all,
/// `$n+2` the prefixes). Every reader is decided in the query, so the
/// `LIMIT` counts only passages the caller may read: rows guarded by
/// permissions it lacks no longer crowd readable ones out (F-008).
fn readers_sql(n: usize) -> String {
    let (all, prefixes) = (n + 1, n + 2);
    format!(
        "(tenant = '' OR tenant = $3)
           AND (public OR ($4 AND (roles && $5 OR permissions && ${n} OR ${all}
                OR EXISTS (SELECT 1 FROM unnest(permissions) AS p(name),
                                         unnest(${prefixes}::text[]) AS g(prefix)
                           WHERE length(p.name) > length(g.prefix)
                             AND left(p.name, length(g.prefix)) = g.prefix))))"
    )
}

/// The search statement: by index for `Some(dims)`, else exact.
fn search_sql(indexed: Option<usize>) -> String {
    let (size, distance) = match indexed {
        Some(n) => (
            format!("AND dims = {n}"),
            format!("embedding::vector({n}) <=> $1::vector({n})"),
        ),
        None => (String::new(), "embedding <=> $1::vector".to_string()),
    };
    let readers = readers_sql(7);
    format!(
        "SELECT tenant, doc_id, title, source, body, public, roles, permissions,
                1 - ({distance}) AS score
         FROM phurax_knowledge
         WHERE model = $2 {size}
           AND {readers}
         ORDER BY {distance}
         LIMIT $6"
    )
}

#[async_trait]
impl KnowledgeStore for PgStore {
    async fn put(&self, tenant: Option<&str>, doc_id: &str, passages: Vec<Passage>) -> Result<()> {
        let sizes: BTreeSet<usize> = passages.iter().map(|p| p.vector.len()).collect();
        for n in sizes {
            self.ensure_index(n).await?;
        }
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
                 (tenant, doc_id, passage, title, source, body, public, roles, permissions, model,
                  embedding, dims, tsv, ts_config)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::vector, $12,
                         to_tsvector($13::regconfig, $4 || ' ' || $6), $13)",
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
            .bind(p.vector.len() as i32)
            .bind(&self.text_search)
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
        let granted = Granted::of(q.principal);
        // Every reader is decided in the query; checked again below.
        let dims = q.vector.len();
        let indexed = match self.index {
            Index::Hnsw { .. } if self.lock_indexed().contains(&dims) => Some(dims),
            _ => None,
        };
        let sql = search_sql(indexed);
        // Built from integers only (search_sql).
        let query = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(vector_text(q.vector))
            .bind(q.model)
            .bind(tenant.unwrap_or_default())
            .bind(signed_in)
            .bind(&roles)
            .bind((q.limit * 4) as i64)
            .bind(&granted.exact)
            .bind(granted.all)
            .bind(&granted.prefixes);
        let rows = match (indexed, self.index) {
            (Some(_), Index::Hnsw { ef_search }) => self.fetch_hnsw(query, ef_search).await?,
            _ => query.fetch_all(&self.pool).await.map_err(db_error)?,
        };
        let mut hits = Vec::new();
        for row in rows {
            let (hit, readers) = hit_from_row(&row)?;
            if readers.allow(q.principal) {
                hits.push((hit, readers));
            }
        }
        // Relaxed order: an iterative scan may return rows slightly out of
        // order.
        hits.sort_by(|a, b| b.0.score.total_cmp(&a.0.score));
        hits.truncate(q.limit);
        Ok(hits)
    }

    async fn search_words(&self, q: Query<'_>) -> Result<Option<Vec<(Hit, Readers)>>> {
        if q.words.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let tenant = q.principal.and_then(|p| p.tenant.clone());
        let roles: Vec<String> = q
            .principal
            .map(|p| p.roles.iter().cloned().collect())
            .unwrap_or_default();
        // Any of the words; they are letters and digits only (store::words),
        // so nothing in them is tsquery syntax. Bound in any case.
        let terms = q.words.join(" | ");
        let granted = Granted::of(q.principal);
        // Built from integers only (words_sql).
        let rows = sqlx::query(sqlx::AssertSqlSafe(words_sql()))
            .bind(vector_text(q.vector))
            .bind(q.model)
            .bind(tenant.unwrap_or_default())
            .bind(q.principal.is_some())
            .bind(&roles)
            .bind((q.limit * 4) as i64)
            .bind(&self.text_search)
            .bind(terms)
            .bind(q.vector.len() as i32)
            .bind(&granted.exact)
            .bind(granted.all)
            .bind(&granted.prefixes)
            .fetch_all(&self.pool)
            .await
            .map_err(db_error)?;
        let mut hits = Vec::new();
        for row in rows {
            let (hit, readers) = hit_from_row(&row)?;
            if readers.allow(q.principal) {
                hits.push((hit, readers));
            }
        }
        hits.truncate(q.limit);
        Ok(Some(hits))
    }

    async fn len(&self) -> Result<usize> {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM phurax_knowledge")
            .fetch_one(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(n as usize)
    }
}

/// Full-text search: passages with any of the words, by how well they
/// match (`ts_rank_cd`), with their cosine similarity as score.
fn words_sql() -> String {
    let readers = readers_sql(10);
    format!(
        "SELECT tenant, doc_id, title, source, body, public, roles, permissions,
        1 - (embedding <=> $1::vector) AS score
 FROM phurax_knowledge, to_tsquery($7::regconfig, $8) AS q
 WHERE model = $2 AND dims = $9 AND tsv @@ q
   AND {readers}
 ORDER BY ts_rank_cd(tsv, q) DESC
 LIMIT $6"
    )
}

/// A passage row as a hit and who may read it.
fn hit_from_row(row: &sqlx::postgres::PgRow) -> Result<(Hit, Readers)> {
    let tenant: String = row.try_get("tenant").map_err(db_error)?;
    let readers = Readers {
        tenant: (!tenant.is_empty()).then_some(tenant),
        public: row.try_get("public").map_err(db_error)?,
        roles: row.try_get("roles").map_err(db_error)?,
        permissions: row.try_get("permissions").map_err(db_error)?,
    };
    let score: f64 = row.try_get("score").map_err(db_error)?;
    let hit = Hit {
        doc_id: row.try_get("doc_id").map_err(db_error)?,
        title: row.try_get("title").map_err(db_error)?,
        source: row.try_get("source").map_err(db_error)?,
        text: row.try_get("body").map_err(db_error)?,
        score: score as f32,
    };
    Ok((hit, readers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_by_index_use_its_expression_and_predicate() {
        // The planner uses the partial expression index only for this
        // exact expression and a `dims = n` the predicate implies.
        let sql = search_sql(Some(1024));
        assert!(sql.contains("WHERE model = $2 AND dims = 1024"), "{sql}");
        assert_eq!(
            sql.matches("embedding::vector(1024) <=> $1::vector(1024)")
                .count(),
            2,
            "{sql}"
        );
        let exact = search_sql(None);
        assert!(!exact.contains("dims"), "{exact}");
        assert!(
            exact.contains("ORDER BY embedding <=> $1::vector"),
            "{exact}"
        );
    }

    /// F-008: every statement decides permissions in the query (before
    /// its `LIMIT`), with the caller's grants bound after its own
    /// parameters; none admits any row that merely has permissions.
    #[test]
    fn searches_decide_permissions_in_the_query() {
        for (sql, first) in [
            (search_sql(Some(8)), 7),
            (search_sql(None), 7),
            (words_sql(), 10),
        ] {
            assert!(!sql.contains("cardinality"), "{sql}");
            assert!(sql.contains(&readers_sql(first)), "{sql}");
            let last = (1..20)
                .rev()
                .find(|n| sql.contains(&format!("${n}")))
                .unwrap();
            assert_eq!(last, first + 2, "{sql}");
        }
    }

    /// The bound grants select what `Principal::has_permission` allows
    /// (the condition of `readers_sql`, evaluated here as SQL does).
    #[test]
    fn bound_grants_match_has_permission() {
        let covered = |g: &Granted, required: &str| {
            g.exact.iter().any(|e| e == required)
                || g.all
                || g.prefixes.iter().any(|prefix| {
                    required.chars().count() > prefix.chars().count()
                        && required.starts_with(prefix.as_str())
                })
        };
        let grants: [&[&str]; 7] = [
            &[],
            &["docs:read"],
            &["docs:*"],
            &["*"],
            &["docs*", "a:b:*"],
            &[":*", "x"],
            &["ü:*"],
        ];
        let required = [
            "docs:read",
            "docs:",
            "docs",
            "docs:*",
            "docsX:read",
            "docs*",
            "a:b:c",
            "a:b:",
            "a:c",
            ":",
            ":x",
            "x",
            "*",
            "ü:a",
            "ü:",
            "",
        ];
        for grant in grants {
            let mut principal = Principal::new("sam", Vec::<String>::new());
            principal.permissions = grant.iter().map(|g| (*g).to_string()).collect();
            let g = Granted::of(Some(&principal));
            for r in required {
                assert_eq!(
                    covered(&g, r),
                    principal.has_permission(r),
                    "{grant:?} {r:?}"
                );
            }
        }
        assert_eq!(Granted::of(None), Granted::default());
    }
}

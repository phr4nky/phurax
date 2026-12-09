//! Where passages and their vectors are kept.

use std::sync::RwLock;

use async_trait::async_trait;
use phurax_core::{Principal, Result};

/// Who may read a document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Readers {
    /// Its tenant; `None` for documents every tenant may read.
    pub tenant: Option<String>,
    /// Anyone (also without login) may read it.
    pub public: bool,
    /// Callers with one of these roles may read it.
    pub roles: Vec<String>,
    /// Callers with one of these permissions may read it.
    pub permissions: Vec<String>,
}

impl Readers {
    /// Whether `principal` may read the document: tenant first, then the
    /// rule. Every store's results pass this check.
    pub fn allow(&self, principal: Option<&Principal>) -> bool {
        let tenant_ok = match &self.tenant {
            None => true,
            Some(t) => principal.and_then(|p| p.tenant.as_deref()) == Some(t.as_str()),
        };
        tenant_ok
            && (self.public
                || principal.is_some_and(|p| {
                    self.roles.iter().any(|r| p.has_role(r))
                        || self.permissions.iter().any(|perm| p.has_permission(perm))
                }))
    }
}

/// One passage of a document, with its vector.
#[derive(Clone, Debug)]
pub struct Passage {
    /// The document's id (unique per tenant).
    pub doc_id: String,
    /// Its position in the document.
    pub index: u32,
    /// The document's title.
    pub title: String,
    /// Where the document comes from (URL, file name …).
    pub source: Option<String>,
    /// The passage.
    pub text: String,
    /// Who may read it.
    pub readers: Readers,
    /// The `[llm.models]` name that embedded it.
    pub model: String,
    /// Its vector, of length 1.
    pub vector: Vec<f32>,
}

/// The words of a question, for full-text search: lowercase, letters and
/// digits only (safe in every query syntax), at least two characters, each
/// once, at most 32.
pub fn words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in text.split(|c: char| !c.is_alphanumeric()) {
        let w = w.to_lowercase();
        if w.chars().count() >= 2 && !out.contains(&w) {
            out.push(w);
            if out.len() == 32 {
                break;
            }
        }
    }
    out
}

/// A passage found for a question.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Hit {
    /// The document's id.
    pub doc_id: String,
    /// The document's title.
    pub title: String,
    /// Where the document comes from.
    pub source: Option<String>,
    /// The passage.
    pub text: String,
    /// How relevant it is, higher is better: from stores the cosine
    /// similarity to the question (-1 to 1); after reranking the rerank
    /// model's score.
    pub score: f32,
}

/// A search: the question's vector and words, the model it was made with,
/// and the caller.
pub struct Query<'a> {
    /// The question's vector.
    pub vector: &'a [f32],
    /// The question's words (see [`words`]), for full-text search.
    pub words: &'a [String],
    /// Only passages embedded with this model are compared.
    pub model: &'a str,
    /// The caller: only passages it may read are returned.
    pub principal: Option<&'a Principal>,
    /// How many.
    pub limit: usize,
}

/// Keeps passages. Implement it for another vector database; the results
/// are checked against [`Readers::allow`] again in any case.
#[async_trait]
pub trait KnowledgeStore: Send + Sync {
    /// Replaces the passages of a document (`doc_id` in `tenant`).
    async fn put(&self, tenant: Option<&str>, doc_id: &str, passages: Vec<Passage>) -> Result<()>;
    /// Removes a document; `true` if it existed.
    async fn remove(&self, tenant: Option<&str>, doc_id: &str) -> Result<bool>;
    /// The most similar passages the caller may read, best first.
    async fn search(&self, query: Query<'_>) -> Result<Vec<(Hit, Readers)>>;
    /// Full-text search: the passages the caller may read that contain the
    /// question's words, best match first, each with its cosine similarity
    /// as `score`. `None`: the store has none (searches use vectors only).
    async fn search_words(&self, query: Query<'_>) -> Result<Option<Vec<(Hit, Readers)>>> {
        let _ = query;
        Ok(None)
    }
    /// The number of passages.
    async fn len(&self) -> Result<usize>;
    /// `true` if no passage is stored.
    async fn is_empty(&self) -> Result<bool> {
        Ok(self.len().await? == 0)
    }
}

/// Passages in memory: for development, tests and small, fixed corpora
/// loaded at startup. Lost on restart.
#[derive(Default)]
pub struct MemoryStore {
    passages: RwLock<Vec<Passage>>,
}

/// Every word of a text, lowercase, in order (with repeats).
fn words_all(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

pub(crate) fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return -1.0;
    }
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na * nb)
    }
}

#[async_trait]
impl KnowledgeStore for MemoryStore {
    /// BM25 over the passages the caller may read.
    async fn search_words(&self, q: Query<'_>) -> Result<Option<Vec<(Hit, Readers)>>> {
        const K1: f32 = 1.2;
        const B: f32 = 0.75;
        if q.words.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let all = self.passages.read().unwrap_or_else(|e| e.into_inner());
        let docs: Vec<(&Passage, Vec<String>)> = all
            .iter()
            .filter(|p| p.model == q.model && p.readers.allow(q.principal))
            .map(|p| (p, words_all(&format!("{} {}", p.title, p.text))))
            .collect();
        if docs.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let n = docs.len() as f32;
        let avg = docs.iter().map(|(_, w)| w.len()).sum::<usize>() as f32 / n;
        let idf: Vec<f32> = q
            .words
            .iter()
            .map(|w| {
                let df = docs.iter().filter(|(_, ws)| ws.contains(w)).count() as f32;
                ((n - df + 0.5) / (df + 0.5) + 1.0).ln()
            })
            .collect();
        let mut hits: Vec<(f32, Hit, Readers)> = docs
            .iter()
            .filter_map(|(p, ws)| {
                let len = ws.len() as f32;
                let rank: f32 = q
                    .words
                    .iter()
                    .zip(&idf)
                    .map(|(w, idf)| {
                        let tf = ws.iter().filter(|x| *x == w).count() as f32;
                        idf * tf * (K1 + 1.0) / (tf + K1 * (1.0 - B + B * len / avg.max(1.0)))
                    })
                    .sum();
                (rank > 0.0).then(|| {
                    (
                        rank,
                        Hit {
                            doc_id: p.doc_id.clone(),
                            title: p.title.clone(),
                            source: p.source.clone(),
                            text: p.text.clone(),
                            score: cosine(q.vector, &p.vector),
                        },
                        p.readers.clone(),
                    )
                })
            })
            .collect();
        hits.sort_by(|a, b| b.0.total_cmp(&a.0));
        hits.truncate(q.limit);
        Ok(Some(hits.into_iter().map(|(_, h, r)| (h, r)).collect()))
    }

    async fn put(&self, tenant: Option<&str>, doc_id: &str, passages: Vec<Passage>) -> Result<()> {
        let mut all = self.passages.write().unwrap_or_else(|e| e.into_inner());
        all.retain(|p| !(p.doc_id == doc_id && p.readers.tenant.as_deref() == tenant));
        all.extend(passages);
        Ok(())
    }

    async fn remove(&self, tenant: Option<&str>, doc_id: &str) -> Result<bool> {
        let mut all = self.passages.write().unwrap_or_else(|e| e.into_inner());
        let before = all.len();
        all.retain(|p| !(p.doc_id == doc_id && p.readers.tenant.as_deref() == tenant));
        Ok(all.len() != before)
    }

    async fn search(&self, q: Query<'_>) -> Result<Vec<(Hit, Readers)>> {
        let all = self.passages.read().unwrap_or_else(|e| e.into_inner());
        // Filtered before ranking: what the caller may not read is never a
        // candidate.
        let mut hits: Vec<(Hit, Readers)> = all
            .iter()
            .filter(|p| p.model == q.model && p.readers.allow(q.principal))
            .map(|p| {
                (
                    Hit {
                        doc_id: p.doc_id.clone(),
                        title: p.title.clone(),
                        source: p.source.clone(),
                        text: p.text.clone(),
                        score: cosine(q.vector, &p.vector),
                    },
                    p.readers.clone(),
                )
            })
            .collect();
        hits.sort_by(|a, b| b.0.score.total_cmp(&a.0.score));
        hits.truncate(q.limit);
        Ok(hits)
    }

    async fn len(&self) -> Result<usize> {
        Ok(self
            .passages
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(tenant: Option<&str>, roles: &[&str]) -> Principal {
        let mut p = Principal::new("u", roles.iter().copied());
        p.tenant = tenant.map(String::from);
        p
    }

    #[test]
    fn readers() {
        let support = Readers {
            tenant: Some("acme".into()),
            roles: vec!["support".into()],
            ..Default::default()
        };
        assert!(support.allow(Some(&principal(Some("acme"), &["support"]))));
        // Another tenant, the same role: no.
        assert!(!support.allow(Some(&principal(Some("globex"), &["support"]))));
        assert!(!support.allow(Some(&principal(None, &["support"]))));
        assert!(!support.allow(Some(&principal(Some("acme"), &["user"]))));
        assert!(!support.allow(None));

        let handbook = Readers {
            permissions: vec!["handbook:read".into()],
            ..Default::default()
        };
        let mut p = principal(Some("acme"), &["user"]);
        assert!(!handbook.allow(Some(&p)));
        p.permissions.insert("handbook:*".into());
        assert!(handbook.allow(Some(&p)));

        let public = Readers {
            public: true,
            ..Default::default()
        };
        assert!(public.allow(None));
        // No rule at all: nobody.
        assert!(!Readers::default().allow(Some(&principal(None, &["admin"]))));
    }
}

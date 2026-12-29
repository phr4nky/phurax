//! Reranking: documents ordered by how well they answer a query, by a
//! model that reads both together (a cross-encoder).

use std::time::Instant;

use phurax_core::{Error, Principal, Result, Tenant};

use crate::{Llm, Usage, provider, record_direct, telemetry};

/// The most documents of one [`Llm::rerank`].
const MAX_DOCUMENTS: usize = 1000;

/// A request to order documents by relevance to a query.
#[derive(Clone, Debug, Default)]
pub struct Rerank {
    query: String,
    documents: Vec<String>,
    top_k: Option<usize>,
    model: Option<String>,
    principal: Option<Principal>,
    tenant: Option<String>,
    purpose: Option<String>,
}

impl Rerank {
    /// The query and the documents (at most 1000) to order.
    pub fn new(
        query: impl Into<String>,
        documents: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            query: query.into(),
            documents: documents.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Only the best `k` (default: all).
    pub fn top_k(mut self, k: usize) -> Self {
        self.top_k = Some(k);
        self
    }

    /// The model, by its name in `[llm.models]` (default `[llm] rerank`).
    pub fn model(mut self, name: impl Into<String>) -> Self {
        self.model = Some(name.into());
        self
    }

    /// The caller (audit, budget, the use's callers); see
    /// [`Chat::on_behalf_of`](crate::Chat::on_behalf_of).
    pub fn on_behalf_of(mut self, principal: &Principal) -> Self {
        // A caller without a tenant keeps the tenant set with `tenant`.
        if principal.tenant.is_some() {
            self.tenant = principal.tenant.clone();
        }
        self.principal = Some(principal.clone());
        self
    }

    /// The tenant whose budget pays.
    pub fn tenant(mut self, tenant: &Tenant) -> Self {
        self.tenant = Some(tenant.id().to_string());
        self
    }

    /// The declared use; see [`Chat::purpose`](crate::Chat::purpose).
    pub fn purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = Some(purpose.into());
        self
    }
}

/// A document's place in a [`Ranking`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ranked {
    /// Its position in [`Rerank::new`]'s documents.
    pub index: usize,
    /// How relevant the model found it (higher is better; the scale is the
    /// model's, usually 0 to 1).
    pub score: f32,
}

/// Documents, most relevant first.
#[derive(Clone, Debug)]
pub struct Ranking {
    /// Best first (only the `top_k` best, if set).
    pub ranked: Vec<Ranked>,
    /// The `[llm.models]` name that ranked them.
    pub model: String,
    /// Tokens (input only).
    pub usage: Usage,
}

impl Llm {
    /// Orders documents by how well they answer `query`, under the same
    /// rules as [`embed`](Self::embed): kill switches, the declared use and
    /// its callers, budgets, personal data (replaced in the query and the
    /// documents alike before sending; `block` refuses), audit. No fallback:
    /// scores of different models cannot be compared.
    pub async fn rerank(&self, req: Rerank) -> Result<Ranking> {
        let mut admitted = self
            .admit(
                req.purpose.as_deref(),
                req.principal.as_ref(),
                req.tenant.as_deref(),
            )
            .await?;
        if req.query.trim().is_empty() || req.documents.iter().any(|d| d.trim().is_empty()) {
            return Err(Error::internal(anyhow::anyhow!(
                "a rerank request needs a query and documents, none of them empty"
            )));
        }
        if req.documents.len() > MAX_DOCUMENTS {
            return Err(Error::bad_request(format!(
                "a rerank request holds at most {MAX_DOCUMENTS} documents ({} given)",
                req.documents.len()
            )));
        }
        let name = req
            .model
            .clone()
            .or_else(|| self.inner.rerank.clone())
            .ok_or_else(|| {
                Error::config("no rerank model is configured: set [llm] rerank = \"<model>\"")
            })?;
        let route = self.direct_route(&admitted, &name)?;
        if req.documents.is_empty() {
            return Ok(Ranking {
                ranked: Vec::new(),
                model: name,
                usage: Usage::default(),
            });
        }
        // The query first, so a value in it and in a document gets the same
        // placeholder and still matches.
        let mut texts = Vec::with_capacity(req.documents.len() + 1);
        texts.push(req.query.clone());
        texts.extend(req.documents.iter().cloned());
        let (mut texts, redaction) = self.redact_all(&admitted, &texts)?;
        let query = texts.remove(0);
        let chars = query.chars().count() + texts.iter().map(|t| t.chars().count()).sum::<usize>();
        self.reserve(&mut admitted, (chars as u64).div_ceil(4))
            .await?;
        let started = Instant::now();
        let span = telemetry::inference("rerank", route, None);
        let result = tracing::Instrument::instrument(
            route.provider.rerank(provider::RerankRequest {
                model: &route.model,
                query: &query,
                documents: &texts,
            }),
            span.clone(),
        )
        .await;
        telemetry::embed_done(
            &span,
            "rerank",
            route,
            result
                .as_ref()
                .map(|r| r.tokens)
                .map_err(telemetry::error_type),
            started,
        );
        let tokens = result.as_ref().map(|r| r.tokens).unwrap_or(0);
        record_direct(route, result.as_ref().err(), tokens, started);
        self.settle(&admitted, tokens, result.is_err()).await;
        tracing::info!(
            target: "phurax::audit",
            action = "llm.rerank",
            purpose = req.purpose.as_deref().unwrap_or(""),
            subject = %phurax_core::log::text(&admitted.subject),
            tenant = %phurax_core::log::text(&admitted.tenant),
            model = %name,
            documents = texts.len(),
            input_tokens = tokens,
            redacted = redaction.len(),
            duration_ms = started.elapsed().as_millis() as u64,
            outcome = if result.is_ok() { "success" } else { "failure" },
            "audit"
        );
        let reply = result?;
        let mut ranked: Vec<Ranked> = reply
            .scores
            .into_iter()
            .enumerate()
            .map(|(index, score)| Ranked { index, score })
            .collect();
        // Equal scores keep the documents' order.
        ranked.sort_by(|a, b| b.score.total_cmp(&a.score));
        if let Some(k) = req.top_k {
            ranked.truncate(k);
        }
        Ok(Ranking {
            ranked,
            model: route.name.clone(),
            usage: Usage::new(tokens, 0),
        })
    }

    /// The rerank model's name (`[llm] rerank`), if one is configured.
    pub fn rerank_model(&self) -> Option<&str> {
        self.inner.rerank.as_deref()
    }
}

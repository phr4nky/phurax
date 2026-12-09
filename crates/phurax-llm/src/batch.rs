//! Batches: many chats answered within a day at half the price.

use std::time::Instant;

use phurax_core::{Error, Result};

use crate::{Chat, Llm, Prepared, Reply, Usage, record};

/// The most chats of one [`Llm::batch`].
const MAX_CHATS: usize = 10_000;

impl Llm {
    /// Sends many chats at once to be answered within a day (most batches
    /// end within an hour) at half the price, for work nobody waits on:
    /// classifying a backlog, summaries overnight, evaluations. An answer
    /// per chat, in order.
    ///
    /// Every rule of [`chat`](Self::chat) applies to each chat (the declared
    /// use and its callers, budgets, personal data, audit); a chat that is
    /// refused gets its error and the others go on. Each chat goes to its
    /// model without fallback: send the ones that failed again. The tokens
    /// count half against the budgets; when the batch is sent, an estimate
    /// of each chat's input is counted right away, so a batch cannot outrun
    /// a budget, and settled when the answer arrives.
    ///
    /// Anthropic models use the Message Batches API. Models without a batch
    /// API (OpenAI-compatible, mock) answer one by one at the normal price.
    /// The batch runs on its own: if the caller stops waiting, it still
    /// ends and its tokens are counted.
    pub async fn batch(&self, chats: Vec<Chat>) -> Result<Vec<Result<Reply>>> {
        if chats.len() > MAX_CHATS {
            return Err(Error::bad_request(format!(
                "an LLM batch holds at most {MAX_CHATS} chats ({} given): split it",
                chats.len()
            )));
        }
        let llm = self.clone();
        tokio::spawn(async move { llm.run_batch(chats).await })
            .await
            .map_err(|e| Error::internal(anyhow::anyhow!("the LLM batch stopped: {e}")))
    }

    async fn run_batch(&self, chats: Vec<Chat>) -> Vec<Result<Reply>> {
        let started = Instant::now();
        let mut out: Vec<Option<Result<Reply>>> = chats.iter().map(|_| None).collect();
        // Admitted chats for a batch API: (index, prepared, reserved tokens).
        let mut batched: Vec<(usize, Prepared<'_>, u64)> = Vec::new();
        let mut direct = Vec::new();
        for (i, chat) in chats.iter().enumerate() {
            match self.prepare(chat).await {
                Ok(p) if p.candidates[0].provider.has_batches() => {
                    let reserved = estimate(&p);
                    self.spend(&p.admitted, reserved).await;
                    batched.push((i, p, reserved));
                }
                // Asked one by one, with fallback, at the normal price.
                Ok(_) => direct.push(i),
                Err(e) => out[i] = Some(Err(e)),
            }
        }
        for i in direct {
            out[i] = Some(self.chat(chats[i].clone()).await);
        }

        // One batch per model.
        let mut groups: std::collections::BTreeMap<&str, Vec<usize>> = Default::default();
        for (k, (_, p, _)) in batched.iter().enumerate() {
            groups.entry(&p.candidates[0].name).or_default().push(k);
        }
        for members in groups.into_values() {
            let route = batched[members[0]].1.candidates[0];
            let requests = members
                .iter()
                .map(|&k| {
                    let (i, p, _) = &batched[k];
                    p.request(&chats[*i], route, self)
                })
                .collect();
            let span = crate::telemetry::inference("batch", route, None);
            let sent = Instant::now();
            let results = match route.provider.batch(requests, self.inner.batch_poll) {
                Some(answers) => match tracing::Instrument::instrument(answers, span.clone()).await
                {
                    Ok(results) => results,
                    Err(e) => {
                        crate::telemetry::failed(&span, crate::telemetry::error_type(&e));
                        members.iter().map(|_| Err(copy(&e))).collect()
                    }
                },
                None => members
                    .iter()
                    .map(|_| Err(Error::internal(anyhow::anyhow!("no batch API"))))
                    .collect(),
            };
            for (&k, mut result) in members.iter().zip(results) {
                let (i, p, reserved) = &batched[k];
                // Per chat in the metrics; the batch's span has no single
                // answer to describe.
                crate::telemetry::chat_done(&tracing::Span::none(), route, "batch", &result, sent);
                record(route, &mut result, started, true);
                let usage = result.as_ref().map(|r| r.usage).unwrap_or_default();
                self.spend(&p.admitted, usage.counted_tokens.saturating_sub(*reserved))
                    .await;
                let reply = p
                    .finish(
                        self,
                        &chats[*i],
                        result.map(|r| (r, route)),
                        usage_or(usage, *reserved),
                        started,
                        "batch",
                        false,
                    )
                    .map(|mut reply| {
                        if self.inner.restore {
                            reply.text = p.redaction.restore(&reply.text);
                        }
                        reply
                    });
                out[*i] = Some(reply);
            }
        }
        out.into_iter()
            .map(|r| r.unwrap_or_else(|| Err(Error::internal(anyhow::anyhow!("no answer")))))
            .collect()
    }
}

/// What a chat counts at least: its input at half the price, estimated
/// low (twelve characters a token), so settling only ever adds.
fn estimate(p: &Prepared<'_>) -> u64 {
    let chars = p.system.as_ref().map_or(0, |s| s.chars().count())
        + p.messages
            .iter()
            .flat_map(|t| &t.parts)
            .map(|part| match part {
                crate::Part::Text(t) => t.chars().count(),
                crate::Part::ToolUse { input, .. } => input.to_string().len(),
                crate::Part::ToolResult { content, .. } => content.chars().count(),
                // The fewest tokens an image costs.
                crate::Part::Image(_) => 85 * 12,
            })
            .sum::<usize>();
    (chars as u64).div_ceil(12)
}

/// The usage of an answer; a failed one still counted its reservation.
fn usage_or(usage: Usage, reserved: u64) -> Usage {
    Usage {
        counted_tokens: usage.counted_tokens.max(reserved),
        ..usage
    }
}

/// The failure of a whole batch, for each of its chats.
fn copy(e: &Error) -> Error {
    match e {
        Error::Unavailable(m) => Error::unavailable(m.clone()),
        Error::Config(m) => Error::config(m.clone()),
        other => Error::internal(anyhow::anyhow!("the LLM batch failed: {other}")),
    }
}

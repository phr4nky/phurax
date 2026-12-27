# Webhooks

`cargo-phurax add webhooks` sends and receives webhooks after the
[Standard Webhooks](https://www.standardwebhooks.com) specification, so receivers can use its
libraries in any language:

```toml
[webhooks.endpoints.billing]             # outgoing
url = "https://billing.example.com/hooks"
secret = "whsec_…"                       # PHURAX_WEBHOOKS__ENDPOINTS__BILLING__SECRET
timeout_secs = 10

[webhooks.incoming.payments]             # incoming
secrets = ["whsec_…"]                    # two while a secret is rotated; or whpk_… public keys
tolerance_secs = 300

[webhooks]
replay_store = "auto"                    # Redis when configured, else memory; or "redis", "memory"
```

```rust
#[service]
struct Invoices {
    #[inject] db: Db,
    #[inject] webhooks: Webhooks,
}

impl Invoices {
    async fn paid(&self, invoice: &Invoice) -> Result<()> {
        let mut tx = self.db.begin().await?;
        // … update the invoice …
        self.webhooks.send(&mut tx, "billing", "invoice.paid", invoice).await?;
        tx.commit().await?; // the delivery leaves only with the commit
        Ok(())
    }
}

#[controller("/hooks")]
impl Invoices {
    #[post("/payments")]
    #[permit_all] // the signature is the authentication
    async fn payments(&self, hook: IncomingWebhook) -> Result<()> {
        self.webhooks
            .handle("payments", &hook, |hook| async move {
                let event: PaymentEvent = hook.json()?;
                // …
                Ok(())
            })
            .await
    }
}
```

- **Outgoing** deliveries are rows in the transactional outbox (a database with transactions; a
  broker is not needed): nothing is sent for rolled-back data, nothing is lost while the receiver
  is down. Retries use the outbox backoff (`[outbox] max_backoff_secs`, `max_attempts`), and a
  failing receiver does not hold up other deliveries or messages. The body is
  `{"type", "timestamp", "data"}`; every attempt carries the same `webhook-id` (receivers skip
  duplicates), a fresh `webhook-timestamp` and `webhook-signature`: HMAC-SHA256 (`v1`) with a
  `whsec_` secret, Ed25519 (`v1a`) with a `whsk_` key. Endpoints must be `https` outside dev/test,
  redirects are not followed, and errors stored in the outbox never contain the receiver's answer.
- **Incoming** webhooks are refused with `401` unless one signature matches one configured secret
  or public key (constant-time), the timestamp is within `tolerance_secs`, and the `webhook-id` was
  not seen before. Repeated `webhook-*` headers are refused. The signature covers the id, the
  timestamp and the body, not the receiver: two `[webhooks.incoming.*]` entries with the same
  secret accept each other's deliveries, so give each receiver its own (the start logs a warning
  naming receivers that share one).
- **Once across instances:** `webhooks.handle(name, &hook, |hook| async move { … })` claims the
  `webhook-id` in the replay store: Redis when the `redis` extension is configured
  (`replay_store = "auto"`), so a delivery is accepted once by all instances and across restarts;
  otherwise this instance's memory, where each receiver remembers at most its share of 100,000 ids
  (100,000 / number of receivers; beyond that, its new deliveries get `401` until older ids pass the
  tolerance), so a flood to one receiver never refuses another's. The id counts as seen only when
  the handler succeeds: if it
  fails, is cancelled or panics, the id is released and the sender's retry runs. While it runs,
  the same id is refused. With Redis unreachable, deliveries get `503` (the sender retries).
- `webhooks.verify(name, &hook)` is deprecated. It checks the same but remembers ids in this
  instance's memory only, even with Redis configured (each receiver up to its share of 100,000;
  beyond that, new ones are refused), and at once: a replay to another instance or after a restart is accepted again. It logs
  a warning when a shared replay store is configured. Use `handle`.

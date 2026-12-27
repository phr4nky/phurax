# Mail

`cargo-phurax add mailer` sends mail over SMTP. A mail that belongs to a change in the database
is recorded in the same transaction and sent after the commit:

```toml
[mailer]
from = "Shop <noreply@shop.example>"
host = "smtp.example.com"
tls = "implicit"                         # port 465; "starttls" for port 587
username = "noreply@shop.example"
password = "…"                           # PHURAX_MAILER__PASSWORD
```

```rust
#[service]
struct Orders {
    #[inject] db: Db,
    #[inject] mailer: Mailer,
}

impl Orders {
    async fn place(&self, order: &Order) -> Result<()> {
        let mut tx = self.db.pool().begin().await.map_err(Error::internal)?;
        /* … insert the order … */
        let mail = Mail::new()
            .to(&order.email)
            .subject("Your order")
            .text(format!("Order {} is confirmed.", order.id))
            .html(format!("<p>Order {} is confirmed.</p>", order.id))
            .attach("invoice.pdf", "application/pdf", order.invoice_pdf());
        self.mailer.send(&mut tx, mail).await?; // sent after the commit
        tx.commit().await.map_err(Error::internal)?;
        Ok(())
    }
}
```

- `send` writes the mail to the transactional outbox: no mail for rolled-back data, none lost
  while the mail server is down. Retries use the outbox backoff, keep the same `Message-ID`, and a
  failing mail does not hold up other messages. `send_now(mail)` sends at once, without a
  transaction.
- TLS is required outside dev/test (`implicit`, or `starttls`, which refuses servers that do not
  offer it), with the process's post-quantum policy and `[network] ca_certs`; credentials are never
  sent without TLS.
- Addresses, subject and attachment names with control characters (header injection), more than
  `max_recipients` (50) recipients and mails over `max_message_bytes` (10 MiB) are refused with
  `400`/`413` before anything is recorded. Blind copies go only into the SMTP envelope.
- In dev and test without `mailer.host`, mails are kept in memory: the Dev UI shows them at
  `/q/dev/mail` (HTML as source, never rendered), and tests read them:

```rust
let mails = app.wait_for_mails(1).await;
assert_eq!(mails[0].subject, "Your order");
```

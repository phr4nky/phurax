# Transactional outbox

With a database that has transactions (all but Cassandra) and a broker, `Outbox` publishes
messages in the same transaction as the data they describe:

```rust
#[service]
struct Orders {
    #[inject] db: Db,
    #[inject] outbox: Outbox, // phurax::outbox::Outbox
}

let mut tx = self.db.begin().await?;
sqlx::query("INSERT INTO orders (id) VALUES ($1)").bind(id).execute(&mut *tx).await?;
self.outbox.publish(&mut tx, "orders.placed", &OrderPlaced { id }).await?;
tx.commit().await?; // the order and its message, or neither
```

- The message is a row in `phurax_outbox`, created at startup. A rollback drops it, so no event is
  ever sent for data that was not committed, and none is lost while the broker is down.
- A relay on every instance sends committed rows in order and deletes them. Rows are claimed so
  that other relays skip them (`FOR UPDATE SKIP LOCKED`, `READPAST` on SQL Server, a lease on
  MongoDB and SQLite that is renewed while a pass runs), so instances share the work. On SQLite
  neither sends nor idempotent handlers hold the database's write lock.
- Delivery is **at least once**: a crash between sending and deleting sends a message again, with
  the same message id, so `idempotent` consumers skip it. `outbox.publish_with_id` records your own
  id.
- Failures are retried with exponential backoff (`max_backoff_secs`, 300). No later message is sent
  before a failed one, nor while another relay still sends an older one: a relay sends a message
  only when no older message is pending. After `max_attempts` (50) a message is given up: it is
  logged as an error, kept with `last_error`, and counted by `outbox.failed()`, and the messages
  after it go on. Webhook deliveries, mails and tasks are independent of this order.
- Topic and size are checked when the message is recorded. The trace context of the
  transaction is continued when the message is sent.
- `[outbox]` settings: `poll_interval_ms` (500), `batch_size` (100), `max_backoff_secs`,
  `max_attempts`, `relay` (`true`; `false` on instances that only record rows and leave sending
  them to the others).
- **Backlog gauges:** every 10 s the relay records `outbox_pending_messages`,
  `outbox_failed_messages` and `outbox_oldest_pending_age_seconds`. `Outbox::backlog()` returns the
  same figures.
- **Readiness:** with `ready_max_pending` or `ready_max_age_secs`, the readiness check `outbox`
  goes DOWN while the backlog is over the limit.
  - All instances share one outbox, so all of them become unready together.
  - Set the limits well above normal peaks, and alert on the gauges first.

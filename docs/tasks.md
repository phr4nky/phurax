# Background tasks

`cargo-phurax add tasks` runs work after the request, durably: a task is recorded in the same
transaction as the data and runs after the commit, retried until it succeeds. It needs a database
with transactions, no broker.

```rust
#[derive(Serialize, Deserialize)]
struct SendInvoice { invoice_id: i64 }

#[tasks]
impl Billing {
    #[task]
    async fn send_invoice(&self, task: SendInvoice) -> Result<()> {
        /* render the PDF, mail it … */
        Ok(())
    }
}

// In a service with #[inject] tasks: Tasks
let mut tx = self.db.pool().begin().await.map_err(Error::internal)?;
/* … insert the invoice … */
self.tasks.enqueue(&mut tx, &SendInvoice { invoice_id }).await?;
self.tasks.enqueue_in(&mut tx, &Remind { invoice_id }, Duration::from_secs(7 * 86_400)).await?;
tx.commit().await.map_err(Error::internal)?;
```

- The argument type names the task: `enqueue` accepts only types that a `#[task]` takes, so a
  typo does not compile. The argument is stored until the task runs: keep it small (ids, not
  documents; `[tasks] max_payload_bytes`, 256 KiB) and put no secrets or tokens in it.
- Tasks are rows in the transactional outbox: none for rolled-back data, none lost on a restart,
  shared by all instances. A task that returns an error, panics or runs longer than
  `[tasks] timeout_secs` (60) runs again with the outbox backoff (`[outbox] max_backoff_secs`,
  `max_attempts`); other tasks do not wait for it. The outbox row records only which task failed;
  the cause is in the log.
- At least once: after a crash a task can run again. Make it idempotent; the id `enqueue` returns
  stays the same across attempts.
- `enqueue_in` delays a task by up to a year, by the database clock. For recurring work use
  [scheduled jobs](scheduled-jobs.md).
- Pending and given-up tasks show in `/q/dev/outbox`; metrics `tasks_runs_total{task,result}` and
  `tasks_run_seconds{task}`.

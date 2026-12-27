# Messaging

```rust
#[derive(Serialize, Deserialize)]
struct OrderPlaced { id: Uuid, total_cents: u64 }

#[service]
struct Billing {
    #[inject]
    messaging: Arc<Messaging>,
}

#[consumer]
impl Billing {
    #[incoming("orders.placed")]
    async fn on_order(&self, order: OrderPlaced) -> Result<()> {
        self.messaging.publish("invoices.requested", &order).await
    }
}
```

- Payloads are typed; JSON that does not fit the type never reaches the handler. Payload types
  that derive `Validate` are checked before the handler runs; a message that breaks a rule goes to
  `<topic>.dlq`.
- A message that is too large (`messaging.max_payload_bytes`, 1 MiB), cannot be decoded or makes
  the handler fail goes to `<topic>.dlq` and is acknowledged – one poisoned message never blocks a
  consumer. Decode errors are logged without the payload. If the dead-letter publish fails, the
  message is never acknowledged or dropped. Kafka publishes the dead letter again (1 s, doubling up
  to 30 s; the handler does not run again), at most `messaging.dead_letter_retries` times (default
  12, about four minutes). It then stops the consumer without committing the offset, and the
  messaging health check reports the consumer and the message position until the `<topic>.dlq`
  topic is writable and the application is restarted. JetStream redelivers the message after the
  same backoff and reports the consumer in the health check after that many deliveries. Core NATS
  has no redelivery: the message is logged and lost.
- A dead letter the broker refuses as too large (Kafka `max.message.bytes`, NATS `max_payload`,
  a JetStream stream's `max_msg_size`) is published again without body and key, with the trace
  and message-id headers and a `phurax-dead-letter-dropped` header naming the dropped sizes. If
  even that is refused, the message is acknowledged with an error log instead of stopping the
  consumer or being redelivered for ever. Publishing a message that is too large for the broker
  returns `413`.
- Topics are checked at compile time and before publishing: no wildcards, so a topic built from
  user input reaches exactly one subject.
- With the feature `otel`, publishing and handling are spans (`orders.created publish` /
  `orders.created process`) and the W3C trace context travels in Kafka and NATS headers, so a
  trace continues from the HTTP request through the broker into the consumer – also into the
  dead-letter topic. Consumers read `traceparent`, `tracestate`, `phurax-message-id` and the
  CloudEvents `ce_id`/`ce-id` and `ce_source`/`ce-source` headers. Anyone who can publish sets
  them, so a consumer starts its own trace for each message and links to the trace the producer
  named; set `messaging.trust_incoming_context = true` (or `"always"`) when every producer is your
  own service, to continue its trace. `false` and `"never"` are the same; `"trusted_proxies"` and
  other words are refused at startup, because a broker has no peer address to check.
- Kafka: consumer groups, offsets committed after handling (at-least-once), idempotent producer;
  extra librdkafka settings under `[messaging.kafka]`, delivery-critical ones cannot be overridden.
  Unless `[messaging.kafka]` sets `message.max.bytes`, the producer takes records up to
  `messaging.max_payload_bytes` + 64 KiB (about 1.11 MB by default), so every message a consumer
  accepts can be published and dead-lettered; give topics a broker-side `max.message.bytes` at
  least that large.
- NATS: queue groups, or durable JetStream consumers with `messaging.nats.jetstream = true`
  (publish waits for the stream's acknowledgement, consumers ack after handling; one durable per
  group and topic, named `<group>-<topic>` with `.` as `_`: two pairs with the same name, or a
  durable on the server made for another topic or group, are a start error); Kafka and NATS
  Dev Services start automatically in dev and test.
- Transport security: TLS and SASL (SCRAM, PLAIN over TLS) for Kafka, TLS/mTLS, token and
  user/password for NATS. In `prod` an unencrypted broker connection is a startup error unless
  `messaging.allow_plaintext = true`; turning off certificate or hostname verification is refused
  (`enable.ssl.certificate.verification` may only be true, in any spelling librdkafka reads, and
  `ssl.endpoint.identification.algorithm` only `https`).

**Idempotent consumers.** Brokers deliver at least once: after a crash, a lost acknowledgement or a
resend from the outbox, a message arrives again. With a database that has transactions (all but
Cassandra), mark the consumer `idempotent`:

```rust
#[incoming("orders.placed", idempotent)]
async fn on_order(&self, order: OrderPlaced) -> Result<()> { … }
```

- Every message carries a `phurax-message-id` header: a UUID, or your own id with
  `messaging.publish_with_id("orders.placed", &order_no, &event)`. Without one (other producers)
  the Kafka partition/offset or JetStream sequence serves as the id.
- Ids are recorded per consumer method and topic, under `<module path>::Type::method@<topic>`
  (e.g. `my_app::billing::Billing::on_order@orders.placed`, the name `Processed::contains` takes):
  same-named consumers in other modules or on other topics keep their own records. Records written
  by earlier builds under `Type::method` are not found under the new name: after the upgrade, a
  message delivered again within `retention_hours` that was handled before is handled once more
  (at-least-once). CloudEvents ids are recorded per event `source`, so the same id from another
  source does not suppress a message. The dedupe key is (consumer, topic, `source`, id), and all
  of it comes from the message: every producer on a topic shares one id space (one per `source`,
  which any publisher can copy). A party that can publish to the topic can therefore still use an
  id before its producer does: assign ids nobody can guess (the default UUID) rather than order
  numbers, and keep untrusted producers off the topic (broker ACLs, or a topic of their own).
- The id is recorded per consumer in `phurax_processed_messages`, in a transaction that commits
  only when the handler succeeds: redeliveries are skipped, a failed handler records nothing (so a
  replay from the dead-letter topic works), and two deliveries at the same moment run once.
- The handler's own writes are not in that transaction. For exactly-once effects, take
  `id: MessageId` as a second parameter and call `processed.first_time(&mut tx, "billing", &id)` in
  your own transaction. Pass the `MessageId` the handler received to `Processed::contains`.
- Records are kept for `[idempotency] retention_hours` (168) and then purged.

## CloudEvents and AsyncAPI

```toml
[messaging.cloudevents]
enabled = true
source = "/orders"          # default: "/<app.name>"

[messaging.asyncapi]
sends = ["orders.placed"]   # topics this application publishes to
enabled = true              # default: on in dev/test, off in prod
```

- With CloudEvents on, every published message carries the CloudEvents 1.0 attributes in binary
  content mode (`ce_specversion`, `ce_id`, `ce_source`, `ce_type` = topic, `ce_time`; `ce-` on
  NATS): the payload stays as it is, and `ce_id` is the message id, so idempotent consumers and
  other CloudEvents consumers see the same id.
- Consumers accept CloudEvents from other producers in either mode: a `ce_id` becomes the
  `MessageId`, and a structured event (`application/cloudevents+json`) is unwrapped to its `data`
  (or `data_base64`) before decoding. A malformed event goes to the dead-letter topic.
- `/q/asyncapi` serves an AsyncAPI 3.0 document: a `receive` operation per `#[incoming]` (handler,
  group, payload type) and a `send` operation per topic in `sends`, with the CloudEvents headers
  when on. No broker address or credentials appear in it. It is off in prod unless
  `messaging.asyncapi.enabled = true`, because it shows the topology.

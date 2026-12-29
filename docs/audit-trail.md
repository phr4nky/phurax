# Audit trail

`cargo-phurax add audit-trail` makes the audit log tamper-evident. Every `phurax::audit` event
(`#[audited]` endpoints, denied policies, MCP tool calls, LLM switches, and your own
`tracing::info!(target: "phurax::audit", …)`) is also logged as a record of a hash chain, and
checkpoints are signed with ML-DSA-65 (FIPS 204, post-quantum).

```bash
cargo-phurax audit-trail key a2026     # the signing key (secret) and its public key
# … export the logs (JSON lines) from your log store, then:
cargo-phurax audit-trail verify logs/*.json --public-key a2026=@audit-a2026.pub
```

```text
1842 records
  chain shop/3f9a1c0d5e7b2a41: records 0..=1841, 31 signed
  anchor: --expect-seq shop/3f9a1c0d5e7b2a41=1841
  note: once the records verified here are rotated out of the log, pass the anchors as --expect-from CHAIN=SEQ as well
verified: unaltered up to the last signed record
  note: records cut after the last signed record, or a whole chain left out, are only found with --complete, --expect-until or --expect-seq
```

With `--complete` (every chain from its start to its stop record) the last line reads
`verified: complete and unaltered (every chain from start to stop)`; only then does the verifier
claim completeness. Chain names and messages taken from the log are printed with control
characters escaped (`\u{1b}`), so a tampered log cannot hide its errors on the terminal.

- Each record names its chain (one per running instance), its sequence number and the SHA-256
  hash of the record before it: an altered, removed, inserted or reordered record breaks the chain.
  A record after a chain's stop record is an error (a writer never continues a stopped chain).
  The start of a chain, a checkpoint every `checkpoint_secs` (60) or `checkpoint_every` (1000)
  records, and the stop at shutdown are signed, so the chain cannot be computed again without the
  signing key. Records of format v2 sign their whole content (chain, sequence, previous hash,
  time, kind, key and the start record's public key); `cargo-phurax audit-trail verify` checks v1
  and v2 trails. A v1 signature covers only chain, sequence, kind, previous hash and time: a v1
  signed record with fields its writer never wrote fails, and the `info` of a v1 start record that
  ends its chain is reported as unverified. A record or log line with a duplicate JSON key fails
  (readers disagree on which value counts). The verifier reads the `audit_trail` field at the top level of a log line, under
  `fields`, under `jsonPayload` or under `jsonPayload.fields`; extract records wrapped elsewhere
  first.
- The writer queue holds 65,536 events; strings longer than 2048 bytes (a request path, a message)
  are cut first and end with `…` (`phurax::audit_trail::MAX_FIELD_BYTES`), so the queue's memory is
  bounded too. When it is full, events are dropped (never blocking a
  request), counted in `audit_trail_dropped_total`, and an `audit_trail.dropped` record with the
  count follows in the signed chain. Refusals and failures (refused requests and logins, rate
  limits, denied policies) and events that name no caller (no `subject`, or `anonymous`) take at
  most half of the queue, so a flood of them cannot crowd out other audit events; log your own
  events with a `subject` to keep them out of that share. Half of those places are kept for the
  first refusal of each client (address, IPv6 /64; else subject) and action in a minute, so a flood
  of cheap `401`s does not hide a refused login. Under pressure (many sources, or half of those
  places taken) first refusals count per network (IPv6 `/48`, IPv4 `/24`) and action, and one
  network gets at most a 128th of the remaining first-refusal places (64 by default) across all its
  actions, so many addresses of one network cannot use up the places. An eighth of the
  first-refusal places is kept for refusals that name a caller (`subject`), one per caller and
  action in a minute, so refusals from many networks cannot hide an authenticated caller's; set
  `subject` on your own refusal events only to an authenticated caller. The `audit_trail.dropped`
  record counts every dropped refusal per action (`refusals.by_action`, and `refusals.other_actions`
  past 100 actions), per client and action (`refusals.by_source`, the most frequent 1000), and past
  that per network and action (`refusals.by_network`). Every other event (an authenticated
  caller's successful action) takes at most a 16th of the queue per caller (`subject`, else
  `principal`; `phurax::audit_trail::PER_PRINCIPAL`, 4096), so one caller flooding an `#[audited]`
  endpoint cannot crowd out other callers' actions. All such events together take at most the half
  of the queue that refusals leave (`PRINCIPAL_EVENTS`), an eighth of which is kept for callers with
  fewer than 4 events waiting, so accounts that collude to fill the queue still leave room for the
  actions of about a thousand others. Events over a share, or dropped because the queue is full, are
  counted per caller in the gap record (`principals.by_principal`, the most frequent 1000).
- Keep the public key where the application and its operators cannot change it (the auditor, a
  repository, a ticket): verifying without `--public-key` fails (`--unpinned` checks consistency
  against the key in the trail and reports `UNVERIFIED: signer not pinned`). Each run prints an
  `anchor: --expect-seq <chain>=<seq>` line per chain: keep it outside the log and pass it next
  time, with `--complete` or `--expect-until TIME`, to catch a log cut back to a checkpoint or a
  chain left out. Rotate by giving a new `key_id`; pass every trusted key.
- Every chain must begin with its signed start record (seq 0): a chain whose first records are
  missing is an error, even with `--expect-seq` or `--expect-until`, because the later
  checkpoints would still verify. For a log whose older part you rotated away after verifying
  it, pass `--expect-from CHAIN=SEQ` with the anchor of that verification: the chain must then be
  in the input from at most SEQ on (a chain named there but missing is an error).
  `--allow-partial` accepts chains that begin later, as a warning: the records before the first
  one in the input are not checked. `--complete` overrides both. In code:
  `phurax::audit_trail::verify_from(lines, &trusted, &expect, &Start { from, allow_partial })`.
- What it cannot prove: records after the last checkpoint (at most `checkpoint_secs` old, reported
  as a warning), and a log cut after a checkpoint (no stop record: reported). Ship the log to a
  store the application cannot delete from.
- Keys: `[audit_trail] key_id`, signing key from `PHURAX_AUDIT_TRAIL__SIGNING_KEY` (never in
  `phurax.toml`). Prod refuses to start without them; dev and test sign with a key for the run
  and keep the last records in memory (`phurax::audit_trail::recent()`). Needs `observability`
  (on by default); metric `audit_trail_records_total`.

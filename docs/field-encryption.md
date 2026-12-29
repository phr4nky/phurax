# Field encryption

`cargo-phurax add encryption` seals values in the application before they reach the database, so
backups, replicas, logs of the database and its administrators see only ciphertext.

```rust
#[service]
struct Patients {
    #[inject]
    db: Db,
    #[inject]
    encryption: Encryption,
}

impl Patients {
    async fn record(&self, id: i64, diagnosis: &str) -> Result<()> {
        let sealed = self.encryption.seal(&format!("patients.diagnosis:{id}"), diagnosis)?;
        /* store `sealed` (text) in the row */
        Ok(())
    }

    fn read(&self, id: i64, sealed: &str) -> Result<String> {
        self.encryption.open(&format!("patients.diagnosis:{id}"), sealed)
    }
}
```

```bash
cargo-phurax encryption-key k2026            # AES-256 key, printed once
cargo-phurax encryption-key pq1 --hybrid     # ML-KEM-768 + X25519 key pair
cargo-phurax encryption-key --index          # key for blind indexes
```

- **Keys** come from the environment or `[secrets]`, never from `phurax.toml`:
  `PHURAX_ENCRYPTION__KEYS__K2026__KEY`. `[encryption] primary = "k2026"` seals new values; older
  keys stay configured to open old ones. `needs_reseal(&sealed)` and `reseal(context, &sealed)`
  move values to the primary key.
- **Two kinds of keys.** An AES-256 `key` already holds against a quantum computer (Grover leaves
  128 bits). A hybrid key pair (`public_key`, `private_key`; ML-KEM-768 from FIPS 203 with X25519)
  separates sealing from opening: instances with only the public key (an intake service) seal
  values they can never read again; only instances with the private key (the back office) open
  them. Each value gets its own key from both key exchanges and stays sealed as long as either
  holds.
- **Who sealed it.** A hybrid value does not by itself say who sealed it: the public key is no
  secret, so anyone holding it (a database writer, a compromised replica) can seal a value that
  opens. Give the key a sender key pair (ML-DSA-65, FIPS 204;
  `phurax::encryption::generate_signing_key()`): `signing_key` on the instances that seal,
  `verify_key` where values are opened. A value of that key then opens only with the sender's valid
  signature; unsigned values are refused. Without `verify_key`, signed and unsigned values open as
  before. Values sealed earlier keep opening only under keys without `verify_key`: rotate to a new
  key id with a sender pair, move the old values, then retire the old key. `reseal` refuses to
  move a value of a hybrid key without `verify_key` into an AES key or a key with `verify_key`
  (a database writer may have sealed it, and the move would make it authentic);
  `reseal_unverified(context, &sealed)` moves values you vouch for, for example from a copy taken
  before writers could reach the table. A `verify_key` without a
  `signing_key` cannot seal, and a pair that does not belong together stops the start. While the
  primary key authenticates (AES, or hybrid with `verify_key`), a hybrid key with `private_key` but
  without `verify_key` stops the start, because it would open values planted with its public key in
  any column; set `allow_unsigned = true` on that key for the migration window.
- **Bound to its place.** The context (`"table.column"`, best with the row id) is authenticated
  with the value: a value copied to another row or column, altered, or relabelled with another
  key id does not open (500; the reason is logged, not returned). For a hybrid key without
  `verify_key` this holds against changes to a stored value, not against a new value sealed
  with the public key (see above).
- **Searching.** `blind_index(context, &value)` is a keyed hash (HMAC-SHA256, `[encryption]
  index_key`) to store next to the sealed column for `WHERE email_index = ?`. It shows which rows
  are equal, so use it only for columns that must be searched.
- Format: `pxe1.<key id>.<base64url>`, AES-256-GCM with a key per value (HKDF-SHA256 from the AES
  key, or from both shared secrets of the hybrid key exchange). It is Phurax's own versioned
  format, not HPKE. Values up to 1 MiB. Values of a hybrid key with `signing_key` carry an
  ML-DSA-65 signature over the header, context and ciphertext.
- Dev and test work without keys: a key for this run only (values do not survive a restart).
  Prod refuses to start without `[encryption.keys]`. `cargo-phurax cbom` lists the algorithms of the
  configured keys.

## Erasure (crypto-shredding)

Deleting a customer's data means finding every copy: tables, replicas, search indexes, exports,
and backups nobody may alter. `Erasure` seals personal data under a key of its own per data
subject; erasing the subject deletes that key, and every copy becomes unreadable at once, backups
included (the right to erasure or deletion under privacy laws such as the GDPR, CCPA or LGPD):

```rust
#[inject]
erasure: Erasure,

let email = self.erasure.seal(&customer.id, "customers.email", &input.email).await?;
let email: Option<String> = self.erasure.open(&customer.id, "customers.email", &row.email).await?;
self.erasure.erase(&customer.id).await?;   // `open` returns None from now on
```

- Subject keys are random AES-256 keys in `phurax_subject_keys` (created with the first use, on
  every supported database), each wrapped by the `[encryption]` primary key: the table alone opens
  nothing. A value is bound to its subject and context like any sealed value.
- Wrapped keys must be authenticated: with a hybrid primary key, `Erasure` needs its sender key
  pair (`verify_key`, plus `signing_key` where keys are created) and does not start without it;
  stored keys of a hybrid key without `verify_key` are refused. Otherwise anyone holding the
  public key (a database writer) could plant a subject key and read what is sealed for it.
  Stored keys are unwrapped only under the primary, an AES key, or a hybrid key whose
  `signing_key` this instance has: a key planted under a hybrid key whose signing key sits only
  with seal-only services is refused. After rotating away from a hybrid primary, keep its
  `signing_key` configured (or reseal the subject keys).
- Erasing is logged on `phurax::audit` (with the audit trail: signed proof of when it happened).
- Instances cache opened subject keys for `[erasure] cache_secs` (60, at most 3600): an erasure
  takes effect at once where it runs and within that time everywhere else. Do not reuse the id of
  an erased subject.
- Use an opaque subject id (a customer number, a UUID), not an e-mail address: the id is stored in
  clear.
- Backups of `phurax_subject_keys` still hold erased keys: keep their retention below your erasure
  deadline, or back the table up separately.
- Dev and test without a database keep subject keys in memory; prod needs a database.

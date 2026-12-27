# Databases

An application uses one database. Enable its feature (`cargo-phurax add mysql` replaces another
database feature); `phurax::db` and the prelude's `Db` and `Repository<T>` then belong to it.
Entities, repositories, tenant scoping, migrations at startup, Dev Services, health checks,
credential rotation, cluster-wide jobs and runtime API keys work the same on all of them:

| Feature     | Database                           | `find` clause                   | Transactions, outbox, idempotent consumers | Dev Service image |
|-------------|------------------------------------|---------------------------------|------------------|-------------------|
| `postgres`  | PostgreSQL 13+                     | `"email = $1"`                  | yes              | `postgres:17-alpine` |
| `mysql`     | MySQL 8, MariaDB 10.6+             | `"email = ?"`                   | yes              | `mysql:8.4` |
| `sqlite`    | SQLite (bundled, no server)        | `"email = ?"` or `?1`           | yes (one writer at a time) | none: `target/phurax/dev.sqlite` in dev, a new file per test |
| `mssql`     | SQL Server 2019+, Azure SQL        | `"email = @P1"`                 | yes              | `mcr.microsoft.com/mssql/server:2022-latest` |
| `oracle`    | Oracle Database 19c+               | `"email = :1"`                  | yes              | `gvenzl/oracle-free:23-slim-faststart` |
| `mongodb`   | MongoDB 6+ (replica set)           | a BSON filter: `doc! { "email": email }` (`phurax::db::bson::doc`) | yes (replica set) | `mongo:8.0` as a one-node replica set |
| `cassandra` | Apache Cassandra 4+, ScyllaDB      | `"email = ?"` (CQL)             | no: outbox and `idempotent` do not compile | `cassandra:5.0` |

```rust
#[service]
struct Orders {
    #[inject] db: Db,
    #[inject] orders: Repository<Order>,
}

let mut tx = self.db.begin().await?;   // every database with transactions
// … hand-written statements with the driver (phurax::db re-exports it) …
tx.commit().await?;
```

- **Points in time** are `phurax::db::Timestamp` on every database: a
  [`jiff::Timestamp`](https://docs.rs/jiff) in the database's timestamp type, in UTC (`TIMESTAMPTZ`,
  `DATETIME(6)`, fixed-width text on SQLite, `DATETIMEOFFSET`, `TIMESTAMP WITH TIME ZONE`, CQL
  `timestamp`, BSON date). `Timestamp::now()`, `From` both ways, RFC 3339 in JSON; bind it in
  `find` to compare times. Cassandra and MongoDB keep milliseconds. Phurax does not use chrono.
- `db.url` names the database: `postgres://…`, `mysql://…`, `sqlite://file.db`,
  `mssql://user:pass@host:1433/db`, `oracle://user:pass@host:1521/service`,
  `mongodb://…/db`, `cassandra://host:9042/keyspace`. `db.password` overrides the URL's
  password (and follows rotated secrets).
- Migrations: `migrations/*.sql` (`*.cql` for Cassandra) are applied at startup in dev and test,
  and in production with `db.migrate_at_start = true`. MongoDB has none: create indexes in code.
- The framework's own tables (`phurax_outbox`, `phurax_processed_messages`, `phurax_job_locks`,
  `phurax_api_keys`) are created on first use with the types of each database and use the
  database clock.
- Clauses of `find` are string literals and values go through `bind` on every SQL database; a
  tenant-scoped `find` adds the tenant filter so that `OR` in the clause cannot widen it.
- **MongoDB** maps the id field to `_id` (filters name it `_id`); build filters with `doc!` and
  pass input only as values, never a filter parsed from request JSON (operator injection). The
  framework's collections use leases instead of row locks. A `Timestamp` field is a BSON date
  (filter with `doc! { "at": { "$gt": ts } }`); inside a `Vec` or a nested struct it stays RFC 3339
  text.
- **Oracle** needs the Oracle Instant Client at runtime (`db.oracle.lib_dir`, or
  `LD_LIBRARY_PATH`); without it the start fails and says so. Placeholders are bound in the order
  they appear, so write each one once. Sessions run in UTC, whatever the machine's time zone.
  Empty strings are `NULL`; store ids as `String`. Hand-written
  SQL runs in `db.with_connection(|c| …)` or `tx.with(|c| …)` (the driver is synchronous; Phurax
  runs it off the async threads). The framework's own lookups compare bytes
  (`NLSSORT(…, 'NLS_SORT=BINARY')`), whatever the NLS settings, and subject keys for erasure are
  compared again in Rust: an id the database character set cannot hold (non-ASCII in WE8MSWIN1252)
  is refused, never matched to another subject. Prefer an AL32UTF8 database. In prod, `oracle://` (without TLS)
  stops the start unless `db.allow_plaintext = true` (for example when the server enforces native
  network encryption): use `oracles://`, which checks that the server certificate matches the host
  (`ssl_server_dn_match=true` is added unless the URL sets it; set `ssl_server_cert_dn=…` for a
  server whose certificate does not; `ssl_server_dn_match=false` needs `db.allow_plaintext` in
  prod).
- **SQL Server** encrypts and verifies the certificate by default (`db.url` options `encrypt`,
  `ca_cert`, `trust_server_certificate` for development only; in prod, `encrypt=false` and
  `trust_server_certificate=true` stop the start unless `db.allow_plaintext = true`). Migrations
  cannot use `GO`.
  A connection is not reused after a statement that may leave session state behind: `EXECUTE AS`,
  `sp_set_session_context`, `SET CONTEXT_INFO`, `SETUSER`, `sp_setapprole`, any procedure call or
  dynamic SQL (`EXEC …`, `sp_executesql`, a bare procedure name), temporary tables, a `SET` option
  anywhere in the text, or a transaction or cursor the text opens; nor after `client()` was used,
  nor after migrations. This holds for `Db::query`/`Db::execute` and repositories as well as
  `Connection::query`/`execute`. Such calls therefore cost a new connection. State set by a trigger
  is not detected: do not set session context in triggers, or use `client()`, which always closes
  the connection.
- **Session state** an application leaves on a pooled connection does not reach the next request
  (`db.reset_sessions`, default `true`): PostgreSQL connections are reset when they go back to the
  pool (`SET SESSION AUTHORIZATION DEFAULT`, `RESET ALL`, `CLOSE ALL`, `UNLISTEN *`, advisory
  locks released, `DISCARD TEMP`/`SEQUENCES`; settings from `db.url`, such as `options=-c …`, stay;
  one extra round trip per release). Oracle sessions that ran hand-written SQL
  (`db.with_connection`, `tx.with`) leave the pool instead of going back (a new session costs a
  login; sessions taken from `db.pool()` directly are not covered). `db.reset_sessions = false`
  turns both off. SQL Server closes such connections (see above). MySQL connections are **not**
  reset: keep session variables (`SET @tenant`, `SET SESSION …`) out of shared connections, or
  set them inside a transaction you end, on every use.
- **Encryption in prod:** a database or Redis connection without TLS is a startup error in
  `prod`: `postgres://` without `sslmode=verify-full` (the default `prefer` counts as plaintext,
  `PGSSLMODE` too; `require` checks no certificate and `verify-ca` no host name, so both are
  refused as well; `sslrootcert=` names a private CA), `mysql://` without
  `ssl-mode=VERIFY_IDENTITY` (likewise `REQUIRED` and `VERIFY_CA`; `ssl-ca=` for a private CA),
  `mssql://` with `encrypt=false` or `trust_server_certificate=true`, `oracle://` or
  `oracles://…?ssl_server_dn_match=false`,
  `mongodb://` without `tls=true` or with `tlsInsecure`/`tlsAllowInvalid*` (values are read
  percent-decoded, as the driver reads them), Cassandra without
  `db.tls = true`, `redis://`/`valkey://` and `rediss://…#insecure`. Unix sockets are exempt;
  loopback is not (a local proxy such as cloud-sql-proxy needs the opt-out). Set
  `db.allow_plaintext = true` or `redis.allow_plaintext = true` to accept it. A rotated `db.url`
  without TLS is not applied.
- **SQLite** suits development, tests and single-instance services.
- **Cassandra** has no multi-row transactions, so the outbox and idempotent consumers are not
  available. Tables use `PRIMARY KEY (id)` or, better for tenants, `PRIMARY KEY ((tenant), id)`;
  `list_all`, `page` and `count` read the whole table (or partition), so query large tables with
  `find` on the partition key. An unscoped `find` that needs filtering says so with
  `.allow_filtering()`. Writes are lightweight transactions (`IF NOT EXISTS`, `IF EXISTS`), agreed
  across all datacenters (`SERIAL`; `db.serial_consistency = "local_serial"` lets each datacenter
  decide alone, faster but two of them may then both insert the same key). A revoked API key or a
  deleted subject key is written to a quorum in every datacenter before the call returns. In
  prod, a connection without `db.tls = true` stops the start unless `db.allow_plaintext = true`.

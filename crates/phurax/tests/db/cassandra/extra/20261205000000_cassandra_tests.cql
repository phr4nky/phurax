-- Tables of tests/db_cassandra.rs (keyspace phurax_cassandra_tests).

-- The recommended layout for tenant-scoped entities: one partition per tenant.
CREATE TABLE IF NOT EXISTS partitioned_docs (
    tenant text,
    id text,
    title text,
    PRIMARY KEY ((tenant), id)
);

-- Tenant-scoped (Person) and unscoped (Contact) access to one table.
CREATE TABLE IF NOT EXISTS people (
    id text PRIMARY KEY,
    tenant text,
    email text
);

CREATE TABLE IF NOT EXISTS typed_rows (
    id uuid PRIMARY KEY,
    visits int,
    active boolean,
    score double,
    tags list<text>,
    big bigint,
    at timestamp
);

-- A key the repository cannot address with an id alone.
CREATE TABLE IF NOT EXISTS wide_rows (
    id text,
    part text,
    v text,
    PRIMARY KEY (id, part)
);

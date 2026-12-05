CREATE TABLE IF NOT EXISTS conformance_items (
    id text PRIMARY KEY,
    name text,
    amount bigint,
    note text
);
CREATE TABLE IF NOT EXISTS conformance_docs (
    id text PRIMARY KEY,
    tenant text,
    title text
);

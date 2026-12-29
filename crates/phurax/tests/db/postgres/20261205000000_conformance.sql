CREATE TABLE IF NOT EXISTS conformance_items (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    amount BIGINT NOT NULL,
    note TEXT
);
CREATE TABLE IF NOT EXISTS conformance_docs (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    title TEXT NOT NULL
);

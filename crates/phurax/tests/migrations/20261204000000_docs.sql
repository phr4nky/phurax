CREATE TABLE docs (
    id     UUID PRIMARY KEY,
    tenant TEXT NOT NULL,
    title  TEXT NOT NULL
);
CREATE INDEX docs_tenant ON docs (tenant);

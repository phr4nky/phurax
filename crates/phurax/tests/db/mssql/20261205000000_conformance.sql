-- Keys compare byte-wise, so ORDER BY id matches Rust's string order.
IF OBJECT_ID(N'conformance_items', N'U') IS NULL
CREATE TABLE conformance_items (
    id NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    name NVARCHAR(MAX) NOT NULL,
    amount BIGINT NOT NULL,
    note NVARCHAR(MAX) NULL
);
IF OBJECT_ID(N'conformance_docs', N'U') IS NULL
CREATE TABLE conformance_docs (
    id NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    tenant NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL,
    title NVARCHAR(MAX) NOT NULL
);

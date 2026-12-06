IF OBJECT_ID(N'conformance_events', N'U') IS NULL
CREATE TABLE conformance_events (
    id NVARCHAR(200) COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    at DATETIMEOFFSET(7) NOT NULL,
    later DATETIME2(7) NULL
);

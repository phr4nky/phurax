CREATE TABLE IF NOT EXISTS conformance_events (
    id text PRIMARY KEY,
    at timestamp,
    later timestamp
);

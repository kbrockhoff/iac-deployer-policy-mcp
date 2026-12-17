-- One row per ingest attempt. Written outside the data transaction so failed
-- runs are recorded even though their data changes are rolled back.
CREATE TABLE ingest_runs (
    id           INTEGER PRIMARY KEY,
    provider     TEXT NOT NULL,            -- providers.name (may not exist yet when the run starts)
    version      TEXT,                     -- release being ingested, once known
    status       TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    started_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    finished_at  TEXT,
    summary      TEXT,                     -- JSON counts of what changed
    error        TEXT
);
CREATE INDEX ingest_runs_provider ON ingest_runs (provider, started_at);

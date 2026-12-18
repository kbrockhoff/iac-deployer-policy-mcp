-- Full permission diff (JSON) versus the previously ingested release, per ingest run.
ALTER TABLE ingest_runs ADD COLUMN report TEXT;

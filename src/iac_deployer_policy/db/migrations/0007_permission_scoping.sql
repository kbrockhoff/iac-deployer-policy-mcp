-- Scoping hints for permissions (deppolicy-acr.9 / .19):
--   resource_from      argument path(s), comma-joined, whose value is the target ARN
--                      (e.g. 'kms_key_id'), so policies can be scoped to that resource.
--   policy_conditions  JSON object of IAM condition key -> list of values to require,
--                      e.g. {"iam:AWSServiceName": ["ecs.amazonaws.com"]}.
-- And a 'rule' provenance source for permissions expanded from the curated rules file.

ALTER TABLE permissions ADD COLUMN resource_from TEXT;
ALTER TABLE permissions ADD COLUMN policy_conditions TEXT;

CREATE TABLE permission_provenance_new (
    id             INTEGER PRIMARY KEY,
    permission_id  INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    source         TEXT NOT NULL CHECK (source IN ('source_analysis', 'empirical', 'manual', 'rule')),
    confidence     TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    detail         TEXT NOT NULL DEFAULT '',
    recorded_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (permission_id, source, detail)
);
INSERT INTO permission_provenance_new SELECT * FROM permission_provenance;
DROP TABLE permission_provenance;
ALTER TABLE permission_provenance_new RENAME TO permission_provenance;

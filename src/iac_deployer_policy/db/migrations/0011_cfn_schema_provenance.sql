-- A 'cfn_schema' provenance source for permissions taken from CloudFormation resource
-- schemas: the handler permissions of the CloudFormation types behind Cloud Control API
-- based providers (hashicorp/awscc), which the Cloud Control API exercises with the
-- caller's credentials.
-- Table rebuild to change the CHECK constraint (foreign keys are off during migrations).

CREATE TABLE permission_provenance_new (
    id             INTEGER PRIMARY KEY,
    permission_id  INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    source         TEXT NOT NULL
                   CHECK (source IN ('source_analysis', 'empirical', 'manual', 'rule', 'cfn_schema')),
    confidence     TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    detail         TEXT NOT NULL DEFAULT '',
    recorded_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (permission_id, source, detail)
);
INSERT INTO permission_provenance_new SELECT * FROM permission_provenance;
DROP TABLE permission_provenance;
ALTER TABLE permission_provenance_new RENAME TO permission_provenance;

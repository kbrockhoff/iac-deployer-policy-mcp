-- Permissions a provider's own metadata lists for a resource type but that ingest could
-- not turn into catalog actions: for hashicorp/awscc, CloudFormation handler
-- permissions that grant a whole service (s3:*) or are missing from the action catalog.
-- Like resource_attributes they describe the latest ingested release of the resource
-- type row and are replaced in place by each ingest. generate_policy warns about them,
-- because a policy without them may be insufficient.

CREATE TABLE IF NOT EXISTS skipped_permissions (
    resource_type_id  INTEGER NOT NULL REFERENCES resource_types(id) ON DELETE CASCADE,
    operation         TEXT NOT NULL
                      CHECK (operation IN ('read', 'create', 'update', 'delete')),
    permission        TEXT NOT NULL,       -- as written, e.g. 's3:*'
    reason            TEXT NOT NULL,       -- e.g. 'grants the whole service (not expanded)'
    PRIMARY KEY (resource_type_id, operation, permission)
);

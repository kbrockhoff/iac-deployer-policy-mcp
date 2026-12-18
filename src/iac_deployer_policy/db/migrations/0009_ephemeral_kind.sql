-- Allow ephemeral resources (kind 'ephemeral', deppolicy-acr.18). Their Open/Renew/Close
-- SDK calls are stored under the 'read' operation: Terraform opens ephemeral resources in
-- every phase that references them (plan, apply and destroy).
-- Table rebuild to change the CHECK constraint (foreign keys are off during migrations).

CREATE TABLE resource_types_new (
    id                INTEGER PRIMARY KEY,
    provider_id       INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('resource', 'data_source', 'ephemeral')),
    since_version_id  INTEGER NOT NULL REFERENCES provider_versions(id),
    until_version_id  INTEGER REFERENCES provider_versions(id),
    UNIQUE (provider_id, kind, name, since_version_id)
);
INSERT INTO resource_types_new (id, provider_id, name, kind, since_version_id, until_version_id)
    SELECT id, provider_id, name, kind, since_version_id, until_version_id FROM resource_types;
DROP TABLE resource_types;
ALTER TABLE resource_types_new RENAME TO resource_types;

CREATE UNIQUE INDEX resource_types_one_open
    ON resource_types (provider_id, kind, name) WHERE until_version_id IS NULL;

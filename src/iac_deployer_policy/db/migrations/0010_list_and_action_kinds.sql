-- List resources ('list', used by terraform query) and actions ('action', invoked during
-- apply) as resource type kinds (deppolicy-acr.26). List calls are stored as 'read';
-- action Invoke calls as 'update', so they count in apply only.
-- Table rebuild to change the CHECK constraint (foreign keys are off during migrations).

CREATE TABLE resource_types_new (
    id                INTEGER PRIMARY KEY,
    provider_id       INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    kind              TEXT NOT NULL
                      CHECK (kind IN ('resource', 'data_source', 'ephemeral', 'list', 'action')),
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

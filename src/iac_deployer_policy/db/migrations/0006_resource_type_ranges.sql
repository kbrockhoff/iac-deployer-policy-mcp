-- Allow one resource_types row per presence range, so a resource type removed in
-- one release and re-added later gets a new row instead of reopening the old range
-- (which wrongly covered the releases in between). At most one row per
-- (provider, kind, name) is open (until_version_id IS NULL).
--
-- Table rebuild: the migration runner disables foreign keys around migrations, so
-- dropping the old table does not cascade to permissions, SDK calls or attributes.

CREATE TABLE resource_types_new (
    id                INTEGER PRIMARY KEY,
    provider_id       INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('resource', 'data_source')),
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

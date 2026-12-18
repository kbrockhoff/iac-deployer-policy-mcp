-- Arguments and attributes of each resource type in the latest ingested release,
-- as flattened paths (nested blocks joined with '.'). Used to validate and explain
-- the triggering arguments ('condition') of SDK calls and permissions.
-- Not versioned: each ingest replaces a resource type's rows.
CREATE TABLE resource_attributes (
    resource_type_id  INTEGER NOT NULL REFERENCES resource_types(id) ON DELETE CASCADE,
    path              TEXT NOT NULL,       -- e.g. 'versioning.enabled'
    is_block          INTEGER NOT NULL CHECK (is_block IN (0, 1)),
    required          INTEGER NOT NULL CHECK (required IN (0, 1)),
    optional          INTEGER NOT NULL CHECK (optional IN (0, 1)),
    computed          INTEGER NOT NULL CHECK (computed IN (0, 1)),
    deprecated        INTEGER NOT NULL CHECK (deprecated IN (0, 1)),
    PRIMARY KEY (resource_type_id, path)
);

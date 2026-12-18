-- Initial schema for the deployer permissions database.
--
-- Version ranges: rows that change across provider releases carry
-- since_version_id (first release they apply to, inclusive) and
-- until_version_id (first release they no longer apply to, exclusive;
-- NULL means still current).

-- ---------------------------------------------------------------------------
-- Terraform providers
-- ---------------------------------------------------------------------------

CREATE TABLE providers (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,          -- short name, e.g. 'aws'
    source  TEXT NOT NULL UNIQUE,          -- e.g. 'registry.terraform.io/hashicorp/aws'
    cloud   TEXT NOT NULL                  -- action catalog it uses, e.g. 'aws'
);

CREATE TABLE provider_versions (
    id           INTEGER PRIMARY KEY,
    provider_id  INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    version      TEXT NOT NULL,            -- normalised 'X.Y.Z'
    major        INTEGER NOT NULL,
    minor        INTEGER NOT NULL,
    patch        INTEGER NOT NULL,
    git_ref      TEXT,                     -- commit or tag the ingest read
    ingested_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (provider_id, version)
);
CREATE INDEX provider_versions_order
    ON provider_versions (provider_id, major, minor, patch);

CREATE TABLE resource_types (
    id                INTEGER PRIMARY KEY,
    provider_id       INTEGER NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,       -- e.g. 'aws_s3_bucket'
    kind              TEXT NOT NULL CHECK (kind IN ('resource', 'data_source')),
    since_version_id  INTEGER NOT NULL REFERENCES provider_versions(id),
    until_version_id  INTEGER REFERENCES provider_versions(id),
    UNIQUE (provider_id, kind, name)
);

-- ---------------------------------------------------------------------------
-- Cloud IAM action catalog (AWS Service Authorization Reference for 'aws')
-- ---------------------------------------------------------------------------

CREATE TABLE catalog_services (
    id      INTEGER PRIMARY KEY,
    cloud   TEXT NOT NULL,                 -- e.g. 'aws'
    prefix  TEXT NOT NULL,                 -- e.g. 's3'
    name    TEXT NOT NULL,                 -- e.g. 'Amazon S3'
    UNIQUE (cloud, prefix)
);

CREATE TABLE catalog_actions (
    id            INTEGER PRIMARY KEY,
    service_id    INTEGER NOT NULL REFERENCES catalog_services(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,           -- e.g. 'GetBucketPolicy'
    access_level  TEXT,                    -- e.g. 'Read', 'Write', 'List', 'Tagging'
    description   TEXT,
    UNIQUE (service_id, name)
);

CREATE TABLE catalog_resource_types (
    id           INTEGER PRIMARY KEY,
    service_id   INTEGER NOT NULL REFERENCES catalog_services(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,            -- e.g. 'bucket'
    arn_pattern  TEXT NOT NULL,            -- e.g. 'arn:${Partition}:s3:::${BucketName}'
    UNIQUE (service_id, name)
);

CREATE TABLE catalog_condition_keys (
    id          INTEGER PRIMARY KEY,
    service_id  INTEGER NOT NULL REFERENCES catalog_services(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,             -- e.g. 's3:ResourceAccount', 'aws:RequestTag/${TagKey}'
    value_type  TEXT,
    UNIQUE (service_id, name)
);

-- Which catalog resource types an action can be scoped to.
CREATE TABLE catalog_action_resource_types (
    action_id         INTEGER NOT NULL REFERENCES catalog_actions(id) ON DELETE CASCADE,
    resource_type_id  INTEGER NOT NULL REFERENCES catalog_resource_types(id) ON DELETE CASCADE,
    required          INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0, 1)),
    PRIMARY KEY (action_id, resource_type_id)
);

CREATE TABLE catalog_action_condition_keys (
    action_id         INTEGER NOT NULL REFERENCES catalog_actions(id) ON DELETE CASCADE,
    condition_key_id  INTEGER NOT NULL REFERENCES catalog_condition_keys(id) ON DELETE CASCADE,
    PRIMARY KEY (action_id, condition_key_id)
);

-- ---------------------------------------------------------------------------
-- Permissions: Terraform resource type x operation -> catalog action
-- ---------------------------------------------------------------------------

CREATE TABLE permissions (
    id                INTEGER PRIMARY KEY,
    resource_type_id  INTEGER NOT NULL REFERENCES resource_types(id) ON DELETE CASCADE,
    operation         TEXT NOT NULL CHECK (operation IN ('read', 'create', 'update', 'delete')),
    action_id         INTEGER NOT NULL REFERENCES catalog_actions(id),
    -- Empty string: always required. Otherwise the Terraform argument path that,
    -- when set, makes this action necessary (e.g. 'policy', 'tags').
    condition         TEXT NOT NULL DEFAULT '',
    -- Optional override of the catalog ARN pattern for this resource's usage.
    arn_pattern       TEXT,
    since_version_id  INTEGER NOT NULL REFERENCES provider_versions(id),
    until_version_id  INTEGER REFERENCES provider_versions(id),
    UNIQUE (resource_type_id, operation, action_id, condition, since_version_id)
);
CREATE INDEX permissions_lookup ON permissions (resource_type_id, operation);

-- Where each permission mapping came from. A mapping can have several sources.
CREATE TABLE permission_provenance (
    id             INTEGER PRIMARY KEY,
    permission_id  INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    source         TEXT NOT NULL CHECK (source IN ('source_analysis', 'empirical', 'manual')),
    confidence     TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    detail         TEXT NOT NULL DEFAULT '',   -- e.g. Go file:function, or capture run id
    recorded_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (permission_id, source, detail)
);

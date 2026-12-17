-- SDK calls recorded per Terraform resource type and operation (from provider
-- source analysis). IAM actions are derived from these via the catalog's
-- operation mapping, so they are re-derived whenever the catalog changes.

-- SDK package name -> catalog SDK client name, where they differ beyond hyphens
-- (e.g. Go 'elasticloadbalancingv2' -> Boto3 'elbv2').
CREATE TABLE sdk_packages (
    cloud         TEXT NOT NULL,
    package       TEXT NOT NULL,           -- e.g. Go SDK v2 package 'sfn'
    sdk_client    TEXT NOT NULL,           -- catalog (Boto3) client, e.g. 'stepfunctions'
    PRIMARY KEY (cloud, package)
);

CREATE TABLE sdk_calls (
    id                INTEGER PRIMARY KEY,
    resource_type_id  INTEGER NOT NULL REFERENCES resource_types(id) ON DELETE CASCADE,
    operation         TEXT NOT NULL CHECK (operation IN ('read', 'create', 'update', 'delete')),
    package           TEXT NOT NULL,       -- SDK service package, e.g. 's3'
    api_operation     TEXT NOT NULL,       -- e.g. 'HeadBucket'
    condition         TEXT NOT NULL DEFAULT '',  -- triggering argument; '' = always
    since_version_id  INTEGER NOT NULL REFERENCES provider_versions(id),
    until_version_id  INTEGER REFERENCES provider_versions(id),
    UNIQUE (resource_type_id, operation, package, api_operation, condition, since_version_id)
);
CREATE INDEX sdk_calls_lookup ON sdk_calls (resource_type_id, operation);
CREATE INDEX sdk_calls_api ON sdk_calls (package, api_operation);

-- Where each call was found or observed. A call can have several sites/sources.
CREATE TABLE sdk_call_sites (
    id           INTEGER PRIMARY KEY,
    sdk_call_id  INTEGER NOT NULL REFERENCES sdk_calls(id) ON DELETE CASCADE,
    source       TEXT NOT NULL CHECK (source IN ('source_analysis', 'empirical', 'manual')),
    confidence   TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    detail       TEXT NOT NULL DEFAULT '',  -- e.g. 'internal/service/s3/bucket.go:123 via findBucket'
    recorded_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (sdk_call_id, source, detail)
);

CREATE INDEX catalog_operations_name ON catalog_operations (name);

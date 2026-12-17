-- API operations and the IAM actions they authorize, from the service reference.
-- Bridges provider source (SDK calls) to IAM actions.

ALTER TABLE catalog_services ADD COLUMN reference_version TEXT;

-- Every ARN format of a catalog resource type. catalog_resource_types.arn_pattern
-- holds the first; a few resource types have more than one.
CREATE TABLE catalog_arn_formats (
    resource_type_id  INTEGER NOT NULL REFERENCES catalog_resource_types(id) ON DELETE CASCADE,
    arn_pattern       TEXT NOT NULL,
    PRIMARY KEY (resource_type_id, arn_pattern)
);
INSERT INTO catalog_arn_formats (resource_type_id, arn_pattern)
    SELECT id, arn_pattern FROM catalog_resource_types;

CREATE TABLE catalog_operations (
    id          INTEGER PRIMARY KEY,
    service_id  INTEGER NOT NULL REFERENCES catalog_services(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,             -- API operation, e.g. 'HeadBucket'
    UNIQUE (service_id, name)
);

-- Actions an operation needs. Can cross services (e.g. s3 CopyObject -> s3-object-lambda).
CREATE TABLE catalog_operation_actions (
    operation_id  INTEGER NOT NULL REFERENCES catalog_operations(id) ON DELETE CASCADE,
    action_id     INTEGER NOT NULL REFERENCES catalog_actions(id) ON DELETE CASCADE,
    PRIMARY KEY (operation_id, action_id)
);

-- SDK methods that invoke an operation, e.g. ('Boto3', 's3', 'head_bucket').
CREATE TABLE catalog_operation_sdk_methods (
    operation_id  INTEGER NOT NULL REFERENCES catalog_operations(id) ON DELETE CASCADE,
    package       TEXT NOT NULL,
    client        TEXT NOT NULL,
    method        TEXT NOT NULL,
    PRIMARY KEY (operation_id, package, client, method)
);
CREATE INDEX catalog_operation_sdk_methods_client
    ON catalog_operation_sdk_methods (client, method);

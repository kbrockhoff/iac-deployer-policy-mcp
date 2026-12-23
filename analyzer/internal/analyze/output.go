// Package analyze extracts the AWS SDK for Go v2 calls each Terraform resource and data
// source in terraform-provider-aws (or terraform-provider-awscc) makes, per CRUD
// operation, and for Cloud Control API based resources (awscc) the CloudFormation
// resource handlers those calls invoke.
package analyze

// SchemaVersion is the version of the JSON output contract consumed by the Python ingest.
const SchemaVersion = 1

// Result is the analyzer's JSON output.
type Result struct {
	SchemaVersion int            `json:"schema_version"`
	Provider      string         `json:"provider"`
	Version       string         `json:"version,omitempty"`
	GitRef        string         `json:"git_ref,omitempty"`
	ResourceTypes []ResourceType `json:"resource_types"`
	// Problems that are not tied to one resource type (e.g. unparseable registrations).
	Warnings []string `json:"warnings,omitempty"`
}

// ResourceType is one registered resource or data source.
type ResourceType struct {
	Kind      string `json:"kind"` // "resource", "data_source", "ephemeral", "list" or "action"
	Name      string `json:"name"` // e.g. "aws_s3_bucket"
	Service   string `json:"service"`
	Framework string `json:"framework"` // "sdkv2" or "framework"
	Tagged    bool   `json:"tagged"`    // uses transparent tagging
	// Operations maps "read", "create", "update", "delete" to the SDK calls reached.
	Operations map[string][]Call `json:"operations"`
	// Unanalysed lists operations whose entry points could not be found or resolved.
	Unanalysed []string `json:"unanalysed,omitempty"`
	// NoSDKCalls lists operations whose entry points were analysed but reach no SDK
	// call (e.g. data sources computed locally, like aws_iam_policy_document).
	NoSDKCalls []string `json:"no_sdk_calls,omitempty"`
	// CloudFormation describes the CloudFormation resource type behind a Cloud Control
	// API based resource (terraform-provider-awscc); nil for other providers.
	CloudFormation *CloudFormation `json:"cloudformation,omitempty"`
	// Handlers maps an operation to the CloudFormation handlers ("create", "read",
	// "update", "delete", "list") its Cloud Control calls invoke. The caller needs the
	// IAM actions in those handlers' permissions (Cloud Control runs the handlers with
	// the caller's credentials unless the provider passes a role).
	Handlers map[string][]string `json:"handlers,omitempty"`
	// MissingHandlers maps an operation to the handlers its Cloud Control calls invoke
	// but the resource schema does not define (except update, which the provider
	// replaces instead): the call fails unless the schema bundled with the provider is
	// out of date, and the permissions it needs are unknown.
	MissingHandlers map[string][]string `json:"missing_handlers,omitempty"`
}

// CloudFormation is the CloudFormation resource type a Cloud Control registration manages,
// from its generated factory and the resource schema bundled with the provider.
type CloudFormation struct {
	TypeName string `json:"type_name"` // e.g. "AWS::S3::Bucket"
	Schema   string `json:"schema"`    // resource schema path in the checkout
	// Handlers maps each handler in the schema to its IAM permissions, as written
	// (actions may contain wildcards).
	Handlers map[string][]string `json:"handlers,omitempty"`
	// TaggingPermissions are the schema's tagging.permissions; TagAttribute is the
	// Terraform argument holding the tags (tagging.tagProperty), when taggable.
	TaggingPermissions []string `json:"tagging_permissions,omitempty"`
	TagAttribute       string   `json:"tag_attribute,omitempty"`
}

// Call is one distinct SDK call (per condition) reached from an operation's entry points.
type Call struct {
	Package   string   `json:"package"`   // SDK service package, e.g. "s3"
	Operation string   `json:"operation"` // API operation, e.g. "HeadBucket"
	Condition string   `json:"condition"` // triggering argument; "" = unconditional
	Sites     []string `json:"sites"`     // "file:line via a > b > c", at most maxSites
	// Confidence: "high" for calls in the resource's own call graph, "medium" for calls
	// added by convention (transparent tagging interceptors).
	Confidence string `json:"confidence"`
}

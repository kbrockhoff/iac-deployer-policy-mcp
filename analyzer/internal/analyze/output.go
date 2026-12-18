// Package analyze extracts the AWS SDK for Go v2 calls each Terraform resource and data
// source in terraform-provider-aws makes, per CRUD operation.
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

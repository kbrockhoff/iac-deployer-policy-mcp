package analyze

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

var (
	fixtureOnce   sync.Once
	fixtureResult Result
	fixtureErr    error
)

// fixture analyzes testdata/provider, a miniature provider whose SDK and plugin SDK are
// local fakes wired in with replace directives.
func fixture(t *testing.T) Result {
	t.Helper()
	fixtureOnce.Do(func() {
		root, err := filepath.Abs("testdata/provider")
		if err != nil {
			fixtureErr = err
			return
		}
		pkgs, err := Load(root)
		if err != nil {
			fixtureErr = err
			return
		}
		fixtureResult = New(root, pkgs).Analyze()
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	return fixtureResult
}

func find(t *testing.T, r Result, kind, name string) ResourceType {
	t.Helper()
	for _, rt := range r.ResourceTypes {
		if rt.Kind == kind && rt.Name == name {
			return rt
		}
	}
	t.Fatalf("%s %s not found", kind, name)
	return ResourceType{}
}

func callsOf(rt ResourceType, op string) []string { return calls(rt, op) }

// calls renders an operation's calls as "pkg.Op" or "pkg.Op[cond]", plus "~" for medium
// confidence.
func calls(rt ResourceType, op string) []string {
	var out []string
	for _, c := range rt.Operations[op] {
		s := c.Package + "." + c.Operation
		if c.Condition != "" {
			s += "[" + c.Condition + "]"
		}
		if c.Confidence == confidenceMedium {
			s += "~"
		}
		out = append(out, s)
	}
	return out
}

func assertCalls(t *testing.T, rt ResourceType, op string, want ...string) {
	t.Helper()
	if got := calls(rt, op); !slices.Equal(got, want) {
		t.Errorf("%s %s:\n got  %v\n want %v", rt.Name, op, got, want)
	}
}

func TestRegistrations(t *testing.T) {
	r := fixture(t)
	var got []string
	for _, rt := range r.ResourceTypes {
		got = append(got, rt.Kind+":"+rt.Name+":"+rt.Framework)
	}
	want := []string{
		"action:aws_thing_apply_policy:framework",
		"data_source:aws_local:sdkv2",
		"data_source:aws_thing:sdkv2",
		"ephemeral:aws_thing_secret:framework",
		"list:aws_thing:sdkv2",
		"resource:aws_thing:sdkv2",
		"resource:aws_thing_fw:framework",
		"resource:aws_thing_inline:sdkv2",
		"resource:aws_thing_polarity:sdkv2",
		"resource:aws_thing_refined:sdkv2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("registrations:\n got  %v\n want %v", got, want)
	}
	if len(r.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", r.Warnings)
	}
	if r.SchemaVersion != SchemaVersion {
		t.Errorf("schema version %d", r.SchemaVersion)
	}
}

func TestSDKv2Resource(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing")
	if !rt.Tagged {
		t.Error("aws_thing should use transparent tagging")
	}
	// Read: own call, a paginator reached through an exports.go function variable,
	// CustomizeDiff (plan), and the tag interceptor pruned to resource type "Thing".
	assertCalls(t, rt, "read",
		"fake.DescribeDefaults", "fake.GetThing", "fake.ListTagsForResource~", "fake.ListThings")
	// Create: GetOk guard makes PutThingPolicy conditional; the else branch stays
	// unconditional; create re-reads.
	assertCalls(t, rt, "create",
		"fake.CreateThing", "fake.DescribeDefaults", "fake.GetThing", "fake.ListTagsForResource~",
		"fake.ListThings", "fake.PutThingPolicy[policy]")
	// Update: HasChangesExcept is not a guard; HasChange("policy.0.document") is trimmed
	// to the top-level argument; UpdateTags is conditional on tags.
	assertCalls(t, rt, "update",
		"fake.GetThing", "fake.ListTagsForResource~", "fake.ListThings", "fake.PutThingPolicy[policy]",
		"fake.TagResource[tags]~")
	// Delete: d.Get guard; waiter constructor maps to its APIClient operation.
	assertCalls(t, rt, "delete",
		"fake.DeleteThing", "fake.DeleteThingPolicy[force_destroy]", "fake.GetThing")
	if len(rt.Unanalysed) != 0 || len(rt.NoSDKCalls) != 0 {
		t.Errorf("unexpected gaps: %v %v", rt.Unanalysed, rt.NoSDKCalls)
	}
}

func TestOtherTagTypeIsPruned(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing")
	for _, op := range []string{"create", "read", "update"} {
		for _, c := range calls(rt, op) {
			if strings.Contains(c, "ListOtherTags") {
				t.Errorf("%s: tag case for another resource type was walked: %s", op, c)
			}
		}
	}
}

func TestCallSites(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing")
	for _, c := range rt.Operations["read"] {
		if c.Operation != "ListThings" {
			continue
		}
		want := "internal/service/other/other.go:12 via resourceThingRead > findThings"
		if !slices.Contains(c.Sites, want) {
			t.Errorf("ListThings sites %v, want %q", c.Sites, want)
		}
		return
	}
	t.Fatal("ListThings not found")
}

func TestInlineTagsAndNoop(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing_inline")
	if rt.Tagged {
		t.Error("ResourceTagsInline should not count as transparent tagging")
	}
	for _, c := range calls(rt, "read") {
		if strings.HasSuffix(c, "~") {
			t.Errorf("inline-tag resource got interceptor call %s", c)
		}
	}
	if _, ok := rt.Operations["update"]; ok {
		t.Errorf("NoopContext update should have no calls: %v", calls(rt, "update"))
	}
	if len(rt.Unanalysed) != 0 || len(rt.NoSDKCalls) != 0 {
		t.Errorf("NoopContext should not be reported: %v %v", rt.Unanalysed, rt.NoSDKCalls)
	}
}

func TestFrameworkResource(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing_fw")
	assertCalls(t, rt, "create", "fake.CreateThing", "fake.PutThingPolicy[policy]")
	assertCalls(t, rt, "read", "fake.GetThing")
	// state.Policy.IsNull() runs when policy is unset: unconditional, not "when set".
	assertCalls(t, rt, "delete", "fake.DeleteThing", "fake.ListOtherTags")
	if _, ok := rt.Operations["update"]; ok {
		t.Error("no Update method, so no update calls expected")
	}
}

func TestGuardPolarity(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing_polarity")
	// !d.Get("disabled") and !ok from GetOk run when the argument is unset.
	assertCalls(t, rt, "create", "fake.ListOtherTags", "fake.PutThingPolicy")
	// v == "" runs when unset; HasChange(policy) && policy == "" still needs a policy change.
	assertCalls(t, rt, "update", "fake.DeleteThingPolicy[policy]", "fake.DescribeDefaults")
}

func TestRefinements(t *testing.T) {
	rt := find(t, fixture(t), "resource", "aws_thing_refined")
	// getTagsIn passed to a helper: conditional on tags. The resource sets its own tags
	// (setTagsOut), so no interceptor ListTagsForResource anywhere.
	assertCalls(t, rt, "create",
		"fake.CreateThing", "fake.DescribeDefaults~", "fake.GetThing", "fake.TagResource[tags]")
	// Error fallback: medium confidence.
	assertCalls(t, rt, "read", "fake.DescribeDefaults~", "fake.GetThing")
	// Guard through a local variable; interceptor UpdateTags stays, and so does the
	// update-time ListTags for unknown tags_all (both conditional on tags).
	assertCalls(t, rt, "update",
		"fake.DescribeDefaults~", "fake.GetThing", "fake.ListTagsForResource[tags]~",
		"fake.PutThingPolicy[policy]", "fake.TagResource[tags]~")
	// Range loop: medium confidence, DeleteThing stays high.
	assertCalls(t, rt, "delete", "fake.DeleteThing", "fake.DeleteThingPolicy~")
}

func TestListResourceAndAction(t *testing.T) {
	r := fixture(t)
	list := find(t, r, "list", "aws_thing")
	assertCalls(t, list, "read", "fake.ListThings")
	action := find(t, r, "action", "aws_thing_apply_policy")
	assertCalls(t, action, "update", "fake.PutThingPolicy")
	for _, rt := range []ResourceType{list, action} {
		if len(rt.Operations) != 1 || len(rt.Unanalysed) != 0 {
			t.Errorf("%s %s: unexpected operations/gaps: %v %v", rt.Kind, rt.Name, rt.Operations, rt.Unanalysed)
		}
	}
}

func TestEphemeralResource(t *testing.T) {
	rt := find(t, fixture(t), "ephemeral", "aws_thing_secret")
	// Open and Close are both reads: Terraform opens ephemeral resources in every phase.
	assertCalls(t, rt, "read", "fake.DeleteThingPolicy", "fake.GetThing")
	if len(rt.Operations) != 1 || len(rt.Unanalysed) != 0 {
		t.Errorf("unexpected operations/gaps: %v %v", rt.Operations, rt.Unanalysed)
	}
}

func TestDataSources(t *testing.T) {
	r := fixture(t)
	ds := find(t, r, "data_source", "aws_thing")
	assertCalls(t, ds, "read", "fake.GetThing", "fake.ListThings")
	local := find(t, r, "data_source", "aws_local")
	if len(local.Operations) != 0 || !slices.Equal(local.NoSDKCalls, []string{"read"}) {
		t.Errorf("aws_local: operations %v, no_sdk_calls %v", local.Operations, local.NoSDKCalls)
	}
}

func TestClientOptionsIsNotAnOperation(t *testing.T) {
	for _, rt := range fixture(t).ResourceTypes {
		for op := range rt.Operations {
			for _, c := range calls(rt, op) {
				if strings.Contains(c, ".Options") {
					t.Errorf("%s %s: Client.Options reported as an API call", rt.Name, op)
				}
			}
		}
	}
}

// TestRealProvider runs against a terraform-provider-aws checkout when
// TFSDKCALLS_PROVIDER_DIR is set, and checks hand-verified calls for a few resources.
func TestRealProvider(t *testing.T) {
	dir := os.Getenv("TFSDKCALLS_PROVIDER_DIR")
	if dir == "" {
		t.Skip("set TFSDKCALLS_PROVIDER_DIR to a terraform-provider-aws checkout")
	}
	pkgs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := New(dir, pkgs).Analyze()

	expect := map[string]map[string][]string{
		"aws_s3_bucket": {
			"read": {"s3.HeadBucket", "s3.GetBucketPolicy", "s3.GetBucketVersioning", "s3.GetBucketTagging~"},
			// Tagging during create goes through bucketCreateTags(getTagsIn(ctx)): tags only;
			// the ACL guard is a local flag (aclChanged || grantEmptied).
			"create": {"s3.CreateBucket", "s3.PutBucketPolicy[policy]", "s3.PutBucketVersioning[versioning]",
				"s3.PutBucketTagging[tags]", "s3.PutBucketAcl[acl,grant]"},
			// force_destroy empties the bucket object by object (loops): medium confidence.
			"delete": {"s3.DeleteBucket", "s3.ListObjectVersions[force_destroy]~"},
		},
		"aws_iam_role": {
			// Read sets its own tags (setTagsOut), so the interceptor's ListRoleTags is gone;
			// per-policy calls in loops are medium confidence (deppolicy-acr.21).
			"read": {"iam.GetRole", "iam.ListAttachedRolePolicies", "iam.ListRolePolicies",
				"iam.GetRolePolicy~"},
			"create": {"iam.CreateRole", "iam.PutRolePolicy[inline_policy]~",
				"iam.AttachRolePolicy[managed_policy_arns]~", "iam.TagRole[tags]"},
			"update": {"iam.UpdateAssumeRolePolicy[assume_role_policy]", "iam.TagRole[tags]~",
				"iam.ListRoleTags[tags]~"},
			"delete": {"iam.DeleteRole", "iam.DetachRolePolicy~", "iam.DeleteRolePolicy~"},
		},
		"aws_instance": {
			"read":   {"ec2.DescribeInstances", "ec2.DescribeInstanceAttribute", "ec2.GetPasswordData[get_password_data]"},
			"create": {"ec2.RunInstances", "ec2.AssociateIamInstanceProfile[iam_instance_profile]", "ec2.ModifyInstanceMetadataOptions[metadata_options]"},
			"delete": {"ec2.TerminateInstances"},
		},
		// Read goes through a package-local interface (securityGroupRule.findByID) with two
		// implementations (ingress, egress): ambiguous dispatch, so medium confidence.
		"aws_vpc_security_group_ingress_rule": {
			"read": {"ec2.DescribeSecurityGroupRules~"},
		},
		"aws_security_group": {
			"read":   {"ec2.DescribeSecurityGroups"},
			"create": {"ec2.CreateSecurityGroup", "ec2.AuthorizeSecurityGroupIngress", "ec2.RevokeSecurityGroupEgress"},
			"delete": {"ec2.DeleteSecurityGroup", "ec2.RevokeSecurityGroupIngress[revoke_rules_on_delete]~"},
		},
	}
	for name, ops := range expect {
		rt := find(t, r, "resource", name)
		for op, want := range ops {
			got := calls(rt, op)
			for _, w := range want {
				if !slices.Contains(got, w) {
					t.Errorf("%s %s: missing %s (got %v)", name, op, w, got)
				}
			}
		}
	}
	// Calls proven conditional or interceptor-only must not reappear unconditionally.
	// List resources (terraform query) and actions (apply) are analysed too.
	for kind, name := range map[string]string{"list": "aws_s3_bucket_policy", "action": "aws_lambda_invoke"} {
		if rt := find(t, r, kind, name); len(rt.Operations) == 0 {
			t.Errorf("%s %s has no calls", kind, name)
		}
	}
	for name, absent := range map[string]map[string][]string{
		"aws_iam_role":  {"read": {"iam.ListRoleTags~"}, "create": {"iam.ListRoleTags~"}},
		"aws_s3_bucket": {"create": {"s3.PutBucketTagging", "s3.PutBucketAcl"}},
	} {
		rt := find(t, r, "resource", name)
		for op, calls := range absent {
			for _, c := range calls {
				if slices.Contains(callsOf(rt, op), c) {
					t.Errorf("%s %s: unexpected %s", name, op, c)
				}
			}
		}
	}
	// IAM tag interceptor calls must be pruned to the role's own tag type.
	for _, c := range calls(find(t, r, "resource", "aws_iam_role"), "read") {
		if strings.Contains(c, "UserTags") || strings.Contains(c, "PolicyTags") {
			t.Errorf("aws_iam_role read includes another IAM tag type: %s", c)
		}
	}
	for _, rt := range r.ResourceTypes {
		if len(rt.Unanalysed) > 0 {
			t.Errorf("%s %s unanalysed: %v", rt.Kind, rt.Name, rt.Unanalysed)
		}
		if len(rt.Operations["read"]) == 0 && !slices.Contains(rt.NoSDKCalls, "read") &&
			rt.Kind == "data_source" {
			t.Errorf("data source %s has neither read calls nor a no_sdk_calls note", rt.Name)
		}
	}
}

package analyze

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

var (
	awsccOnce   sync.Once
	awsccResult Result
	awsccErr    error
)

// awsccFixture analyzes testdata/awsccprovider, a miniature terraform-provider-awscc:
// registry.Add*Factory registrations in init(), generic Cloud Control implementations,
// and bundled CloudFormation resource schemas.
func awsccFixture(t *testing.T) Result {
	t.Helper()
	awsccOnce.Do(func() {
		root, err := filepath.Abs("testdata/awsccprovider")
		if err != nil {
			awsccErr = err
			return
		}
		pkgs, err := Load(root)
		if err != nil {
			awsccErr = err
			return
		}
		awsccResult = New(root, pkgs).Analyze()
	})
	if awsccErr != nil {
		t.Fatal(awsccErr)
	}
	return awsccResult
}

func TestCloudControlRegistrations(t *testing.T) {
	r := awsccFixture(t)
	var got []string
	for _, rt := range r.ResourceTypes {
		got = append(got, rt.Kind+":"+rt.Name+":"+rt.Service)
	}
	want := []string{
		"data_source:awscc_widget_gadgets:widget",
		"data_source:awscc_widget_widget:widget",
		"data_source:awscc_widget_widgets:widget",
		"list:awscc_widget_widget:widget",
		"resource:awscc_widget_gadget:widget",
		"resource:awscc_widget_orphan:widget",
		"resource:awscc_widget_widget:widget",
	}
	if !slices.Equal(got, want) {
		t.Errorf("registrations:\n got  %v\n want %v", got, want)
	}
	if len(r.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", r.Warnings)
	}
}

func TestCloudControlResource(t *testing.T) {
	rt := find(t, awsccFixture(t), "resource", "awscc_widget_widget")
	assertCalls(t, rt, "create",
		"cloudcontrol.CreateResource", "cloudcontrol.GetResource", "cloudcontrol.GetResourceRequestStatus")
	assertCalls(t, rt, "read", "cloudcontrol.GetResource")
	assertCalls(t, rt, "update",
		"cloudcontrol.GetResource", "cloudcontrol.GetResourceRequestStatus", "cloudcontrol.UpdateResource")
	assertCalls(t, rt, "delete", "cloudcontrol.DeleteResource", "cloudcontrol.GetResourceRequestStatus")
	if len(rt.Unanalysed) != 0 {
		t.Errorf("unanalysed: %v", rt.Unanalysed)
	}

	wantHandlers := map[string][]string{
		"create": {"create", "read"},
		"read":   {"read"},
		"update": {"read", "update"},
		"delete": {"delete"},
	}
	if !reflect.DeepEqual(rt.Handlers, wantHandlers) {
		t.Errorf("handlers:\n got  %v\n want %v", rt.Handlers, wantHandlers)
	}
	cf := rt.CloudFormation
	if cf == nil {
		t.Fatal("no cloudformation section")
	}
	if cf.TypeName != "AWS::Widget::Widget" ||
		cf.Schema != "internal/service/cloudformation/schemas/AWS_Widget_Widget.json" {
		t.Errorf("cloudformation: %+v", cf)
	}
	// Permissions are de-duplicated and sorted; wildcards are kept as written.
	if got := cf.Handlers["read"]; !slices.Equal(got, []string{"widget:GetWidget", "widget:ListTagsForResource"}) {
		t.Errorf("read handler permissions: %v", got)
	}
	if got := cf.Handlers["list"]; !slices.Equal(got, []string{"ec2:Describe*", "widget:ListWidgets"}) {
		t.Errorf("list handler permissions: %v", got)
	}
	if cf.TagAttribute != "tags" {
		t.Errorf("tag attribute %q, want tags", cf.TagAttribute)
	}
	if !slices.Equal(cf.TaggingPermissions,
		[]string{"widget:ListTagsForResource", "widget:TagResource", "widget:UntagResource"}) {
		t.Errorf("tagging permissions: %v", cf.TaggingPermissions)
	}
}

func TestCloudControlDataSourcesAndList(t *testing.T) {
	r := awsccFixture(t)
	singular := find(t, r, "data_source", "awscc_widget_widget")
	assertCalls(t, singular, "read", "cloudcontrol.GetResource")
	if !reflect.DeepEqual(singular.Handlers, map[string][]string{"read": {"read"}}) {
		t.Errorf("singular handlers: %v", singular.Handlers)
	}
	plural := find(t, r, "data_source", "awscc_widget_widgets")
	assertCalls(t, plural, "read", "cloudcontrol.ListResources")
	if !reflect.DeepEqual(plural.Handlers, map[string][]string{"read": {"list"}}) {
		t.Errorf("plural handlers: %v", plural.Handlers)
	}
	// The list resource is registered as generic.NewListResource(widgetResource): its
	// entry is the generic List method, its type name comes from widgetResource.
	list := find(t, r, "list", "awscc_widget_widget")
	// GetResource runs per listed item (a range loop): medium confidence.
	assertCalls(t, list, "read", "cloudcontrol.GetResource~", "cloudcontrol.ListResources")
	if !reflect.DeepEqual(list.Handlers, map[string][]string{"read": {"list", "read"}}) {
		t.Errorf("list handlers: %v", list.Handlers)
	}
	if list.CloudFormation == nil || list.CloudFormation.TypeName != "AWS::Widget::Widget" {
		t.Errorf("list cloudformation: %+v", list.CloudFormation)
	}
}

func TestCloudControlImmutableAndMissingSchema(t *testing.T) {
	r := awsccFixture(t)
	gadget := find(t, r, "resource", "awscc_widget_gadget")
	// No update handler: the type is replaced, not updated, so no note and no handler.
	if len(gadget.Unanalysed) != 0 {
		t.Errorf("gadget unanalysed: %v", gadget.Unanalysed)
	}
	if !reflect.DeepEqual(gadget.Handlers["update"], []string{"read"}) {
		t.Errorf("gadget update handlers: %v", gadget.Handlers["update"])
	}
	// The path-aware name map's top-level entry names the tag argument.
	if gadget.CloudFormation.TagAttribute != "gadget_tags" {
		t.Errorf("gadget tag attribute %q", gadget.CloudFormation.TagAttribute)
	}

	if gadget.MissingHandlers != nil {
		t.Errorf("gadget missing handlers: %v", gadget.MissingHandlers)
	}

	// A plural data source of a type without a list handler: noted, and reported as a
	// missing handler instead of an invoked one.
	gadgets := find(t, r, "data_source", "awscc_widget_gadgets")
	assertCalls(t, gadgets, "read", "cloudcontrol.ListResources")
	if len(gadgets.Unanalysed) != 1 || !strings.Contains(gadgets.Unanalysed[0], "has no list handler") {
		t.Errorf("gadgets unanalysed: %v", gadgets.Unanalysed)
	}
	if len(gadgets.Handlers) != 0 {
		t.Errorf("gadgets handlers: %v", gadgets.Handlers)
	}
	if !reflect.DeepEqual(gadgets.MissingHandlers, map[string][]string{"read": {"list"}}) {
		t.Errorf("gadgets missing handlers: %v", gadgets.MissingHandlers)
	}

	orphan := find(t, r, "resource", "awscc_widget_orphan")
	if len(orphan.Unanalysed) != 1 || !strings.Contains(orphan.Unanalysed[0], "AWS_Widget_Orphan.json") {
		t.Errorf("orphan unanalysed: %v", orphan.Unanalysed)
	}
	if orphan.Handlers != nil {
		t.Errorf("orphan handlers: %v", orphan.Handlers)
	}
	// The SDK calls are still reported.
	assertCalls(t, orphan, "read", "cloudcontrol.GetResource")
}

func TestSnakeCase(t *testing.T) {
	for in, want := range map[string]string{
		"Tags": "tags", "ResourceTags": "resource_tags", "VPCTags": "vpc_tags", "TagsV2": "tags_v2",
	} {
		if got := snakeCase(in); got != want {
			t.Errorf("snakeCase(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRealAwsccProvider runs against a terraform-provider-awscc checkout when
// TFSDKCALLS_AWSCC_DIR is set.
func TestRealAwsccProvider(t *testing.T) {
	dir := os.Getenv("TFSDKCALLS_AWSCC_DIR")
	if dir == "" {
		t.Skip("set TFSDKCALLS_AWSCC_DIR to a terraform-provider-awscc checkout")
	}
	pkgs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := New(dir, pkgs).Analyze()
	if len(r.Warnings) != 0 {
		t.Errorf("warnings: %v", r.Warnings)
	}
	bucket := find(t, r, "resource", "awscc_s3_bucket")
	assertCalls(t, bucket, "create",
		"cloudcontrol.CreateResource", "cloudcontrol.GetResource", "cloudcontrol.GetResourceRequestStatus")
	assertCalls(t, bucket, "read", "cloudcontrol.GetResource")
	if bucket.CloudFormation == nil || bucket.CloudFormation.TypeName != "AWS::S3::Bucket" ||
		bucket.CloudFormation.TagAttribute != "tags" {
		t.Errorf("awscc_s3_bucket cloudformation: %+v", bucket.CloudFormation)
	}
	if !reflect.DeepEqual(bucket.Handlers["create"], []string{"create", "read"}) {
		t.Errorf("awscc_s3_bucket create handlers: %v", bucket.Handlers["create"])
	}
	plural := find(t, r, "data_source", "awscc_s3_buckets")
	if !reflect.DeepEqual(plural.Handlers, map[string][]string{"read": {"list"}}) {
		t.Errorf("awscc_s3_buckets handlers: %v", plural.Handlers)
	}
	// Every registration resolves its CloudFormation type.
	for _, rt := range r.ResourceTypes {
		if rt.CloudFormation == nil || rt.CloudFormation.TypeName == "" {
			t.Errorf("%s %s: no CloudFormation type", rt.Kind, rt.Name)
		}
	}
}

func TestCloudControlMissingHandlerNotedOncePerOperation(t *testing.T) {
	root, err := filepath.Abs("testdata/awsccprovider")
	if err != nil {
		t.Fatal(err)
	}
	// Two calls (different conditions) reach Gadget's undefined list handler.
	rt := &ResourceType{Operations: map[string][]Call{"read": {
		{Package: cloudControlPackage, Operation: "ListResources"},
		{Package: cloudControlPackage, Operation: "ListResources", Condition: "filter"},
	}}}
	New(root, nil).cloudFormation(registration{cfnType: "AWS::Widget::Gadget"}, rt)
	if len(rt.Unanalysed) != 1 {
		t.Errorf("unanalysed: %v", rt.Unanalysed)
	}
	if !reflect.DeepEqual(rt.MissingHandlers, map[string][]string{"read": {"list"}}) {
		t.Errorf("missing handlers: %v", rt.MissingHandlers)
	}
}

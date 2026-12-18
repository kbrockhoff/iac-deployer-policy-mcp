package thing

import (
	"context"

	"example.com/provider/internal/conns"
	"github.com/aws/aws-sdk-go-v2/service/fake"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// Guards that run when an argument is unset must not become "when set" conditions
// (PR #1 review #10).

func resourceThingPolarity() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: resourceThingPolarityCreate,
		ReadWithoutTimeout:   resourceThingRead,
		UpdateWithoutTimeout: resourceThingPolarityUpdate,
		DeleteWithoutTimeout: resourceThingDelete,
	}
}

func resourceThingPolarityCreate(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if !d.Get("disabled").(bool) { // runs when disabled is unset/false
		_, _ = conn.PutThingPolicy(ctx, &fake.ThingInput{})
	}
	if _, ok := d.GetOk("name"); !ok { // runs when name is unset
		_, _ = conn.ListOtherTags(ctx, &fake.ThingInput{})
	}
	return nil
}

func resourceThingPolarityUpdate(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if v := d.Get("description").(string); v == "" { // runs when description is empty
		_, _ = conn.DescribeDefaults(ctx, &fake.ThingInput{})
	}
	// Removal of policy: the change itself requires policy (before or after) to be set.
	if d.HasChange("policy") && d.Get("policy").(string) == "" {
		_, _ = conn.DeleteThingPolicy(ctx, &fake.ThingInput{})
	}
	return nil
}

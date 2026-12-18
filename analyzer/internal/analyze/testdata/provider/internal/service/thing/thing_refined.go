package thing

import (
	"context"
	"errors"

	"example.com/provider/internal/conns"
	"github.com/aws/aws-sdk-go-v2/service/fake"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// Patterns the analyzer refines (deppolicy-acr.21).

func getTagsIn(ctx context.Context) map[string]string { return nil }

func setTagsOut(ctx context.Context, tags map[string]string) {}

func resourceThingRefined() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: resourceThingRefinedCreate,
		ReadWithoutTimeout:   resourceThingRefinedRead,
		UpdateWithoutTimeout: resourceThingRefinedUpdate,
		DeleteWithoutTimeout: resourceThingRefinedDelete,
	}
}

func resourceThingRefinedCreate(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if _, err := conn.CreateThing(ctx, &fake.CreateThingInput{}); err != nil {
		return err
	}
	// Tags handed to a helper that does nothing without them.
	if err := refinedCreateTags(ctx, conn, getTagsIn(ctx)); err != nil {
		return err
	}
	return resourceThingRefinedRead(ctx, d, meta)
}

func refinedCreateTags(ctx context.Context, conn *fake.Client, tags map[string]string) error {
	if len(tags) == 0 {
		return nil
	}
	_, err := conn.TagResource(ctx, &fake.ThingInput{})
	return err
}

func resourceThingRefinedRead(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	_, err := conn.GetThing(ctx, &fake.ThingInput{})
	if err != nil && errors.Is(err, context.Canceled) {
		// Error fallback: only when the first call fails.
		_, _ = conn.DescribeDefaults(ctx, &fake.ThingInput{})
	}
	// The resource reports its own tags, so the interceptor does not list them.
	setTagsOut(ctx, nil)
	return nil
}

func resourceThingRefinedUpdate(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	// Guard through a local variable.
	policyChanged := d.HasChange("policy") && d.Id() != ""
	if policyChanged {
		_, _ = conn.PutThingPolicy(ctx, &fake.ThingInput{})
	}
	return resourceThingRefinedRead(ctx, d, meta)
}

func resourceThingRefinedDelete(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	// Per-element calls depend on data.
	for range []string{"a", "b"} {
		_, _ = conn.DeleteThingPolicy(ctx, &fake.ThingInput{})
	}
	_, err := conn.DeleteThing(ctx, &fake.ThingInput{})
	return err
}

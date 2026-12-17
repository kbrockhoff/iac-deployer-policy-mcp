package thing

import (
	"context"

	"example.com/provider/internal/conns"
	"example.com/provider/internal/service/other"
	"github.com/aws/aws-sdk-go-v2/service/fake"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

const attrPolicy = "policy"

func resourceThing() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: resourceThingCreate,
		ReadWithoutTimeout:   resourceThingRead,
		UpdateWithoutTimeout: resourceThingUpdate,
		DeleteWithoutTimeout: resourceThingDelete,
		CustomizeDiff: func(ctx context.Context, d *schema.ResourceDiff, meta any) error {
			_, err := meta.(*conns.AWSClient).FakeClient(ctx).DescribeDefaults(ctx, &fake.ThingInput{})
			return err
		},
	}
}

func resourceThingCreate(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if _, err := conn.CreateThing(ctx, &fake.CreateThingInput{}); err != nil {
		return err
	}
	if v, ok := d.GetOk(attrPolicy); ok && v != nil {
		if err := putPolicy(ctx, conn); err != nil {
			return err
		}
	} else {
		// Default path: must stay unconditional.
		_, _ = conn.DescribeDefaults(ctx, &fake.ThingInput{})
	}
	return resourceThingRead(ctx, d, meta)
}

func resourceThingRead(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if _, err := conn.GetThing(ctx, &fake.ThingInput{}); err != nil {
		return err
	}
	return other.FindThings(ctx, conn)
}

func resourceThingUpdate(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if d.HasChangesExcept("tags", "tags_all") {
		if d.HasChange("policy.0.document") {
			if err := putPolicy(ctx, conn); err != nil {
				return err
			}
		}
	}
	return resourceThingRead(ctx, d, meta)
}

func resourceThingDelete(ctx context.Context, d *schema.ResourceData, meta any) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	if d.Get("force_destroy").(bool) {
		_, _ = conn.DeleteThingPolicy(ctx, &fake.ThingInput{})
	}
	_, err := conn.DeleteThing(ctx, &fake.ThingInput{})
	_ = fake.NewThingDeletedWaiter(conn)
	return err
}

func putPolicy(ctx context.Context, conn *fake.Client) error {
	_, err := conn.PutThingPolicy(ctx, &fake.ThingInput{})
	return err
}

func resourceThingInline() *schema.Resource {
	return &schema.Resource{
		CreateWithoutTimeout: resourceThingCreate,
		ReadWithoutTimeout:   resourceThingRead,
		UpdateWithoutTimeout: schema.NoopContext,
		DeleteWithoutTimeout: resourceThingDelete,
	}
}

func dataSourceThing() *schema.Resource {
	return &schema.Resource{ReadWithoutTimeout: resourceThingRead}
}

func dataSourceLocal() *schema.Resource {
	return &schema.Resource{
		ReadWithoutTimeout: func(ctx context.Context, d *schema.ResourceData, meta any) error {
			return nil
		},
	}
}

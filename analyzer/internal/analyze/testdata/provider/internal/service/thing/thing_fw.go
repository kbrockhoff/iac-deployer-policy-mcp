package thing

import (
	"context"

	"example.com/provider/internal/conns"
	"github.com/aws/aws-sdk-go-v2/service/fake"
)

type stringValue struct{}

func (stringValue) IsNull() bool { return true }

type thingModel struct {
	Name   stringValue `tfsdk:"name"`
	Policy stringValue `tfsdk:"policy"`
}

type thingFrameworkResource struct {
	meta *conns.AWSClient
}

func newThingFrameworkResource(context.Context) (any, error) {
	r := &thingFrameworkResource{}
	return r, nil
}

func (r *thingFrameworkResource) Create(ctx context.Context) {
	conn := r.meta.FakeClient(ctx)
	var plan thingModel
	_, _ = conn.CreateThing(ctx, &fake.CreateThingInput{})
	if !plan.Policy.IsNull() {
		_, _ = conn.PutThingPolicy(ctx, &fake.ThingInput{})
	}
}

func (r *thingFrameworkResource) Read(ctx context.Context) {
	_, _ = r.meta.FakeClient(ctx).GetThing(ctx, &fake.ThingInput{})
}

func (r *thingFrameworkResource) Delete(ctx context.Context) {
	_, _ = r.meta.FakeClient(ctx).DeleteThing(ctx, &fake.ThingInput{})
}

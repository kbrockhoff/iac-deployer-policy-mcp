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

// finder is a package-local strategy interface, as in the provider's security group
// rule resources; calls through it must reach the implementation.
type finder interface {
	find(ctx context.Context, conn *fake.Client) error
}

type thingFinder struct{}

func (thingFinder) find(ctx context.Context, conn *fake.Client) error {
	_, err := conn.GetThing(ctx, &fake.ThingInput{})
	return err
}

func (r *thingFrameworkResource) Read(ctx context.Context) {
	var f finder = thingFinder{}
	_ = f.find(ctx, r.meta.FakeClient(ctx))
}

func (r *thingFrameworkResource) Delete(ctx context.Context) {
	var state thingModel
	if state.Policy.IsNull() { // runs when policy is unset
		_, _ = r.meta.FakeClient(ctx).ListOtherTags(ctx, &fake.ThingInput{})
	}
	_, _ = r.meta.FakeClient(ctx).DeleteThing(ctx, &fake.ThingInput{})
}

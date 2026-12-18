package thing

import (
	"context"

	"example.com/provider/internal/conns"
	"github.com/aws/aws-sdk-go-v2/service/fake"
)

// A list resource (terraform query) wrapping the SDKv2 resource.
type listResourceThing struct {
	meta *conns.AWSClient
}

func newThingResourceAsListResource() any {
	l := listResourceThing{}
	return &l
}

func (l *listResourceThing) List(ctx context.Context) {
	conn := l.meta.FakeClient(ctx)
	_ = fake.NewListThingsPaginator(conn, &fake.ListThingsInput{})
}

// An action invoked during apply.
type thingPolicyAction struct {
	meta *conns.AWSClient
}

func newThingPolicyAction(context.Context) (any, error) {
	return &thingPolicyAction{}, nil
}

func (a *thingPolicyAction) Invoke(ctx context.Context) {
	_, _ = a.meta.FakeClient(ctx).PutThingPolicy(ctx, &fake.ThingInput{})
}

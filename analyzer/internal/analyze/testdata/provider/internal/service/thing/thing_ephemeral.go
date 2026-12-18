package thing

import (
	"context"

	"example.com/provider/internal/conns"
	"github.com/aws/aws-sdk-go-v2/service/fake"
)

type thingSecretEphemeral struct {
	meta *conns.AWSClient
}

func newThingSecretEphemeral(context.Context) (any, error) {
	return &thingSecretEphemeral{}, nil
}

func (e *thingSecretEphemeral) Open(ctx context.Context) {
	_, _ = e.meta.FakeClient(ctx).GetThing(ctx, &fake.ThingInput{})
}

func (e *thingSecretEphemeral) Close(ctx context.Context) {
	_, _ = e.meta.FakeClient(ctx).DeleteThingPolicy(ctx, &fake.ThingInput{})
}

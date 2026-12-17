package thing

import (
	"context"

	"example.com/provider/internal/conns"
	"github.com/aws/aws-sdk-go-v2/service/fake"
)

func (p *servicePackage) ListTags(ctx context.Context, meta any, identifier, resourceType string) error {
	conn := meta.(*conns.AWSClient).FakeClient(ctx)
	switch resourceType {
	case "Thing":
		_, err := conn.ListTagsForResource(ctx, &fake.ThingInput{})
		return err
	case "Other":
		_, err := conn.ListOtherTags(ctx, &fake.ThingInput{})
		return err
	}
	return nil
}

func (p *servicePackage) UpdateTags(ctx context.Context, meta any, identifier string, oldTags, newTags any) error {
	_, err := meta.(*conns.AWSClient).FakeClient(ctx).TagResource(ctx, &fake.ThingInput{})
	return err
}

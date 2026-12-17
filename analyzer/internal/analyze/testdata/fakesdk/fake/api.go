// Package fake stands in for an aws-sdk-go-v2 service package.
package fake

import "context"

type Client struct{}

type Options struct{}

func (c *Client) Options() Options { return Options{} }

type CreateThingInput struct{}
type ThingInput struct{}
type ThingOutput struct{}
type ListThingsInput struct{}
type ListThingsOutput struct{}

func (c *Client) CreateThing(ctx context.Context, in *CreateThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) GetThing(ctx context.Context, in *ThingInput) (*ThingOutput, error) { return nil, nil }
func (c *Client) PutThingPolicy(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) DeleteThingPolicy(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) DescribeDefaults(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) DeleteThing(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) ListThings(ctx context.Context, in *ListThingsInput) (*ListThingsOutput, error) {
	return nil, nil
}
func (c *Client) ListTagsForResource(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) ListOtherTags(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}
func (c *Client) TagResource(ctx context.Context, in *ThingInput) (*ThingOutput, error) {
	return nil, nil
}

type ListThingsAPIClient interface {
	ListThings(context.Context, *ListThingsInput) (*ListThingsOutput, error)
}

type ListThingsPaginator struct{ client ListThingsAPIClient }

func NewListThingsPaginator(client ListThingsAPIClient, in *ListThingsInput) *ListThingsPaginator {
	return &ListThingsPaginator{client}
}

type GetThingAPIClient interface {
	GetThing(context.Context, *ThingInput) (*ThingOutput, error)
}

type ThingDeletedWaiter struct{ client GetThingAPIClient }

func NewThingDeletedWaiter(client GetThingAPIClient) *ThingDeletedWaiter {
	return &ThingDeletedWaiter{client}
}

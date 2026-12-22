// Package cloudcontrol stands in for aws-sdk-go-v2/service/cloudcontrol.
package cloudcontrol

import (
	"context"
	"time"
)

type Client struct{}

type CreateResourceInput struct{ TypeName string }
type GetResourceInput struct{ TypeName, Identifier string }
type UpdateResourceInput struct{ TypeName, Identifier string }
type DeleteResourceInput struct{ TypeName, Identifier string }
type ListResourcesInput struct{ TypeName string }
type GetResourceRequestStatusInput struct{ RequestToken string }
type Output struct{ RequestToken string }
type ListResourcesOutput struct{ Identifiers []string }

func (c *Client) CreateResource(ctx context.Context, in *CreateResourceInput) (*Output, error) {
	return nil, nil
}
func (c *Client) GetResource(ctx context.Context, in *GetResourceInput) (*Output, error) {
	return nil, nil
}
func (c *Client) UpdateResource(ctx context.Context, in *UpdateResourceInput) (*Output, error) {
	return nil, nil
}
func (c *Client) DeleteResource(ctx context.Context, in *DeleteResourceInput) (*Output, error) {
	return nil, nil
}
func (c *Client) ListResources(ctx context.Context, in *ListResourcesInput) (*ListResourcesOutput, error) {
	return nil, nil
}
func (c *Client) GetResourceRequestStatus(ctx context.Context, in *GetResourceRequestStatusInput) (*Output, error) {
	return nil, nil
}

type GetResourceRequestStatusAPIClient interface {
	GetResourceRequestStatus(context.Context, *GetResourceRequestStatusInput) (*Output, error)
}

type ResourceRequestSuccessWaiter struct {
	client GetResourceRequestStatusAPIClient
}

func NewResourceRequestSuccessWaiter(client GetResourceRequestStatusAPIClient) *ResourceRequestSuccessWaiter {
	return &ResourceRequestSuccessWaiter{client}
}

func (w *ResourceRequestSuccessWaiter) Wait(ctx context.Context, in *GetResourceRequestStatusInput, d time.Duration) error {
	return nil
}

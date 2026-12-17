// Package conns mirrors the provider's AWSClient.
package conns

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/fake"
)

type AWSClient struct{}

func (c *AWSClient) FakeClient(ctx context.Context) *fake.Client { return &fake.Client{} }

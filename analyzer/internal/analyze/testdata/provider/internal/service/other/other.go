// Package other holds helpers another service package calls through exports.go-style
// function variables.
package other

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/fake"
)

func findThings(ctx context.Context, conn *fake.Client) error {
	pages := fake.NewListThingsPaginator(conn, &fake.ListThingsInput{})
	_ = pages
	return nil
}

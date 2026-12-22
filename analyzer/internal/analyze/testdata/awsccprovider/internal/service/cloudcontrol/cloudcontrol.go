// Package cloudcontrol mirrors the provider's Cloud Control helpers.
package cloudcontrol

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"
)

func FindResourceByTypeNameAndID(ctx context.Context, conn *cloudcontrol.Client, typeName, id string) error {
	_, err := conn.GetResource(ctx, &cloudcontrol.GetResourceInput{TypeName: typeName, Identifier: id})
	return err
}

func DeleteResource(ctx context.Context, conn *cloudcontrol.Client, typeName, id string) error {
	out, err := conn.DeleteResource(ctx, &cloudcontrol.DeleteResourceInput{TypeName: typeName, Identifier: id})
	if err != nil {
		return err
	}
	waiter := cloudcontrol.NewResourceRequestSuccessWaiter(conn)
	return waiter.Wait(ctx, &cloudcontrol.GetResourceRequestStatusInput{RequestToken: out.RequestToken}, 0)
}

func ListResourcesByTypeName(ctx context.Context, conn *cloudcontrol.Client, typeName string) ([]string, error) {
	out, err := conn.ListResources(ctx, &cloudcontrol.ListResourcesInput{TypeName: typeName})
	if err != nil {
		return nil, err
	}
	return out.Identifiers, nil
}

// Package generic mirrors terraform-provider-awscc's generic Cloud Control resource and
// data source implementations.
package generic

import (
	"context"
	"errors"

	"example.com/awscc/internal/registry"
	tfcloudcontrol "example.com/awscc/internal/service/cloudcontrol"
	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"
)

type Options struct {
	cfTypeName, tfTypeName string
	names                  map[string]string
}

type OptionsFunc func(*Options) error

type Opts []OptionsFunc

func (o Opts) WithCloudFormationTypeName(v string) Opts {
	return append(o, func(x *Options) error { x.cfTypeName = v; return nil })
}

func (o Opts) WithTerraformTypeName(v string) Opts {
	return append(o, func(x *Options) error { x.tfTypeName = v; return nil })
}

func (o Opts) WithAttributeNameMap(v map[string]string) Opts {
	return append(o, func(x *Options) error { x.names = v; return nil })
}

func (o Opts) WithPathAwareAttributeNameMap(v map[string]string) Opts {
	return append(o, func(x *Options) error { x.names = v; return nil })
}

func apply(o *Options, fns []OptionsFunc) error {
	for _, fn := range fns {
		if err := fn(o); err != nil {
			return err
		}
	}
	return nil
}

type genericResource struct {
	Options
	conn *cloudcontrol.Client
}

func NewResource(_ context.Context, fns ...OptionsFunc) (registry.Resource, error) {
	v := &genericResource{}
	if err := apply(&v.Options, fns); err != nil {
		return nil, err
	}
	return v, nil
}

func (r *genericResource) Create(ctx context.Context) error {
	out, err := r.conn.CreateResource(ctx, &cloudcontrol.CreateResourceInput{TypeName: r.cfTypeName})
	if err != nil {
		return err
	}
	waiter := cloudcontrol.NewResourceRequestSuccessWaiter(r.conn)
	if err := waiter.Wait(ctx, &cloudcontrol.GetResourceRequestStatusInput{RequestToken: out.RequestToken}, 0); err != nil {
		return err
	}
	return r.describe(ctx)
}

func (r *genericResource) Read(ctx context.Context) error { return r.describe(ctx) }

func (r *genericResource) Update(ctx context.Context) error {
	out, err := r.conn.UpdateResource(ctx, &cloudcontrol.UpdateResourceInput{TypeName: r.cfTypeName})
	if err != nil {
		return err
	}
	waiter := cloudcontrol.NewResourceRequestSuccessWaiter(r.conn)
	if err := waiter.Wait(ctx, &cloudcontrol.GetResourceRequestStatusInput{RequestToken: out.RequestToken}, 0); err != nil {
		return err
	}
	return r.describe(ctx)
}

func (r *genericResource) Delete(ctx context.Context) error {
	return tfcloudcontrol.DeleteResource(ctx, r.conn, r.cfTypeName, "id")
}

func (r *genericResource) List(ctx context.Context) error {
	ids, err := tfcloudcontrol.ListResourcesByTypeName(ctx, r.conn, r.cfTypeName)
	if err != nil {
		return err
	}
	for range ids {
		if err := r.describe(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (r *genericResource) describe(ctx context.Context) error {
	return tfcloudcontrol.FindResourceByTypeNameAndID(ctx, r.conn, r.cfTypeName, "id")
}

func NewListResource(resource func(context.Context) (registry.Resource, error)) func(context.Context) (registry.ListResource, error) {
	return func(ctx context.Context) (registry.ListResource, error) {
		res, err := resource(ctx)
		if err != nil {
			return nil, err
		}
		if v, ok := res.(*genericResource); ok {
			return v, nil
		}
		return nil, errors.New("not a generic resource")
	}
}

type genericSingularDataSource struct {
	Options
	conn *cloudcontrol.Client
}

func NewSingularDataSource(_ context.Context, fns ...OptionsFunc) (registry.DataSource, error) {
	v := &genericSingularDataSource{}
	if err := apply(&v.Options, fns); err != nil {
		return nil, err
	}
	return v, nil
}

func (d *genericSingularDataSource) Read(ctx context.Context) error {
	return tfcloudcontrol.FindResourceByTypeNameAndID(ctx, d.conn, d.cfTypeName, "id")
}

type genericPluralDataSource struct {
	Options
	conn *cloudcontrol.Client
}

func NewPluralDataSource(_ context.Context, fns ...OptionsFunc) (registry.DataSource, error) {
	v := &genericPluralDataSource{}
	if err := apply(&v.Options, fns); err != nil {
		return nil, err
	}
	return v, nil
}

func (d *genericPluralDataSource) Read(ctx context.Context) error {
	_, err := tfcloudcontrol.ListResourcesByTypeName(ctx, d.conn, d.cfTypeName)
	return err
}

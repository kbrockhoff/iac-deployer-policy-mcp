// Package registry mirrors terraform-provider-awscc's internal/registry.
package registry

import "context"

type Resource interface{}
type DataSource interface{}
type ListResource interface{}

var (
	resources   = map[string]func(context.Context) (Resource, error){}
	dataSources = map[string]func(context.Context) (DataSource, error){}
	lists       = map[string]func(context.Context) (ListResource, error){}
)

func AddResourceFactory(name string, factory func(context.Context) (Resource, error)) {
	resources[name] = factory
}

func AddDataSourceFactory(name string, factory func(context.Context) (DataSource, error)) {
	dataSources[name] = factory
}

func AddListResourceFactory(name string, factory func(context.Context) (ListResource, error)) {
	lists[name] = factory
}

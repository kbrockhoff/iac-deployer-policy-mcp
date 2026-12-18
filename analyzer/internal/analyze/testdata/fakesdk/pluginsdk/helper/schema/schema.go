// Package schema stands in for terraform-plugin-sdk/v2/helper/schema.
package schema

import "context"

type ResourceData struct{}

func (d *ResourceData) Get(key string) any                { return nil }
func (d *ResourceData) GetOk(key string) (any, bool)      { return nil, false }
func (d *ResourceData) HasChange(key string) bool         { return false }
func (d *ResourceData) HasChanges(keys ...string) bool    { return false }
func (d *ResourceData) HasChangesExcept(k ...string) bool { return false }
func (d *ResourceData) Id() string                        { return "" }

type ResourceDiff struct{}

type CRUDFunc func(context.Context, *ResourceData, any) error

type Resource struct {
	CreateWithoutTimeout CRUDFunc
	ReadWithoutTimeout   CRUDFunc
	UpdateWithoutTimeout CRUDFunc
	DeleteWithoutTimeout CRUDFunc
	CustomizeDiff        func(context.Context, *ResourceDiff, any) error
}

func NoopContext(context.Context, *ResourceData, any) error { return nil }

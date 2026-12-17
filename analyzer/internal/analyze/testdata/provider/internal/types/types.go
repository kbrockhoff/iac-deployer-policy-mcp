// Package types mirrors the provider's registration types.
package types

type ServicePackageResourceTags struct{ resourceType, identifier string }

func ResourceTagsInline() ServicePackageResourceTags { return ServicePackageResourceTags{} }

func ResourceTagsTypeAndAttribute(resourceType, identifier string) ServicePackageResourceTags {
	return ServicePackageResourceTags{resourceType, identifier}
}

type ServicePackageSDKResource struct {
	Factory  any
	TypeName string
	Name     string
	Tags     ServicePackageResourceTags
}

type ServicePackageFrameworkResource = ServicePackageSDKResource

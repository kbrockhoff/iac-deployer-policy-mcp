package thing

import (
	"context"
	"iter"
	"slices"

	inttypes "example.com/provider/internal/types"
)

type servicePackage struct{}

func (p *servicePackage) SDKResources(ctx context.Context) []*inttypes.ServicePackageSDKResource {
	return []*inttypes.ServicePackageSDKResource{
		{
			Factory:  resourceThing,
			TypeName: "aws_thing",
			Name:     "Thing",
			Tags:     inttypes.ResourceTagsTypeAndAttribute("Thing", "arn"),
		},
		{
			Factory:  resourceThingRefined,
			TypeName: "aws_thing_refined",
			Tags:     inttypes.ResourceTagsTypeAndAttribute("Thing", "arn"),
		},
		{
			Factory:  resourceThingPolarity,
			TypeName: "aws_thing_polarity",
		},
		{
			Factory:  resourceThingInline,
			TypeName: "aws_thing_inline",
			Tags:     inttypes.ResourceTagsInline(),
		},
	}
}

func (p *servicePackage) SDKDataSources(ctx context.Context) []*inttypes.ServicePackageSDKResource {
	return []*inttypes.ServicePackageSDKResource{
		{Factory: dataSourceThing, TypeName: "aws_thing"},
		{Factory: dataSourceLocal, TypeName: "aws_local"},
	}
}

func (p *servicePackage) EphemeralResources(ctx context.Context) []*inttypes.ServicePackageFrameworkResource {
	return []*inttypes.ServicePackageFrameworkResource{
		{Factory: newThingSecretEphemeral, TypeName: "aws_thing_secret"},
	}
}

func (p *servicePackage) SDKListResources(ctx context.Context) iter.Seq[*inttypes.ServicePackageSDKResource] {
	return slices.Values([]*inttypes.ServicePackageSDKResource{
		{Factory: newThingResourceAsListResource, TypeName: "aws_thing"},
	})
}

func (p *servicePackage) Actions(ctx context.Context) []*inttypes.ServicePackageSDKResource {
	return []*inttypes.ServicePackageSDKResource{
		{Factory: newThingPolicyAction, TypeName: "aws_thing_apply_policy"},
	}
}

func (p *servicePackage) FrameworkResources(ctx context.Context) []*inttypes.ServicePackageFrameworkResource {
	return []*inttypes.ServicePackageFrameworkResource{
		{Factory: newThingFrameworkResource, TypeName: "aws_thing_fw"},
	}
}

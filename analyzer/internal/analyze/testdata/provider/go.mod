module example.com/provider

go 1.27

require (
	github.com/aws/aws-sdk-go-v2/service/fake v0.0.0
	github.com/hashicorp/terraform-plugin-sdk/v2 v2.0.0
)

replace github.com/aws/aws-sdk-go-v2/service/fake => ../fakesdk/fake

replace github.com/hashicorp/terraform-plugin-sdk/v2 => ../fakesdk/pluginsdk

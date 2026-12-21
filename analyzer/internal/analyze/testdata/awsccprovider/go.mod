module example.com/awscc

go 1.27

require github.com/aws/aws-sdk-go-v2/service/cloudcontrol v0.0.0

replace github.com/aws/aws-sdk-go-v2/service/cloudcontrol => ../fakesdk/cloudcontrol

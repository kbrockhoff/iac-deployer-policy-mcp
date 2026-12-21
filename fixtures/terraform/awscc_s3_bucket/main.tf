# hashicorp/awscc: managed through the Cloud Control API, which runs the AWS::S3::Bucket
# CloudFormation handlers with the deployer's credentials (no provider role_arn).
terraform {
  required_providers {
    awscc = { source = "hashicorp/awscc", version = "~> 1.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

variable "environment" {
  type    = string
  default = "created"
}

# No bucket_name: Cloud Control generates a unique one.
resource "awscc_s3_bucket" "this" {
  versioning_configuration = {
    status = "Enabled"
  }
  tags = [
    { key = "Purpose", value = "${var.name_prefix}awscc" },
    { key = "Environment", value = var.environment },
  ]
}

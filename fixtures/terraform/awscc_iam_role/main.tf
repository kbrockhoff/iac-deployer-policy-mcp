# hashicorp/awscc: AWS::IAM::Role through the Cloud Control API (handlers run with the
# deployer's credentials).
terraform {
  required_providers {
    awscc = { source = "hashicorp/awscc", version = "~> 1.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

variable "description" {
  type    = string
  default = "created by deppolicy capture"
}

# No role_name: Cloud Control generates a unique one.
resource "awscc_iam_role" "this" {
  path        = "/${trimsuffix(var.name_prefix, "-")}/"
  description = var.description
  assume_role_policy_document = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
  policies = [{
    policy_name = "inline"
    policy_document = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" }]
    })
  }]
  tags = [{ key = "Purpose", value = "${var.name_prefix}awscc" }]
}

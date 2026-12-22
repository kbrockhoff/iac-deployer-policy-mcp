terraform {
  required_providers {
    aws   = { source = "hashicorp/aws", version = "~> 6.0" }
    awscc = { source = "hashicorp/awscc", version = "~> 1.0" }
  }

  backend "s3" {
    bucket       = "acme-tf-state"
    key          = "events/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"
}

# Cloud Control runs the CloudFormation resource handlers as this service role.
provider "awscc" {
  region   = "us-east-1"
  role_arn = "arn:aws:iam::123456789012:role/acme-cloudformation"
}

resource "aws_sns_topic" "events" {
  name = "acme-events"
}

resource "awscc_logs_log_group" "events" {
  log_group_name    = "/acme/events"
  retention_in_days = 30
}

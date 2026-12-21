# One module using hashicorp/aws and hashicorp/awscc: generate_policy covers both
# providers in one policy.
terraform {
  required_providers {
    aws   = { source = "hashicorp/aws", version = "~> 6.0" }
    awscc = { source = "hashicorp/awscc", version = "~> 1.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

variable "retention_in_days" {
  type    = number
  default = 1
}

resource "aws_sns_topic" "events" {
  name_prefix = var.name_prefix
}

resource "awscc_logs_log_group" "events" {
  log_group_name    = "/${var.name_prefix}mixed"
  retention_in_days = var.retention_in_days
}

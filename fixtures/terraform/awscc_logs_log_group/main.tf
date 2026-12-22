# hashicorp/awscc: AWS::Logs::LogGroup through the Cloud Control API (handlers run with
# the deployer's credentials).
terraform {
  required_providers {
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

resource "awscc_logs_log_group" "this" {
  log_group_name    = "/${var.name_prefix}awscc"
  retention_in_days = var.retention_in_days
  tags              = [{ key = "Purpose", value = "${var.name_prefix}awscc" }]
}

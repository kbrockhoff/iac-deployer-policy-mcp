terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

variable "description" {
  type    = string
  default = "deppolicy fixture key"
}

resource "aws_kms_key" "this" {
  description             = var.description
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name_prefix}key"
  target_key_id = aws_kms_key.this.key_id
}

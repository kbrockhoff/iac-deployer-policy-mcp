terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

data "aws_availability_zones" "available" {
  state = "available"
}

# The key is created in the same configuration, so its ARN is unknown at plan time and
# generate_policy scopes the volume's KMS grants with kms:ViaService (deppolicy-acr.20).
resource "aws_kms_key" "ebs" {
  description             = "${var.name_prefix}ebs"
  deletion_window_in_days = 7
}

resource "aws_ebs_volume" "this" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"
  encrypted         = true
  kms_key_id        = aws_kms_key.ebs.arn
  tags              = { Name = "${var.name_prefix}ebs" }
}

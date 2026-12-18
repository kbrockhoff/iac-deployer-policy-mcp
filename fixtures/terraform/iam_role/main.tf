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
  default = "created by deppolicy capture"
}

resource "aws_iam_role" "this" {
  name_prefix = var.name_prefix
  description = var.description
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
  tags = { Purpose = "deppolicy-fixture" }
}

resource "aws_iam_role_policy" "inline" {
  name = "inline"
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" }]
  })
}

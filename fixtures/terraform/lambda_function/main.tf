terraform {
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

variable "memory_size" {
  type    = number
  default = 128
}

data "archive_file" "code" {
  type        = "zip"
  output_path = "${path.module}/function.zip"
  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return {'ok': True}\n"
  }
}

resource "aws_iam_role" "lambda" {
  name_prefix = var.name_prefix
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}fn"
  retention_in_days = 1
}

resource "aws_lambda_function" "this" {
  function_name    = "${var.name_prefix}fn"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.13"
  handler          = "index.handler"
  architectures    = ["arm64"]
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  memory_size      = var.memory_size
  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.lambda.name
  }
}

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "name_prefix" {
  type    = string
  default = "deppolicy-fixture-"
}

variable "threshold" {
  type    = number
  default = 10
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/${var.name_prefix}app"
  retention_in_days = 1
}

resource "aws_cloudwatch_log_metric_filter" "errors" {
  name           = "${var.name_prefix}errors"
  log_group_name = aws_cloudwatch_log_group.this.name
  pattern        = "ERROR"
  metric_transformation {
    name      = "Errors"
    namespace = "DeppolicyFixture"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${var.name_prefix}errors"
  namespace           = "DeppolicyFixture"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_dashboard" "this" {
  dashboard_name = "${var.name_prefix}dashboard"
  dashboard_body = jsonencode({
    widgets = [{
      type       = "metric", x = 0, y = 0, width = 12, height = 6
      properties = { metrics = [["DeppolicyFixture", "Errors"]], region = "us-east-1", stat = "Sum" }
    }]
  })
}

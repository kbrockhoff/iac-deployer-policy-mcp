---
description: An application runtime role is not a Terraform deployer policy.
tags: [no-trigger]
allowed_tools: [Read, Glob, Grep, Skill]
max_turns: 8
---

Write an IAM policy for my Lambda function's execution role so it can read and write items
in the DynamoDB table "orders" and write its CloudWatch logs.

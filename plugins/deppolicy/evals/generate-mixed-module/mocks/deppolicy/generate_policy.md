---
type: fixed
---

{
 "provider": "aws,awscc",
 "version": null,
 "providers": {
  "aws": "6.75.0",
  "awscc": "1.112.0"
 },
 "include_conditional": "auto",
 "policies": [
  {
   "name": "deployer",
   "phases": [
    "plan",
    "apply",
    "destroy"
   ],
   "attach_to": "provider",
   "size": 838,
   "document": {
    "Version": "2012-10-17",
    "Statement": [
     {
      "Effect": "Allow",
      "Action": [
       "cloudformation:CreateResource",
       "cloudformation:DeleteResource",
       "cloudformation:GetResource",
       "cloudformation:GetResourceRequestStatus",
       "cloudformation:UpdateResource"
      ],
      "Resource": "*",
      "Sid": "Deployer001"
     },
     {
      "Effect": "Allow",
      "Action": [
       "iam:PassRole"
      ],
      "Resource": "arn:aws:iam::123456789012:role/acme-cloudformation",
      "Condition": {
       "StringEquals": {
        "iam:PassedToService": [
         "cloudformation.amazonaws.com"
        ]
       }
      },
      "Sid": "Deployer002"
     },
     {
      "Effect": "Allow",
      "Action": [
       "iam:PassRole"
      ],
      "Resource": "arn:aws:iam::123456789012:role/*",
      "Sid": "Deployer003"
     },
     {
      "Effect": "Allow",
      "Action": [
       "sns:CreateTopic",
       "sns:DeleteTopic",
       "sns:GetTopicAttributes",
       "sns:ListTagsForResource",
       "sns:PutDataProtectionPolicy",
       "sns:SetTopicAttributes"
      ],
      "Resource": "arn:aws:sns:us-east-1:123456789012:*",
      "Sid": "Deployer004"
     }
    ]
   }
  },
  {
   "name": "deployer-service-role",
   "phases": [
    "plan",
    "apply",
    "destroy"
   ],
   "attach_to": "service_role",
   "size": 781,
   "document": {
    "Version": "2012-10-17",
    "Statement": [
     {
      "Effect": "Allow",
      "Action": [
       "firehose:TagDeliveryStream"
      ],
      "Resource": "arn:aws:firehose:us-east-1:123456789012:deliverystream/*",
      "Sid": "Deployer001"
     },
     {
      "Effect": "Allow",
      "Action": [
       "logs:AssociateKmsKey",
       "logs:CreateLogGroup",
       "logs:DeleteDataProtectionPolicy",
       "logs:DeleteLogGroup",
       "logs:DeleteRetentionPolicy",
       "logs:DisassociateKmsKey",
       "logs:GetDataProtectionPolicy",
       "logs:ListTagsForResource",
       "logs:PutDataProtectionPolicy",
       "logs:PutRetentionPolicy",
       "logs:TagResource",
       "logs:UntagResource"
      ],
      "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:*",
      "Sid": "Deployer002"
     },
     {
      "Effect": "Allow",
      "Action": [
       "logs:CreateLogDelivery",
       "logs:DescribeLogGroups",
       "logs:DescribeResourcePolicies",
       "logs:PutResourcePolicy"
      ],
      "Resource": "*",
      "Sid": "Deployer003"
     }
    ]
   }
  },
  {
   "name": "deployer-backend",
   "phases": [
    "plan",
    "apply",
    "destroy"
   ],
   "attach_to": "backend",
   "size": 691,
   "document": {
    "Version": "2012-10-17",
    "Statement": [
     {
      "Effect": "Allow",
      "Action": [
       "s3:DeleteObject"
      ],
      "Resource": [
       "arn:aws:s3:::acme-tf-state/env:/*/events/terraform.tfstate.tflock",
       "arn:aws:s3:::acme-tf-state/events/terraform.tfstate.tflock"
      ],
      "Sid": "Deployer001"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3:GetObject",
       "s3:PutObject"
      ],
      "Resource": [
       "arn:aws:s3:::acme-tf-state/env:/*/events/terraform.tfstate",
       "arn:aws:s3:::acme-tf-state/env:/*/events/terraform.tfstate.tflock",
       "arn:aws:s3:::acme-tf-state/events/terraform.tfstate",
       "arn:aws:s3:::acme-tf-state/events/terraform.tfstate.tflock"
      ],
      "Sid": "Deployer002"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3:ListBucket"
      ],
      "Resource": "arn:aws:s3:::acme-tf-state",
      "Sid": "Deployer003"
     }
    ]
   }
  }
 ],
 "principals": {
  "provider": [
   "caller"
  ],
  "backend": [
   "caller"
  ],
  "caller": [
   "caller"
  ],
  "service_role": [
   "arn:aws:iam::123456789012:role/acme-cloudformation"
  ]
 },
 "review": [],
 "resource_types": [
  {
   "resource_type": "aws_sns_topic",
   "addresses": [
    "aws_sns_topic.events"
   ],
   "configuration_known": true,
   "grants": 13
  },
  {
   "resource_type": "awscc_logs_log_group",
   "addresses": [
    "awscc_logs_log_group.events"
   ],
   "configuration_known": true,
   "grants": 38
  }
 ],
 "unknown_resource_types": [],
 "warnings": [
  "provider.awscc.role_arn: the service role must trust cloudformation.amazonaws.com (sts:AssumeRole) to run the resource handlers"
 ]
}

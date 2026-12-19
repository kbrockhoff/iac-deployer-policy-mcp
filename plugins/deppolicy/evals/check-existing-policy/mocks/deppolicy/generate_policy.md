---
type: fixed
---

{
 "provider": "aws",
 "version": "6.75.0",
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
   "size": 1827,
   "document": {
    "Version": "2012-10-17",
    "Statement": [
     {
      "Effect": "Allow",
      "Action": [
       "s3-object-lambda:DeleteObject",
       "s3-object-lambda:PutObjectLegalHold"
      ],
      "Resource": "arn:aws:s3-object-lambda:us-east-1:123456789012:accesspoint/*",
      "Sid": "Deployer001"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3:BypassGovernanceRetention",
       "s3:DeleteObject",
       "s3:DeleteObjectVersion",
       "s3:PutObjectLegalHold"
      ],
      "Resource": [
       "arn:aws:s3:::*/*",
       "arn:aws:s3:us-east-1:123456789012:accesspoint/*/object/*"
      ],
      "Sid": "Deployer002"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3:CreateBucket",
       "s3:DeleteBucket",
       "s3:GetAccelerateConfiguration",
       "s3:GetBucketLogging",
       "s3:GetBucketObjectLockConfiguration",
       "s3:GetBucketRequestPayment",
       "s3:GetBucketTagging",
       "s3:GetBucketVersioning",
       "s3:GetBucketWebsite",
       "s3:GetEncryptionConfiguration",
       "s3:GetLifecycleConfiguration",
       "s3:GetReplicationConfiguration",
       "s3:PutBucketAcl",
       "s3:PutBucketObjectLockConfiguration",
       "s3:PutBucketOwnershipControls",
       "s3:PutBucketTagging",
       "s3:PutBucketVersioning"
      ],
      "Resource": "arn:aws:s3:::*",
      "Sid": "Deployer003"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3:GetBucketAcl",
       "s3:GetBucketCORS",
       "s3:GetBucketPolicy",
       "s3:ListBucket",
       "s3:ListBucketVersions"
      ],
      "Resource": [
       "arn:aws:s3:::*",
       "arn:aws:s3:us-east-1:123456789012:accesspoint/*"
      ],
      "Sid": "Deployer004"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3:ListTagsForResource",
       "s3:TagResource",
       "s3:UntagResource"
      ],
      "Resource": [
       "arn:aws:s3:::*",
       "arn:aws:s3:us-east-1:123456789012:access-grants/default",
       "arn:aws:s3:us-east-1:123456789012:access-grants/default/grant/*",
       "arn:aws:s3:us-east-1:123456789012:access-grants/default/location/*",
       "arn:aws:s3:us-east-1:123456789012:accesspoint/*",
       "arn:aws:s3:us-east-1:123456789012:storage-lens-group/*"
      ],
      "Sid": "Deployer005"
     },
     {
      "Effect": "Allow",
      "Action": [
       "s3express:GetLifecycleConfiguration"
      ],
      "Resource": "arn:aws:s3express:us-east-1:123456789012:bucket/*",
      "Sid": "Deployer006"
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
   "size": 673,
   "document": {
    "Version": "2012-10-17",
    "Statement": [
     {
      "Effect": "Allow",
      "Action": [
       "s3:DeleteObject"
      ],
      "Resource": [
       "arn:aws:s3:::acme-tf-state/app/terraform.tfstate.tflock",
       "arn:aws:s3:::acme-tf-state/env:/*/app/terraform.tfstate.tflock"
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
       "arn:aws:s3:::acme-tf-state/app/terraform.tfstate",
       "arn:aws:s3:::acme-tf-state/app/terraform.tfstate.tflock",
       "arn:aws:s3:::acme-tf-state/env:/*/app/terraform.tfstate",
       "arn:aws:s3:::acme-tf-state/env:/*/app/terraform.tfstate.tflock"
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
  ]
 },
 "review": [],
 "resource_types": [
  {
   "resource_type": "aws_s3_bucket",
   "addresses": [
    "aws_s3_bucket.this"
   ],
   "configuration_known": true,
   "grants": 66
  },
  {
   "resource_type": "aws_s3_bucket_versioning",
   "addresses": [
    "aws_s3_bucket_versioning.this"
   ],
   "configuration_known": true,
   "grants": 6
  }
 ],
 "unknown_resource_types": [
  "random_id"
 ],
 "warnings": []
}

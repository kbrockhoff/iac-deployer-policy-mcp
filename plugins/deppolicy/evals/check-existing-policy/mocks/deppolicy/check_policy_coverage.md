---
type: fixed
---

{
 "provider": "aws",
 "version": "6.75.0",
 "include_conditional": "auto",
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
 "summary": {
  "required_grants": 36,
  "covered": 23,
  "conditional": 0,
  "partial": 0,
  "missing": 13,
  "denied": 0,
  "over_scoped": 22,
  "excess_actions": 67,
  "sufficient": false
 },
 "missing": [
  {
   "action": "s3-object-lambda:DeleteObject",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3-object-lambda:us-east-1:123456789012:accesspoint/*"
   ]
  },
  {
   "action": "s3-object-lambda:PutObjectLegalHold",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3-object-lambda:us-east-1:123456789012:accesspoint/*"
   ]
  },
  {
   "action": "s3:BypassGovernanceRetention",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3:::*/*",
    "arn:aws:s3:us-east-1:123456789012:accesspoint/*/object/*"
   ]
  },
  {
   "action": "s3:DeleteObject",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3:::*/*",
    "arn:aws:s3:us-east-1:123456789012:accesspoint/*/object/*"
   ]
  },
  {
   "action": "s3:DeleteObjectVersion",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3:::*/*",
    "arn:aws:s3:us-east-1:123456789012:accesspoint/*/object/*"
   ]
  },
  {
   "action": "s3:PutBucketAcl",
   "status": "missing",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "missing_resources": [
    "arn:aws:s3:::*"
   ]
  },
  {
   "action": "s3:PutBucketObjectLockConfiguration",
   "status": "missing",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "missing_resources": [
    "arn:aws:s3:::*"
   ]
  },
  {
   "action": "s3:PutBucketOwnershipControls",
   "status": "missing",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "missing_resources": [
    "arn:aws:s3:::*"
   ]
  },
  {
   "action": "s3:PutBucketVersioning",
   "status": "missing",
   "required": true,
   "resource_types": [
    "aws_s3_bucket",
    "aws_s3_bucket_versioning"
   ],
   "phases": [
    "apply",
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3:::*"
   ]
  },
  {
   "action": "s3:PutObjectLegalHold",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "missing_resources": [
    "arn:aws:s3:::*/*",
    "arn:aws:s3:us-east-1:123456789012:accesspoint/*/object/*"
   ]
  },
  {
   "action": "s3:TagResource",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "missing_resources": [
    "arn:aws:s3:::*",
    "arn:aws:s3:us-east-1:123456789012:access-grants/default",
    "arn:aws:s3:us-east-1:123456789012:access-grants/default/grant/*",
    "arn:aws:s3:us-east-1:123456789012:access-grants/default/location/*",
    "arn:aws:s3:us-east-1:123456789012:accesspoint/*",
    "arn:aws:s3:us-east-1:123456789012:storage-lens-group/*"
   ]
  },
  {
   "action": "s3:UntagResource",
   "status": "missing",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "missing_resources": [
    "arn:aws:s3:::*",
    "arn:aws:s3:us-east-1:123456789012:access-grants/default",
    "arn:aws:s3:us-east-1:123456789012:access-grants/default/grant/*",
    "arn:aws:s3:us-east-1:123456789012:access-grants/default/location/*",
    "arn:aws:s3:us-east-1:123456789012:accesspoint/*",
    "arn:aws:s3:us-east-1:123456789012:storage-lens-group/*"
   ]
  },
  {
   "action": "s3express:GetLifecycleConfiguration",
   "status": "missing",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "missing_resources": [
    "arn:aws:s3express:us-east-1:123456789012:bucket/*"
   ]
  }
 ],
 "partial": [],
 "denied": [],
 "conditional": [],
 "over_scoped": [
  {
   "action": "s3:GetObject",
   "status": "covered",
   "required": true,
   "resource_types": [
    "terraform.backend.s3"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *",
    "TerraformState: arn:aws:s3:::acme-tf-state, arn:aws:s3:::acme-tf-state/*"
   ]
  },
  {
   "action": "s3:ListBucket",
   "status": "covered",
   "required": true,
   "resource_types": [
    "terraform.backend.s3"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:PutObject",
   "status": "covered",
   "required": true,
   "resource_types": [
    "terraform.backend.s3"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "TerraformState: arn:aws:s3:::acme-tf-state, arn:aws:s3:::acme-tf-state/*"
   ]
  },
  {
   "action": "s3:CreateBucket",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:DeleteBucket",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetAccelerateConfiguration",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketAcl",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketCORS",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketLogging",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketObjectLockConfiguration",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketPolicy",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketRequestPayment",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketTagging",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketVersioning",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket",
    "aws_s3_bucket_versioning"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetBucketWebsite",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetEncryptionConfiguration",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetLifecycleConfiguration",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:GetReplicationConfiguration",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:ListBucket",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:ListBucketVersions",
   "status": "covered",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "destroy"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:ListTagsForResource",
   "status": "covered",
   "required": true,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  },
  {
   "action": "s3:PutBucketTagging",
   "status": "covered",
   "required": false,
   "resource_types": [
    "aws_s3_bucket"
   ],
   "phases": [
    "apply"
   ],
   "granted_on_broader_resources": [
    "ManageBuckets: *"
   ]
  }
 ],
 "excess": {
  "total": 67,
  "by_service": {
   "s3": 66,
   "ssm": 1
  },
  "actions": [
   "s3:GetAccessGrant",
   "s3:GetAccessGrantsInstance",
   "s3:GetAccessGrantsInstanceForPrefix",
   "s3:GetAccessGrantsInstanceResourcePolicy",
   "s3:GetAccessGrantsLocation",
   "s3:GetAccessPoint",
   "s3:GetAccessPointConfigurationForObjectLambda",
   "s3:GetAccessPointForObjectLambda",
   "s3:GetAccessPointPolicy",
   "s3:GetAccessPointPolicyForObjectLambda",
   "s3:GetAccessPointPolicyStatus",
   "s3:GetAccessPointPolicyStatusForObjectLambda",
   "s3:GetAccountPublicAccessBlock",
   "s3:GetAnalyticsConfiguration",
   "s3:GetBucketAbac",
   "s3:GetBucketDefaultStorageClass",
   "s3:GetBucketLocation",
   "s3:GetBucketMetadataTableConfiguration",
   "s3:GetBucketNotification",
   "s3:GetBucketOwnershipControls",
   "s3:GetBucketPolicyStatus",
   "s3:GetBucketPublicAccessBlock",
   "s3:GetDataAccess",
   "s3:GetIncompleteUpload",
   "s3:GetIntelligentTieringConfiguration",
   "s3:GetInventoryConfiguration",
   "s3:GetJobTagging",
   "s3:GetMetricsConfiguration",
   "s3:GetMultiRegionAccessPoint",
   "s3:GetMultiRegionAccessPointPolicy",
   "s3:GetMultiRegionAccessPointPolicyStatus",
   "s3:GetMultiRegionAccessPointRoutes",
   "s3:GetObjectAcl",
   "s3:GetObjectAnnotation",
   "s3:GetObjectAttributes",
   "s3:GetObjectLegalHold",
   "s3:GetObjectRetention",
   "s3:GetObjectTagging",
   "s3:GetObjectTorrent",
   "s3:GetObjectVersion",
   "s3:GetObjectVersionAcl",
   "s3:GetObjectVersionAnnotation",
   "s3:GetObjectVersionAnnotationForReplication",
   "s3:GetObjectVersionAttributes",
   "s3:GetObjectVersionForReplication",
   "s3:GetObjectVersionTagging",
   "s3:GetObjectVersionTorrent",
   "s3:GetStorageLensConfiguration",
   "s3:GetStorageLensConfigurationTagging",
   "s3:GetStorageLensDashboard",
   "s3:GetStorageLensGroup",
   "s3:ListAccessGrants",
   "s3:ListAccessGrantsInstances",
   "s3:ListAccessGrantsLocations",
   "s3:ListAccessPoints",
   "s3:ListAccessPointsForObjectLambda",
   "s3:ListAllMyBuckets",
   "s3:ListBucketMultipartUploads",
   "s3:ListCallerAccessGrants",
   "s3:ListJobs",
   "s3:ListMultiRegionAccessPoints",
   "s3:ListMultipartUploadParts",
   "s3:ListObjectAnnotations",
   "s3:ListObjectVersionAnnotations",
   "s3:ListStorageLensConfigurations",
   "s3:ListStorageLensGroups",
   "ssm:GetParameter"
  ],
  "truncated": false,
  "patterns": [
   {
    "statement": "ManageBuckets",
    "pattern": "s3:List*",
    "expands_to": 18,
    "required": 3,
    "excess": 15
   },
   {
    "statement": "ManageBuckets",
    "pattern": "s3:Get*",
    "expands_to": 65,
    "required": 14,
    "excess": 51
   },
   {
    "statement": "ReadParameters",
    "pattern": "ssm:GetParameter",
    "expands_to": 1,
    "required": 0,
    "excess": 1
   }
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

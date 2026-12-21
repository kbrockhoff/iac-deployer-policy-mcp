---
type: fixed
---

{
 "provider": "aws",
 "version": "6.75.0",
 "providers": {
  "aws": "6.75.0"
 },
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
  "covered": 36,
  "conditional": 0,
  "partial": 0,
  "missing": 0,
  "denied": 0,
  "over_scoped": 0,
  "excess_actions": 0,
  "sufficient": true
 },
 "missing": [],
 "partial": [],
 "denied": [],
 "conditional": [],
 "over_scoped": [],
 "excess": {
  "total": 0,
  "by_service": {},
  "actions": [],
  "truncated": false,
  "patterns": []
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

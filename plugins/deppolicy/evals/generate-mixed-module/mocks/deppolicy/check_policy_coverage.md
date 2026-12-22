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
 "summary": {
  "required_grants": 34,
  "covered": 34,
  "conditional": 0,
  "partial": 0,
  "missing": 0,
  "denied": 0,
  "over_scoped": 1,
  "excess_actions": 0,
  "sufficient": true
 },
 "missing": [],
 "partial": [],
 "denied": [],
 "conditional": [],
 "over_scoped": [
  {
   "action": "iam:PassRole",
   "status": "covered",
   "required": true,
   "resource_types": [
    "provider.awscc.role_arn"
   ],
   "phases": [
    "apply",
    "destroy",
    "plan"
   ],
   "needed_conditions": {
    "StringEquals": {
     "iam:PassedToService": [
      "cloudformation.amazonaws.com"
     ]
    }
   },
   "granted_on_broader_resources": [
    "Deployer003: arn:aws:iam::123456789012:role/*"
   ]
  }
 ],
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

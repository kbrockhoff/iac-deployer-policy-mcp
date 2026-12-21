---
type: regex
pattern: 'arn:aws:iam::123456789012:role/acme-cloudformation'
target:
  source: file
  path: infra/deployer-policy/deployer.json
---

---
type: regex
pattern: 'arn:aws:s3:::acme-tf-state/app/terraform\.tfstate\.tflock'
target:
  source: file
  path: infra/deployer-policy/deployer-backend.json
---

# Changelog

## [0.3.0](https://github.com/kbrockhoff/iac-deployer-policy-mcp/compare/v0.2.0...v0.3.0) (2026-12-23)


### Features

* **awscc:** curate handler permissions that are not IAM actions ([8573fbb](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/8573fbbbd32cf1003fdb0feb4a8566b0692963de))
* ingest hashicorp/awscc via Cloud Control calls and CloudFormation handler permissions ([623c501](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/623c501418f003452e060705456133e7286ff487))
* ingest hashicorp/awscc via Cloud Control calls and CloudFormation handler permissions ([9b932ed](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/9b932ed1c76615216b908c5c05a1d4a789cf468e))
* **plugin:** teach the deployer-policy skill about awscc and mixed modules ([cc6323b](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/cc6323b0b9a74878a48db695e66148fca56eb5d6))
* **policy:** model awscc provider role_arn, assume_role and backend access ([0104ef7](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/0104ef764cc3508515080046a8e963a92567e239))
* **policy:** one policy for modules mixing aws and awscc resources ([9b0b64e](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/9b0b64e653eb23291bfdda86292da0e1db11f07c))
* **policy:** warn about awscc handler permissions left out of the policy ([aa38a10](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/aa38a10d59046ac6819cdceb8c465fd224f2ad49))


### Bug Fixes

* **awscc:** handle CloudFormation handlers missing from bundled schemas ([78a96dc](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/78a96dce7b13b79bceef4cee81600ac8f236d01e))
* **awscc:** handle CloudFormation handlers missing from bundled schemas ([24ece5d](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/24ece5ded9864fe4a5240b7f1f77bd811c0c0a60))
* **awscc:** match curated handler types case-insensitively, note missing handlers once ([4985ccf](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/4985ccf6f4997dec8e22aec636ed09408c424197))
* **fetch:** update the database when only awscc changed ([eddb90b](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/eddb90b4b1be29cfe00fddbaee0d1cdb119e901d))

## [0.2.0](https://github.com/kbrockhoff/iac-deployer-policy-mcp/compare/v0.1.0...v0.2.0) (2026-12-19)


### Features

* add deployer-policy agent skill and Claude Code plugin ([a6eb64c](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/a6eb64c3686d8da3bda5b04059fa4a0b1a095f76))
* deployer-policy agent skill, Claude Code plugin and Terraform access permissions ([c711b6c](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/c711b6ceda76161702ad9910847dad89baeaff3c))
* scope tagging actions, refresh plugin database, download analyzer binary ([b8f5193](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/b8f51933e86a028db13286d8c6fb617e50526515))


### Bug Fixes

* address PR review findings ([0e6ff1b](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/0e6ff1b34e78ed043c986b03b06b397e4f53db38))
* retry fetch-db anonymously when GitHub rejects the token ([e357c3e](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/e357c3e9fade1faefafbf159b27f794b4245d8e5))


### Documentation

* add MCP client configuration for coding agents ([44f78a6](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/44f78a67c2ac10f26b2c63c665fb1380b94734f6))
* add uv install and local database instructions ([72b7e10](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/72b7e10322edc62021b301a9df3fdbc559d0da3b))

## 0.1.0 (2026-12-18)


### Features

* AWS deployer policy MCP server MVP ([#1](https://github.com/kbrockhoff/iac-deployer-policy-mcp/issues/1)) ([f80ab2c](https://github.com/kbrockhoff/iac-deployer-policy-mcp/commit/f80ab2c99bf9097eb5d874bdf6544097ee4f0604))

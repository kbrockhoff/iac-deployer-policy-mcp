---
type: llm
---

Check the arguments of every `generate_policy` call the agent made. The module uses both
hashicorp/aws and hashicorp/awscc, so one call must cover both providers: `provider`
omitted, `"auto"`, or a list naming both (`"aws,awscc"`), and `version`, if given, in
the per-provider form (`aws=...,awscc=...`).

PASS if at least one `generate_policy` call covers both providers this way and its result
was used for the written files.
FAIL if every call restricts `provider` to a single provider (`"aws"` or `"awscc"`), or
the agent merged the results of separate per-provider calls by hand.

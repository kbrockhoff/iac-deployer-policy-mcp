"""State backend and assume-role permissions (deppolicy-68s)."""

import json

import pytest

from iac_deployer_policy import coverage
from iac_deployer_policy import policy as pol

ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/deploy"
KEY = "arn:aws:kms:us-east-1:111111111111:key/abcd"
RESOURCE = 'resource "aws_iam_role" "r" {\n  name = "app"\n}\n'


@pytest.fixture
def store(policy_store):
    return policy_store


def policy_named(result, name):
    [p] = [p for p in result["policies"] if p["name"] == name]
    return p


def grants(result, name):
    """action -> sorted resources, for one policy."""
    out = {}
    for s in policy_named(result, name)["document"]["Statement"]:
        resources = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        for action in s["Action"]:
            out.setdefault(action, set()).update(resources)
    return {a: sorted(r) for a, r in out.items()}


def backend(body):
    return 'terraform {\n  backend "s3" {\n' + body + "\n  }\n}\n" + RESOURCE


STATE = "arn:aws:s3:::tf-state/app/terraform.tfstate"
WORKSPACES = "arn:aws:s3:::tf-state/env:/*/app/terraform.tfstate"


def test_s3_backend_with_lockfile_and_kms(store):
    hcl = backend(
        f'bucket = "tf-state"\nkey = "app/terraform.tfstate"\nregion = "us-east-1"\n'
        f'use_lockfile = true\nencrypt = true\nkms_key_id = "{KEY}"'
    )
    result = pol.generate_policy(store, hcl=hcl)
    assert [p["name"] for p in result["policies"]] == ["deployer", "deployer-backend"]
    assert policy_named(result, "deployer-backend")["attach_to"] == "backend"
    assert grants(result, "deployer-backend") == {
        "s3:ListBucket": ["arn:aws:s3:::tf-state"],
        "s3:GetObject": sorted([STATE, WORKSPACES, f"{STATE}.tflock", f"{WORKSPACES}.tflock"]),
        "s3:PutObject": sorted([STATE, WORKSPACES, f"{STATE}.tflock", f"{WORKSPACES}.tflock"]),
        "s3:DeleteObject": sorted([f"{STATE}.tflock", f"{WORKSPACES}.tflock"]),
        "kms:Decrypt": [KEY],
        "kms:Encrypt": [KEY],
        "kms:GenerateDataKey": [KEY],
    }
    assert result["review"] == []
    assert result["principals"] == {
        "provider": ["caller"],
        "backend": ["caller"],
        "caller": ["caller"],
    }


def test_plan_phase_reads_state_but_does_not_write_it(store):
    hcl = backend('bucket = "tf-state"\nkey = "app/terraform.tfstate"')
    result = pol.generate_policy(store, hcl=hcl, separate_phases=True)
    plan = grants(result, "deployer-backend-plan")
    assert set(plan) == {"s3:ListBucket", "s3:GetObject"}
    assert "s3:PutObject" in grants(result, "deployer-backend-apply")
    assert "s3:PutObject" in grants(result, "deployer-backend-destroy")


def test_dynamodb_lock_table(store):
    hcl = backend('bucket = "tf-state"\nkey = "k"\nregion = "eu-west-1"\ndynamodb_table = "locks"')
    result = pol.generate_policy(store, hcl=hcl)
    table = "arn:aws:dynamodb:eu-west-1:*:table/locks"
    found = grants(result, "deployer-backend")
    for action in ("DescribeTable", "GetItem", "PutItem", "DeleteItem"):
        assert found[f"dynamodb:{action}"] == [table]
    assert "s3:DeleteObject" not in found  # no lockfile


def test_partial_backend_is_reviewed_and_init_state_completes_it(store, tmp_path):
    (tmp_path / "main.tf").write_text(backend("use_lockfile = true"))
    partial = pol.generate_policy(store, hcl_dir=str(tmp_path))
    assert grants(partial, "deployer-backend")["s3:ListBucket"] == ["arn:aws:s3:::*"]
    [entry] = partial["review"]
    assert "bucket is not known" in entry["reason"]
    assert entry["resource_types"] == ["terraform.backend.s3"]

    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "terraform.tfstate").write_text(
        json.dumps(
            {
                "backend": {
                    "type": "s3",
                    "config": {
                        "bucket": "tf-state",
                        "key": "app/terraform.tfstate",
                        "dynamodb_table": None,
                        "use_lockfile": True,
                    },
                }
            }
        )
    )
    complete = pol.generate_policy(store, hcl_dir=str(tmp_path))
    assert grants(complete, "deployer-backend")["s3:ListBucket"] == ["arn:aws:s3:::tf-state"]
    assert complete["review"] == []


def test_provider_assume_role(store):
    hcl = (
        'provider "aws" {\n  assume_role {\n'
        f'    role_arn = "{ROLE}"\n    tags = {{ team = "x" }}\n  }}\n}}\n' + RESOURCE
    )
    result = pol.generate_policy(store, hcl=hcl)
    assume = policy_named(result, "deployer-assume-role")
    assert assume["attach_to"] == "caller"
    assert grants(result, "deployer-assume-role") == {
        "sts:AssumeRole": [ROLE],
        "sts:TagSession": [ROLE],
    }
    assert policy_named(result, "deployer")["attach_to"] == "provider"
    assert result["principals"]["provider"] == [ROLE]


def test_provider_role_from_variable_is_reviewed(store):
    hcl = 'provider "aws" {\n  assume_role {\n    role_arn = var.role\n  }\n}\n' + RESOURCE
    result = pol.generate_policy(store, hcl=hcl, account=ACCOUNT)
    assert grants(result, "deployer-assume-role") == {
        "sts:AssumeRole": [f"arn:aws:iam::{ACCOUNT}:role/*"]
    }
    [entry] = result["review"]
    assert entry["resource_types"] == ["provider.aws.assume_role"]


def test_backend_role_and_role_chaining(store):
    hcl = (
        'terraform {\n  backend "s3" {\n    bucket = "b"\n    key = "k"\n'
        '    assume_role {\n      role_arn = "arn:aws:iam::111111111111:role/state"\n    }\n'
        "  }\n}\n"
        'provider "aws" {\n'
        f'  assume_role {{\n    role_arn = "{ROLE}"\n  }}\n'
        '  assume_role {\n    role_arn = "arn:aws:iam::222222222222:role/next"\n  }\n'
        "}\n" + RESOURCE
    )
    result = pol.generate_policy(store, hcl=hcl)
    assert grants(result, "deployer-assume-role") == {
        "sts:AssumeRole": sorted([ROLE, "arn:aws:iam::111111111111:role/state"])
    }
    assert result["principals"] == {
        "provider": ["arn:aws:iam::222222222222:role/next"],  # the role that runs it
        "backend": ["arn:aws:iam::111111111111:role/state"],
        "caller": ["caller"],
    }
    assert any("role chaining" in w for w in result["warnings"])


def test_plan_provider_config_wins_over_hcl(store):
    from test_policy import plan

    doc = plan({"address": "aws_iam_role.r"})
    doc["configuration"]["provider_config"] = {
        "aws": {
            "name": "aws",
            "full_name": "registry.terraform.io/hashicorp/aws",
            "expressions": {"assume_role": [{"role_arn": {"constant_value": ROLE}}]},
        },
        "module.m:aws": {
            "name": "aws",
            "full_name": "registry.terraform.io/hashicorp/aws",
            "expressions": {"assume_role": [{"role_arn": {"constant_value": "ignored"}}]},
        },
    }
    hcl = 'provider "aws" {\n  assume_role {\n    role_arn = var.role\n  }\n}\n'
    result = pol.generate_policy(store, plan_json=doc, hcl=hcl)
    assert grants(result, "deployer-assume-role") == {"sts:AssumeRole": [ROLE]}
    assert result["review"] == []


def test_other_backends_and_opt_out(store):
    gcs = 'terraform {\n  backend "gcs" {\n    bucket = "x"\n  }\n}\n' + RESOURCE
    result = pol.generate_policy(store, hcl=gcs)
    assert [p["name"] for p in result["policies"]] == ["deployer"]
    assert any("backend 'gcs'" in w for w in result["warnings"])

    hcl = backend('bucket = "tf-state"\nkey = "k"')
    off = pol.generate_policy(store, hcl=hcl, terraform_access=False)
    assert [p["name"] for p in off["policies"]] == ["deployer"]
    plain = pol.generate_policy(store, hcl=RESOURCE)
    assert off["policies"] == plain["policies"]


def test_coverage_requires_terraform_access(store):
    hcl = backend('bucket = "tf-state"\nkey = "app/terraform.tfstate"\nuse_lockfile = true')
    generated = pol.generate_policy(store, hcl=hcl)
    documents = [p["document"] for p in generated["policies"]]
    full = coverage.check_policy_coverage(store, documents, hcl=hcl)
    assert full["summary"]["sufficient"] is True
    assert full["summary"]["excess_actions"] == 0

    resources_only = [policy_named(generated, "deployer")["document"]]
    partial = coverage.check_policy_coverage(store, resources_only, hcl=hcl)
    assert partial["summary"]["sufficient"] is False
    assert {
        g["action"] for g in partial["missing"] if g["resource_types"] == ["terraform.backend.s3"]
    } >= {"s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject"}
    skipped = coverage.check_policy_coverage(store, resources_only, hcl=hcl, terraform_access=False)
    assert skipped["summary"]["sufficient"] is True


def test_wide_grant_needed_elsewhere_is_not_over_scoped():
    """A narrow requirement (the state bucket) covered by a wide statement that another
    requirement of the same action needs (every bucket) is not over-scoped."""
    narrow = pol.Grant("s3:ListBucket", {}, {"arn:aws:s3:::tf-state"})
    wide = pol.Grant("s3:ListBucket", {}, {"arn:aws:s3:::*"})
    statements = coverage.parse_policies(
        {"Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}]}
    )
    assert "granted_on_broader_resources" in coverage._evaluate(narrow, statements)
    needed = narrow.resources | wide.resources
    assert "granted_on_broader_resources" in coverage._evaluate(narrow, statements, needed)
    statements = coverage.parse_policies(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::*"}
            ]
        }
    )
    assert "granted_on_broader_resources" not in coverage._evaluate(narrow, statements, needed)


def test_web_identity_role_is_the_principal(store):
    hcl = (
        'terraform {\n  backend "s3" {\n    bucket = "b"\n    key = "k"\n'
        "    assume_role_with_web_identity {\n"
        '      role_arn = "arn:aws:iam::111111111111:role/state"\n    }\n  }\n}\n'
        'provider "aws" {\n  assume_role_with_web_identity {\n'
        f'    role_arn = "{ROLE}"\n    web_identity_token_file = "/tmp/t"\n  }}\n}}\n' + RESOURCE
    )
    result = pol.generate_policy(store, hcl=hcl)
    assert result["principals"]["provider"] == [ROLE]
    assert result["principals"]["backend"] == ["arn:aws:iam::111111111111:role/state"]
    # Web identity needs no identity-policy grant.
    assert "deployer-assume-role" not in [p["name"] for p in result["policies"]]


@pytest.mark.parametrize(
    ("prefix", "workspaces"),
    [
        (None, "arn:aws:s3:::b/env:/*/k"),
        ('"states"', "arn:aws:s3:::b/states/*/k"),
        ('""', "arn:aws:s3:::b/*/k"),
        ("var.prefix", "arn:aws:s3:::b/*/k"),
    ],
)
def test_workspace_key_prefix(store, prefix, workspaces):
    body = 'bucket = "b"\nkey = "k"' + (f"\nworkspace_key_prefix = {prefix}" if prefix else "")
    result = pol.generate_policy(store, hcl=backend(body))
    assert grants(result, "deployer-backend")["s3:GetObject"] == sorted(
        ["arn:aws:s3:::b/k", workspaces]
    )


def test_module_provider_assume_role_warns(store):
    from test_policy import plan

    doc = plan({"address": "aws_iam_role.r"})
    doc["configuration"]["provider_config"] = {
        "module.m:aws": {
            "name": "aws",
            "full_name": "registry.terraform.io/hashicorp/aws",
            "expressions": {"assume_role": [{"role_arn": {"constant_value": ROLE}}]},
        }
    }
    result = pol.generate_policy(store, plan_json=doc)
    assert any("provider module.m:aws" in w for w in result["warnings"])
    assert result["principals"]["provider"] == ["caller"]


def test_conditional_requirement_does_not_justify_unconditional_wide_grant():
    literal = pol.Grant("kms:Decrypt", {}, {"arn:aws:kms:us-east-1:1:key/known"})
    conditional = pol.Grant(
        "kms:Decrypt",
        {"StringLike": {"kms:ViaService": ["ec2.*.amazonaws.com"]}},
        {"arn:aws:kms:us-east-1:1:key/*"},
    )
    statements = coverage.parse_policies(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "kms:Decrypt",
                    "Resource": "arn:aws:kms:us-east-1:1:key/*",
                }
            ]
        }
    )
    justified = coverage._justifying_resources([literal, conditional])
    assert justified[0] == literal.resources
    result = coverage._evaluate(literal, statements, justified[0])
    assert "granted_on_broader_resources" in result

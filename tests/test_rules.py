"""Curated cross-service permission rules (rules.yaml, deppolicy-acr.19)."""

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from test_source_analysis import BASE, Adapter

from iac_deployer_policy.db import Operation, Phase
from iac_deployer_policy.ingest import terraform_schema
from iac_deployer_policy.ingest.aws import rules as r
from iac_deployer_policy.ingest.base import AttributeSpec, ResourceTypeSpec
from iac_deployer_policy.ingest.runner import ingest
from iac_deployer_policy.tools import explain_permission, get_resource_permissions

KMS_ACTIONS = {
    "kms:DescribeKey",
    "kms:CreateGrant",
    "kms:Decrypt",
    "kms:GenerateDataKey",
    "kms:GenerateDataKeyWithoutPlaintext",
    "kms:GenerateDataKeyPair",
}
CATALOG = KMS_ACTIONS | {
    "iam:PassRole",
    "iam:CreateServiceLinkedRole",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeSubnets",
    "ec2:DescribeVpcs",
}


def attr(path, *, optional=True, required=False, computed=False, block=False):
    return AttributeSpec(
        path, is_block=block, optional=optional, required=required, computed=computed
    )


TYPES = (
    ResourceTypeSpec("aws_ebs_volume", attributes=(attr("kms_key_id"), attr("size"))),
    ResourceTypeSpec(
        "aws_db_instance",
        attributes=(
            attr("kms_key_id"),
            attr("performance_insights_kms_key_id"),
            attr("monitoring_role_arn"),
            attr("kms_encrypted"),  # look-alike, must not match
        ),
    ),
    ResourceTypeSpec(
        "aws_lambda_function",
        attributes=(
            attr("role", optional=False, required=True),
            attr("vpc_config", block=True),
            attr("vpc_config.subnet_ids"),
            attr("durable_config", block=True),
            attr("durable_config.kms_key_arn"),
        ),
    ),
    ResourceTypeSpec("aws_kms_alias", attributes=(attr("target_key_arn"), attr("kms_key_id"))),
    ResourceTypeSpec("aws_iam_role_policy", attributes=(attr("role"),)),
    ResourceTypeSpec(
        "aws_s3_bucket", attributes=(attr("kms_key_arn", optional=False, computed=True),)
    ),
    ResourceTypeSpec("aws_ecs_service"),
    ResourceTypeSpec("aws_lb"),
    ResourceTypeSpec("aws_autoscaling_group"),
    ResourceTypeSpec("aws_rds_cluster"),
    ResourceTypeSpec("aws_instance", attributes=(attr("iam_instance_profile"),)),
    ResourceTypeSpec("aws_spot_instance_request", attributes=(attr("iam_instance_profile"),)),
    ResourceTypeSpec("aws_ebs_volume", "data_source", attributes=(attr("kms_key_id"),)),
)


def specs_for(specs, resource_type, operation=Operation.CREATE):
    return {
        (s.action, s.condition): s
        for s in specs
        if s.resource_type == resource_type and s.operation == operation
    }


@pytest.fixture(scope="module")
def expanded():
    return r.expand_rules(r.load_rules(), TYPES, CATALOG)


# -- loading ----------------------------------------------------------------------------


def test_packaged_rules_load():
    rules = r.load_rules()
    assert {rule.id for rule in rules.attribute_rules} >= {"kms-customer-managed-key", "pass-role"}
    assert rules.service_linked_roles


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("version: 2\n", "version"),
        ("version: 1\nresource_rules:\n  - id: x\n    operations: [create]\n", "actions"),
        (
            "version: 1\nresource_rules:\n  - id: x\n    operations: [deploy]\n"
            "    actions: [a:B]\n    resources: [r]\n    arguments: [a]\n",
            "deploy",
        ),
        (
            "version: 1\nattribute_rules:\n  - id: x\n    operations: [create]\n"
            "    actions: [a:B]\n",
            "leaf_pattern",
        ),
        (
            "version: 1\nattribute_rules:\n"
            "  - {id: x, operations: [create], actions: [a:B], leaf_pattern: y}\n"
            "  - {id: x, operations: [create], actions: [a:B], leaf_pattern: z}\n",
            "duplicate",
        ),
    ],
)
def test_malformed_rules(tmp_path, text, message):
    path = tmp_path / "rules.yaml"
    path.write_text(text)
    with pytest.raises(r.RulesError, match=message):
        r.load_rules(path)


# -- expansion ----------------------------------------------------------------------------


def test_kms_rule(expanded):
    specs, _ = expanded
    ebs = specs_for(specs, "aws_ebs_volume")
    assert {a for (a, c) in ebs} == KMS_ACTIONS - {"kms:GenerateDataKeyPair"}
    grant = ebs[("kms:CreateGrant", "kms_key_id")]
    assert (grant.resource_from, grant.source, grant.confidence) == ("kms_key_id", "rule", "medium")
    assert specs_for(specs, "aws_ebs_volume", Operation.UPDATE)
    assert not specs_for(specs, "aws_ebs_volume", Operation.READ)


def test_kms_rule_prefixed_and_nested_arguments(expanded):
    specs, _ = expanded
    db = specs_for(specs, "aws_db_instance")
    assert ("kms:Decrypt", "performance_insights_kms_key_id") in db
    assert ("kms:Decrypt", "kms_encrypted") not in db
    nested = specs_for(specs, "aws_lambda_function")[("kms:Decrypt", "durable_config")]
    assert nested.resource_from == "durable_config.kms_key_arn"


def test_exclusions(expanded):
    specs, _ = expanded
    assert not specs_for(specs, "aws_kms_alias")  # excluded resources
    assert not specs_for(specs, "aws_iam_role_policy")
    assert not specs_for(specs, "aws_s3_bucket")  # computed-only attribute
    assert not [s for s in specs if s.kind == "data_source"]


def test_pass_role_with_principal(expanded):
    specs, _ = expanded
    lam = specs_for(specs, "aws_lambda_function")[("iam:PassRole", "role")]
    assert lam.resource_from == "role"
    assert lam.policy_conditions == (("iam:PassedToService", ("lambda.amazonaws.com",)),)
    db = specs_for(specs, "aws_db_instance")[("iam:PassRole", "monitoring_role_arn")]
    assert db.policy_conditions == (("iam:PassedToService", ("monitoring.rds.amazonaws.com",)),)
    ec2 = specs_for(specs, "aws_instance")[("iam:PassRole", "iam_instance_profile")]
    assert ec2.policy_conditions == (("iam:PassedToService", ("ec2.amazonaws.com",)),)


def test_resource_rule_without_scope(expanded):
    specs, _ = expanded
    vpc = specs_for(specs, "aws_lambda_function")[("ec2:DescribeSubnets", "vpc_config")]
    assert vpc.resource_from is None


def test_service_linked_roles(expanded):
    specs, _ = expanded
    for name, service in [
        ("aws_ecs_service", "ecs.amazonaws.com"),
        ("aws_lb", "elasticloadbalancing.amazonaws.com"),
        ("aws_autoscaling_group", "autoscaling.amazonaws.com"),
        ("aws_rds_cluster", "rds.amazonaws.com"),
        ("aws_db_instance", "rds.amazonaws.com"),
    ]:
        slr = specs_for(specs, name)[("iam:CreateServiceLinkedRole", "")]
        assert slr.policy_conditions == (("iam:AWSServiceName", (service,)),)


def test_one_spec_per_key_merges_services():
    rules = replace(
        r.load_rules(),
        service_linked_roles=(
            ("a.amazonaws.com", ("aws_lb",)),
            ("b.amazonaws.com", ("aws_lb",)),
        ),
    )
    specs, _ = r.expand_rules(rules, TYPES, CATALOG)
    [slr] = [s for s in specs if s.resource_type == "aws_lb"]
    assert slr.policy_conditions == (
        ("iam:AWSServiceName", ("a.amazonaws.com", "b.amazonaws.com")),
    )


def test_wildcard_actions():
    rules = r.load_rules()
    kms = replace(rules.attribute_rules[0], actions=("kms:GenerateDataKey*",))
    specs, _ = r.expand_rules(
        replace(rules, attribute_rules=(kms,), resource_rules=(), service_linked_roles=()),
        TYPES,
        CATALOG,
    )
    assert {s.action for s in specs} == {
        "kms:GenerateDataKey",
        "kms:GenerateDataKeyWithoutPlaintext",
        "kms:GenerateDataKeyPair",
    }


def test_warnings_for_unmatched(expanded):
    _, warnings = expanded
    # The synthetic schema lacks most service-linked-role resources and rule resources.
    assert any("aws_launch_template not in the provider schema" in w for w in warnings)
    assert any("service-linked role eks.amazonaws.com" in w for w in warnings)
    _, warnings = r.expand_rules(r.load_rules(), TYPES, {"iam:PassRole"})
    assert any("kms-customer-managed-key: no actions in the catalog" in w for w in warnings)
    assert any("service-linked roles skipped" in w for w in warnings)


# -- ingest round trip ---------------------------------------------------------------------


@pytest.fixture
def ingested(empty_store):
    """BASE (fixture catalog) plus rule permissions. The fixture catalog has iam:PassRole
    but no KMS actions; the instance profile rule merges with RunInstances' PassRole."""
    types = tuple(
        replace(t, attributes=(attr("iam_instance_profile"),)) if t.name == "aws_instance" else t
        for t in BASE.resource_types
    )
    actions = {f"{s.prefix}:{a.name}" for s in BASE.catalog.services for a in s.actions}
    permissions, _ = r.expand_rules(r.load_rules(), types, actions)
    snapshot = replace(BASE, resource_types=types, permissions=permissions)
    ingest(empty_store, Adapter(snapshot))
    empty_store.snapshot = snapshot
    return empty_store


def test_rule_permissions_reingest_idempotent(ingested):
    before = [line for line in ingested.conn.iterdump() if "ingest_runs" not in line]
    assert not ingest(ingested, Adapter(ingested.snapshot)).changed
    assert [line for line in ingested.conn.iterdump() if "ingest_runs" not in line] == before


def test_rule_merges_into_derived_pass_role(ingested):
    [passrole] = [
        p
        for p in ingested.get_permissions("aws", "aws_instance", Operation.CREATE)
        if p.action == "iam:PassRole"
    ]
    assert passrole.condition == ""  # RunInstances needs it regardless
    assert passrole.sdk_calls == ("ec2.RunInstances",)
    assert passrole.resource_from == ("iam_instance_profile",)
    assert passrole.policy_conditions == (("iam:PassedToService", ("ec2.amazonaws.com",)),)
    assert passrole.sources == ("rule", "source_analysis")


def test_tools_show_scope(ingested):
    result = get_resource_permissions(ingested, "aws_instance", "apply", version="6.0.0")
    [entry] = [a for a in result["actions"] if a["action"] == "iam:PassRole"]
    assert entry["resource_from"] == ["iam_instance_profile"]
    assert entry["policy_conditions"] == {"iam:PassedToService": ["ec2.amazonaws.com"]}
    explained = explain_permission(ingested, "iam:PassRole", "aws_instance")
    create, update = explained["reasons"]
    assert (create["operation"], create["required"]) == ("create", True)
    assert create["resource_from"] == ["iam_instance_profile"]
    assert "rule" in create["sources"]
    assert (update["operation"], update["when_set"]) == (
        "update",
        [{"argument": "iam_instance_profile", "schema": ["attribute", "optional"]}],
    )


def test_rule_removed_on_reingest(ingested):
    snapshot = replace(ingested.snapshot, permissions=())
    result = ingest(ingested, Adapter(snapshot))
    # The PassRole row stays: the derived permission comes from SDK calls, not the row.
    assert result.permissions_removed == [
        "aws_instance create iam:PassRole [if iam_instance_profile]",
        "aws_instance update iam:PassRole [if iam_instance_profile]",
    ]
    plan = ingested.get_permissions("aws", "aws_instance", Phase.APPLY)
    [passrole] = [p for p in plan if p.action == "iam:PassRole"]
    assert passrole.resource_from == ()


# -- real schema (opt-in) -------------------------------------------------------------------


def test_rules_against_real_schema():
    """Every rule, resource and argument must exist in the real provider schema. Set
    DEPPOLICY_SCHEMA_JSON to a `terraform providers schema -json` output for hashicorp/aws."""
    path = os.environ.get("DEPPOLICY_SCHEMA_JSON")
    if not path:
        pytest.skip("set DEPPOLICY_SCHEMA_JSON to run")
    types = terraform_schema.parse_schema(
        json.loads(Path(path).read_text()), "registry.terraform.io/hashicorp/aws"
    )
    rules = r.load_rules()
    every_action = {
        a for rule in (*rules.attribute_rules, *rules.resource_rules) for a in rule.actions
    } | {r.SLR_ACTION}
    specs, warnings = r.expand_rules(rules, types, every_action)
    assert warnings == ()
    for name in ("aws_ebs_volume", "aws_db_instance", "aws_lambda_function"):
        assert specs_for(specs, name), name


def test_aws_owned_resources():
    rules = r.load_rules()
    assert rules.aws_owned_arns("ssm:GetParameter") == [
        "arn:${Partition}:ssm:${Region}::parameter/aws/service/*"
    ]
    assert rules.aws_owned_arns("ssm:PutParameter") == []

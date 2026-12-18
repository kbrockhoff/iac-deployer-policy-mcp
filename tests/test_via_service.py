"""kms:ViaService for rule-scoped KMS grants (deppolicy-acr.20)."""

from dataclasses import replace

import pytest
from test_rules import attr
from test_source_analysis import BASE, Adapter, call

from iac_deployer_policy import policy as pol
from iac_deployer_policy.db import Operation
from iac_deployer_policy.ingest.aws import rules as r
from iac_deployer_policy.ingest.base import (
    Catalog,
    CatalogAction,
    CatalogOperation,
    CatalogResourceType,
    CatalogService,
    ResourceTypeSpec,
)
from iac_deployer_policy.ingest.runner import ingest

KMS = CatalogService(
    prefix="kms",
    name="AWS KMS",
    resource_types=(
        CatalogResourceType("key", "arn:${Partition}:kms:${Region}:${Account}:key/${KeyId}"),
    ),
    actions=tuple(
        CatalogAction(name, access_level="Write", resource_types=(("key", False),))
        for name in (
            "CreateGrant",
            "Decrypt",
            "DescribeKey",
            "GenerateDataKey",
            "GenerateDataKeyWithoutPlaintext",
        )
    ),
    operations=(CatalogOperation("DescribeKey", ("kms:DescribeKey",)),),
)
KEY = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"


@pytest.fixture
def store(empty_store):
    types = (
        *BASE.resource_types,
        ResourceTypeSpec("aws_ebs_volume", attributes=(attr("kms_key_id"),)),
        # Looks up its key directly with kms:DescribeKey (provider SDK call).
        ResourceTypeSpec("aws_widget_with_lookup", attributes=(attr("kms_key_id"),)),
    )
    catalog = replace(BASE.catalog, services=(*BASE.catalog.services, KMS))
    actions = {f"{s.prefix}:{a.name}" for s in catalog.services for a in s.actions}
    rules = replace(
        r.load_rules(), kms_via_service=(("aws_ebs_*", "ec2"), ("aws_widget_*", "widget"))
    )
    permissions, _ = r.expand_rules(rules, types, actions)
    snapshot = replace(
        BASE,
        catalog=Catalog(services=catalog.services, sdk_packages=catalog.sdk_packages),
        resource_types=types,
        permissions=permissions,
        sdk_calls=(
            *BASE.sdk_calls,
            call("aws_widget_with_lookup", Operation.CREATE, "kms", "DescribeKey"),
        ),
    )
    ingest(empty_store, Adapter(snapshot))
    return empty_store


def kms_statements(result):
    return [
        s
        for p in result["policies"]
        for s in p["document"]["Statement"]
        if any(a.startswith("kms:") for a in s["Action"])
    ]


def plan_with_key(rtype, expression, after=None):
    from test_policy import plan

    return plan(
        {
            "address": f"{rtype}.x",
            "expressions": {"kms_key_id": expression},
            "after": after or {},
            "after_unknown": {} if after else {"kms_key_id": True},
        }
    )


def test_expansion_records_template():
    specs, _ = r.expand_rules(
        r.load_rules(),
        [ResourceTypeSpec("aws_ebs_volume", attributes=(attr("kms_key_id"),))],
        {"kms:Decrypt"},
    )
    assert {s.policy_conditions for s in specs} == {
        (("kms:ViaService", ("ec2.${Region}.amazonaws.com",)),)
    }


def test_unknown_key_with_region(store):
    doc = plan_with_key("aws_ebs_volume", {"references": ["aws_kms_key.k.arn"]})
    [statement] = kms_statements(pol.generate_policy(store, plan_json=doc, region="us-east-1"))
    assert statement["Condition"] == {
        "StringEquals": {"kms:ViaService": ["ec2.us-east-1.amazonaws.com"]}
    }


def test_unknown_key_without_region(store):
    doc = plan_with_key("aws_ebs_volume", {"references": ["aws_kms_key.k.arn"]})
    [statement] = kms_statements(pol.generate_policy(store, plan_json=doc))
    assert statement["Condition"] == {"StringLike": {"kms:ViaService": ["ec2.*.amazonaws.com"]}}


def test_known_key_needs_no_via_service(store):
    doc = plan_with_key("aws_ebs_volume", {"constant_value": KEY}, after={"kms_key_id": KEY})
    [statement] = kms_statements(pol.generate_policy(store, plan_json=doc, region="us-east-1"))
    assert statement["Resource"] == KEY
    assert "Condition" not in statement


def test_bare_types_are_unknown_targets(store):
    result = pol.generate_policy(store, resource_types=["aws_ebs_volume"], region="us-east-1")
    assert all("kms:ViaService" in str(s.get("Condition")) for s in kms_statements(result))


def test_direct_kms_calls_never_get_via_service(store):
    """The provider's own kms:DescribeKey (source analysis) must not be restricted to a
    service, or it would be denied; rule-only actions still are."""
    doc = plan_with_key("aws_widget_with_lookup", {"references": ["aws_kms_key.k.arn"]})
    statements = kms_statements(pol.generate_policy(store, plan_json=doc, region="us-east-1"))
    describe = [s for s in statements if "kms:DescribeKey" in s["Action"]]
    # Allowed without a condition (the direct call); the rule's update-time grant may also
    # appear under kms:ViaService, which is harmless alongside the unconditional grant.
    assert any("Condition" not in s for s in describe)
    grant = [s for s in statements if "kms:CreateGrant" in s["Action"]]
    assert grant[0]["Condition"] == {
        "StringEquals": {"kms:ViaService": ["widget.us-east-1.amazonaws.com"]}
    }


def test_get_resource_permissions_shows_template(store):
    from iac_deployer_policy.tools import get_resource_permissions

    result = get_resource_permissions(store, "aws_ebs_volume", "apply")
    [entry] = [a for a in result["actions"] if a["action"] == "kms:Decrypt"]
    assert entry["policy_conditions"] == {"kms:ViaService": ["ec2.${Region}.amazonaws.com"]}

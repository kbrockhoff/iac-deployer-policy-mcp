"""check_policy_coverage (deppolicy-acr.13)."""

import json

import pytest
from test_policy import ACCOUNT, ROLE_ARN, plan

from iac_deployer_policy import coverage as cov
from iac_deployer_policy import policy as pol

TYPES = ["aws_iam_role", "aws_s3_bucket", "aws_instance"]


@pytest.fixture
def store(policy_store):
    return policy_store


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def check(store, policy, **kwargs):
    kwargs.setdefault("resource_types", TYPES)
    return cov.check_policy_coverage(store, policy, **kwargs)


def statuses(result, key):
    return {r["action"] for r in result[key]}


# -- round trip and broad policies ---------------------------------------------------------


def test_generated_policy_is_sufficient_and_tight(store):
    generated = pol.generate_policy(store, resource_types=TYPES, account=ACCOUNT)
    result = check(store, [p["document"] for p in generated["policies"]], account=ACCOUNT)
    summary = result["summary"]
    assert summary["sufficient"] is True
    assert summary["covered"] == summary["required_grants"]
    assert (summary["excess_actions"], summary["over_scoped"]) == (0, 0)


def test_admin_policy_wildcard_expansion(store):
    result = check(store, doc(allow("*")))
    summary = result["summary"]
    assert summary["sufficient"] is True
    catalog = store.catalog_actions("aws")
    [pattern] = result["excess"]["patterns"]
    assert (pattern["pattern"], pattern["expands_to"]) == ("*", len(catalog))
    assert pattern["required"] + pattern["excess"] == len(catalog)
    assert summary["excess_actions"] == pattern["excess"]
    assert summary["over_scoped"] > 0  # required grants are allowed on "*", broader than needed


def test_service_wildcard_expansion(store):
    result = check(store, doc(allow("iam:*"), allow("s3:*"), allow("ec2:*")))
    patterns = {p["pattern"]: p for p in result["excess"]["patterns"]}
    # Every iam action in the (trimmed) fixture catalog is required: no excess to report.
    assert "iam:*" not in patterns
    s3 = patterns["s3:*"]
    assert s3["expands_to"] == len([a for a in store.catalog_actions("aws") if a.startswith("s3:")])
    assert s3["excess"] == s3["expands_to"] - s3["required"] > 0
    assert "s3:PutBucketTagging" in result["excess"]["actions"]  # not required by these types
    assert set(result["excess"]["by_service"]) <= {"s3", "ec2"}


def test_question_mark_and_case_insensitive_actions(store):
    result = check(
        store, doc(allow("IAM:getrol?")), resource_types=["aws_iam_role"], phases=["plan"]
    )
    assert result["summary"]["sufficient"] is True


# -- missing, partial, denied, conditional ----------------------------------------------------


def test_missing_actions(store):
    result = check(
        store, doc(allow(["iam:GetRole", "iam:CreateRole"])), resource_types=["aws_iam_role"]
    )
    assert statuses(result, "missing") == {"iam:TagRole"}
    [tag] = result["missing"]
    assert (tag["required"], tag["resource_types"], tag["phases"]) == (
        False,
        ["aws_iam_role"],
        ["apply"],
    )
    assert result["summary"]["sufficient"] is False


def test_power_user_style_not_action_misses_iam(store):
    result = check(store, doc({"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}))
    assert {"iam:GetRole", "iam:CreateRole", "iam:PassRole"} <= statuses(result, "missing")
    assert "s3:ListBucket" not in statuses(result, "missing")
    assert any("NotAction" in p.get("note", "") for p in result["excess"]["patterns"])


def test_resource_scoping_too_narrow(store):
    result = check(
        store,
        doc(allow("iam:*", f"arn:aws:iam::{ACCOUNT}:role/app-*")),
        resource_types=["aws_iam_role"],
        account=ACCOUNT,
    )
    # Required: any role in the account; allowed: only app-* roles.
    assert "iam:GetRole" in statuses(result, "missing")
    [get_role] = [r for r in result["missing"] if r["action"] == "iam:GetRole"]
    assert get_role["missing_resources"] == [f"arn:aws:iam::{ACCOUNT}:role/*"]


def test_name_prefix_requirement_met_by_prefix_policy(store):
    result = check(
        store,
        doc(allow("iam:*", f"arn:aws:iam::{ACCOUNT}:role/app-*")),
        resource_types=["aws_iam_role"],
        account=ACCOUNT,
        name_prefix="app-",
    )
    assert result["summary"]["sufficient"] is True


def test_partial_multi_resource(store):
    run = [
        r for r in check(store, doc(allow("*")))["over_scoped"] if r["action"] == "ec2:RunInstances"
    ]
    assert run  # RunInstances needs several resource types
    result = check(
        store,
        doc(
            allow("*", ["arn:aws:ec2:*:*:instance/*", "arn:aws:iam::*:role/*", "arn:aws:s3:::*"]),
            allow("ec2:Describe*"),
        ),
    )
    assert "ec2:RunInstances" in statuses(result, "partial")
    [partial] = [r for r in result["partial"] if r["action"] == "ec2:RunInstances"]
    assert "arn:aws:ec2:*:*:instance/*" not in partial["missing_resources"]
    assert partial["missing_resources"]


def test_explicit_deny(store):
    result = check(
        store,
        doc(allow("*"), {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"}),
    )
    assert statuses(result, "denied") == {"iam:PassRole"}
    assert result["denied"][0]["denied"][0]["denied_by"] == ["document1.statement2"]
    assert result["summary"]["sufficient"] is False


def test_deny_on_unrelated_resource_does_not_block(store):
    result = check(
        store,
        doc(allow("*"), {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::prod-*"}),
        name_prefix="dev-",
    )
    assert result["denied"] == []


def test_not_resource_deny(store):
    result = check(
        store,
        doc(
            allow("*"),
            {
                "Effect": "Deny",
                "Action": "iam:*",
                "NotResource": "arn:aws:iam::*:role/aws-service-role/*",
            },
        ),
        resource_types=["aws_instance"],
    )
    assert "iam:PassRole" in statuses(result, "denied")
    assert "iam:CreateServiceLinkedRole" not in statuses(result, "denied")


def test_conditional_allow(store):
    result = check(
        store,
        doc(allow("*", Condition={"StringEquals": {"aws:RequestedRegion": "us-east-1"}})),
        resource_types=["aws_iam_role"],
    )
    assert statuses(result, "conditional") == {"iam:GetRole", "iam:CreateRole", "iam:TagRole"}
    assert result["summary"]["sufficient"] is True  # conditional is not counted as missing


def test_condition_matching_requirement_counts_as_covered(store):
    passrole = allow(
        "iam:PassRole",
        "*",
        Condition={"StringEquals": {"iam:PassedToService": ["ec2.amazonaws.com"]}},
    )
    policy = doc(passrole, allow("ec2:*"), allow("iam:CreateServiceLinkedRole"))
    result = check(store, policy, resource_types=["aws_instance"])
    assert result["summary"]["sufficient"] is True
    assert "iam:PassRole" not in statuses(result, "conditional")


def test_over_scoped(store):
    result = check(store, doc(allow("iam:*")), resource_types=["aws_iam_role"], account=ACCOUNT)
    assert statuses(result, "over_scoped") == {"iam:GetRole", "iam:CreateRole", "iam:TagRole"}
    assert result["over_scoped"][0]["granted_on_broader_resources"] == ["document1.statement1: *"]


def test_plan_input(store):
    known = plan(
        {
            "address": "aws_instance.i",
            "expressions": {"iam_instance_profile": {"constant_value": ROLE_ARN}},
            "after": {"iam_instance_profile": ROLE_ARN},
        }
    )
    tight = doc(
        allow("ec2:*"),
        allow("iam:CreateServiceLinkedRole"),
        allow("iam:PassRole", ROLE_ARN),
    )
    assert check(store, tight, resource_types=[], plan_json=known)["summary"]["sufficient"]
    other = doc(
        allow("ec2:*"),
        allow("iam:CreateServiceLinkedRole"),
        allow("iam:PassRole", "arn:aws:iam::123456789012:role/other"),
    )
    result = check(store, other, resource_types=[], plan_json=known)
    assert statuses(result, "missing") == {"iam:PassRole"}


# -- inputs ------------------------------------------------------------------------------------


def test_policy_forms(store):
    single = doc(allow("*"))
    as_string = check(store, json.dumps(single))
    as_list = check(store, [single, json.dumps(doc(allow("s3:*")))])
    statement_object = check(store, {"Version": "2012-10-17", "Statement": allow("*")})
    for result in (as_string, as_list, statement_object):
        assert result["summary"]["sufficient"] is True


@pytest.mark.parametrize(
    ("policy", "message"),
    [
        ("{nope", "not JSON"),
        ({"Version": "2012-10-17"}, "no Statement"),
        (doc({"Effect": "Maybe", "Action": "*", "Resource": "*"}), "Effect"),
        (doc({"Effect": "Allow", "Resource": "*"}), "Action or NotAction"),
        (doc({"Effect": "Allow", "Action": "*"}), "Resource or NotResource"),
        (doc(), "no statements"),
    ],
)
def test_invalid_policies(store, policy, message):
    with pytest.raises(pol.PolicyInputError, match=message):
        check(store, policy)


def test_mcp_tool(store):
    from fastmcp.exceptions import ToolError
    from test_server import call

    result = call(
        store,
        "check_policy_coverage",
        policy_document=doc(allow(["iam:GetRole"])),
        resource_types=["aws_iam_role"],
    ).structured_content
    assert result["summary"]["missing"] == 2
    with pytest.raises(ToolError, match="no Statement"):
        call(store, "check_policy_coverage", policy_document={}, resource_types=["aws_iam_role"])


# -- exact wildcard containment and intersection (PR #1 review #1, #2) ------------------------


@pytest.mark.parametrize(
    ("pattern", "required", "covers"),
    [
        ("arn:aws:s3:::*", "arn:aws:s3:::app-*", True),
        ("arn:aws:s3:::app-*", "arn:aws:s3:::*", False),
        ("arn:aws:iam::1:role/app-?", "arn:aws:iam::1:role/app-*", False),  # review #1
        ("arn:aws:iam::1:role/app-*", "arn:aws:iam::1:role/app-?", True),
        ("arn:aws:iam::1:role/app-?", "arn:aws:iam::1:role/app-x", True),
        ("arn:aws:iam::1:role/app-x", "arn:aws:iam::1:role/app-?", False),
        ("*", "anything*", True),
        ("a*b*c", "a*bc", True),
        ("a*b", "a*b*", False),
    ],
)
def test_resource_containment(pattern, required, covers):
    assert cov._resource_covers(pattern, required) is covers


@pytest.mark.parametrize(
    ("a", "b", "overlap"),
    [
        ("arn:aws:iam::1:role/app-*", "arn:aws:iam::1:role/*-prod", True),  # review #2
        ("arn:aws:iam::1:role/app-*", "arn:aws:iam::1:role/web-*", False),
        ("a?c", "ab*", True),
        ("abc", "abd", False),
    ],
)
def test_resource_overlap(a, b, overlap):
    assert cov._resources_overlap(a, b) is overlap


def test_partially_overlapping_deny_is_a_denial(store):
    """A Deny on role/*-prod overlaps a requirement for role/app-* (app-web-prod)."""
    policy = doc(
        allow("iam:*", "arn:aws:iam::123456789012:role/*"),
        {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::123456789012:role/*-prod"},
    )
    result = check(
        store, policy, resource_types=["aws_iam_role"], account=ACCOUNT, name_prefix="app-"
    )
    assert "iam:GetRole" in statuses(result, "denied")
    assert result["summary"]["sufficient"] is False


def test_question_mark_policy_does_not_cover_star_requirement(store):
    policy = doc(allow("iam:*", "arn:aws:iam::123456789012:role/app-?"))
    result = check(
        store, policy, resource_types=["aws_iam_role"], account=ACCOUNT, name_prefix="app-"
    )
    assert "iam:GetRole" in statuses(result, "missing")


def test_wildcards_do_not_span_arn_segments():
    # An access point ARN and a bucket ARN cannot be the same ARN.
    assert not cov._resources_overlap("arn:aws:s3:*:*:accesspoint/*", "arn:aws:s3:::prod-*")
    assert cov._resource_covers("arn:aws:s3:*:*:*", "arn:aws:s3:us-east-1:1:accesspoint/x")
    assert not cov._resource_covers("arn:aws:s3:::*", "arn:aws:s3:*:*:accesspoint/*")

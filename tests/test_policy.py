"""generate_policy (deppolicy-acr.12)."""

import json
import re

import pytest

from iac_deployer_policy import policy as pol
from iac_deployer_policy.db import Operation
from iac_deployer_policy.db.models import LIFECYCLE_OPERATIONS, Phase
from iac_deployer_policy.ingest.aws import rules as r

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/app-instance"


@pytest.fixture
def store(policy_store):
    return policy_store


def statements(result, name=None):
    return [
        s
        for p in result["policies"]
        if name is None or p["name"] == name
        for s in p["document"]["Statement"]
    ]


def actions(result, name=None):
    return {a for s in statements(result, name) for a in s["Action"]}


def grant(result, action):
    [s] = [s for s in statements(result) if action in s["Action"]]
    return s


def plan(*changes, configuration=True):
    """A minimal `terraform show -json` document."""
    doc = {
        "format_version": "1.2",
        "resource_changes": [
            {
                "address": c["address"],
                "mode": c.get("mode", "managed"),
                "type": c["address"].removeprefix("data.").split(".")[0],
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "after": c.get("after", {}),
                    "after_unknown": c.get("after_unknown", {}),
                },
            }
            for c in changes
        ],
    }
    if configuration:
        doc["configuration"] = {
            "root_module": {
                "resources": [
                    {"address": c["address"].split("[")[0], "expressions": c.get("expressions", {})}
                    for c in changes
                ]
            }
        }
    return doc


# -- validity and determinism (acceptance) -------------------------------------------------


def assert_valid_iam(result, allow_wildcards=False):
    for p in result["policies"]:
        doc = p["document"]
        assert set(doc) == {"Version", "Statement"} and doc["Version"] == "2012-10-17"
        sids = [s["Sid"] for s in doc["Statement"]]
        assert len(sids) == len(set(sids)) and all(re.fullmatch(r"[A-Za-z0-9]+", x) for x in sids)
        assert p["size"] <= pol.MANAGED_POLICY_MAX_CHARS
        for s in doc["Statement"]:
            assert s["Effect"] == "Allow"
            assert s["Action"] == sorted(s["Action"]) and s["Action"]
            for a in s["Action"]:
                assert re.fullmatch(r"[a-z0-9-]+:[A-Za-z0-9*]+", a), a
                assert allow_wildcards or "*" not in a, a
            resources = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
            assert all(x == "*" or x.startswith("arn:") for x in resources)


def test_deterministic_and_valid(store):
    kwargs = {"resource_types": ["aws_s3_bucket", "aws_iam_role", "aws_instance"]}
    first = pol.generate_policy(store, **kwargs)
    second = pol.generate_policy(
        store, **{"resource_types": list(reversed(kwargs["resource_types"]))}
    )
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert_valid_iam(first)


def test_covers_all_phases_by_default(store):
    result = pol.generate_policy(store, resource_types=["aws_iam_role"])
    assert actions(result) == {"iam:GetRole", "iam:CreateRole", "iam:TagRole"}
    assert result["policies"][0]["phases"] == ["plan", "apply", "destroy"]


def test_separate_phases(store):
    result = pol.generate_policy(
        store, resource_types=["aws_iam_role", "aws_s3_bucket"], separate_phases=True
    )
    assert [p["name"] for p in result["policies"]] == [
        "deployer-plan",
        "deployer-apply",
        "deployer-destroy",
    ]
    assert actions(result, "deployer-plan") == {"iam:GetRole", "s3:ListBucket"}
    assert "iam:CreateRole" in actions(result, "deployer-apply")
    assert "iam:CreateRole" not in actions(result, "deployer-destroy")


def test_phase_subset(store):
    result = pol.generate_policy(store, resource_types=["aws_iam_role"], phases=["plan"])
    assert actions(result) == {"iam:GetRole"}
    assert LIFECYCLE_OPERATIONS[Phase.PLAN] == {Operation.READ}


# -- scoping ----------------------------------------------------------------------------------


def test_arn_patterns_scoped(store):
    result = pol.generate_policy(
        store,
        resource_types=["aws_s3_bucket", "aws_iam_role"],
        account=ACCOUNT,
        region="us-west-2",
        name_prefix="app-",
    )
    assert "arn:aws:s3:::app-*" in grant(result, "s3:ListBucket")["Resource"]
    assert grant(result, "iam:GetRole")["Resource"] == f"arn:aws:iam::{ACCOUNT}:role/app-*"


def test_unscoped_defaults_to_wildcards_in_arn(store):
    result = pol.generate_policy(store, resource_types=["aws_iam_role"])
    assert grant(result, "iam:GetRole")["Resource"] == "arn:aws:iam::*:role/*"


def test_name_prefix_not_applied_to_ids(store):
    result = pol.generate_policy(
        store,
        resource_types=["aws_instance"],
        account=ACCOUNT,
        region="us-east-1",
        name_prefix="app-",
    )
    run = grant(result, "ec2:RunInstances")["Resource"]
    assert f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/*" in run
    assert not any("instance/app-" in x for x in run)


def test_partition(store):
    result = pol.generate_policy(store, resource_types=["aws_iam_role"], partition="aws-us-gov")
    assert grant(result, "iam:GetRole")["Resource"].startswith("arn:aws-us-gov:iam::")


def test_service_linked_role(store):
    result = pol.generate_policy(store, resource_types=["aws_instance"], account=ACCOUNT)
    slr = grant(result, r.SLR_ACTION)
    assert slr["Resource"] == f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/*"
    assert slr["Condition"] == {"StringEquals": {"iam:AWSServiceName": ["spot.amazonaws.com"]}}


def test_pass_role_never_star_without_config(store):
    result = pol.generate_policy(store, resource_types=["aws_instance"])
    passrole = grant(result, "iam:PassRole")
    assert passrole["Resource"] != "*"
    assert passrole["Condition"] == {"StringEquals": {"iam:PassedToService": ["ec2.amazonaws.com"]}}
    [entry] = result["review"]
    assert entry["actions"] == ["iam:PassRole"]


def test_action_wildcards_only_when_requested(store):
    result = pol.generate_policy(store, resource_types=["aws_iam_role"], action_wildcards=True)
    assert actions(result) == {"iam:*"}
    assert_valid_iam(result, allow_wildcards=True)


# -- conditional actions ------------------------------------------------------------------------


def test_conditional_modes_for_bare_types(store):
    auto = pol.generate_policy(store, resource_types=["aws_iam_role"])
    none = pol.generate_policy(store, resource_types=["aws_iam_role"], include_conditional="none")
    assert "iam:TagRole" in actions(auto)
    assert "iam:TagRole" not in actions(none)


def test_plan_includes_only_configured_conditionals(store):
    untagged = plan({"address": "aws_iam_role.r", "expressions": {"name": {"constant_value": "x"}}})
    tagged = plan(
        {"address": "aws_iam_role.r", "expressions": {"tags": {"constant_value": {"a": "b"}}}}
    )
    assert "iam:TagRole" not in actions(pol.generate_policy(store, plan_json=untagged))
    assert "iam:TagRole" in actions(pol.generate_policy(store, plan_json=tagged))
    assert "iam:TagRole" in actions(
        pol.generate_policy(store, plan_json=untagged, include_conditional="all")
    )


def test_plan_known_arn_is_exact(store):
    doc = plan(
        {
            "address": "aws_instance.i[0]",
            "expressions": {"iam_instance_profile": {"constant_value": ROLE_ARN}},
            "after": {"iam_instance_profile": ROLE_ARN},
        }
    )
    result = pol.generate_policy(store, plan_json=doc)
    assert grant(result, "iam:PassRole")["Resource"] == ROLE_ARN
    assert result["review"] == []
    assert result["resource_types"][0]["addresses"] == ["aws_instance.i[0]"]


def test_plan_reference_is_reviewed(store):
    doc = plan(
        {
            "address": "aws_instance.i",
            "expressions": {"iam_instance_profile": {"references": ["aws_iam_instance_profile.p"]}},
            "after_unknown": {"iam_instance_profile": True},
        }
    )
    result = pol.generate_policy(store, plan_json=doc, account=ACCOUNT)
    assert grant(result, "iam:PassRole")["Resource"] == f"arn:aws:iam::{ACCOUNT}:role/*"
    [entry] = result["review"]
    assert "iam_instance_profile" in entry["reason"]
    assert entry["resource_types"] == ["aws_instance"]


def test_computed_values_without_configuration_are_not_set(store):
    """A computed attribute marked after_unknown must not trigger its conditional actions
    when the configuration does not set it."""
    doc = plan(
        {
            "address": "aws_iam_role.r",
            "expressions": {},
            "after_unknown": {"tags": True},
        }
    )
    assert "iam:TagRole" not in actions(pol.generate_policy(store, plan_json=doc))


def test_plan_without_configuration_is_conservative(store):
    doc = plan({"address": "aws_iam_role.r", "after_unknown": {"tags": True}}, configuration=False)
    assert "iam:TagRole" in actions(pol.generate_policy(store, plan_json=doc))


def test_plan_json_as_string_and_other_providers(store):
    doc = plan({"address": "aws_iam_role.r"})
    doc["resource_changes"].append(
        {
            "address": "random_id.x",
            "type": "random_id",
            "provider_name": "registry.terraform.io/hashicorp/random",
            "change": {"after": {}},
        }
    )
    result = pol.generate_policy(store, plan_json=json.dumps(doc))
    assert (
        "random_id.x: provider registry.terraform.io/hashicorp/random skipped"
        in (result["warnings"])
    )
    assert any("omits ephemeral resources" in w for w in result["warnings"])
    assert "iam:GetRole" in actions(result)


def test_hcl(store):
    hcl = f'''
    resource "aws_instance" "web" {{
      iam_instance_profile = "{ROLE_ARN}"
    }}
    resource "aws_iam_role" "r" {{
      name = "app"
    }}
    data "aws_s3_bucket" "b" {{
      bucket = "x"
    }}
    '''
    result = pol.generate_policy(store, hcl=hcl)
    assert sorted(t["resource_type"] for t in result["resource_types"]) == [
        "aws_iam_role",
        "aws_instance",
        "data.aws_s3_bucket",
    ]
    assert grant(result, "iam:PassRole")["Resource"] == ROLE_ARN
    assert "iam:TagRole" not in actions(result)  # role has no tags


# -- size limit -------------------------------------------------------------------------------


def test_documents_split_at_size_limit(store, monkeypatch):
    monkeypatch.setattr(pol, "MANAGED_POLICY_MAX_CHARS", 1500)
    result = pol.generate_policy(
        store, resource_types=["aws_s3_bucket", "aws_iam_role", "aws_instance"]
    )
    assert len(result["policies"]) > 1
    assert [p["name"] for p in result["policies"]][:2] == ["deployer-1", "deployer-2"]
    assert_valid_iam(result)
    assert result["warnings"] == []
    monkeypatch.setattr(pol, "MANAGED_POLICY_MAX_CHARS", 6144)
    single = pol.generate_policy(
        store, resource_types=["aws_s3_bucket", "aws_iam_role", "aws_instance"]
    )
    assert actions(result) == actions(single)


# -- errors ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({}, "give resource_types"),
        ({"resource_types": ["aws_nope"]}, "none of the resource types"),
        ({"resource_types": ["aws_iam_role"], "account": "123"}, "12-digit"),
        ({"resource_types": ["aws_iam_role"], "phases": ["deploy"]}, "phases"),
        ({"resource_types": ["aws_iam_role"], "provider": "google"}, "provider"),
        ({"resource_types": ["aws_iam_role"], "version": "6"}, "X.Y.Z"),
        ({"plan_json": "{not json"}, "not JSON"),
        ({"plan_json": {"format_version": "1"}}, "resource_changes"),
        ({"hcl": 'resource "x" {'}, "cannot parse HCL"),
    ],
)
def test_errors(store, kwargs, message):
    with pytest.raises(pol.PolicyInputError, match=message):
        pol.generate_policy(store, **kwargs)


def test_unknown_types_listed(store):
    result = pol.generate_policy(store, resource_types=["aws_iam_role", "aws_nope"])
    assert result["unknown_resource_types"] == ["aws_nope"]


def test_mcp_tool(store):
    from test_server import call

    result = call(
        store,
        "generate_policy",
        resource_types=["aws_iam_role"],
        separate_phases=True,
        account=ACCOUNT,
    ).structured_content
    assert [p["name"] for p in result["policies"]] == [
        "deployer-plan",
        "deployer-apply",
        "deployer-destroy",
    ]
    from fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="give resource_types"):
        call(store, "generate_policy")


def test_unsplittable_statement_warns(store, monkeypatch):
    monkeypatch.setattr(pol, "MANAGED_POLICY_MAX_CHARS", 60)
    result = pol.generate_policy(store, resource_types=["aws_iam_role"])
    assert any("cannot be split" in w for w in result["warnings"])


def test_role_policy_quota_warning(store, monkeypatch):
    monkeypatch.setattr(pol, "MANAGED_POLICY_MAX_CHARS", 400)
    monkeypatch.setattr(pol, "ROLE_MANAGED_POLICY_QUOTA", 2)
    result = pol.generate_policy(store, resource_types=["aws_s3_bucket", "aws_instance"])
    assert len(result["policies"]) > 2
    assert any("managed policies per role" in w for w in result["warnings"])


def test_plan_includes_data_sources_read_at_plan_time(store):
    """terraform show -json omits data sources read during planning from
    resource_changes; they must still be covered (found by the live benchmark)."""
    doc = plan({"address": "aws_iam_role.r"})
    doc["configuration"]["root_module"]["resources"].append(
        {
            "address": "data.aws_s3_bucket.b",
            "mode": "data",
            "type": "aws_s3_bucket",
            "expressions": {"bucket": {"constant_value": "x"}},
        }
    )
    doc["configuration"]["root_module"]["module_calls"] = {
        "net": {
            "module": {
                "resources": [
                    {"address": "data.aws_s3_bucket.m", "mode": "data", "type": "aws_s3_bucket"},
                    {"address": "data.random_id.x", "mode": "data", "type": "random_id"},
                ]
            }
        }
    }
    doc["prior_state"] = {
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "data.aws_s3_bucket.b",
                        "mode": "data",
                        "type": "aws_s3_bucket",
                        "values": {"bucket": "x"},
                    }
                ]
            }
        }
    }
    result = pol.generate_policy(store, plan_json=doc)
    [data] = [t for t in result["resource_types"] if t["resource_type"] == "data.aws_s3_bucket"]
    assert data["addresses"] == ["data.aws_s3_bucket.b", "module.net.data.aws_s3_bucket.m"]
    assert "s3:ListBucket" in actions(result)
    assert result["unknown_resource_types"] == []


# -- PR #1 review fixes ---------------------------------------------------------------------------


def change(address, actions, *, expressions=None, after=None, before=None, after_unknown=None):
    doc = plan(
        {
            "address": address,
            "expressions": expressions or {},
            "after": after or {},
            "after_unknown": after_unknown or {},
        }
    )
    rc = doc["resource_changes"][0]
    rc["change"]["actions"] = actions
    if before is not None:
        rc["change"]["before"] = before
    return doc


def test_plan_deletions_need_delete_in_apply(store):
    """Review #6: a replacement deletes during apply."""
    doc = change("aws_iam_role.r", ["delete", "create"])
    apply_only = pol.generate_policy(store, plan_json=doc, phases=["apply"])
    assert "s3:ListBucket" not in actions(apply_only)  # sanity: only the role is involved
    delete_actions = {
        p.action for p in store.get_permissions("aws", "aws_iam_role", Operation.DELETE)
    }
    update_only = pol.generate_policy(
        store, plan_json=change("aws_iam_role.r", ["update"]), phases=["apply"]
    )
    assert delete_actions <= actions(apply_only) | {"iam:GetRole"}
    assert actions(apply_only) >= actions(update_only)


def test_removed_argument_keeps_cleanup_permissions(store):
    """Review #7: removing tags in an update still needs the untag call."""
    doc = change("aws_iam_role.r", ["update"], before={"tags": {"a": "b"}})
    assert "iam:TagRole" in actions(pol.generate_policy(store, plan_json=doc))
    unchanged = change("aws_iam_role.r", ["update"], before={"tags": {}})
    assert "iam:TagRole" not in actions(pol.generate_policy(store, plan_json=unchanged))


def test_default_tags_count_as_tags(store):
    """Review #8: provider default_tags only show up in the planned tags_all."""
    doc = change("aws_iam_role.r", ["create"], after={"tags_all": {"Team": "platform"}})
    assert "iam:TagRole" in actions(pol.generate_policy(store, plan_json=doc))


def test_every_target_is_scoped(store):
    """Review #9: several known targets are all granted, an unknown one is reviewed."""
    other = "arn:aws:iam::123456789012:role/second"
    known = change(
        "aws_instance.i",
        ["create"],
        expressions={"iam_instance_profile": {"constant_value": "x"}},
        after={"iam_instance_profile": [ROLE_ARN, other]},
    )
    passrole = grant(pol.generate_policy(store, plan_json=known), "iam:PassRole")
    assert passrole["Resource"] == sorted([ROLE_ARN, other])
    mixed = change(
        "aws_instance.i",
        ["create"],
        expressions={"iam_instance_profile": {"constant_value": "x"}},
        after={"iam_instance_profile": [ROLE_ARN, "a-profile-name"]},
    )
    result = pol.generate_policy(store, plan_json=mixed, account=ACCOUNT)
    assert set(grant(result, "iam:PassRole")["Resource"]) == {
        ROLE_ARN,
        f"arn:aws:iam::{ACCOUNT}:role/*",
    }
    assert result["review"]


def test_non_role_arn_is_not_a_passrole_target(store):
    """Review #5: an instance profile ARN cannot authorize passing its role."""
    profile = f"arn:aws:iam::{ACCOUNT}:instance-profile/app"
    doc = change(
        "aws_instance.i",
        ["create"],
        expressions={"iam_instance_profile": {"constant_value": profile}},
        after={"iam_instance_profile": profile},
    )
    result = pol.generate_policy(store, plan_json=doc, account=ACCOUNT)
    resources = grant(result, "iam:PassRole")["Resource"]
    assert profile not in (resources if isinstance(resources, list) else [resources])
    assert result["review"][0]["actions"] == ["iam:PassRole"]


# -- plan_path / hcl_dir (deppolicy-cio.1) ----------------------------------------------------


def test_plan_path_matches_inline_plan(store, tmp_path):
    doc = plan(
        {
            "address": "aws_instance.i",
            "expressions": {"iam_instance_profile": {"constant_value": ROLE_ARN}},
            "after": {"iam_instance_profile": ROLE_ARN},
        }
    )
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(doc))
    assert pol.generate_policy(store, plan_path=str(path)) == pol.generate_policy(
        store, plan_json=doc
    )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"plan_path": "missing.json"}, "is not a file"),
        ({"plan_json": {}, "plan_path": "x.json"}, "not both"),
        ({"hcl": "", "hcl_dir": "."}, None),  # empty hcl is ignored
        ({"hcl": "x = 1", "hcl_dir": "."}, "not both"),
        ({"hcl_dir": "missing"}, "is not a directory"),
    ],
)
def test_path_input_errors(store, tmp_path, monkeypatch, options, message):
    monkeypatch.chdir(tmp_path)
    if message is None:
        with pytest.raises(pol.PolicyInputError, match="give resource_types"):
            pol.generate_policy(store, **options)
        return
    with pytest.raises(pol.PolicyInputError, match=message):
        pol.generate_policy(store, **options)


def test_plan_path_not_json(store, tmp_path):
    path = tmp_path / "plan.json"
    path.write_text("not json")
    with pytest.raises(pol.PolicyInputError, match="is not a JSON plan"):
        pol.generate_policy(store, plan_path=str(path))


def test_hcl_dir_follows_local_modules(store, tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_iam_role" "r" {\n  name = "app"\n}\n'
        'module "net" {\n  source = "./modules/net"\n}\n'
        'module "remote" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
    )
    (tmp_path / "modules" / "net").mkdir(parents=True)
    (tmp_path / "modules" / "net" / "main.tf").write_text(
        'data "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
        'module "back" {\n  source = "../.."\n}\n'  # cycle back to the root
    )
    result = pol.generate_policy(store, hcl_dir=str(tmp_path))
    assert sorted(t["resource_type"] for t in result["resource_types"]) == [
        "aws_iam_role",
        "data.aws_s3_bucket",
    ]
    assert [w for w in result["warnings"] if "not a local directory" in w] == [
        "module.remote: source terraform-aws-modules/vpc/aws is not a local directory "
        "and was not read; pass plan_path to cover it"
    ]


def test_hcl_dir_parse_error_names_file(store, tmp_path):
    (tmp_path / "bad.tf").write_text('resource "aws_iam_role" {')
    with pytest.raises(pol.PolicyInputError, match=r"bad\.tf"):
        pol.generate_policy(store, hcl_dir=str(tmp_path))


@pytest.mark.parametrize("as_dir", [False, True])
def test_hcl_with_plan_adds_only_planless_blocks(store, tmp_path, as_dir):
    """The plan's resolved values must not be widened by the same resources' unevaluated
    HCL; HCL only adds what a plan cannot contain (ephemeral, list, action blocks)."""
    doc = plan(
        {
            "address": "aws_instance.i",
            "expressions": {"iam_instance_profile": {"constant_value": ROLE_ARN}},
            "after": {"iam_instance_profile": ROLE_ARN},
        }
    )
    hcl = (
        'resource "aws_instance" "i" {\n'
        "  iam_instance_profile = aws_iam_instance_profile.p.name\n}\n"
        'resource "aws_iam_role" "only_in_hcl" {\n  name = "x"\n}\n'
        'module "remote" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
    )
    if as_dir:
        (tmp_path / "main.tf").write_text(hcl)
        result = pol.generate_policy(store, plan_json=doc, hcl_dir=str(tmp_path))
    else:
        result = pol.generate_policy(store, plan_json=doc, hcl=hcl)
    assert grant(result, "iam:PassRole")["Resource"] == ROLE_ARN
    assert result["review"] == []
    assert [t["resource_type"] for t in result["resource_types"]] == ["aws_instance"]
    assert not any("omits ephemeral" in w for w in result["warnings"])
    remote = [w for w in result["warnings"] if "not a local" in w]
    assert remote == (
        [
            "module.remote: source terraform-aws-modules/vpc/aws is not a local directory; "
            "its ephemeral, list and action blocks (not in plans) were not read; pass them "
            "as resource_types"
        ]
        if as_dir
        else []  # inline hcl does not follow module calls
    )


# -- tagging scope (deppolicy-mwp) ------------------------------------------------------------


def _perm(action, *arns):
    return pol.Permission(action, Operation.CREATE, "", tuple(arns), (), ("source_analysis",))


def test_tagging_actions_scoped_to_the_resource_types_own_arns():
    volume = "arn:${Partition}:ec2:${Region}:${Account}:volume/${VolumeId}"
    instance = "arn:${Partition}:ec2:${Region}:${Account}:instance/${InstanceId}"
    every = [f"arn:${{Partition}}:ec2:${{Region}}:${{Account}}:thing{i}/x" for i in range(100)]
    perms = [
        _perm("ec2:CreateVolume", volume),
        _perm("ec2:DescribeVolumes", "*"),
        _perm("ec2:CreateTags", *every, volume, instance),
        _perm("ec2:DescribeTags", "*"),
    ]
    narrowed = {p.action: p.arn_patterns for p in pol._narrow_tagging(perms)}
    assert narrowed["ec2:CreateTags"] == (volume,)
    assert narrowed["ec2:DescribeTags"] == ("*",)
    assert narrowed["ec2:CreateVolume"] == (volume,)


def test_tagging_kept_whole_without_overlap():
    tags = _perm("ec2:CreateTags", "arn:a/1", "arn:a/2")
    assert pol._narrow_tagging([tags, _perm("ec2:Describe", "*")])[0] == tags


def test_hcl_dir_addresses_keep_module_prefixes(store, tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_iam_role" "r" {\n  name = "root"\n}\n'
        'module "a" {\n  source = "./mod"\n}\n'
        'module "b" {\n  source = "./mod"\n}\n'
    )
    (tmp_path / "mod").mkdir()
    (tmp_path / "mod" / "main.tf").write_text(
        'resource "aws_iam_role" "r" {\n  name = "child"\n}\n'
        'module "loop" {\n  source = "../"\n}\n'  # cycle back to the root
    )
    result = pol.generate_policy(store, hcl_dir=str(tmp_path))
    [role] = [t for t in result["resource_types"] if t["resource_type"] == "aws_iam_role"]
    assert role["addresses"] == [
        "aws_iam_role.r",
        "module.a.aws_iam_role.r",
        "module.b.aws_iam_role.r",
    ]

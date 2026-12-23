"""hashicorp/awscc: CloudFormation handler permissions and the awscc ingest adapter."""

from pathlib import Path

import pytest

import iac_deployer_policy.ingest.awscc as awscc
from iac_deployer_policy.db import Operation, Phase, Version
from iac_deployer_policy.ingest.awscc.handlers import parse_handler_permissions
from iac_deployer_policy.ingest.base import (
    AttributeSpec,
    Catalog,
    CatalogAction,
    CatalogOperation,
    CatalogResourceType,
    CatalogSdkMethod,
    CatalogService,
    Release,
    ResourceTypeSpec,
)
from iac_deployer_policy.ingest.registry import ADAPTERS, get_adapter
from iac_deployer_policy.ingest.runner import ingest
from iac_deployer_policy.policy import generate_policy

SOURCE = "registry.terraform.io/hashicorp/awscc"
V1 = Version(1, 70, 0)
SCHEMA = "internal/service/cloudformation/schemas/AWS_Widget_Widget.json"


def _cc_operation(name: str) -> CatalogOperation:
    # The catalog maps Cloud Control operations to cloudformation:<Op> plus iam:PassRole
    # (needed only when a RoleArn is passed).
    method = CatalogSdkMethod("Boto3", "cloudcontrol", name)
    return CatalogOperation(name, (f"cloudformation:{name}", "iam:PassRole"), (method,))


CC_OPS = (
    "CreateResource",
    "GetResource",
    "UpdateResource",
    "DeleteResource",
    "ListResources",
)

CATALOG = Catalog(
    services=(
        CatalogService(
            prefix="cloudformation",
            name="AWS CloudFormation",
            actions=tuple(
                CatalogAction(op, access_level="Write" if "Resource" in op else "Read")
                for op in (*CC_OPS, "GetResourceRequestStatus")
            ),
            operations=(
                *(_cc_operation(op) for op in CC_OPS),
                CatalogOperation(
                    "GetResourceRequestStatus",
                    ("cloudformation:GetResourceRequestStatus",),
                    (CatalogSdkMethod("Boto3", "cloudcontrol", "get_resource_request_status"),),
                ),
            ),
        ),
        CatalogService(
            prefix="iam",
            name="AWS IAM",
            resource_types=(
                CatalogResourceType("role", "arn:${Partition}:iam::${Account}:role/${RoleName}"),
            ),
            actions=(CatalogAction("PassRole", "Write", resource_types=(("role", True),)),),
        ),
        CatalogService(
            prefix="widget",
            name="Widgets",
            actions=(
                CatalogAction("CreateWidget", "Write"),
                CatalogAction("GetWidget", "Read"),
                CatalogAction("UpdateWidget", "Write"),
                CatalogAction("DeleteWidget", "Write"),
                CatalogAction("ListWidgets", "List"),
                CatalogAction("TagResource", "Tagging"),
                CatalogAction("UntagResource", "Tagging"),
                CatalogAction("ListTagsForResource", "Read"),
            ),
        ),
        CatalogService(
            prefix="ec2",
            name="EC2",
            actions=(
                CatalogAction("DescribeSubnets", "List"),
                CatalogAction("DescribeVpcs", "List"),
                CatalogAction("CreateVpc", "Write"),
            ),
        ),
    )
)


def _attr(path, **kw):
    kw.setdefault("optional", True)
    return AttributeSpec(path, **kw)


RESOURCE_TYPES = (
    ResourceTypeSpec(
        "awscc_widget_widget",
        "resource",
        (
            _attr("widget_name"),
            _attr("tags", is_block=False),
            _attr("role_arn"),
            _attr("logging"),
            _attr("logging.delivery_role"),
            _attr("arn", optional=False, computed=True),
        ),
    ),
    ResourceTypeSpec("awscc_widget_widget", "data_source", (_attr("id", required=True),)),
    ResourceTypeSpec("awscc_widget_widgets", "data_source", (_attr("ids", computed=True),)),
)

CLOUDFORMATION = {
    "type_name": "AWS::Widget::Widget",
    "schema": SCHEMA,
    "handlers": {
        "create": [
            "WIDGET:createwidget",  # casing differs from the catalog
            "iam:PassRole",
            "widget:GetWidget",
            "widget:TagResource",
        ],
        "read": ["widget:GetWidget", "widget:ListTagsForResource", "widget:TagResource"],
        "update": ["widget:TagResource", "widget:UntagResource", "widget:UpdateWidget"],
        "delete": ["widget:DeleteWidget", "widget:Unknown"],
        "list": ["ec2:Describe*", "s3:*", "widget:ListWidgets", "ec2:Nothing*"],
    },
    "tagging_permissions": [
        "widget:ListTagsForResource",
        "widget:TagResource",
        "widget:UntagResource",
    ],
    "tag_attribute": "tags",
}


def _call(op, *, confidence="high"):
    return {
        "package": "cloudcontrol",
        "operation": op,
        "condition": "",
        "sites": [f"internal/generic/resource.go:1 via {op}"],
        "confidence": confidence,
    }


DOCUMENT = {
    "schema_version": 1,
    "provider": SOURCE,
    "version": str(V1),
    "resource_types": [
        {
            "kind": "resource",
            "name": "awscc_widget_widget",
            "service": "widget",
            "framework": "framework",
            "tagged": False,
            "operations": {
                "create": [
                    _call("CreateResource"),
                    _call("GetResource"),
                    _call("GetResourceRequestStatus"),
                ],
                "read": [_call("GetResource")],
                "update": [
                    _call("GetResource"),
                    _call("GetResourceRequestStatus"),
                    _call("UpdateResource"),
                ],
                "delete": [_call("DeleteResource"), _call("GetResourceRequestStatus")],
            },
            "cloudformation": CLOUDFORMATION,
            "handlers": {
                "create": ["create", "read"],
                "read": ["read"],
                "update": ["read", "update"],
                "delete": ["delete"],
            },
        },
        {
            "kind": "data_source",
            "name": "awscc_widget_widget",
            "service": "widget",
            "framework": "framework",
            "tagged": False,
            "operations": {"read": [_call("GetResource")]},
            "cloudformation": CLOUDFORMATION,
            "handlers": {"read": ["read"]},
        },
        {
            "kind": "data_source",
            "name": "awscc_widget_widgets",
            "service": "widget",
            "framework": "framework",
            "tagged": False,
            "operations": {"read": [_call("ListResources")]},
            "cloudformation": CLOUDFORMATION,
            "handlers": {"read": ["list"]},
        },
        {
            # Not in the provider schema: skipped (parse_sdk_calls warns about it).
            "kind": "resource",
            "name": "awscc_widget_gone",
            "service": "widget",
            "framework": "framework",
            "operations": {"read": [_call("GetResource")]},
            "cloudformation": CLOUDFORMATION,
            "handlers": {"read": ["read"]},
        },
    ],
}


def _specs():
    specs, warnings, _ = parse_handler_permissions(DOCUMENT, RESOURCE_TYPES, CATALOG.services)
    return specs, warnings


def _by(specs, kind="resource", name="awscc_widget_widget"):
    """{(operation, action): condition} plus {(operation, action): {(detail, confidence)}}."""
    conditions, origins = {}, {}
    for s in specs:
        if (s.kind, s.resource_type) != (kind, name):
            continue
        key = (str(s.operation), s.action)
        assert conditions.setdefault(key, s.condition) == s.condition
        origins.setdefault(key, set()).add((s.detail.rsplit("#", 1)[1], s.confidence))
    return conditions, origins


def test_operations_get_the_permissions_of_the_handlers_they_invoke():
    specs, _ = _specs()
    conditions, origins = _by(specs)
    assert {a for op, a in conditions if op == "read"} == {
        "widget:GetWidget",
        "widget:ListTagsForResource",
        "widget:TagResource",
    }
    # Create invokes the create and read handlers.
    assert {a for op, a in conditions if op == "create"} == {
        "iam:PassRole",
        "widget:CreateWidget",
        "widget:GetWidget",
        "widget:ListTagsForResource",
        "widget:TagResource",
    }
    assert origins[("create", "widget:GetWidget")] == {
        ("handlers.create", "high"),
        ("handlers.read", "high"),
    }
    assert {s.source for s in specs} == {"cfn_schema"}
    assert all(s.detail.startswith(SCHEMA + "#handlers.") for s in specs)
    # The type missing from the schema is skipped.
    assert not [s for s in specs if s.resource_type == "awscc_widget_gone"]


def test_action_names_are_matched_case_insensitively():
    conditions, _ = _by(_specs()[0])
    assert ("create", "widget:CreateWidget") in conditions


def test_tagging_actions_are_conditional_on_tags_in_create_and_update_only():
    conditions, _ = _by(_specs()[0])
    assert conditions[("update", "widget:TagResource")] == ""  # also in the read handler
    assert conditions[("update", "widget:UntagResource")] == "tags"
    assert conditions[("read", "widget:TagResource")] == ""
    # ListTagsForResource is in tagging.permissions but is not a Tagging action.
    assert conditions[("read", "widget:ListTagsForResource")] == ""
    # Create: the read handler needs TagResource unconditionally, so the union does too.
    assert conditions[("create", "widget:TagResource")] == ""


def test_pass_role_is_conditional_on_and_scoped_to_role_arguments():
    specs, _ = _specs()
    (spec,) = [s for s in specs if s.action == "iam:PassRole"]
    # Nested role arguments make the top-level block the condition.
    assert spec.condition == "logging,role_arn"
    assert spec.resource_from == "logging.delivery_role,role_arn"


def test_wildcards_are_expanded_and_bad_entries_warned_once():
    specs, warnings = _specs()
    conditions, origins = _by(specs, "data_source", "awscc_widget_widgets")
    assert set(conditions) == {
        ("read", "ec2:DescribeSubnets"),
        ("read", "ec2:DescribeVpcs"),
        ("read", "widget:ListWidgets"),
    }
    assert origins[("read", "ec2:DescribeVpcs")] == {("handlers.list", "medium")}
    assert origins[("read", "widget:ListWidgets")] == {("handlers.list", "high")}
    assert warnings == (
        "handler permission ec2:Nothing*: matches no catalog action (AWS::Widget::Widget)",
        "handler permission s3:*: grants the whole service (not expanded) (AWS::Widget::Widget)",
        "handler permission widget:Unknown: not in the action catalog (AWS::Widget::Widget)",
    )


def test_warnings_list_at_most_three_types():
    rts = [dict(rt) for rt in DOCUMENT["resource_types"][:1]]
    types = []
    for i in range(5):
        cf = {**CLOUDFORMATION, "type_name": f"AWS::Widget::W{i}", "handlers": {"read": ["x:Y"]}}
        rts.append({**rts[0], "name": f"awscc_widget_w{i}", "cloudformation": cf})
        types.append(ResourceTypeSpec(f"awscc_widget_w{i}", "resource"))
    _, warnings, _ = parse_handler_permissions(
        {**DOCUMENT, "resource_types": rts[1:]}, types, CATALOG.services
    )
    assert warnings == (
        "handler permission x:Y: not in the action catalog "
        "(AWS::Widget::W0, AWS::Widget::W1, AWS::Widget::W2 and 2 more)",
    )


def test_curated_overrides_rename_and_ignore():
    from iac_deployer_policy.ingest.awscc.handlers import Overrides

    overrides = Overrides(
        {
            "renames": {
                "widget:unknown": ["widget:DeleteWidget", "ec2:DescribeVpcs"],
                "widget:Bogus": ["widget:NotInCatalog"],
            },
            "ignore": {"internal": ["ec2:Nothing*", "x:*"]},
        }
    )
    rts = [dict(rt) for rt in DOCUMENT["resource_types"]]
    rts[0] = {
        **rts[0],
        "cloudformation": {
            **CLOUDFORMATION,
            "handlers": {**CLOUDFORMATION["handlers"], "read": ["widget:Bogus", "X:Y"]},
        },
    }
    specs, warnings, _ = parse_handler_permissions(
        {**DOCUMENT, "resource_types": rts}, RESOURCE_TYPES, CATALOG.services, overrides
    )
    _, origins = _by(specs)
    # widget:Unknown (delete handler) became the two curated targets, medium confidence.
    assert origins[("delete", "ec2:DescribeVpcs")] == {
        ("handlers.delete (listed as widget:Unknown)", "medium")
    }
    # widget:DeleteWidget is also listed as itself: the high-confidence origin wins.
    assert origins[("delete", "widget:DeleteWidget")] == {("handlers.delete", "high")}
    assert warnings == (
        "handler permission s3:*: grants the whole service (not expanded) (AWS::Widget::Widget)",
        "handler permission widget:Bogus: curated rename target not in the action catalog "
        "(AWS::Widget::Widget)",
    )


GADGETS = ResourceTypeSpec("awscc_widget_gadgets", "data_source", (_attr("ids", computed=True),))


def _gadgets(**cloudformation):
    """A plural data source whose type's bundled schema has no list handler."""
    return {
        "kind": "data_source",
        "name": "awscc_widget_gadgets",
        "service": "widget",
        "framework": "framework",
        "operations": {"read": [_call("ListResources")]},
        "unanalysed": ["read: AWS::Widget::Gadget has no list handler in ..."],
        "cloudformation": {
            "type_name": "AWS::Widget::Gadget",
            "schema": "internal/service/cloudformation/schemas/AWS_Widget_Gadget.json",
            **cloudformation,
        },
        "missing_handlers": {"read": ["list"]},
    }


def _parse_gadgets(overrides=None, **cloudformation):
    from iac_deployer_policy.ingest.awscc.handlers import Overrides

    document = {**DOCUMENT, "resource_types": [_gadgets(**cloudformation)]}
    return parse_handler_permissions(
        document, (*RESOURCE_TYPES, GADGETS), CATALOG.services, overrides or Overrides()
    )


def test_missing_handler_is_reported_as_skipped():
    from iac_deployer_policy.db import MISSING_HANDLER

    # Also when the schema defines no handlers at all.
    for cloudformation in ({"handlers": {"read": ["widget:GetWidget"]}}, {}):
        specs, warnings, skipped = _parse_gadgets(**cloudformation)
        assert specs == ()
        assert warnings == ()  # the analyzer's unanalysed note is the ingest warning
        assert [
            (s.kind, s.resource_type, str(s.operation), s.permission, s.reason) for s in skipped
        ] == [("data_source", "awscc_widget_gadgets", "read", "list handler", MISSING_HANDLER)]


def test_curated_handler_supplies_a_missing_handler():
    from iac_deployer_policy.ingest.awscc.handlers import Overrides

    # Type names match case-insensitively.
    overrides = Overrides({"handlers": {"aws::widget::GADGET": {"list": ["widget:ListWidgets"]}}})
    specs, warnings, skipped = _parse_gadgets(overrides, handlers={"read": ["widget:GetWidget"]})
    assert not skipped and not warnings
    _, origins = _by(specs, "data_source", "awscc_widget_gadgets")
    assert origins == {
        ("read", "widget:ListWidgets"): {
            ("handlers.list (curated: not in the bundled schema)", "medium")
        }
    }
    # Curated handler permissions go through the catalog like the schema's own.
    bad = Overrides({"handlers": {"AWS::Widget::Gadget": {"list": ["widget:Nope"]}}})
    _, warnings, skipped = _parse_gadgets(bad)
    assert [(s.permission, s.reason) for s in skipped] == [
        ("widget:Nope", "not in the action catalog")
    ]


def test_bundled_handler_wins_over_the_curated_one():
    from iac_deployer_policy.ingest.awscc.handlers import Overrides

    overrides = Overrides({"handlers": {"AWS::Widget::Gadget": {"list": ["widget:ListWidgets"]}}})
    document = {
        **DOCUMENT,
        "resource_types": [
            {
                **_gadgets(handlers={"list": ["widget:GetWidget"]}),
                "missing_handlers": None,
                "handlers": {"read": ["list"]},
            }
        ],
    }
    specs, _, _ = parse_handler_permissions(
        document, (*RESOURCE_TYPES, GADGETS), CATALOG.services, overrides
    )
    _, origins = _by(specs, "data_source", "awscc_widget_gadgets")
    assert origins == {("read", "widget:GetWidget"): {("handlers.list", "high")}}


def test_generate_policy_warns_about_a_missing_handler(empty_store, adapter, monkeypatch):
    monkeypatch.setattr(awscc, "parse_schema", lambda schema, source: (*RESOURCE_TYPES, GADGETS))
    document = {**DOCUMENT, "resource_types": [*DOCUMENT["resource_types"], _gadgets()]}
    monkeypatch.setattr(awscc, "analyzer_output", lambda *a, **k: document)
    ingest(empty_store, adapter)
    result = generate_policy(empty_store, resource_types=["data.awscc_widget_gadgets"])
    assert [w for w in result["warnings"] if w.startswith("data.awscc_widget_gadgets:")] == [
        "data.awscc_widget_gadgets: its Cloud Control calls invoke the CloudFormation list "
        "handler, which the provider's resource schema does not define: the call fails unless "
        "that schema is out of date, and the permissions it needs are unknown"
    ]


def test_shipped_overrides_are_well_formed():
    from iac_deployer_policy.ingest.awscc.handlers import curated_overrides

    overrides = curated_overrides()
    assert overrides.renames["s3:headbucket"] == ["s3:ListBucket"]
    assert overrides.ignored("evidently:CreateProject") == "retired service"
    assert overrides.ignored("s3:GetObject") is None
    for written, targets in overrides.renames.items():
        assert targets and all(":" in t and "*" not in t for t in targets), written
        assert not written.endswith(":*"), "whole-service grants are never curated"
    assert not set(overrides.renames) & set(overrides.ignore)
    assert overrides.handlers["aws::stepfunctions::statemachine"]["list"] == [
        "states:ListStateMachines"
    ]
    handlers = {"create", "read", "update", "delete", "list"}
    for type_name, by_handler in overrides.handlers.items():
        assert type_name.count("::") == 2 and type_name == type_name.lower(), type_name
        for handler, permissions in by_handler.items():
            assert handler in handlers and permissions, (type_name, handler)
            assert all(":" in p and "*" not in p for p in permissions), (type_name, handler)


def test_shipped_override_targets_are_in_the_catalog():
    """Every rename target is a real IAM action (against a real database)."""
    import os

    from iac_deployer_policy.db import PermissionStore, connect
    from iac_deployer_policy.ingest.awscc.handlers import curated_overrides

    db = os.environ.get("DEPPOLICY_DB_CHECK")
    if not db:
        pytest.skip("set DEPPOLICY_DB_CHECK to a database with the AWS catalog")
    store = PermissionStore(connect(Path(db), read_only=True))
    actions = {a.lower() for a in store.catalog_actions("aws")}
    missing = {
        (written, t)
        for written, targets in curated_overrides().renames.items()
        for t in targets
        if t.lower() not in actions
    }
    assert not missing
    curated = {
        p
        for by_handler in curated_overrides().handlers.values()
        for permissions in by_handler.values()
        for p in permissions
    }
    assert not {p for p in curated if p.lower() not in actions}
    already = {w for w in curated_overrides().renames if w in actions}
    assert not already, "renamed permissions that are catalog actions are never renamed"


# -- adapter and ingest -----------------------------------------------------------------


@pytest.fixture
def adapter(monkeypatch):
    monkeypatch.setattr(awscc, "latest_release", lambda source: Release(V1, "v1.70.0"))
    monkeypatch.setattr(awscc, "fetch_schema", lambda source, version, cache_dir: {})
    monkeypatch.setattr(awscc, "parse_schema", lambda schema, source: RESOURCE_TYPES)
    seen = {}

    def analyzer_output(source, release, cache_dir, sdk_calls_file, *, provider, repo):
        seen.update(source=source, provider=provider, repo=repo)
        return DOCUMENT

    monkeypatch.setattr(awscc, "analyzer_output", analyzer_output)
    a = awscc.AwsccAdapter()
    monkeypatch.setattr(a, "catalog", lambda: CATALOG)
    a.seen = seen
    return a


def test_adapter_is_registered():
    assert ADAPTERS["awscc"] is awscc.AwsccAdapter
    adapter = get_adapter("awscc")
    assert (adapter.name, adapter.source, adapter.cloud) == ("awscc", SOURCE, "aws")


def test_snapshot(adapter):
    snapshot = adapter.snapshot()
    assert adapter.seen == {
        "source": SOURCE,
        "provider": "awscc",
        "repo": "https://github.com/hashicorp/terraform-provider-awscc.git",
    }
    assert snapshot.managed_sources == {"source_analysis", "cfn_schema"}
    assert {c.package for c in snapshot.sdk_calls} == {"cloudcontrol"}
    assert any("awscc_widget_gone" in w for w in snapshot.warnings)
    assert any("s3:*" in w for w in snapshot.warnings)


def test_ingest_and_query(empty_store, adapter):
    result = ingest(empty_store, adapter)
    assert result.version == V1
    perms = {
        p.action: p
        for p in empty_store.get_permissions(
            "awscc", "awscc_widget_widget", list(Operation), kind="resource"
        )
    }
    # Cloud Control calls derive cloudformation:* actions; their secondary iam:PassRole
    # (only with a provider role_arn) is dropped, leaving the handler's conditional one.
    assert {"cloudformation:CreateResource", "cloudformation:GetResourceRequestStatus"} <= set(
        perms
    )
    assert perms["iam:PassRole"].sources == ("cfn_schema",)
    assert perms["iam:PassRole"].condition == "logging,role_arn"
    read = {
        p.action
        for p in empty_store.get_permissions(
            "awscc", "awscc_widget_widgets", Phase.PLAN, kind="data_source"
        )
    }
    assert read == {
        "cloudformation:ListResources",
        "ec2:DescribeSubnets",
        "ec2:DescribeVpcs",
        "widget:ListWidgets",
    }
    # Re-ingesting the same release changes nothing.
    assert not ingest(empty_store, adapter).changed


def test_parser_reports_skipped_permissions_per_operation():
    _, _, skipped = parse_handler_permissions(DOCUMENT, RESOURCE_TYPES, CATALOG.services)
    assert {(s.kind, s.resource_type, str(s.operation), s.permission) for s in skipped} == {
        ("resource", "awscc_widget_widget", "delete", "widget:Unknown"),
        ("data_source", "awscc_widget_widgets", "read", "ec2:Nothing*"),
        ("data_source", "awscc_widget_widgets", "read", "s3:*"),
    }
    reasons = {s.permission: s.reason for s in skipped}
    assert reasons["s3:*"] == "grants the whole service (not expanded)"


def test_skipped_permissions_are_stored_and_replaced(empty_store, adapter, monkeypatch):
    ingest(empty_store, adapter)
    assert empty_store.skipped_permissions("awscc", "awscc_widget_widget", Phase.DESTROY) == [
        (Operation.DELETE, "widget:Unknown", "not in the action catalog")
    ]
    assert empty_store.skipped_permissions("awscc", "awscc_widget_widget", Phase.PLAN) == []
    # A later release whose schema no longer lists it clears the stored row.
    fixed = [dict(rt) for rt in DOCUMENT["resource_types"]]
    handlers = {**CLOUDFORMATION["handlers"], "delete": ["widget:DeleteWidget"]}
    fixed[0] = {**fixed[0], "cloudformation": {**CLOUDFORMATION, "handlers": handlers}}
    v2 = Version(1, 71, 0)
    monkeypatch.setattr(awscc, "latest_release", lambda source: Release(v2, "v1.71.0"))
    monkeypatch.setattr(
        awscc,
        "analyzer_output",
        lambda *a, **k: {**DOCUMENT, "version": "1.71.0", "resource_types": fixed},
    )
    ingest(empty_store, adapter)
    assert empty_store.skipped_permissions("awscc", "awscc_widget_widget", Phase.DESTROY) == []


def test_generate_policy_warns_about_skipped_permissions(empty_store, adapter):
    ingest(empty_store, adapter)
    result = generate_policy(empty_store, hcl=WIDGET)
    warning = next(w for w in result["warnings"] if w.startswith("awscc_widget_widget:"))
    assert "widget:Unknown (not in the action catalog)" in warning
    assert "may be insufficient" in warning
    # Plan only reads: the delete handler's skipped permission is out of scope.
    plan_only = generate_policy(empty_store, hcl=WIDGET, phases=["plan"])
    assert not any(w.startswith("awscc_widget_widget:") for w in plan_only["warnings"])
    data = generate_policy(empty_store, resource_types=["data.awscc_widget_widgets"])
    warning = next(w for w in data["warnings"] if w.startswith("data.awscc_widget_widgets:"))
    assert "s3:* (grants the whole service (not expanded))" in warning
    assert "ec2:Nothing* (matches no catalog action)" in warning


def test_get_resource_permissions_lists_skipped_permissions(empty_store, adapter):
    from iac_deployer_policy.tools import get_resource_permissions

    ingest(empty_store, adapter)
    result = get_resource_permissions(
        empty_store, "awscc_widget_widget", "destroy", provider="awscc"
    )
    assert result["skipped_permissions"] == [
        {
            "permission": "widget:Unknown",
            "operation": "delete",
            "reason": "not in the action catalog",
        }
    ]
    apply = get_resource_permissions(empty_store, "awscc_widget_widget", "plan", provider="awscc")
    assert "skipped_permissions" not in apply


def test_generate_policy_for_awscc(empty_store, adapter):
    ingest(empty_store, adapter)
    hcl = """
resource "awscc_widget_widget" "w" {
  widget_name = "w"
  role_arn    = "arn:aws:iam::123456789012:role/widget"
}
"""
    result = generate_policy(empty_store, hcl=hcl, provider="awscc", account="123456789012")
    statements = result["policies"][0]["document"]["Statement"]
    grants = {a: s["Resource"] for s in statements for a in s["Action"]}
    assert grants["iam:PassRole"] == "arn:aws:iam::123456789012:role/widget"
    assert "widget:UntagResource" not in grants  # no tags configured
    assert "cloudformation:CreateResource" in grants


# -- Terraform access for awscc: backend, assume_role, service role (deppolicy-0o1) ----------

SERVICE_ROLE = "arn:aws:iam::123456789012:role/cfn-service"
WIDGET = """
resource "awscc_widget_widget" "w" {
  widget_name = "w"
}
"""


def _policies(result):
    return {p["name"]: p for p in result["policies"]}


def _grants(result, name):
    out = {}
    for s in _policies(result)[name]["document"]["Statement"]:
        for a in s["Action"]:
            out[a] = (s["Resource"], s.get("Condition"))
    return out


def test_awscc_without_service_role_keeps_handlers_on_the_provider(empty_store, adapter):
    ingest(empty_store, adapter)
    hcl = (
        'terraform {\n  backend "s3" {\n    bucket = "state"\n    key = "k"\n  }\n}\n'
        'provider "awscc" {\n  region = "us-east-1"\n}\n' + WIDGET
    )
    result = generate_policy(empty_store, hcl=hcl, provider="awscc")
    policies = _policies(result)
    assert set(policies) == {"deployer", "deployer-backend"}  # backend now covered for awscc
    assert "widget:CreateWidget" in _grants(result, "deployer")
    assert "iam:PassRole" not in _grants(result, "deployer")
    assert "service_role" not in result["principals"]


def test_awscc_service_role_moves_handler_permissions(empty_store, adapter):
    ingest(empty_store, adapter)
    hcl = f'provider "awscc" {{\n  role_arn = "{SERVICE_ROLE}"\n}}\n' + WIDGET
    result = generate_policy(empty_store, hcl=hcl, provider="awscc")
    deployer = _grants(result, "deployer")
    # The provider's principal calls Cloud Control and passes the service role ...
    assert {a for a in deployer if a.startswith("cloudformation:")} >= {
        "cloudformation:CreateResource",
        "cloudformation:GetResource",
    }
    assert deployer["iam:PassRole"] == (
        SERVICE_ROLE,
        {"StringEquals": {"iam:PassedToService": ["cloudformation.amazonaws.com"]}},
    )
    assert not any(a.startswith("widget:") for a in deployer)
    # ... and the handlers run as the service role.
    service = _policies(result)["deployer-service-role"]
    assert service["attach_to"] == "service_role"
    assert {"widget:CreateWidget", "widget:GetWidget", "widget:DeleteWidget"} <= set(
        _grants(result, "deployer-service-role")
    )
    assert result["principals"]["service_role"] == [SERVICE_ROLE]
    assert any("must trust cloudformation.amazonaws.com" in w for w in result["warnings"])


def test_awscc_unknown_service_role_is_scoped_to_a_pattern(empty_store, adapter):
    ingest(empty_store, adapter)
    hcl = 'provider "awscc" {\n  role_arn = var.cfn_role\n}\n' + WIDGET
    result = generate_policy(empty_store, hcl=hcl, provider="awscc", account="123456789012")
    resource, _ = _grants(result, "deployer")["iam:PassRole"]
    assert resource == "arn:aws:iam::123456789012:role/*"
    assert result["principals"]["service_role"] == ["unknown role"]
    assert any("provider.awscc.role_arn" in r["reason"] for r in result["review"])


def test_awscc_service_role_on_some_configurations_grants_both(empty_store, adapter):
    ingest(empty_store, adapter)
    hcl = (
        f'provider "awscc" {{\n  role_arn = "{SERVICE_ROLE}"\n}}\n'
        'provider "awscc" {\n  alias = "direct"\n}\n' + WIDGET
    )
    result = generate_policy(empty_store, hcl=hcl, provider="awscc")
    assert "widget:CreateWidget" in _grants(result, "deployer")
    assert "widget:CreateWidget" in _grants(result, "deployer-service-role")
    assert any("only some configurations set role_arn" in w for w in result["warnings"])


def test_awscc_assume_role(empty_store, adapter):
    ingest(empty_store, adapter)
    role = "arn:aws:iam::123456789012:role/deployer"
    hcl = f'provider "awscc" {{\n  assume_role = {{\n    role_arn = "{role}"\n  }}\n}}\n' + WIDGET
    result = generate_policy(empty_store, hcl=hcl, provider="awscc")
    assert _grants(result, "deployer-assume-role") == {"sts:AssumeRole": (role, None)}
    assert result["principals"]["provider"] == [role]


def test_awscc_service_role_from_plan(empty_store, adapter):
    from test_policy import plan

    ingest(empty_store, adapter)
    doc = plan({"address": "awscc_widget_widget.w", "after": {"widget_name": "w"}})
    doc["resource_changes"][0]["provider_name"] = SOURCE
    doc["configuration"]["provider_config"] = {
        "awscc": {
            "name": "awscc",
            "full_name": SOURCE,
            "expressions": {"role_arn": {"constant_value": SERVICE_ROLE}},
        },
        "module.m:awscc": {
            "name": "awscc",
            "full_name": SOURCE,
            "expressions": {"role_arn": {"constant_value": "ignored"}},
        },
    }
    result = generate_policy(empty_store, plan_json=doc, provider="awscc")
    assert result["principals"]["service_role"] == [SERVICE_ROLE]
    assert "deployer-service-role" in _policies(result)
    assert any("provider module.m:awscc" in w for w in result["warnings"])


def test_awscc_terraform_access_opt_out(empty_store, adapter):
    ingest(empty_store, adapter)
    hcl = f'provider "awscc" {{\n  role_arn = "{SERVICE_ROLE}"\n}}\n' + WIDGET
    result = generate_policy(empty_store, hcl=hcl, provider="awscc", terraform_access=False)
    assert set(_policies(result)) == {"deployer"}
    assert "widget:CreateWidget" in _grants(result, "deployer")


# -- modules mixing hashicorp/aws and hashicorp/awscc (deppolicy-dbk) -------------------------

AWS_V = Version(6, 75, 0)
MIXED = (
    WIDGET
    + """
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
"""
)


@pytest.fixture
def mixed_store(empty_store, adapter):
    """awscc (ingested) plus a hand-made aws release with aws_vpc, sharing the catalog."""
    store = empty_store
    ingest(store, adapter)
    with store.transaction():
        store.upsert_provider("aws", "registry.terraform.io/hashicorp/aws", "aws")
        store.add_version("aws", Version(6, 70, 0))
        store.add_version("aws", AWS_V)
        store.upsert_resource_type("aws", "aws_vpc", since=Version(6, 70, 0))
        for op, action in [
            (Operation.CREATE, "ec2:CreateVpc"),
            (Operation.READ, "ec2:DescribeVpcs"),
        ]:
            store.add_permission(
                "aws",
                "aws_vpc",
                op,
                action,
                since=Version(6, 70, 0),
                source="manual",
                confidence="high",
            )
    return store


def _actions(result):
    return {a for p in result["policies"] for s in p["document"]["Statement"] for a in s["Action"]}


def test_auto_covers_both_providers_in_one_policy(mixed_store):
    result = generate_policy(mixed_store, hcl=MIXED)  # provider defaults to auto
    assert result["provider"] == "aws,awscc"
    assert result["version"] is None
    assert result["providers"] == {"aws": "6.75.0", "awscc": "1.70.0"}
    assert result["unknown_resource_types"] == []
    actions = _actions(result)
    assert {"ec2:CreateVpc", "widget:CreateWidget", "cloudformation:CreateResource"} <= actions
    assert {r["resource_type"] for r in result["resource_types"]} == {
        "aws_vpc",
        "awscc_widget_widget",
    }


def test_single_provider_output_is_unchanged_under_auto(mixed_store):
    result = generate_policy(mixed_store, hcl=WIDGET)
    assert (result["provider"], result["version"]) == ("awscc", "1.70.0")
    assert result["providers"] == {"awscc": "1.70.0"}


def test_explicit_provider_still_limits_coverage(mixed_store):
    result = generate_policy(mixed_store, hcl=MIXED, provider="aws")
    assert result["unknown_resource_types"] == ["awscc_widget_widget"]
    assert "widget:CreateWidget" not in _actions(result)
    listed = generate_policy(mixed_store, hcl=MIXED, provider="awscc, aws")
    assert listed["provider"] == "aws,awscc"


def test_per_provider_versions(mixed_store):
    result = generate_policy(mixed_store, hcl=MIXED, version="aws=6.70.0, awscc=1.70.0")
    assert result["providers"] == {"aws": "6.70.0", "awscc": "1.70.0"}
    single = generate_policy(mixed_store, hcl=WIDGET, provider="awscc", version="1.70.0")
    assert single["version"] == "1.70.0"
    # Under auto, a bare version applies to the one provider the inputs use.
    vpc_only = MIXED.replace(WIDGET, "")
    pinned = generate_policy(mixed_store, hcl=vpc_only, version="6.70.0")
    assert pinned["providers"] == {"aws": "6.70.0"}


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"version": "6.75.0"}, "ambiguous"),
        ({"version": "google=1.0.0"}, "not a selected provider"),
        ({"provider": "aws,google"}, "unknown or empty provider 'google'"),
        ({"provider": " , "}, "provider is empty"),
    ],
)
def test_provider_and_version_errors(mixed_store, kwargs, message):
    from iac_deployer_policy.policy import PolicyInputError

    with pytest.raises(PolicyInputError, match=message):
        generate_policy(mixed_store, hcl=MIXED, **kwargs)


def test_mixed_plan_and_terraform_access(mixed_store):
    from test_policy import plan

    doc = plan(
        {"address": "aws_vpc.v", "after": {"cidr_block": "10.0.0.0/16"}},
        {"address": "awscc_widget_widget.w", "after": {"widget_name": "w"}},
        {"address": "random_id.r"},
    )
    doc["resource_changes"][1]["provider_name"] = SOURCE
    doc["resource_changes"][2]["provider_name"] = "registry.terraform.io/hashicorp/random"
    role = "arn:aws:iam::123456789012:role/deployer"
    doc["configuration"]["provider_config"] = {
        "aws": {
            "name": "aws",
            "full_name": "registry.terraform.io/hashicorp/aws",
            "expressions": {"assume_role": [{"role_arn": {"constant_value": role}}]},
        },
        "awscc": {
            "name": "awscc",
            "full_name": SOURCE,
            "expressions": {"role_arn": {"constant_value": SERVICE_ROLE}},
        },
    }
    result = generate_policy(mixed_store, plan_json=doc)
    assert result["provider"] == "aws,awscc"
    assert any("random_id.r: provider" in w for w in result["warnings"])
    names = {p["name"] for p in result["policies"]}
    assert names == {"deployer", "deployer-service-role", "deployer-assume-role"}
    # awscc configuration has no assume_role: it runs as the caller, aws as the role.
    assert result["principals"]["provider"] == sorted([role, "caller"])
    assert any("run as different principals" in w for w in result["warnings"])
    assert result["principals"]["service_role"] == [SERVICE_ROLE]
    assert "ec2:CreateVpc" in _grants(result, "deployer")
    assert "widget:CreateWidget" in _grants(result, "deployer-service-role")


def test_awscc_blocks_ignored_without_awscc_resources(mixed_store):
    hcl = f'provider "awscc" {{\n  role_arn = "{SERVICE_ROLE}"\n}}\n' + MIXED.replace(WIDGET, "")
    result = generate_policy(mixed_store, hcl=hcl)
    assert result["provider"] == "aws"
    assert "service_role" not in result["principals"]
    assert "iam:PassRole" not in _actions(result)


def test_coverage_with_both_providers(mixed_store):
    from iac_deployer_policy.coverage import check_policy_coverage

    generated = generate_policy(mixed_store, hcl=MIXED)
    documents = [p["document"] for p in generated["policies"]]
    result = check_policy_coverage(mixed_store, documents, hcl=MIXED)
    assert result["providers"] == {"aws": "6.75.0", "awscc": "1.70.0"}
    assert result["summary"]["sufficient"]

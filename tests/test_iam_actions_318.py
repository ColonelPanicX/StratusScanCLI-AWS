#!/usr/bin/env python3
"""
IAM action declarations, drift and generated policies (Issue #318).

Every module that makes AWS calls declares the IAM actions those calls need in a
module-level ``REQUIRED_ACTIONS`` list (``utils.py`` also declares its
org-scan and S3-delivery lists). This file proves four things:

1. The declaration is exactly what the code calls: a call whose action is not
   listed fails, and so does a listed action nothing calls (a stale entry). The
   calls are found by an AST scan of the module (``tools/iam_scan.py``) and
   mapped to IAM actions through the botocore service model.
2. Every action is a real IAM action, checked against a committed snapshot of the
   AWS Service Reference (``policies/data/iam-action-reference.json``).
3. The committed ``policies/`` files are byte-for-byte what
   ``tools/build_policies.py`` generates, and each deployable policy fits the
   6,144-character managed-policy limit (white space not counted).
4. The managed-policy coverage table uses real IAM wildcard matching.

The scan reads botocore's service models, so the drift tests need a botocore at
or above the project floor; below it they skip with that reason rather than
report a false result.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import botocore  # noqa: E402
import build_policies  # noqa: E402
import iam_scan  # noqa: E402

import utils  # noqa: E402

_BELOW_FLOOR = utils._version_tuple(botocore.__version__) < utils._version_tuple(
    utils.BOTOCORE_MIN_VERSION
)
needs_models = pytest.mark.skipif(
    _BELOW_FLOOR,
    reason=(
        f"installed botocore {botocore.__version__} is below the project floor "
        f"{utils.BOTOCORE_MIN_VERSION}; the AST scan needs the current service models"
    ),
)

TARGETS = iam_scan.scan_targets()
MANAGED_POLICY_LIMIT = 6144  # IAM and STS quotas page: white space is not counted
_ACTION_RE = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9*?]+$")


def _ids(paths):
    return [str(p.relative_to(ROOT)) for p in paths]


@pytest.fixture(scope="module")
def modules():
    if _BELOW_FLOOR:
        pytest.skip(needs_models.kwargs["reason"])
    return build_policies.load_modules()


# ---------------------------------------------------------------------------
# 1. Declaration == code
# ---------------------------------------------------------------------------


@needs_models
@pytest.mark.parametrize("path", TARGETS, ids=_ids(TARGETS))
def test_declared_actions_match_the_calls_in_the_code(path):
    scan = iam_scan.scan_file(path)
    assert not scan.unresolved, (
        f"{path.name}: AWS calls the scanner could not resolve to a service/operation "
        f"(declare the client with utils.get_boto3_client('<svc>') or extend tools/iam_scan.py): "
        f"{scan.unresolved}"
    )
    scanned = iam_scan.scanned_actions(scan)
    declared = {a for acts in iam_scan.read_declarations(path).values() for a in acts}
    missing = sorted(scanned - declared)
    stale = sorted(declared - scanned)
    assert not missing and not stale, (
        f"{path.name}: IAM action list is out of step with the code.\n"
        f"  called but not declared: {missing}\n"
        f"  declared but never called (stale): {stale}\n"
        f"  fix the list, or run: python tools/build_policies.py --suggest"
    )


def test_every_exporter_declares_required_actions():
    """An exporter with no declaration at all is a hole the per-file test cannot see."""
    exporters = sorted((ROOT / "scripts").glob("*_export.py"))
    assert exporters, "no exporters found"
    missing = [
        p.name for p in exporters if "REQUIRED_ACTIONS" not in iam_scan.read_declarations(p)
    ]
    assert not missing, f"exporters without a module-level REQUIRED_ACTIONS: {missing}"


@pytest.mark.parametrize("path", TARGETS, ids=_ids(TARGETS))
def test_declarations_are_well_formed(path):
    decls = iam_scan.read_declarations(path)
    for name, actions in decls.items():
        assert name in iam_scan.DECLARATION_TIERS, f"{path.name}: unknown list {name}"
        assert actions == sorted(set(actions)), f"{path.name}.{name} must be sorted, no duplicates"
        for a in actions:
            assert _ACTION_RE.match(a), f"{path.name}.{name}: malformed action {a!r}"
            assert "*" not in a and "?" not in a, f"{path.name}.{name}: no wildcards ({a})"


# ---------------------------------------------------------------------------
# 2. The mapping is real
# ---------------------------------------------------------------------------


def test_every_declared_action_was_verified_against_the_service_reference(modules):
    snap = iam_scan.load_reference()
    verified = set(snap["verified_actions"])
    declared = set().union(*(m.declared_all() for m in modules))
    unverified = sorted(declared - verified)
    assert not unverified, (
        "Actions not verified against the AWS Service Reference snapshot. Run "
        "`python tools/build_policies.py --refresh-reference` (needs network); it fails "
        f"if an action does not exist: {unverified}"
    )
    stale = sorted(verified - declared)
    assert not stale, f"snapshot lists actions no module declares (re-run --refresh-reference): {stale}"


@needs_models
def test_exception_tables_point_at_real_operations_and_services():
    for (svc, op), actions in iam_scan.ACTION_EXCEPTIONS.items():
        assert op in iam_scan.service_model(svc).operation_names, f"{svc}.{op} not in botocore"
        assert all(_ACTION_RE.match(a) for a in actions)
    for svc in list(iam_scan.PREFIX_EXCEPTIONS) + list(iam_scan.SERVICE_ACTION_RULES):
        iam_scan.service_model(svc)  # raises if botocore has no such client
    for (svc, op) in iam_scan.DEPENDENT_ACTIONS:
        assert op in iam_scan.service_model(svc).operation_names


def test_dependent_actions_are_granted_by_the_services_own_managed_policy():
    """Compute Optimizer's helper actions are not guessed: AWS grants them in
    ComputeOptimizerReadOnlyAccess (snapshot in policies/data)."""
    managed = build_policies.load_managed()
    for (svc, _op), extra in iam_scan.DEPENDENT_ACTIONS.items():
        assert svc == "compute-optimizer"
        for action in extra:
            assert build_policies.coverage(managed, "ComputeOptimizerReadOnlyAccess", action) == "yes"


@needs_models
@pytest.mark.parametrize(
    "service,operation,expected",
    [
        ("ec2", "DescribeInstances", ("ec2:DescribeInstances",)),
        ("s3", "ListBuckets", ("s3:ListAllMyBuckets",)),  # not s3:ListBuckets
        ("s3", "HeadBucket", ("s3:ListBucket",)),
        ("apigateway", "GetRestApis", ("apigateway:GET",)),
        ("budgets", "DescribeBudgets", ("budgets:ViewBudget",)),
        ("opensearch", "ListDomainNames", ("es:ListDomainNames",)),  # endpointPrefix, no signingName
        ("cloudwatch", "ListMetrics", ("cloudwatch:ListMetrics",)),  # signingName is "monitoring"
        ("elbv2", "DescribeListeners", ("elasticloadbalancing:DescribeListeners",)),
        ("stepfunctions", "ListStateMachines", ("states:ListStateMachines",)),
        ("sso-admin", "ListInstances", ("sso:ListInstances",)),
        ("accessanalyzer", "ListFindingsV2", ("access-analyzer:ListFindings",)),
        ("sts", "GetCallerIdentity", ()),  # needs no permission
        (
            "compute-optimizer",
            "GetEC2InstanceRecommendations",
            ("compute-optimizer:GetEC2InstanceRecommendations", "ec2:DescribeInstances"),
        ),
    ],
)
def test_operation_to_action_mapping(service, operation, expected):
    assert iam_scan.iam_actions(service, operation) == expected


# ---------------------------------------------------------------------------
# The scanner itself: if it cannot see a call, the drift test above proves nothing
# ---------------------------------------------------------------------------


def _scan_source(tmp_path, text):
    p = tmp_path / "sample_export.py"
    p.write_text(text)
    return iam_scan.scan_file(p)


@needs_models
def test_scanner_finds_method_paginator_iter_pages_and_chained_calls(tmp_path):
    r = _scan_source(
        tmp_path,
        "import utils\n"
        "def run(region):\n"
        "    ec2 = utils.get_boto3_client('ec2', region_name=region)\n"
        "    ec2.describe_vpcs()\n"
        "    for page in ec2.get_paginator('describe_subnets').paginate():\n"
        "        pass\n"
        "    iam = utils.get_boto3_client('iam')\n"
        "    for page in utils.iter_pages(iam, 'list_roles'):\n"
        "        pass\n"
        "    utils.get_boto3_client('sts').get_caller_identity()\n"
        "    guarded(iam.get_account_summary)\n"  # a method passed as a value
        "    helper(ec2, 'describe_regions')\n",  # operation named as a string next to a client
    )
    assert r.operations() == {
        ("ec2", "DescribeVpcs"),
        ("ec2", "DescribeSubnets"),
        ("iam", "ListRoles"),
        ("sts", "GetCallerIdentity"),
        ("iam", "GetAccountSummary"),
        ("ec2", "DescribeRegions"),
    }
    assert not r.unresolved


@needs_models
def test_scanner_ignores_non_client_receivers(tmp_path):
    r = _scan_source(
        tmp_path,
        "import utils, pandas as pd\n"
        "df = pd.DataFrame()\n"
        "df.get('x')\n"
        "d = {}\n"
        "d.get_policy()\n"
        "ec2 = utils.get_boto3_client('ec2')\n"
        "ec2.meta.region_name\n",
    )
    assert r.operations() == set()


@needs_models
def test_scanner_resolves_by_enclosing_function_not_by_name(tmp_path):
    """The same variable name bound to different services in two functions."""
    r = _scan_source(
        tmp_path,
        "import utils\n"
        "def a():\n"
        "    client = utils.get_boto3_client('ecs')\n"
        "    client.list_clusters()\n"
        "def b():\n"
        "    client = utils.get_boto3_client('eks')\n"
        "    client.list_clusters()\n",
    )
    assert r.operations() == {("ecs", "ListClusters"), ("eks", "ListClusters")}
    assert {(c.service, c.line) for c in r.calls} == {("ecs", 4), ("eks", 7)}


@needs_models
def test_scanner_reports_unresolvable_dynamic_paginator(tmp_path):
    r = _scan_source(
        tmp_path,
        "import utils\n"
        "def run(op):\n"
        "    c = utils.get_boto3_client('ec2')\n"
        "    c.get_paginator(op + 'x')\n",
    )
    assert r.unresolved, "a computed operation name must be reported, never dropped"


@needs_models
def test_drift_is_detected_both_ways(tmp_path):
    """A missing action and a stale action both surface."""
    p = tmp_path / "drift_export.py"
    p.write_text(
        "import utils\n"
        "REQUIRED_ACTIONS = ['ec2:DescribeVpcs', 'ec2:DescribeVolumes']\n"
        "c = utils.get_boto3_client('ec2')\n"
        "c.describe_vpcs()\n"
        "c.describe_subnets()\n"
    )
    m = build_policies.ModuleActions(p)
    missing, stale = build_policies.drift(m)
    assert missing == {"ec2:DescribeSubnets"}
    assert stale == {"ec2:DescribeVolumes"}


def test_malformed_declaration_is_an_error_not_a_gap(tmp_path):
    p = tmp_path / "bad_export.py"
    p.write_text("REQUIRED_ACTIONS = ['ec2:DescribeVpcs'] + OTHER\n")
    with pytest.raises(ValueError):
        iam_scan.read_declarations(p)


# ---------------------------------------------------------------------------
# 3. Generated policies
# ---------------------------------------------------------------------------


@needs_models
def test_committed_policies_are_what_the_generator_produces(modules):
    files = build_policies.build_all(modules)
    stale = [
        str(p.relative_to(ROOT))
        for p, text in files.items()
        if not p.exists() or p.read_text(encoding="utf-8") != text
    ]
    leftovers = [str(p.relative_to(ROOT)) for p in build_policies.stale_part_files(files)]
    assert not stale and not leftovers, (
        f"policies/ is stale: {stale} leftover part files: {leftovers}. "
        "Run: python tools/build_policies.py --write"
    )


def _deployable_policy_files():
    """Files meant to be created as one managed policy: parts if they exist, else the whole."""
    pdir = ROOT / "policies"
    out = []
    for part in ("commercial", "govcloud"):
        for tier in ("required", "optional"):
            base = f"{part}-{tier}-permissions"
            parts = sorted(pdir.glob(f"{base}-part*.json"))
            out.extend(parts or [pdir / f"{base}.json"])
    return out


@pytest.mark.parametrize("path", _deployable_policy_files(), ids=lambda p: p.name)
def test_deployable_policies_fit_the_managed_policy_limit(path):
    text = path.read_text(encoding="utf-8")
    counted = len(re.sub(r"\s", "", text))
    assert counted <= MANAGED_POLICY_LIMIT, f"{path.name}: {counted} > {MANAGED_POLICY_LIMIT}"
    doc = json.loads(text)
    assert doc["Version"] == "2012-10-17"
    for st in doc["Statement"]:
        assert st["Effect"] == "Allow" and st["Resource"] == "*"
        assert all("*" not in a and "?" not in a for a in st["Action"]), "no wildcards"


def _policy_actions(base):
    pdir = ROOT / "policies"
    parts = sorted(pdir.glob(f"{base}-part*.json")) or [pdir / f"{base}.json"]
    return {a for p in parts for st in json.loads(p.read_text())["Statement"] for a in st["Action"]}


def test_parts_together_equal_the_complete_policy():
    pdir = ROOT / "policies"
    for part in ("commercial", "govcloud"):
        for tier in ("required", "optional"):
            base = f"{part}-{tier}-permissions"
            whole = {a for st in json.loads((pdir / f"{base}.json").read_text())["Statement"] for a in st["Action"]}
            assert _policy_actions(base) == whole


def test_govcloud_leaves_out_services_with_no_govcloud_endpoint():
    gone = utils.GOVCLOUD_UNAVAILABLE_SERVICES
    for tier in ("required", "optional"):
        for action in _policy_actions(f"govcloud-{tier}-permissions"):
            prefix = action.split(":")[0]
            assert prefix not in gone, f"{action} is in a GovCloud policy but {prefix} is unavailable there"
    assert not any(a.startswith(("cloudfront:", "globalaccelerator:", "ce:")) for a in _policy_actions("govcloud-optional-permissions"))


def test_optional_policy_does_not_repeat_required_actions():
    for part in ("commercial", "govcloud"):
        both = _policy_actions(f"{part}-required-permissions") & _policy_actions(f"{part}-optional-permissions")
        assert not both, f"{part}: in both policies: {sorted(both)}"


def test_review_findings_are_covered():
    """The actions the 12.22 reviews found missing (#318, #301) now come from the code."""
    commercial = _policy_actions("commercial-required-permissions") | _policy_actions(
        "commercial-optional-permissions"
    )
    for action in (
        "securityhub:GetFindings",
        "sso:ListInstances",
        "identitystore:ListUsers",
        "health:DescribeEvents",
        "budgets:ViewBudget",
        "savingsplans:DescribeSavingsPlans",
        "compute-optimizer:GetEC2InstanceRecommendations",
        "support:DescribeTrustedAdvisorChecks",
        "cost-optimization-hub:ListRecommendations",
        "ce:GetCostAndUsage",
        "controltower:ListLandingZones",
        "controlcatalog:GetControl",
        "aws-marketplace:SearchAgreements",
        "neptune-graph:ListGraphs",
        "detective:DescribeOrganizationConfiguration",
        "s3:ListAccessPointsForObjectLambda",
        "servicecatalog:SearchProductsAsAdmin",
        "servicecatalog:ScanProvisionedProducts",
    ):
        assert action in commercial, action


def test_s3_delivery_actions_match_the_s3_upload_policy():
    """utils' S3 delivery list is the contract for the hand-scoped s3-upload policy."""
    doc = json.loads((ROOT / "policies" / "s3-upload-permissions.json").read_text())
    granted = {a for st in doc["Statement"] for a in st["Action"]}
    assert set(utils.S3_DELIVERY_ACTIONS) == granted


# ---------------------------------------------------------------------------
# 4. Coverage table and IAM wildcard matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern,action,expected",
    [
        ("ec2:Describe*", "ec2:DescribeInstances", True),
        ("ec2:Describe*", "ec2:RunInstances", False),
        ("ec2:*", "ec2:DescribeInstances", True),
        ("*", "s3:ListAllMyBuckets", True),
        ("s3:List*", "s3-object-lambda:ListBucket", False),
        ("s3:Get?ucket", "s3:GetBucket", True),
        ("s3:Get?ucket", "s3:GetBucketAcl", False),
        ("EC2:describe*", "ec2:DescribeInstances", True),  # IAM action names are case-insensitive
        ("ec2:Describe.*", "ec2:DescribeInstances", False),  # '.' is literal, not a regex
        ("a:b+", "a:bb", False),  # regex metacharacters are literal
    ],
)
def test_iam_wildcard_matching(pattern, action, expected):
    assert build_policies.wildcard_match(pattern, action) is expected


def test_coverage_distinguishes_full_partial_and_none():
    managed = {
        "policies": {
            "P": {
                "statements": [
                    {"actions": ["ec2:Describe*", "s3:ListAllMyBuckets"], "resource": ["*"], "has_condition": False},
                    {"actions": ["apigateway:GET"], "resource": ["<scoped>"], "has_condition": False},
                    {"actions": ["s3express:CreateSession"], "resource": ["*"], "has_condition": True},
                ]
            }
        }
    }
    cov = build_policies.coverage
    assert cov(managed, "P", "ec2:DescribeVpcs") == "yes"
    assert cov(managed, "P", "apigateway:GET") == "partial"
    assert cov(managed, "P", "s3express:CreateSession") == "partial"
    assert cov(managed, "P", "ec2:RunInstances") == "no"


def test_managed_policy_snapshot_is_complete_and_attributed():
    snap = build_policies.load_managed()
    assert snap["retrieved"]
    for name in build_policies.COVERAGE_POLICIES:
        entry = snap["policies"][name]
        assert entry["source"].startswith("https://docs.aws.amazon.com/aws-managed-policy/")
        assert re.fullmatch(r"v\d+", entry["version"])
        assert sum(len(s["actions"]) for s in entry["statements"]) > 100


def test_table_lists_every_declaring_module(modules):
    text = (ROOT / "policies" / "EXPORTER-PERMISSIONS.md").read_text(encoding="utf-8")
    for m in modules:
        if m.declared_all():
            assert f"### `{m.name}`" in text, m.name


def test_split_parts_respects_the_part_limit():
    actions = [f"svc:Operation{i:04d}" for i in range(2000)]
    parts = build_policies.split_parts(actions, "T")
    assert len(parts) > 1
    assert [a for p in parts for a in p] == actions
    for i, part in enumerate(parts, start=1):
        counted = build_policies.policy_chars(build_policies.render_policy(part, f"TPart{i}"))
        assert counted <= build_policies.PART_LIMIT <= MANAGED_POLICY_LIMIT


def test_deprecated_policy_files_are_marked_in_the_readme():
    readme = (ROOT / "policies" / "README.md").read_text(encoding="utf-8")
    for name in ("stratusscan-required-permissions.json", "stratusscan-optional-permissions.json"):
        assert (ROOT / "policies" / name).exists()
        line = next((ln for ln in readme.splitlines() if name in ln), "")
        assert "deprecated" in readme.lower() and line, f"README must list {name} as deprecated"

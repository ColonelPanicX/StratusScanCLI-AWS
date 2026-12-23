#!/usr/bin/env python3
"""
AST guard: no list call may read only the first page (Issue #330).

North Star: a gap never looks like a complete result. A ``list_*`` /
``describe_*`` / ``get_*`` / ``search_*`` call on an operation whose botocore
model carries a continuation token (``NextToken``, ``Marker`` ...) in BOTH its
input and its output shape returns one page and a token for the rest. Such a
call must be paginated (``get_paginator``), sit inside a ``while`` loop, or
pass the token itself. Anything else silently reads page one.

The set of operations is built from the botocore service models, not from a
hand list. The service behind each ``client.method(...)`` call is resolved from
the ``utils.get_boto3_client("<service>", ...)`` assignment in the same file;
when a variable cannot be resolved, every service that defines the operation is
considered (a call is flagged only if none of them is exempt).

False positives go in ``ALLOW`` below, each with the reason.
"""

import ast
from pathlib import Path
from typing import Optional

import boto3
import pytest

SCRIPTS_DIR = Path(__file__).parent.parent / "scripts"

PREFIXES = ("list_", "describe_", "get_", "search_")

# Continuation-token member names, lower-cased. Input and output must both
# carry one for the operation to count as token-paginated.
TOKEN_NAMES = {
    "nexttoken", "marker", "nextmarker", "continuationtoken", "nextcontinuationtoken",
    "paginationtoken", "nextpagetoken", "nextrecordname", "nextpagemarker",
    "nextrecordtype", "nextstartingtoken", "nexttokenid",
}

# (file name, operation) -> reason. Keep this short and justified.
_BY_ID = (
    "Selects named resources by identifier (or one resource by a single-value filter): the "
    "response holds exactly the requested items, so there is no second page to follow."
)
ALLOW: dict[tuple[str, str], str] = {
    ("services_in_use_export.py", "*"): (
        "Discovery presence probes: a first-page hit answers 'is this service in use'. "
        "Counts are display-capped (DISCOVERY_CAP) and tracked separately as the "
        "Pattern index D discovery counters, not as inventory."
    ),
    ("eks_export.py", "list_clusters"): "Region-availability probe with maxResults=1; the result is discarded.",
    ("s3_export.py", "list_storage_lens_configurations"): "Existence check only; one configuration on page one is enough.",
    ("autoscaling_export.py", "describe_launch_templates"): _BY_ID,
    ("config_export.py", "describe_compliance_by_config_rule"): _BY_ID,
    ("ec2_export.py", "describe_instance_information"): _BY_ID,
    ("ec2_export.py", "describe_images"): _BY_ID,
    ("ec2_export.py", "describe_volumes"): (
        "DescribeVolumes without MaxResults returns every item (botocore model); "
        "volume IDs and MaxResults cannot be combined."
    ),
    ("ecs_export.py", "describe_target_groups"): _BY_ID,
    ("ecs_export.py", "describe_load_balancers"): _BY_ID,
    ("elb_export.py", "describe_security_groups"): _BY_ID,
    ("elb_export.py", "describe_subnets"): _BY_ID,
    ("rds_export.py", "describe_security_groups"): _BY_ID,
    ("rds_export.py", "describe_vpcs"): _BY_ID,
    ("rds_export.py", "describe_db_clusters"): _BY_ID,
    ("route_tables_export.py", "describe_vpcs"): _BY_ID,
    ("verifiedaccess_export.py", "describe_verified_access_instance_logging_configurations"): _BY_ID,
    ("vpc_data_export.py", "describe_route_tables"): (
        "Filtered to the one main route table of a VPC, or the table associated with one subnet."
    ),
    ("vpc_data_export.py", "describe_network_acls"): "Filtered to the one default network ACL of a VPC.",
}


def _load_operations() -> dict[str, dict[str, bool]]:
    """{service: {python_method_name: has_token_in_and_out}} from botocore models."""
    session = boto3.session.Session()
    loader = session._session.get_component("data_loader")
    from botocore import xform_name
    from botocore.model import ServiceModel

    out: dict[str, dict[str, bool]] = {}
    for service in session.get_available_services():
        try:
            api = loader.load_service_model(service, "service-2")
        except Exception:  # noqa: BLE001
            continue
        model = ServiceModel(api, service_name=service)
        ops: dict[str, bool] = {}
        for name in model.operation_names:
            op = model.operation_model(name)
            ins = {m.lower() for m in (op.input_shape.members if op.input_shape else {})}
            outs = {m.lower() for m in (op.output_shape.members if op.output_shape else {})}
            ops[xform_name(name)] = bool((ins & TOKEN_NAMES) and (outs & TOKEN_NAMES))
        out[service] = ops
    return out


def _service_of_client_calls(tree: ast.AST) -> dict[str, set[str]]:
    """Map variable (or attribute) names to services from get_boto3_client('svc')."""
    mapping: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        call = node.value
        fn = call.func
        fname = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        if fname not in ("get_boto3_client", "client") or not call.args:
            continue
        arg = call.args[0]
        if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
            continue
        for target in node.targets:
            key = _name(target)
            if key:
                mapping.setdefault(key, set()).add(arg.value)
    return mapping


def _name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def find_violations(ops: dict[str, dict[str, bool]]) -> list[str]:
    violations: list[str] = []
    all_services = list(ops)
    for path in sorted(SCRIPTS_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        svc_map = _service_of_client_calls(tree)
        parents = _parents(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            method = node.func.attr
            if not method.startswith(PREFIXES):
                continue
            recv = _name(node.func.value)
            services = svc_map.get(recv or "", set())
            candidates = [s for s in (services or all_services) if method in ops.get(s, {})]
            if not candidates or not all(ops[s][method] for s in candidates):
                continue
            if (path.name, method) in ALLOW or (path.name, "*") in ALLOW:
                continue
            # Passing the token (or a **kwargs dict that may hold it) = manual loop.
            if any(
                kw.arg is None or (kw.arg or "").lower() in TOKEN_NAMES
                for kw in node.keywords
            ):
                continue
            cur: Optional[ast.AST] = node
            in_while = False
            while cur is not None:
                if isinstance(cur, ast.While):
                    in_while = True
                    break
                cur = parents.get(cur)
            if in_while:
                continue
            violations.append(f"{path.relative_to(SCRIPTS_DIR.parent)}:{node.lineno} {method}")
    return violations


@pytest.fixture(scope="module")
def operations() -> dict[str, dict[str, bool]]:
    return _load_operations()


def test_no_list_call_reads_only_the_first_page(operations):
    violations = find_violations(operations)
    assert not violations, (
        "These calls return a continuation token in the botocore model but are "
        "neither paginated nor looped, so they read only page one. Use "
        "get_paginator()/a NextToken loop, or add a justified ALLOW entry:\n  "
        + "\n  ".join(violations)
    )


def test_scanner_flags_a_bare_first_page_call(operations, tmp_path, monkeypatch):
    """The scanner itself must catch the defect, or the guard above proves nothing."""
    bad = tmp_path / "bad_export.py"
    bad.write_text(
        "import utils\n"
        "c = utils.get_boto3_client('ssm', 'us-east-1')\n"
        "r = c.list_compliance_items()\n"
    )
    import sys
    monkeypatch.setattr(sys.modules[__name__], "SCRIPTS_DIR", tmp_path)
    found = find_violations(operations)
    assert any("list_compliance_items" in v for v in found)

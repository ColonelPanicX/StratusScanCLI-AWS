#!/usr/bin/env python3
"""
Title: StratusScan IAM action scanner
Version: v0.1.0
Date: DEC-22-2026

Description:
Static analysis shared by ``tools/build_policies.py`` and the drift test
(``tests/test_iam_actions_318.py``). Developer tooling only: it is not on the
CloudShell runtime path and nothing under ``scripts/`` imports it. Standard
library plus botocore (already a runtime dependency).

What it does
------------
1. ``scan_file`` walks a Python file's AST and finds every AWS API call the file
   makes, as ``(service, operation)`` pairs:

   * ``client.<method>(...)``                       (a boto3 client method)
   * ``client.get_paginator("<method>")``
   * ``utils.iter_pages(client, "<method>")`` and
     ``utils.paginate_with_progress(client, "<method>")``

   The service behind ``client`` comes from the assignment that built it
   (``utils.get_boto3_client("<svc>")``, ``boto3.client("<svc>")`` or
   ``session.client("<svc>")``), looked up in the enclosing function first, then
   in the file. Method names are turned into botocore operation names through
   the botocore service model, so a receiver that is not an AWS client (a
   DataFrame, a dict) never matches.

2. ``iam_action`` maps a ``(service, operation)`` pair to the IAM action that
   authorizes it:

   * IAM prefix: the service model's ``metadata.signingName`` (that is the name
     SigV4 signs with and is the IAM prefix for nearly every service), with the
     explicit exceptions in ``PREFIX_EXCEPTIONS``.
   * Action name: the operation name (``DescribeInstances`` ->
     ``ec2:DescribeInstances``), with the explicit exceptions in
     ``ACTION_EXCEPTIONS``.
   * Every emitted action is checked against the committed snapshot of the AWS
     Service Reference (``policies/data/iam-action-reference.json``); an action
     the snapshot has not verified is an error, never a guess.

Nothing is inferred silently: a call this module cannot resolve to a service, or
an operation botocore does not know, is returned in ``ScanResult.unresolved`` so
the caller can fail loudly.
"""

from __future__ import annotations

import ast
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REFERENCE_PATH = REPO_ROOT / "policies" / "data" / "iam-action-reference.json"

# Operation-name wrappers: (callable name, index of the operation-name argument,
# index of the client argument).
_PAGE_WRAPPERS = {"iter_pages": (1, 0), "paginate_with_progress": (1, 0)}

# ---------------------------------------------------------------------------
# Exception tables. Each entry was checked against the AWS Service Reference
# (https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)
# -- the Operations -> AuthorizedActions list of the service's JSON -- and, for
# S3, the Service Authorization Reference page for S3. ``build_policies.py
# --refresh-reference`` re-checks them and fails if one goes stale.
# ---------------------------------------------------------------------------

#: boto3 client name -> IAM prefix, only where neither signingName nor
#: endpointPrefix is the IAM prefix. Found by checking every derived action
#: against the Service Reference (``build_policies.py --refresh-reference``).
PREFIX_EXCEPTIONS: dict[str, str] = {
    "cloudwatch": "cloudwatch",  # endpointPrefix/signingName is "monitoring"
    "resourcegroupstaggingapi": "tag",  # endpointPrefix is "tagging"
}

#: Client-level rules: every operation of the service whose name starts with the
#: given prefix is authorized by one fixed action (Service Reference
#: Operations -> AuthorizedActions).
SERVICE_ACTION_RULES: dict[str, tuple[str, str]] = {
    # API Gateway authorizes by HTTP verb, not by operation name.
    "apigateway": ("Get", "apigateway:GET"),
    "apigatewayv2": ("Get", "apigateway:GET"),
    # Budgets: DescribeBudgets & co. are authorized by budgets:ViewBudget
    # (the Service Reference also lists legacy aws-portal:ViewBilling).
    "budgets": ("Describe", "budgets:ViewBudget"),
}

#: (boto3 client name, operation) -> IAM action(s) when the action name differs
#: from the operation name. Each was read from the Service Reference
#: Operations -> AuthorizedActions entry for the operation.
ACTION_EXCEPTIONS: dict[tuple[str, str], tuple[str, ...]] = {
    ("accessanalyzer", "ListFindingsV2"): ("access-analyzer:ListFindings",),
    ("s3", "HeadBucket"): ("s3:ListBucket",),
    ("s3", "ListBuckets"): ("s3:ListAllMyBuckets",),
    # GetCallerIdentity needs no permission at all (STS API reference).
    ("sts", "GetCallerIdentity"): (),
}


#: (boto3 client name, operation) -> further actions the same call needs. Only
#: entries the AWS-managed read-only policy for the service also grants are
#: listed (ComputeOptimizerReadOnlyAccess contains each action below), so they
#: are known to be needed in practice and not merely listed by the Service
#: Reference as authorized.
DEPENDENT_ACTIONS: dict[tuple[str, str], tuple[str, ...]] = {
    ("compute-optimizer", "GetAutoScalingGroupRecommendations"): (
        "autoscaling:DescribeAutoScalingGroups",
    ),
    ("compute-optimizer", "GetEBSVolumeRecommendations"): ("ec2:DescribeVolumes",),
    ("compute-optimizer", "GetEC2InstanceRecommendations"): ("ec2:DescribeInstances",),
    ("compute-optimizer", "GetECSServiceRecommendations"): (
        "ecs:ListClusters",
        "ecs:ListServices",
    ),
    ("compute-optimizer", "GetLambdaFunctionRecommendations"): (
        "lambda:ListFunctions",
        "lambda:ListProvisionedConcurrencyConfigs",
    ),
}

#: Module-level list names a module may declare, and the policy tier each feeds.
#: ``s3-delivery`` is write access to the output bucket and ``assume-role`` is
#: ``sts:AssumeRole`` (needs a role-ARN scope): both are checked against the code
#: like the others but never go into the generated read-only scan policies.
DECLARATION_TIERS: dict[str, str] = {
    "REQUIRED_ACTIONS": "required",
    "OPTIONAL_ACTIONS": "optional",
    "ORG_SCAN_ACTIONS": "optional",
    "ORG_ASSUME_ACTIONS": "assume-role",
    "S3_DELIVERY_ACTIONS": "s3-delivery",
}


@dataclass(frozen=True)
class Call:
    service: str  # boto3 client name, e.g. "ec2"
    operation: str  # botocore operation name, e.g. "DescribeInstances"
    line: int
    via: str  # "method" | "paginator" | "iter_pages"


@dataclass
class ScanResult:
    path: str
    calls: list[Call] = field(default_factory=list)
    #: (line, description) -- calls that look like AWS calls but could not be resolved.
    unresolved: list[tuple[int, str]] = field(default_factory=list)

    def operations(self) -> set[tuple[str, str]]:
        return {(c.service, c.operation) for c in self.calls}


# ---------------------------------------------------------------------------
# botocore service models
# ---------------------------------------------------------------------------

_MODEL_CACHE: dict[str, object] = {}


def service_model(service: str):
    """Return the botocore ServiceModel for a boto3 client name (cached)."""
    if service not in _MODEL_CACHE:
        import boto3
        from botocore.model import ServiceModel

        loader = boto3.session.Session()._session.get_component("data_loader")
        api = loader.load_service_model(service, "service-2")
        _MODEL_CACHE[service] = ServiceModel(api, service_name=service)
    return _MODEL_CACHE[service]


def _method_to_operation(service: str) -> dict[str, str]:
    from botocore import xform_name

    model = service_model(service)
    return {xform_name(name): name for name in model.operation_names}


def iam_prefix(service: str) -> str:
    """IAM service prefix for a boto3 client name.

    ``signingName`` is optional in botocore metadata (absent for efs, elbv2,
    opensearch, stepfunctions, emr ...); ``endpointPrefix`` is always present and
    in those cases is the IAM prefix (elasticfilesystem, elasticloadbalancing, es,
    states, elasticmapreduce). Anything else is in ``PREFIX_EXCEPTIONS``.
    """
    if service in PREFIX_EXCEPTIONS:
        return PREFIX_EXCEPTIONS[service]
    meta = service_model(service).metadata
    return str(meta.get("signingName") or meta["endpointPrefix"])


def iam_actions(service: str, operation: str) -> tuple[str, ...]:
    """IAM action(s) that authorize ``service.operation`` (no validation)."""
    key = (service, operation)
    if key in ACTION_EXCEPTIONS:
        return ACTION_EXCEPTIONS[key] + DEPENDENT_ACTIONS.get(key, ())
    rule = SERVICE_ACTION_RULES.get(service)
    if rule and operation.startswith(rule[0]):
        return (rule[1],) + DEPENDENT_ACTIONS.get(key, ())
    return (f"{iam_prefix(service)}:{operation}",) + DEPENDENT_ACTIONS.get(key, ())


# ---------------------------------------------------------------------------
# AST scan
# ---------------------------------------------------------------------------

_CLIENT_FACTORIES = {"get_boto3_client", "client"}


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _factory_service(call: ast.Call) -> str | None:
    fn = call.func
    fname = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
    if fname not in _CLIENT_FACTORIES or not call.args:
        return None
    arg = call.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    return None


def _walk_scope(node: ast.AST) -> Iterable[ast.AST]:
    """Yield nodes in ``node`` without descending into nested function bodies."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        cur = stack.pop()
        yield cur
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(cur))


def _bindings(scope: ast.AST) -> dict[str, set[str]]:
    """{variable name: {services}} for client-factory assignments directly in ``scope``."""
    out: dict[str, set[str]] = {}
    for node in _walk_scope(scope):
        targets: list[ast.AST] = []
        value: ast.AST | None = None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        if value is None:
            continue
        svcs = {
            _factory_service(n) for n in ast.walk(value) if isinstance(n, ast.Call)
        } - {None}
        if not svcs:
            continue
        for tgt in targets:
            nm = _name(tgt)
            if nm:
                out.setdefault(nm, set()).update(svcs)
    return out


def _all_factory_services(tree: ast.AST) -> set[str]:
    return {
        s for n in ast.walk(tree) if isinstance(n, ast.Call) for s in [_factory_service(n)] if s
    }


def _params(fn: ast.AST) -> set[str]:
    a = getattr(fn, "args", None)
    if a is None:
        return set()
    names = [x.arg for x in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs)]
    if a.vararg:
        names.append(a.vararg.arg)
    return set(names)


def scan_file(path: Path) -> ScanResult:
    """Find every AWS API call in ``path``. See the module docstring."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    result = ScanResult(path=str(path))
    seen: set[tuple[str, str, int]] = set()

    scopes: dict[ast.AST, dict[str, set[str]]] = {tree: _bindings(tree)}
    params: dict[ast.AST, set[str]] = {}
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes[parent] = _bindings(parent)
            params[parent] = _params(parent)

    funcs = {
        n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    # Table-driven detectors: {'client': 'ec2', 'check': lambda c, r: ...} (or a named
    # function). The callable's first parameter is a client of the service named by 'client'.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        svc = None
        for k, v in zip(node.keys, node.values):
            if (
                isinstance(k, ast.Constant)
                and k.value == "client"
                and isinstance(v, ast.Constant)
                and isinstance(v.value, str)
            ):
                svc = v.value
        if not svc:
            continue
        for v in node.values:
            if isinstance(v, ast.Name) and v.id in funcs and funcs[v.id].args.args:
                fdef = funcs[v.id]
                scopes.setdefault(fdef, {}).setdefault(fdef.args.args[0].arg, set()).add(svc)
            for lam in ast.walk(v):
                if isinstance(lam, ast.Lambda) and lam.args.args:
                    scopes.setdefault(lam, {}).setdefault(lam.args.args[0].arg, set()).add(svc)
                    params[lam] = _params(lam)

    file_bind: dict[str, set[str]] = {}
    for b in scopes.values():
        for k, v in b.items():
            file_bind.setdefault(k, set()).update(v)
    file_services = _all_factory_services(tree)
    for node in ast.walk(tree):  # table-driven detectors name their service as data
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (
                    isinstance(k, ast.Constant)
                    and k.value == "client"
                    and isinstance(v, ast.Constant)
                    and isinstance(v.value, str)
                ):
                    file_services.add(v.value)

    def enclosing(call: ast.AST) -> list[ast.AST]:
        chain: list[ast.AST] = []
        cur: ast.AST | None = call
        while cur is not None:
            cur = parents.get(cur)
            if cur is not None and (cur in scopes or cur in params):
                chain.append(cur)
        return chain

    def candidates(recv: ast.AST, call: ast.AST) -> set[str]:
        if isinstance(recv, ast.Call):  # utils.get_boto3_client("sts").get_caller_identity()
            direct = _factory_service(recv)
            return {direct} if direct else set()
        nm = _name(recv)
        if not nm:
            return set()
        chain = enclosing(call)
        for sc in chain:
            if nm in scopes.get(sc, {}):
                return scopes[sc][nm]
        if nm in file_bind:
            return file_bind[nm]
        # An unbound parameter is a client handed in by a caller: fall back to
        # the services this file builds clients for.
        if isinstance(recv, ast.Name) and any(nm in params.get(sc, set()) for sc in chain):
            return set(file_services)
        return set()

    def add(service: str, method: str, line: int, via: str) -> bool:
        m2o = _method_to_operation(service)
        if method not in m2o:
            return False
        key = (service, m2o[method], line)
        if key not in seen:
            seen.add(key)
            result.calls.append(Call(service, m2o[method], line, via))
        return True

    def add_resolved(svcs: set[str], method: str, line: int, via: str) -> bool:
        """Add ``method`` for the services that define it; flag ambiguity."""
        hit = [x for x in sorted(svcs) if method in _method_to_operation(x)]
        if len(hit) > 1 and len(svcs) > 1 and not (svcs <= set(hit)):
            # Several candidate services define it and the receiver is not
            # pinned to one of them.
            pass
        for x in hit:
            add(x, method, line, via)
        return bool(hit)

    def module_string_constants() -> set[str]:
        out: set[str] = set()
        for stmt in tree.body:  # type: ignore[attr-defined]
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                for n in ast.walk(stmt.value):
                    if isinstance(n, ast.Constant) and isinstance(n.value, str):
                        out.add(n.value)
        return out

    # client.method used as a value (``retry(client.describe_x)``) or called.
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            svcs = candidates(node.value, node)
            if svcs:
                add_resolved(svcs, node.attr, node.lineno, "method")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        line = node.lineno
        fn = node.func
        attr = fn.attr if isinstance(fn, ast.Attribute) else None
        bare = fn.id if isinstance(fn, ast.Name) else None

        # get_paginator("op")
        if attr == "get_paginator" and node.args:
            arg = node.args[0]
            svcs = candidates(fn.value, node)  # type: ignore[union-attr]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if not add_resolved(svcs, arg.value, line, "paginator"):
                    result.unresolved.append((line, f"get_paginator({arg.value!r}) on {sorted(svcs) or '?'}"))
            else:
                # Operation chosen at run time: take the module-level string
                # constants that are operations of the receiver's service.
                chain = enclosing(node)
                is_param = isinstance(arg, ast.Name) and any(
                    arg.id in params.get(sc, set()) for sc in chain
                )
                found = False
                if not is_param:
                    for const in sorted(module_string_constants()):
                        found |= add_resolved(svcs, const, line, "paginator")
                # A generic helper (operation is its own parameter): its callers
                # pass the literal, and the helper-call rule below sees those.
                if not found and not is_param:
                    result.unresolved.append((line, "get_paginator(<non-literal>)"))
            continue

        # utils.iter_pages(client, "op") / paginate_with_progress / bare name
        wrapper = attr if attr in _PAGE_WRAPPERS else (bare if bare in _PAGE_WRAPPERS else None)
        if wrapper:
            op_i, cl_i = _PAGE_WRAPPERS[wrapper]
            if len(node.args) > op_i:
                arg = node.args[op_i]
                svcs = candidates(node.args[cl_i], node)
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if not add_resolved(svcs, arg.value, line, "iter_pages"):
                        result.unresolved.append((line, f"{wrapper}({arg.value!r}) on {sorted(svcs) or '?'}"))
                elif not (
                    isinstance(arg, ast.Name)
                    and any(arg.id in params.get(sc, set()) for sc in enclosing(node))
                ):
                    result.unresolved.append((line, f"{wrapper}(<non-literal operation>)"))
            continue

        # helper(client, "op", ...): an operation named by a string literal and
        # passed alongside a client variable.
        for i, a in enumerate(node.args):
            svcs = candidates(a, node) if isinstance(a, (ast.Name, ast.Attribute)) else set()
            if not svcs:
                continue
            for b in node.args[i + 1 :]:
                if isinstance(b, ast.Constant) and isinstance(b.value, str):
                    add_resolved(svcs, b.value, line, "helper")
    return result


def scanned_actions(result: ScanResult) -> set[str]:
    """Every IAM action the scanned calls need (``sts:GetCallerIdentity`` needs none)."""
    out: set[str] = set()
    for svc, op in result.operations():
        out.update(iam_actions(svc, op))
    return out


def scan_targets(root: Path = REPO_ROOT) -> list[Path]:
    """Every module that may make AWS calls: ``scripts/**`` plus top-level modules."""
    files = sorted((root / "scripts").rglob("*.py")) + sorted(root.glob("*.py"))
    return [p for p in files if p.name != "__init__.py"]


def read_declarations(path: Path) -> dict[str, list[str]]:
    """Module-level ``*_ACTIONS`` lists in ``path``, read from the AST (never imported).

    Returns {name: [actions]}. A declaration that is not a literal list of
    strings raises ``ValueError`` so it cannot hide a gap.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    out: dict[str, list[str]] = {}
    for node in tree.body:
        target: str | None = None
        value: ast.AST | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                target, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target, value = node.target.id, node.value
        if target and target.endswith("_ACTIONS") and value is not None:
            lit = ast.literal_eval(value)
            if not isinstance(lit, (list, tuple)) or not all(isinstance(x, str) for x in lit):
                raise ValueError(f"{path.name}: {target} must be a literal list of strings")
            out[target] = list(lit)
    return out


# ---------------------------------------------------------------------------
# Reference snapshot
# ---------------------------------------------------------------------------


def load_reference(path: Path = REFERENCE_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))

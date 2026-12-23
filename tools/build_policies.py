#!/usr/bin/env python3
"""
Title: StratusScan IAM policy generator
Version: v0.1.0
Date: DEC-22-2026

Description:
Builds the IAM policy documents in ``policies/`` and the exporter-to-permission
table from the ``REQUIRED_ACTIONS`` lists each module declares in code
(Issue #318). Developer tool: not on the CloudShell runtime path, nothing under
``scripts/`` imports it.

The lists are kept honest by ``tests/test_iam_actions_318.py``, which scans every
module's AST for AWS calls and fails when a call's action is not declared or a
declared action is never called. This tool turns the lists into policies:

* ``policies/<partition>-<tier>-permissions.json``
    The complete policy for the partition and tier. ``tier`` is ``required``
    (every run) or ``optional`` (paid, opt-in or support-plan-dependent
    services: see ``OPTIONAL_TIER_MODULES``). GovCloud leaves out every action
    whose service is in ``utils.GOVCLOUD_UNAVAILABLE_SERVICES``.
* ``policies/<partition>-<tier>-permissions-part<N>.json``
    Written only when the complete policy is longer than one customer managed
    policy may be. IAM allows 6,144 characters per managed policy and does not
    count white space (IAM and STS quotas page, "IAM and STS character limits");
    parts are filled to ``PART_LIMIT`` characters of non-white space, so the
    parts are deployable and the unnumbered file is the complete list for review.
* ``policies/EXPORTER-PERMISSIONS.md``
    Per exporter: each action, and whether the AWS managed policies
    ``SecurityAudit``, ``ViewOnlyAccess`` and ``ReadOnlyAccess`` grant it, from
    the snapshot in ``policies/data/managed-policies.json``.

Usage:
    python tools/build_policies.py                    # report what would change
    python tools/build_policies.py --write            # regenerate policies/
    python tools/build_policies.py --check            # exit 1 if policies/ is stale
    python tools/build_policies.py --suggest          # per-module drift, as paste-ready lists
    python tools/build_policies.py --refresh-reference  # network: re-verify actions
    python tools/build_policies.py --refresh-managed    # network: re-snapshot managed policies

``--refresh-*`` need internet access to ``servicereference.us-east-1.amazonaws.com``
and ``docs.aws.amazon.com``; everything else is offline. A botocore at or above
the project floor is required (the service models are read from it).
"""

from __future__ import annotations

import argparse
import ast
import datetime
import functools
import html
import json
import re
import sys
import urllib.request
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import iam_scan  # noqa: E402

REPO_ROOT = iam_scan.REPO_ROOT
POLICIES_DIR = REPO_ROOT / "policies"
DATA_DIR = POLICIES_DIR / "data"
MANAGED_PATH = DATA_DIR / "managed-policies.json"
TABLE_PATH = POLICIES_DIR / "EXPORTER-PERMISSIONS.md"

#: IAM limit per managed policy, white space excluded (IAM and STS quotas page).
MANAGED_POLICY_LIMIT = 6144
#: Parts are filled to this many non-white-space characters, leaving headroom.
PART_LIMIT = 6000

PARTITIONS = {"commercial": "aws", "govcloud": "aws-us-gov"}

#: Exporters whose actions go in the *optional* policy: they need a paid API,
#: an opt-in service enablement, a Business-or-higher AWS Support plan, or sit
#: outside the core inventory. Matches the optional categories the policies
#: already documented (ML/AI, global edge, marketing, marketplace, Cost
#: Explorer). Everything else is *required*.
OPTIONAL_TIER_MODULES = frozenset({
    # ML / AI
    "sagemaker_export", "bedrock_export", "comprehend_export", "rekognition_export",
    # Global edge
    "cloudfront_export", "globalaccelerator_export",
    # Mobile / marketing
    "ses_pinpoint_export",
    # Marketplace
    "marketplace_export",
    # Cost and billing: Cost Explorer requests are billed per call; Compute
    # Optimizer and Cost Optimization Hub need enrollment; Trusted Advisor and
    # Health need a Business-or-higher Support plan.
    "billing_export", "cost_anomaly_detection_export", "cost_categories_export",
    "cost_optimization_hub_export", "compute_optimizer_export", "savings_plans_export",
    "reserved_instances_export", "budgets_export", "trusted_advisor_cost_optimization_export",
    "health_export", "bill_crosscheck",
})

TIER_ORDER = ("required", "optional")


# ---------------------------------------------------------------------------
# Model: what each module declares and what the code calls
# ---------------------------------------------------------------------------


class ModuleActions:
    """Declared and scanned actions of one module."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.name = path.stem
        self.declared = iam_scan.read_declarations(path)
        scan = iam_scan.scan_file(path)
        self.scan = scan
        self.scanned = iam_scan.scanned_actions(scan)
        self.action_services: dict[str, set[str]] = {}
        for c in scan.calls:
            for act in iam_scan.iam_actions(c.service, c.operation):
                self.action_services.setdefault(act, set()).add(c.service)
        self.gov_exit = exits_on_govcloud(path)

    def declared_all(self) -> set[str]:
        return {a for acts in self.declared.values() for a in acts}

    def by_tier(self) -> dict[str, set[str]]:
        """Declared actions grouped by policy tier (see DECLARATION_TIERS)."""
        out: dict[str, set[str]] = {}
        for var, acts in self.declared.items():
            tier = iam_scan.DECLARATION_TIERS.get(var)
            if tier is None:
                raise ValueError(f"{self.path.name}: unknown declaration {var}")
            if tier == "required" and self.name in OPTIONAL_TIER_MODULES:
                tier = "optional"
            out.setdefault(tier, set()).update(acts)
        return out


def load_modules(targets: Iterable[Path] | None = None) -> list[ModuleActions]:
    mods = []
    for path in targets if targets is not None else iam_scan.scan_targets():
        m = ModuleActions(path)
        if m.declared or m.scanned:
            mods.append(m)
    return mods


def drift(m: ModuleActions) -> tuple[set[str], set[str]]:
    """(called but not declared, declared but never called)."""
    return m.scanned - m.declared_all(), m.declared_all() - m.scanned


# ---------------------------------------------------------------------------
# Policy documents
# ---------------------------------------------------------------------------


def _gov_unavailable() -> frozenset:
    sys.path.insert(0, str(REPO_ROOT))
    import utils

    return utils.GOVCLOUD_UNAVAILABLE_SERVICES


def exits_on_govcloud(path: Path) -> bool:
    """True when the script ends itself (``sys.exit``) after an
    ``is_service_available_in_partition(<service with no GovCloud endpoint>)`` check,
    so none of its calls run in ``aws-us-gov``."""
    gone = _gov_unavailable()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        test = node.test
        if not (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)):
            continue
        call = test.operand
        if not (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "is_service_available_in_partition"
            and call.args
            and isinstance(call.args[0], ast.Constant)
            and call.args[0].value in gone
        ):
            continue
        for sub in ast.walk(ast.Module(body=node.body, type_ignores=[])):
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "exit"
            ):
                return True
    return False


def govcloud_ok(action: str, module: ModuleActions) -> bool:
    """False when the action cannot be used in aws-us-gov: every call that needs it
    is on a service with no GovCloud endpoint, or the whole script exits there."""
    if module.gov_exit:
        return False
    services = module.action_services.get(action)
    return not (services and services <= _gov_unavailable())


def tier_actions(mods: list[ModuleActions], partition_key: str) -> dict[str, list[str]]:
    """{tier: sorted actions} for a partition, optional minus what required grants."""
    out: dict[str, set[str]] = {t: set() for t in TIER_ORDER}
    for m in mods:
        for tier, acts in m.by_tier().items():
            if tier not in out:
                continue
            for a in acts:
                if partition_key == "govcloud" and not govcloud_ok(a, m):
                    continue
                out[tier].add(a)
    out["optional"] -= out["required"]
    return {t: sorted(a) for t, a in out.items()}


def render_policy(actions: list[str], sid: str) -> str:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": sid, "Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    return json.dumps(doc, indent=2) + "\n"


def policy_chars(text: str) -> int:
    """Characters IAM counts toward the managed-policy limit (white space excluded)."""
    return len(re.sub(r"\s", "", text))


def split_parts(actions: list[str], sid_base: str) -> list[list[str]]:
    """Greedy fill of the sorted list; each part's counted size stays <= PART_LIMIT.

    Sizes are computed from the rendered text of an empty policy plus, per action,
    its quoted length and a comma, then confirmed by ``build_policy_files`` against
    the real rendering.
    """
    parts: list[list[str]] = []
    cur: list[str] = []
    cur_size = 0
    for a in actions:
        sid = f"{sid_base}Part{len(parts) + 1}"
        base = policy_chars(render_policy([], sid))
        add = len(a) + 3  # two quotes and a comma
        if cur and base + cur_size + add > PART_LIMIT:
            parts.append(cur)
            cur, cur_size = [], 0
        cur.append(a)
        cur_size += add
    if cur:
        parts.append(cur)
    return parts


def build_policy_files(mods: list[ModuleActions]) -> dict[Path, str]:
    files: dict[Path, str] = {}
    for pname, pkey in (("commercial", "commercial"), ("govcloud", "govcloud")):
        by_tier = tier_actions(mods, pkey)
        for tier in TIER_ORDER:
            acts = by_tier[tier]
            base = f"{pname}-{tier}-permissions"
            sid = f"StratusScan{pname.capitalize()}{tier.capitalize()}"
            files[POLICIES_DIR / f"{base}.json"] = render_policy(acts, sid)
            if policy_chars(files[POLICIES_DIR / f"{base}.json"]) > MANAGED_POLICY_LIMIT:
                for i, part in enumerate(split_parts(acts, sid), start=1):
                    text = render_policy(part, f"{sid}Part{i}")
                    if policy_chars(text) > MANAGED_POLICY_LIMIT:
                        raise RuntimeError(f"{base}-part{i}: {policy_chars(text)} chars > limit")
                    files[POLICIES_DIR / f"{base}-part{i}.json"] = text
    return files


def stale_part_files(files: dict[Path, str]) -> list[Path]:
    """Generated-looking part files on disk that this run no longer produces."""
    pat = re.compile(r"^(commercial|govcloud)-(required|optional)-permissions-part\d+\.json$")
    return sorted(p for p in POLICIES_DIR.glob("*.json") if pat.match(p.name) and p not in files)


# ---------------------------------------------------------------------------
# Managed-policy snapshot and IAM wildcard matching
# ---------------------------------------------------------------------------

MANAGED_POLICIES = {
    "SecurityAudit": "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html",
    "ViewOnlyAccess": "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html",
    "ReadOnlyAccess": "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html",
    "ComputeOptimizerReadOnlyAccess": "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ComputeOptimizerReadOnlyAccess.html",
}
COVERAGE_POLICIES = ("SecurityAudit", "ViewOnlyAccess", "ReadOnlyAccess")


def load_managed(path: Path = MANAGED_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def wildcard_match(pattern: str, action: str) -> bool:
    """IAM action matching: ``*`` any run, ``?`` one character, case-insensitive.

    IAM compares action names without regard to case and treats only ``*`` and
    ``?`` as wildcards (IAM JSON policy elements: Action).
    """
    return _compile(pattern).fullmatch(action) is not None


@functools.cache
def _compile(pattern: str):
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(rx, re.IGNORECASE)


_INDEX: dict = {}


def _statement_index(managed: dict, policy: str) -> list:
    """[(exact lower-case set, [wildcard patterns], full)] per statement, cached."""
    key = (id(managed), policy)
    if key not in _INDEX:
        idx = []
        for st in managed["policies"][policy]["statements"]:
            exact = {a.lower() for a in st["actions"] if "*" not in a and "?" not in a}
            wild = [a for a in st["actions"] if "*" in a or "?" in a]
            idx.append((exact, wild, st["resource"] == ["*"] and not st["has_condition"]))
        _INDEX[key] = idx
    return _INDEX[key]


def coverage(managed: dict, policy: str, action: str) -> str:
    """``yes`` (granted on all resources), ``partial`` (only resource-scoped or
    conditional statements match) or ``no``."""
    best = "no"
    for exact, wild, full in _statement_index(managed, policy):
        if action.lower() in exact or any(wildcard_match(p, action) for p in wild):
            if full:
                return "yes"
            best = "partial"
    return best


def _page_policy(url: str) -> tuple[dict, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "stratusscan-policy-builder"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (fixed https URLs)
        raw = resp.read().decode("utf-8")
    text = html.unescape(re.sub(r"<[^>]+>", "", raw))
    ver = re.search(r"Policy version:\s*(v\d+)", text)
    marker = text.find('"Version" : "2012-10-17"')
    if marker < 0 or not ver:
        raise RuntimeError(f"could not find the policy document / version in {url}")
    start = text.rfind("{", 0, marker)
    end = text.find("\n}", marker) + 2
    return json.loads(text[start:end]), ver.group(1)


def refresh_managed() -> int:
    policies: dict[str, dict] = {}
    for name, url in MANAGED_POLICIES.items():
        doc, ver = _page_policy(url)
        stmts = []
        for st in doc["Statement"]:
            if st.get("Effect") != "Allow" or "Action" not in st:
                raise RuntimeError(f"{name}: unsupported statement (Effect/NotAction): {st.get('Sid')}")
            acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            res = st.get("Resource", [])
            res = res if isinstance(res, list) else [res]
            stmts.append({
                "sid": st.get("Sid", ""),
                "resource": res if res == ["*"] else ["<scoped>"],
                "has_condition": "Condition" in st,
                "actions": sorted(acts),
            })
        policies[name] = {"source": url, "version": ver, "statements": stmts}
        print(f"{name}: {ver}, {sum(len(s['actions']) for s in stmts)} actions")
    snap = {
        "_comment": "Snapshot of AWS managed policy documents (AWS Managed Policy Reference). "
        "Regenerate: python tools/build_policies.py --refresh-managed",
        "retrieved": datetime.date.today().isoformat(),
        "policies": policies,
    }
    DATA_DIR.mkdir(exist_ok=True)
    MANAGED_PATH.write_text(json.dumps(snap, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {MANAGED_PATH}")
    return 0


# ---------------------------------------------------------------------------
# Service Reference verification
# ---------------------------------------------------------------------------


def all_derived_actions(mods: list[ModuleActions]) -> set[str]:
    out: set[str] = set()
    for m in mods:
        out |= m.scanned | m.declared_all()
    return out


def refresh_reference(mods: list[ModuleActions]) -> int:
    """Verify every action against the AWS Service Reference, then snapshot them."""

    def get(url: str):
        req = urllib.request.Request(url, headers={"User-Agent": "stratusscan-policy-builder"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            return json.load(resp)

    index = {e["service"]: e["url"] for e in get("https://servicereference.us-east-1.amazonaws.com/")}
    refs: dict[str, dict] = {}
    unknown: list[str] = []
    verified: list[str] = []
    for action in sorted(all_derived_actions(mods)):
        prefix, name = action.split(":", 1)
        if prefix not in index:
            unknown.append(f"{action} (no Service Reference for prefix {prefix!r})")
            continue
        if prefix not in refs:
            refs[prefix] = get(index[prefix])
        if name in {a["Name"] for a in refs[prefix]["Actions"]}:
            verified.append(action)
        else:
            unknown.append(f"{action} (not an action of {prefix})")
    if unknown:
        print("Not verified against the Service Reference:\n  " + "\n  ".join(unknown))
        print("Fix the mapping in tools/iam_scan.py (PREFIX_EXCEPTIONS / ACTION_EXCEPTIONS / "
              "SERVICE_ACTION_RULES) and re-run. Snapshot NOT written.")
        return 1
    snap = {
        "_comment": "Every IAM action the code declares, verified to exist in the AWS Service "
        "Reference. Regenerate: python tools/build_policies.py --refresh-reference",
        "source": "https://servicereference.us-east-1.amazonaws.com/",
        "retrieved": datetime.date.today().isoformat(),
        "verified_actions": verified,
    }
    DATA_DIR.mkdir(exist_ok=True)
    iam_scan.REFERENCE_PATH.write_text(json.dumps(snap, indent=1) + "\n", encoding="utf-8")
    print(f"verified {len(verified)} actions; wrote {iam_scan.REFERENCE_PATH}")
    return 0


# ---------------------------------------------------------------------------
# Exporter permission table
# ---------------------------------------------------------------------------

_MARK = {"yes": "yes", "partial": "partial", "no": "NO"}


def build_table(mods: list[ModuleActions], managed: dict) -> str:
    rows: list[tuple[str, list[tuple[str, str, dict[str, str]]]]] = []
    gaps: dict[str, list[str]] = {}
    for m in sorted(mods, key=lambda x: x.name):
        by_tier = m.by_tier()
        lines = []
        for tier in ("required", "optional", "assume-role", "s3-delivery"):
            for a in sorted(by_tier.get(tier, set())):
                cov = {p: coverage(managed, p, a) for p in COVERAGE_POLICIES}
                lines.append((a, tier, cov))
        if lines:
            rows.append((m.name, lines))
        g = sorted(
            a for a, tier, cov in lines
            if tier in ("required", "optional")
            and cov["SecurityAudit"] != "yes"
            and cov["ViewOnlyAccess"] != "yes"
        )
        if g:
            gaps[m.name] = g

    pol = managed["policies"]
    out: list[str] = []
    w = out.append
    w("# Exporter permissions")
    w("")
    w("Generated by `tools/build_policies.py` from the `REQUIRED_ACTIONS` lists in each module. "
      "Do not edit by hand: `tests/test_iam_actions_318.py` fails when this file is stale.")
    w("")
    w("Managed-policy contents are a snapshot of the AWS Managed Policy Reference, retrieved "
      f"{managed['retrieved']}: " + ", ".join(
          f"`{n}` {pol[n]['version']}" for n in COVERAGE_POLICIES) + ". "
      "Refresh with `python tools/build_policies.py --refresh-managed`.")
    w("")
    w("How to read it:")
    w("")
    w("- `yes`: a statement on all resources with no condition grants the action (IAM `*`/`?` "
      "wildcards matched, case-insensitive).")
    w("- `partial`: only a resource-scoped or conditional statement matches, so it does not "
      "cover the call as the exporter makes it.")
    w("- `NO`: no statement matches.")
    w("- Tier: `required` actions are in `*-required-permissions*.json`, `optional` in "
      "`*-optional-permissions*.json`. `assume-role` and `s3-delivery` are not in either; see "
      "`policies/README.md`.")
    w("- GovCloud: `n/a` means the action's service has no `aws-us-gov` endpoint "
      "(`utils.GOVCLOUD_UNAVAILABLE_SERVICES`), so the GovCloud policies omit it.")
    w("")
    w("## Gaps against SecurityAudit + ViewOnlyAccess")
    w("")
    w("Actions that neither `SecurityAudit` nor `ViewOnlyAccess` grants in full. A role limited to "
      "those two managed policies needs these added (the generated policies list them all).")
    w("")
    w("| Exporter | Actions outside SecurityAudit + ViewOnlyAccess |")
    w("|---|---|")
    for name in sorted(gaps):
        w(f"| `{name}` | " + ", ".join(f"`{a}`" for a in gaps[name]) + " |")
    w("")
    clean = sorted(m.name for m in mods if m.name not in gaps and m.declared_all())
    w(f"Exporters fully covered by SecurityAudit and/or ViewOnlyAccess: {len(clean)} of "
      f"{len(clean) + len(gaps)}.")
    w("")
    w("## Every exporter, every action")
    w("")
    for name, lines in rows:
        w(f"### `{name}`")
        w("")
        w("| Action | Tier | SecurityAudit | ViewOnlyAccess | ReadOnlyAccess | GovCloud |")
        w("|---|---|---|---|---|---|")
        for a, tier, cov in lines:
            svc_unavailable = not govcloud_ok(a, next(m for m in mods if m.name == name))
            w(f"| `{a}` | {tier} | {_MARK[cov['SecurityAudit']]} | {_MARK[cov['ViewOnlyAccess']]} | "
              f"{_MARK[cov['ReadOnlyAccess']]} | {'n/a' if svc_unavailable else 'yes'} |")
        w("")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_all(mods: list[ModuleActions]) -> dict[Path, str]:
    files = build_policy_files(mods)
    files[TABLE_PATH] = build_table(mods, load_managed())
    return files


def suggest(mods: list[ModuleActions]) -> int:
    bad = 0
    for m in mods:
        missing, stale = drift(m)
        if not (missing or stale):
            continue
        bad += 1
        print(f"\n{m.path.relative_to(REPO_ROOT)}")
        if missing:
            print("  called but not declared:", ", ".join(sorted(missing)))
        if stale:
            print("  declared but never called:", ", ".join(sorted(stale)))
        print("  REQUIRED_ACTIONS = [")
        for a in sorted(m.scanned):
            print(f'      "{a}",')
        print("  ]")
    if not bad:
        print("No drift: every module's declared actions match the AWS calls in its code.")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true", help="regenerate policies/")
    g.add_argument("--check", action="store_true", help="exit 1 if policies/ is stale")
    g.add_argument("--suggest", action="store_true", help="show declared-vs-called drift")
    g.add_argument("--refresh-reference", action="store_true", help="network: verify actions")
    g.add_argument("--refresh-managed", action="store_true", help="network: snapshot managed policies")
    args = ap.parse_args(argv)

    if args.refresh_managed:
        return refresh_managed()
    mods = load_modules()
    if args.refresh_reference:
        return refresh_reference(mods)
    if args.suggest:
        return suggest(mods)

    files = build_all(mods)
    changed = [p for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    stale = stale_part_files(files)
    for p, text in sorted(files.items()):
        n = policy_chars(text) if p.suffix == ".json" else len(text)
        print(f"{'CHANGED' if p in changed else 'ok     '} {p.relative_to(REPO_ROOT)} ({n} chars)")
    for p in stale:
        print(f"STALE   {p.relative_to(REPO_ROOT)} (no longer generated; remove it)")
    if args.check:
        return 1 if (changed or stale) else 0
    if args.write:
        for p in changed:
            p.write_text(files[p], encoding="utf-8")
        print(f"wrote {len(changed)} file(s)")
        return 1 if stale else 0
    print("dry run: re-run with --write to regenerate")
    return 0


if __name__ == "__main__":
    sys.exit(main())

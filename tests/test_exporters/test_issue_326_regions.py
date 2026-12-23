#!/usr/bin/env python3
"""
Regression tests for issue #326: scan the regions that were requested, and say
when that fails. Each test fails on the code at 8d66f40.
"""

import ast
import datetime
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import s3_export  # noqa: E402
import security_hub_export  # noqa: E402
import services_in_use_export  # noqa: E402
import xray_export  # noqa: E402

import utils  # noqa: E402

EXPORTERS = sorted((ROOT / "scripts").glob("*_export.py"))


def _calls_region_prompt(path: Path) -> bool:
    return any(
        isinstance(n, ast.Attribute) and n.attr == "prompt_region_selection"
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
    )


CALLERS = [p for p in EXPORTERS if _calls_region_prompt(p)]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for var in ("STRATUSSCAN_REGIONS", "STRATUSSCAN_AUTO_RUN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(utils, "_SCRIPT_ARGS", None)
    utils.reset_failure_ledger()
    yield
    utils.reset_failure_ledger()


# --- no exporter picks its own regions from config -------------------------

@pytest.mark.parametrize("path", EXPORTERS, ids=lambda p: p.name)
def test_exporter_never_reads_default_regions_from_config(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    hits = [
        n.lineno for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and n.value == "default_regions"
    ]
    assert not hits, f"{path.name} reads config default_regions at line(s) {hits}"


@pytest.mark.parametrize("path", EXPORTERS, ids=lambda p: p.name)
def test_exporter_has_no_region_list_of_its_own(path):
    """No hard-coded region fallbacks: a shortlist hides a failed region lookup."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.List):
            values = [e.value for e in n.elts if isinstance(e, ast.Constant)]
            assert not (len(values) >= 3 and "us-east-1" in values and "us-west-2" in values), (
                f"{path.name}:{n.lineno} hard-codes a region list"
            )


@pytest.mark.parametrize("name", ["security_hub", "eks", "compute_optimizer"])
def test_formerly_independent_exporters_use_the_requested_regions(name):
    text = (ROOT / "scripts" / f"{name}_export.py").read_text(encoding="utf-8")
    assert "prompt_region_selection" in text


# --- X-M10: back / exit never reach collection code -------------------------

@pytest.mark.parametrize("path", CALLERS, ids=lambda p: p.name)
def test_every_region_prompt_caller_handles_back_and_exit(path):
    text = path.read_text(encoding="utf-8")
    assert "'back'" in text or '"back"' in text, f"{path.name} ignores 'back'"
    assert "'exit'" in text or '"exit"' in text, f"{path.name} ignores 'exit'"


@pytest.mark.parametrize("choice,code", [("back", 10), ("exit", 11)])
def test_navigation_string_exits_instead_of_scanning(monkeypatch, choice, code):
    monkeypatch.setattr(utils, "ensure_dependencies", lambda *a, **k: True)
    monkeypatch.setattr(utils, "setup_logging", lambda *a, **k: None)
    monkeypatch.setattr(utils, "log_script_start", lambda *a, **k: None)
    monkeypatch.setattr(utils, "print_script_banner", lambda *a, **k: ("111111111111", "T"))
    monkeypatch.setattr(utils, "prompt_region_selection", lambda *a, **k: choice)
    collect = MagicMock()
    monkeypatch.setattr(xray_export, "collect_sampling_rules", collect)
    with pytest.raises(SystemExit) as exc:
        xray_export.main()
    assert exc.value.code == code
    collect.assert_not_called()


# --- requested regions = scanned regions -----------------------------------

def test_env_regions_are_honored_without_auto_run(monkeypatch):
    monkeypatch.setenv("STRATUSSCAN_REGIONS", "eu-central-1, eu-west-3")
    assert utils.prompt_region_selection() == ["eu-central-1", "eu-west-3"]


def test_flag_regions_are_honored(monkeypatch):
    ns = MagicMock(region=None, regions="ap-south-1,sa-east-1", all_regions=False)
    monkeypatch.setattr(utils, "_SCRIPT_ARGS", ns)
    assert utils.prompt_region_selection() == ["ap-south-1", "sa-east-1"]


def test_security_hub_scans_exactly_the_requested_regions(monkeypatch):
    monkeypatch.setenv("STRATUSSCAN_REGIONS", "eu-central-1")
    monkeypatch.setenv("STRATUSSCAN_AUTO_RUN", "1")
    # Template config as shipped: the old code scanned these instead.
    monkeypatch.setattr(
        utils, "get_config", lambda: ({}, {"default_regions": ["us-east-1", "us-west-2"]})
    )
    monkeypatch.setattr(utils, "setup_logging", lambda *a, **k: None)
    monkeypatch.setattr(utils, "ensure_dependencies", lambda *a, **k: True)
    monkeypatch.setattr(utils, "print_script_banner", lambda *a, **k: ("111111111111", "T"))
    monkeypatch.setattr(utils, "get_boto3_client", lambda *a, **k: MagicMock())
    seen = {}

    def fake_scan(regions, fn, **kwargs):
        seen["regions"] = list(regions)
        return [], []

    monkeypatch.setattr(utils, "scan_regions_concurrent", fake_scan)
    security_hub_export.main()
    assert seen["regions"] == ["eu-central-1"]


# --- C-H4 / X-H16: a failed region list is a recorded failure ---------------

def _failing_ec2(monkeypatch):
    ec2 = MagicMock()
    ec2.describe_regions.side_effect = RuntimeError("AccessDenied")
    monkeypatch.setattr(utils, "get_boto3_client", lambda *a, **k: ec2)


def test_describe_regions_failure_raises_and_is_recorded(monkeypatch):
    _failing_ec2(monkeypatch)
    with pytest.raises(utils.RegionEnumerationError):
        utils.get_partition_regions("aws", all_regions=True)
    failures = utils.get_recorded_failures()
    assert any("DescribeRegions" in f["scope"] for f in failures)


def test_all_regions_flag_with_failed_lookup_fails_not_four_regions(monkeypatch):
    _failing_ec2(monkeypatch)
    monkeypatch.setenv("STRATUSSCAN_AUTO_RUN", "1")
    monkeypatch.setattr(utils, "detect_partition", lambda *a, **k: "aws")
    with pytest.raises(utils.RegionEnumerationError):
        utils.prompt_region_selection()
    assert utils.get_recorded_failures()


def test_menu_all_regions_failure_does_not_scan_four_regions(monkeypatch):
    _failing_ec2(monkeypatch)
    monkeypatch.setattr(utils, "detect_partition", lambda *a, **k: "aws")
    monkeypatch.setattr(utils, "get_default_regions", lambda *a, **k: ["us-east-1"])
    picks = iter([2, 1])  # All Regions (fails), then Default Regions
    monkeypatch.setattr(utils, "prompt_menu", lambda *a, **k: next(picks))
    assert utils.prompt_region_selection() == ["us-east-1"]
    # The operator saw the error and chose again: the export is not incomplete.
    assert utils.get_recorded_failures() == []


def test_all_regions_success_drops_not_opted_in(monkeypatch):
    ec2 = MagicMock()
    ec2.describe_regions.return_value = {"Regions": [
        {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
        {"RegionName": "af-south-1", "OptInStatus": "not-opted-in"},
        {"RegionName": "eu-south-1", "OptInStatus": "opted-in"},
    ]}
    monkeypatch.setattr(utils, "get_boto3_client", lambda *a, **k: ec2)
    assert utils.get_partition_regions("aws", all_regions=True) == ["eu-south-1", "us-east-1"]
    ec2.describe_regions.assert_called_once_with(AllRegions=True)


# --- C-M4: defaults stay inside the caller's partition ----------------------

TEMPLATE_CFG = ({}, {"default_regions": ["us-east-1", "us-west-2"]})


def test_govcloud_gets_govcloud_defaults_from_template_config(monkeypatch):
    monkeypatch.setattr(utils, "get_config", lambda: TEMPLATE_CFG)
    monkeypatch.setattr(utils, "detect_partition", lambda region=None: (
        "aws-us-gov" if region is None or region.startswith("us-gov") else "aws"
    ))
    assert utils.get_default_regions() == ["us-gov-west-1", "us-gov-east-1"]


def test_govcloud_config_regions_are_kept_and_commercial_ones_dropped(monkeypatch):
    cfg = ({}, {"default_regions": ["us-east-1", "us-gov-east-1"]})
    monkeypatch.setattr(utils, "get_config", lambda: cfg)
    assert utils.get_default_regions("aws-us-gov") == ["us-gov-east-1"]


def test_commercial_defaults_unchanged(monkeypatch):
    monkeypatch.setattr(utils, "get_config", lambda: TEMPLATE_CFG)
    assert utils.get_default_regions("aws") == ["us-east-1", "us-west-2"]


# --- C-M15 / X-H11: S3 metrics come from each bucket's own region -----------

def test_s3_size_is_read_from_the_buckets_own_region(monkeypatch):
    queried = []

    def make_cw(region):
        cw = MagicMock()

        def stats(**kw):
            queried.append((region, kw["Dimensions"][0]["Value"]))
            return {"Datapoints": [{"Average": 5 * 1024 * 1024.0}]}

        cw.get_metric_statistics.side_effect = stats
        return cw

    s3control = MagicMock()
    s3control.list_storage_lens_configurations.return_value = {
        "StorageLensConfigurationList": [{"Id": "x"}]
    }

    def fake_client(service, region_name=None, **kw):
        return s3control if service == "s3control" else make_cw(region_name)

    monkeypatch.setattr(s3_export.utils, "get_boto3_client", fake_client)
    monkeypatch.setattr(s3_export.utils, "get_partition_default_region", lambda *a: "us-east-1")
    data = s3_export.get_latest_storage_lens_data(
        "111111111111", {"far-bucket": "eu-central-1", "lost": "unknown"}
    )
    assert data["far-bucket"]["size_bytes"] == 5 * 1024 * 1024.0
    assert queried and {r for r, _ in queried} == {"eu-central-1"}
    assert "lost" not in data  # no valid region to ask


def test_s3_auto_run_honors_requested_regions(monkeypatch):
    monkeypatch.setenv("STRATUSSCAN_AUTO_RUN", "1")
    monkeypatch.setenv("STRATUSSCAN_REGIONS", "eu-west-1,eu-central-1")
    s3 = MagicMock()
    s3.can_paginate.return_value = False  # single-call listing path (#335)
    now = datetime.datetime.now()
    s3.list_buckets.return_value = {"Buckets": [
        {"Name": n, "CreationDate": now} for n in ("in-eu", "in-us", "in-fra")
    ]}
    where = {"in-eu": "eu-west-1", "in-us": "us-east-1", "in-fra": "eu-central-1"}
    monkeypatch.setattr(s3_export, "get_bucket_region", lambda name: where[name])
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "111111111111"}
    monkeypatch.setattr(
        s3_export.utils, "get_boto3_client",
        lambda svc, *a, **k: s3 if svc == "s3" else sts,
    )
    real = s3_export.get_s3_buckets_info
    rows, _ = real(target_regions=["eu-west-1", "eu-central-1"], skip_size=True)
    assert sorted(r["Bucket Name"] for r in rows) == ["in-eu", "in-fra"]


# --- X-M04: one regional probe is still regional ---------------------------

def test_regional_service_in_single_region_is_labelled_regional(monkeypatch):
    checks = {"Compute": {"EC2 Instances": {
        "regional": True, "unit": "instances", "client": "ec2",
    }}}
    monkeypatch.setattr(services_in_use_export, "SERVICE_CHECKS", checks)
    monkeypatch.setattr(
        services_in_use_export, "check_service_in_region",
        lambda name, cfg, region: (name, 3, region, None),
    )
    services, _ = services_in_use_export.discover_services(["us-east-1"])
    assert services["EC2 Instances"]["regional"] is True
    assert services["EC2 Instances"]["regions"] == {"us-east-1": 3}

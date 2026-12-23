"""
Phase 2 of #323 (and #319): per-Region pricing, provenance on every estimate,
the 60-day stale warning, no hardcoded fallback rates, and the monthly workflow.

Offline: reads the committed reference/ files and the exporters' pure functions.
"""

from __future__ import annotations

import datetime
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import pricing_feed as pf  # noqa: E402
import utils  # noqa: E402

REFERENCE = ROOT / "reference"
FIXED_TODAY = datetime.date(2027, 3, 1)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setenv("STRATUSSCAN_PRICING_LIVE_FEED", "0")
    pf.reset_pricing_cache()
    utils._STALE_WARNED.clear()
    yield
    pf.reset_pricing_cache()


def bundled(date: str, reason: str = "") -> dict:
    prov = {"source": pf.SOURCE_BUNDLED, "snapshot_date": date}
    if reason:
        prov["fallback_reason"] = reason
    return prov


class TestStaleWarning:
    def test_fresh_snapshot_has_no_warning(self):
        today = datetime.date(2026, 12, 23) + datetime.timedelta(days=60)
        assert pf.stale_warning(bundled("2026-12-23"), today) is None

    def test_day_61_warns_and_says_the_age(self):
        today = datetime.date(2026, 12, 23) + datetime.timedelta(days=61)
        warning = pf.stale_warning(bundled("2026-12-23"), today)
        assert warning and "STALE" in warning and "61 days" in warning

    def test_note_carries_warning_but_still_names_the_snapshot_date(self):
        note = pf.provenance_note(bundled("2026-12-23"), FIXED_TODAY)
        assert "snapshot 12.23.2026" in note and "(bundled" in note
        assert "STALE PRICES" in note and "68 days" in note

    def test_fresh_note_has_no_stale_text(self):
        note = pf.provenance_note(bundled("2026-12-23"), datetime.date(2027, 1, 5))
        assert "STALE" not in note and "snapshot 12.23.2026" in note

    def test_live_and_cached_feed_are_never_stale(self):
        live = {"source": pf.SOURCE_LIVE_FEED, "feed_version": "1", "retrieved_at": "2020-01-01T00:00:00Z"}
        assert pf.stale_warning(live, FIXED_TODAY) is None
        assert "STALE" not in pf.provenance_note(live, FIXED_TODAY)

    def test_undated_bundled_snapshot_is_treated_as_stale(self):
        assert "STALE" in pf.provenance_note({"source": pf.SOURCE_BUNDLED}, FIXED_TODAY)

    def test_live_note_uses_project_date_format(self):
        note = pf.provenance_note(
            {"source": pf.SOURCE_LIVE_FEED, "feed_version": "20261222", "retrieved_at": "2026-12-23T01:02:03Z"}
        )
        assert "snapshot 12.23.2026" in note and "live" in note

    def test_utils_logs_the_stale_warning_once(self, monkeypatch):
        seen = []
        monkeypatch.setattr(utils, "log_warning", seen.append)
        monkeypatch.setattr(pf, "stale_warning", lambda prov, today=None: "STALE PRICES: test")
        prov = bundled("2020-01-01")
        utils.pricing_provenance_note(prov)
        utils.pricing_provenance_note(prov)
        assert seen == ["STALE PRICES: test"]


class TestRegionRates:
    def test_flat_region_has_its_own_row(self):
        east, _ = pf.flat_region_rates("natgw", "us-east-1")
        gov, prov = pf.flat_region_rates("natgw", "us-gov-west-1")
        assert east["hourly"] and gov["hourly"]
        assert east["hourly"] != gov["hourly"], "GovCloud must not carry the commercial rate"
        assert prov["region"] == "us-gov-west-1" and prov["region_rows"] == len(gov)

    def test_region_without_rows_is_empty_not_a_stand_in(self):
        rates, prov = pf.flat_region_rates("natgw", "sa-west-1")
        assert rates == {} and prov["region_rows"] == 0
        rates, prov = pf.flat_region_rates("s3", "xx-nowhere-1")
        assert rates == {}
        assert "no rows for xx-nowhere-1" in pf.region_cost_note(prov)

    def test_cost_note_names_region_source_and_date(self):
        _, prov = pf.flat_region_rates("ebs", "eu-west-1")
        note = pf.region_cost_note(prov, datetime.date(2026, 12, 24))
        assert "eu-west-1 pricing" in note and "snapshot 12.23.2026" in note

    def test_record_region_pricing_differs_by_region(self):
        east, _ = pf.record_region_pricing("redshift", "us-east-1")
        west, _ = pf.record_region_pricing("redshift", "af-south-1")
        shared = set(east) & set(west)
        assert shared
        assert any(east[t]["on_demand_monthly_usd"] != west[t]["on_demand_monthly_usd"] for t in shared)

    def test_compat_rates_blocks_are_gone(self):
        for path in REFERENCE.glob("*-pricing.json"):
            data = json.loads(path.read_text(encoding="utf-8"))
            assert "rates" not in data and "legacy_rates_region" not in data, path.name


class TestUtilsHelpers:
    def test_s3_unknown_class_is_not_priced_at_a_fallback(self):
        result = utils.estimate_s3_monthly_cost(1000.0, "NO_SUCH_CLASS", region="us-east-1")
        assert result["total"] is None and result["storage_cost"] is None
        assert "Not estimated" in result["note"]

    def test_s3_deep_archive_has_no_feed_row(self):
        assert utils.estimate_s3_monthly_cost(10.0, "DEEP_ARCHIVE", region="us-east-1")["total"] is None

    def test_s3_prices_by_region_with_source_note(self):
        east = utils.estimate_s3_monthly_cost(1000.0, "STANDARD", region="us-east-1")
        sa = utils.estimate_s3_monthly_cost(1000.0, "STANDARD", region="sa-east-1")
        assert east["total"] and sa["total"] and east["total"] != sa["total"]
        assert "snapshot" in east["note"]

    def test_nat_region_without_rows_is_none(self):
        result = utils.calculate_nat_gateway_monthly_cost(730, 100.0, region="sa-west-1")
        assert result["total"] is None and "no rows for sa-west-1" in result["note"]

    def test_nat_govcloud_not_priced_at_commercial_rate(self):
        east = utils.calculate_nat_gateway_monthly_cost(730, 0.0, region="us-east-1")
        gov = utils.calculate_nat_gateway_monthly_cost(730, 0.0, region="us-gov-west-1")
        assert east["total"] != gov["total"]

    def test_no_hardcoded_fallback_rates_remain(self):
        source = (ROOT / "utils.py").read_text(encoding="utf-8")
        for literal in ("0.023", "0.00099", '"hourly": 0.045', "0.0025"):
            assert literal not in source, literal


class TestRdsStorage:
    @pytest.fixture
    def block(self):
        return pf.load_reference_snapshot("rds_storage")["regions"]["us-east-1"]

    def test_gp3_single_and_multi_az_use_their_own_rows(self, block):
        single, _ = pf.rds_storage_rate(block, "PostgreSQL", "", "No license required", "gp3", "Single-AZ")
        multi, _ = pf.rds_storage_rate(block, "PostgreSQL", "", "No license required", "gp3", "Multi-AZ")
        assert single == pytest.approx(0.115) and multi == pytest.approx(0.23)

    def test_not_the_ebs_rate(self, block):
        ebs, _ = pf.flat_region_rates("ebs", "us-east-1")
        rate, _ = pf.rds_storage_rate(block, "MySQL", "", "No license required", "gp3", "Single-AZ")
        assert rate is not None and rate != ebs["gp3"]

    def test_gp2_label_differs_by_engine_but_resolves(self, block):
        mysql, _ = pf.rds_storage_rate(block, "MySQL", "", "No license required", "gp2", "Single-AZ")
        oracle, _ = pf.rds_storage_rate(block, "Oracle", "Enterprise", "Bring your own license", "gp2", "Single-AZ")
        assert mysql is not None and oracle is not None

    def test_missing_type_is_none_with_reason(self, block):
        rate, reason = pf.rds_storage_rate(block, "MySQL", "", "No license required", "gp9", "Single-AZ")
        assert rate is None and "gp9" in reason

    def test_missing_region_block_is_none(self):
        rate, reason = pf.rds_storage_rate({}, "MySQL", "", "No license required", "gp3", "Single-AZ")
        assert rate is None and reason

    def test_conflicting_feed_rows_are_none_not_skipped(self):
        key = pf.rds_storage_key("MySQL", "", "No license required", "General Purpose-GP3", "Single-AZ", "")
        rate, reason = pf.rds_storage_rate({key: None}, "MySQL", "", "No license required", "gp3", "Single-AZ")
        assert rate is None and "conflicting" in reason

    def test_govcloud_region_missing_a_key_is_none(self):
        gov = pf.load_reference_snapshot("rds_storage")["regions"]["us-gov-west-1"]
        east = pf.load_reference_snapshot("rds_storage")["regions"]["us-east-1"]
        rate, _ = pf.rds_storage_rate(gov, "PostgreSQL", "", "No license required", "gp3", "Single-AZ")
        east_rate, _ = pf.rds_storage_rate(east, "PostgreSQL", "", "No license required", "gp3", "Single-AZ")
        assert rate != east_rate or rate is None  # GovCloud has its own row, never east's

    def test_exporter_cost_uses_rds_rows_and_deployment(self):
        import rds_export

        block, _ = rds_export.load_storage_pricing_data("us-east-1")
        single, why = rds_export.calculate_rds_storage_cost(
            100, "gp3", block, engine="postgres", multi_az="No")
        multi, _ = rds_export.calculate_rds_storage_cost(
            100, "gp3", block, engine="postgres", multi_az="Yes")
        assert why == "" and single == pytest.approx(11.5) and multi == pytest.approx(23.0)

    def test_exporter_aurora_and_unknown_az_are_na_with_reason(self):
        import rds_export

        block, _ = rds_export.load_storage_pricing_data("us-east-1")
        cost, why = rds_export.calculate_rds_storage_cost(
            1, "aurora", block, engine="aurora-postgresql", multi_az="No")
        assert cost == "N/A" and "usage" in why
        cost, why = rds_export.calculate_rds_storage_cost(
            100, "gp3", block, engine="postgres", multi_az="N/A")
        assert cost == "N/A" and "Multi-AZ" in why

    def test_exporter_missing_region_block_is_na(self):
        import rds_export

        cost, why = rds_export.calculate_rds_storage_cost(
            100, "gp3", {}, engine="postgres", multi_az="No")
        assert cost == "N/A" and why


class TestExporterRegionPricing:
    def test_ec2_prices_the_scanned_region(self):
        import ec2_export

        east, east_prov = ec2_export.load_pricing_data("us-east-1")
        eu, eu_prov = ec2_export.load_pricing_data("eu-west-1")
        assert east["m5.large"]["linux"] != eu["m5.large"]["linux"]
        assert eu_prov["region"] == "eu-west-1" and eu_prov["region_rows"] == len(eu)

    def test_ec2_region_without_rows_is_empty_and_says_so(self):
        import ec2_export

        data, prov = ec2_export.load_pricing_data("xx-nowhere-1")
        assert data == {} and prov["region_rows"] == 0
        assert "no rows for xx-nowhere-1" in utils.pricing_cost_note(prov)

    def test_ec2_platform_only_linux_and_windows_are_priced(self):
        import ec2_export

        pricing = {"m5.large": {"linux": 70.0, "windows": 140.0}}
        calc = ec2_export.calculate_monthly_cost
        assert calc("m5.large", "Linux/UNIX", "running", pricing) == 70.0
        assert calc("m5.large", "Windows", "running", pricing) == 140.0
        for other in ("Red Hat Enterprise Linux", "SUSE Linux", "Windows with SQL Server Standard",
                      "Windows BYOL", "Ubuntu Pro", None):
            assert calc("m5.large", other, "running", pricing) == "N/A", other

    def test_ebs_volume_rate_by_region(self):
        import ebs_volumes_export

        east, _ = ebs_volumes_export.load_ebs_pricing_data("us-east-1")
        gov, _ = ebs_volumes_export.load_ebs_pricing_data("us-gov-west-1")
        assert east["gp3"] != gov["gp3"]
        none, prov = ebs_volumes_export.load_ebs_pricing_data("xx-nowhere-1")
        assert none == {} and prov["region_rows"] == 0

    def test_s3_bucket_rate_uses_bucket_region_and_unreadable_is_none(self):
        import s3_export

        east, note = s3_export._load_s3_standard_rate("us-east-1")
        sa, _ = s3_export._load_s3_standard_rate("sa-east-1")
        assert east and sa and east != sa and "snapshot" in note
        rate, why = s3_export._load_s3_standard_rate(s3_export.UNREADABLE)
        assert rate is None and "Region" in why

    def test_efs_has_no_default_rate(self):
        import efs_export

        assert efs_export.calculate_efs_monthly_cost(1024 ** 3, 0, "Regional", {}) == "N/A"
        rates, _ = efs_export.load_efs_pricing_data("eu-west-1")
        assert efs_export.calculate_efs_monthly_cost(1024 ** 3, 0, "Regional", rates) != "N/A"

    def test_fsx_multi_az_is_its_own_row(self):
        import fsx_export

        pricing, _ = fsx_export._load_fsx_pricing("us-east-1")
        single, _ = fsx_export.calculate_fsx_monthly_cost("WINDOWS", "SINGLE_AZ_1", "SSD", 100, pricing)
        multi, _ = fsx_export.calculate_fsx_monthly_cost("WINDOWS", "MULTI_AZ_1", "SSD", 100, pricing)
        assert single == pytest.approx(13.0) and multi == pytest.approx(23.0)

    def test_fsx_unmapped_deployment_is_na_with_reason(self):
        import fsx_export

        pricing, _ = fsx_export._load_fsx_pricing("us-east-1")
        cost, why = fsx_export.calculate_fsx_monthly_cost("ONTAP", "SINGLE_AZ_2", "SSD", 100, pricing)
        assert cost == "N/A" and why
        cost, why = fsx_export.calculate_fsx_monthly_cost("WINDOWS", "SINGLE_AZ_1", "SSD", 100, {})
        assert cost == "N/A" and why

    def test_nat_exporter_region_rate(self):
        import vpc_data_export

        east, _ = vpc_data_export._load_natgw_monthly_cost("us-east-1")
        gov, _ = vpc_data_export._load_natgw_monthly_cost("us-gov-west-1")
        none, note = vpc_data_export._load_natgw_monthly_cost("sa-west-1")
        assert east and gov and east != gov and none is None and "snapshot" in note

    def test_instance_hour_exporters_read_their_region(self):
        import redshift_export

        east, _ = redshift_export.load_redshift_pricing_data("us-east-1")
        gov, prov = redshift_export.load_redshift_pricing_data("us-gov-west-1")
        assert east and gov and prov["region"] == "us-gov-west-1"

    def test_sagemaker_component_rates_are_not_mixed(self):
        import sagemaker_export

        nb, note = sagemaker_export._load_sagemaker_pricing_data("us-east-1", "notebook")
        tr, _ = sagemaker_export._load_sagemaker_pricing_data("us-east-1", "training")
        assert nb and tr and "Notebook rates" in note
        # a type with a training row but no notebook row is absent from the notebook map
        assert set(tr) - set(nb), "expected at least one type priced for training only"

    def test_neptune_and_documentdb_by_region(self):
        import documentdb_export
        import neptune_export

        for mod, fn in ((neptune_export, "load_neptune_pricing_data"),
                        (documentdb_export, "load_documentdb_pricing_data")):
            load = getattr(mod, fn)
            east, _ = load("us-east-1")
            gov, prov = load("us-gov-west-1")
            assert east and prov["region"] == "us-gov-west-1"
            assert east != gov


class TestRuntimeRegions:
    def test_live_fetch_is_for_the_scanned_region_only(self, monkeypatch):
        calls = {}
        monkeypatch.setattr(pf, "resolve_current_version", lambda offer, region, t: calls.setdefault("version_region", region) and ("20261201000000", "2026-12-01"))
        monkeypatch.setattr(pf, "load_cached_snapshot", lambda *a, **k: None)
        monkeypatch.setattr(pf, "feed_content_length", lambda offer, version, region, t: 10)
        monkeypatch.setattr(pf, "store_cached_snapshot", lambda *a, **k: None)

        def fake_build(offer, regions, timeout, max_seconds=None, progress=None):
            calls["regions"] = tuple(regions)
            return {"records": {"x.large": {"pricing": {regions[0]: {}}}},
                    "provenance": {"feed_version": "20261201000000", "regions": list(regions),
                                   "retrieved_at": "2026-12-23T00:00:00Z"}}

        monkeypatch.setattr(pf, "build_snapshot", fake_build)
        records, prov = pf.get_pricing("AmazonEC2", live_feed_enabled=True, regions=("eu-west-1",))
        assert calls["regions"] == ("eu-west-1",) and calls["version_region"] == "eu-west-1"
        assert prov["source"] == pf.SOURCE_LIVE_FEED and "x.large" in records

    def test_process_cache_is_per_region(self, monkeypatch):
        a, _ = pf.get_pricing("AmazonEC2", live_feed_enabled=False, regions=("us-east-1",))
        b, _ = pf.get_pricing("AmazonEC2", live_feed_enabled=False, regions=("eu-west-1",))
        assert a and b
        assert set(pf._PRICING_CACHE) == {("AmazonEC2", ("us-east-1",)), ("AmazonEC2", ("eu-west-1",))}

    def test_cache_files_are_keyed_by_region(self):
        assert pf._cache_file("AmazonEC2", "1", ("eu-west-1",)) != pf._cache_file("AmazonEC2", "1", ("us-east-1",))

    def test_cached_snapshot_for_other_regions_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("STRATUSSCAN_PRICING_CACHE_DIR", str(tmp_path))
        snap = {"records": {}, "provenance": {"feed_version": "1", "regions": ["us-east-1"]}}
        path = pf._cache_file("AmazonEC2", "1", ("eu-west-1",))
        path.write_text(json.dumps(snap), encoding="utf-8")
        assert pf.load_cached_snapshot("AmazonEC2", "1", 0, ("eu-west-1",)) is None


class TestWorkflow:
    path = ROOT / ".github" / "workflows" / "refresh-pricing.yml"

    def test_exists_with_schedule_and_manual_trigger(self):
        text = self.path.read_text(encoding="utf-8")
        assert "schedule:" in text and "workflow_dispatch:" in text

    def test_every_action_is_pinned_to_a_full_sha(self):
        for use in re.findall(r"uses:\s*(\S+)", self.path.read_text(encoding="utf-8")):
            assert re.search(r"@[0-9a-f]{40}$", use), use

    def test_minimal_permissions_and_no_direct_push_to_dev(self):
        text = self.path.read_text(encoding="utf-8")
        assert re.search(r"permissions:\n\s+contents: write\n\s+pull-requests: write", text)
        assert "pull-requests: write" in text
        assert "git push origin dev" not in text and "origin HEAD:dev" not in text
        assert "gh pr create --base dev" in text
        assert "AWS_" not in text and "aws-actions" not in text

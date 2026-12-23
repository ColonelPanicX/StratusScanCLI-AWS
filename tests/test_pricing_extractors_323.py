"""
Tests for the feed extractors added under Issue #323 and the refresh tool.

Fixtures in ``tests/fixtures/pricing/`` are rows cut verbatim from the public
AWS Price List Bulk feed (feed versions 20261210175503 - 20261222214950, pulled
12.22.2026), header and metadata lines included, so the tests exercise the real
column layout -- including the per-Region differences that broke a guessed
header once (``AmazonSageMaker`` gov has no ``Memory(GB)``; ``AmazonRDS``
ap-east-2 has no ``Deployment Model``). Expected numbers are the published
prices in those rows, not outputs of the code under test.

Everything here is offline.
"""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
from typing import Any

import pytest

import pricing_feed as pf

FIXTURES = Path(__file__).parent / "fixtures" / "pricing"
REFERENCE = Path(__file__).parent.parent / "reference"
TOOL_PATH = Path(__file__).parent.parent / "tools" / "refresh_pricing.py"


def _rows(monkeypatch: pytest.MonkeyPatch, fixture: str) -> list[dict[str, str]]:
    """Read a fixture through the real header-detecting streamer."""
    payload = (FIXTURES / fixture).read_bytes()
    monkeypatch.setattr(pf, "_open", lambda url, timeout, method="GET": io.BytesIO(payload))
    return list(pf.iter_feed_rows("Offer", "20261222000000", "region"))


def _run(monkeypatch: pytest.MonkeyPatch, dataset: str, fixture: str, region: str) -> dict[str, Any]:
    accumulator: dict[str, Any] = {}
    pf.DATASETS[dataset].extractor(iter(_rows(monkeypatch, fixture)), region, accumulator)
    return accumulator


# =============================================================================
# EC2 offer: EBS, NAT gateway, dedicated hosts
# =============================================================================


class TestEbs:
    def test_commercial_rates_are_the_published_rows(self, monkeypatch):
        block = _run(monkeypatch, "ebs", "AmazonEC2-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block == {
            "gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125,
            "st1": 0.045, "sc1": 0.015, "standard": 0.05,
        }

    def test_govcloud_comes_from_its_own_rows(self, monkeypatch):
        block = _run(monkeypatch, "ebs", "AmazonEC2-us-gov-west-1.csv", "us-gov-west-1")["us-gov-west-1"]
        assert block["gp3"] == 0.096
        assert block["standard"] == 0.065
        assert block["gp3"] != 0.08, "GovCloud must not carry the commercial rate"

    def test_multi_az_and_adaptive_rows_do_not_become_base_rates(self, monkeypatch):
        # The fixture holds EBS:VolumeUsage.MULTI_AZ_1.gp3 ($0.16) and the
        # gp3a / io2a consumed-storage rows; none may displace gp3 / io2.
        block = _run(monkeypatch, "ebs", "AmazonEC2-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block["gp3"] == 0.08
        assert block["io2"] == 0.125
        assert not {"gp3a", "io2a"} & set(block)


class TestNatGateway:
    def test_commercial(self, monkeypatch):
        block = _run(monkeypatch, "natgw", "AmazonEC2-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block == {"hourly": 0.045, "data_processing_per_gb": 0.045}

    def test_govcloud_is_not_the_commercial_rate(self, monkeypatch):
        block = _run(monkeypatch, "natgw", "AmazonEC2-us-gov-west-1.csv", "us-gov-west-1")["us-gov-west-1"]
        assert block == {"hourly": 0.054, "data_processing_per_gb": 0.054}

    def test_regional_and_provisioned_gateways_are_other_products(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonEC2-us-east-1.csv")
        assert any("RegionalNatGateway" in r["usageType"] for r in rows), "fixture lost its trap rows"
        block = pf.extract_natgw_rates(iter(rows), "us-east-1", {})["us-east-1"]
        assert set(block) == {"hourly", "data_processing_per_gb"}


class TestDedicatedHost:
    def test_family_rates(self, monkeypatch):
        block = _run(monkeypatch, "dedicated_host", "AmazonEC2-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block["m5"] == {"on_demand_hourly_usd": 5.069, "on_demand_monthly_usd": 3700.37}
        assert block["u7i-6tb"]["on_demand_hourly_usd"] == 69.069

    def test_govcloud_family_rate_differs(self, monkeypatch):
        block = _run(monkeypatch, "dedicated_host", "AmazonEC2-us-gov-west-1.csv", "us-gov-west-1")["us-gov-west-1"]
        assert block["m5"]["on_demand_hourly_usd"] == 6.389

    def test_reserved_rows_are_excluded(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonEC2-us-east-1.csv")
        assert any(r["TermType"] == "Reserved" and r["Product Family"] == "Dedicated Host" for r in rows)
        block = pf.extract_dedicated_host_rates(iter(rows), "us-east-1", {})["us-east-1"]
        assert set(block) == {"m5", "c5", "u7i-6tb", "g5"}


# =============================================================================
# S3, EFS, FSx
# =============================================================================


class TestS3:
    def test_commercial_storage_classes(self, monkeypatch):
        block = _run(monkeypatch, "s3", "AmazonS3-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block["STANDARD"] == 0.023
        assert block["STANDARD_IA"] == 0.0125
        assert block["ONEZONE_IA"] == 0.01
        # The hand-built file had these two swapped.
        assert block["GLACIER"] == 0.0036
        assert block["GLACIER_IR"] == 0.004

    def test_deep_archive_has_no_feed_row_and_is_not_borrowed(self, monkeypatch):
        block = _run(monkeypatch, "s3", "AmazonS3-us-east-1.csv", "us-east-1")["us-east-1"]
        assert "DEEP_ARCHIVE" not in block
        # 0.00099 is the Intelligent-Tiering Deep Archive Access rate, a
        # different product; 0.021 is the Glacier staging charge.
        assert block["INTELLIGENT_TIERING_DEEP_ARCHIVE_ACCESS"] == 0.00099
        assert 0.021 not in block.values()

    def test_first_pricing_tier_is_used(self, monkeypatch):
        block = _run(monkeypatch, "s3", "AmazonS3-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block["STANDARD"] == 0.023, "0.022 / 0.021 are the 50 TB+ tiers"

    def test_govcloud(self, monkeypatch):
        block = _run(monkeypatch, "s3", "AmazonS3-us-gov-west-1.csv", "us-gov-west-1")["us-gov-west-1"]
        assert block["STANDARD"] == 0.039
        assert block["STANDARD_IA"] == 0.02

    def test_object_overhead_rows_sharing_the_standard_usage_type_are_ignored(self, monkeypatch):
        # ap-southeast-6 publishes two Intelligent-Tiering ObjectOverhead rows
        # under TimedStorage-ByteHrs at 0.02415 (Standard is 0.02625).
        block = _run(monkeypatch, "s3", "AmazonS3-ap-southeast-6.csv", "ap-southeast-6")["ap-southeast-6"]
        assert block == {"STANDARD": 0.02625}


class TestEfs:
    def test_commercial(self, monkeypatch):
        block = _run(monkeypatch, "efs", "AmazonEFS-us-east-1.csv", "us-east-1")["us-east-1"]
        assert block["regional_standard_per_gb_month"] == 0.30
        assert block["regional_ia_per_gb_month"] == 0.025
        assert block["one_zone_standard_per_gb_month"] == 0.16
        # The hand-built file said 0.01.
        assert block["one_zone_ia_per_gb_month"] == 0.0133
        assert block["provisioned_throughput_per_mibps_month"] == 6.0

    def test_govcloud(self, monkeypatch):
        block = _run(monkeypatch, "efs", "AmazonEFS-us-gov-west-1.csv", "us-gov-west-1")["us-gov-west-1"]
        assert block["regional_standard_per_gb_month"] == 0.36
        assert block["provisioned_throughput_per_mibps_month"] == 7.2

    def test_included_throughput_and_access_charges_are_not_stored(self, monkeypatch):
        block = _run(monkeypatch, "efs", "AmazonEFS-us-east-1.csv", "us-east-1")["us-east-1"]
        assert 0.0 not in block.values()
        assert 0.01 not in block.values(), "IA access charge (per GB transferred) leaked in"


class TestFsx:
    KEY = staticmethod(pf.fsx_rate_key)

    def test_single_and_multi_az_are_separate_published_rows(self, monkeypatch):
        block = _run(monkeypatch, "fsx", "AmazonFSx-us-east-1.csv", "us-east-1")["us-east-1"]
        single = block[self.KEY("Windows", "Single-AZ", "SSD", "N/A", "Storage")]
        multi = block[self.KEY("Windows", "Multi-AZ", "SSD", "N/A", "Storage.MultiAZ:SSD")]
        assert (single, multi) == (0.13, 0.23)
        assert multi != round(2 * single, 3), "Multi-AZ is a published row, not 2x Single-AZ"

    def test_lustre_throughput_tiers_do_not_collide(self, monkeypatch):
        block = _run(monkeypatch, "fsx", "AmazonFSx-us-east-1.csv", "us-east-1")["us-east-1"]
        tiers = {
            k: v for k, v in block.items() if k.startswith("Lustre|Persistent|SSD|N/A|Storage.SSD.")
        }
        assert tiers[self.KEY("Lustre", "Persistent", "SSD", "N/A", "Storage.SSD.50")] == 0.14
        assert tiers[self.KEY("Lustre", "Persistent", "SSD", "N/A", "Storage.SSD.1000")] == 0.6
        assert len(tiers) == 7

    def test_file_cache_rows_without_a_file_system_type_are_skipped(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonFSx-us-east-1.csv")
        assert any(not r["File system type"] for r in rows), "fixture lost its File Cache row"
        block = pf.extract_fsx_rates(iter(rows), "us-east-1", {})["us-east-1"]
        assert all(not k.startswith("|") for k in block)

    def test_govcloud_has_its_own_rows(self, monkeypatch):
        block = _run(monkeypatch, "fsx", "AmazonFSx-us-gov-west-1.csv", "us-gov-west-1")["us-gov-west-1"]
        assert block[self.KEY("Windows", "Single-AZ", "SSD", "N/A", "Storage")] == 0.156

    def test_legacy_view_maps_to_single_az_rows_and_omits_the_rest(self, monkeypatch):
        block = _run(monkeypatch, "fsx", "AmazonFSx-us-east-1.csv", "us-east-1")["us-east-1"]
        legacy = pf.DATASETS["fsx"].legacy_view(block)
        assert legacy == {
            "WINDOWS_SSD": 0.13, "WINDOWS_HDD": 0.013, "LUSTRE_SSD": 0.14,
            "ONTAP_SSD": 0.125, "OPENZFS_SSD": 0.09,
        }
        assert "LUSTRE_HDD" not in legacy and "ONTAP_HDD" not in legacy


# =============================================================================
# Instance-hour offers
# =============================================================================


class TestElastiCache:
    def test_engines_are_separate_fields(self, monkeypatch):
        rec = _run(monkeypatch, "elasticache", "AmazonElastiCache-us-east-1.csv", "us-east-1")
        block = rec["cache.t3.micro"]["pricing"]["us-east-1"]
        assert block["redis_on_demand_hourly_usd"] == 0.017
        assert block["valkey_on_demand_hourly_usd"] == 0.0136
        assert block["memcached_on_demand_hourly_usd"] == 0.017
        assert block["valkey_on_demand_monthly_usd"] == 9.93
        assert rec["cache.t3.micro"]["vcpu"] == 2
        assert rec["cache.t3.micro"]["memory_gib"] == 0.5

    def test_extended_support_and_sync_durability_do_not_overwrite_the_node_rate(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonElastiCache-us-east-1.csv")
        usage = {r["usageType"] for r in rows}
        assert any("ExtendedSupport" in u for u in usage) and any("SyncDurability" in u for u in usage)
        rec = pf.extract_elasticache_records(iter(rows), "us-east-1", {})
        assert rec["cache.m7g.16xlarge"]["pricing"]["us-east-1"]["valkey_on_demand_hourly_usd"] == 4.0224
        assert rec["cache.r6g.2xlarge"]["pricing"]["us-east-1"]["redis_on_demand_hourly_usd"] == 0.821

    def test_a_size_without_a_row_is_absent_not_scaled(self, monkeypatch):
        rec = _run(monkeypatch, "elasticache", "AmazonElastiCache-us-east-1.csv", "us-east-1")
        assert set(rec) == {"cache.t3.micro", "cache.m5.large", "cache.m7g.16xlarge", "cache.r6g.2xlarge"}

    def test_govcloud_rate(self, monkeypatch):
        rec = _run(monkeypatch, "elasticache", "AmazonElastiCache-us-gov-west-1.csv", "us-gov-west-1")
        assert rec["cache.m5.large"]["pricing"]["us-gov-west-1"]["redis_on_demand_hourly_usd"] == 0.197


class TestOpenSearch:
    def test_instance_rates_and_specs(self, monkeypatch):
        rec = _run(monkeypatch, "opensearch", "AmazonES-us-east-1.csv", "us-east-1")
        assert rec["m5.large.search"]["pricing"]["us-east-1"] == {
            "on_demand_hourly_usd": 0.142, "on_demand_monthly_usd": 103.66,
        }
        assert rec["m5.large.search"]["vcpu"] == 2 and rec["m5.large.search"]["memory_gib"] == 8.0
        assert rec["ultrawarm1.medium.search"]["memory_gib"] == 15.25

    def test_extended_support_rows_do_not_replace_the_instance_rate(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonES-us-east-1.csv")
        assert any("EnhancedOSExtendedSupport" in r["usageType"] for r in rows)
        rec = pf.extract_opensearch_records(iter(rows), "us-east-1", {})
        assert any(r["usageType"] == "ESInstance:r6g.8xlarge" for r in rows)
        assert rec["r6g.8xlarge.search"]["pricing"]["us-east-1"]["on_demand_hourly_usd"] == 2.677

    def test_govcloud_uses_its_own_row(self, monkeypatch):
        rec = _run(monkeypatch, "opensearch", "AmazonES-us-gov-west-1.csv", "us-gov-west-1")
        assert rec["r6gd.large.search"]["pricing"]["us-gov-west-1"]["on_demand_hourly_usd"] == 0.221


class TestRedshift:
    def test_node_rates(self, monkeypatch):
        rec = _run(monkeypatch, "redshift", "AmazonRedshift-us-east-1.csv", "us-east-1")
        assert rec["dc2.large"]["pricing"]["us-east-1"]["on_demand_hourly_usd"] == 0.25
        assert rec["ra3.xlplus"]["pricing"]["us-east-1"]["on_demand_monthly_usd"] == 792.78
        assert rec["dc2.large"]["memory_gib"] == 15.0

    def test_serverless_rows_are_not_nodes(self, monkeypatch):
        rec = _run(monkeypatch, "redshift", "AmazonRedshift-us-east-1.csv", "us-east-1")
        assert not [n for n in rec if "erverless" in n or n.startswith("RPU")]

    def test_govcloud_dc2_is_its_own_row(self, monkeypatch):
        rec = _run(monkeypatch, "redshift", "AmazonRedshift-us-gov-west-1.csv", "us-gov-west-1")
        assert rec["dc2.large"]["pricing"]["us-gov-west-1"]["on_demand_hourly_usd"] == 0.30


class TestNeptuneAndDocumentDb:
    def test_neptune_standard_and_io_optimized_are_separate(self, monkeypatch):
        rec = _run(monkeypatch, "neptune", "AmazonNeptune-us-east-1.csv", "us-east-1")
        block = rec["db.r5.large"]["pricing"]["us-east-1"]
        assert block["on_demand_hourly_usd"] == 0.348  # the confirmed anchor in the old file
        assert block["io_optimized_on_demand_hourly_usd"] == 0.469

    def test_neptune_nothing_is_scaled_from_the_anchor(self, monkeypatch):
        rec = _run(monkeypatch, "neptune", "AmazonNeptune-us-east-1.csv", "us-east-1")
        assert set(rec) == {"db.r5.large", "db.t3.medium"}, "memory-optimized-graph rows leaked in"
        # Old file: db.t3.medium 0.082 (scaled); the feed says 0.098.
        assert rec["db.t3.medium"]["pricing"]["us-east-1"]["on_demand_hourly_usd"] == 0.098

    def test_neptune_govcloud(self, monkeypatch):
        rec = _run(monkeypatch, "neptune", "AmazonNeptune-us-gov-west-1.csv", "us-gov-west-1")
        assert rec["db.r5.large"]["pricing"]["us-gov-west-1"]["on_demand_hourly_usd"] == 0.42

    def test_documentdb_standard_rate(self, monkeypatch):
        rec = _run(monkeypatch, "documentdb", "AmazonDocDB-us-east-1.csv", "us-east-1")
        assert rec["db.r5.large"]["pricing"]["us-east-1"]["on_demand_hourly_usd"] == 0.277
        assert rec["db.t4g.medium"]["pricing"]["us-east-1"]["on_demand_hourly_usd"] == 0.07566
        assert rec["db.t4g.medium"]["pricing"]["us-east-1"]["io_optimized_on_demand_hourly_usd"] == 0.0832

    def test_documentdb_govcloud_is_populated_not_null(self, monkeypatch):
        rec = _run(monkeypatch, "documentdb", "AmazonDocDB-us-gov-west-1.csv", "us-gov-west-1")
        assert rec["db.r5.large"]["pricing"]["us-gov-west-1"]["on_demand_hourly_usd"] == 0.334


class TestSageMaker:
    def test_components_are_priced_separately(self, monkeypatch):
        rec = _run(monkeypatch, "sagemaker", "AmazonSageMaker-us-east-1.csv", "us-east-1")
        block = rec["ml.m5.2xlarge"]["pricing"]["us-east-1"]
        assert block["notebook_on_demand_hourly_usd"] == 0.461
        assert block["hosting_on_demand_hourly_usd"] == 0.461
        # Every component the feed publishes for this type agrees, so the legacy
        # single rate is unambiguous; it is added by finalize, not by the extractor.
        assert "on_demand_hourly_usd" not in block, "extractor alone never invents a single rate"
        pf.DATASETS["sagemaker"].finalize(rec)
        assert block["on_demand_hourly_usd"] == 0.461 and block["on_demand_monthly_usd"] == 336.53

    def test_single_rate_is_withheld_when_components_disagree(self):
        records = {"ml.t3.medium": {"pricing": {"r": {
            "notebook_on_demand_hourly_usd": 0.05, "hosting_on_demand_hourly_usd": 0.056,
        }}}}
        pf.DATASETS["sagemaker"].finalize(records)
        assert "on_demand_hourly_usd" not in records["ml.t3.medium"]["pricing"]["r"]

    def test_missing_component_row_is_absent_not_copied(self, monkeypatch):
        # ml.m5.large has no Notebook-instance row in the feed.
        rec = _run(monkeypatch, "sagemaker", "AmazonSageMaker-us-east-1.csv", "us-east-1")
        block = rec["ml.m5.large"]["pricing"]["us-east-1"]
        assert "notebook_on_demand_hourly_usd" not in block
        assert block["training_on_demand_hourly_usd"] == 0.115

    def test_govcloud_columns_differ_and_still_parse(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonSageMaker-us-gov-west-1.csv")
        assert "Memory(GB)" not in rows[0], "fixture should keep the gov column layout"
        rec = pf.extract_sagemaker_records(iter(rows), "us-gov-west-1", {})
        assert rec["ml.m5.large"]["pricing"]["us-gov-west-1"]["hosting_on_demand_hourly_usd"] == 0.145


# =============================================================================
# RDS storage (#319) and the RDS instance fix
# =============================================================================


class TestRdsStorage:
    KEY = staticmethod(pf.rds_storage_key)

    def _block(self, monkeypatch, fixture="AmazonRDS-us-east-1.csv", region="us-east-1"):
        return _run(monkeypatch, "rds_storage", fixture, region)[region]

    def test_single_az_and_multi_az_use_their_own_rows(self, monkeypatch):
        block = self._block(monkeypatch)
        single = block[self.KEY("MySQL", "", "", "General Purpose-GP3", "Single-AZ", "")]
        multi = block[self.KEY("MySQL", "", "", "General Purpose-GP3", "Multi-AZ", "")]
        assert (single, multi) == (0.115, 0.23)

    def test_rds_gp3_is_not_the_ebs_gp3_rate(self, monkeypatch):
        rds = self._block(monkeypatch)[self.KEY("MySQL", "", "", "General Purpose-GP3", "Single-AZ", "")]
        ebs = _run(monkeypatch, "ebs", "AmazonEC2-us-east-1.csv", "us-east-1")["us-east-1"]["gp3"]
        assert rds == 0.115 and ebs == 0.08

    def test_readable_standby_and_mirror_deployments_are_distinct(self, monkeypatch):
        block = self._block(monkeypatch)
        assert block[self.KEY("MySQL", "", "", "General Purpose-GP3", "Multi-AZ (readable standbys)", "")] == 0.345
        assert block[self.KEY("Any", "", "", "General Purpose", "Multi-AZ (SQL Server Mirror)", "")] == 0.23

    def test_rds_custom_is_a_separate_key(self, monkeypatch):
        block = self._block(monkeypatch)
        custom = block[self.KEY("SQL Server", "Standard", "", "General Purpose-GP3", "Single-AZ", "Custom")]
        assert custom == 0.115
        assert self.KEY("SQL Server", "Standard", "", "General Purpose-GP3", "Single-AZ", "") not in block

    def test_aurora_storage_and_io_optimized_storage(self, monkeypatch):
        block = self._block(monkeypatch)
        assert block[self.KEY("Any", "", "", "General Purpose-Aurora", "Single-AZ", "")] == 0.1
        assert block[self.KEY("Any", "", "", "IO Optimized-Aurora", "Single-AZ", "")] == 0.225

    def test_zero_priced_preview_row_is_not_stored(self, monkeypatch):
        assert 0.0 not in self._block(monkeypatch).values()

    def test_govcloud_storage_is_its_own_row(self, monkeypatch):
        block = self._block(monkeypatch, "AmazonRDS-us-gov-west-1.csv", "us-gov-west-1")
        assert block[self.KEY("MySQL", "", "", "General Purpose-GP3", "Single-AZ", "")] == 0.138

    def test_missing_combination_is_absent(self, monkeypatch):
        block = self._block(monkeypatch, "AmazonRDS-us-gov-west-1.csv", "us-gov-west-1")
        assert self.KEY("MySQL", "", "", "General Purpose-GP3", "Multi-AZ (readable standbys)", "") not in block

    def test_conflicting_rows_withhold_the_rate_instead_of_picking_one(self, monkeypatch, caplog):
        # ca-central-1 publishes SQL Server Standard mirror io2 storage at both
        # 0.275 and 0.276 with identical dimensions.
        with caplog.at_level("WARNING"):
            block = self._block(monkeypatch, "AmazonRDS-ca-central-1.csv", "ca-central-1")
        key = self.KEY("SQL Server", "Standard", "", "Provisioned IOPS-IO2", "Multi-AZ (SQL Server Mirror)", "")
        assert block[key] is None
        assert "Ambiguous" in caplog.text
        assert block[self.KEY("SQL Server", "Express", "", "Provisioned IOPS-IO2", "Multi-AZ (SQL Server Mirror)", "")] == 0.275


class TestRdsInstanceRegionWithoutOptionalColumn:
    def test_region_lacking_the_deployment_model_column_still_yields_rates(self, monkeypatch):
        rows = _rows(monkeypatch, "AmazonRDS-ap-east-2.csv")
        assert "Deployment Model" not in rows[0], "fixture should keep ap-east-2's column layout"
        records = pf.extract_rds_records(iter(rows), "ap-east-2", {})
        assert records, "absent optional column was read as non-matching; the Region came back empty"


# =============================================================================
# Registry, completeness, snapshot shape
# =============================================================================


class TestRegistry:
    def test_all_fifteen_bundled_files_have_a_generator(self):
        files = {d.filename for d in pf.DATASETS.values()}
        on_disk = {p.name for p in REFERENCE.glob("*-pricing.json")}
        assert on_disk <= files, f"hand-built file with no generator: {sorted(on_disk - files)}"
        assert len(files) == 15

    def test_filenames_are_unique(self):
        names = [d.filename for d in pf.DATASETS.values()]
        assert len(names) == len(set(names))

    def test_runtime_registry_is_unchanged(self):
        assert set(pf.EXTRACTORS) == {"AmazonEC2", "AmazonRDS"}

    def test_feed_region_pattern_excludes_local_zones_and_wavelength(self):
        for good in ("us-east-1", "us-gov-west-1", "ap-southeast-6", "eu-central-2"):
            assert pf.FEED_REGION_RE.match(good)
        for bad in ("us-east-1-atl-1", "us-east-1-wl1-bos1", "us-west-2-lax-1", ""):
            assert not pf.FEED_REGION_RE.match(bad)


def _fake_feed(monkeypatch, rows_by_region: dict[str, list[dict[str, str]]]):
    monkeypatch.setattr(pf, "resolve_current_version", lambda *a, **k: ("20261222000000", "2026-12-22T00:00:00Z"))
    monkeypatch.setattr(pf, "feed_content_length", lambda *a, **k: 1)
    monkeypatch.setattr(
        pf, "iter_feed_rows", lambda offer, version, region, *a, **k: iter(rows_by_region[region])
    )


class TestCompleteness:
    def test_govcloud_returning_zero_records_is_rejected(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonEFS-us-east-1.csv")
        _fake_feed(monkeypatch, {"us-east-1": east, "us-gov-west-1": []})
        with pytest.raises(pf.FeedError, match="us-gov-west-1"):
            pf.build_snapshots("AmazonEFS", ("us-east-1", "us-gov-west-1"))

    def test_a_region_with_only_irrelevant_rows_is_also_empty(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonEFS-us-east-1.csv")
        junk = [{"Product Family": "Something Else", "TermType": "OnDemand"}]
        _fake_feed(monkeypatch, {"us-east-1": east, "us-gov-west-1": junk})
        with pytest.raises(pf.FeedError, match="no rows for us-gov-west-1"):
            pf.build_snapshots("AmazonEFS", ("us-east-1", "us-gov-west-1"))

    def test_complete_pull_succeeds_and_records_provenance(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonEFS-us-east-1.csv")
        gov = _rows(monkeypatch, "AmazonEFS-us-gov-west-1.csv")
        _fake_feed(monkeypatch, {"us-east-1": east, "us-gov-west-1": gov})
        snap = pf.build_snapshots(
            "AmazonEFS", ("us-east-1", "us-gov-west-1"), not_published=["sa-west-1"]
        )["efs"]
        assert set(snap["regions"]) == {"us-east-1", "us-gov-west-1"}
        assert snap["provenance"]["regions_not_published"] == ["sa-west-1"]
        assert snap["provenance"]["derived_values"] == "none"
        assert snap["snapshot_date"] and snap["source"].startswith("AWS Price List Bulk API")
        assert snap["rates"]["regional_standard_per_gb_month"] == 0.30  # legacy view = us-east-1

    def test_a_documented_known_empty_region_is_accepted_and_recorded(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonEFS-us-east-1.csv")
        _fake_feed(monkeypatch, {"us-east-1": east, "us-gov-west-1": []})
        monkeypatch.setitem(pf.KNOWN_EMPTY_REGIONS, "efs", {"us-gov-west-1": "test reason"})
        snap = pf.build_snapshots("AmazonEFS", ("us-east-1", "us-gov-west-1"))["efs"]
        assert snap["provenance"]["regions_without_rows"] == {"us-gov-west-1": "test reason"}

    def test_a_required_rate_missing_from_a_region_fails(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonEFS-us-east-1.csv")
        no_standard = [r for r in east if not r["usageType"].endswith("USE1-TimedStorage-ByteHrs")]
        _fake_feed(monkeypatch, {"us-east-1": no_standard})
        with pytest.raises(pf.FeedError, match="regional_standard_per_gb_month"):
            pf.build_snapshots("AmazonEFS", ("us-east-1",))

    def test_runtime_path_applies_the_same_check(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonRDS-ap-east-2.csv")
        _fake_feed(monkeypatch, {"us-east-1": east, "us-gov-west-1": []})
        with pytest.raises(pf.FeedError, match="us-gov-west-1"):
            pf.build_snapshot("AmazonRDS", ("us-east-1", "us-gov-west-1"))

    def test_a_snapshot_never_carries_a_partial_region_set(self, monkeypatch):
        east = _rows(monkeypatch, "AmazonEFS-us-east-1.csv")
        _fake_feed(monkeypatch, {"us-east-1": east, "us-gov-west-1": []})
        try:
            pf.build_snapshots("AmazonEFS", ("us-east-1", "us-gov-west-1"))
        except pf.FeedError:
            return
        pytest.fail("a pull with an empty GovCloud Region was accepted")


# =============================================================================
# refresh_pricing.py
# =============================================================================


def _tool():
    spec = importlib.util.spec_from_file_location("refresh_pricing_under_test", TOOL_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


class TestRefreshTool:
    def _patch(self, tool, monkeypatch, tmp_path, snapshot_regions=("us-east-1", "us-gov-west-1")):
        monkeypatch.setattr(tool, "REFERENCE_DIR", tmp_path)
        published = ["us-east-1", "us-gov-west-1", "us-gov-east-1"]
        monkeypatch.setattr(tool.pricing_feed, "list_feed_regions", lambda *a, **k: published)

        def fake_build(offer, regions, **kwargs):
            out = {}
            for dataset in pf.datasets_for_offer(offer):
                snap = {
                    "schema_version": "3.0.0", "source": "s", "snapshot_date": "2026-12-22",
                    "currency": "USD", "record_count": 1,
                    "provenance": {"feed_version": "1", "regions": list(regions), "dataset": dataset.name},
                }
                if dataset.layout == "flat":
                    snap["regions"] = {r: {"k": 1.0} for r in regions}
                else:
                    snap["records"] = {"x": {"pricing": {r: {"a": 1.0} for r in regions}}}
                out[dataset.name] = snap
            return out

        monkeypatch.setattr(tool.pricing_feed, "build_snapshots", fake_build)

    def test_write_with_a_region_subset_is_refused(self, monkeypatch, tmp_path, capsys):
        tool = _tool()
        self._patch(tool, monkeypatch, tmp_path)
        assert tool.main(["--offer", "AmazonEFS", "--regions", "us-east-1", "--write"]) == 2
        assert not list(tmp_path.glob("*.json"))

    def test_incomplete_pull_writes_nothing(self, monkeypatch, tmp_path, capsys):
        tool = _tool()
        self._patch(tool, monkeypatch, tmp_path)

        def boom(*a, **k):
            raise pf.FeedError("Incomplete pull -- efs: no rows for us-gov-west-1")

        monkeypatch.setattr(tool.pricing_feed, "build_snapshots", boom)
        assert tool.main(["--offer", "AmazonEFS", "--write"]) == 1
        assert "Nothing was written" in capsys.readouterr().err
        assert not list(tmp_path.glob("*.json"))

    def test_an_offer_that_does_not_publish_a_required_region_fails(self, monkeypatch, tmp_path, capsys):
        tool = _tool()
        self._patch(tool, monkeypatch, tmp_path)
        monkeypatch.setattr(tool.pricing_feed, "list_feed_regions", lambda *a, **k: ["us-east-1"])
        assert tool.main(["--offer", "AmazonEFS", "--write"]) == 1
        assert "does not publish required Region" in capsys.readouterr().err

    def test_size_guard_blocks_the_write(self, monkeypatch, tmp_path, capsys):
        tool = _tool()
        self._patch(tool, monkeypatch, tmp_path)
        assert tool.main(["--offer", "AmazonEFS", "--write", "--max-reference-mb", "0.0000001"]) == 3
        assert not list(tmp_path.glob("*.json"))

    def test_dry_run_writes_nothing(self, monkeypatch, tmp_path):
        tool = _tool()
        self._patch(tool, monkeypatch, tmp_path)
        assert tool.main(["--offer", "AmazonEFS", "--dry-run"]) == 0
        assert not list(tmp_path.glob("*.json"))

    def test_write_produces_valid_json_for_every_dataset(self, monkeypatch, tmp_path):
        tool = _tool()
        self._patch(tool, monkeypatch, tmp_path)
        assert tool.main(["--offer", "AmazonEC2", "--write"]) == 0
        written = {p.name for p in tmp_path.glob("*.json")}
        assert written == {"ec2-pricing.json", "ebs-pricing.json", "natgw-pricing.json", "dedicated-host-pricing.json"}
        for path in tmp_path.glob("*.json"):
            assert json.loads(path.read_text(encoding="utf-8"))["provenance"]["dataset"]

    def test_dumps_round_trips_and_is_one_row_per_line(self):
        tool = _tool()
        snap = {"a": 1, "provenance": {"x": [1, 2]}, "records": {"r1": {"v": 1}, "r2": {"v": 2}}}
        text = tool.dumps_snapshot(snap)
        assert json.loads(text) == snap
        assert '"r1": {"v":1},' in text


# =============================================================================
# The committed snapshots
# =============================================================================

#: Strings that mean a rate was computed rather than read from a feed row.
_DERIVATION_MARKERS = ("scaled proportionally", "linear scaling", "derived by", "extrapolat")


@pytest.mark.parametrize("dataset", sorted(pf.DATASETS))
class TestCommittedSnapshots:
    @pytest.fixture
    def snap(self, dataset) -> dict:
        return json.loads((REFERENCE / pf.DATASETS[dataset].filename).read_text(encoding="utf-8"))

    def test_generated_from_the_feed_with_source_and_date(self, dataset, snap):
        prov = snap["provenance"]
        assert prov["method"] == "aws-price-list-bulk-api"
        assert prov["offer_code"] == pf.DATASETS[dataset].offer_code
        assert prov["dataset"] == dataset
        assert prov["derived_values"] == "none"
        assert prov["generator"] == "tools/refresh_pricing.py"
        assert str(prov["feed_version"]).isdigit()
        assert snap["snapshot_date"] and snap["source"].startswith("AWS Price List Bulk API")

    def test_no_derivation_language_survives(self, dataset, snap):
        text = json.dumps(snap).lower()
        assert not [m for m in _DERIVATION_MARKERS if m in text]

    def test_every_required_region_is_present_with_data(self, dataset, snap):
        pulled = set(snap["provenance"]["regions"])
        assert set(pf.REQUIRED_REGIONS) <= pulled
        ds = pf.DATASETS[dataset]
        container = snap["regions"] if ds.layout == "flat" else snap["records"]
        for region in pf.REQUIRED_REGIONS:
            if region in snap["provenance"].get("regions_without_rows", {}):
                continue
            if ds.layout == "flat":
                assert container.get(region), f"{dataset}: no rates for {region}"
            else:
                assert any(region in (r.get("pricing") or {}) for r in container.values()), (
                    f"{dataset}: no records for {region}"
                )

    def test_every_pulled_region_has_data_or_a_documented_reason(self, dataset, snap):
        ds = pf.DATASETS[dataset]
        excused = set(snap["provenance"].get("regions_without_rows", {}))
        for region in snap["provenance"]["regions"]:
            if region in excused:
                continue
            if ds.layout == "flat":
                assert snap["regions"].get(region), f"{dataset}: empty Region {region}"
            else:
                assert any(region in (r.get("pricing") or {}) for r in snap["records"].values())


class TestNoUsEast1StandInForGovCloud:
    def test_gov_rates_differ_from_commercial_for_the_flat_services(self):
        for name in ("ebs", "natgw", "s3", "efs"):
            snap = json.loads((REFERENCE / pf.DATASETS[name].filename).read_text(encoding="utf-8"))
            east, gov = snap["regions"]["us-east-1"], snap["regions"]["us-gov-west-1"]
            shared = [k for k in east if k in gov and east[k] is not None and gov[k] is not None]
            assert shared and any(east[k] != gov[k] for k in shared), name

    def test_legacy_compat_block_is_us_east_1(self):
        snap = json.loads((REFERENCE / "ebs-pricing.json").read_text(encoding="utf-8"))
        assert snap["legacy_rates_region"] == "us-east-1"
        assert snap["rates"] == snap["regions"]["us-east-1"]
        assert snap["rates"]["gp3"] == 0.08

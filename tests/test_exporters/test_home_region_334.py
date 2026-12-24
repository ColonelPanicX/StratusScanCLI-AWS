#!/usr/bin/env python3
"""
Home-Region and global-endpoint Region tests (Issue #334, review X-H17).

Covers:
- utils.get_global_endpoint_region(): one documented endpoint Region per
  service and partition, and an error for a service nobody documented.
- utils.get_health_endpoint_region(): active Region read from DNS, GovCloud
  fixed, and a stated note when the lookup fails.
- IAM Identity Center homed outside us-east-1 (Stubber), a GovCloud probe, an
  SDK without RegionScope, and a failed lookup that is a failure, not "not enabled".
- Control Tower homed outside us-east-1, a GovCloud ARN, a malformed ARN, and a
  search that finds nothing saying where it looked.
- No exporter pairs a global-service client with a literal Region.
"""

import re
import socket
import sys
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError, ParamValidationError
from botocore.stub import Stubber

ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
import controltower_export  # noqa: E402
import iam_identity_center_export as idc  # noqa: E402

import utils  # noqa: E402


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(key, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


# --------------------------------------------------------------------------
# utils.get_global_endpoint_region
# --------------------------------------------------------------------------

class TestGlobalEndpointRegion:
    @pytest.mark.parametrize("service,expected", [
        ("ce", "us-east-1"),
        ("budgets", "us-east-1"),
        ("support", "us-east-1"),
        ("route53", "us-east-1"),
        ("organizations", "us-east-1"),
        ("globalaccelerator", "us-west-2"),
        ("networkmanager", "us-west-2"),
    ])
    def test_commercial(self, service, expected):
        assert utils.get_global_endpoint_region(service, "aws") == expected

    @pytest.mark.parametrize("service", ["ce", "route53", "organizations", "networkmanager"])
    def test_govcloud(self, service):
        assert utils.get_global_endpoint_region(service, "aws-us-gov") == "us-gov-west-1"

    def test_unknown_service_raises(self):
        with pytest.raises(ValueError, match="No documented global endpoint Region"):
            utils.get_global_endpoint_region("not-a-service", "aws")

    def test_partition_is_detected_when_omitted(self, monkeypatch):
        monkeypatch.setattr(utils, "detect_partition", lambda *a, **k: "aws-us-gov")
        assert utils.get_global_endpoint_region("route53") == "us-gov-west-1"


# --------------------------------------------------------------------------
# utils.get_health_endpoint_region
# --------------------------------------------------------------------------

class TestHealthEndpointRegion:
    def test_active_region_read_from_dns(self, monkeypatch):
        # Health failed over to the passive endpoint: DNS names us-east-2.
        def fake_getaddrinfo(host, port, **kwargs):
            assert host == "global.health.amazonaws.com"
            assert kwargs["flags"] & socket.AI_CANONNAME
            return [(2, 1, 6, "health.us-east-2.amazonaws.com", ("192.0.2.1", 443))]

        monkeypatch.setattr(utils.socket, "getaddrinfo", fake_getaddrinfo)
        assert utils.get_health_endpoint_region("aws") == ("us-east-2", None)

    def test_govcloud_is_fixed_and_makes_no_lookup(self, monkeypatch):
        def boom(*a, **k):
            raise AssertionError("GovCloud must not do a DNS lookup")

        monkeypatch.setattr(utils.socket, "getaddrinfo", boom)
        assert utils.get_health_endpoint_region("aws-us-gov") == ("us-gov-west-1", None)

    def test_failed_lookup_is_stated_not_silent(self, monkeypatch):
        def fail(*a, **k):
            raise socket.gaierror("no DNS")

        monkeypatch.setattr(utils.socket, "getaddrinfo", fail)
        region, note = utils.get_health_endpoint_region("aws")
        assert region == "us-east-1"
        assert note and "could not be discovered" in note and "no DNS" in note

    def test_unrecognized_canonical_name_is_stated(self, monkeypatch):
        monkeypatch.setattr(
            utils.socket, "getaddrinfo",
            lambda *a, **k: [(2, 1, 6, "something.else.example", ("192.0.2.1", 443))],
        )
        region, note = utils.get_health_endpoint_region("aws")
        assert region == "us-east-1" and "did not name a Health regional endpoint" in note


# --------------------------------------------------------------------------
# IAM Identity Center
# --------------------------------------------------------------------------

def _instance(primary="eu-west-1", with_primary_field=True):
    inst = {
        "InstanceArn": "arn:aws:sso:::instance/ssoins-0123456789abcdef",
        "IdentityStoreId": "d-0123456789",
        "Status": "ACTIVE",
        "Regions": [{"RegionName": primary, "IsPrimaryRegion": True, "Status": "ACTIVE"}],
    }
    if with_primary_field:
        inst["PrimaryRegion"] = primary
    return inst


def _wire(monkeypatch, client, partition_region="us-east-1", defaults=None):
    """Make the exporter's boto3 factory hand back ``client`` and record Regions asked for."""
    asked = []

    def fake_get(service, region_name=None, **kwargs):
        asked.append((service, region_name))
        return client

    monkeypatch.setattr(idc.utils, "get_boto3_client", fake_get)
    monkeypatch.setattr(idc.utils, "get_partition_default_region", lambda *a, **k: partition_region)
    monkeypatch.setattr(idc.utils, "get_default_regions", lambda *a, **k: defaults or [partition_region])
    monkeypatch.setattr(idc, "_HOME_REGION", None)
    return asked


def _sdk_has_region_scope() -> bool:
    model = boto3.client("sso-admin", region_name="us-east-1").meta.service_model
    return "RegionScope" in model.operation_model("ListInstances").input_shape.members


# Stubber validates against the installed model; an SDK older than the one that
# added RegionScope/PrimaryRegion cannot stub these responses (the fallback path
# for such an SDK is covered by the old-SDK tests below, which need no stub).
needs_region_scope = pytest.mark.skipif(
    not _sdk_has_region_scope(), reason="installed botocore predates ListInstances RegionScope"
)


class TestIdentityCenterHomeRegion:
    @needs_region_scope
    def test_instance_homed_outside_us_east_1(self, monkeypatch):
        client = boto3.client("sso-admin", region_name="us-east-1")
        stub = Stubber(client)
        stub.add_response(
            "list_instances", {"Instances": [_instance("eu-west-1")]},
            expected_params={"RegionScope": "ALL_REGIONS"},
        )
        asked = _wire(monkeypatch, client)
        with stub:
            arn, store = idc.get_identity_center_instance()
        assert arn.endswith("ssoins-0123456789abcdef") and store == "d-0123456789"
        assert idc._HOME_REGION == "eu-west-1"
        # Every later call goes to the discovered Region, not the partition default.
        assert idc._identity_center_region() == "eu-west-1"
        assert [a for a in asked if a[0] == "sso-admin"] == [("sso-admin", "us-east-1")]

    @needs_region_scope
    def test_home_region_from_regions_list_when_primary_field_absent(self, monkeypatch):
        client = boto3.client("sso-admin", region_name="us-east-1")
        stub = Stubber(client)
        stub.add_response("list_instances", {"Instances": [_instance("ap-southeast-2", False)]})
        _wire(monkeypatch, client)
        with stub:
            idc.get_identity_center_instance()
        assert idc._HOME_REGION == "ap-southeast-2"

    @needs_region_scope
    def test_govcloud_probe_starts_in_govcloud(self, monkeypatch):
        client = boto3.client("sso-admin", region_name="us-gov-west-1")
        stub = Stubber(client)
        stub.add_response("list_instances", {"Instances": [_instance("us-gov-east-1")]})
        asked = _wire(monkeypatch, client, partition_region="us-gov-west-1")
        with stub:
            idc.get_identity_center_instance()
        assert asked[0] == ("sso-admin", "us-gov-west-1")
        assert idc._HOME_REGION == "us-gov-east-1"

    @needs_region_scope
    def test_collectors_use_the_discovered_region(self, monkeypatch):
        client = boto3.client("sso-admin", region_name="us-east-1")
        stub = Stubber(client)
        stub.add_response("list_instances", {"Instances": [_instance("eu-west-1")]})
        asked = _wire(monkeypatch, client)
        with stub:
            idc.get_identity_center_instance()
        asked.clear()
        monkeypatch.setattr(
            idc.utils, "get_boto3_client",
            lambda service, region_name=None, **kw: asked.append((service, region_name)) or MagicMock(),
        )
        monkeypatch.setattr(idc.utils, "iter_pages", lambda *a, **k: iter(()))
        idc.collect_identity_center_groups("d-0123456789")
        assert asked and {r for _, r in asked} == {"eu-west-1"}

    def test_collector_without_discovery_raises_instead_of_guessing(self, monkeypatch):
        monkeypatch.setattr(idc, "_HOME_REGION", None)
        with pytest.raises(RuntimeError, match="home Region was not discovered"):
            idc.collect_identity_center_groups("d-0123456789")

    def test_old_sdk_without_region_scope_probes_each_region(self, monkeypatch):
        calls = []

        class OldClient:
            def can_paginate(self, op):
                return True

            def get_paginator(self, op):
                class P:
                    def paginate(self, **kw):
                        calls.append(kw)
                        if "RegionScope" in kw:
                            raise ParamValidationError(report="Unknown parameter RegionScope")
                        yield {"Instances": [_instance("us-west-2")]}

                return P()

        _wire(monkeypatch, OldClient())
        arn, _ = idc.get_identity_center_instance()
        assert arn and idc._HOME_REGION == "us-west-2"
        assert calls[0] == {"RegionScope": "ALL_REGIONS"} and calls[1] == {}

    def test_old_sdk_empty_result_cannot_prove_absence(self, monkeypatch):
        class OldEmpty:
            def can_paginate(self, op):
                return True

            def get_paginator(self, op):
                class P:
                    def paginate(self, **kw):
                        if "RegionScope" in kw:
                            raise ParamValidationError(report="Unknown parameter RegionScope")
                        yield {"Instances": []}

                return P()

        _wire(monkeypatch, OldEmpty(), defaults=["us-east-1", "us-west-2"])
        with pytest.raises(RuntimeError, match="Could not determine the IAM Identity Center home Region"):
            idc.get_identity_center_instance()

    @needs_region_scope
    def test_all_regions_empty_is_genuinely_not_enabled(self, monkeypatch):
        client = boto3.client("sso-admin", region_name="us-east-1")
        stub = Stubber(client)
        stub.add_response("list_instances", {"Instances": []}, expected_params={"RegionScope": "ALL_REGIONS"})
        _wire(monkeypatch, client)
        with stub:
            assert idc.get_identity_center_instance() == (None, None)

    def test_failed_lookup_is_a_failure_not_not_enabled(self, monkeypatch):
        client = boto3.client("sso-admin", region_name="us-east-1")
        stub = Stubber(client)
        stub.add_client_error("list_instances", service_error_code="AccessDeniedException")
        _wire(monkeypatch, client)
        with stub, pytest.raises(RuntimeError) as exc:
            idc.get_identity_center_instance()
        assert "not 'not enabled'" in str(exc.value) and "AccessDeniedException" in str(exc.value)
        assert idc._HOME_REGION is None

    def test_coverage_note_names_the_region(self, monkeypatch):
        monkeypatch.setattr(idc, "_HOME_REGION", "eu-west-1")
        (item, text), = idc._identity_center_notes()
        assert "eu-west-1" in text and "home Region" in item


# --------------------------------------------------------------------------
# Control Tower
# --------------------------------------------------------------------------

def _ct_wire(monkeypatch, lz_by_region, partition_region="us-east-1", defaults=None):
    """Fake controltower clients: ``lz_by_region`` maps a probed Region to its ListLandingZones answer."""
    asked = []

    def fake_get(service, region_name=None, **kwargs):
        asked.append((service, region_name))
        client = MagicMock()
        answer = lz_by_region.get(region_name, {"landingZones": []})
        if isinstance(answer, Exception):
            client.list_landing_zones.side_effect = answer
        else:
            client.list_landing_zones.return_value = answer
        client.can_paginate.return_value = False
        client.meta.service_model.operation_model.return_value.input_shape.members = {}
        client.meta.service_model.operation_model.return_value.output_shape.members = {}
        client.meta.method_to_api_mapping = {"list_landing_zones": "ListLandingZones"}
        client.get_landing_zone.return_value = {
            "landingZone": {"arn": "x", "status": "ACTIVE", "version": "3.3",
                            "driftStatus": {"status": "IN_SYNC"},
                            "manifest": {"governedRegions": ["us-east-1"]}}
        }
        return client

    monkeypatch.setattr(controltower_export.utils, "get_boto3_client", fake_get)
    monkeypatch.setattr(controltower_export.utils, "get_partition_default_region",
                        lambda *a, **k: partition_region)
    monkeypatch.setattr(controltower_export.utils, "get_default_regions",
                        lambda *a, **k: defaults or [partition_region])
    monkeypatch.setattr(controltower_export, "_HOME_REGION", None)
    monkeypatch.setattr(controltower_export, "_DISCOVERY_NOTE", "")
    return asked


class TestControlTowerHomeRegion:
    def test_home_region_read_from_arn_outside_us_east_1(self, monkeypatch):
        arn = "arn:aws:controltower:ap-southeast-2:123456789012:landingzone/LZ1"
        asked = _ct_wire(monkeypatch, {"us-east-1": {"landingZones": [{"arn": arn}]}})
        result = controltower_export.collect_landing_zone()
        assert result["Status"] == "ACTIVE"
        assert controltower_export._HOME_REGION == "ap-southeast-2"
        # GetLandingZone is called against the home Region, not the probe Region.
        assert asked[-1] == ("controltower", "ap-southeast-2")
        assert "ap-southeast-2" in controltower_export._DISCOVERY_NOTE

    def test_govcloud_arn(self, monkeypatch):
        arn = "arn:aws-us-gov:controltower:us-gov-east-1:123456789012:landingzone/LZ1"
        asked = _ct_wire(
            monkeypatch, {"us-gov-west-1": {"landingZones": [{"arn": arn}]}},
            partition_region="us-gov-west-1",
        )
        controltower_export.collect_landing_zone()
        assert asked[0] == ("controltower", "us-gov-west-1")
        assert controltower_export._HOME_REGION == "us-gov-east-1"

    def test_opt_in_home_region_found_by_probing_configured_regions(self, monkeypatch):
        arn = "arn:aws:controltower:af-south-1:123456789012:landingzone/LZ1"
        asked = _ct_wire(
            monkeypatch,
            {"af-south-1": {"landingZones": [{"arn": arn}]}},
            defaults=["us-east-1", "af-south-1"],
        )
        controltower_export.collect_landing_zone()
        assert controltower_export._HOME_REGION == "af-south-1"
        assert ("controltower", "af-south-1") in asked

    def test_nothing_found_says_where_it_looked(self, monkeypatch):
        _ct_wire(monkeypatch, {}, defaults=["us-east-1", "us-west-2"])
        assert controltower_export.collect_landing_zone() == {}
        note = controltower_export._DISCOVERY_NOTE
        assert "us-east-1" in note and "us-west-2" in note and "opt-in" in note
        assert controltower_export._HOME_REGION is None

    def test_malformed_arn_is_a_failure(self, monkeypatch):
        bad = "arn:aws:controltower::123456789012:landingzone/LZ1"
        _ct_wire(monkeypatch, {"us-east-1": {"landingZones": [{"arn": bad}]}})
        with pytest.raises(ValueError, match="Cannot read the home Region"):
            controltower_export.collect_landing_zone()

    def test_throttled_lookup_propagates_as_failure(self, monkeypatch):
        err = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "ListLandingZones")
        _ct_wire(monkeypatch, {"us-east-1": err})
        with pytest.raises(ClientError):
            controltower_export.collect_landing_zone()

    def test_controls_refuse_to_guess_without_a_home_region(self, monkeypatch):
        monkeypatch.setattr(controltower_export, "_HOME_REGION", None)
        with pytest.raises(RuntimeError, match="home Region is unknown"):
            controltower_export.collect_enabled_controls([])


# --------------------------------------------------------------------------
# No literal Regions beside global-service clients
# --------------------------------------------------------------------------

GLOBAL_SERVICES = (
    "ce", "budgets", "support", "route53", "shield", "organizations", "savingsplans",
    "cost-optimization-hub", "globalaccelerator", "networkmanager", "cloudfront", "controltower",
    "sso-admin", "identitystore", "health",
)


def test_no_literal_region_beside_a_global_service_client():
    services = "|".join(re.escape(svc) for svc in GLOBAL_SERVICES)
    pattern = re.compile(
        r"get_boto3_client\(\s*['\"](" + services
        + r")['\"]\s*,\s*(?:region_name\s*=\s*)?['\"][a-z]{2}(?:-gov)?-[a-z]+-\d['\"]"
    )
    offenders = []
    for path in sorted((ROOT / "scripts").rglob("*.py")):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if pattern.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()}")
    assert not offenders, "Region literal beside a global-service client:\n" + "\n".join(offenders)

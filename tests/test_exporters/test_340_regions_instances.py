#!/usr/bin/env python3
"""
IAM Roles Anywhere Region scope and every IAM Identity Center instance (Issue #340).

Real botocore clients driven by Stubber, as in test_home_region_334.py:
- Roles Anywhere resources in two Regions, a paginated list, a denied secondary
  call, a Region with no endpoint, and an unreachable endpoint inside a documented
  Region.
- ListInstances returning an organization and an account instance, each read from
  its own Region and tagged with its identity; a denied DescribeOrganization; one
  instance failing while the other is still collected.
"""

import datetime
import sys
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber

ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
import iam_identity_center_export as idc  # noqa: E402
import iam_rolesanywhere_export as ra  # noqa: E402

NOW = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(key, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


# --------------------------------------------------------------------------
# IAM Roles Anywhere
# --------------------------------------------------------------------------

def _id(tag):
    """A 36-character id, the minimum length the Roles Anywhere model accepts."""
    return tag + "x" * (36 - len(tag))


def _ra_client(region):
    return boto3.client("rolesanywhere", region_name=region)


def _anchor_detail(tid, name):
    return {"trustAnchor": {
        "trustAnchorId": tid, "trustAnchorArn": f"arn:aws:rolesanywhere:x:1:trust-anchor/{tid}",
        "name": name, "enabled": True, "createdAt": NOW, "updatedAt": NOW,
        "source": {"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": "x"}},
    }}


def _stub_region(client, anchors=(), profiles=(), crls=()):
    """Queue the calls _scan_region makes for one Region."""
    stub = Stubber(client)
    stub.add_response("list_trust_anchors", {"trustAnchors": [
        {"trustAnchorId": t, "name": n} for t, n in anchors]})
    for t, n in anchors:
        stub.add_response("get_trust_anchor", _anchor_detail(t, n), {"trustAnchorId": t})
    stub.add_response("list_profiles", {"profiles": [
        {"profileId": p, "name": n} for p, n in profiles]})
    for p, n in profiles:
        stub.add_response("get_profile", {"profile": {
            "profileId": p, "profileArn": f"arn:aws:rolesanywhere:x:1:profile/{p}", "name": n,
            "enabled": True, "roleArns": ["arn:aws:iam::1:role/r"], "durationSeconds": 3600,
            "createdAt": NOW, "updatedAt": NOW}}, {"profileId": p})
    stub.add_response("list_crls", {"crls": [{"crlId": c, "name": n} for c, n in crls]})
    for c, n in crls:
        stub.add_response("get_crl", {"crl": {
            "crlId": c, "crlArn": f"arn:aws:rolesanywhere:x:1:crl/{c}", "name": n,
            "enabled": True, "crlData": b"abc", "trustAnchorArn": "arn:ta",
            "createdAt": NOW, "updatedAt": NOW}}, {"crlId": c})
    return stub


def _wire_ra(monkeypatch, clients):
    asked = []

    def fake_get(service, region_name=None, **kwargs):
        asked.append((service, region_name))
        return clients[region_name]

    monkeypatch.setattr(ra.utils, "get_boto3_client", fake_get)
    return asked


class TestRolesAnywhereRegions:
    def test_two_regions_each_row_has_its_region(self, monkeypatch):
        east, west = _ra_client("us-east-1"), _ra_client("eu-west-1")
        s_east = _stub_region(east, anchors=[(_id("ta-1"), "east-anchor")], profiles=[(_id("p-1"), "east-prof")])
        s_west = _stub_region(west, anchors=[(_id("ta-2"), "west-anchor")], crls=[(_id("c-1"), "west-crl")])
        asked = _wire_ra(monkeypatch, {"us-east-1": east, "eu-west-1": west})
        with s_east, s_west:
            tas, profiles, crls, notes, failed = ra.collect_all(["us-east-1", "eu-west-1"])
        assert failed == []
        assert {(r["Region"], r["Name"]) for r in tas} == {
            ("us-east-1", "east-anchor"), ("eu-west-1", "west-anchor")}
        assert [(r["Region"], r["Name"]) for r in profiles] == [("us-east-1", "east-prof")]
        assert [(r["Region"], r["Name"]) for r in crls] == [("eu-west-1", "west-crl")]
        # Not pinned to the partition default Region.
        assert {r for _, r in asked} == {"us-east-1", "eu-west-1"}
        item, text = notes[0]
        assert item == "Regions scanned" and "eu-west-1" in text and "us-east-1" in text
        s_east.assert_no_pending_responses()
        s_west.assert_no_pending_responses()

    def test_list_is_read_past_the_first_page(self, monkeypatch):
        client = _ra_client("us-east-1")
        stub = Stubber(client)
        stub.add_response("list_trust_anchors", {"trustAnchors": [{"trustAnchorId": _id("ta-1"), "name": "a"}],
                                                 "nextToken": "t2"})
        stub.add_response("get_trust_anchor", _anchor_detail(_id("ta-1"), "a"), {"trustAnchorId": _id("ta-1")})
        stub.add_response("list_trust_anchors", {"trustAnchors": [{"trustAnchorId": _id("ta-2"), "name": "b"}]},
                          {"nextToken": "t2"})
        stub.add_response("get_trust_anchor", _anchor_detail(_id("ta-2"), "b"), {"trustAnchorId": _id("ta-2")})
        stub.add_response("list_profiles", {"profiles": []})
        stub.add_response("list_crls", {"crls": []})
        _wire_ra(monkeypatch, {"us-east-1": client})
        with stub:
            result = ra._scan_region("us-east-1")
        assert [r["Trust Anchor ID"] for r in result["trust_anchors"]] == [_id("ta-1"), _id("ta-2")]

    def test_denied_secondary_call_fails_that_region_not_the_other(self, monkeypatch):
        east, west = _ra_client("us-east-1"), _ra_client("eu-west-1")
        s_east = _stub_region(east, anchors=[(_id("ta-1"), "east-anchor")])
        s_west = Stubber(west)
        s_west.add_response("list_trust_anchors", {"trustAnchors": []})
        s_west.add_client_error("list_profiles", service_error_code="AccessDeniedException")
        _wire_ra(monkeypatch, {"us-east-1": east, "eu-west-1": west})
        with s_east, s_west:
            tas, _, _, notes, failed = ra.collect_all(["us-east-1", "eu-west-1"])
        assert [r["Region"] for r in tas] == ["us-east-1"]
        assert [r for r, _ in failed] == ["eu-west-1"]
        assert "AccessDenied" in failed[0][1]
        assert any(item == "Failed: eu-west-1" for item, _ in notes)

    def test_region_without_endpoint_is_stated_not_failed(self, monkeypatch):
        client = MagicMock()
        client.can_paginate.return_value = True
        client.get_paginator.return_value.paginate.side_effect = EndpointConnectionError(
            endpoint_url="https://rolesanywhere.xx-nowhere-1.amazonaws.com")
        _wire_ra(monkeypatch, {"xx-nowhere-1": client})
        monkeypatch.setattr(ra.utils, "is_aws_region", lambda r: True)
        result = ra._scan_region("xx-nowhere-1")
        assert result["not_offered"] and "Not offered in xx-nowhere-1" in result["not_offered"]

    def test_unreachable_endpoint_in_documented_region_is_a_failure(self, monkeypatch):
        client = MagicMock()
        client.can_paginate.return_value = True
        client.get_paginator.return_value.paginate.side_effect = EndpointConnectionError(
            endpoint_url="https://rolesanywhere.us-east-1.amazonaws.com")
        _wire_ra(monkeypatch, {"us-east-1": client})
        with pytest.raises(EndpointConnectionError):
            ra._scan_region("us-east-1")

    def test_documented_list_covers_both_govcloud_regions(self):
        assert {"us-gov-east-1", "us-gov-west-1"} <= ra.DOCUMENTED_REGIONS
        assert len(ra.DOCUMENTED_REGIONS) == 36


# --------------------------------------------------------------------------
# IAM Identity Center: every instance
# --------------------------------------------------------------------------

ORG_ARN = "arn:aws:sso:::instance/ssoins-1111111111111111"
ACCT_ARN = "arn:aws:sso:::instance/ssoins-2222222222222222"


def _two_instances():
    return {"Instances": [
        {"InstanceArn": ORG_ARN, "IdentityStoreId": "d-1111111111", "OwnerAccountId": "111111111111",
         "PrimaryRegion": "us-east-1", "Status": "ACTIVE", "Name": "org"},
        {"InstanceArn": ACCT_ARN, "IdentityStoreId": "d-2222222222", "OwnerAccountId": "222222222222",
         "PrimaryRegion": "eu-west-1", "Status": "ACTIVE", "Name": "acct"},
    ]}


def _sdk_has_region_scope() -> bool:
    model = boto3.client("sso-admin", region_name="us-east-1").meta.service_model
    return "RegionScope" in model.operation_model("ListInstances").input_shape.members


needs_region_scope = pytest.mark.skipif(
    not _sdk_has_region_scope(), reason="installed botocore predates ListInstances RegionScope"
)


def _wire_idc(monkeypatch, sso_client, org_client):
    monkeypatch.setattr(idc.utils, "get_boto3_client",
                        lambda service, region_name=None, **kw:
                        org_client if service == "organizations" else sso_client)
    monkeypatch.setattr(idc.utils, "get_partition_default_region", lambda *a, **k: "us-east-1")
    monkeypatch.setattr(idc.utils, "get_default_regions", lambda *a, **k: ["us-east-1"])
    monkeypatch.setattr(idc, "_HOME_REGION", None)
    monkeypatch.setattr(idc, "_INSTANCES", [])


def _discover(monkeypatch, org_error=None):
    sso = boto3.client("sso-admin", region_name="us-east-1")
    org = boto3.client("organizations", region_name="us-east-1")
    s_sso, s_org = Stubber(sso), Stubber(org)
    s_sso.add_response("list_instances", _two_instances(), {"RegionScope": "ALL_REGIONS"})
    if org_error:
        s_org.add_client_error("describe_organization", service_error_code=org_error)
    else:
        s_org.add_response("describe_organization", {"Organization": {
            "Id": "o-abc", "MasterAccountId": "111111111111"}})
    _wire_idc(monkeypatch, sso, org)
    with s_sso, s_org:
        return idc.discover_identity_center_instances()


class TestIdentityCenterEveryInstance:
    @needs_region_scope
    def test_both_instances_returned_with_identity_and_type(self, monkeypatch):
        found = _discover(monkeypatch)
        assert [i["InstanceArn"] for i in found] == [ORG_ARN, ACCT_ARN]
        assert [i["PrimaryRegion"] for i in found] == ["us-east-1", "eu-west-1"]
        assert [i["OwnerAccountId"] for i in found] == ["111111111111", "222222222222"]
        assert found[0]["InstanceType"] == "Organization instance"
        assert found[1]["InstanceType"] == "Account instance"

    @needs_region_scope
    def test_denied_describe_organization_leaves_type_undetermined_not_missing(self, monkeypatch):
        found = _discover(monkeypatch, org_error="AccessDeniedException")
        assert len(found) == 2
        assert all(i["InstanceType"].startswith("Undetermined") for i in found)

    @needs_region_scope
    def test_account_not_in_an_organization_means_account_instances(self, monkeypatch):
        found = _discover(monkeypatch, org_error="AWSOrganizationsNotInUseException")
        assert all(i["InstanceType"] == "Account instance" for i in found)

    @needs_region_scope
    def test_each_instance_is_read_from_its_own_region_and_rows_are_tagged(self, monkeypatch):
        found = _discover(monkeypatch)
        seen = []

        def collector(inst):
            seen.append((inst["InstanceArn"], idc._identity_center_region()))
            return [{"Name": f"ps-{inst['PrimaryRegion']}"}]

        failed = []
        rows = idc._collect_per_instance(found, "Identity Center Permission Sets", collector, failed)
        assert failed == []
        assert seen == [(ORG_ARN, "us-east-1"), (ACCT_ARN, "eu-west-1")]
        assert [(r["Instance ARN"], r["Instance Primary Region"], r["Instance Owner Account ID"],
                 r["Name"]) for r in rows] == [
            (ORG_ARN, "us-east-1", "111111111111", "ps-us-east-1"),
            (ACCT_ARN, "eu-west-1", "222222222222", "ps-eu-west-1"),
        ]
        assert rows[0]["Instance Type"] == "Organization instance"
        assert rows[1]["Instance Type"] == "Account instance"

    @needs_region_scope
    def test_one_instance_failing_is_recorded_and_the_other_is_kept(self, monkeypatch):
        found = _discover(monkeypatch)

        def collector(inst):
            if inst["InstanceArn"] == ORG_ARN:
                raise RuntimeError("AccessDeniedException on ListPermissionSets")
            return [{"Name": "kept"}]

        failed = []
        rows = idc._collect_per_instance(found, "Identity Center Permission Sets", collector, failed)
        assert [r["Name"] for r in rows] == ["kept"] and rows[0]["Instance ARN"] == ACCT_ARN
        assert len(failed) == 1 and ORG_ARN in failed[0][0] and "AccessDenied" in failed[0][1]

    @needs_region_scope
    def test_instances_sheet_and_notes_list_every_instance(self, monkeypatch):
        _discover(monkeypatch)
        sheets = idc._with_instances_sheet({})
        df = sheets["Identity Center Instances"]
        assert list(df["Instance ARN"]) == [ORG_ARN, ACCT_ARN]
        assert list(df["Collected"]) == ["Yes", "Yes"]
        text = " ".join(f"{i} {t}" for i, t in idc._identity_center_notes())
        assert "2 instance(s)" in text
        assert "inferred" not in text and "Undocumented edge case" in text
        assert "organization-instances-identity-center.html" in text

    @needs_region_scope
    def test_a_non_active_instance_is_listed_and_stated_not_silently_dropped(self, monkeypatch):
        found = _discover(monkeypatch)
        found[1]["Status"] = "CREATE_IN_PROGRESS"
        monkeypatch.setattr(idc, "_INSTANCES", found)
        calls = []
        rows = idc._collect_per_instance(found, "x", lambda i: calls.append(i) or [{"a": 1}], [])
        assert len(rows) == 1 and len(calls) == 1
        assert list(idc._with_instances_sheet({})["Identity Center Instances"]["Collected"]) == ["Yes", "No"]
        assert any("CREATE_IN_PROGRESS" in t for _, t in idc._identity_center_notes())

#!/usr/bin/env python3
"""
Regression tests for issue #325: values and rows the 12.22.2026 reviews found wrong.

Each test fails on the code at 8fdd9be / 42ebca5. Parameter shapes are asserted
with botocore Stubber expected_params, so a wrong or missing parameter fails.
"""

import datetime
import sys
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import botocore.exceptions
import pytest
from botocore.stub import Stubber
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "scripts"))
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

import acm_export  # noqa: E402
import acm_privateca_export  # noqa: E402
import cloudtrail_export  # noqa: E402
import compute_optimizer_export  # noqa: E402
import ec2_export  # noqa: E402
import ecs_export  # noqa: E402
import health_export  # noqa: E402
import iam_export  # noqa: E402
import iam_identity_center_export as ic  # noqa: E402
import s3_accesspoints_export  # noqa: E402
import s3_export  # noqa: E402
import storagegateway_export  # noqa: E402
import vpc_data_export  # noqa: E402

import utils  # noqa: E402

REGION = "us-east-1"
ACCOUNT = "111111111111"


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    utils.reset_failure_ledger()
    yield
    utils.reset_failure_ledger()


def _client(service, region=REGION):
    return boto3.client(service, region_name=region)


def _use_client(monkeypatch, module, client):
    monkeypatch.setattr(module.utils, "get_boto3_client", lambda *a, **k: client)


# --------------------------------------------------------------------------- C-H8
class TestGovCloudAvailability:
    @pytest.mark.parametrize(
        "service",
        ["cognito-idp", "cognito-identity", "comprehend", "connect", "rekognition",
         "bedrock", "compute-optimizer"],
    )
    def test_available_in_govcloud(self, service):
        assert utils.is_service_available_in_partition(service, "aws-us-gov") is True

    @pytest.mark.parametrize("service", ["ce", "globalaccelerator", "trustedadvisor"])
    def test_genuinely_unavailable_still_blocked(self, service):
        assert utils.is_service_available_in_partition(service, "aws-us-gov") is False

    def test_readme_matches_utils(self):
        readme = (Path(__file__).parent.parent.parent / "README.md").read_text()
        line = [ln for ln in readme.splitlines() if "are not available in GovCloud" in ln][0]
        for svc in ("Rekognition", "Cognito", "Comprehend", "Bedrock"):
            assert svc not in line.split("are not available")[0]


# --------------------------------------------------------------------------- C-H10 Health
class TestHealthOrganizationFilter:
    def test_filter_uses_start_time_not_start_times(self):
        frm = datetime.datetime(2026, 1, 1)
        out = health_export._organization_time_filter({"startTimes": [{"from": frm}]})
        assert out == {"startTime": {"from": frm}}

    def test_org_call_params_match_api(self, monkeypatch):
        client = _client("health")
        frm = datetime.datetime(2026, 1, 1)
        with Stubber(client) as stub:
            stub.add_response(
                "describe_events_for_organization",
                {"events": []},
                {"filter": {"startTime": {"from": frm}}},
            )
            _use_client(monkeypatch, health_export, client)
            health_export.collect_organizational_events(REGION, {"startTimes": [{"from": frm}]})
            stub.assert_no_pending_responses()


# --------------------------------------------------------------------------- C-H10 Storage Gateway
GW = "arn:aws:storagegateway:us-east-1:111111111111:gateway/sgw-12345678"
TAPE = "arn:aws:storagegateway:us-east-1:111111111111:tape/TAPE0001"


class TestStorageGatewayTapes:
    def test_describe_tapes_sends_gateway_arn(self, monkeypatch):
        client = _client("storagegateway")
        with Stubber(client) as stub:
            stub.add_response(
                "list_tapes",
                {"TapeInfos": [{"TapeARN": TAPE, "GatewayARN": GW, "TapeStatus": "AVAILABLE"}]},
            )
            stub.add_response(
                "describe_tapes",
                {"Tapes": [{"TapeARN": TAPE, "TapeBarcode": "TAPE0001",
                            "TapeSizeInBytes": 1073741824, "TapeUsedInBytes": 0}]},
                {"GatewayARN": GW, "TapeARNs": [TAPE]},
            )
            _use_client(monkeypatch, storagegateway_export, client)
            rows = storagegateway_export.collect_all_tapes([REGION])
            stub.assert_no_pending_responses()
        assert len(rows) == 1 and rows[0]["TapeBarcode"] == "TAPE0001"

    def test_unreadable_tape_detail_keeps_row(self, monkeypatch):
        client = _client("storagegateway")
        with Stubber(client) as stub:
            stub.add_response(
                "list_tapes",
                {"TapeInfos": [{"TapeARN": TAPE, "GatewayARN": GW, "TapeStatus": "AVAILABLE"}]},
            )
            stub.add_client_error("describe_tapes", "AccessDeniedException")
            _use_client(monkeypatch, storagegateway_export, client)
            rows = storagegateway_export.collect_all_tapes([REGION])
        assert len(rows) == 1
        assert rows[0]["TapeUsedGB"] == "Unreadable"
        assert rows[0]["TapeARN"] == TAPE


# --------------------------------------------------------------------------- X-H02 / X-H03 / X-H04
INST = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
PS = "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-1234567890abcdef"


class TestIdentityCenter:
    def test_assignment_count_passes_account_id(self):
        client = _client("sso-admin")
        with Stubber(client) as stub:
            stub.add_response(
                "list_accounts_for_provisioned_permission_set",
                {"AccountIds": ["222222222222"]},
                {"InstanceArn": INST, "PermissionSetArn": PS},
            )
            stub.add_response(
                "list_account_assignments",
                {"AccountAssignments": [
                    {"AccountId": "222222222222", "PermissionSetArn": PS,
                     "PrincipalId": "a1b2c3d4-5678-90ab-cdef-111111111111", "PrincipalType": "USER"},
                    {"AccountId": "222222222222", "PermissionSetArn": PS,
                     "PrincipalId": "a1b2c3d4-5678-90ab-cdef-222222222222", "PrincipalType": "GROUP"},
                ]},
                {"InstanceArn": INST, "AccountId": "222222222222", "PermissionSetArn": PS},
            )
            assert ic.get_permission_set_assignments_count(client, INST, PS) == 2
            stub.assert_no_pending_responses()

    def test_unreadable_count_is_not_zero(self):
        client = _client("sso-admin")
        with Stubber(client) as stub:
            stub.add_client_error("list_accounts_for_provisioned_permission_set", "AccessDeniedException")
            assert ic.get_permission_set_assignments_count(client, INST, PS) == "Unreadable"

    def test_detailed_assignments_unreadable_not_zero(self):
        client = _client("sso-admin")
        with Stubber(client) as stub:
            stub.add_client_error("list_accounts_for_provisioned_permission_set", "AccessDeniedException")
            out = ic.get_permission_set_assignments_detailed(client, INST, PS)
        assert out["total_assignments"] == "Unreadable"

    def test_group_assignments_use_principal_call(self, monkeypatch):
        client = _client("sso-admin")
        org = MagicMock()
        org.get_paginator.return_value.paginate.return_value = [
            {"Accounts": [{"Id": "222222222222", "Name": "Prod"}]}]
        monkeypatch.setattr(ic.utils, "get_boto3_client", lambda svc, *a, **k: org)
        gid = "a1b2c3d4-5678-90ab-cdef-222222222222"
        with Stubber(client) as stub:
            stub.add_response(
                "list_account_assignments_for_principal",
                {"AccountAssignments": [
                    {"AccountId": "222222222222", "PermissionSetArn": PS,
                     "PrincipalId": gid, "PrincipalType": "GROUP"}]},
                {"InstanceArn": INST, "PrincipalId": gid, "PrincipalType": "GROUP"},
            )
            stub.add_response("describe_permission_set",
                              {"PermissionSet": {"Name": "Admin"}},
                              {"InstanceArn": INST, "PermissionSetArn": PS})
            assert ic.get_group_account_assignments(client, INST, gid) == "Prod:Admin"

    def test_unreadable_group_assignments_not_none(self):
        client = _client("sso-admin")
        org = MagicMock()
        org.get_paginator.return_value.paginate.return_value = []
        import iam_identity_center_export as mod
        with Stubber(client) as stub:
            stub.add_client_error("list_account_assignments_for_principal", "AccessDeniedException")
            orig = mod.utils.get_boto3_client
            mod.utils.get_boto3_client = lambda *a, **k: org
            try:
                out = ic.get_group_account_assignments(client, INST, "a1b2c3d4-5678-90ab-cdef-222222222222")
            finally:
                mod.utils.get_boto3_client = orig
        assert out == "Unreadable"

    def test_user_status_not_assumed_active(self):
        assert ic._user_status({"UserId": "x"}) == "Not reported by API"
        assert ic._user_status({"Active": False}) == "Inactive"
        assert ic._user_status({"Active": True}) == "Active"

    def test_headless_runs_combined_export(self, monkeypatch):
        calls = []
        monkeypatch.setenv("STRATUSSCAN_AUTO_RUN", "1")
        monkeypatch.setattr(ic.utils, "ensure_dependencies", lambda *a: True)
        monkeypatch.setattr(ic.utils, "setup_logging", lambda *a: None)
        monkeypatch.setattr(ic.utils, "print_script_banner", lambda *a: ("1", "n"))
        monkeypatch.setattr(ic.utils, "prompt_confirmation", lambda *a: "confirm")
        for name in ("users", "groups", "permission_sets", "combined"):
            monkeypatch.setattr(ic, f"_run_{name}_export", lambda *a, n=name: calls.append(n))
        ic.main()
        assert calls == ["combined"]


# --------------------------------------------------------------------------- X-H05
class TestComputeOptimizerEnrollment:
    @pytest.mark.parametrize("status,expected", [("Active", True), ("Inactive", False),
                                                 ("Pending", False), ("Failed", False)])
    def test_status_enum(self, monkeypatch, status, expected):
        client = _client("compute-optimizer")
        with Stubber(client) as stub:
            stub.add_response("get_enrollment_status", {"status": status})
            _use_client(monkeypatch, compute_optimizer_export, client)
            assert compute_optimizer_export.check_compute_optimizer_availability(REGION) is expected


# --------------------------------------------------------------------------- X-H12
class TestSubnetRoutes:
    def test_unreadable_route_is_not_public(self):
        ec2 = MagicMock()
        ec2.describe_route_tables.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "DescribeRouteTables")
        subnet = {"SubnetId": "subnet-1", "AvailabilityZone": "a", "CidrBlock": "10.0.0.0/24"}
        row = vpc_data_export._build_subnet_row(subnet, "vpc-1", "v", "10.0.0.0/16", REGION, ec2)
        assert row["Public/Private"] == "Unreadable"


# --------------------------------------------------------------------------- C-H2 / X-H10 / X-H11
class TestS3:
    def test_eu_legacy_location_maps_to_eu_west_1(self, monkeypatch):
        client = MagicMock()
        client.get_bucket_location.return_value = {"LocationConstraint": "EU"}
        _use_client(monkeypatch, s3_export, client)
        assert s3_export.get_bucket_region("b") == "eu-west-1"

    @mock_aws
    def test_unreadable_region_bucket_kept_and_recorded(self, monkeypatch):
        s3 = boto3.client("s3", region_name=REGION)
        for name in ("bucket-a", "bucket-b", "bucket-c"):
            s3.create_bucket(Bucket=name)
        orig = s3_export.get_bucket_region
        monkeypatch.setattr(
            s3_export, "get_bucket_region",
            lambda n: "unknown" if n == "bucket-b" else orig(n))
        rows, failed = s3_export.get_s3_buckets_info()
        by_name = {r["Bucket Name"]: r for r in rows}
        assert set(by_name) == {"bucket-a", "bucket-b", "bucket-c"}
        assert by_name["bucket-b"]["Region"] == "Unreadable"
        assert by_name["bucket-b"]["Object Count"] == "Unreadable"
        assert any("bucket-b" in f["scope"] for f in utils.get_recorded_failures())

    def test_missing_metric_is_not_zero(self, monkeypatch):
        cw = MagicMock()
        cw.get_metric_statistics.return_value = {"Datapoints": []}
        _use_client(monkeypatch, s3_export, cw)
        assert s3_export.get_bucket_object_count("b", REGION) == "No metric data"

    def test_row_with_missing_size_has_no_zero_cost(self, monkeypatch):
        monkeypatch.setattr(s3_export, "get_bucket_object_count", lambda *a: 5)
        row = s3_export._build_bucket_row(
            {"Name": "b"}, REGION, {"b": {"size_bytes": None, "object_count": 5}}, 0.023, "1")
        assert row["Size (MB)"] == "No metric data"
        assert row["Monthly Cost (On-Demand)"] == "N/A"


# --------------------------------------------------------------------------- X-H14
class TestOrganizationState:
    def test_state_only_account_is_listed(self, monkeypatch):
        fake = MagicMock()
        fake.get_paginator.return_value.paginate.return_value = [{"Accounts": [
            {"Id": "111111111111", "Name": "legacy", "Status": "ACTIVE"},
            {"Id": "222222222222", "Name": "new", "State": "ACTIVE"},
            {"Id": "333333333333", "Name": "closed", "State": "CLOSED"},
        ]}]
        monkeypatch.setattr(utils, "get_boto3_client", lambda *a, **k: fake)
        ids = [a["id"] for a in utils.list_organization_accounts()]
        assert ids == ["111111111111", "222222222222"]

    def test_state_wins_over_status(self):
        assert utils.organization_account_state({"State": "SUSPENDED", "Status": "ACTIVE"}) == "SUSPENDED"


# --------------------------------------------------------------------------- X-H01
class TestAccessPoints:
    def _s3control(self, pab, policy_error=None):
        m = MagicMock()
        m.get_access_point.return_value = {"CreationDate": "x", **(
            {"PublicAccessBlockConfiguration": pab} if pab is not None else {})}
        if policy_error:
            m.get_access_point_policy.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": policy_error, "Message": "m"}}, "GetAccessPointPolicy")
            m.get_access_point_policy_status.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": policy_error, "Message": "m"}}, "GetAccessPointPolicyStatus")
        else:
            m.get_access_point_policy.return_value = {"Policy": "{}"}
            m.get_access_point_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
        return m

    def test_uses_access_point_own_block_settings_and_private_policy(self):
        m = self._s3control({"BlockPublicAcls": False, "IgnorePublicAcls": True,
                             "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        m.get_public_access_block.side_effect = AssertionError("account-level call must not be used")
        row = s3_accesspoints_export._build_access_point_row({"Name": "ap"}, REGION, "1", m)
        assert row["BlockPublicAcls"] is False
        assert row["HasCustomPolicy"] == "Yes"
        assert row["PolicyIsPublic"] == "No"

    def test_missing_settings_are_unreadable_not_true(self):
        m = self._s3control(None, policy_error="NoSuchAccessPointPolicy")
        row = s3_accesspoints_export._build_access_point_row({"Name": "ap"}, REGION, "1", m)
        assert row["BlockPublicAcls"] == "Unreadable"
        assert row["HasCustomPolicy"] == "No"

    def test_policy_read_denied_is_unreadable(self):
        m = self._s3control({"BlockPublicAcls": True, "IgnorePublicAcls": True,
                             "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                            policy_error="AccessDenied")
        row = s3_accesspoints_export._build_access_point_row({"Name": "ap"}, REGION, "1", m)
        assert row["HasCustomPolicy"] == "Unreadable"

    def test_mrap_row_arn_and_unreadable_flags(self):
        m = MagicMock()
        m.get_multi_region_access_point.return_value = {"AccessPoint": {
            "Alias": "abc.mrap", "Status": "READY", "Regions": []}}
        row = s3_accesspoints_export._build_mrap_row({"Name": "m"}, "123456789012", m)
        assert row["MRAPARN"] == "arn:aws:s3::123456789012:accesspoint/abc.mrap"
        assert row["BlockPublicAcls"] == "Unreadable"


# --------------------------------------------------------------------------- X-H09
class TestEcsFailures:
    def _ecs(self, services_failures=None):
        ecs = MagicMock()
        ecs.describe_clusters.return_value = {"clusters": [{"clusterName": "c"}]}
        ecs.get_paginator.return_value.paginate.return_value = [
            {"serviceArns": ["arn:s/a", "arn:s/b"]}]
        ecs.describe_services.return_value = {
            "services": [{"serviceName": "good"}, {"serviceName": "bad"}],
            "failures": services_failures or [],
        }
        return ecs

    def test_describe_services_failures_array_kept_as_row(self, monkeypatch):
        ecs = self._ecs([{"arn": "arn:aws:ecs:r:1:service/c/gone", "reason": "MISSING"}])
        monkeypatch.setattr(ecs_export, "_build_service_rows", lambda *a: [])
        rows = ecs_export._build_cluster_rows(ecs, MagicMock(), "arn:c", REGION)
        assert any(r["Service Name"] == "gone" and r["Task Status"] == "Unreadable" for r in rows)
        assert any("DescribeServices" in f["scope"] for f in utils.get_recorded_failures())

    def test_one_service_error_keeps_the_other_rows(self, monkeypatch):
        def fake(ecs, elb, cluster_arn, cluster_name, service):
            if service["serviceName"] == "bad":
                raise KeyError("boom")
            return [{"Cluster Name": cluster_name, "Service Name": "good"}]
        monkeypatch.setattr(ecs_export, "_build_service_rows", fake)
        rows = ecs_export._build_cluster_rows(self._ecs(), MagicMock(), "arn:c", REGION)
        names = {r["Service Name"] for r in rows}
        assert names == {"good", "bad"}
        assert [r for r in rows if r["Service Name"] == "bad"][0]["Task Status"] == "Unreadable"


# --------------------------------------------------------------------------- X-H13
class TestIamTrust:
    DOC = {"Statement": [{"Effect": "Allow", "Principal": {
        "AWS": ["arn:aws:iam::111111111111:role/peer", "arn:aws:iam::999999999999:root"]}}]}

    def test_same_account_not_cross_account(self):
        doc = {"Statement": [{"Effect": "Allow",
                              "Principal": {"AWS": "arn:aws:iam::111111111111:role/peer"}}]}
        assert iam_export.analyze_trust_policy(doc, ACCOUNT)[2] == "No"

    def test_only_other_account_counts(self):
        out = iam_export.analyze_trust_policy(self.DOC, ACCOUNT)[2]
        assert out == "Yes (999999999999)"

    def test_unknown_scanned_account_is_unreadable(self):
        out = iam_export.analyze_trust_policy(self.DOC, None)[2]
        assert out.startswith("Unreadable")


# --------------------------------------------------------------------------- X-H20
class TestCloudTrailAdvancedSelectors:
    def test_advanced_selectors_exported(self, monkeypatch):
        client = _client("cloudtrail")
        trail_arn = "arn:aws:cloudtrail:us-east-1:111111111111:trail/t"
        with Stubber(client) as stub:
            stub.add_response("list_trails", {"Trails": [
                {"TrailARN": trail_arn, "Name": "t", "HomeRegion": REGION}]})
            stub.add_response("get_event_selectors", {
                "TrailARN": trail_arn,
                "AdvancedEventSelectors": [{"Name": "s3-data", "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}]}]},
                {"TrailName": "t"})
            _use_client(monkeypatch, cloudtrail_export, client)
            rows = cloudtrail_export.collect_event_selectors_from_region(REGION)
        assert len(rows) == 1
        assert rows[0]["Selector Type"] == "Advanced"
        assert "resources.type Equals AWS::S3::Object" in rows[0]["Field Selectors"]

    def test_unreadable_selectors_keep_trail(self, monkeypatch):
        client = _client("cloudtrail")
        with Stubber(client) as stub:
            stub.add_response("list_trails", {"Trails": [{"Name": "t", "TrailARN": "a"}]})
            stub.add_client_error("get_event_selectors", "AccessDeniedException")
            _use_client(monkeypatch, cloudtrail_export, client)
            rows = cloudtrail_export.collect_event_selectors_from_region(REGION)
        assert rows[0]["Selector Type"] == "Unreadable"


# --------------------------------------------------------------------------- X-H21
class TestAcmKeyTypes:
    def test_list_certificates_names_all_key_types(self, monkeypatch):
        client = _client("acm")
        with Stubber(client) as stub:
            stub.add_response("list_certificates", {"CertificateSummaryList": []},
                              {"Includes": acm_export.ALL_KEY_TYPES_FILTER})
            _use_client(monkeypatch, acm_export, client)
            acm_export.scan_acm_certificates_in_region(REGION)
            stub.assert_no_pending_responses()

    def test_filter_covers_documented_key_types(self):
        assert set(acm_export.ALL_KEY_TYPES_FILTER["keyTypes"]) == {
            "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
            "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"}


# --------------------------------------------------------------------------- X-M08
class TestPrivateCaSummary:
    def test_no_fabricated_certificate_count(self):
        summary = acm_privateca_export.generate_summary([], [], [])
        text = " ".join(str(v) for row in summary for v in row.values())
        assert "Limited to 50" not in text
        assert any(r.get("Count") == "Not collected" for r in summary)


# --------------------------------------------------------------------------- X-H39
class TestEc2VolumeUnknown:
    def test_unreadable_attached_volume_is_not_zero_gib(self):
        ec2 = MagicMock()
        ec2.describe_volumes.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "DescribeVolumes")
        inst = {"RootDeviceName": "/dev/xvda", "BlockDeviceMappings": [
            {"DeviceName": "/dev/sdb", "Ebs": {"VolumeId": "vol-1"}}]}
        _, info = ec2_export.get_attached_volumes(ec2, inst)
        assert info["vol-1"] == {"size": None, "type": None}
        assert ec2_export.calculate_storage_cost(8, "gp3", info, {"gp3": 0.08}) == "N/A"

    def test_unreadable_root_volume_makes_storage_unknown(self):
        assert ec2_export.calculate_storage_cost(
            "N/A", "N/A", {}, {"gp3": 0.08}, root_volume_expected=True) == "N/A"

    def test_instance_store_root_without_ebs_still_priced_zero(self):
        assert ec2_export.calculate_storage_cost("N/A", "N/A", {}, {"gp3": 0.08}) == 0.0

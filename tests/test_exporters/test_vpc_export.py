#!/usr/bin/env python3
"""
Moto-based tests for vpc_data_export.py.

Covers:
- collect_vpc_subnet_data_for_region()
"""

import sys
from pathlib import Path

import boto3
import botocore
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "scripts"))
import vpc_data_export  # noqa: E402
from vpc_data_export import (  # noqa: E402
    collect_vpc_data_for_region,
    collect_vpc_subnet_data_for_region,
)

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


class TestCollectVpcSubnetDataForRegion:
    """Tests for collect_vpc_subnet_data_for_region()."""

    @mock_aws
    def test_created_subnet_appears_in_results(self):
        """A subnet inside a custom VPC is returned by the collector."""
        ec2 = boto3.client("ec2", region_name=REGION)
        vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock="10.0.1.0/24", AvailabilityZone=f"{REGION}a"
        )["Subnet"]["SubnetId"]

        result = collect_vpc_subnet_data_for_region(REGION)

        assert isinstance(result, list)
        assert len(result) >= 1
        assert any(row["Subnet ID"] == subnet_id for row in result)

    @mock_aws
    def test_result_contains_expected_columns(self):
        """Each row contains the expected column keys."""
        ec2 = boto3.client("ec2", region_name=REGION)
        vpc_id = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
        ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.1.1.0/24")

        result = collect_vpc_subnet_data_for_region(REGION)

        assert len(result) >= 1
        row = result[0]
        for col in ("Region", "VPC ID", "Subnet ID", "IPv4 CIDR Block", "Availability Zone"):
            assert col in row, f"Missing column: {col}"

    @mock_aws
    def test_subnet_cidr_matches_created_subnet(self):
        """The CIDR block of the created subnet is preserved in results."""
        ec2 = boto3.client("ec2", region_name=REGION)
        vpc_id = ec2.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]
        ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.2.1.0/24")

        result = collect_vpc_subnet_data_for_region(REGION)

        assert "10.2.1.0/24" in [row["IPv4 CIDR Block"] for row in result]

    @mock_aws
    def test_region_field_is_set(self):
        """Every returned row has the correct Region value."""
        ec2 = boto3.client("ec2", region_name=REGION)
        vpc_id = ec2.create_vpc(CidrBlock="10.3.0.0/16")["Vpc"]["VpcId"]
        ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.3.1.0/24")

        result = collect_vpc_subnet_data_for_region(REGION)

        assert all(row["Region"] == REGION for row in result)


class TestSilentCollectionFailureRegression:
    """
    Regression tests for the 07.16.2026 blast-radius audit: VPC collectors
    swallowed region-level errors into an empty list, indistinguishable from
    a genuinely empty region. See
    .collab/audit/07.16.2026-silent-collection-failure-blast-radius.md
    """

    @mock_aws
    def test_malformed_item_is_skipped_not_fatal(self, monkeypatch):
        """
        One VPC that fails to process must not discard the whole region's
        results — the healthy VPC is still collected.
        """
        ec2 = boto3.client("ec2", region_name=REGION)
        good_vpc_id = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        bad_vpc_id = ec2.create_vpc(CidrBlock="10.11.0.0/16")["Vpc"]["VpcId"]

        original = vpc_data_export._build_vpc_row

        def raise_for_bad(vpc, *args, **kwargs):
            if vpc.get("VpcId") == bad_vpc_id:
                raise KeyError("SomeUnexpectedField")
            return original(vpc, *args, **kwargs)

        monkeypatch.setattr(vpc_data_export, "_build_vpc_row", raise_for_bad)

        result = collect_vpc_data_for_region(REGION)

        ids = {row["VPC ID"] for row in result}
        assert good_vpc_id in ids, "healthy VPC was lost when a sibling failed"
        assert bad_vpc_id not in ids, "malformed VPC should have been skipped"

    @mock_aws
    def test_region_api_failure_raises_not_empty(self, monkeypatch):
        """
        A region-level API failure must propagate (so the caller can record a
        FAILED region) rather than being swallowed into an empty list.
        """

        def boom(*args, **kwargs):
            raise botocore.exceptions.ClientError(
                {"Error": {"Code": "Throttling", "Message": "Rate exceeded"}},
                "DescribeVpcs",
            )

        monkeypatch.setattr(vpc_data_export.utils, "get_boto3_client", boom)

        with pytest.raises(botocore.exceptions.ClientError):
            collect_vpc_data_for_region(REGION)


class _FakeBpaEc2:
    """Minimal EC2 stand-in for the BPA lookups.

    moto does not implement VPC Block Public Access and the project's pinned
    boto3 may predate the operations (floor 1.35.65), so Stubber is unusable.
    """

    def __init__(self, options=None, exclusions=None, options_error=None,
                 exclusions_error=None, subnets=None):
        self._options = options
        self._exclusions = exclusions or []
        self._options_error = options_error
        self._exclusions_error = exclusions_error
        self._subnets = subnets or {}
        self.options_calls = 0

    def describe_vpc_block_public_access_options(self, **kwargs):
        assert not kwargs, "operation takes no VpcIds"
        self.options_calls += 1
        if self._options_error:
            raise self._options_error
        return {"VpcBlockPublicAccessOptions": self._options}

    def describe_vpc_block_public_access_exclusions(self, **kwargs):
        if self._exclusions_error:
            raise self._exclusions_error
        # Two pages to exercise NextToken handling.
        if not kwargs.get("NextToken") and len(self._exclusions) > 1:
            return {"VpcBlockPublicAccessExclusions": self._exclusions[:1], "NextToken": "t"}
        rest = self._exclusions[1:] if kwargs.get("NextToken") else self._exclusions
        return {"VpcBlockPublicAccessExclusions": rest}

    def get_paginator(self, name):
        assert name == "describe_subnets"
        subnets = self._subnets

        class _P:
            def paginate(self):
                yield {"Subnets": [{"SubnetId": s, "VpcId": v} for s, v in subnets.items()]}

        return _P()


def _client_error(code):
    return botocore.exceptions.ClientError({"Error": {"Code": code, "Message": "x"}}, "Op")


def _excl(excl_id, arn, mode="allow-bidirectional", state="create-complete"):
    return {"ExclusionId": excl_id, "ResourceArn": arn, "State": state,
            "InternetGatewayExclusionMode": mode}


ARN = "arn:aws:ec2:us-east-1:111122223333:"


class TestBlockPublicAccess:
    """Issue #305: BPA must be read from the region-level API and never default to Off."""

    def _row(self, client):
        bpa = vpc_data_export._collect_bpa_region(client, REGION)
        return vpc_data_export._bpa_for_vpc(bpa, "vpc-1")

    def test_mode_off_is_reported_off(self):
        value, detail = self._row(_FakeBpaEc2({"InternetGatewayBlockMode": "off"}))
        assert value == "Off" and detail == "None"

    def test_block_bidirectional_without_exclusions(self):
        client = _FakeBpaEc2({"InternetGatewayBlockMode": "block-bidirectional"})
        value, detail = self._row(client)
        assert value == "Block-bidirectional" and detail == "None"
        assert client.options_calls == 1

    def test_region_lookup_happens_once_for_many_vpcs(self):
        client = _FakeBpaEc2({"InternetGatewayBlockMode": "block-ingress"})
        bpa = vpc_data_export._collect_bpa_region(client, REGION)
        for vpc_id in ("vpc-1", "vpc-2", "vpc-3"):
            vpc_data_export._bpa_for_vpc(bpa, vpc_id)
        assert client.options_calls == 1

    def test_vpc_exclusion_applies_only_to_that_vpc(self):
        client = _FakeBpaEc2(
            {"InternetGatewayBlockMode": "block-bidirectional"},
            [_excl("vpcbpa-excl-1", ARN + "vpc/vpc-1")],
        )
        bpa = vpc_data_export._collect_bpa_region(client, REGION)
        value, detail = vpc_data_export._bpa_for_vpc(bpa, "vpc-1")
        assert value == "Block-bidirectional - VPC excluded"
        assert "vpcbpa-excl-1=allow-bidirectional" in detail
        other, _ = vpc_data_export._bpa_for_vpc(bpa, "vpc-2")
        assert other == "Block-bidirectional"

    def test_subnet_exclusion_is_partial_and_paginated(self):
        client = _FakeBpaEc2(
            {"InternetGatewayBlockMode": "block-bidirectional"},
            [_excl("e1", ARN + "subnet/subnet-a", "allow-egress"),
             _excl("e2", ARN + "subnet/subnet-b")],
            subnets={"subnet-a": "vpc-1", "subnet-b": "vpc-2"},
        )
        bpa = vpc_data_export._collect_bpa_region(client, REGION)
        value, detail = vpc_data_export._bpa_for_vpc(bpa, "vpc-1")
        assert value == "Block-bidirectional - Partial (1 subnet exclusion(s))"
        assert "subnet-a:e1=allow-egress" in detail
        value2, _ = vpc_data_export._bpa_for_vpc(bpa, "vpc-2")
        assert "Partial (1 subnet exclusion(s))" in value2

    def test_deleted_exclusion_is_ignored(self):
        client = _FakeBpaEc2(
            {"InternetGatewayBlockMode": "block-bidirectional"},
            [_excl("e1", ARN + "vpc/vpc-1", state="delete-complete")],
        )
        value, _ = self._row(client)
        assert value == "Block-bidirectional"

    def test_options_failure_is_stated_not_off(self):
        value, _ = self._row(_FakeBpaEc2(options_error=_client_error("UnauthorizedOperation")))
        assert value == "Lookup failed (UnauthorizedOperation)"
        assert "Off" not in value

    def test_exclusions_failure_is_stated(self):
        client = _FakeBpaEc2({"InternetGatewayBlockMode": "block-bidirectional"},
                             exclusions_error=_client_error("AccessDenied"))
        value, _ = self._row(client)
        assert "lookup failed (AccessDenied)" in value

    def test_below_sdk_floor_is_stated(self):
        class _Old:
            pass

        value, _ = self._row(_Old())
        assert value == f"Unavailable (boto3 below {vpc_data_export.utils.BOTO3_MIN_VERSION})"

    def test_region_without_vpcs_makes_no_bpa_calls(self, monkeypatch):
        class _NoVpcs:
            def get_paginator(self, name):
                class _P:
                    def paginate(self):
                        yield {"Vpcs": []}
                return _P()

        called = []
        monkeypatch.setattr(vpc_data_export, "_collect_bpa_region",
                            lambda *a, **k: called.append(1))
        monkeypatch.setattr(vpc_data_export.utils, "get_boto3_client",
                            lambda *a, **k: _NoVpcs())
        assert collect_vpc_data_for_region(REGION) == []
        assert called == []

    @mock_aws
    def test_end_to_end_row_has_bpa_columns_appended(self):
        ec2 = boto3.client("ec2", region_name=REGION)
        ec2.create_vpc(CidrBlock="10.50.0.0/16")
        rows = collect_vpc_data_for_region(REGION)
        assert rows and list(rows[0])[-1] == "BPA Exclusions"
        assert all(r["Block Public Access"] for r in rows)

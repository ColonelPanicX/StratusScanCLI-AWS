#!/usr/bin/env python3
"""
Issues #335 (S3: size without Storage Lens, ListBuckets pagination) and #338
(Health: batched DescribeEventDetails, failedSet reported).

Stubber tests against real botocore clients, so parameter names and response
shapes are checked against the service models.
"""

import datetime
import sys
from pathlib import Path
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.stub import ANY, Stubber

ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import health_export  # noqa: E402
import s3_export  # noqa: E402

import utils  # noqa: E402

REGION = "us-east-1"
NOW = datetime.datetime.now(datetime.timezone.utc)


def _client(service, region=REGION):
    return boto3.client(
        service, region_name=region,
        aws_access_key_id="testing", aws_secret_access_key="testing",
    )


@pytest.fixture(autouse=True)
def _clean_ledger():
    utils.reset_failure_ledger()
    yield
    utils.reset_failure_ledger()


def _metric_params(bucket, metric, storage_type):
    return {
        "Namespace": "AWS/S3",
        "MetricName": metric,
        "Dimensions": [
            {"Name": "BucketName", "Value": bucket},
            {"Name": "StorageType", "Value": storage_type},
        ],
        "StartTime": ANY, "EndTime": ANY, "Period": 86400, "Statistics": ["Average"],
    }


# ---------------------------------------------------------------- #335 CloudWatch size
class TestCloudWatchSizeWithoutStorageLens:
    def test_size_and_count_read_in_the_buckets_own_region(self, monkeypatch):
        cw = _client("cloudwatch", "eu-west-1")
        requested = []
        with Stubber(cw) as stub:
            stub.add_response(
                "get_metric_statistics",
                {"Datapoints": [
                    {"Timestamp": NOW - datetime.timedelta(days=2), "Average": 1.0, "Unit": "Bytes"},
                    {"Timestamp": NOW - datetime.timedelta(days=1), "Average": 2048.0, "Unit": "Bytes"},
                ]},
                _metric_params("b1", "BucketSizeBytes", "StandardStorage"),
            )
            stub.add_response(
                "get_metric_statistics",
                {"Datapoints": [{"Timestamp": NOW, "Average": 7.0, "Unit": "Count"}]},
                _metric_params("b1", "NumberOfObjects", "AllStorageTypes"),
            )

            def fake_client(service, region_name=None, **kw):
                requested.append((service, region_name))
                return cw

            monkeypatch.setattr(s3_export.utils, "get_boto3_client", fake_client)
            data = s3_export.get_cloudwatch_size_data({"b1": "eu-west-1", "lost": "unknown"})
            stub.assert_no_pending_responses()

        # The newest datapoint wins (not the first returned); unknown Region is not queried.
        assert data["b1"] == {
            "size_bytes": 2048.0, "object_count": 7, "failed": False, "source": "CloudWatch",
        }
        assert "lost" not in data
        assert requested == [("cloudwatch", "eu-west-1")]

    def test_no_datapoints_is_missing_not_zero(self, monkeypatch):
        cw = _client("cloudwatch")
        with Stubber(cw) as stub:
            stub.add_response("get_metric_statistics", {"Datapoints": []},
                              _metric_params("b1", "BucketSizeBytes", "StandardStorage"))
            stub.add_response("get_metric_statistics", {"Datapoints": []},
                              _metric_params("b1", "NumberOfObjects", "AllStorageTypes"))
            monkeypatch.setattr(s3_export.utils, "get_boto3_client", lambda *a, **k: cw)
            data = s3_export.get_cloudwatch_size_data({"b1": REGION})
        assert data["b1"]["size_bytes"] is None and data["b1"]["object_count"] is None

        row = s3_export._build_bucket_row({"Name": "b1"}, REGION, data, 0.023, "111")
        assert row["Size (MB)"] == s3_export.NO_METRIC
        assert row["Object Count"] == s3_export.NO_METRIC
        assert row["Monthly Cost (On-Demand)"] == "N/A"

    def test_failed_read_is_unreadable(self, monkeypatch):
        cw = _client("cloudwatch")
        with Stubber(cw) as stub:
            stub.add_client_error("get_metric_statistics", service_error_code="AccessDenied")
            stub.add_client_error("get_metric_statistics", service_error_code="AccessDenied")
            monkeypatch.setattr(s3_export.utils, "get_boto3_client", lambda *a, **k: cw)
            data = s3_export.get_cloudwatch_size_data({"b1": REGION})
        assert data["b1"]["failed"] is True
        # The ledger entry itself comes from the client hook (tests/test_failure_ledger.py).

        row = s3_export._build_bucket_row({"Name": "b1"}, REGION, data, 0.023, "111")
        assert row["Size (MB)"] == s3_export.UNREADABLE
        assert row["Object Count"] == s3_export.UNREADABLE

    def test_no_storage_lens_falls_back_to_cloudwatch(self, monkeypatch):
        s3 = MagicMock()
        s3.can_paginate.return_value = False
        s3.list_buckets.return_value = {"Buckets": [{"Name": "b1", "CreationDate": NOW}]}
        sts = MagicMock()
        sts.get_caller_identity.return_value = {"Account": "111111111111"}
        monkeypatch.setattr(s3_export.utils, "get_boto3_client",
                            lambda svc, *a, **k: s3 if svc == "s3" else sts)
        monkeypatch.setattr(s3_export, "get_bucket_region", lambda n: REGION)
        seen = {}

        def fake_cw(bucket_regions, source="CloudWatch"):
            seen.update(bucket_regions)
            return {"b1": {"size_bytes": 3 * 1024 * 1024.0, "object_count": 4,
                           "failed": False, "source": source}}

        monkeypatch.setattr(s3_export, "get_cloudwatch_size_data", fake_cw)
        rows, failed = s3_export.get_s3_buckets_info(use_storage_lens=False)
        assert failed == [] and seen == {"b1": REGION}
        assert rows[0]["Size (MB)"] == 3.0
        assert rows[0]["Object Count"] == 4
        assert rows[0]["Size Source"] == "CloudWatch"


# ---------------------------------------------------------------- #335 ListBuckets pagination
class TestListBucketsPagination:
    def test_follows_continuation_token(self):
        s3 = _client("s3")
        if not s3.can_paginate("list_buckets"):
            pytest.skip("installed botocore has no ListBuckets paginator (< 1.35.65)")
        with Stubber(s3) as stub:
            stub.add_response("list_buckets", {
                "Buckets": [{"Name": "a"}, {"Name": "b"}],
                "Owner": {"ID": "x"}, "ContinuationToken": "tok1",
            }, {"MaxBuckets": s3_export._LIST_BUCKETS_PAGE_SIZE})
            stub.add_response("list_buckets", {
                "Buckets": [{"Name": "c"}], "Owner": {"ID": "x"},
            }, {"MaxBuckets": s3_export._LIST_BUCKETS_PAGE_SIZE, "ContinuationToken": "tok1"})
            names = [b["Name"] for b in s3_export.list_all_buckets(s3)]
            stub.assert_no_pending_responses()
        assert names == ["a", "b", "c"]
        assert s3_export._listing_paginated is True
        assert "no cap" in dict(s3_export.build_coverage_notes())["Bucket listing"]

    def test_old_botocore_falls_back_to_one_call_and_says_so(self):
        s3 = MagicMock()
        s3.can_paginate.return_value = False
        s3.list_buckets.return_value = {"Buckets": [{"Name": "a"}]}
        assert [b["Name"] for b in s3_export.list_all_buckets(s3)] == ["a"]
        s3.list_buckets.assert_called_once_with()
        assert s3_export._listing_paginated is False
        assert "10,000" in dict(s3_export.build_coverage_notes())["Bucket listing"]

    def test_listing_failure_propagates(self):
        s3 = MagicMock()
        s3.can_paginate.return_value = False
        s3.list_buckets.side_effect = RuntimeError("throttled")
        with pytest.raises(RuntimeError):
            s3_export.list_all_buckets(s3)


# ---------------------------------------------------------------- #338 Health
def _arn(i):
    return f"arn:aws:health:us-east-1::event/EC2/TYPE/TYPE_{i}"


def _details_item(arn):
    return {"event": {"arn": arn}, "eventDescription": {"latestDescription": f"desc {arn}"}}


class TestHealthEventDetailsBatching:
    def test_more_than_one_batch_and_failed_set_reported(self, monkeypatch):
        health = _client("health")
        arns = [_arn(i) for i in range(23)]  # 10 + 10 + 3
        failed_arn = arns[12]
        with Stubber(health) as stub:
            stub.add_response("describe_event_details",
                              {"successfulSet": [_details_item(a) for a in arns[:10]]},
                              {"eventArns": arns[:10]})
            stub.add_response(
                "describe_event_details",
                {"successfulSet": [_details_item(a) for a in arns[10:20] if a != failed_arn],
                 "failedSet": [{"eventArn": failed_arn, "errorName": "EventNotFound",
                                "errorMessage": "gone"}]},
                {"eventArns": arns[10:20]})
            stub.add_response("describe_event_details",
                              {"successfulSet": [_details_item(a) for a in arns[20:]]},
                              {"eventArns": arns[20:]})
            monkeypatch.setattr(health_export.utils, "get_boto3_client", lambda *a, **k: health)
            details, failures = health_export.get_event_details_batch(REGION, arns)
            stub.assert_no_pending_responses()

        assert [d["EventArn"] for d in details] == arns          # no dropped row
        by_arn = {d["EventArn"]: d["Description"] for d in details}
        assert by_arn[arns[0]] == f"desc {arns[0]}"
        assert by_arn[failed_arn] == "N/A"
        assert len(failures) == 1 and failures[0][0] == failed_arn
        assert "EventNotFound" in failures[0][1]
        scopes = [f["scope"] for f in utils.get_recorded_failures()]
        assert f"health:DescribeEventDetails ({failed_arn})" in scopes

    def test_failed_batch_call_marks_every_arn(self, monkeypatch):
        health = _client("health")
        arns = [_arn(i) for i in range(12)]
        with Stubber(health) as stub:
            stub.add_client_error("describe_event_details", service_error_code="ThrottlingException")
            stub.add_response("describe_event_details",
                              {"successfulSet": [_details_item(a) for a in arns[10:]]},
                              {"eventArns": arns[10:]})
            monkeypatch.setattr(health_export.utils, "get_boto3_client", lambda *a, **k: health)
            details, failures = health_export.get_event_details_batch(REGION, arns)
        assert len(details) == 12
        assert {a for a, _ in failures} == set(arns[:10])
        assert details[11]["Description"] == f"desc {arns[11]}"

    def test_batch_size_is_the_documented_maximum(self):
        assert health_export.EVENT_DETAILS_BATCH_SIZE == 10

#!/usr/bin/env python3
"""
Tests for the failure ledger (#324).

Every client from utils.get_boto3_client() records its failed calls, whatever
the exporter does with the exception, and an exporter process exits non-zero
with a FAILED marker when anything was recorded. These tests cover the
classification, the botocore hook, saves and uploads, the exit-time flush and
the exporter-process gate, plus the secondary-call case both 12.22.2026 reviews
reproduced (GuardDuty ListFindings denied → no Findings sheet, exit 0).
"""

import contextlib
import json
import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, ParamValidationError
from botocore.stub import Stubber

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import utils  # noqa: E402

REGION = "us-east-1"
SCP_MESSAGE = (
    "User: arn:aws:sts::111111111111:assumed-role/x/y is not authorized to perform: "
    "guardduty:ListFindings with an explicit deny in a service control policy"
)


@pytest.fixture(autouse=True)
def clean_ledger(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    utils.reset_failure_ledger()
    yield
    utils.reset_failure_ledger()


def _scopes():
    return {entry["scope"] for entry in utils.get_recorded_failures()}


# --- classification ----------------------------------------------------------


class TestClassifyApiError:
    def test_scp_explicit_deny_is_denied(self):
        assert utils.classify_api_error(
            "guardduty", "ListFindings", "AccessDeniedException", SCP_MESSAGE
        ) == "denied"

    def test_plain_access_denied_is_failure(self):
        assert utils.classify_api_error(
            "guardduty", "ListFindings", "AccessDeniedException", "not authorized"
        ) == "failure"

    def test_not_configured_code_for_its_operation_is_expected(self):
        assert utils.classify_api_error(
            "s3", "GetBucketPolicy", "NoSuchBucketPolicy", ""
        ) == "expected"
        assert utils.classify_api_error("iam", "GetLoginProfile", "NoSuchEntity", "") == "expected"

    def test_same_code_on_another_operation_is_failure(self):
        # NoSuchEntity means "no console password" only for GetLoginProfile.
        assert utils.classify_api_error("iam", "GetRole", "NoSuchEntity", "") == "failure"

    def test_service_not_enabled_is_expected(self):
        assert utils.classify_api_error(
            "securityhub", "DescribeHub", "InvalidAccessException", "not subscribed"
        ) == "expected"
        assert utils.classify_api_error(
            "macie2", "GetMacieSession", "ResourceNotFoundException", ""
        ) == "expected"
        assert utils.classify_api_error(
            "organizations", "ListAccounts", "AWSOrganizationsNotInUseException", ""
        ) == "expected"

    def test_security_hub_gate_code_on_a_data_call_is_failure(self):
        # InvalidAccessException is "not enabled" only on the DescribeHub gate.
        assert utils.classify_api_error(
            "securityhub", "GetFindings", "InvalidAccessException", "denied"
        ) == "failure"

    def test_query_compatible_alt_code_can_match(self):
        assert utils.classify_api_error(
            "s3", "GetBucketPolicy", "Other", "", alt_code="NoSuchBucketPolicy"
        ) == "expected"

    def test_message_match_is_narrow(self):
        assert utils.classify_api_error(
            "macie2", "ListFindings", "AccessDeniedException", "Macie is not enabled."
        ) == "expected"
        assert utils.classify_api_error(
            "macie2", "ListFindings", "AccessDeniedException", "not authorized"
        ) == "failure"


# --- botocore hook on factory clients ----------------------------------------


class TestClientHook:
    def test_denied_call_is_recorded_even_when_caught(self):
        client = utils.get_boto3_client("guardduty", REGION)
        with Stubber(client) as stub:
            stub.add_client_error("list_detectors", "AccessDeniedException", "nope", 400)
            # What an exporter's except block does: swallow and move on.
            with contextlib.suppress(ClientError):
                client.list_detectors()
        failures = utils.get_recorded_failures()
        assert [f["scope"] for f in failures] == ["guardduty:ListDetectors (us-east-1)"]
        assert failures[0]["code"] == "AccessDeniedException"

    def test_repeated_failure_is_counted_once(self):
        client = utils.get_boto3_client("guardduty", REGION)
        with Stubber(client) as stub:
            for _ in range(3):
                stub.add_client_error("list_detectors", "ThrottlingException", "slow", 400)
            for _ in range(3):
                with pytest.raises(ClientError):
                    client.list_detectors()
        failures = utils.get_recorded_failures()
        assert len(failures) == 1 and failures[0]["count"] == 3

    def test_successful_call_records_nothing(self):
        client = utils.get_boto3_client("guardduty", REGION)
        with Stubber(client) as stub:
            stub.add_response("list_detectors", {"DetectorIds": []})
            client.list_detectors()
        assert utils.get_recorded_failures() == []

    def test_expected_code_records_nothing(self):
        client = utils.get_boto3_client("s3", REGION)
        with Stubber(client) as stub:
            stub.add_client_error("get_bucket_policy", "NoSuchBucketPolicy", "none", 404)
            with pytest.raises(ClientError):
                client.get_bucket_policy(Bucket="b")
        assert utils.get_recorded_failures() == []

    def test_scp_denied_call_goes_to_denied_regions(self, tmp_path, monkeypatch):
        manifest = tmp_path / "m.jsonl"
        monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(manifest))
        client = utils.get_boto3_client("guardduty", REGION)
        with Stubber(client) as stub:
            stub.add_client_error("list_detectors", "AccessDeniedException", SCP_MESSAGE, 400)
            with pytest.raises(ClientError):
                client.list_detectors()
        assert utils.get_recorded_failures() == []
        assert utils.flush_failure_ledger() is False
        records = [json.loads(line) for line in manifest.read_text().splitlines()]
        assert records[0]["status"] == "policy_denied"
        assert records[0]["denied_regions"] == [REGION]

    def test_scp_deny_of_one_action_in_a_working_region_is_failure(self):
        # The region answered ListDetectors; only ListFindings was denied by
        # SCP. That sheet is missing, so it is not a "denied region" (aws-py).
        client = utils.get_boto3_client("guardduty", REGION)
        with Stubber(client) as stub:
            stub.add_response("list_detectors", {"DetectorIds": ["d1"]})
            stub.add_client_error("list_findings", "AccessDeniedException", SCP_MESSAGE, 400)
            client.list_detectors()
            with pytest.raises(ClientError):
                client.list_findings(DetectorId="d1")
        written = []
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(utils, "write_failure_marker", lambda acct, res, scopes: written.extend(scopes))
            assert utils.flush_failure_ledger() is True
        assert [scope for scope, _ in written] == ["guardduty:ListFindings (us-east-1)"]
        assert "action denied by SCP" in written[0][1]

    def test_health_global_endpoint_counts_as_offered(self):
        # Health lists one region but serves all through global.health (aws-py).
        assert utils._service_offered_in_region("health", "us-east-1") is True
        assert utils._service_offered_in_region("health", "us-gov-west-1") is True

    def test_suppressed_probe_records_nothing(self):
        client = utils.get_boto3_client("guardduty", REGION)
        with Stubber(client) as stub:
            stub.add_client_error("list_detectors", "AccessDeniedException", "nope", 400)
            with utils.suppress_failure_ledger(), pytest.raises(ClientError):
                client.list_detectors()
        assert utils.get_recorded_failures() == []

    def test_connection_error_recorded_where_service_is_offered(self):
        client = utils.get_boto3_client("guardduty", REGION)
        client.meta.events.emit(
            "after-call-error.guardduty.ListDetectors",
            exception=EndpointConnectionError(endpoint_url="https://x"),
            context={},
        )
        assert _scopes() == {"guardduty:ListDetectors (us-east-1)"}

    def test_connection_error_ignored_where_service_has_no_endpoint(self, monkeypatch):
        monkeypatch.setattr(utils, "_service_offered_in_region", lambda s, r: False)
        client = utils.get_boto3_client("guardduty", REGION)
        client.meta.events.emit(
            "after-call-error.guardduty.ListDetectors",
            exception=EndpointConnectionError(endpoint_url="https://x"),
            context={},
        )
        assert utils.get_recorded_failures() == []


# --- the reviewed regression: a swallowed secondary call ---------------------


class TestSwallowedSecondaryCall:
    def test_guardduty_list_findings_denied_is_recorded(self, monkeypatch):
        import guardduty_export

        client = utils.get_boto3_client("guardduty", REGION)
        stub = Stubber(client)
        stub.add_response("list_detectors", {"DetectorIds": ["d1"]})
        stub.add_client_error("list_findings", "AccessDeniedException", "denied", 400)
        stub.activate()
        monkeypatch.setattr(utils, "get_boto3_client", lambda *a, **k: client)
        try:
            rows = guardduty_export.collect_findings_from_region(REGION)
        finally:
            stub.deactivate()

        # The exporter still swallows it and returns no rows...
        assert rows == []
        # ...but the gap is no longer invisible.
        assert "guardduty:ListFindings (us-east-1)" in _scopes()


# --- aws_error_handler -------------------------------------------------------


class TestAwsErrorHandler:
    def test_param_validation_error_is_recorded(self):
        @utils.aws_error_handler("Describing tapes", default_return=[])
        def bad():
            raise ParamValidationError(report="Missing required parameter GatewayARN")

        assert bad() == []
        assert _scopes() == {"Describing tapes"}

    def test_collector_bug_is_recorded(self):
        @utils.aws_error_handler("Parsing findings", default_return=[])
        def bug():
            raise KeyError("Findings")

        assert bug() == []
        assert _scopes() == {"Parsing findings"}

    def test_error_the_hook_saw_is_not_recorded_twice(self):
        # The hook already decided whether this is a gap (service offered in
        # the region) or not; the decorator must not override that.
        @utils.aws_error_handler("Listing", default_return=[])
        def offline():
            err = EndpointConnectionError(endpoint_url="https://x")
            err._stratusscan_ledger_seen = True
            raise err

        assert offline() == []
        assert utils.get_recorded_failures() == []

    def test_botocore_error_raised_before_the_request_is_recorded(self):
        # e.g. NoRegionError / endpoint resolution: no client event fires.
        @utils.aws_error_handler("Resolving endpoint", default_return=[])
        def unresolved():
            raise EndpointConnectionError(endpoint_url="https://x")

        assert unresolved() == []
        assert _scopes() == {"Resolving endpoint"}


# --- saves and uploads -------------------------------------------------------


class TestSaveAndUpload:
    def test_failed_save_is_recorded(self, tmp_path, monkeypatch):
        import pandas as pd

        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)

        class Boom:
            def __init__(self, *a, **k):
                raise OSError("No space left on device")

        monkeypatch.setattr(pd, "ExcelWriter", Boom)
        result = utils.save_dataframe_to_excel(pd.DataFrame({"a": [1]}), "acct-x-export.xlsx")
        assert result is None
        assert _scopes() == {"save acct-x-export.xlsx"}

    def test_failed_multi_sheet_save_is_recorded(self, tmp_path, monkeypatch):
        import pandas as pd

        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
        monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)

        class Boom:
            def __init__(self, *a, **k):
                raise OSError("disk full")

        monkeypatch.setattr(pd, "ExcelWriter", Boom)
        result = utils.save_multiple_dataframes_to_excel(
            {"A": pd.DataFrame({"a": [1]})}, "acct-y-export.xlsx"
        )
        assert result is None
        assert _scopes() == {"save acct-y-export.xlsx"}

    def test_upload_of_missing_file_is_recorded(self, tmp_path):
        assert utils.upload_to_s3(str(tmp_path / "gone.xlsx"), "bucket") is None
        assert _scopes() == {"upload gone.xlsx"}


# --- exit-time flush and enforcement -----------------------------------------


@pytest.fixture
def exporter_argv(monkeypatch):
    monkeypatch.setattr(sys, "argv", [str(ROOT / "scripts" / "guardduty_export.py")])


class TestFlushAndEnforce:
    def test_flush_writes_marker_and_failed_manifest(self, tmp_path, monkeypatch, exporter_argv):
        manifest = tmp_path / "m.jsonl"
        monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(manifest))
        monkeypatch.setenv("STRATUSSCAN_ACCOUNT_NAME", "PROD")
        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
        utils.record_collection_failure(
            "guardduty:ListFindings (us-east-1)", "AccessDeniedException: no", "AccessDeniedException"
        )

        assert utils.flush_failure_ledger() is True

        markers = list(tmp_path.glob("PROD-guardduty-FAILED-*.txt"))
        assert len(markers) == 1
        assert "guardduty:ListFindings (us-east-1)" in markers[0].read_text()
        record = json.loads(manifest.read_text().splitlines()[-1])
        assert record["status"] == "failed"
        assert record["failures"][0].startswith("guardduty:ListFindings (us-east-1)")
        assert utils.get_recorded_failures() == []  # flushed

    def test_flush_extends_marker_already_written(self, tmp_path, monkeypatch, exporter_argv):
        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
        utils.report_collection_failures("PROD", "guardduty", [("us-west-2", "Throttling")])
        utils.record_collection_failure("guardduty:GetFindings (us-east-1)", "boom")

        assert utils.flush_failure_ledger() is True

        markers = list(tmp_path.glob("*FAILED*.txt"))
        assert len(markers) == 1
        text = markers[0].read_text()
        assert "us-west-2: Throttling" in text
        assert "guardduty:GetFindings (us-east-1): boom" in text

    def test_flush_with_nothing_recorded_writes_nothing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
        assert utils.flush_failure_ledger() is False
        assert list(tmp_path.iterdir()) == []

    def test_enforce_exits_one_on_failure(self, tmp_path, monkeypatch, exporter_argv):
        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
        exits = []
        monkeypatch.setattr(utils.os, "_exit", lambda code: exits.append(code))
        monkeypatch.setattr(utils.logging, "shutdown", lambda: None)
        utils.record_collection_failure("save x.xlsx", "disk full")

        utils._enforce_failure_ledger()

        assert exits == [1]

    def test_enforce_keeps_a_non_zero_code_the_exporter_asked_for(
        self, tmp_path, monkeypatch, exporter_argv
    ):
        # 10/11 are menu navigation; the marker is written, the code is kept.
        monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
        monkeypatch.setattr(utils, "_ledger_requested_exit", 10)
        exits = []
        monkeypatch.setattr(utils.os, "_exit", lambda code: exits.append(code))
        utils.record_collection_failure("save x.xlsx", "disk full")

        utils._enforce_failure_ledger()

        assert exits == []
        assert list(tmp_path.glob("*FAILED*.txt"))

    def test_enforce_does_nothing_when_clean(self, monkeypatch):
        exits = []
        monkeypatch.setattr(utils.os, "_exit", lambda code: exits.append(code))
        utils._enforce_failure_ledger()
        assert exits == []


class TestExporterProcessGate:
    def test_exporter_script_is_enforced(self, exporter_argv):
        assert utils._is_exporter_process() is True

    @pytest.mark.parametrize("argv0", [
        str(ROOT / "stratusscan.py"),
        str(ROOT / "configure.py"),
        str(ROOT / "scripts" / "compute_resources.py"),
        "/usr/bin/pytest",
        "",
    ])
    def test_everything_else_is_not(self, monkeypatch, argv0):
        monkeypatch.setattr(sys, "argv", [argv0])
        assert utils._is_exporter_process() is False

    def test_export_script_outside_this_checkout_is_not(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sys, "argv", [str(tmp_path / "scripts" / "alpha_export.py")])
        assert utils._is_exporter_process() is False


class TestHeadlessExitCode:
    @pytest.mark.parametrize("attempted, failed, expected", [
        (5, 0, utils.EXIT_OK),
        (5, 2, utils.EXIT_PARTIAL),
        (5, 5, utils.EXIT_FATAL),
        (0, 0, utils.EXIT_FATAL),
    ])
    def test_codes(self, attempted, failed, expected):
        assert utils.headless_exit_code(attempted, failed) == expected

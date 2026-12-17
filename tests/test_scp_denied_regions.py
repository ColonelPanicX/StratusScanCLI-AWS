#!/usr/bin/env python3
"""
Tests for SCP-denied regions (Issue #312).

A region-deny SCP (Control Tower) makes every call into a governed region fail
with an authorization error. Only an *explicit SCP deny* is treated as a policy
boundary: the scanner leaves it out of the failure list, records it in the run
manifest, and the run report lists them. Everything else stays a failure.

Covers:
- is_scp_denied_error classification (codes, wording, wrapped exceptions)
- scan_regions_concurrent / _scan_regions_sequential split
- all-regions-denied stays a failure
- run report: status from reachable regions, denied-regions column, FAILED precedence
- end to end through route_tables_export (workbook written, exit 0 vs 1)
"""

import logging
import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

try:
    import utils
except ImportError:
    sys.path.insert(0, str(Path(__file__).parent.parent))
    import utils

pd = pytest.importorskip("pandas")
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

SCP_MSG = (
    "User: arn:aws:sts::111122223333:assumed-role/Scan/s is not authorized to perform: "
    "ec2:DescribeRouteTables with an explicit deny in a service control policy: "
    "arn:aws:organizations::999999999999:policy/o-exampleorg/service_control_policy/p-example"
)


def _client_error(code: str, message: str, op: str = "DescribeRouteTables") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, op)


@pytest.fixture
def manifest(tmp_path, monkeypatch):
    path = tmp_path / "manifest.jsonl"
    monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(path))
    monkeypatch.setenv("STRATUSSCAN_CURRENT_EXPORTER", "route_tables_export.py")
    return path


def _scan_fn(behaviour):
    def fn(region):
        outcome = behaviour[region]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome
    return fn


class TestClassification:
    @pytest.mark.parametrize("code", [
        "AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
    ])
    def test_explicit_scp_deny_is_policy_denial(self, code):
        assert utils.is_scp_denied_error(_client_error(code, SCP_MSG))

    def test_phrase_without_policy_arn_and_with_newline(self):
        msg = "is not authorized to perform: s3:GetObject with an explicit deny in a service\ncontrol policy"
        assert utils.is_scp_denied_error(_client_error("AccessDenied", msg))

    def test_plain_access_denied_is_not_policy_denial(self):
        msg = "User: arn:aws:iam::1:user/x is not authorized to perform: ec2:DescribeVpcs"
        assert not utils.is_scp_denied_error(_client_error("AccessDenied", msg))

    def test_implicit_scp_deny_is_not_policy_denial(self):
        msg = "is not authorized to perform: ec2:DescribeVpcs because no service control policy allows it"
        assert not utils.is_scp_denied_error(_client_error("AccessDenied", msg))

    def test_other_explicit_denies_are_not_policy_denial(self):
        msg = "is not authorized to perform: ec2:DescribeVpcs with an explicit deny in an identity-based policy"
        assert not utils.is_scp_denied_error(_client_error("UnauthorizedOperation", msg))

    def test_wrong_code_with_scp_wording_is_not_policy_denial(self):
        assert not utils.is_scp_denied_error(_client_error("Throttling", SCP_MSG))

    def test_non_client_error(self):
        assert not utils.is_scp_denied_error(RuntimeError(SCP_MSG))

    def test_wrapped_client_error_is_classified(self):
        try:
            try:
                raise _client_error("AccessDenied", SCP_MSG)
            except ClientError as inner:
                raise RuntimeError("route table scan failed") from inner
        except RuntimeError as wrapped:
            assert utils.is_scp_denied_error(wrapped)


@pytest.mark.parametrize("scanner", ["concurrent", "sequential"])
class TestRegionSplit:
    def _scan(self, scanner, behaviour):
        regions = list(behaviour)
        fn = _scan_fn(behaviour)
        if scanner == "sequential":
            return utils._scan_regions_sequential(regions, fn, False, collect_failures=True)
        return utils.scan_regions_concurrent(
            regions, fn, max_workers=2, show_progress=False,
            fallback_on_error=False, collect_failures=True,
        )

    def test_scp_denied_region_is_not_a_failure(self, scanner, manifest):
        results, failed = self._scan(scanner, {
            "us-east-1": ["row"],
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
            "us-west-2": _client_error("UnauthorizedOperation", SCP_MSG),
        })
        assert results == [["row"]]
        assert failed == []
        records = utils.read_run_manifest(str(manifest))
        assert len(records) == 1
        assert records[0]["status"] == "policy_denied"
        assert records[0]["denied_regions"] == ["us-west-1", "us-west-2"]
        assert records[0]["exporter"] == "route_tables_export.py"

    def test_plain_access_denied_is_a_failure(self, scanner, manifest):
        results, failed = self._scan(scanner, {
            "us-east-1": ["row"],
            "us-west-1": _client_error("AccessDenied", "User: x is not authorized to perform: y"),
        })
        assert [r for r, _ in failed] == ["us-west-1"]
        assert utils.read_run_manifest(str(manifest)) == []

    def test_other_error_in_allowed_region_is_a_failure(self, scanner, manifest):
        results, failed = self._scan(scanner, {
            "us-east-1": RuntimeError("boom"),
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
            "us-west-2": ["row"],
        })
        assert [r for r, _ in failed] == ["us-east-1"]
        assert results == [["row"]]

    def test_every_region_denied_is_a_failure(self, scanner, manifest):
        results, failed = self._scan(scanner, {
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
            "us-west-2": _client_error("AccessDenied", SCP_MSG),
        })
        assert results == []
        assert sorted(r for r, _ in failed) == ["us-west-1", "us-west-2"]
        assert utils.read_run_manifest(str(manifest)) == []

    def test_empty_allowed_region_still_counts_as_scanned(self, scanner, manifest):
        results, failed = self._scan(scanner, {
            "us-east-1": [],
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
        })
        assert results == [[]]
        assert failed == []
        assert utils.read_run_manifest(str(manifest))[0]["denied_regions"] == ["us-west-1"]


def test_denials_do_not_trigger_sequential_fallback(manifest, monkeypatch):
    """Policy denials are not rate-limit signals; they must not force a rescan."""
    calls = []

    def fn(region):
        calls.append(region)
        if region != "us-east-1":
            raise _client_error("AccessDenied", SCP_MSG)
        return ["row"]

    regions = ["us-east-1", "us-west-1", "us-west-2", "eu-west-1"]
    results, failed = utils.scan_regions_concurrent(
        regions, fn, max_workers=1, show_progress=False,
        fallback_on_error=True, collect_failures=True,
    )
    assert failed == []
    assert sorted(calls) == sorted(regions)  # each region scanned exactly once


class TestRunReport:
    def _build(self, results, records):
        df = utils.build_run_report_dataframe(results, records)
        return {r["Exporter"]: r for r in df.to_dict("records")}

    def _ok(self, name):
        return {"script": name, "success": True, "return_code": 0, "duration_seconds": 1.0}

    def test_denials_with_data_are_ok_with_denied_column(self):
        rows = self._build(
            [self._ok("a_export.py")],
            [
                {"exporter": "a_export.py", "rows": 4, "status": "written", "file": "a.xlsx", "regions": "us-east-1"},
                {"exporter": "a_export.py", "rows": 0, "status": "policy_denied",
                 "denied_regions": ["us-west-2", "us-west-1"]},
            ],
        )
        r = rows["a_export.py"]
        assert r["Status"] == utils.RUN_STATUS_OK
        assert r["Assets"] == 4
        assert r["Output File"] == "a.xlsx"
        assert r[utils.RUN_REPORT_DENIED_COLUMN] == "us-west-1, us-west-2"
        assert r["Detail"] == ""

    def test_empty_allowed_regions_with_denials_is_empty_not_failed(self):
        rows = self._build(
            [self._ok("vpc_export.py")],
            [
                {"exporter": "vpc_export.py", "rows": 0, "status": "empty", "file": None},
                {"exporter": "vpc_export.py", "rows": 0, "status": "policy_denied",
                 "denied_regions": ["us-west-1"]},
            ],
        )
        r = rows["vpc_export.py"]
        assert r["Status"] == utils.RUN_STATUS_EMPTY
        assert r["Assets"] == 0
        assert r[utils.RUN_REPORT_DENIED_COLUMN] == "us-west-1"

    def test_denial_record_alone_is_not_mistaken_for_empty(self):
        rows = self._build(
            [self._ok("rt_export.py")],
            [{"exporter": "rt_export.py", "rows": 0, "status": "policy_denied",
              "denied_regions": ["us-west-1"]}],
        )
        assert rows["rt_export.py"]["Status"] == utils.RUN_STATUS_EMPTY

    def test_denial_records_across_collectors_are_deduplicated(self):
        rec = {"exporter": "vpc_export.py", "rows": 0, "status": "policy_denied",
               "denied_regions": ["us-west-1"]}
        rows = self._build([self._ok("vpc_export.py")], [rec, dict(rec), dict(rec)])
        assert rows["vpc_export.py"][utils.RUN_REPORT_DENIED_COLUMN] == "us-west-1"

    def test_failed_exit_wins_over_denials(self):
        rows = self._build(
            [{"script": "x_export.py", "success": False, "return_code": 1,
              "duration_seconds": 1.0, "error_message": "boom"}],
            [{"exporter": "x_export.py", "rows": 0, "status": "policy_denied",
              "denied_regions": ["us-west-1"]}],
        )
        assert rows["x_export.py"]["Status"] == utils.RUN_STATUS_FAILED

    def test_no_denials_leaves_column_blank(self):
        rows = self._build(
            [self._ok("a_export.py")],
            [{"exporter": "a_export.py", "rows": 1, "status": "written", "file": "a.xlsx"}],
        )
        assert rows["a_export.py"][utils.RUN_REPORT_DENIED_COLUMN] == ""

    def test_partial_status_no_longer_exists(self):
        assert not hasattr(utils, "RUN_STATUS_PARTIAL")

    def test_org_summary_has_scp_denied_column(self):
        df = utils.build_org_summary_dataframe([
            {"account_id": "1", "account_name": "A", "status": "SCANNED", "scp_denied": 3},
            {"account_id": "2", "account_name": "B", "status": "SCANNED"},
        ])
        assert list(df["SCP-Denied"]) == [3, 0]
        assert "Partial" not in df.columns


class TestRouteTablesEndToEnd:
    """route_tables_export through main(): workbook + exit code per outcome."""

    @pytest.fixture
    def rt(self, tmp_path, monkeypatch, manifest):
        import route_tables_export as rt_mod

        out = tmp_path / "output"
        out.mkdir()
        monkeypatch.setattr(utils, "logger", logging.getLogger("test-scp"), raising=False)
        monkeypatch.setattr(utils, "get_output_dir", lambda: out)
        monkeypatch.setattr(utils, "get_output_filepath", lambda name: out / name)
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        monkeypatch.setattr(utils, "setup_logging", lambda *a, **k: None)
        monkeypatch.setattr(utils, "print_script_banner", lambda *a, **k: ("111122223333", "ACME"))
        monkeypatch.setattr(utils, "ensure_dependencies", lambda *a, **k: True)
        monkeypatch.setattr(utils, "get_export_date", lambda: "01.01.2026")
        return rt_mod, out

    def _run(self, rt, monkeypatch, behaviour):
        rt_mod, out = rt
        monkeypatch.setattr(utils, "prompt_region_selection", lambda *a, **k: list(behaviour))

        def fake_get(region):
            outcome = behaviour[region]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        monkeypatch.setattr(rt_mod, "get_route_tables", fake_get)
        code = 0
        try:
            rt_mod.main()
        except SystemExit as e:
            code = e.code if e.code is not None else 0
        return code, sorted(p.name for p in out.iterdir())

    ROW = {"Route Table ID": "rtb-1", "Region": "us-east-1"}

    def test_scp_denied_region_gives_workbook_exit_zero_no_marker(self, rt, monkeypatch, manifest):
        code, files = self._run(rt, monkeypatch, {
            "us-east-1": [self.ROW],
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
        })
        assert code == 0
        assert any(f.endswith(".xlsx") for f in files)
        assert not any("FAILED" in f for f in files)
        denials = [r for r in utils.read_run_manifest(str(manifest)) if r["status"] == "policy_denied"]
        assert denials[0]["denied_regions"] == ["us-west-1"]

    def test_plain_access_denied_is_failed_with_marker(self, rt, monkeypatch, manifest):
        code, files = self._run(rt, monkeypatch, {
            "us-east-1": [self.ROW],
            "us-west-1": _client_error("AccessDenied", "User: x is not authorized to perform: y"),
        })
        assert code == 1
        assert any("FAILED" in f for f in files)

    def test_other_error_in_allowed_region_is_failed(self, rt, monkeypatch, manifest):
        code, files = self._run(rt, monkeypatch, {
            "us-east-1": RuntimeError("boom"),
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
            "us-west-2": [self.ROW],
        })
        assert code == 1
        assert any("FAILED" in f for f in files)

    def test_allowed_regions_empty_plus_denied_is_not_failed(self, rt, monkeypatch, manifest):
        code, files = self._run(rt, monkeypatch, {
            "us-east-1": [],
            "us-west-1": _client_error("AccessDenied", SCP_MSG),
        })
        assert code == 0
        assert not any("FAILED" in f for f in files)
        df = utils.build_run_report_dataframe(
            [{"script": "route_tables_export.py", "success": True, "return_code": 0,
              "duration_seconds": 1.0}],
            utils.read_run_manifest(str(manifest)),
        )
        assert df.iloc[0]["Status"] == utils.RUN_STATUS_EMPTY
        assert df.iloc[0][utils.RUN_REPORT_DENIED_COLUMN] == "us-west-1"

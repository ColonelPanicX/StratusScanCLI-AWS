#!/usr/bin/env python3
"""
Issue #328: keep every run's evidence.

Covers:
- two same-day runs keep both outputs, locally (xlsx and multi-sheet CSV) and in S3
- the S3 same-day guard is a conditional put and is not a recorded failure
- FAILED markers are not overwritten and are delivered with --output s3
- archives and bundles take their files from the run manifest (CSVs, partial
  workbooks, markers) and never overwrite an earlier archive
- a cell over Excel's limit is stated in the workbook
"""

import importlib.util
import json
import logging
import os
import sys
import zipfile
from pathlib import Path

import boto3
import pandas as pd
import pytest
from moto import mock_aws
from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parent.parent
# scripts/ must come before the repo root: ROOT/smart_scan.py (the CLI) would
# otherwise shadow the scripts/smart_scan package.
for p in (ROOT, ROOT / "scripts"):
    if str(p) in sys.path:
        sys.path.remove(str(p))
    sys.path.insert(0, str(p))

import _resource_bundle as bundle  # noqa: E402
from smart_scan.executor import ScriptExecutor  # noqa: E402

import utils  # noqa: E402

BUCKET = "evidence-test-bucket"
REGION = "us-east-1"


@pytest.fixture(autouse=True)
def fake_aws(monkeypatch):
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(k, v)
    for k in ("STRATUSSCAN_S3_BUCKET", "STRATUSSCAN_S3_PREFIX", "STRATUSSCAN_RUN_MANIFEST"):
        monkeypatch.delenv(k, raising=False)
    utils.reset_failure_ledger()
    yield
    utils.reset_failure_ledger()


@pytest.fixture
def out_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "logger", logging.getLogger("test-328"), raising=False)
    monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
    monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
    return tmp_path


def _fmt(monkeypatch, fmt):
    real = utils.config_value

    def fake(key, default=None, section=None):
        if key == "format" and section == "output_settings":
            return fmt
        return real(key, default, section)

    monkeypatch.setattr(utils, "config_value", fake)


def _s3_on(monkeypatch):
    monkeypatch.setattr(
        utils, "resolve_s3_destination",
        lambda: {"enabled": True, "bucket": BUCKET, "prefix": "scan/"},
    )


def _keys():
    s3 = boto3.client("s3", region_name=REGION)
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET).get("Contents", []))


def _frame():
    return pd.DataFrame({"Name": ["a", "b"]})


class TestS3SameDay:
    def test_next_key_scheme(self):
        assert utils._next_s3_key("p/x-export-1.xlsx") == "p/x-export-1-v2.xlsx"
        assert utils._next_s3_key("p/x-export-1-v2.xlsx") == "p/x-export-1-v3.xlsx"
        assert utils._next_s3_key("p/x") == "p/x-v2"

    @mock_aws
    def test_two_runs_keep_both_objects(self, out_dir, monkeypatch):
        boto3.client("s3", region_name=REGION).create_bucket(Bucket=BUCKET)
        _s3_on(monkeypatch)
        name = "ACME-ec2-export-12.22.2026.xlsx"

        # The local copy is deleted after upload, so run 2 picks the same name.
        assert utils.save_dataframe_to_excel(_frame(), name).startswith("s3://")
        second = utils.save_dataframe_to_excel(_frame(), name)

        assert second == f"s3://{BUCKET}/scan/ACME-ec2-export-12.22.2026-v2.xlsx"
        assert _keys() == [
            "scan/ACME-ec2-export-12.22.2026-v2.xlsx",
            "scan/ACME-ec2-export-12.22.2026.xlsx",
        ]
        assert list(out_dir.glob("*.xlsx")) == []

    @mock_aws
    def test_three_runs_and_probe_is_not_a_failure(self, out_dir, monkeypatch):
        boto3.client("s3", region_name=REGION).create_bucket(Bucket=BUCKET)
        _s3_on(monkeypatch)
        for _ in range(3):
            utils.save_dataframe_to_excel(_frame(), "A-x-export-1.xlsx")
        assert len(_keys()) == 3
        # The 412 answers are expected, so the exporter must not be marked failed.
        assert utils.get_recorded_failures() == []

    @mock_aws
    def test_real_upload_error_is_still_recorded(self, out_dir, monkeypatch):
        # No bucket: AccessDenied/NoSuchBucket must stay a failure.
        _s3_on(monkeypatch)
        result = utils.save_dataframe_to_excel(_frame(), "A-x-export-1.xlsx")
        assert not result.startswith("s3://")
        assert any("upload" in f["scope"] for f in utils.get_recorded_failures())


class TestLocalSameDay:
    def test_multisheet_csv_second_run_gets_v2(self, out_dir, monkeypatch):
        _fmt(monkeypatch, "csv")
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        sheets = {"EC2 Instances": _frame(), "Volumes": _frame()}

        first = utils.create_export_filename("ACME", "ec2", "all", "12.22.2026")
        utils.save_multiple_dataframes_to_excel(sheets, first)
        second = utils.create_export_filename("ACME", "ec2", "all", "12.22.2026")
        utils.save_multiple_dataframes_to_excel(sheets, second)

        assert first == "ACME-ec2-all-export-12.22.2026.csv"
        assert second == "ACME-ec2-all-export-12.22.2026-v2.csv"
        names = sorted(p.name for p in out_dir.glob("*.csv"))
        assert len(names) == 4
        assert "ACME-ec2-all-export-12.22.2026-ec2-instances.csv" in names
        assert "ACME-ec2-all-export-12.22.2026-v2-ec2-instances.csv" in names
        # A third run clears both earlier sets.
        assert utils.create_export_filename("ACME", "ec2", "all", "12.22.2026").endswith("-v3.csv")

    def test_single_csv_and_xlsx_still_version(self, out_dir, monkeypatch):
        for fmt in ("csv", "xlsx"):
            _fmt(monkeypatch, fmt)
            name = utils.create_export_filename("A", "vpc", "", "12.22.2026")
            (out_dir / name).write_text("x")
            assert utils.create_export_filename("A", "vpc", "", "12.22.2026").endswith(f"-v2.{fmt}")

    def test_csv_sibling_resource_not_confused(self, out_dir, monkeypatch):
        _fmt(monkeypatch, "csv")
        (out_dir / "A-ec2-all-export-12.22.2026-x.csv").write_text("x")
        assert utils.create_export_filename("A", "ec2", "", "12.22.2026") == "A-ec2-export-12.22.2026.csv"


class TestFailureMarkers:
    def test_second_marker_is_kept(self, out_dir):
        a = utils.write_failure_marker("ACME", "ec2", [("us-east-1", "boom")])
        b = utils.write_failure_marker("ACME", "ec2", [("us-west-2", "bang")])
        assert Path(a).name == f"ACME-ec2-FAILED-{utils.get_export_date()}.txt"
        assert Path(b).name == f"ACME-ec2-FAILED-{utils.get_export_date()}-v2.txt"
        assert "boom" in Path(a).read_text() and "bang" in Path(b).read_text()

    @mock_aws
    def test_markers_delivered_to_s3_and_listed_in_manifest(self, out_dir, monkeypatch):
        boto3.client("s3", region_name=REGION).create_bucket(Bucket=BUCKET)
        _s3_on(monkeypatch)
        manifest = out_dir / "m.jsonl"
        monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(manifest))
        utils.write_failure_marker("ACME", "ec2", [("us-east-1", "boom")])

        assert utils.flush_failure_ledger() is False  # no ledger failures
        assert _keys() == [f"scan/ACME-ec2-FAILED-{utils.get_export_date()}.txt"]
        assert list(out_dir.glob("*.txt")) == []
        recs = utils.read_run_manifest(str(manifest))
        assert [r["status"] for r in recs] == ["marker"]
        assert recs[0]["file"].startswith("s3://")


class TestManifestFiles:
    def test_written_and_marker_files_in_order(self):
        recs = [
            {"status": "written", "exporter": "a.py", "file": "x-1.csv", "files": ["x-1.csv", "x-2.csv"]},
            {"status": "empty", "exporter": "a.py", "file": None},
            {"status": "marker", "exporter": "a.py", "file": "F.txt", "files": ["F.txt"]},
            {"status": "written", "exporter": "b.py", "file": "b.xlsx"},
            {"status": "failed", "exporter": "a.py", "failures": ["x"]},
        ]
        assert utils.manifest_output_files(recs) == ["x-1.csv", "x-2.csv", "F.txt", "b.xlsx"]
        assert utils.manifest_output_files(recs, "a.py") == ["x-1.csv", "x-2.csv", "F.txt"]

    def test_save_records_every_csv_sheet(self, out_dir, monkeypatch):
        _fmt(monkeypatch, "csv")
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        manifest = out_dir / "m.jsonl"
        monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(manifest))
        utils.save_multiple_dataframes_to_excel(
            {"One": _frame(), "Two": _frame()}, "A-x-export-1.csv"
        )
        files = utils.manifest_output_files(utils.read_run_manifest(str(manifest)))
        assert [Path(f).name for f in files] == ["A-x-export-1-one.csv", "A-x-export-1-two.csv"]

    def test_offset_reads_only_new_records(self, tmp_path):
        m = tmp_path / "m.jsonl"
        m.write_text(json.dumps({"status": "written", "file": "old"}) + "\n")
        off = utils.manifest_size(str(m))
        with open(m, "a") as fh:
            fh.write(json.dumps({"status": "written", "file": "new"}) + "\n")
        assert [r["file"] for r in utils.read_run_manifest(str(m), off)] == ["new"]

    def test_unique_output_path(self, tmp_path):
        (tmp_path / "a.zip").write_text("x")
        assert utils.unique_output_path(tmp_path, "a.zip").name == "a-v2.zip"
        assert utils.unique_output_path(tmp_path, "b.zip").name == "b.zip"
        # A traversing name is reduced to a bare name inside the directory.
        assert utils.unique_output_path(tmp_path, "../x.zip").parent == tmp_path


FAKE_EXPORTER = '''
import json, os, sys
from pathlib import Path
out = Path(os.environ["FAKE_OUT"])
(out / "ACME-fake-export-1-a.csv").write_text("a")
(out / "ACME-fake-export-1-b.csv").write_text("b")
(out / "ACME-fake-FAILED-1.txt").write_text("failed")
with open(os.environ["STRATUSSCAN_RUN_MANIFEST"], "a") as fh:
    ex = os.environ["STRATUSSCAN_CURRENT_EXPORTER"]
    fh.write(json.dumps({"exporter": ex, "status": "written", "rows": 2,
        "file": str(out / "ACME-fake-export-1-a.csv"),
        "files": [str(out / "ACME-fake-export-1-a.csv"), str(out / "ACME-fake-export-1-b.csv")]}) + "\\n")
    fh.write(json.dumps({"exporter": ex, "status": "marker", "rows": 0,
        "file": str(out / "ACME-fake-FAILED-1.txt"), "files": [str(out / "ACME-fake-FAILED-1.txt")]}) + "\\n")
sys.exit(1)
'''


class TestExecutorAndBundleOwnership:
    @pytest.fixture
    def fake(self, tmp_path, monkeypatch):
        scripts = tmp_path / "scripts"
        out = tmp_path / "output"
        scripts.mkdir()
        out.mkdir()
        (scripts / "fake_export.py").write_text(FAKE_EXPORTER)
        # An unrelated workbook another process drops in output/ meanwhile.
        (out / "OTHER-ec2-export-1.xlsx").write_text("not ours")
        monkeypatch.setenv("FAKE_OUT", str(out))
        monkeypatch.setattr(utils, "get_output_dir", lambda: out)
        return scripts, out

    def test_executor_reports_csvs_and_marker_of_a_failed_exporter(self, fake):
        scripts, out = fake
        ex = ScriptExecutor({"fake_export.py"}, scripts_dir=str(scripts),
                            python_executable=sys.executable, show_output=False)
        res = ex._execute_script(scripts / "fake_export.py")
        assert res.success is False
        assert sorted(Path(f).name for f in res.output_files) == [
            "ACME-fake-FAILED-1.txt", "ACME-fake-export-1-a.csv", "ACME-fake-export-1-b.csv",
        ]
        assert Path(res.output_file).name == "ACME-fake-export-1-a.csv"
        assert "OTHER-ec2-export-1.xlsx" not in " ".join(res.output_files)

    def test_bundle_zip_has_csvs_partial_output_and_marker(self, fake):
        scripts, out = fake
        r = bundle.run_script("Fake", scripts / "fake_export.py", ["us-east-1"], out, 1, 1)
        assert r.success is False
        zip_path = bundle.create_zip_archive(r.output_files, "ACME", "fake", out)
        with zipfile.ZipFile(zip_path) as zf:
            assert sorted(zf.namelist()) == [
                "ACME-fake-FAILED-1.txt", "ACME-fake-export-1-a.csv", "ACME-fake-export-1-b.csv",
            ]
        again = bundle.create_zip_archive(r.output_files, "ACME", "fake", out)
        assert again != zip_path and zip_path.exists() and again.name.endswith("-v2.zip")

    def test_bundle_zip_name_is_contained(self, tmp_path):
        f = tmp_path / "x.csv"
        f.write_text("x")
        z = bundle.create_zip_archive([str(f)], "../../evil", "s", tmp_path)
        assert z.parent == tmp_path


class TestSmartScanArchive:
    @pytest.fixture
    def cli(self):
        spec = importlib.util.spec_from_file_location("_smart_scan_cli_328", ROOT / "smart_scan.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_second_archive_same_day_keeps_first_and_all_files(self, cli, tmp_path, monkeypatch):
        monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
        zips = []
        for n in (1, 2):
            csv_a = tmp_path / f"A-ec2-export-{n}-a.csv"
            marker = tmp_path / f"A-ec2-FAILED-{n}.txt"
            csv_a.write_text("a")
            marker.write_text("m")
            rec = {"script": "ec2_export.py", "status": "failed", "duration_s": 1,
                   "output_file": str(csv_a), "output_files": [str(csv_a), str(marker)]}
            ran, skipped, missing, files = cli._partition_records([rec])
            assert {f.name for f in files} == {csv_a.name, marker.name}
            zips.append(cli._zip_export_files([], "../ACME", extra_files=files))
        assert zips[0] != zips[1] and zips[0].exists() and zips[1].exists()
        assert zips[1].name.endswith("-v2.zip")
        assert zips[0].parent == tmp_path / "service-discovery"
        with zipfile.ZipFile(zips[0]) as zf:
            assert "A-ec2-FAILED-1.txt" in zf.namelist()


class TestTruncatedCells:
    LONG = "x" * 40000

    def test_xlsx_states_the_cut_in_the_workbook(self, out_dir, monkeypatch):
        _fmt(monkeypatch, "xlsx")
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        df = pd.DataFrame({"Policy": [self.LONG, "short"]})
        path = utils.save_dataframe_to_excel(df, "A-iam-export-1.xlsx", sheet_name="Policies")
        wb = load_workbook(path)
        cell = wb["Policies"]["A2"].value
        assert len(cell) <= utils.EXCEL_CELL_LIMIT
        assert cell.endswith("[TRUNCATED: 40000 characters in the original]")
        notes = [[c.value for c in row] for row in wb[utils.TRUNCATION_SHEET_NAME].iter_rows()]
        assert notes == [["Sheet", "Column", "Row", "Original Length"],
                         ["Policies", "Policy", 2, 40000]]

    def test_multi_sheet_and_no_extra_sheet_when_nothing_cut(self, out_dir, monkeypatch):
        _fmt(monkeypatch, "xlsx")
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        p1 = utils.save_multiple_dataframes_to_excel(
            {"One": pd.DataFrame({"v": [self.LONG]}), "Two": _frame()}, "A-m-export-1.xlsx")
        assert load_workbook(p1)[utils.TRUNCATION_SHEET_NAME]["A2"].value == "One"
        p2 = utils.save_dataframe_to_excel(_frame(), "A-n-export-1.xlsx")
        assert utils.TRUNCATION_SHEET_NAME not in load_workbook(p2).sheetnames

    def test_helper_does_not_mutate_input(self):
        df = pd.DataFrame({"v": [self.LONG]})
        out, notes = utils.limit_cell_lengths(df)
        assert len(df["v"][0]) == 40000 and len(out["v"][0]) <= utils.EXCEL_CELL_LIMIT
        assert len(notes) == 1


class TestLogsAndBilling:
    def test_billing_workbook_is_delivered_and_manifested(self, tmp_path, monkeypatch):
        manifest = tmp_path / "m.jsonl"
        monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(manifest))
        monkeypatch.setattr(utils, "deliver_output", lambda p: "s3://b/" + os.path.basename(p))
        final = utils.finalize_custom_export(str(tmp_path / "A-billing-export-1.xlsx"), 5)
        skip = utils.finalize_custom_export(str(tmp_path / "A-billing-skipped-export-1.xlsx"), 0, marker=True)
        recs = utils.read_run_manifest(str(manifest))
        assert final == "s3://b/A-billing-export-1.xlsx" and skip.startswith("s3://")
        assert [(r["status"], r["rows"]) for r in recs] == [("written", 5), ("marker", 0)]

    def test_same_minute_logs_do_not_overwrite(self, tmp_path):
        (tmp_path / "logs-x-01.01.2026-0900.log").write_text("first")
        assert utils.unique_output_path(tmp_path, "logs-x-01.01.2026-0900.log").name.endswith("-v2.log")

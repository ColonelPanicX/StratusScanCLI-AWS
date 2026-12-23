"""#336: the run report's figure is a row count over data sheets only.

Coverage Notes and Truncated Cells never count, however an exporter saved.
"""

import json
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import utils  # noqa: E402

pd = pytest.importorskip("pandas")


def _report(manifest_path):
    records = utils.read_run_manifest(str(manifest_path))
    results = [{"script": "x_export.py", "success": True, "return_code": 0,
                "duration_seconds": 1.0, "error_message": None}]
    return utils.build_run_report_dataframe(results, records).iloc[0]


@pytest.fixture
def manifest(tmp_path, monkeypatch):
    m = tmp_path / "m.jsonl"
    monkeypatch.setenv("STRATUSSCAN_RUN_MANIFEST", str(m))
    monkeypatch.setenv("STRATUSSCAN_CURRENT_EXPORTER", "x_export.py")
    monkeypatch.setattr(utils, "logger", logging.getLogger("t336"), raising=False)
    monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
    monkeypatch.setattr(utils, "get_output_filepath", lambda n: tmp_path / n)
    monkeypatch.setattr(utils, "deliver_output", lambda p: p)
    return m


def test_column_is_labelled_rows():
    df = utils.build_run_report_dataframe([], [])
    assert "Rows" in df.columns and "Assets" not in df.columns
    assert "Total Rows" in utils.build_org_summary_dataframe([]).columns


def test_non_data_sheet_names_pinned():
    assert utils.COVERAGE_SHEET_NAME in utils.NON_DATA_SHEET_NAMES
    assert utils.TRUNCATION_SHEET_NAME in utils.NON_DATA_SHEET_NAMES


def test_manifest_drops_notes_sheets_from_count(manifest):
    utils._record_run_manifest(
        "x.xlsx", 10, "written", "x.xlsx",
        {"Instances": 4, "Volumes": 3, "Coverage Notes": 2, "Truncated Cells": 1},
    )
    rec = json.loads(manifest.read_text().splitlines()[0])
    assert rec["rows"] == 7
    assert rec["sheets"] == {"Instances": 4, "Volumes": 3}
    assert _report(manifest)["Rows"] == 7


def test_multi_sheet_save_counts_data_sheets_only(manifest):
    frames = {
        "Instances": pd.DataFrame({"a": [1, 2, 3]}),
        "Summary": pd.DataFrame({"m": ["n"], "v": [3]}),
        utils.COVERAGE_SHEET_NAME: pd.DataFrame({"n": ["x", "y"]}),
    }
    utils.save_multiple_dataframes_to_excel(frames, "acct-x-export-01.01.2026.xlsx")
    row = _report(manifest)
    assert row["Rows"] == 4  # Instances 3 + Summary 1; notes excluded
    assert "Coverage Notes" not in row["Sheets"]


def test_truncation_sheet_never_counted(manifest):
    long = "a" * 40000
    utils.save_dataframe_to_excel(pd.DataFrame({"a": [long, "b"]}), "acct-x-export-01.01.2026.xlsx")
    from openpyxl import load_workbook
    wb = load_workbook(next(manifest.parent.glob("*.xlsx")))
    assert utils.TRUNCATION_SHEET_NAME in wb.sheetnames
    assert _report(manifest)["Rows"] == 2

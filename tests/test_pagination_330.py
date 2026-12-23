#!/usr/bin/env python3
"""
Issue #330: read every page, and state every cap or filter in the workbook.

Stubber multi-page tests for ``utils.iter_pages`` (both the botocore-paginator
branch and the model-driven token loop) and for the "Coverage Notes" sheet.
"""

import logging
import sys
from pathlib import Path

import boto3
import pandas as pd
import pytest
from botocore.stub import Stubber
from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "scripts"):
    if str(p) in sys.path:
        sys.path.remove(str(p))
    sys.path.insert(0, str(p))

import utils  # noqa: E402


def _client(service: str):
    return boto3.client(
        service, region_name="us-east-1",
        aws_access_key_id="testing", aws_secret_access_key="testing",
    )


def test_iter_pages_uses_the_botocore_paginator_when_one_exists():
    client = _client("cloudtrail")
    assert client.can_paginate("list_trails")
    with Stubber(client) as stub:
        stub.add_response("list_trails", {"Trails": [{"Name": "a"}], "NextToken": "t1"})
        stub.add_response("list_trails", {"Trails": [{"Name": "b"}]},
                          expected_params={"NextToken": "t1"})
        names = [t["Name"] for page in utils.iter_pages(client, "list_trails")
                 for t in page["Trails"]]
        stub.assert_no_pending_responses()
    assert names == ["a", "b"]


def test_iter_pages_follows_the_model_token_when_no_paginator_exists():
    client = _client("detective")
    assert not client.can_paginate("list_graphs")
    arn = "arn:aws:detective:us-east-1:123456789012:graph:0123456789abcdef0123456789abcdef"
    with Stubber(client) as stub:
        stub.add_response("list_graphs", {"GraphList": [{"Arn": arn}], "NextToken": "t1"})
        stub.add_response("list_graphs", {"GraphList": [{"Arn": arn + "x"}]},
                          expected_params={"NextToken": "t1"})
        graphs = [g for page in utils.iter_pages(client, "list_graphs")
                  for g in page["GraphList"]]
        stub.assert_no_pending_responses()
    assert len(graphs) == 2


def test_iter_pages_stops_on_a_repeated_token():
    client = _client("detective")
    with Stubber(client) as stub:
        stub.add_response("list_graphs", {"GraphList": [], "NextToken": "same"})
        stub.add_response("list_graphs", {"GraphList": [], "NextToken": "same"},
                          expected_params={"NextToken": "same"})
        pages = list(utils.iter_pages(client, "list_graphs"))
    assert len(pages) == 2


@pytest.fixture()
def out_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "logger", logging.getLogger("test-330"), raising=False)
    monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
    monkeypatch.setattr(utils, "get_output_filepath", lambda name: tmp_path / name)
    monkeypatch.setattr(utils, "deliver_output", lambda path: path)
    real = utils.config_value
    monkeypatch.setattr(
        utils, "config_value",
        lambda key, default=None, section=None: "xlsx"
        if (key, section) == ("format", "output_settings") else real(key, default, section),
    )
    return tmp_path


def test_coverage_notes_sheet_is_written_every_time(out_dir):
    sheets = utils.with_coverage_notes(
        {"Data": pd.DataFrame({"A": [1]})},
        [("Recent Builds", "50 most recent per region")],
    )
    path = utils.save_multiple_dataframes_to_excel(sheets, "A-x-export-1.xlsx")
    rows = [[c.value for c in r] for r in load_workbook(path)[utils.COVERAGE_SHEET_NAME].iter_rows()]
    assert rows == [["Item", "Coverage"], ["Recent Builds", "50 most recent per region"]]


def test_coverage_notes_do_not_make_an_empty_export_look_like_data(out_dir, monkeypatch):
    monkeypatch.setattr(utils, "skip_empty_exports_enabled", lambda: True)
    sheets = utils.with_coverage_notes({"Data": pd.DataFrame()}, [("Cap", "note")])
    result = utils.save_multiple_dataframes_to_excel(sheets, "A-x-export-2.xlsx")
    assert result == utils.EMPTY_EXPORT_SENTINEL

#!/usr/bin/env python3
"""
Tests for iam_rolesanywhere_export.py.

Covers:
- _scan_region() per-item guarding and per-Region failure propagation
- main()'s failed-Region tracking, finalize, and exit-code behavior (including
  the 10/11 back/exit codes)

IAM Roles Anywhere is Regional (Issue #340), so _scan_region() is the primary
collector and utils.scan_regions_concurrent() supplies the failed Regions.
moto's Roles Anywhere support is limited (``list_trust_anchors`` /
``list_profiles`` raise "Not yet implemented" -- see moto 5.1.21), so these
tests drive the module through monkeypatched boto3 clients / module
functions. Real-client Stubber tests are in test_340_regions_instances.py.

See .collab/audit/07.16.2026-silent-collection-failure-blast-radius.md
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "scripts"))
import iam_rolesanywhere_export  # noqa: E402

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


@pytest.fixture(autouse=True)
def patch_output_dir(tmp_path, monkeypatch):
    """Redirect get_output_dir() to a temp directory for every test."""
    monkeypatch.setattr(iam_rolesanywhere_export.utils, "get_output_dir", lambda: tmp_path)
    yield tmp_path


def _fake_rolesanywhere_client(trust_anchors=None, profiles=None):
    """Build a MagicMock standing in for a boto3 Roles Anywhere client."""
    client = MagicMock()

    def get_paginator(operation):
        paginator = MagicMock()
        if operation == "list_trust_anchors":
            paginator.paginate.return_value = [{"trustAnchors": trust_anchors or []}]
        elif operation == "list_profiles":
            paginator.paginate.return_value = [{"profiles": profiles or []}]
        elif operation == "list_crls":
            paginator.paginate.return_value = [{"crls": []}]
        else:
            paginator.paginate.return_value = [{}]
        return paginator

    client.can_paginate.return_value = True
    client.get_paginator.side_effect = get_paginator
    client.get_trust_anchor.return_value = {"trustAnchor": {}}
    client.get_profile.return_value = {"profile": {}}
    return client


class TestSilentCollectionFailureRegression:
    """
    Regression tests for the silent-collection-failure audits, applied to
    Regional IAM Roles Anywhere: a malformed item is skipped, a real API error
    in a Region propagates (never an empty list), and a failed Region surfaces
    through main() as a non-zero exit plus utils.report_collection_failures().
    """

    def test_malformed_trust_anchor_is_skipped_not_fatal(self, monkeypatch):
        good = {"trustAnchorId": "good-id", "name": "good-anchor"}
        bad = {"trustAnchorId": "bad-id", "name": "bad-anchor"}
        client = _fake_rolesanywhere_client(trust_anchors=[good, bad])
        monkeypatch.setattr(iam_rolesanywhere_export.utils, "get_boto3_client", lambda *a, **kw: client)

        original = iam_rolesanywhere_export._build_trust_anchor_row

        def raise_for_bad(client_arg, anchor, region):
            if anchor.get("trustAnchorId") == "bad-id":
                raise KeyError("SomeUnexpectedField")
            return original(client_arg, anchor, region)

        monkeypatch.setattr(iam_rolesanywhere_export, "_build_trust_anchor_row", raise_for_bad)

        result = iam_rolesanywhere_export._scan_region(REGION)

        ids = {row["Trust Anchor ID"] for row in result["trust_anchors"]}
        assert "good-id" in ids, "healthy trust anchor was lost when a sibling failed"
        assert "bad-id" not in ids, "malformed trust anchor should have been skipped"
        assert result["skipped"] == 1, "the skipped item must be counted for Coverage Notes"
        assert all(row["Region"] == REGION for row in result["trust_anchors"])

    def test_malformed_profile_is_skipped_not_fatal(self, monkeypatch):
        good = {"profileId": "good-id", "name": "good-profile"}
        bad = {"profileId": "bad-id", "name": "bad-profile"}
        client = _fake_rolesanywhere_client(profiles=[good, bad])
        monkeypatch.setattr(iam_rolesanywhere_export.utils, "get_boto3_client", lambda *a, **kw: client)

        original = iam_rolesanywhere_export._build_profile_row

        def raise_for_bad(client_arg, profile, region):
            if profile.get("profileId") == "bad-id":
                raise KeyError("SomeUnexpectedField")
            return original(client_arg, profile, region)

        monkeypatch.setattr(iam_rolesanywhere_export, "_build_profile_row", raise_for_bad)

        result = iam_rolesanywhere_export._scan_region(REGION)

        ids = {row["Profile ID"] for row in result["profiles"]}
        assert "good-id" in ids and "bad-id" not in ids

    @pytest.mark.parametrize("operation", ["list_trust_anchors", "list_profiles", "list_crls"])
    def test_scan_region_raises_on_api_error_not_swallowed(self, monkeypatch, operation):
        client = _fake_rolesanywhere_client()
        original = client.get_paginator.side_effect

        def get_paginator(op):
            if op == operation:
                raise botocore.exceptions.ClientError(
                    {"Error": {"Code": "InternalServerException", "Message": "Something broke"}},
                    "ListX",
                )
            return original(op)

        client.get_paginator.side_effect = get_paginator
        monkeypatch.setattr(iam_rolesanywhere_export.utils, "get_boto3_client", lambda *a, **kw: client)

        with pytest.raises(botocore.exceptions.ClientError):
            iam_rolesanywhere_export._scan_region(REGION)

    def _patch_common_main(self, monkeypatch, regions=None):
        u = iam_rolesanywhere_export.utils
        monkeypatch.setattr(u, "ensure_dependencies", lambda *a, **kw: True)
        monkeypatch.setattr(u, "setup_logging", lambda *a, **kw: None)
        monkeypatch.setattr(u, "print_script_banner", lambda *a, **kw: ("123456789012", "test-account"))
        monkeypatch.setattr(u, "validate_aws_credentials", lambda *a, **kw: (True, "123456789012", None))
        monkeypatch.setattr(u, "prompt_region_selection", lambda *a, **kw: regions or [REGION])

        calls = {}

        def fake_report(account_name, resource_type, failed_scopes):
            calls["account_name"] = account_name
            calls["resource_type"] = resource_type
            calls["failed_scopes"] = failed_scopes
            return "fake-marker.txt"

        monkeypatch.setattr(u, "report_collection_failures", fake_report)
        return calls

    def test_main_failed_region_exits_nonzero_and_reports(self, monkeypatch):
        calls = self._patch_common_main(monkeypatch, ["us-east-1", "eu-west-1"])
        monkeypatch.setattr(
            iam_rolesanywhere_export, "collect_all",
            lambda regions: ([], [], [], [("Regions scanned", "x")], [("eu-west-1", "AccessDenied")]),
        )

        with pytest.raises(SystemExit) as exc_info:
            iam_rolesanywhere_export.main()

        assert exc_info.value.code == 1
        assert calls.get("account_name") == "test-account"
        assert calls.get("resource_type") == "iam-rolesanywhere"
        assert calls["failed_scopes"] == [("rolesanywhere (eu-west-1)", "AccessDenied")]

    def test_main_genuinely_empty_exits_zero_no_marker(self, monkeypatch):
        calls = self._patch_common_main(monkeypatch)
        monkeypatch.setattr(
            iam_rolesanywhere_export, "collect_all",
            lambda regions: ([], [], [], [("Regions scanned", "x")], []),
        )

        iam_rolesanywhere_export.main()

        assert "failed_scopes" not in calls

    @pytest.mark.parametrize("answer,code", [("back", 10), ("exit", 11)])
    def test_main_region_prompt_back_and_exit_codes(self, monkeypatch, answer, code):
        self._patch_common_main(monkeypatch)
        monkeypatch.setattr(iam_rolesanywhere_export.utils, "prompt_region_selection", lambda *a, **kw: answer)

        with pytest.raises(SystemExit) as exc_info:
            iam_rolesanywhere_export.main()

        assert exc_info.value.code == code


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

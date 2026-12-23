#!/usr/bin/env python3
"""
Issue #329: account isolation and sensitive values.

Covers X-H28 (resume across accounts), X-H29 (session path containment),
X-H32 (role ARN account), X-H27 (CloudFormation parameters, AppSync keys),
C-M10 (redaction patterns and central application), X-H24/X-H25 (S3 probe).
"""

import importlib.util
import json
import logging
import sys
from pathlib import Path

import boto3
import pandas as pd
import pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT, ROOT / "scripts"):
    if str(p) in sys.path:
        sys.path.remove(str(p))
    sys.path.insert(0, str(p))

import cloudformation_export  # noqa: E402
from appsync_export import _mask_api_key_id  # noqa: E402
from smart_scan.executor import ScriptExecutor  # noqa: E402

import utils  # noqa: E402

REGION = "us-east-1"
MASK = utils.REDACTION_MASK


@pytest.fixture(autouse=True)
def fake_aws(monkeypatch):
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(k, v)
    utils.reset_failure_ledger()
    yield
    utils.reset_failure_ledger()


@pytest.fixture
def cli():
    spec = importlib.util.spec_from_file_location("_smart_scan_cli_329", ROOT / "smart_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- X-H32 -------------------------------------------------------------------

class TestRoleArnAccount:
    @pytest.mark.parametrize("acct,arn,ok", [
        ("111122223333", "arn:aws:iam::111122223333:role/Scan", True),
        ("111122223333", "arn:aws-us-gov:iam::111122223333:role/path/Scan", True),
        ("111122223333", "arn:aws:iam::999988887777:role/Scan", False),
        ("111122223333", "not-an-arn", False),
        ("111122223333", "arn:aws:iam::111122223333:user/Scan", False),
        ("111122223333", None, False),
    ])
    def test_table(self, acct, arn, ok):
        assert utils.role_arn_matches_account(acct, arn) is ok

    def test_add_refuses_mismatch_without_touching_config(self):
        assert utils.add_cross_account_role(
            "111122223333", "arn:aws:iam::999988887777:role/Scan") is False

    def test_configured_mismatch_is_dropped(self, monkeypatch):
        cfg = {"cross_account_roles": {
            "111122223333": "arn:aws:iam::111122223333:role/Scan",
            "444455556666": "arn:aws:iam::999988887777:role/Scan",
        }}
        monkeypatch.setattr(utils, "get_config", lambda: (None, cfg))
        assert utils.get_cross_account_roles() == {
            "111122223333": "arn:aws:iam::111122223333:role/Scan"}


# --- X-H28 -------------------------------------------------------------------

class TestResumeAccount:
    def test_same_account_allowed(self):
        assert utils.session_account_conflict({"account_id": "111122223333"}, "111122223333") is None

    def test_other_account_refused(self):
        reason = utils.session_account_conflict({"account_id": "111122223333"}, "444455556666")
        assert reason and "111122223333" not in reason  # masked

    def test_unrecorded_account_refused(self):
        assert utils.session_account_conflict({}, "111122223333")

    def test_unknown_current_account_refused(self):
        assert utils.session_account_conflict({"account_id": "111122223333"}, "UNKNOWN")

    def test_startup_resume_refuses_other_account(self, cli, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
        sess_dir = tmp_path / "scan-sessions"
        sess_dir.mkdir()
        f = sess_dir / "scan-1.json"
        f.write_text(json.dumps({
            "scan_type": "smart-scan", "status": "running", "account_id": "111122223333",
            "account_name": "A", "planned": [{"key": "ec2_export.py"}], "results": []}))
        monkeypatch.setattr(utils, "get_account_info", lambda: ("444455556666", "B"))
        ran = []
        monkeypatch.setattr(cli, "execute_scripts", lambda *a, **k: ran.append(1) or {})
        cli._resume_from_session(str(f))
        assert not ran
        assert "Refusing to resume" in capsys.readouterr().out

    def test_startup_resume_refuses_path_outside_sessions_dir(self, cli, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
        outside = tmp_path.parent / "elsewhere.json"
        outside.write_text("{}")
        cli._resume_from_session(str(outside))
        assert "outside the scan-sessions directory" in capsys.readouterr().out


# --- X-H29 -------------------------------------------------------------------

class TestPathContainment:
    @pytest.mark.parametrize("name,ok", [
        ("ec2_export.py", True),
        ("../utils.py", False),
        ("/etc/passwd.py", False),
        ("sub/ec2_export.py", False),
        ("..\\x.py", False),
        ("ec2_export.sh", False),
        ("", False),
        (None, False),
    ])
    def test_script_names(self, name, ok):
        assert utils.is_exporter_script_name(name) is ok

    def test_path_is_within(self, tmp_path):
        (tmp_path / "a").mkdir()
        assert utils.path_is_within(tmp_path / "a" / "x.xlsx", tmp_path)
        assert not utils.path_is_within(tmp_path / "a" / ".." / ".." / "x", tmp_path)
        assert not utils.path_is_within("/etc/passwd", tmp_path)

    def test_symlink_escape_refused(self, tmp_path):
        outside = tmp_path.parent / "outside-329"
        outside.mkdir(exist_ok=True)
        (tmp_path / "link").symlink_to(outside)
        assert not utils.path_is_within(tmp_path / "link" / "f.xlsx", tmp_path)

    def test_executor_rejects_traversing_and_absolute(self, tmp_path):
        scripts = tmp_path / "scripts"
        scripts.mkdir()
        (scripts / "ok_export.py").write_text("")
        (tmp_path / "evil.py").write_text("")
        ex = ScriptExecutor(["ok_export.py"], scripts_dir=str(scripts))
        assert ex._find_script_path("ok_export.py") == scripts / "ok_export.py"
        assert ex._find_script_path("../evil.py") is None
        assert ex._find_script_path(str(tmp_path / "evil.py")) is None

    def test_outputs_outside_output_dir_are_never_archived(self, cli, tmp_path, monkeypatch):
        out = tmp_path / "output"
        out.mkdir()
        monkeypatch.setattr(utils, "get_output_dir", lambda: out)
        victim = tmp_path / "precious.txt"
        victim.write_text("keep")
        inside = out / "A-ec2-export-1.xlsx"
        inside.write_text("x")
        recs = [
            {"script": "a", "status": "success", "output_file": str(victim), "output_files": [str(victim)]},
            {"script": "b", "status": "success", "output_file": str(inside), "output_files": []},
        ]
        ran, skipped, missing, files = cli._partition_records(recs)
        assert files == [inside]
        assert any("outside" in m["reason"] for m in missing)
        cli._zip_export_files([], "A", extra_files=files)
        assert victim.exists()


# --- C-M10 -------------------------------------------------------------------

REDACT_POSITIVES = [
    ('{"password": "x"}', f'{{"password": "{MASK}"}}'),
    ('{"a": 1, "client_secret":"s3cr3t", "b": "ok"}', f'{{"a": 1, "client_secret":"{MASK}", "b": "ok"}}'),
    ("secret=x", f"secret={MASK}"),
    ("password:SuperSecret123", f"password:{MASK}"),
    ("host=db, api_key=sk-123, port=5432", f"host=db, api_key={MASK}, port=5432"),
    ("DB_PASSWORD=hunter2", f"DB_PASSWORD={MASK}"),
    ("AccessKey:AKIAIOSFODNN7EXAMPLE", f"AccessKey:{MASK}"),
    ("https://h/p?token=abc&x=1", f"https://h/p?token={MASK}&x=1"),
    ("Authorization: Bearer", f"Authorization: {MASK}"),
]
REDACT_NEGATIVES = [
    "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf",
    "arn:aws:iam::111122223333:role/token-service-role",
    "SecretArn=arn:aws:secretsmanager:us-east-1:111122223333:secret:x",
    "i-0123456789abcdef0",
    "vpc-0a1b2c3d, subnet-0a1b2c3d",
    "TokenCount=5",
    "PasswordPolicy: strong",
    "passwordless authentication enabled",
    "my-secret-bucket",
    "AWS Secrets Manager",
    "KeyName=prod-key",
    "plain text value",
    '{"password": null, "enabled": true}',
    f"password={MASK}",
]


class TestRedaction:
    @pytest.mark.parametrize("raw,expected", REDACT_POSITIVES)
    def test_positives(self, raw, expected):
        assert utils.redact_sensitive_text(raw) == expected

    @pytest.mark.parametrize("raw", REDACT_NEGATIVES)
    def test_negatives_unchanged(self, raw):
        assert utils.redact_sensitive_text(raw) == raw

    def test_json_stays_valid(self):
        out = utils.redact_sensitive_text('{"password": "a\\"b", "n": [1, 2]}')
        assert json.loads(out) == {"password": MASK, "n": [1, 2]}

    def test_sensitive_key_names(self):
        assert utils.is_sensitive_key("DBPassword")
        assert utils.is_sensitive_key("ApiToken")
        assert not utils.is_sensitive_key("SecretArn")
        assert not utils.is_sensitive_key("VpcId")

    def test_save_xlsx_redacts_without_exporter_opt_in(self, tmp_path, monkeypatch):
        monkeypatch.setattr(utils, "logger", logging.getLogger("t329"), raising=False)
        monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
        monkeypatch.setattr(utils, "get_output_filepath", lambda n: tmp_path / n)
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        df = pd.DataFrame({"Env": ["DB_PASSWORD=hunter2"], "Name": ["svc"]})
        path = utils.save_dataframe_to_excel(df, "A-x-export-1.xlsx")
        got = pd.read_excel(path)
        assert "hunter2" not in got["Env"].iloc[0] and MASK in got["Env"].iloc[0]
        assert got["Name"].iloc[0] == "svc"
        assert df["Env"].iloc[0] == "DB_PASSWORD=hunter2"  # caller's frame untouched

    def test_save_csv_multisheet_redacts(self, tmp_path, monkeypatch):
        monkeypatch.setattr(utils, "logger", logging.getLogger("t329"), raising=False)
        monkeypatch.setattr(utils, "get_output_dir", lambda: tmp_path)
        monkeypatch.setattr(utils, "deliver_output", lambda p: p)
        real = utils.config_value
        monkeypatch.setattr(
            utils, "config_value",
            lambda k, default=None, section=None: "csv" if k == "format" else real(k, default, section))
        utils.save_multiple_dataframes_to_excel(
            {"One": pd.DataFrame({"C": ['{"password": "x"}']})}, "A-x-export-1.xlsx")
        text = next(tmp_path.glob("*.csv")).read_text()
        assert '"password"' in text and "\"\"x\"\"" not in text and MASK in text


# --- X-H27 -------------------------------------------------------------------

class TestSensitiveExporters:
    def test_cloudformation_masks_secret_named_parameters(self):
        stack = {
            "StackName": "s",
            "Parameters": [
                {"ParameterKey": "DBPassword", "ParameterValue": "hunter2"},
                {"ParameterKey": "NoEchoThing", "ParameterValue": "****"},
                {"ParameterKey": "VpcId", "ParameterValue": "vpc-1"},
            ],
            "Outputs": [
                {"OutputKey": "ApiToken", "OutputValue": "tok-123"},
                {"OutputKey": "Endpoint", "OutputValue": "https://x"},
            ],
        }
        row = cloudformation_export._build_stack_row(stack, REGION)
        assert "hunter2" not in row["Parameters"] and "DBPassword=" in row["Parameters"]
        assert "NoEchoThing=****" in row["Parameters"] and "VpcId=vpc-1" in row["Parameters"]
        assert "tok-123" not in row["Outputs"] and "Endpoint=https://x" in row["Outputs"]

    def test_appsync_key_id_is_not_exported(self):
        masked, fp = _mask_api_key_id("da2-abcdefghijklmnopqrstuvwxyz")
        assert "abcdefgh" not in masked and masked.startswith("da2-")
        assert len(fp) == 8
        assert _mask_api_key_id("da2-abcdefghijklmnopqrstuvwxyz")[1] == fp
        assert _mask_api_key_id(None) == ("N/A", "N/A")


# --- X-H24 / X-H25 -----------------------------------------------------------

BUCKET = "probe-test-bucket"


class TestS3Probe:
    @mock_aws
    def test_no_consent_makes_no_request_and_is_recorded(self):
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET)
        result = utils.test_s3_connectivity(BUCKET, "p/")
        assert result["ok"] is False and result["failed_step"] == "consent"
        assert "Contents" not in s3.list_objects_v2(Bucket=BUCKET)
        assert any("probe" in f["scope"] for f in utils.get_recorded_failures())

    @mock_aws
    def test_probe_key_is_unique_and_old_fixed_key_is_untouched(self):
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET)
        s3.put_object(Bucket=BUCKET, Key="p/stratusscan-connectivity-test.txt", Body=b"mine")
        r1 = utils.test_s3_connectivity(BUCKET, "p/", allow_write=True)
        r2 = utils.test_s3_connectivity(BUCKET, "p/", allow_write=True)
        assert r1["ok"] and r2["ok"] and r1["key"] != r2["key"]
        body = s3.get_object(Bucket=BUCKET, Key="p/stratusscan-connectivity-test.txt")["Body"].read()
        assert body == b"mine"
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET)["Contents"]]
        assert keys == ["p/stratusscan-connectivity-test.txt"]

    @mock_aws
    def test_probe_cannot_overwrite_existing_key(self, monkeypatch):
        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket=BUCKET)
        s3.put_object(Bucket=BUCKET, Key="p/fixed.txt", Body=b"mine")
        monkeypatch.setattr(utils, "_build_s3_key", lambda prefix, name: "p/fixed.txt")
        result = utils.test_s3_connectivity(BUCKET, "p/", allow_write=True)
        assert result["ok"] is False and result["failed_step"] == "PutObject"
        assert s3.get_object(Bucket=BUCKET, Key="p/fixed.txt")["Body"].read() == b"mine"
        assert result["leftover_key"] is None

    @mock_aws
    def test_failure_is_recorded(self):
        result = utils.test_s3_connectivity("no-such-bucket-zzz", "p/", allow_write=True)
        assert result["failed_step"] == "HeadBucket"
        assert any("HeadBucket" in f["scope"] for f in utils.get_recorded_failures())

"""Issue #327: --profile and --output-dir reach everything; unknown flags are errors."""

import json
import subprocess
import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import _resource_bundle as bundle  # noqa: E402
from smart_scan.executor import ScriptExecutor  # noqa: E402

import stratusscan  # noqa: E402
import utils  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_selection(monkeypatch):
    """No leaked profile / output selection between tests."""
    # main() writes these straight into os.environ; setenv-then-delenv makes
    # monkeypatch record the original (absent) state and remove them at teardown.
    for var in ("STRATUSSCAN_PROFILE", "STRATUSSCAN_OUTPUT_DIR"):
        monkeypatch.setenv(var, "x")
        monkeypatch.delenv(var)
    monkeypatch.setattr(utils, "_SCRIPT_ARGS", None)


@pytest.fixture
def gov_profile(tmp_path, monkeypatch):
    """A shared-config profile named govp whose region is GovCloud."""
    cfg = tmp_path / "config"
    cfg.write_text("[profile govp]\nregion = us-gov-west-1\n")
    creds = tmp_path / "credentials"
    creds.write_text("[govp]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = fake\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(creds))
    for var in ("AWS_PROFILE", "AWS_DEFAULT_REGION", "AWS_REGION"):
        monkeypatch.delenv(var, raising=False)
    return "govp"


class TestHeadlessRejectsUnknownFlags:
    @pytest.mark.parametrize("mode", [["--run-all"], ["--dry-run"], ["--org-scan", "--scan-role", "r"]])
    def test_unknown_flag_exits_2(self, monkeypatch, mode, capsys):
        monkeypatch.setattr(sys, "argv", ["stratusscan.py", *mode, "--bogus"])
        with patch.object(stratusscan, "_run_full_audit") as audit, pytest.raises(SystemExit) as e:
            stratusscan.main()
        assert e.value.code == 2
        audit.assert_not_called()
        assert "--bogus" in capsys.readouterr().err

    def test_profile_is_a_known_flag_and_selects_the_profile(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["stratusscan.py", "--run-all", "--profile", "prod"])
        with patch.object(stratusscan, "_run_full_audit") as audit:
            stratusscan.main()
        audit.assert_called_once()
        assert utils._selected_profile() == "prod"
        # And it reaches children.
        assert utils.child_env_with_selection({})["STRATUSSCAN_PROFILE"] == "prod"

    def test_menu_mode_still_starts_with_an_unknown_flag(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["stratusscan.py", "--bogus"])
        with patch.object(stratusscan, "navigate_menus") as menu:
            stratusscan.main()
        menu.assert_called_once()


class TestProfileFollowsEverywhere:
    def test_detect_partition_uses_the_selected_profile(self, gov_profile, monkeypatch):
        # No --profile: default resolution has no region, so commercial.
        assert utils.detect_partition() == "aws"
        monkeypatch.setenv("STRATUSSCAN_PROFILE", gov_profile)
        assert utils.detect_partition() == "aws-us-gov"

    def test_detect_partition_uses_script_args_profile(self, gov_profile, monkeypatch):
        monkeypatch.setattr(utils, "_SCRIPT_ARGS", types.SimpleNamespace(profile=gov_profile))
        assert utils.detect_partition() == "aws-us-gov"

    def test_client_uses_profile_and_fips_from_profile_region(self, gov_profile, monkeypatch):
        monkeypatch.setenv("STRATUSSCAN_PROFILE", gov_profile)
        client = utils.get_boto3_client("sts")
        assert client.meta.region_name == "us-gov-west-1"
        # botocore resolves GovCloud STS FIPS to the same host name, so assert the setting.
        assert client.meta.config.use_fips_endpoint is True

    def test_sts_for_assume_role_is_fips_when_profile_region_is_gov(self, gov_profile, monkeypatch):
        monkeypatch.setenv("STRATUSSCAN_PROFILE", gov_profile)
        utils._STS_CACHE.clear()
        sts = MagicMock()
        sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T",
                "Expiration": __import__("datetime").datetime(2999, 1, 1),
            }
        }
        caller = MagicMock(region_name="us-gov-west-1")
        caller.client.return_value = sts
        with patch.object(utils, "_base_session", return_value=caller):
            utils._assume_role_cached("arn:aws-us-gov:iam::123456789012:role/r")
        config = caller.client.call_args.kwargs["config"]
        assert config is not None and config.use_fips_endpoint is True
        utils._STS_CACHE.clear()


class TestChildInheritance:
    def test_output_dir_env_is_honored(self, tmp_path, monkeypatch):
        target = tmp_path / "out"
        monkeypatch.setenv("STRATUSSCAN_OUTPUT_DIR", str(target))
        assert utils.get_output_dir() == target

    def test_child_env_carries_profile_and_absolute_output_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            utils, "_SCRIPT_ARGS", types.SimpleNamespace(profile="p1", output_dir="rel-out")
        )
        env = utils.child_env_with_selection({})
        assert env["STRATUSSCAN_PROFILE"] == "p1"
        assert Path(env["STRATUSSCAN_OUTPUT_DIR"]).is_absolute()
        assert env["STRATUSSCAN_OUTPUT_DIR"].endswith("rel-out")

    def test_default_selection_adds_nothing(self):
        env = utils.child_env_with_selection({})
        assert "STRATUSSCAN_PROFILE" not in env and "STRATUSSCAN_OUTPUT_DIR" not in env

    def test_bundle_children_inherit_profile_and_output_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            utils, "_SCRIPT_ARGS", types.SimpleNamespace(profile="p1", output_dir=str(tmp_path))
        )
        script = tmp_path / "x_export.py"
        script.write_text("")
        seen = {}

        def fake_run(cmd, env, timeout, start_time):
            seen.update(env)
            return types.SimpleNamespace(returncode=0)

        with patch.object(utils, "run_subprocess_with_progress", side_effect=fake_run):
            bundle.run_script("X", script, ["us-east-1"], tmp_path, 1, 1)
        assert seen["STRATUSSCAN_PROFILE"] == "p1"
        assert seen["STRATUSSCAN_OUTPUT_DIR"] == str(tmp_path.resolve())

    def test_smart_scan_children_inherit_profile_and_output_dir(self, tmp_path, monkeypatch):
        monkeypatch.setattr(
            utils, "_SCRIPT_ARGS", types.SimpleNamespace(profile="p1", output_dir=str(tmp_path))
        )
        script = tmp_path / "x_export.py"
        script.write_text("")
        seen = {}

        def fake_child(cmd, env=None, **kw):
            seen.update(env or {})
            return types.SimpleNamespace(returncode=0, timed_out=False)

        ex = ScriptExecutor({"x_export.py"}, scripts_dir=str(tmp_path), show_output=False)
        with patch.object(utils, "run_child_process", side_effect=fake_child):
            ex._execute_script(script)
        assert seen["STRATUSSCAN_PROFILE"] == "p1"
        assert seen["STRATUSSCAN_OUTPUT_DIR"] == str(tmp_path.resolve())


class TestExportersAcceptSharedFlags:
    @pytest.mark.parametrize("script", ["s3_export.py", "services_in_use_export.py"])
    def test_help_lists_shared_and_own_flags_in_one_parser(self, script):
        out = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script), "--help"],
            capture_output=True, text=True, timeout=120, cwd=str(ROOT),
        )
        assert out.returncode == 0, out.stderr
        for flag in ("--regions", "--profile", "--output-dir"):
            assert flag in out.stdout
        own = "--format" if script == "s3_export.py" else "--smart-scan"
        assert own in out.stdout

    def test_extra_arguments_parse_together_with_shared_flags(self, monkeypatch):
        monkeypatch.setattr(
            sys, "argv", ["x", "--regions", "us-east-1", "--profile", "p", "--skip-size"]
        )
        args = utils.parse_script_args(
            "d", extra_arguments=lambda p: p.add_argument("--skip-size", action="store_true")
        )
        assert args.skip_size and args.profile == "p" and args.regions == "us-east-1"


class TestDryRunValidatesConfig:
    def _config(self, tmp_path, monkeypatch, content):
        path = tmp_path / "config.json"
        path.write_text(content)
        monkeypatch.setattr(utils, "_config_path", lambda: path)

    def test_malformed_json_is_reported(self, tmp_path, monkeypatch):
        self._config(tmp_path, monkeypatch, "{not json")
        assert utils.check_config_file()

    def test_bad_region_is_reported(self, tmp_path, monkeypatch):
        self._config(tmp_path, monkeypatch, json.dumps({"default_regions": ["mars-1"]}))
        assert "mars-1" in utils.check_config_file()[0]

    def test_valid_config_has_no_problems(self, tmp_path, monkeypatch):
        self._config(tmp_path, monkeypatch, json.dumps({"default_regions": ["us-east-1"]}))
        assert utils.check_config_file() == []

    def test_dry_run_exits_1_on_invalid_config(self, tmp_path, monkeypatch):
        self._config(tmp_path, monkeypatch, "{not json")
        with patch.object(utils, "validate_aws_credentials", return_value=(True, "123456789012", None)), \
             patch.object(utils, "detect_partition", return_value="aws"), \
             pytest.raises(SystemExit) as e:
            stratusscan._run_dry_run()
        assert e.value.code == 1

    def test_dry_run_exits_0_on_valid_config(self, tmp_path, monkeypatch):
        self._config(tmp_path, monkeypatch, json.dumps({"default_regions": ["us-east-1"]}))
        with patch.object(utils, "validate_aws_credentials", return_value=(True, "123456789012", None)), \
             patch.object(utils, "detect_partition", return_value="aws"), \
             pytest.raises(SystemExit) as e:
            stratusscan._run_dry_run()
        assert e.value.code == 0

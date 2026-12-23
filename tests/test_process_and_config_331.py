"""
Regression tests for #331: real child deadline, one service-enable config key,
utils loggers reaching the stratusscan file handler, discovery worker config,
and S3 --skip-size.
"""

import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

import utils

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

PY = sys.executable


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A killed grandchild whose parent is gone is reaped by init; allow a beat.
    for _ in range(20):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        time.sleep(0.1)
    return True


# --------------------------------------------------------------------------
# Child deadline
# --------------------------------------------------------------------------


class TestChildDeadline:
    def test_sleeping_child_is_killed_at_deadline(self):
        t0 = time.monotonic()
        res = utils.run_child_process([PY, "-c", "import time; time.sleep(60)"], timeout=1)
        assert time.monotonic() - t0 < 8
        assert res.timed_out is True
        assert res.returncode == utils.CHILD_TIMEOUT_RETURNCODE != 0
        assert res.ok is False

    @pytest.mark.skipif(os.name == "nt", reason="process groups are POSIX")
    def test_child_holding_stdout_and_grandchild_are_killed(self):
        # The child prints a grandchild's pid, then hangs; the grandchild
        # inherits stdout, so the pipe stays open after the child dies.
        code = (
            "import subprocess, sys, time\n"
            "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "print(g.pid, flush=True)\n"
            "time.sleep(60)\n"
        )
        lines: list = []
        t0 = time.monotonic()
        res = utils.run_child_process(
            [PY, "-c", code], timeout=2, stdout_handler=lines.append, merge_stderr=True
        )
        assert time.monotonic() - t0 < 10
        assert res.timed_out
        grandchild = int(lines[0])
        assert not _alive(grandchild), "grandchild survived the deadline"

    def test_streaming_child_that_hangs_after_output_times_out(self):
        code = "import sys, time; print('hello', flush=True); time.sleep(60)"
        seen: list = []
        t0 = time.monotonic()
        res = utils.run_child_process(
            [PY, "-c", code], timeout=1, stdout_handler=seen.append, merge_stderr=True
        )
        assert time.monotonic() - t0 < 8
        assert res.timed_out and seen == ["hello\n"]

    def test_exit_codes_pass_through(self):
        # 10 / 11 are the exporters' menu navigation signals.
        for code in (0, 1, 10, 11):
            res = utils.run_child_process([PY, "-c", f"import sys; sys.exit({code})"], timeout=20)
            assert res.returncode == code and not res.timed_out
        assert utils.run_child_process([PY, "-c", "pass"], timeout=20).ok

    def test_progress_wrapper_raises_timeout_on_silent_child(self):
        # Before #331 the deadline started only after stdout closed.
        t0 = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            utils.run_subprocess_with_progress(
                [PY, "-c", "import time; print('x', flush=True); time.sleep(60)"],
                env=os.environ.copy(),
                timeout=1,
                start_time=time.time(),
            )
        assert time.monotonic() - t0 < 8

    def test_smart_scan_executor_enforces_deadline(self, tmp_path, monkeypatch):
        import importlib.util

        # Loaded by path: the root smart_scan.py module shadows the scripts/
        # smart_scan package once an exporter test has imported it.
        spec = importlib.util.spec_from_file_location(
            "executor_331", Path(__file__).parent.parent / "scripts" / "smart_scan" / "executor.py"
        )
        ex = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ex)

        script = tmp_path / "hang_export.py"
        script.write_text("import time\nprint('start', flush=True)\ntime.sleep(60)\n")
        monkeypatch.setattr(ex, "SCRIPT_TIMEOUT_SECONDS", 1)
        runner = ex.ScriptExecutor(
            {"hang_export.py"}, scripts_dir=tmp_path, python_executable=PY, show_output=False
        )
        t0 = time.monotonic()
        result = runner._execute_script(script)
        assert time.monotonic() - t0 < 10
        assert result.success is False
        assert result.return_code == -1
        assert "timed out" in (result.error_message or "")

    def test_execute_script_reports_timeout_as_failure_and_keeps_nav_codes(self, monkeypatch):
        import stratusscan

        root = Path(stratusscan.__file__).resolve().parent
        target = root / "scripts" / "ec2_export.py"
        monkeypatch.setattr(stratusscan, "clear_screen", lambda: None)

        def fake(rc, timed_out):
            return lambda *a, **kw: utils.ChildResult(rc, timed_out, 0.0)

        monkeypatch.setattr(utils, "run_child_process", fake(-1, True))
        assert stratusscan.execute_script(target) is False
        monkeypatch.setattr(utils, "run_child_process", fake(10, False))
        with pytest.raises(stratusscan.BackSignal):
            stratusscan.execute_script(target)
        monkeypatch.setattr(utils, "run_child_process", fake(11, False))
        with pytest.raises(stratusscan.ExitToMainSignal):
            stratusscan.execute_script(target)

    def test_interactive_call_sites_keep_the_terminal(self, monkeypatch):
        import stratusscan

        root = Path(stratusscan.__file__).resolve().parent
        seen: list = []

        def spy(cmd, *a, **kw):
            seen.append(kw)
            return utils.ChildResult(0, False, 0.0)

        monkeypatch.setattr(utils, "run_child_process", spy)
        monkeypatch.setattr(stratusscan, "clear_screen", lambda: None)
        assert stratusscan.execute_script(root / "scripts" / "ec2_export.py") is True
        assert seen[-1].get("new_session") is False

        # Smart-scan resume from the interrupted-scan prompt.
        monkeypatch.setattr(utils, "get_interrupted_sessions", lambda: [
            {"scan_type": "smart-scan", "_path": "p", "label": "l", "results": [], "planned": []}
        ])
        monkeypatch.setattr(utils, "prompt_menu", lambda *a, **k: 1, raising=False)
        monkeypatch.setattr("builtins.input", lambda *a: "")
        stratusscan._startup_interrupted_check()
        assert len(seen) == 2, "smart-scan resume did not launch"
        assert seen[-1].get("new_session") is False and seen[-1].get("timeout") is None

    def test_new_session_flag_controls_popen_kwargs(self, monkeypatch):
        captured: list = []
        real = subprocess.Popen

        def spy(*a, **kw):
            captured.append(kw)
            return real(*a, **kw)

        monkeypatch.setattr(utils.subprocess, "Popen", spy)
        utils.run_child_process([PY, "-c", "pass"], timeout=20, new_session=False)
        utils.run_child_process([PY, "-c", "pass"], timeout=20)
        assert "start_new_session" not in captured[0] and "creationflags" not in captured[0]
        assert captured[1].get("start_new_session") is True or "creationflags" in captured[1]

    def test_same_session_child_is_killed_at_deadline(self):
        t0 = time.monotonic()
        res = utils.run_child_process(
            [PY, "-c", "import time; time.sleep(60)"], timeout=1, new_session=False
        )
        assert time.monotonic() - t0 < 8
        assert res.timed_out and res.returncode == utils.CHILD_TIMEOUT_RETURNCODE

    def test_no_raw_subprocess_launch_of_exporters_left(self):
        root = Path(__file__).parent.parent
        for rel in ("stratusscan.py", "scripts/smart_scan/executor.py", "scripts/_resource_bundle.py"):
            src = (root / rel).read_text()
            assert "subprocess.run(" not in src and "subprocess.Popen(" not in src, rel


# --------------------------------------------------------------------------
# Service enablement config
# --------------------------------------------------------------------------


@pytest.fixture
def cfg(monkeypatch):
    def _set(data):
        monkeypatch.setattr(utils, "CONFIG_DATA", data)
        monkeypatch.setattr(utils, "ACCOUNT_MAPPINGS", {})
        monkeypatch.setattr(utils, "_CONFIG_LOADED", True)

    return _set


class TestServiceEnablement:
    def test_enabled_services_false_disables(self, cfg):
        cfg({"enabled_services": {"trusted_advisor": {"enabled": False, "note": "no support plan"}}})
        assert utils.is_service_enabled("trusted_advisor") is False
        assert utils.is_service_enabled("trustedadvisor") is False
        assert utils.get_service_disability_reason("trustedadvisor") == "no support plan"
        assert utils.is_service_available_in_partition("trustedadvisor", "aws") is False

    def test_template_default_leaves_service_enabled(self, cfg):
        cfg({"enabled_services": {"trusted_advisor": {"enabled": True}}})
        assert utils.is_service_enabled("trusted_advisor") is True
        assert utils.get_service_disability_reason("trustedadvisor") is None
        assert utils.is_service_available_in_partition("trustedadvisor", "aws") is True

    def test_cost_explorer_key_matches_ce(self, cfg):
        cfg({"enabled_services": {"cost_explorer": {"enabled": False}}})
        assert utils.is_service_available_in_partition("ce", "aws") is False

    def test_legacy_disabled_services_still_honored(self, cfg):
        cfg({"disabled_services": {"ce": {"reason": "blocked"}}})
        assert utils.is_service_enabled("ce") is False
        assert utils.get_service_disability_reason("ce") == "blocked"

    def test_unlisted_service_is_enabled(self, cfg):
        cfg({"enabled_services": {"trusted_advisor": {"enabled": False}}})
        assert utils.is_service_enabled("ec2") is True

    def test_shipped_template_key_is_the_one_read(self):
        import json

        template = json.loads((Path(__file__).parent.parent / "config-template.json").read_text())
        assert "enabled_services" in template and "disabled_services" not in template


# --------------------------------------------------------------------------
# Logging reaches the file handler
# --------------------------------------------------------------------------


class TestLoggerPropagation:
    def test_utils_warnings_reach_stratusscan_handler(self, cfg, tmp_path):
        cfg({"enabled_services": {"ce": {"enabled": False}}})
        log_file = tmp_path / "run.log"
        handler = logging.FileHandler(log_file, encoding="utf-8")
        handler.setLevel(logging.DEBUG)
        root = logging.getLogger("stratusscan")
        old_level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(handler)
        try:
            utils.is_service_available_in_partition("ce", "aws")
            handler.flush()
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
            handler.close()
        assert "disabled in config.json" in log_file.read_text()

    @pytest.mark.parametrize("rel", ["utils.py", "pricing_feed.py", "scripts/smart_scan/mapping.py"])
    def test_no_logger_named_outside_stratusscan_tree(self, rel):
        src = (Path(__file__).parent.parent / rel).read_text()
        assert "getLogger(__name__)" not in src


# --------------------------------------------------------------------------
# Discovery worker count and S3 --skip-size
# --------------------------------------------------------------------------


class TestDiscoveryWorkers:
    def test_reads_nested_concurrent_scanning(self, cfg):
        import services_in_use_export as siu

        cfg({"advanced_settings": {"concurrent_scanning": {"enabled": True, "max_workers": 1}}})
        assert siu._discovery_max_workers() == 1
        cfg({"advanced_settings": {"concurrent_scanning": {"max_workers": 7}}})
        assert siu._discovery_max_workers() == 7
        cfg({"advanced_settings": {"concurrent_scanning": {"enabled": False, "max_workers": 7}}})
        assert siu._discovery_max_workers() == 1
        cfg({})
        assert siu._discovery_max_workers() == 3


class TestS3SkipSize:
    def test_skip_size_makes_no_metric_calls(self, monkeypatch):
        import s3_export

        def boom(*a, **kw):
            raise AssertionError("size/count metric call made under --skip-size")

        monkeypatch.setattr(s3_export, "get_bucket_object_count", boom)
        monkeypatch.setattr(utils, "get_account_name_formatted", lambda _a: "acct")
        row = s3_export._build_bucket_row(
            {"Name": "b", "CreationDate": "x"}, "us-east-1", {}, 0.023, "1", skip_size=True
        )
        assert row["Size (MB)"] == "N/A" and row["Object Count"] == "N/A"
        assert "skip-size" in row["Size Source"]

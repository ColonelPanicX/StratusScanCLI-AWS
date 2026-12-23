"""#337: every exporter write path redacts secrets; iam_export has no reload.

The AST test is the guard: an exporter function that writes a file by any route
other than the utils.save_* helpers must also call a redaction helper.
"""

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import utils  # noqa: E402

REDACTORS = {"redact_frame", "redact_worksheet", "redact_sensitive_text", "sanitize_for_export"}
SINK_ATTRS = {"to_csv", "to_excel", "write_text", "write_bytes", "to_json"}
SECRET = "db_password=hunter2hunter2"


def _sink(call: ast.Call):
    f = call.func
    if isinstance(f, ast.Attribute):
        if f.attr in SINK_ATTRS:
            return f.attr
        # wb.save(...) but not utils.save_*; zipfile writes archive existing files
        if f.attr == "save" and not (isinstance(f.value, ast.Name) and f.value.id == "utils"):
            return "save"
        if f.attr == "ExcelWriter":
            return "ExcelWriter"
    if isinstance(f, ast.Name) and f.id == "open":
        mode = ""
        if len(call.args) > 1 and isinstance(call.args[1], ast.Constant):
            mode = str(call.args[1].value)
        for kw in call.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                mode = str(kw.value.value)
        if any(c in mode for c in "wax"):
            return "open(write)"
    return None


def _calls_redactor(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in REDACTORS:
                return True
    return False


def _violations():
    out = []
    for path in sorted((ROOT / "scripts").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            sinks = [(c.lineno, _sink(c)) for c in ast.walk(fn)
                     if isinstance(c, ast.Call) and _sink(c)]
            if sinks and not _calls_redactor(fn):
                out.append(f"{path.name}:{fn.name} writes via {sinks[0][1]} (line {sinks[0][0]}) without redaction")
    return out


def test_no_exporter_writes_outside_helpers_without_redaction():
    assert not _violations(), "\n".join(_violations())


def test_guard_detects_unredacted_writer(tmp_path, monkeypatch):
    src = "def f(wb):\n    wb.save('x.xlsx')\n"
    fn = ast.parse(src).body[0]
    assert any(_sink(c) for c in ast.walk(fn) if isinstance(c, ast.Call))
    assert not _calls_redactor(fn)


def test_redact_worksheet_masks_text_cells():
    from openpyxl import Workbook
    ws = Workbook().active
    ws.append(["Reason", SECRET])
    ws.append(["Count", 5])
    assert utils.redact_worksheet(ws) == 1
    assert "hunter2" not in ws["B1"].value
    assert ws["B2"].value == 5


def test_billing_workbooks_are_redacted(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "scripts"))
    import billing_export
    from openpyxl import load_workbook
    monkeypatch.delenv("STRATUSSCAN_RUN_MANIFEST", raising=False)
    monkeypatch.setattr(utils, "get_output_filepath", lambda n: tmp_path / n)
    monkeypatch.setattr(utils, "deliver_output", lambda p: p)
    path = billing_export.write_skip_marker("ACME", billing_export.SKIP_MARKER_SUFFIX,
                                            [("Error Message", SECRET)])
    wb = load_workbook(path)
    values = [c.value for r in wb.active.iter_rows() for c in r]
    assert not any("hunter2" in str(v) for v in values)
    assert any(utils.REDACTION_MASK in str(v) for v in values)


def test_csv_fallbacks_redact():
    for name in ("rds_export.py", "s3_export.py"):
        src = (ROOT / "scripts" / name).read_text(encoding="utf-8")
        assert "redact_frame" in src, name


def test_iam_export_has_no_post_save_reload():
    src = (ROOT / "scripts" / "iam_export.py").read_text(encoding="utf-8")
    assert "load_workbook" not in src
    assert "Could not post-process workbook" not in src

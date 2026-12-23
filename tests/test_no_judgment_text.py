"""North Star (report only, never judge): no exporter writes advice or warning
text into a workbook. Source-level check over scripts/ and utils.py (#332)."""

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent
# Strings that become cell text: 'Details'/'Metric'/'Note'-style dict values.
_CELL_TEXT = re.compile(
    r"""['"](?:Details?|Metric|Notes?|Recommendation|Collection Note)['"]\s*:\s*(.+)"""
)
_BANNED = re.compile(r"consider|review|SECURITY:|⚠|recommend", re.IGNORECASE)
# Smart Scan's internal routing sheet is not a judgment about AWS resources.
_ALLOWED_FILES = {"services_in_use_export.py"}


def _sources():
    return [p for p in sorted((ROOT / "scripts").glob("*.py")) if p.name not in _ALLOWED_FILES]


def test_no_advice_in_summary_cells():
    hits = []
    for path in _sources():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = _CELL_TEXT.search(line)
            if m and _BANNED.search(m.group(1)):
                hits.append(f"{path.name}:{n}: {line.strip()}")
    assert not hits, "advice/warning text in cells:\n" + "\n".join(hits)


def test_no_warning_glyph_anywhere_in_exporters():
    hits = [p.name for p in _sources() if "⚠" in p.read_text(encoding="utf-8")]
    assert not hits, f"warning glyph in exporters: {hits}"

"""Regression guard (#339): every project module must parse and import on Python 3.9.

CloudShell ships Python 3.9, so the floor is 3.9. Two checks run on any interpreter:

1. Grammar: ``ast.parse(feature_version=(3, 9))`` rejects ``match``, parenthesized
   context managers and other 3.10+ syntax.
2. PEP 604 unions (``X | Y``) in annotations that Python evaluates at definition time
   (signatures, class-level fields) fail on 3.9 unless the module has
   ``from __future__ import annotations``. Local-variable annotations are never
   evaluated, so they are not flagged.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".claude", ".venv", "venv", "build", "dist", "htmlcov", "node_modules"}


def _project_files() -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "*.py"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.split()
        files = [ROOT / p for p in out]
    except (OSError, subprocess.CalledProcessError):
        files = [p for p in ROOT.rglob("*.py") if not SKIP_DIRS & set(p.relative_to(ROOT).parts)]
    return sorted(p for p in files if p.is_file())


FILES = _project_files()


def _ids(paths: list[Path]) -> list[str]:
    return [str(p.relative_to(ROOT)) for p in paths]


def _has_bitor(node: ast.AST) -> bool:
    return any(isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr) for n in ast.walk(node))


def _evaluated_annotations(tree: ast.Module) -> list[tuple[int, ast.AST]]:
    """Annotations evaluated at runtime: function signatures and module/class-level fields."""
    found: list[tuple[int, ast.AST]] = []

    def visit(node: ast.AST, in_function: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = child.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg]:
                    if arg is not None and arg.annotation is not None:
                        found.append((arg.annotation.lineno, arg.annotation))
                if child.returns is not None:
                    found.append((child.returns.lineno, child.returns))
                visit(child, True)
            elif isinstance(child, ast.AnnAssign):
                if not in_function:
                    found.append((child.annotation.lineno, child.annotation))
            else:
                visit(child, in_function)

    visit(tree, False)
    return found


@pytest.mark.parametrize("path", FILES, ids=_ids(FILES))
def test_grammar_is_python39(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    try:
        ast.parse(source, filename=str(path), feature_version=(3, 9))
    except SyntaxError as exc:
        pytest.fail(f"{path.relative_to(ROOT)}:{exc.lineno} not valid on Python 3.9: {exc.msg}")


@pytest.mark.parametrize("path", FILES, ids=_ids(FILES))
def test_no_runtime_pep604_annotations(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    has_future = any(
        isinstance(n, ast.ImportFrom)
        and n.module == "__future__"
        and any(a.name == "annotations" for a in n.names)
        for n in tree.body
    )
    if has_future:
        return
    bad = [line for line, ann in _evaluated_annotations(tree) if _has_bitor(ann)]
    assert not bad, (
        f"{path.relative_to(ROOT)} uses 'X | Y' in annotations at lines {bad} without "
        "'from __future__ import annotations'; this raises TypeError on Python 3.9"
    )

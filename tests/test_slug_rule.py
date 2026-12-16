"""The vendor and manufacturer slug rule has one definition, so its callers cannot drift apart."""

import ast
import pathlib

_CORE = pathlib.Path(__file__).resolve().parent.parent / "core"
_OWNER = _CORE / "normalization.py"


def _slug_substitutions(path):
    r"""Yield the line of each ``re.sub``/``re_sub`` call whose pattern is ``\W+``."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        pattern = node.args[0]
        if name in {"sub", "re_sub"} and isinstance(pattern, ast.Constant) and pattern.value == r"\W+":
            yield node.lineno


def test_only_normalization_defines_the_slug_rule():
    """A second copy drifted once (casefold against lower), so vendor filters missed their folders."""
    copies = [
        f"{path.relative_to(_CORE.parent)}:{line}"
        for path in sorted(_CORE.rglob("*.py"))
        if path != _OWNER
        for line in _slug_substitutions(path)
    ]
    assert not copies, f"use core.normalization.slugify instead of a local copy: {copies}"

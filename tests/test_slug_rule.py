"""The vendor and manufacturer slug rule has one definition, so its callers cannot drift apart."""

import ast
import pathlib

_CORE = pathlib.Path(__file__).resolve().parent.parent / "core"
_OWNER = _CORE / "normalization.py"
_SLUG_PATTERNS = {r"\W+", r"[^a-z0-9]+"}


def _slug_substitutions(path):
    r"""Yield the line of each ``re.sub``/``re_sub`` call whose pattern is a slug rule (``\W+`` or ``[^a-z0-9]+``)."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        pattern = node.args[0]
        if name in {"sub", "re_sub"} and isinstance(pattern, ast.Constant) and pattern.value in _SLUG_PATTERNS:
            yield node.lineno


def test_only_normalization_defines_the_slug_rule():
    """Copies drifted twice (casefold against lower, and an export rule), so lookups missed their vendor."""
    copies = [
        f"{path.relative_to(_CORE.parent)}:{line}"
        for path in sorted(_CORE.rglob("*.py"))
        if path != _OWNER
        for line in _slug_substitutions(path)
    ]
    assert not copies, f"use core.normalization.slugify instead of a local copy: {copies}"

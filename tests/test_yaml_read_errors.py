"""One definition says how reading a YAML file can fail, so no reader catches only part of it."""

import ast
import pathlib

_CORE = pathlib.Path(__file__).resolve().parent.parent / "core"
_OWNER = _CORE / "errors.py"


def _yaml_error_names(path):
    """Yield the line of each ``yaml.YAMLError`` reference or import."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if (isinstance(node, ast.Attribute) and node.attr == "YAMLError") or (
            isinstance(node, ast.ImportFrom) and any(alias.name == "YAMLError" for alias in node.names)
        ):
            yield node.lineno


def test_only_errors_names_the_yaml_read_failures():
    """Four readers caught YAMLError and OSError only, so invalid UTF-8 or an impossible date ended the run."""
    copies = [
        f"{path.relative_to(_CORE.parent)}:{line}"
        for path in sorted(_CORE.rglob("*.py"))
        if path != _OWNER
        for line in _yaml_error_names(path)
    ]
    assert not copies, f"catch core.errors.YAML_READ_ERRORS instead of a local list: {copies}"

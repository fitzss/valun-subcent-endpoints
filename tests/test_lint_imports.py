"""Regression checks for the offline source scanner."""

import ast
from pathlib import Path

import pytest

from scripts.anti_custody_lint import packages, scan


def test_nested_imports_match_full_walk():
    text = """
import os, sys as system
class Example:
    def method(self, obj):
        try:
            with obj:
                from .helpers import name
        except* ValueError:
            import collections
        else:
            import re
        finally:
            from . import other
        match obj:
            case [first, *rest] if first:
                for item in rest:
                    if item:
                        import pathlib
"""
    expected = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            expected.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            expected.append(node.module or "")
    assert list(packages(Path("example.py"), text)) == expected


def test_dynamic_import_and_syntax_errors_still_checked():
    path = Path("example.py")
    text = "load = lambda: __import__(" + "'flask')"
    assert "prohibited package" in list(scan(path, text))
    with pytest.raises(SyntaxError):
        list(packages(path, "if True:\n"))

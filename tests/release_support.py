"""Shared helpers for the release-hardening test suites.

Loads the release tooling under ``scripts/`` by absolute path so the tests do not
depend on the current working directory or on scripts/ being importable.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"


def load_script(module_name: str) -> ModuleType:
    """Import a module from scripts/ by file path."""
    path = SCRIPTS_DIR / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(f"ctal_release_{module_name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

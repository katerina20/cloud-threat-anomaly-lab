"""Guard: production dashboard source must not use deprecated Streamlit params.

The declared minimum Streamlit version (>=1.51) defines the supported API. Chart
and layout calls use ``width="stretch"`` rather than the removed
``use_container_width``. This test fails if the deprecated parameter reappears in
any production dashboard source file, so a regression cannot slip in.
"""

from __future__ import annotations

import unittest
from pathlib import Path

DASHBOARD_SRC = Path(__file__).resolve().parent.parent / "src" / "ctal" / "dashboard"

DEPRECATED_PARAM = "use_container_width"


class DeprecatedStreamlitParamTests(unittest.TestCase):
    def test_dashboard_package_exists(self) -> None:
        self.assertTrue(DASHBOARD_SRC.is_dir(), DASHBOARD_SRC)

    def test_no_production_source_uses_use_container_width(self) -> None:
        offenders: list[str] = []
        python_files = sorted(DASHBOARD_SRC.rglob("*.py"))
        self.assertTrue(python_files, "no dashboard source files found")
        for path in python_files:
            if DEPRECATED_PARAM in path.read_text(encoding="utf-8"):
                offenders.append(str(path.relative_to(DASHBOARD_SRC.parent.parent.parent)))
        self.assertEqual(
            offenders,
            [],
            f"{DEPRECATED_PARAM!r} found in production dashboard source: {offenders}",
        )


if __name__ == "__main__":
    unittest.main()

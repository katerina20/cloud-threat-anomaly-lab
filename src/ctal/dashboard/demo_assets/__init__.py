"""Packaged, byte-identical copies of the committed demo artifacts.

These files ship inside the wheel so ``ctal dashboard --demo`` works when CTAL is
installed outside the repository. They are copies of the canonical top-level
``datasets/`` and ``reports/`` files; keep them synchronized with
``scripts/sync_demo_assets.py`` (a release test fails if they drift).
"""

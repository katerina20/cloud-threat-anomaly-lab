"""Synchronize packaged demo resources with the canonical committed artifacts.

The repository keeps two copies of the demo artifacts:

* the canonical top-level ``datasets/`` and ``reports/`` files, kept for human
  review and used by the CLI; and
* byte-identical packaged copies under
  ``src/ctal/dashboard/demo_assets/`` that ship inside the wheel so
  ``ctal dashboard --demo`` works when installed outside the repository.

This script copies the canonical files into the packaged location so the two
never drift. It is the *only* sanctioned way to update the packaged copies.
``tests/test_release_demo_assets.py`` fails if the copies are out of sync, and
``scripts/validate_release.py`` checks the same invariant.

Run from the repository root:

    python scripts/sync_demo_assets.py            # copy canonical -> packaged
    python scripts/sync_demo_assets.py --check    # verify only, non-zero on drift
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running straight from a source checkout without installation.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = _REPO_ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from ctal.dashboard.demo import DEMO_ARTIFACTS, packaged_demo_assets_dir  # noqa: E402


def _canonical_path(relative: str) -> Path:
    return _REPO_ROOT / relative


def _packaged_path(relative: str) -> Path:
    return packaged_demo_assets_dir() / relative


def check() -> list[str]:
    """Return the list of artifacts whose packaged copy differs or is missing."""
    drifted: list[str] = []
    for relative in DEMO_ARTIFACTS:
        canonical = _canonical_path(relative)
        packaged = _packaged_path(relative)
        if not canonical.is_file():
            drifted.append(f"{relative}: canonical file missing")
            continue
        if not packaged.is_file():
            drifted.append(f"{relative}: packaged copy missing")
            continue
        if canonical.read_bytes() != packaged.read_bytes():
            drifted.append(f"{relative}: packaged copy differs from canonical")
    return drifted


def sync() -> list[str]:
    """Copy every canonical artifact into the packaged location; return copied."""
    copied: list[str] = []
    for relative in DEMO_ARTIFACTS:
        canonical = _canonical_path(relative)
        if not canonical.is_file():
            raise FileNotFoundError(f"canonical demo artifact missing: {relative}")
        packaged = _packaged_path(relative)
        packaged.parent.mkdir(parents=True, exist_ok=True)
        data = canonical.read_bytes()
        if not packaged.is_file() or packaged.read_bytes() != data:
            # Preserve exact bytes (LF line endings) so hashes stay identical.
            packaged.write_bytes(data)
            copied.append(relative)
    return copied


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify packaged copies match canonical without writing; exit 1 on drift.",
    )
    args = parser.parse_args()

    if args.check:
        drift = check()
        if drift:
            print("Packaged demo resources are OUT OF SYNC:")
            for item in drift:
                print(f"  - {item}")
            print("Run: python scripts/sync_demo_assets.py")
            return 1
        print(f"Packaged demo resources are in sync ({len(DEMO_ARTIFACTS)} artifacts).")
        return 0

    copied = sync()
    if copied:
        print(f"Synced {len(copied)} packaged demo artifact(s):")
        for item in copied:
            print(f"  - {item}")
    else:
        print("Packaged demo resources already in sync; nothing to do.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

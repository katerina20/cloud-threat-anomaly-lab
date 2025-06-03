"""Smoke test for the developer-facing release validation script."""

from __future__ import annotations

import unittest

from release_support import load_script

validate = load_script("validate_release")


class ValidationStageTests(unittest.TestCase):
    """Each core stage passes on the committed tree (build stages excluded)."""

    def test_version_consistency_stage(self) -> None:
        ok, detail = validate.check_version_consistency()
        self.assertTrue(ok, detail)

    def test_required_files_stage(self) -> None:
        ok, detail = validate.check_required_files()
        self.assertTrue(ok, detail)

    def test_artifact_manifest_stage(self) -> None:
        ok, detail = validate.check_artifact_manifest()
        self.assertTrue(ok, detail)

    def test_packaged_demo_assets_stage(self) -> None:
        ok, detail = validate.check_packaged_demo_assets()
        self.assertTrue(ok, detail)

    def test_reports_valid_stage(self) -> None:
        ok, detail = validate.check_reports_valid()
        self.assertTrue(ok, detail)

    def test_no_tracked_models_stage(self) -> None:
        ok, detail = validate.check_no_tracked_models()
        self.assertTrue(ok, detail)


if __name__ == "__main__":
    unittest.main()

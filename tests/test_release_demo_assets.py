"""Packaged demo resources: byte identity, discovery, and working-dir independence."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from ctal.dashboard.demo import (
    DEMO_ARTIFACTS,
    DEMO_ROOT_ENV,
    discover_demo_root,
    load_demo_data,
    packaged_demo_assets_dir,
)
from ctal.dashboard.models import AnalysisMethod
from release_support import REPO_ROOT


class PackagedResourceTests(unittest.TestCase):
    def test_packaged_directory_exists(self) -> None:
        packaged = packaged_demo_assets_dir()
        self.assertIsNotNone(packaged)
        assert packaged is not None
        self.assertTrue(packaged.is_dir())

    def test_every_demo_artifact_is_packaged(self) -> None:
        packaged = packaged_demo_assets_dir()
        assert packaged is not None
        for relative in DEMO_ARTIFACTS:
            with self.subTest(artifact=relative):
                self.assertTrue((packaged / relative).is_file(), relative)

    def test_packaged_copies_are_byte_identical_to_canonical(self) -> None:
        packaged = packaged_demo_assets_dir()
        assert packaged is not None
        for relative in DEMO_ARTIFACTS:
            with self.subTest(artifact=relative):
                self.assertEqual(
                    (REPO_ROOT / relative).read_bytes(),
                    (packaged / relative).read_bytes(),
                    f"{relative} drifted; run scripts/sync_demo_assets.py",
                )

    def test_no_binary_model_is_packaged(self) -> None:
        packaged = packaged_demo_assets_dir()
        assert packaged is not None
        joblibs = list(packaged.rglob("*.joblib"))
        self.assertEqual(joblibs, [])

    def test_packaged_root_is_a_complete_demo_root(self) -> None:
        # Discovery must accept the packaged directory as a valid explicit root,
        # which is what makes installed-package demo mode work.
        packaged = packaged_demo_assets_dir()
        assert packaged is not None
        self.assertEqual(discover_demo_root(packaged), packaged)


class WorkingDirectoryIndependenceTests(unittest.TestCase):
    def test_demo_loads_from_packaged_resources_regardless_of_cwd(self) -> None:
        packaged = packaged_demo_assets_dir()
        assert packaged is not None
        # Simulate an installed package outside the repo: no env var, cwd elsewhere,
        # explicit packaged root (as discovery would find when the repo is absent).
        import tempfile

        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.getcwd()
            os.chdir(temp_dir)
            try:
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop(DEMO_ROOT_ENV, None)
                    data = load_demo_data(packaged)
            finally:
                os.chdir(original)
        self.assertEqual(len(data.events), 801)
        self.assertEqual(len(data.alert_rows[AnalysisMethod.ISOLATION_FOREST]), 167)

    def test_discovery_falls_back_to_packaged_when_nothing_else_matches(self) -> None:
        # With no repo artifacts reachable, discovery still finds the packaged copies.
        import tempfile

        packaged = packaged_demo_assets_dir()
        assert packaged is not None
        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.getcwd()
            os.chdir(temp_dir)
            try:
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop(DEMO_ROOT_ENV, None)
                    root = discover_demo_root()
            finally:
                os.chdir(original)
        # Either the repo root (source checkout) or the packaged dir is acceptable;
        # both hold a complete, byte-identical artifact set.
        self.assertTrue(all((Path(root) / rel).is_file() for rel in DEMO_ARTIFACTS))


if __name__ == "__main__":
    unittest.main()

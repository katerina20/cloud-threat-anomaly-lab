"""Artifact manifest verification and drift detection."""

from __future__ import annotations

import hashlib
import json
import unittest

from release_support import REPO_ROOT, load_script

manifest_mod = load_script("artifact_manifest")
sync_mod = load_script("sync_demo_assets")


class ManifestVerificationTests(unittest.TestCase):
    def test_manifest_verifies_clean(self) -> None:
        self.assertEqual(manifest_mod.verify_manifest(), [])

    def test_manifest_file_exists_and_parses(self) -> None:
        path = manifest_mod.manifest_path()
        self.assertTrue(path.is_file())
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["release_version"], "0.1.0")
        self.assertEqual(data["python_requires"], ">=3.11")
        self.assertEqual(len(data["artifacts"]), len(manifest_mod.RELEASE_ARTIFACTS))

    def test_manifest_records_correct_hashes(self) -> None:
        data = json.loads(manifest_mod.manifest_path().read_text(encoding="utf-8"))
        for relative, entry in data["artifacts"].items():
            with self.subTest(artifact=relative):
                actual = hashlib.sha256((REPO_ROOT / relative).read_bytes()).hexdigest()
                self.assertEqual(actual, entry["sha256"])

    def test_manifest_has_no_absolute_paths_or_timing(self) -> None:
        text = manifest_mod.manifest_path().read_text(encoding="utf-8")
        self.assertNotIn("processing_duration", text)
        self.assertNotIn("C:/", text)
        self.assertNotIn("C:\\", text)
        self.assertNotIn("/home/", text)

    def test_manifest_includes_release_constants(self) -> None:
        data = json.loads(manifest_mod.manifest_path().read_text(encoding="utf-8"))
        config = data["configuration"]
        self.assertEqual(config["primary_alert_threshold"], 25)
        self.assertEqual(config["baseline_policy_default"], "always")
        self.assertEqual(config["baseline_gate_threshold_default"], 25)
        self.assertIn("isolation_forest", config)
        self.assertEqual(data["feature_schema_version"], 1)
        self.assertEqual(data["model_format_version"], 1)


class ManifestMismatchTests(unittest.TestCase):
    def test_hash_mismatch_is_detected(self) -> None:
        target = REPO_ROOT / "reports/demo-alerts.jsonl"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\n")  # tamper
            problems = manifest_mod.verify_manifest()
            self.assertTrue(any("sha256 mismatch" in p for p in problems))
            self.assertTrue(any("demo-alerts.jsonl" in p for p in problems))
        finally:
            target.write_bytes(original)  # restore byte-for-byte
        self.assertEqual(manifest_mod.verify_manifest(), [])

    def test_build_manifest_is_stable(self) -> None:
        first = manifest_mod.build_manifest()
        second = manifest_mod.build_manifest()
        self.assertEqual(first, second)


class PackagedDemoSyncTests(unittest.TestCase):
    def test_packaged_copies_are_in_sync(self) -> None:
        self.assertEqual(sync_mod.check(), [])


if __name__ == "__main__":
    unittest.main()

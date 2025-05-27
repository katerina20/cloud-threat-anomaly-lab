"""Demo-artifact discovery and loading: robustness and non-regeneration."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctal.dashboard.demo import (
    DEMO_ARTIFACTS,
    DEMO_ROOT_ENV,
    discover_demo_root,
    load_demo_data,
)
from ctal.dashboard.errors import DemoArtifactError
from ctal.dashboard.models import AnalysisMethod
from dashboard_support import REPO_ROOT, copy_demo_tree


class DiscoveryTests(unittest.TestCase):
    def test_explicit_repository_root_is_accepted(self) -> None:
        self.assertEqual(discover_demo_root(REPO_ROOT), REPO_ROOT)

    def test_all_required_artifacts_are_listed_and_present(self) -> None:
        self.assertEqual(len(DEMO_ARTIFACTS), 12)
        for relative in DEMO_ARTIFACTS:
            with self.subTest(artifact=relative):
                self.assertTrue((REPO_ROOT / relative).is_file())

    def test_missing_artifact_is_named_in_the_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = copy_demo_tree(Path(temp_dir), skip=("reports/demo-ml-benchmark.json",))
            with self.assertRaises(DemoArtifactError) as caught:
                discover_demo_root(root)
            self.assertIn("reports/demo-ml-benchmark.json", str(caught.exception))

    def test_environment_variable_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = copy_demo_tree(Path(temp_dir))
            with mock.patch.dict(os.environ, {DEMO_ROOT_ENV: str(root)}):
                self.assertEqual(discover_demo_root(), root)

    def test_working_directory_independence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.getcwd()
            os.chdir(temp_dir)
            try:
                with mock.patch.dict(os.environ, {DEMO_ROOT_ENV: str(REPO_ROOT)}):
                    data = load_demo_data()
                self.assertEqual(len(data.events), 801)
            finally:
                os.chdir(original)


class LoadingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = load_demo_data(REPO_ROOT)

    def test_events_and_alerts_are_loaded(self) -> None:
        self.assertEqual(len(self.data.events), 801)
        self.assertEqual(len(self.data.alert_rows[AnalysisMethod.RULE]), 12)
        self.assertEqual(len(self.data.alert_rows[AnalysisMethod.STATISTICAL_ALWAYS]), 4)
        self.assertEqual(len(self.data.alert_rows[AnalysisMethod.STATISTICAL_RISK_GATED]), 4)
        self.assertEqual(len(self.data.alert_rows[AnalysisMethod.ISOLATION_FOREST]), 167)

    def test_alert_rows_join_event_context(self) -> None:
        row = self.data.alert_rows[AnalysisMethod.RULE][0]
        self.assertTrue(row.actor_type)
        self.assertTrue(row.resource_type)
        self.assertEqual(row.detector, AnalysisMethod.RULE.label)

    def test_summaries_identify_their_detectors(self) -> None:
        self.assertEqual(self.data.summaries[AnalysisMethod.RULE]["detector"], "rule")
        self.assertEqual(
            self.data.summaries[AnalysisMethod.ISOLATION_FOREST]["detector"],
            "isolation-forest",
        )

    def test_reports_are_loaded_with_expected_schemas(self) -> None:
        self.assertIn("detectors", self.data.benchmark_report)
        self.assertIn("score_trajectories", self.data.ablation_report)
        self.assertIn("scenario_comparison", self.data.ml_benchmark_report)

    def test_loading_does_not_modify_the_artifacts(self) -> None:
        before = {
            relative: (REPO_ROOT / relative).stat().st_mtime_ns
            for relative in DEMO_ARTIFACTS
        }
        load_demo_data(REPO_ROOT)
        after = {
            relative: (REPO_ROOT / relative).stat().st_mtime_ns
            for relative in DEMO_ARTIFACTS
        }
        self.assertEqual(before, after)


class CorruptionTests(unittest.TestCase):
    def test_invalid_json_report_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = copy_demo_tree(Path(temp_dir))
            (root / "reports/demo-ml-benchmark.json").write_text("{broken", encoding="utf-8")
            with self.assertRaises(DemoArtifactError) as caught:
                load_demo_data(root)
            self.assertIn("not valid JSON", str(caught.exception))

    def test_schema_mismatch_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = copy_demo_tree(Path(temp_dir))
            (root / "reports/demo-baseline-ablation.json").write_text(
                json.dumps({"unexpected": True}), encoding="utf-8"
            )
            with self.assertRaises(DemoArtifactError) as caught:
                load_demo_data(root)
            self.assertIn("expected report schema", str(caught.exception))

    def test_malformed_alert_line_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = copy_demo_tree(Path(temp_dir))
            (root / "reports/demo-alerts.jsonl").write_text('{"oops"\n', encoding="utf-8")
            with self.assertRaises(DemoArtifactError):
                load_demo_data(root)


if __name__ == "__main__":
    unittest.main()

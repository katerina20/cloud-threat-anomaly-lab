"""The four-method holdout ML benchmark: structure, reports, and CLI."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from ctal.generator import generate_dataset, write_jsonl
from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED, normal_training_events, small_config
from test_benchmark import walk
from test_detection_cli import run_cli


EXPECTED_METHODS = ("rule", "statistical_always", "statistical_risk_gated", "isolation_forest")


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class MlBenchmarkStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from ctal.evaluation.ml_benchmark import run_ml_benchmark
        from ctal.ml.model import train_isolation_forest

        cls.training_events = normal_training_events()
        cls.evaluation_events = generate_dataset(user_count=8, days=3, seed=42)
        cls.bundle = train_isolation_forest(
            cls.training_events, small_config(), training_sha256="cd" * 32
        )
        cls.report = run_ml_benchmark(
            cls.bundle,
            cls.evaluation_events,
            threshold=25,
            training_dataset_path="training.jsonl",
            evaluation_dataset_path="evaluation.jsonl",
        )

    def test_top_level_structure(self) -> None:
        self.assertEqual(
            set(self.report),
            {
                "training_dataset",
                "evaluation_dataset",
                "configuration",
                "detectors",
                "scenario_comparison",
                "limitations",
            },
        )

    def test_all_four_methods_run_in_stable_order(self) -> None:
        self.assertEqual(self.report["configuration"]["detectors"], list(EXPECTED_METHODS))
        self.assertEqual(tuple(self.report["detectors"]), EXPECTED_METHODS)

    def test_training_dataset_block(self) -> None:
        training = self.report["training_dataset"]
        self.assertEqual(training["path"], "training.jsonl")
        self.assertEqual(training["sha256"], "cd" * 32)
        self.assertEqual(training["total_events"], len(self.training_events))
        self.assertEqual(
            training["total_events"],
            training["training_rows"] + training["skipped_cold_start_rows"],
        )

    def test_evaluation_dataset_block(self) -> None:
        evaluation = self.report["evaluation_dataset"]
        self.assertEqual(evaluation["path"], "evaluation.jsonl")
        self.assertEqual(evaluation["total_events"], len(self.evaluation_events))
        self.assertEqual(
            evaluation["labeled_anomalies"] + evaluation["labeled_normal"],
            len(self.evaluation_events),
        )

    def test_every_method_reports_full_metrics_on_aligned_events(self) -> None:
        for method in EXPECTED_METHODS:
            with self.subTest(method=method):
                block = self.report["detectors"][method]
                self.assertLessEqual(
                    {
                        "event_level",
                        "incident_level",
                        "scenario_level",
                        "alert_summary",
                        "processing_duration_ms",
                    },
                    set(block),
                )
                self.assertEqual(
                    block["event_level"]["total_events"], len(self.evaluation_events)
                )
                self.assertEqual(block["alert_summary"]["detector"], method)

    def test_isolation_forest_extras(self) -> None:
        forest = self.report["detectors"]["isolation_forest"]["isolation_forest"]
        self.assertIn("anomaly_percentile_distribution", forest)
        self.assertIn("share_at_or_above_tail", forest)
        self.assertEqual(forest["feature_schema_version"], 1)
        self.assertGreaterEqual(forest["unknown_categorical_values"], 0)
        calibration = forest["calibration"]
        self.assertEqual(calibration["tail_start_quantile"], small_config().tail_start_quantile)
        self.assertEqual(calibration["training_row_count"], self.bundle.training_row_count)

    def test_scenario_comparison_covers_every_method(self) -> None:
        comparison = self.report["scenario_comparison"]
        self.assertTrue(comparison)
        for scenario, per_method in comparison.items():
            with self.subTest(scenario=scenario):
                self.assertEqual(tuple(per_method), EXPECTED_METHODS)
                for entry in per_method.values():
                    self.assertIn("detected", entry)
                    self.assertIn("maximum_score", entry)

    def test_limitations_are_stated(self) -> None:
        text = " ".join(self.report["limitations"]).lower()
        for phrase in (
            "synthetic",
            "normal-only",
            "percentile calibration",
            "not a probability",
            "trusted",
            "drift",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_no_nan_or_infinity(self) -> None:
        for value in walk(self.report):
            if isinstance(value, float):
                self.assertFalse(math.isnan(value))
                self.assertFalse(math.isinf(value))
        json.dumps(self.report, allow_nan=False)

    def test_report_is_deterministic_apart_from_timing(self) -> None:
        from ctal.evaluation.ml_benchmark import run_ml_benchmark

        def stripped(report: dict) -> dict:
            copy = json.loads(json.dumps(report))
            for method in copy["detectors"].values():
                method.pop("processing_duration_ms")
            return copy

        second = run_ml_benchmark(
            self.bundle,
            self.evaluation_events,
            threshold=25,
            training_dataset_path="training.jsonl",
            evaluation_dataset_path="evaluation.jsonl",
        )
        self.assertEqual(stripped(self.report), stripped(second))

    def test_existing_benchmark_detectors_are_unchanged(self) -> None:
        from ctal.evaluation.benchmark import BENCHMARK_DETECTORS, run_benchmark

        self.assertEqual(BENCHMARK_DETECTORS, ("rule", "statistical"))
        report = run_benchmark(self.evaluation_events, threshold=25, dataset_path="x")
        self.assertEqual(report["configuration"]["detectors"], ["rule", "statistical"])


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class MlBenchmarkMarkdownTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from ctal.evaluation.ml_benchmark import render_ml_benchmark_markdown, run_ml_benchmark
        from ctal.ml.model import train_isolation_forest

        bundle = train_isolation_forest(normal_training_events(), small_config())
        cls.report = run_ml_benchmark(
            bundle,
            generate_dataset(user_count=8, days=3, seed=42),
            threshold=25,
            training_dataset_path="training.jsonl",
            evaluation_dataset_path="evaluation.jsonl",
        )
        cls.markdown = render_ml_benchmark_markdown(cls.report)

    def test_required_sections(self) -> None:
        for heading in (
            "# CTAL Holdout Anomaly Detection Benchmark",
            "## Research Question",
            "## Training Dataset",
            "## Evaluation Dataset",
            "## Isolation Forest Configuration",
            "## Detector Comparison",
            "## Scenario Breakdown",
            "## Isolation Forest Alert Examples",
            "## Contextual Explanation Caveat",
            "## Interpretation",
            "## Known Limitations",
        ):
            with self.subTest(heading=heading):
                self.assertIn(heading, self.markdown)

    def test_comparison_table_columns(self) -> None:
        self.assertIn(
            "| Metric | Rule | Statistical Always | Statistical Risk-gated | Isolation Forest |",
            self.markdown,
        )
        for label in ("| Alerts |", "| Precision |", "| Event recall |", "| F1 |"):
            with self.subTest(label=label):
                self.assertIn(label, self.markdown)

    def test_no_nan_text(self) -> None:
        self.assertNotIn("nan", self.markdown.lower())
        self.assertNotIn("infinity", self.markdown.lower())

    def test_restrained_language(self) -> None:
        lowered = self.markdown.lower()
        self.assertNotIn("universally best", lowered)
        self.assertIn("not a probability", lowered)


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class MlBenchmarkCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.training = self.temp_dir / "training.jsonl"
        write_jsonl(normal_training_events(), self.training)
        self.evaluation = self.temp_dir / "evaluation.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=2, seed=42), self.evaluation)

    def _benchmark(self, *extra: str) -> tuple[int, str, str]:
        return run_cli(
            "ml-benchmark",
            "--training-input",
            str(self.training),
            "--input",
            str(self.evaluation),
            "--out",
            str(self.temp_dir / "mlb.json"),
            "--markdown",
            str(self.temp_dir / "mlb.md"),
            "--n-estimators",
            "25",
            *extra,
        )

    def test_smoke_test(self) -> None:
        code, stdout, stderr = self._benchmark("--threshold", "25")
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue((self.temp_dir / "mlb.json").exists())
        self.assertTrue((self.temp_dir / "mlb.md").exists())
        payload = json.loads(stdout)
        self.assertEqual(set(payload["detectors"]), set(EXPECTED_METHODS))
        # No model artifact is written unless requested.
        self.assertEqual(list(self.temp_dir.glob("*.joblib")), [])

    def test_optional_model_output(self) -> None:
        model_out = self.temp_dir / "artifacts" / "model.joblib"
        code, _, stderr = self._benchmark("--model-out", str(model_out))
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(model_out.exists())

    def test_separate_training_and_evaluation_inputs_are_required(self) -> None:
        code, _, stderr = run_cli("ml-benchmark", "--input", str(self.evaluation))
        self.assertEqual(code, 2)
        self.assertIn("--training-input", stderr)
        code, _, stderr = run_cli("ml-benchmark", "--training-input", str(self.training))
        self.assertEqual(code, 2)
        self.assertIn("--input", stderr)

    def test_missing_training_input_exits_cleanly(self) -> None:
        code, _, stderr = run_cli(
            "ml-benchmark",
            "--training-input",
            str(self.temp_dir / "absent.jsonl"),
            "--input",
            str(self.evaluation),
            "--out",
            str(self.temp_dir / "a.json"),
            "--markdown",
            str(self.temp_dir / "a.md"),
        )
        self.assertEqual(code, 2)
        self.assertIn("input file not found", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_thresholds_exit_cleanly(self) -> None:
        code, _, stderr = self._benchmark("--threshold", "101")
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)
        code, _, stderr = self._benchmark("--tail-start-quantile", "1.5")
        self.assertEqual(code, 2)
        self.assertIn("tail start quantile", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_json_report_has_no_nan(self) -> None:
        code, _, stderr = self._benchmark()
        self.assertEqual(code, 0, msg=stderr)
        text = (self.temp_dir / "mlb.json").read_text(encoding="utf-8")
        self.assertNotIn("NaN", text)
        self.assertNotIn("Infinity", text)
        json.loads(text)


if __name__ == "__main__":
    unittest.main()

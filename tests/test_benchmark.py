from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from ctal.evaluation import (
    LIMITATIONS,
    benchmark_file,
    render_markdown,
    round_floats,
    run_benchmark,
    write_benchmark_json,
    write_benchmark_markdown,
)
from ctal.generator import generate_dataset, write_jsonl


def walk(value: object):
    """Yield every scalar in a nested JSON-like structure."""
    if isinstance(value, dict):
        for item in value.values():
            yield from walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from walk(item)
    else:
        yield value


class RoundFloatsTests(unittest.TestCase):
    def test_rounds_nested_floats(self) -> None:
        payload = {"a": 0.123456789, "b": [0.987654321], "c": {"d": 1.111111}}
        rounded = round_floats(payload, digits=2)
        self.assertEqual(rounded, {"a": 0.12, "b": [0.99], "c": {"d": 1.11}})

    def test_leaves_ints_and_strings_alone(self) -> None:
        self.assertEqual(round_floats({"a": 5, "b": "x"}), {"a": 5, "b": "x"})

    def test_preserves_booleans(self) -> None:
        # bool is a subclass of int; it must not be coerced into a number.
        rounded = round_floats({"detected": True, "missed": False})
        self.assertIs(rounded["detected"], True)
        self.assertIs(rounded["missed"], False)

    def test_tuples_become_lists(self) -> None:
        self.assertEqual(round_floats(("a", 1.23456)), ["a", 1.2346])


class BenchmarkStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = generate_dataset(user_count=8, days=3, seed=42)
        cls.report = run_benchmark(cls.events, threshold=25, dataset_path="memory.jsonl")

    def test_top_level_structure(self) -> None:
        self.assertEqual(
            set(self.report),
            {"dataset", "configuration", "methodology", "detectors", "limitations"},
        )

    def test_dataset_block(self) -> None:
        dataset = self.report["dataset"]
        self.assertEqual(dataset["path"], "memory.jsonl")
        self.assertEqual(dataset["total_events"], len(self.events))
        self.assertEqual(
            dataset["labeled_anomalies"] + dataset["labeled_normal"], len(self.events)
        )

    def test_configuration_block(self) -> None:
        configuration = self.report["configuration"]
        self.assertEqual(configuration["alert_threshold"], 25)
        self.assertEqual(configuration["detectors"], ["rule", "statistical"])

    def test_both_detectors_are_present_with_full_metrics(self) -> None:
        for name in ("rule", "statistical"):
            with self.subTest(detector=name):
                detector = self.report["detectors"][name]
                self.assertEqual(
                    set(detector),
                    {
                        "event_level",
                        "incident_level",
                        "scenario_level",
                        "alert_summary",
                        "processing_duration_ms",
                    },
                )
                self.assertEqual(detector["alert_summary"]["detector"], name)
                self.assertEqual(detector["alert_summary"]["alert_threshold"], 25)

    def test_both_detectors_see_the_same_events(self) -> None:
        rule = self.report["detectors"]["rule"]["event_level"]
        statistical = self.report["detectors"]["statistical"]["event_level"]
        self.assertEqual(rule["total_events"], statistical["total_events"])
        self.assertEqual(rule["total_labeled_anomalies"], statistical["total_labeled_anomalies"])

    def test_methodology_constants_are_reported(self) -> None:
        methodology = self.report["methodology"]
        self.assertEqual(methodology["rule"]["min_baseline_events"], 3)
        self.assertEqual(methodology["statistical"]["min_statistical_samples"], 8)
        self.assertEqual(methodology["statistical"]["max_baseline_samples"], 200)
        self.assertEqual(
            methodology["statistical"]["robust_z_bands"],
            [
                {"min_robust_z": 8.0, "weight": 40},
                {"min_robust_z": 5.0, "weight": 30},
                {"min_robust_z": 3.5, "weight": 20},
            ],
        )

    def test_limitations_are_stated(self) -> None:
        self.assertEqual(self.report["limitations"], list(LIMITATIONS))
        text = " ".join(self.report["limitations"]).lower()
        for phrase in ("synthetic", "evaluation", "production", "contaminate", "threshold"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_timing_is_present_and_finite(self) -> None:
        for name in ("rule", "statistical"):
            duration = self.report["detectors"][name]["processing_duration_ms"]
            self.assertIsInstance(duration, float)
            self.assertGreaterEqual(duration, 0.0)
            self.assertTrue(math.isfinite(duration))

    def test_report_contains_no_nan_or_infinity(self) -> None:
        for value in walk(self.report):
            if isinstance(value, float):
                self.assertFalse(math.isnan(value))
                self.assertFalse(math.isinf(value))

    def test_report_is_json_serializable_without_nan(self) -> None:
        json.dumps(self.report, allow_nan=False)

    def test_benchmark_is_deterministic_apart_from_timing(self) -> None:
        def stripped(report: dict) -> dict:
            copy = json.loads(json.dumps(report))
            for detector in copy["detectors"].values():
                detector.pop("processing_duration_ms")
            return copy

        second = run_benchmark(self.events, threshold=25, dataset_path="memory.jsonl")
        self.assertEqual(stripped(self.report), stripped(second))

    def test_threshold_is_validated(self) -> None:
        with self.assertRaises(ValueError):
            run_benchmark(self.events, threshold=101)


class MarkdownReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        events = generate_dataset(user_count=8, days=3, seed=42)
        cls.report = run_benchmark(events, threshold=25, dataset_path="demo.jsonl")
        cls.markdown = render_markdown(cls.report)

    def test_required_sections_are_present(self) -> None:
        for heading in (
            "# CTAL Detection Benchmark",
            "## Dataset",
            "## Configuration",
            "## Detector Comparison",
            "## Rule-Based Results",
            "## Statistical Results",
            "## Scenario Breakdown",
            "## Known Limitations",
        ):
            with self.subTest(heading=heading):
                self.assertIn(heading, self.markdown)

    def test_comparison_table_rows(self) -> None:
        for label in (
            "| Alerts |",
            "| Precision |",
            "| Event recall |",
            "| F1 score |",
            "| False-positive rate |",
            "| Incident recall |",
            "| Scenario recall |",
        ):
            with self.subTest(label=label):
                self.assertIn(label, self.markdown)

    def test_limitations_are_rendered(self) -> None:
        for limitation in LIMITATIONS:
            with self.subTest(limitation=limitation[:40]):
                self.assertIn(limitation, self.markdown)

    def test_scenario_breakdown_lists_scenarios(self) -> None:
        for scenario in ("bulk_data_download", "privilege_escalation", "new_region_login"):
            with self.subTest(scenario=scenario):
                self.assertIn(scenario, self.markdown)

    def test_contains_no_nan_text(self) -> None:
        self.assertNotIn("nan", self.markdown.lower())
        self.assertNotIn("infinity", self.markdown.lower())


class BenchmarkFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.dataset = self.temp_dir / "events.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=2, seed=42), self.dataset)

    def test_writes_both_reports(self) -> None:
        json_path = self.temp_dir / "nested" / "benchmark.json"
        markdown_path = self.temp_dir / "nested" / "benchmark.md"
        report = benchmark_file(self.dataset, json_path, markdown_path, threshold=25)

        self.assertTrue(json_path.exists())
        self.assertTrue(markdown_path.exists())

        written = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(written["dataset"]["path"], self.dataset.as_posix())
        self.assertNotIn("\\", written["dataset"]["path"])
        self.assertEqual(written["configuration"]["alert_threshold"], 25)
        self.assertEqual(set(written["detectors"]), set(report["detectors"]))
        self.assertIn("# CTAL Detection Benchmark", markdown_path.read_text(encoding="utf-8"))

    def test_json_writer_rejects_non_finite_values(self) -> None:
        with self.assertRaises(ValueError):
            write_benchmark_json({"bad": float("nan")}, self.temp_dir / "bad.json")

    def test_markdown_writer_creates_parent_directories(self) -> None:
        report = run_benchmark(
            generate_dataset(user_count=8, days=2, seed=1), threshold=25, dataset_path="x"
        )
        path = self.temp_dir / "deep" / "nest" / "report.md"
        write_benchmark_markdown(report, path)
        self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()

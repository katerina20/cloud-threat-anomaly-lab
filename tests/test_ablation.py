"""Coverage for the baseline-policy ablation module and the ctal ablation CLI."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from ctal.evaluation.ablation import (
    ABLATION_LIMITATIONS,
    ablation_file,
    contamination_indicators,
    render_ablation_markdown,
    run_ablation,
    write_ablation_json,
)
from ctal.generator import generate_dataset, write_jsonl
from test_benchmark import walk
from test_detection_cli import run_cli


class AblationStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = generate_dataset(user_count=8, days=3, seed=42)
        cls.report = run_ablation(
            cls.events, threshold=25, gate_threshold=25, dataset_path="memory.jsonl"
        )

    def test_top_level_structure(self) -> None:
        self.assertEqual(
            set(self.report),
            {
                "dataset",
                "configuration",
                "policies",
                "comparison",
                "score_trajectories",
                "limitations",
            },
        )

    def test_both_policies_run_on_the_same_input(self) -> None:
        policies = self.report["policies"]
        self.assertEqual(set(policies), {"always", "risk_gated"})
        for name in ("always", "risk_gated"):
            with self.subTest(policy=name):
                block = policies[name]
                self.assertEqual(
                    set(block),
                    {
                        "event_level",
                        "incident_level",
                        "scenario_level",
                        "alert_summary",
                        "baseline_updates",
                        "processing_duration_ms",
                    },
                )
                self.assertEqual(block["event_level"]["total_events"], len(self.events))
                self.assertEqual(block["alert_summary"]["detector"], "statistical")

    def test_configuration_block(self) -> None:
        configuration = self.report["configuration"]
        self.assertEqual(configuration["alert_threshold"], 25)
        self.assertEqual(configuration["baseline_gate_threshold"], 25)
        self.assertEqual(configuration["policies"], ["always", "risk_gated"])

    def test_baseline_update_counts_are_consistent(self) -> None:
        always = self.report["policies"]["always"]["baseline_updates"]
        self.assertEqual(always["baseline_updates_skipped"], 0)
        self.assertEqual(always["baseline_updates_applied"], len(self.events))

        risk_gated = self.report["policies"]["risk_gated"]["baseline_updates"]
        self.assertEqual(
            risk_gated["baseline_updates_applied"] + risk_gated["baseline_updates_skipped"],
            len(self.events),
        )

    def test_comparison_metrics_are_present(self) -> None:
        comparison = self.report["comparison"]
        for key in (
            "total_alerts",
            "true_positives",
            "false_positives",
            "false_negatives",
            "precision",
            "event_recall",
            "f1_score",
            "incident_recall",
            "scenario_recall",
            "baseline_updates_skipped",
        ):
            with self.subTest(key=key):
                self.assertIn(key, comparison)

    def test_trajectories_cover_every_non_normal_scenario(self) -> None:
        labeled = {
            event.scenario
            for event in self.events
            if event.is_anomaly and event.scenario != "normal"
        }
        self.assertEqual(set(self.report["score_trajectories"]), labeled)

    def test_trajectory_entries_are_chronological_and_complete(self) -> None:
        for scenario, block in self.report["score_trajectories"].items():
            entries = block["events"]
            with self.subTest(scenario=scenario):
                self.assertTrue(entries)
                timestamps = [
                    datetime.fromisoformat(entry["timestamp"]) for entry in entries
                ]
                self.assertEqual(timestamps, sorted(timestamps))
                for entry in entries:
                    for key in (
                        "event_id",
                        "timestamp",
                        "incident_id",
                        "always_policy_score",
                        "risk_gated_policy_score",
                        "always_policy_severity",
                        "risk_gated_policy_severity",
                        "always_policy_baseline_updated",
                        "risk_gated_policy_baseline_updated",
                        "always_policy_matched_signals",
                        "risk_gated_policy_matched_signals",
                        "always_policy_robust_z",
                        "risk_gated_policy_robust_z",
                    ):
                        self.assertIn(key, entry)

    def test_multi_event_scenarios_carry_contamination_indicators(self) -> None:
        for scenario, block in self.report["score_trajectories"].items():
            with self.subTest(scenario=scenario):
                if len(block["events"]) >= 2:
                    indicators = block["contamination_indicators"]
                    self.assertEqual(set(indicators), {"always", "risk_gated"})
                    for data in indicators.values():
                        self.assertEqual(data["event_count"], len(block["events"]))
                else:
                    self.assertNotIn("contamination_indicators", block)

    def test_limitations_are_stated(self) -> None:
        self.assertEqual(self.report["limitations"], list(ABLATION_LIMITATIONS))
        text = " ".join(self.report["limitations"]).lower()
        for phrase in (
            "synthetic",
            "calibrated",
            "stale",
            "event-level",
            "production",
            "analyst",
            "rule-based",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)

    def test_report_contains_no_nan_or_infinity(self) -> None:
        for value in walk(self.report):
            if isinstance(value, float):
                self.assertFalse(math.isnan(value))
                self.assertFalse(math.isinf(value))

    def test_report_is_json_serializable_without_nan(self) -> None:
        json.dumps(self.report, allow_nan=False)

    def test_report_is_deterministic_apart_from_timing(self) -> None:
        def stripped(report: dict) -> dict:
            copy = json.loads(json.dumps(report))
            for policy in copy["policies"].values():
                policy.pop("processing_duration_ms")
            return copy

        second = run_ablation(
            self.events, threshold=25, gate_threshold=25, dataset_path="memory.jsonl"
        )
        self.assertEqual(stripped(self.report), stripped(second))

    def test_invalid_thresholds_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            run_ablation(self.events, threshold=101)
        with self.assertRaises(ValueError):
            run_ablation(self.events, gate_threshold=-1)


class ContaminationIndicatorTests(unittest.TestCase):
    def test_score_decrease_count_counts_adjacent_drops(self) -> None:
        from ctal.detection.baseline_policy import BaselineUpdatePolicy
        from ctal.detection.statistical_engine import StatisticalDetectionEngine
        from test_baseline_policy import contamination_sequence

        results = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
            baseline_gate_threshold=25,
        ).process(contamination_sequence())[-4:]
        indicators = contamination_indicators(results)
        self.assertEqual(indicators["event_count"], 4)
        self.assertEqual(indicators["score_decrease_count"], 0)
        self.assertEqual(indicators["robust_z_decrease_count"], 0)
        self.assertEqual(indicators["skipped_baseline_updates"], 4)
        self.assertEqual(indicators["first_event_score"], results[0].risk_score)
        self.assertEqual(indicators["last_event_score"], results[-1].risk_score)


class AblationMarkdownTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        events = generate_dataset(user_count=8, days=3, seed=42)
        cls.report = run_ablation(events, threshold=25, gate_threshold=25, dataset_path="demo.jsonl")
        cls.markdown = render_ablation_markdown(cls.report)

    def test_required_sections_are_present(self) -> None:
        for heading in (
            "# CTAL Statistical Baseline Policy Ablation",
            "## Research Question",
            "## Dataset",
            "## Configuration",
            "## Policy Definitions",
            "## Evaluation Comparison",
            "## Scenario Score Trajectories",
            "## Observed Contamination Indicators",
            "## Interpretation",
            "## Known Limitations",
        ):
            with self.subTest(heading=heading):
                self.assertIn(heading, self.markdown)

    def test_comparison_table_rows(self) -> None:
        for label in (
            "| Alerts |",
            "| True positives |",
            "| False positives |",
            "| Event recall |",
            "| F1 score |",
            "| Incident recall |",
            "| Scenario recall |",
            "| Baseline updates skipped |",
        ):
            with self.subTest(label=label):
                self.assertIn(label, self.markdown)

    def test_every_scenario_has_a_subsection(self) -> None:
        for scenario in self.report["score_trajectories"]:
            with self.subTest(scenario=scenario):
                self.assertIn(f"### {scenario}", self.markdown)

    def test_limitations_are_rendered(self) -> None:
        for limitation in ABLATION_LIMITATIONS:
            with self.subTest(limitation=limitation[:40]):
                self.assertIn(limitation, self.markdown)

    def test_contains_no_nan_text(self) -> None:
        self.assertNotIn("nan", self.markdown.lower())
        self.assertNotIn("infinity", self.markdown.lower())

    def test_language_is_restrained(self) -> None:
        lowered = self.markdown.lower()
        self.assertIn("consistent with baseline contamination", lowered)
        self.assertNotIn("universally superior", lowered)
        self.assertNotIn("proves", lowered)


class AblationFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.dataset = self.temp_dir / "events.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=2, seed=42), self.dataset)

    def test_writes_both_reports(self) -> None:
        json_path = self.temp_dir / "nested" / "ablation.json"
        markdown_path = self.temp_dir / "nested" / "ablation.md"
        report = ablation_file(self.dataset, json_path, markdown_path, threshold=25)

        self.assertTrue(json_path.exists())
        self.assertTrue(markdown_path.exists())

        written = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(written["dataset"]["path"], self.dataset.as_posix())
        self.assertNotIn("\\", written["dataset"]["path"])
        self.assertEqual(set(written["policies"]), set(report["policies"]))
        self.assertIn(
            "# CTAL Statistical Baseline Policy Ablation",
            markdown_path.read_text(encoding="utf-8"),
        )

    def test_json_writer_rejects_non_finite_values(self) -> None:
        with self.assertRaises(ValueError):
            write_ablation_json({"bad": float("inf")}, self.temp_dir / "bad.json")


class AblationCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.dataset = self.temp_dir / "events.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=3, seed=42), self.dataset)

    def _ablation(self, *extra: str) -> tuple[int, str, str]:
        return run_cli(
            "ablation",
            "--input",
            str(self.dataset),
            "--out",
            str(self.temp_dir / "ablation.json"),
            "--markdown",
            str(self.temp_dir / "ablation.md"),
            *extra,
        )

    def test_ablation_smoke_test(self) -> None:
        code, stdout, stderr = self._ablation("--threshold", "25", "--baseline-gate-threshold", "25")
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue((self.temp_dir / "ablation.json").exists())
        self.assertTrue((self.temp_dir / "ablation.md").exists())

        payload = json.loads(stdout)
        self.assertEqual(payload["alert_threshold"], 25)
        self.assertEqual(payload["baseline_gate_threshold"], 25)
        self.assertEqual(set(payload["policies"]), {"always", "risk_gated"})
        self.assertIn("comparison", payload)

    def test_output_directories_are_created(self) -> None:
        json_path = self.temp_dir / "deep" / "ablation.json"
        markdown_path = self.temp_dir / "other" / "ablation.md"
        code, _, stderr = run_cli(
            "ablation",
            "--input",
            str(self.dataset),
            "--out",
            str(json_path),
            "--markdown",
            str(markdown_path),
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(json_path.exists())
        self.assertTrue(markdown_path.exists())

    def test_input_is_required(self) -> None:
        code, _, stderr = run_cli("ablation")
        self.assertEqual(code, 2)
        self.assertIn("--input", stderr)

    def test_missing_input_file_exits_cleanly(self) -> None:
        code, _, stderr = run_cli(
            "ablation",
            "--input",
            str(self.temp_dir / "absent.jsonl"),
            "--out",
            str(self.temp_dir / "a.json"),
            "--markdown",
            str(self.temp_dir / "a.md"),
        )
        self.assertEqual(code, 2)
        self.assertIn("input file not found", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_malformed_json_exits_cleanly(self) -> None:
        broken = self.temp_dir / "broken.jsonl"
        broken.write_text('{"event_id": "evt-1", oops}\n', encoding="utf-8")
        code, _, stderr = run_cli(
            "ablation",
            "--input",
            str(broken),
            "--out",
            str(self.temp_dir / "a.json"),
            "--markdown",
            str(self.temp_dir / "a.md"),
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_alert_threshold_exits_cleanly(self) -> None:
        for threshold in ("-1", "101", "abc"):
            with self.subTest(threshold=threshold):
                code, _, stderr = self._ablation("--threshold", threshold)
                self.assertEqual(code, 2)
                self.assertIn("threshold", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_invalid_gate_threshold_exits_cleanly(self) -> None:
        for threshold in ("-1", "101", "abc"):
            with self.subTest(threshold=threshold):
                code, _, stderr = self._ablation("--baseline-gate-threshold", threshold)
                self.assertEqual(code, 2)
                self.assertIn("baseline gate threshold", stderr)
                self.assertNotIn("Traceback", stderr)


if __name__ == "__main__":
    unittest.main()

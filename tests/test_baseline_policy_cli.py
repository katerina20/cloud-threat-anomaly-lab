"""CLI coverage for the statistical baseline update policy options."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctal.generator import generate_dataset, write_jsonl
from test_detection_cli import run_cli


class BaselinePolicyCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.dataset = self.temp_dir / "events.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=3, seed=42), self.dataset)

    def _detect(self, *extra: str) -> tuple[int, dict, str]:
        code, stdout, stderr = run_cli(
            "detect",
            "--input",
            str(self.dataset),
            "--out",
            str(self.temp_dir / "alerts.jsonl"),
            "--summary",
            str(self.temp_dir / "summary.json"),
            *extra,
        )
        payload = json.loads(stdout) if code == 0 else {}
        return code, payload, stderr

    def test_statistical_detect_defaults_to_always(self) -> None:
        code, payload, stderr = self._detect("--detector", "statistical")
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["baseline_update_policy"], "always")
        self.assertEqual(payload["baseline_gate_threshold"], 25)
        self.assertEqual(payload["baseline_updates_skipped"], 0)
        self.assertEqual(payload["baseline_updates_applied"], payload["total_events"])

    def test_statistical_detect_accepts_risk_gated(self) -> None:
        code, payload, stderr = self._detect(
            "--detector", "statistical", "--baseline-policy", "risk-gated"
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["baseline_update_policy"], "risk_gated")
        applied = payload["baseline_updates_applied"]
        skipped = payload["baseline_updates_skipped"]
        self.assertEqual(applied + skipped, payload["total_events"])

    def test_custom_gate_threshold_is_used(self) -> None:
        code, payload, stderr = self._detect(
            "--detector",
            "statistical",
            "--baseline-policy",
            "risk-gated",
            "--baseline-gate-threshold",
            "60",
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["baseline_gate_threshold"], 60)

    def test_summary_file_contains_policy_information(self) -> None:
        code, _, stderr = self._detect(
            "--detector", "statistical", "--baseline-policy", "risk-gated"
        )
        self.assertEqual(code, 0, msg=stderr)
        written = json.loads((self.temp_dir / "summary.json").read_text(encoding="utf-8"))
        for key in (
            "baseline_update_policy",
            "baseline_gate_threshold",
            "baseline_updates_applied",
            "baseline_updates_skipped",
            "baseline_update_rate",
        ):
            with self.subTest(key=key):
                self.assertIn(key, written)
        self.assertEqual(written["baseline_update_policy"], "risk_gated")

    def test_statistical_alerts_carry_update_diagnostics(self) -> None:
        code, _, stderr = self._detect(
            "--detector", "statistical", "--baseline-policy", "risk-gated", "--threshold", "0"
        )
        self.assertEqual(code, 0, msg=stderr)
        lines = (self.temp_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines)
        first = json.loads(lines[0])
        self.assertEqual(first["baseline_update_policy"], "risk_gated")
        self.assertIn("baseline_updated", first)
        self.assertIn("baseline_update_reason", first)

    def test_rule_summary_contains_no_baseline_fields(self) -> None:
        code, payload, stderr = self._detect("--detector", "rule")
        self.assertEqual(code, 0, msg=stderr)
        self.assertNotIn("baseline_update_policy", payload)
        self.assertNotIn("baseline_updates_applied", payload)

    def test_invalid_gate_threshold_exits_cleanly(self) -> None:
        for threshold in ("-1", "101", "abc"):
            with self.subTest(threshold=threshold):
                code, _, stderr = self._detect(
                    "--detector",
                    "statistical",
                    "--baseline-policy",
                    "risk-gated",
                    "--baseline-gate-threshold",
                    threshold,
                )
                self.assertEqual(code, 2)
                self.assertIn("baseline gate threshold", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_invalid_policy_exits_cleanly(self) -> None:
        code, _, stderr = self._detect(
            "--detector", "statistical", "--baseline-policy", "quarantine"
        )
        self.assertEqual(code, 2)
        self.assertIn("--baseline-policy", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_internal_policy_value_is_not_a_cli_value(self) -> None:
        code, _, stderr = self._detect(
            "--detector", "statistical", "--baseline-policy", "risk_gated"
        )
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)

    def test_rule_detector_rejects_non_default_policy(self) -> None:
        code, _, stderr = self._detect("--detector", "rule", "--baseline-policy", "risk-gated")
        self.assertEqual(code, 2)
        self.assertIn("statistical", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_rule_detector_rejects_non_default_gate_threshold(self) -> None:
        code, _, stderr = self._detect(
            "--detector", "rule", "--baseline-gate-threshold", "60"
        )
        self.assertEqual(code, 2)
        self.assertIn("statistical", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_rule_detector_accepts_explicit_default_policy(self) -> None:
        # argparse always supplies the defaults, so the explicit default cannot
        # be distinguished from an omitted flag and is accepted.
        code, payload, stderr = self._detect("--detector", "rule", "--baseline-policy", "always")
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["detector"], "rule")

    def test_output_directories_are_created(self) -> None:
        alerts = self.temp_dir / "deep" / "nest" / "alerts.jsonl"
        summary = self.temp_dir / "other" / "summary.json"
        code, _, stderr = run_cli(
            "detect",
            "--input",
            str(self.dataset),
            "--out",
            str(alerts),
            "--summary",
            str(summary),
            "--detector",
            "statistical",
            "--baseline-policy",
            "risk-gated",
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(alerts.exists())
        self.assertTrue(summary.exists())

    def test_default_statistical_output_is_unchanged_by_new_flags(self) -> None:
        # Without --baseline-policy the run must be exactly the always run.
        _, implicit, _ = self._detect("--detector", "statistical")
        _, explicit, _ = self._detect(
            "--detector", "statistical", "--baseline-policy", "always"
        )
        self.assertEqual(implicit, explicit)


if __name__ == "__main__":
    unittest.main()

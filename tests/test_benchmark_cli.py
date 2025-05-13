from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctal.generator import generate_dataset, write_jsonl
from detection_support import make_event
from test_detection_cli import run_cli


class DetectorSelectionTests(unittest.TestCase):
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

    def test_detect_defaults_to_the_rule_detector(self) -> None:
        code, payload, stderr = self._detect()
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["detector"], "rule")

    def test_detect_accepts_the_statistical_detector(self) -> None:
        code, payload, stderr = self._detect("--detector", "statistical")
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["detector"], "statistical")

    def test_summary_file_identifies_the_detector(self) -> None:
        code, _, stderr = self._detect("--detector", "statistical")
        self.assertEqual(code, 0, msg=stderr)
        written = json.loads((self.temp_dir / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(written["detector"], "statistical")

    def test_detectors_can_disagree(self) -> None:
        _, rule_payload, _ = self._detect("--detector", "rule")
        _, statistical_payload, _ = self._detect("--detector", "statistical")
        self.assertEqual(rule_payload["total_events"], statistical_payload["total_events"])
        self.assertNotEqual(
            rule_payload["matched_rule_counts"], statistical_payload["matched_rule_counts"]
        )

    def test_unsupported_detector_exits_cleanly(self) -> None:
        # isolation-forest became a real detector in v0.5, so an actually
        # unsupported name stands in for it here.
        code, _, stderr = self._detect("--detector", "autoencoder")
        self.assertEqual(code, 2)
        self.assertIn("--detector", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_statistical_detector_respects_threshold(self) -> None:
        code, payload, stderr = self._detect("--detector", "statistical", "--threshold", "0")
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["total_alerts"], payload["total_events"])


class BenchmarkCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.dataset = self.temp_dir / "events.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=3, seed=42), self.dataset)

    def test_benchmark_smoke_test(self) -> None:
        json_path = self.temp_dir / "benchmark.json"
        markdown_path = self.temp_dir / "benchmark.md"

        code, stdout, stderr = run_cli(
            "benchmark",
            "--input",
            str(self.dataset),
            "--out",
            str(json_path),
            "--markdown",
            str(markdown_path),
            "--threshold",
            "25",
        )

        self.assertEqual(code, 0, msg=stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["alert_threshold"], 25)
        self.assertEqual(set(payload["detectors"]), {"rule", "statistical"})
        self.assertEqual(payload["input"], str(self.dataset))

    def test_benchmark_creates_json_report(self) -> None:
        json_path = self.temp_dir / "benchmark.json"
        code, _, stderr = run_cli(
            "benchmark",
            "--input",
            str(self.dataset),
            "--out",
            str(json_path),
            "--markdown",
            str(self.temp_dir / "benchmark.md"),
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(json_path.exists())

        report = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(set(report["detectors"]), {"rule", "statistical"})
        self.assertIn("limitations", report)

    def test_benchmark_creates_markdown_report(self) -> None:
        markdown_path = self.temp_dir / "benchmark.md"
        code, _, stderr = run_cli(
            "benchmark",
            "--input",
            str(self.dataset),
            "--out",
            str(self.temp_dir / "benchmark.json"),
            "--markdown",
            str(markdown_path),
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(markdown_path.exists())

        text = markdown_path.read_text(encoding="utf-8")
        self.assertIn("# CTAL Detection Benchmark", text)
        self.assertIn("## Known Limitations", text)

    def test_benchmark_creates_output_directories(self) -> None:
        json_path = self.temp_dir / "deep" / "nest" / "benchmark.json"
        markdown_path = self.temp_dir / "other" / "benchmark.md"
        code, _, stderr = run_cli(
            "benchmark",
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
        code, _, stderr = run_cli("benchmark")
        self.assertEqual(code, 2)
        self.assertIn("--input", stderr)

    def test_missing_input_file_exits_cleanly(self) -> None:
        code, _, stderr = run_cli("benchmark", "--input", str(self.temp_dir / "absent.jsonl"))
        self.assertEqual(code, 2)
        self.assertIn("input file not found", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_malformed_json_exits_cleanly(self) -> None:
        broken = self.temp_dir / "broken.jsonl"
        broken.write_text('{"event_id": "evt-1", oops}\n', encoding="utf-8")

        code, _, stderr = run_cli("benchmark", "--input", str(broken))
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_event_schema_exits_cleanly(self) -> None:
        invalid = self.temp_dir / "invalid.jsonl"
        payload = make_event().to_dict()
        payload["environment"] = "moon-base"
        invalid.write_text(json.dumps(payload) + "\n", encoding="utf-8")

        code, _, stderr = run_cli("benchmark", "--input", str(invalid))
        self.assertEqual(code, 2)
        self.assertIn("invalid event", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_threshold_exits_cleanly(self) -> None:
        for threshold in ("-1", "101", "abc"):
            with self.subTest(threshold=threshold):
                code, _, stderr = run_cli(
                    "benchmark", "--input", str(self.dataset), "--threshold", threshold
                )
                self.assertEqual(code, 2)
                self.assertIn("threshold", stderr)
                self.assertNotIn("Traceback", stderr)


if __name__ == "__main__":
    unittest.main()

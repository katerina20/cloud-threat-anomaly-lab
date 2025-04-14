from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctal.__main__ import main
from ctal.generator import generate_dataset, write_jsonl
from detection_support import make_event


def run_cli(*argv: str) -> tuple[int, str, str]:
    """Run the ctal CLI in-process and capture its exit code and streams."""
    stdout, stderr = io.StringIO(), io.StringIO()
    code = 0
    with mock.patch("sys.argv", ["ctal", *argv]):
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                main()
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    return code, stdout.getvalue(), stderr.getvalue()


class DetectCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.dataset = self.temp_dir / "events.jsonl"
        write_jsonl(generate_dataset(user_count=8, days=2, seed=42), self.dataset)

    def test_detect_smoke_test(self) -> None:
        alerts = self.temp_dir / "alerts.jsonl"
        summary_path = self.temp_dir / "summary.json"

        code, stdout, stderr = run_cli(
            "detect",
            "--input",
            str(self.dataset),
            "--out",
            str(alerts),
            "--summary",
            str(summary_path),
            "--threshold",
            "25",
        )

        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(alerts.exists())
        self.assertTrue(summary_path.exists())

        printed = json.loads(stdout)
        self.assertEqual(printed["alert_threshold"], 25)
        self.assertEqual(printed["input"], str(self.dataset))

        written = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertEqual(written["total_alerts"], printed["total_alerts"])
        self.assertEqual(len(alerts.read_text(encoding="utf-8").splitlines()), written["total_alerts"])

    def test_detect_uses_default_threshold(self) -> None:
        code, stdout, stderr = run_cli(
            "detect",
            "--input",
            str(self.dataset),
            "--out",
            str(self.temp_dir / "a.jsonl"),
            "--summary",
            str(self.temp_dir / "s.json"),
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(json.loads(stdout)["alert_threshold"], 25)

    def test_threshold_zero_reports_every_event(self) -> None:
        code, stdout, _ = run_cli(
            "detect",
            "--input",
            str(self.dataset),
            "--out",
            str(self.temp_dir / "a.jsonl"),
            "--summary",
            str(self.temp_dir / "s.json"),
            "--threshold",
            "0",
        )
        payload = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(payload["total_alerts"], payload["total_events"])

    def test_input_is_required(self) -> None:
        code, _, stderr = run_cli("detect")
        self.assertEqual(code, 2)
        self.assertIn("--input", stderr)

    def test_missing_input_file_exits_cleanly(self) -> None:
        code, _, stderr = run_cli("detect", "--input", str(self.temp_dir / "absent.jsonl"))
        self.assertEqual(code, 2)
        self.assertIn("input file not found", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_malformed_json_exits_cleanly(self) -> None:
        broken = self.temp_dir / "broken.jsonl"
        broken.write_text('{"event_id": "evt-1", oops}\n', encoding="utf-8")

        code, _, stderr = run_cli("detect", "--input", str(broken))
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_event_schema_exits_cleanly(self) -> None:
        invalid = self.temp_dir / "invalid.jsonl"
        payload = make_event().to_dict()
        payload["result"] = "maybe"
        invalid.write_text(json.dumps(payload) + "\n", encoding="utf-8")

        code, _, stderr = run_cli("detect", "--input", str(invalid))
        self.assertEqual(code, 2)
        self.assertIn("invalid event", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_threshold_exits_cleanly(self) -> None:
        for threshold in ("-1", "101", "abc"):
            with self.subTest(threshold=threshold):
                code, _, stderr = run_cli(
                    "detect", "--input", str(self.dataset), "--threshold", threshold
                )
                self.assertEqual(code, 2)
                self.assertIn("threshold", stderr)
                self.assertNotIn("Traceback", stderr)


class GenerateCommandStillWorksTests(unittest.TestCase):
    def test_generate_smoke_test(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "demo.jsonl"
            code, stdout, stderr = run_cli(
                "generate", "--users", "8", "--days", "2", "--seed", "42", "--out", str(output)
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue(output.exists())
            payload = json.loads(stdout)
            self.assertEqual(payload["output"], str(output))
            self.assertGreater(payload["event_count"], 0)


if __name__ == "__main__":
    unittest.main()

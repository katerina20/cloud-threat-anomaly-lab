from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctal.generator import generate_dataset, write_jsonl


class GeneratorTests(unittest.TestCase):
    def test_generation_is_deterministic_for_semantic_fields(self) -> None:
        first = generate_dataset(user_count=10, days=3, seed=7)
        second = generate_dataset(user_count=10, days=3, seed=7)

        first_semantic = [
            {
                key: value
                for key, value in event.to_dict().items()
                if key not in {"event_id", "incident_id"}
            }
            for event in first
        ]
        second_semantic = [
            {
                key: value
                for key, value in event.to_dict().items()
                if key not in {"event_id", "incident_id"}
            }
            for event in second
        ]
        self.assertEqual(first_semantic, second_semantic)

    def test_expected_scenarios_are_present(self) -> None:
        events = generate_dataset(user_count=10, days=3, seed=42)
        scenarios = {event.scenario for event in events if event.is_anomaly}
        self.assertEqual(
            scenarios,
            {
                "new_region_login",
                "failed_then_success",
                "privilege_escalation",
                "unexpected_secret_access",
                "bulk_data_download",
                "privileged_kubernetes_exec",
            },
        )

    def test_normal_events_have_normal_label(self) -> None:
        events = generate_dataset(user_count=10, days=2, seed=11)
        for event in events:
            if not event.is_anomaly:
                self.assertEqual(event.scenario, "normal")
                self.assertIsNone(event.incident_id)

    def test_jsonl_writer_creates_summary(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=3)
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "events.jsonl"
            summary = write_jsonl(events, output)

            self.assertTrue(output.exists())
            summary_file = Path(temp_dir) / "events-summary.json"
            self.assertTrue(summary_file.exists())

            lines = output.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), summary["event_count"])
            json.loads(lines[0])


if __name__ == "__main__":
    unittest.main()

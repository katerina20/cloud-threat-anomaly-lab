"""Normal-only generation: backward compatibility and label guarantees."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctal.generator import generate_dataset
from ctal.schema import SecurityEvent
from test_detection_cli import run_cli


def comparable(events: list[SecurityEvent]) -> list[str]:
    """Canonical event payloads with the (unseeded) random UUID fields removed.

    Events sharing a timestamp are ordered by their random event_id, so the
    comparison must be order-independent as well as UUID-independent.
    """
    stripped = []
    for event in events:
        payload = event.to_dict()
        payload.pop("event_id")
        payload.pop("incident_id")
        stripped.append(json.dumps(payload, sort_keys=True))
    return sorted(stripped)


class NormalOnlyGeneratorTests(unittest.TestCase):
    def test_default_behavior_is_unchanged(self) -> None:
        # include_scenarios defaults to True and must reproduce the historical
        # output exactly for the same seed (event/incident UUIDs are the only
        # unseeded values).
        legacy = generate_dataset(user_count=8, days=2, seed=42)
        explicit = generate_dataset(user_count=8, days=2, seed=42, include_scenarios=True)
        self.assertEqual(comparable(legacy), comparable(explicit))
        self.assertTrue(any(event.is_anomaly for event in legacy))

    def test_normal_only_injects_no_scenarios(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=42, include_scenarios=False)
        self.assertTrue(events)
        self.assertEqual({event.scenario for event in events}, {"normal"})

    def test_normal_only_labels(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=42, include_scenarios=False)
        for event in events:
            self.assertFalse(event.is_anomaly)
            self.assertIsNone(event.incident_id)

    def test_normal_only_events_match_the_default_runs_normal_events(self) -> None:
        # Scenario injection only appends events; the normal activity itself is
        # identical between the two modes for the same seed.
        normal_only = generate_dataset(user_count=8, days=2, seed=42, include_scenarios=False)
        full = generate_dataset(user_count=8, days=2, seed=42)
        full_normal = [event for event in full if not event.is_anomaly]
        self.assertEqual(comparable(normal_only), comparable(full_normal))

    def test_ordinary_failures_and_denials_still_occur(self) -> None:
        # Failed and denied results are part of normal activity and must not be
        # removed by normal-only mode.
        events = generate_dataset(user_count=25, days=7, seed=42, include_scenarios=False)
        results = {event.result for event in events}
        self.assertIn("failure", results)
        self.assertIn("denied", results)


class NormalOnlyCliTests(unittest.TestCase):
    def test_generate_normal_only_smoke_test(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "training.jsonl"
            code, stdout, stderr = run_cli(
                "generate",
                "--users",
                "8",
                "--days",
                "2",
                "--seed",
                "42",
                "--normal-only",
                "--out",
                str(output),
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue(output.exists())
            payload = json.loads(stdout)
            self.assertEqual(payload["anomaly_count"], 0)
            self.assertEqual(payload["normal_count"], payload["event_count"])
            self.assertEqual(payload["scenario_counts"], {"normal": payload["event_count"]})


if __name__ == "__main__":
    unittest.main()

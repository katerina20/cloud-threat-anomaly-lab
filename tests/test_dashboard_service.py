"""Dashboard service layer: dataset summary, upload parsing, and analyses."""

from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import fields
from pathlib import Path

from ctal.dashboard.models import AnalysisMethod, DatasetSummary
from ctal.dashboard.service import (
    parse_uploaded_events,
    run_analysis,
    summarize_dataset,
    upload_fingerprint,
)
from ctal.detection.engine import DetectionInputError
from ctal.generator import generate_dataset
from detection_support import make_event, timestamp
from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED


class DatasetSummaryTests(unittest.TestCase):
    def test_empty_dataset(self) -> None:
        summary = summarize_dataset([])
        self.assertEqual(summary.event_count, 0)
        self.assertIsNone(summary.start_timestamp)
        self.assertIsNone(summary.end_timestamp)
        self.assertEqual(summary.actor_count, 0)
        self.assertEqual(summary.total_bytes_transferred, 0)
        self.assertEqual(summary.maximum_request_count_5m, 0)

    def test_single_event(self) -> None:
        event = make_event(bytes_transferred=1234, request_count_5m=7, auth_failures_15m=2)
        summary = summarize_dataset([event])
        self.assertEqual(summary.event_count, 1)
        self.assertEqual(summary.start_timestamp, event.timestamp)
        self.assertEqual(summary.end_timestamp, event.timestamp)
        self.assertEqual(summary.actor_count, 1)
        self.assertEqual(summary.total_bytes_transferred, 1234)
        self.assertEqual(summary.maximum_request_count_5m, 7)
        self.assertEqual(summary.maximum_auth_failures_15m, 2)

    def test_multiple_events_and_counts(self) -> None:
        events = [
            make_event(timestamp=timestamp(day=1), actor_id="user-001", action="a.read"),
            make_event(timestamp=timestamp(day=2), actor_id="user-002", action="a.read"),
            make_event(timestamp=timestamp(day=3), actor_id="user-001", action="b.write"),
        ]
        summary = summarize_dataset(events)
        self.assertEqual(summary.event_count, 3)
        self.assertEqual(summary.actor_count, 2)
        self.assertEqual(summary.action_counts["a.read"], 2)
        self.assertEqual(summary.action_counts["b.write"], 1)
        self.assertEqual(summary.start_timestamp, timestamp(day=1))
        self.assertEqual(summary.end_timestamp, timestamp(day=3))

    def test_counts_are_deterministically_ordered(self) -> None:
        events = [
            make_event(action="z.same"),
            make_event(action="a.same"),
            make_event(action="m.top"),
            make_event(action="m.top"),
        ]
        counts = summarize_dataset(events).action_counts
        self.assertEqual(list(counts), ["m.top", "a.same", "z.same"])

    def test_summary_uses_no_labels(self) -> None:
        names = {field.name for field in fields(DatasetSummary)}
        for label in ("is_anomaly", "scenario", "incident_id"):
            self.assertNotIn(label, names)
        labeled = [
            make_event(is_anomaly=True, scenario="bulk_data_download", incident_id="inc-1")
        ]
        unlabeled = [make_event(event_id=labeled[0].event_id, timestamp=labeled[0].timestamp)]
        self.assertEqual(
            summarize_dataset(labeled).to_dict(), summarize_dataset(unlabeled).to_dict()
        )


class UploadParsingTests(unittest.TestCase):
    @staticmethod
    def _payload(count: int = 3) -> bytes:
        import json

        lines = [
            json.dumps(
                make_event(timestamp=timestamp(day=1, minute=index)).to_dict(),
                sort_keys=True,
            )
            for index in range(count)
        ]
        return ("\n".join(lines) + "\n").encode("utf-8")

    def test_valid_upload_is_parsed(self) -> None:
        events = parse_uploaded_events(self._payload())
        self.assertEqual(len(events), 3)

    def test_upload_is_not_written_to_disk(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            original = os.getcwd()
            os.chdir(temp_dir)
            try:
                parse_uploaded_events(self._payload())
                self.assertEqual(list(Path(temp_dir).iterdir()), [])
            finally:
                os.chdir(original)

    def test_size_limit_is_enforced(self) -> None:
        with self.assertRaises(DetectionInputError) as caught:
            parse_uploaded_events(b"x" * (2 * 1024 * 1024), max_upload_mb=1)
        self.assertIn("above the configured limit", str(caught.exception))

    def test_malformed_json_is_reported_with_the_line(self) -> None:
        with self.assertRaises(DetectionInputError) as caught:
            parse_uploaded_events(b'{"event_id": oops}\n', source="upload.jsonl")
        self.assertIn("upload.jsonl:1", str(caught.exception))

    def test_invalid_schema_is_reported(self) -> None:
        with self.assertRaises(DetectionInputError):
            parse_uploaded_events(b'{"event_id": "evt-1"}\n')

    def test_non_utf8_is_reported(self) -> None:
        with self.assertRaises(DetectionInputError) as caught:
            parse_uploaded_events(b"\xff\xfe\x00broken")
        self.assertIn("UTF-8", str(caught.exception))

    def test_empty_upload_is_reported(self) -> None:
        with self.assertRaises(DetectionInputError):
            parse_uploaded_events(b"\n\n")

    def test_fingerprint_is_stable(self) -> None:
        data = self._payload()
        self.assertEqual(upload_fingerprint(data), upload_fingerprint(data))
        self.assertNotEqual(upload_fingerprint(data), upload_fingerprint(data + b" "))


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = generate_dataset(user_count=8, days=3, seed=42)

    def _view(self, method: AnalysisMethod, **kwargs: object):
        return run_analysis(self.events, method, **kwargs)  # type: ignore[arg-type]

    def test_rule_analysis(self) -> None:
        view = self._view(AnalysisMethod.RULE)
        self.assertEqual(view.total_events, len(self.events))
        self.assertEqual(view.summary["detector"], "rule")
        self.assertIsNone(view.baseline_gate_threshold)
        self.assertEqual(view.total_alerts, view.summary["total_alerts"])

    def test_statistical_always_analysis(self) -> None:
        view = self._view(AnalysisMethod.STATISTICAL_ALWAYS)
        self.assertEqual(view.summary["baseline_update_policy"], "always")
        self.assertEqual(view.summary["baseline_updates_skipped"], 0)

    def test_statistical_risk_gated_analysis(self) -> None:
        view = self._view(AnalysisMethod.STATISTICAL_RISK_GATED, baseline_gate_threshold=25)
        self.assertEqual(view.summary["baseline_update_policy"], "risk_gated")
        self.assertEqual(view.baseline_gate_threshold, 25)

    def test_alert_rows_are_joined_with_event_context(self) -> None:
        view = self._view(AnalysisMethod.RULE)
        self.assertTrue(view.alert_rows)
        for row in view.alert_rows:
            self.assertIn(row.actor_type, {"human", "service_account", "workload"})
            self.assertTrue(row.resource_type)
            self.assertEqual(row.detector, AnalysisMethod.RULE.label)

    def test_results_match_the_direct_detector(self) -> None:
        # The dashboard must not change detector behavior: alert ids and scores
        # equal a direct registry run.
        from ctal.detection.registry import build_detector

        engine = build_detector("rule", 25)
        results = engine.process(self.events)
        direct = [(a.event_id, a.risk_score) for a in engine.alerts(results)]
        view = self._view(AnalysisMethod.RULE, alert_threshold=25)
        self.assertEqual([(r.event_id, r.risk_score) for r in view.alert_rows], direct)

    def test_isolation_forest_requires_a_model(self) -> None:
        with self.assertRaises(DetectionInputError) as caught:
            self._view(AnalysisMethod.ISOLATION_FOREST)
        self.assertIn("trusted", str(caught.exception))

    @unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
    def test_isolation_forest_with_trusted_model(self) -> None:
        from ml_support import train_small_bundle

        bundle = train_small_bundle()
        view = self._view(AnalysisMethod.ISOLATION_FOREST, model_bundle=bundle)
        self.assertEqual(view.total_events, len(self.events))
        self.assertIsNotNone(view.model_metadata)
        assert view.model_metadata is not None
        self.assertEqual(view.model_metadata["feature_schema_version"], 1)
        for row in view.alert_rows:
            self.assertIn("ml", row.detail)

    def test_invalid_threshold_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._view(AnalysisMethod.RULE, alert_threshold=101)


if __name__ == "__main__":
    unittest.main()

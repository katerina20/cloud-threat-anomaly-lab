from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import fields
from pathlib import Path

from ctal.detection import (
    DEFAULT_ALERT_THRESHOLD,
    GROUND_TRUTH_FIELDS,
    DetectionInputError,
    EventFeatures,
    RuleBasedDetectionEngine,
    build_summary,
    read_events,
    write_alerts,
    write_summary,
)
from ctal.detection.baseline import MIN_BASELINE_EVENTS
from ctal.generator import generate_dataset, write_jsonl
from detection_support import make_event, make_history, timestamp


class EngineProcessingTests(unittest.TestCase):
    def test_returns_one_result_per_event(self) -> None:
        events = make_history(5)
        results = RuleBasedDetectionEngine().process(events)
        self.assertEqual(len(results), len(events))
        self.assertEqual({r.event_id for r in results}, {e.event_id for e in events})

    def test_results_are_chronological_even_for_unsorted_input(self) -> None:
        events = [
            make_event(timestamp=timestamp(day=3)),
            make_event(timestamp=timestamp(day=1)),
            make_event(timestamp=timestamp(day=2)),
        ]
        results = RuleBasedDetectionEngine().process(events)
        self.assertEqual(
            [r.timestamp for r in results],
            [timestamp(day=1), timestamp(day=2), timestamp(day=3)],
        )

    def test_events_are_not_mutated(self) -> None:
        events = make_history(4)
        before = [event.to_dict() for event in events]
        RuleBasedDetectionEngine().process(events)
        self.assertEqual([event.to_dict() for event in events], before)

    def test_repeated_runs_are_deterministic(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=5)
        engine = RuleBasedDetectionEngine()
        first = [r.to_dict() for r in engine.process(events)]
        second = [r.to_dict() for r in engine.process(events)]
        third = [r.to_dict() for r in RuleBasedDetectionEngine().process(events)]
        self.assertEqual(first, second)
        self.assertEqual(first, third)


class SequentialBaselineTests(unittest.TestCase):
    def test_first_events_do_not_alert_on_new_ip(self) -> None:
        events = [
            make_event(timestamp=timestamp(hour=10, minute=index), source_ip=f"198.51.100.{index}")
            for index in range(MIN_BASELINE_EVENTS)
        ]
        results = RuleBasedDetectionEngine().process(events)
        for result in results:
            self.assertNotIn("new_source_ip", result.matched_rules)
            self.assertEqual(result.risk_score, 0)

    def test_new_ip_alerts_once_history_is_sufficient(self) -> None:
        events = make_history(MIN_BASELINE_EVENTS)
        events.append(make_event(timestamp=timestamp(hour=10, minute=30), source_ip="203.0.113.41"))
        results = RuleBasedDetectionEngine().process(events)
        self.assertIn("new_source_ip", results[-1].matched_rules)
        self.assertEqual(results[-1].risk_score, 20)

    def test_new_region_alerts_once_history_is_sufficient(self) -> None:
        events = make_history(MIN_BASELINE_EVENTS)
        events.append(make_event(timestamp=timestamp(hour=10, minute=30), source_region="eu-west"))
        results = RuleBasedDetectionEngine().process(events)
        self.assertIn("new_source_region", results[-1].matched_rules)

    def test_unusual_hour_alerts_once_history_is_sufficient(self) -> None:
        events = make_history(MIN_BASELINE_EVENTS, hour=10)
        events.append(make_event(timestamp=timestamp(day=2, hour=3)))
        results = RuleBasedDetectionEngine().process(events)
        self.assertIn("unusual_activity_hour", results[-1].matched_rules)

    def test_baseline_updates_only_after_scoring(self) -> None:
        # The fourth event introduces a new IP; the fifth reuses it and must be
        # quiet, proving the baseline absorbed the event after it was scored.
        events = make_history(MIN_BASELINE_EVENTS)
        events.append(make_event(timestamp=timestamp(hour=10, minute=30), source_ip="203.0.113.41"))
        events.append(make_event(timestamp=timestamp(hour=10, minute=31), source_ip="203.0.113.41"))
        results = RuleBasedDetectionEngine().process(events)
        self.assertIn("new_source_ip", results[-2].matched_rules)
        self.assertNotIn("new_source_ip", results[-1].matched_rules)

    def test_baselines_are_isolated_per_actor(self) -> None:
        events = make_history(MIN_BASELINE_EVENTS, actor_id="user-001")
        events.append(
            make_event(
                timestamp=timestamp(hour=10, minute=30),
                actor_id="user-002",
                source_ip="203.0.113.41",
            )
        )
        results = RuleBasedDetectionEngine().process(events)
        self.assertEqual(results[-1].actor_id, "user-002")
        self.assertEqual(results[-1].matched_rules, ())


class ScoringTests(unittest.TestCase):
    def test_score_is_capped_at_100_through_the_engine(self) -> None:
        events = make_history(MIN_BASELINE_EVENTS)
        events.append(
            make_event(
                timestamp=timestamp(day=2, hour=3),
                source_ip="203.0.113.41",
                source_region="eu-west",
                action="secrets.read",
                resource_id="secret/prod/database-password",
                resource_type="secret",
                resource_sensitivity="critical",
                environment="production",
                actor_type="human",
                request_count_5m=500,
                bytes_transferred=2_000_000_000,
                auth_failures_15m=9,
            )
        )
        result = RuleBasedDetectionEngine().process(events)[-1]
        self.assertEqual(result.risk_score, 100)
        self.assertEqual(result.severity, "critical")
        self.assertEqual(len(result.matched_rules), len(result.reasons))

    def test_each_matched_rule_has_one_reason(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=9)
        for result in RuleBasedDetectionEngine().process(events):
            self.assertEqual(len(result.matched_rules), len(result.reasons))
            for reason in result.reasons:
                self.assertTrue(reason.strip())

    def test_benign_event_scores_zero(self) -> None:
        results = RuleBasedDetectionEngine().process(make_history(4))
        self.assertEqual([r.risk_score for r in results], [0, 0, 0, 0])
        self.assertEqual([r.severity for r in results], ["low"] * 4)


class AlertThresholdTests(unittest.TestCase):
    def test_default_threshold_is_25(self) -> None:
        self.assertEqual(DEFAULT_ALERT_THRESHOLD, 25)
        self.assertEqual(RuleBasedDetectionEngine().alert_threshold, 25)

    def test_alerts_respect_the_threshold(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=13)
        engine = RuleBasedDetectionEngine(alert_threshold=50)
        results = engine.process(events)
        alerts = engine.alerts(results)
        self.assertTrue(all(alert.risk_score >= 50 for alert in alerts))
        self.assertTrue(all(alert.severity in {"high", "critical"} for alert in alerts))

    def test_alerts_accept_a_per_call_threshold(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=13)
        engine = RuleBasedDetectionEngine()
        results = engine.process(events)
        self.assertGreaterEqual(len(engine.alerts(results, threshold=0)), len(engine.alerts(results)))

    def test_invalid_thresholds_are_rejected(self) -> None:
        for threshold in (-1, 101):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                RuleBasedDetectionEngine(alert_threshold=threshold)


class GroundTruthLeakageTests(unittest.TestCase):
    """The detector must never read the synthetic labels."""

    def test_event_features_exclude_ground_truth_fields(self) -> None:
        feature_names = {field.name for field in fields(EventFeatures)}
        self.assertEqual(feature_names & GROUND_TRUTH_FIELDS, set())

    def test_labels_do_not_change_detection_output(self) -> None:
        shared = {
            "event_id": "evt-leak-001",
            "timestamp": timestamp(hour=3),
            "actor_id": "user-777",
            "actor_type": "human",
            "source_ip": "203.0.113.41",
            "source_region": "eu-west",
            "action": "iam.role.update",
            "resource_id": "identity/role/global-admin",
            "resource_type": "identity",
            "resource_sensitivity": "critical",
            "result": "success",
            "environment": "production",
            "request_count_5m": 150,
            "bytes_transferred": 600_000_000,
            "auth_failures_15m": 5,
        }
        unlabeled = make_event(**shared, is_anomaly=False, scenario="normal", incident_id=None)
        labeled = make_event(
            **shared,
            is_anomaly=True,
            scenario="privilege_escalation",
            incident_id="inc-abc-123",
        )

        engine = RuleBasedDetectionEngine()
        first = engine.process([unlabeled])[0]
        second = engine.process([labeled])[0]

        self.assertEqual(first.risk_score, second.risk_score)
        self.assertEqual(first.severity, second.severity)
        self.assertEqual(first.matched_rules, second.matched_rules)
        self.assertEqual(first.reasons, second.reasons)
        # incident_id is carried as context only.
        self.assertIsNone(first.incident_id)
        self.assertEqual(second.incident_id, "inc-abc-123")

    def test_labels_do_not_change_dataset_level_output(self) -> None:
        history = make_history(MIN_BASELINE_EVENTS, actor_id="user-500")
        anomalous = {
            "timestamp": timestamp(day=2, hour=2),
            "actor_id": "user-500",
            "source_ip": "203.0.113.99",
            "action": "kubernetes.pod.exec",
            "resource_id": "cluster/prod/pod/payments",
            "resource_type": "kubernetes",
            "resource_sensitivity": "critical",
            "environment": "production",
        }
        unlabeled = [*history, make_event(event_id="evt-x", **anomalous)]
        labeled = [
            *history,
            make_event(
                event_id="evt-x",
                **anomalous,
                is_anomaly=True,
                scenario="privileged_kubernetes_exec",
                incident_id="inc-999",
            ),
        ]

        engine = RuleBasedDetectionEngine()
        scored_unlabeled = [
            (r.risk_score, r.severity, r.matched_rules, r.reasons)
            for r in engine.process(unlabeled)
        ]
        scored_labeled = [
            (r.risk_score, r.severity, r.matched_rules, r.reasons) for r in engine.process(labeled)
        ]
        self.assertEqual(scored_unlabeled, scored_labeled)


class JsonlIoTests(unittest.TestCase):
    def test_read_events_roundtrips_a_generated_dataset(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=21)
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "events.jsonl"
            write_jsonl(events, path)
            loaded = read_events(path)
        self.assertEqual([event.to_dict() for event in loaded], [e.to_dict() for e in events])

    def test_read_events_reports_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaises(DetectionInputError) as ctx:
                read_events(Path(temp_dir) / "absent.jsonl")
        self.assertIn("not found", str(ctx.exception))

    def test_read_events_reports_malformed_json_with_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "bad.jsonl"
            path.write_text('{"event_id": "evt-1"\n', encoding="utf-8")
            with self.assertRaises(DetectionInputError) as ctx:
                read_events(path)
        self.assertIn("invalid JSON", str(ctx.exception))
        self.assertIn(":1", str(ctx.exception))

    def test_read_events_rejects_invalid_schema(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "bad-schema.jsonl"
            payload = make_event().to_dict()
            payload["environment"] = "moon-base"
            path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            with self.assertRaises(DetectionInputError) as ctx:
                read_events(path)
        self.assertIn("invalid event", str(ctx.exception))

    def test_read_events_rejects_unknown_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "extra.jsonl"
            payload = make_event().to_dict()
            payload["surprise"] = True
            path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            with self.assertRaises(DetectionInputError):
                read_events(path)

    def test_read_events_skips_blank_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "blanks.jsonl"
            payload = json.dumps(make_event().to_dict())
            path.write_text(f"{payload}\n\n{payload}\n", encoding="utf-8")
            self.assertEqual(len(read_events(path)), 2)

    def test_write_alerts_produces_one_json_object_per_line(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=33)
        engine = RuleBasedDetectionEngine()
        alerts = engine.alerts(engine.process(events))
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "nested" / "alerts.jsonl"
            written = write_alerts(alerts, path)

            self.assertTrue(path.exists())
            self.assertEqual(written, len(alerts))
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), len(alerts))
            first = json.loads(lines[0])
            self.assertEqual(
                set(first),
                {
                    "event_id",
                    "timestamp",
                    "actor_id",
                    "incident_id",
                    "risk_score",
                    "severity",
                    "matched_rules",
                    "reasons",
                    "action",
                    "environment",
                    "resource_id",
                    "source_ip",
                    "source_region",
                },
            )


class SummaryTests(unittest.TestCase):
    def _summary(self, seed: int = 42, threshold: int = 25) -> dict[str, object]:
        events = generate_dataset(user_count=8, days=2, seed=seed)
        engine = RuleBasedDetectionEngine(alert_threshold=threshold)
        results = engine.process(events)
        return build_summary(results, engine.alerts(results), threshold)

    def test_summary_contains_required_keys(self) -> None:
        summary = self._summary()
        self.assertEqual(
            set(summary),
            {
                "detector",
                "total_events",
                "total_alerts",
                "alerts_by_severity",
                "matched_rule_counts",
                "average_alert_score",
                "maximum_alert_score",
                "alert_threshold",
            },
        )

    def test_summary_identifies_the_rule_detector_by_default(self) -> None:
        self.assertEqual(self._summary()["detector"], "rule")

    def test_summary_counts_are_consistent(self) -> None:
        summary = self._summary()
        by_severity = summary["alerts_by_severity"]
        assert isinstance(by_severity, dict)
        self.assertEqual(sum(by_severity.values()), summary["total_alerts"])
        self.assertGreater(summary["total_events"], summary["total_alerts"])
        self.assertLessEqual(summary["maximum_alert_score"], 100)

    def test_summary_has_no_nan_values(self) -> None:
        summary = self._summary()
        for key in ("average_alert_score", "maximum_alert_score"):
            value = summary[key]
            assert isinstance(value, (int, float))
            self.assertEqual(value, value)  # NaN is the only value unequal to itself

    def test_empty_alert_summary_uses_zero_scores(self) -> None:
        engine = RuleBasedDetectionEngine()
        results = engine.process(make_history(4))
        summary = build_summary(results, engine.alerts(results), DEFAULT_ALERT_THRESHOLD)
        self.assertEqual(summary["total_alerts"], 0)
        self.assertEqual(summary["average_alert_score"], 0)
        self.assertEqual(summary["maximum_alert_score"], 0)
        self.assertEqual(summary["matched_rule_counts"], {})
        self.assertEqual(
            summary["alerts_by_severity"],
            {"low": 0, "medium": 0, "high": 0, "critical": 0},
        )

    def test_write_summary_creates_readable_json(self) -> None:
        summary = self._summary()
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "nested" / "summary.json"
            write_summary(summary, path)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), summary)


if __name__ == "__main__":
    unittest.main()

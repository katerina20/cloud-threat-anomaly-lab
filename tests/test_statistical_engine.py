from __future__ import annotations

import unittest
from dataclasses import fields

from ctal.detection.models import GROUND_TRUTH_FIELDS, StatisticalFeatures
from ctal.detection.statistical_baseline import MIN_STATISTICAL_SAMPLES
from ctal.detection.statistical_engine import (
    ROBUST_Z_BANDS,
    SIGNAL_DATA_TRANSFER_OUTLIER,
    SIGNAL_REQUEST_VELOCITY_OUTLIER,
    StatisticalDetectionEngine,
    weight_for_robust_z,
)
from ctal.generator import generate_dataset
from detection_support import make_event, timestamp


def quiet_history(count: int = MIN_STATISTICAL_SAMPLES, **overrides: object) -> list:
    """Baseline events with small, steady request and byte volumes."""
    return [
        make_event(
            timestamp=timestamp(day=1, hour=10, minute=index),
            request_count_5m=5 + (index % 3),
            bytes_transferred=1_000_000 + (index * 1_000),
            **overrides,
        )
        for index in range(count)
    ]


class WeightBandTests(unittest.TestCase):
    def test_bands_map_to_expected_weights(self) -> None:
        cases = {0.0: 0, 3.49: 0, 3.5: 20, 4.9: 20, 5.0: 30, 7.9: 30, 8.0: 40, 50.0: 40}
        for robust_z, expected in cases.items():
            with self.subTest(robust_z=robust_z):
                self.assertEqual(weight_for_robust_z(robust_z), expected)

    def test_bands_are_ordered_strongest_first(self) -> None:
        minimums = [minimum for minimum, _ in ROBUST_Z_BANDS]
        self.assertEqual(minimums, sorted(minimums, reverse=True))


class RequestVelocityOutlierTests(unittest.TestCase):
    def test_velocity_outlier_is_detected(self) -> None:
        events = quiet_history()
        events.append(make_event(timestamp=timestamp(day=2, hour=10), request_count_5m=800))
        result = StatisticalDetectionEngine().process(events)[-1]

        self.assertIn(SIGNAL_REQUEST_VELOCITY_OUTLIER, result.matched_rules)
        self.assertGreaterEqual(result.risk_score, 20)

    def test_no_signal_before_minimum_samples(self) -> None:
        events = quiet_history(MIN_STATISTICAL_SAMPLES - 1)
        events.append(make_event(timestamp=timestamp(day=2, hour=10), request_count_5m=5_000))
        results = StatisticalDetectionEngine().process(events)
        self.assertEqual(results[-1].risk_score, 0)
        self.assertEqual(results[-1].matched_rules, ())

    def test_ordinary_velocity_produces_no_signal(self) -> None:
        events = quiet_history()
        events.append(make_event(timestamp=timestamp(day=2, hour=10), request_count_5m=6))
        self.assertEqual(StatisticalDetectionEngine().process(events)[-1].risk_score, 0)

    def test_quiet_event_produces_no_signal(self) -> None:
        # One-sided scoring: unusually low activity is not an alert.
        events = quiet_history()
        events.append(make_event(timestamp=timestamp(day=2, hour=10), request_count_5m=0))
        self.assertEqual(StatisticalDetectionEngine().process(events)[-1].risk_score, 0)

    def test_explanation_is_readable(self) -> None:
        events = quiet_history()
        events.append(make_event(timestamp=timestamp(day=2, hour=10), request_count_5m=800))
        result = StatisticalDetectionEngine().process(events)[-1]

        reason = result.reasons[0]
        self.assertIn("Request velocity is a statistical outlier", reason)
        self.assertIn("800 requests in 5 minutes", reason)
        self.assertIn("historical median of", reason)
        self.assertIn("robust z-score", reason)
        self.assertIn("prior actor/action observations", reason)


class DataTransferOutlierTests(unittest.TestCase):
    def test_transfer_outlier_is_detected(self) -> None:
        events = quiet_history()
        events.append(
            make_event(timestamp=timestamp(day=2, hour=10), bytes_transferred=2_000_000_000)
        )
        result = StatisticalDetectionEngine().process(events)[-1]

        self.assertIn(SIGNAL_DATA_TRANSFER_OUTLIER, result.matched_rules)
        self.assertGreaterEqual(result.risk_score, 20)

    def test_zero_byte_event_never_produces_a_transfer_signal(self) -> None:
        events = quiet_history()
        events.append(make_event(timestamp=timestamp(day=2, hour=10), bytes_transferred=0))
        result = StatisticalDetectionEngine().process(events)[-1]
        self.assertNotIn(SIGNAL_DATA_TRANSFER_OUTLIER, result.matched_rules)

    def test_explanation_uses_readable_bytes(self) -> None:
        events = quiet_history()
        events.append(
            make_event(timestamp=timestamp(day=2, hour=10), bytes_transferred=1_500_000_000)
        )
        result = StatisticalDetectionEngine().process(events)[-1]

        reason = next(r for r in result.reasons if "Data transfer" in r)
        self.assertIn("Data transfer volume is a statistical outlier", reason)
        self.assertIn("1.50 GB", reason)
        self.assertIn("robust z-score", reason)

    def test_signal_context_carries_the_raw_integer(self) -> None:
        events = quiet_history()
        events.append(
            make_event(timestamp=timestamp(day=2, hour=10), bytes_transferred=1_500_000_000)
        )
        result = StatisticalDetectionEngine().process(events)[-1]

        context = next(s for s in result.signals if s.signal_id == SIGNAL_DATA_TRANSFER_OUTLIER)
        self.assertEqual(context.value, 1_500_000_000)
        self.assertEqual(context.metric, "bytes_transferred")
        self.assertGreater(context.sample_count, 0)
        self.assertIn(context.baseline_scope, {"actor_action", "actor_resource_type", "actor"})

        payload = result.to_dict()
        self.assertEqual(payload["signals"][0]["value"], 1_500_000_000)


class CombinedSignalTests(unittest.TestCase):
    def _extreme(self) -> list:
        events = quiet_history()
        events.append(
            make_event(
                timestamp=timestamp(day=2, hour=10),
                request_count_5m=5_000,
                bytes_transferred=5_000_000_000,
            )
        )
        return events

    def test_both_signals_can_match_one_event(self) -> None:
        result = StatisticalDetectionEngine().process(self._extreme())[-1]
        self.assertEqual(
            result.matched_rules,
            (SIGNAL_REQUEST_VELOCITY_OUTLIER, SIGNAL_DATA_TRANSFER_OUTLIER),
        )
        self.assertEqual(len(result.reasons), 2)
        self.assertEqual(len(result.signals), 2)

    def test_signal_ordering_is_stable(self) -> None:
        events = self._extreme()
        first = StatisticalDetectionEngine().process(events)[-1]
        second = StatisticalDetectionEngine().process(events)[-1]
        self.assertEqual(first.matched_rules, second.matched_rules)
        self.assertEqual(first.reasons, second.reasons)

    def test_score_is_capped_at_100(self) -> None:
        # Two metrics cap at 40 each, so 100 needs the cap to be exercised
        # through the shared aggregation helper.
        from ctal.detection.statistical_engine import aggregate_score
        from ctal.detection.models import SignalContext
        from ctal.detection.statistical_engine import StatisticalMatch

        context = SignalContext(
            signal_id="x",
            metric="m",
            value=1,
            baseline_median=1.0,
            robust_z=9.0,
            sample_count=9,
            baseline_scope="actor",
        )
        matches = [StatisticalMatch(f"sig-{i}", 40, "reason", context) for i in range(4)]
        self.assertEqual(aggregate_score(matches), 100)

    def test_severity_mapping_is_reused(self) -> None:
        result = StatisticalDetectionEngine().process(self._extreme())[-1]
        self.assertEqual(result.risk_score, 80)
        self.assertEqual(result.severity, "critical")


class EngineContractTests(unittest.TestCase):
    def test_one_result_per_event(self) -> None:
        events = quiet_history(12)
        results = StatisticalDetectionEngine().process(events)
        self.assertEqual(len(results), len(events))
        self.assertEqual({r.event_id for r in results}, {e.event_id for e in events})

    def test_results_are_chronological(self) -> None:
        events = [
            make_event(timestamp=timestamp(day=3)),
            make_event(timestamp=timestamp(day=1)),
            make_event(timestamp=timestamp(day=2)),
        ]
        results = StatisticalDetectionEngine().process(events)
        self.assertEqual(
            [r.timestamp for r in results],
            [timestamp(day=1), timestamp(day=2), timestamp(day=3)],
        )

    def test_events_are_not_mutated(self) -> None:
        events = quiet_history(10)
        before = [event.to_dict() for event in events]
        StatisticalDetectionEngine().process(events)
        self.assertEqual([event.to_dict() for event in events], before)

    def test_no_state_is_shared_between_process_calls(self) -> None:
        events = quiet_history()
        events.append(make_event(timestamp=timestamp(day=2, hour=10), request_count_5m=800))
        engine = StatisticalDetectionEngine()
        first = [r.to_dict() for r in engine.process(events)]
        second = [r.to_dict() for r in engine.process(events)]
        third = [r.to_dict() for r in StatisticalDetectionEngine().process(events)]
        self.assertEqual(first, second)
        self.assertEqual(first, third)

    def test_alerts_respect_threshold(self) -> None:
        events = generate_dataset(user_count=8, days=3, seed=17)
        engine = StatisticalDetectionEngine(alert_threshold=30)
        results = engine.process(events)
        self.assertTrue(all(a.risk_score >= 30 for a in engine.alerts(results)))

    def test_invalid_threshold_is_rejected(self) -> None:
        for threshold in (-1, 101):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                StatisticalDetectionEngine(alert_threshold=threshold)

    def test_every_signal_has_exactly_one_reason(self) -> None:
        events = generate_dataset(user_count=8, days=3, seed=23)
        for result in StatisticalDetectionEngine().process(events):
            self.assertEqual(len(result.matched_rules), len(result.reasons))
            self.assertEqual(len(result.matched_rules), len(result.signals))
            for reason in result.reasons:
                self.assertTrue(reason.strip())


class StatisticalLeakageTests(unittest.TestCase):
    """The statistical detector must never read the synthetic labels."""

    def test_projection_excludes_ground_truth_fields(self) -> None:
        names = {field.name for field in fields(StatisticalFeatures)}
        self.assertEqual(names & GROUND_TRUTH_FIELDS, set())

    def test_projection_exposes_no_ground_truth_attributes(self) -> None:
        projection = StatisticalFeatures.from_event(
            make_event(is_anomaly=True, scenario="bulk_data_download", incident_id="inc-1")
        )
        for field_name in GROUND_TRUTH_FIELDS:
            with self.subTest(field=field_name):
                self.assertFalse(hasattr(projection, field_name))

    def test_projection_excludes_non_statistical_features(self) -> None:
        # Categorical risk signals belong to the rule detector.
        names = {field.name for field in fields(StatisticalFeatures)}
        for field_name in (
            "resource_sensitivity",
            "environment",
            "source_ip",
            "source_region",
            "auth_failures_15m",
        ):
            with self.subTest(field=field_name):
                self.assertNotIn(field_name, names)

    def test_labels_do_not_change_detection_output(self) -> None:
        shared = {
            "event_id": "evt-stat-leak-001",
            "timestamp": timestamp(day=2, hour=10),
            "actor_id": "user-001",
            "request_count_5m": 5_000,
            "bytes_transferred": 5_000_000_000,
        }
        history = quiet_history()
        unlabeled = [*history, make_event(**shared, is_anomaly=False, scenario="normal")]
        labeled = [
            *history,
            make_event(
                **shared,
                is_anomaly=True,
                scenario="bulk_data_download",
                incident_id="inc-abc-123",
            ),
        ]

        engine = StatisticalDetectionEngine()
        first = engine.process(unlabeled)[-1]
        second = engine.process(labeled)[-1]

        self.assertEqual(first.risk_score, second.risk_score)
        self.assertEqual(first.severity, second.severity)
        self.assertEqual(first.matched_rules, second.matched_rules)
        self.assertEqual(first.reasons, second.reasons)
        # incident_id survives as context only.
        self.assertIsNone(first.incident_id)
        self.assertEqual(second.incident_id, "inc-abc-123")

    def test_labels_do_not_change_dataset_level_output(self) -> None:
        def scored(labeled: bool) -> list[tuple]:
            events = list(quiet_history())
            marker: dict[str, object] = (
                {"is_anomaly": True, "scenario": "bulk_data_download", "incident_id": "inc-9"}
                if labeled
                else {}
            )
            events.append(
                make_event(
                    event_id="evt-fixed",
                    timestamp=timestamp(day=2, hour=10),
                    request_count_5m=900,
                    bytes_transferred=3_000_000_000,
                    **marker,
                )
            )
            return [
                (r.risk_score, r.severity, r.matched_rules, r.reasons)
                for r in StatisticalDetectionEngine().process(events)
            ]

        self.assertEqual(scored(labeled=False), scored(labeled=True))

    def test_incident_id_does_not_affect_baseline_selection(self) -> None:
        # Two runs whose only difference is incident_id must score identically,
        # which also proves incident_id plays no part in scope selection.
        def scored(incident: str | None) -> list[int]:
            events = [
                make_event(
                    timestamp=timestamp(day=1, hour=10, minute=index),
                    request_count_5m=5,
                    bytes_transferred=1_000,
                    **(
                        {"incident_id": incident, "is_anomaly": True, "scenario": "new_region_login"}
                        if incident
                        else {}
                    ),
                )
                for index in range(MIN_STATISTICAL_SAMPLES)
            ]
            events.append(make_event(timestamp=timestamp(day=2), request_count_5m=900))
            return [r.risk_score for r in StatisticalDetectionEngine().process(events)]

        self.assertEqual(scored(None), scored("inc-777"))


if __name__ == "__main__":
    unittest.main()

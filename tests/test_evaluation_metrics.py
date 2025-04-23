from __future__ import annotations

import unittest

from ctal.detection.models import DetectionResult, severity_for_score
from ctal.evaluation import (
    EvaluationError,
    align_results,
    evaluate_events,
    evaluate_incidents,
    evaluate_scenarios,
    safe_divide,
)
from ctal.schema import SecurityEvent
from detection_support import make_event, timestamp


def result_for(event: SecurityEvent, score: int) -> DetectionResult:
    """Build a DetectionResult for an event, as a detector would have."""
    return DetectionResult(
        event_id=event.event_id,
        timestamp=event.timestamp,
        actor_id=event.actor_id,
        incident_id=event.incident_id,
        risk_score=score,
        severity=severity_for_score(score),
        matched_rules=("some_rule",) if score else (),
        reasons=("because",) if score else (),
    )


def anomalous(scenario: str = "privilege_escalation", **overrides: object) -> SecurityEvent:
    payload: dict[str, object] = {
        "is_anomaly": True,
        "scenario": scenario,
        "incident_id": "inc-1",
    }
    payload.update(overrides)
    return make_event(**payload)


class SafeDivideTests(unittest.TestCase):
    def test_normal_division(self) -> None:
        self.assertEqual(safe_divide(1, 4), 0.25)

    def test_zero_denominator_returns_zero(self) -> None:
        self.assertEqual(safe_divide(5, 0), 0.0)

    def test_zero_numerator(self) -> None:
        self.assertEqual(safe_divide(0, 5), 0.0)


class AlignmentTests(unittest.TestCase):
    def test_alignment_maps_event_ids(self) -> None:
        events = [make_event(), make_event()]
        results = [result_for(event, 0) for event in events]
        aligned = align_results(events, results)
        self.assertEqual(set(aligned), {event.event_id for event in events})

    def test_duplicate_event_ids_are_rejected(self) -> None:
        event = make_event(event_id="evt-dup")
        duplicate = make_event(event_id="evt-dup")
        results = [result_for(event, 0), result_for(duplicate, 0)]
        with self.assertRaises(EvaluationError) as ctx:
            align_results([event, duplicate], results)
        self.assertIn("duplicate", str(ctx.exception))

    def test_duplicate_result_ids_are_rejected(self) -> None:
        events = [make_event(), make_event()]
        results = [result_for(events[0], 0), result_for(events[0], 0)]
        with self.assertRaises(EvaluationError):
            align_results(events, results)

    def test_count_mismatch_is_rejected(self) -> None:
        events = [make_event(), make_event()]
        with self.assertRaises(EvaluationError) as ctx:
            align_results(events, [result_for(events[0], 0)])
        self.assertIn("one result per event", str(ctx.exception))

    def test_unknown_result_id_is_rejected(self) -> None:
        events = [make_event()]
        stranger = make_event()
        with self.assertRaises(EvaluationError):
            align_results(events, [result_for(stranger, 0)])


class EventLevelTests(unittest.TestCase):
    def test_perfect_predictions(self) -> None:
        events = [anomalous(), make_event()]
        results = [result_for(events[0], 90), result_for(events[1], 0)]
        metrics = evaluate_events(events, results, threshold=25)

        self.assertEqual(metrics["true_positives"], 1)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["true_negatives"], 1)
        self.assertEqual(metrics["false_negatives"], 0)
        self.assertEqual(metrics["precision"], 1.0)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual(metrics["f1_score"], 1.0)
        self.assertEqual(metrics["false_positive_rate"], 0.0)
        self.assertEqual(metrics["specificity"], 1.0)
        self.assertEqual(metrics["accuracy"], 1.0)

    def test_all_negative_predictions(self) -> None:
        events = [anomalous(), make_event()]
        results = [result_for(event, 0) for event in events]
        metrics = evaluate_events(events, results, threshold=25)

        self.assertEqual(metrics["true_positives"], 0)
        self.assertEqual(metrics["false_negatives"], 1)
        # No predicted positives at all: precision has a zero denominator.
        self.assertEqual(metrics["precision"], 0.0)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["f1_score"], 0.0)
        self.assertEqual(metrics["accuracy"], 0.5)

    def test_all_positive_predictions(self) -> None:
        events = [anomalous(), make_event()]
        results = [result_for(event, 90) for event in events]
        metrics = evaluate_events(events, results, threshold=25)

        self.assertEqual(metrics["true_positives"], 1)
        self.assertEqual(metrics["false_positives"], 1)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual(metrics["false_positive_rate"], 1.0)
        self.assertEqual(metrics["specificity"], 0.0)

    def test_mixed_confusion_matrix(self) -> None:
        events = [anomalous(), anomalous(), make_event(), make_event(), make_event()]
        scores = [90, 0, 50, 0, 0]
        results = [result_for(event, score) for event, score in zip(events, scores)]
        metrics = evaluate_events(events, results, threshold=25)

        self.assertEqual(metrics["true_positives"], 1)
        self.assertEqual(metrics["false_negatives"], 1)
        self.assertEqual(metrics["false_positives"], 1)
        self.assertEqual(metrics["true_negatives"], 2)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 0.5)
        self.assertEqual(metrics["f1_score"], 0.5)
        self.assertAlmostEqual(metrics["false_positive_rate"], 1 / 3)
        self.assertAlmostEqual(metrics["specificity"], 2 / 3)
        self.assertEqual(metrics["accuracy"], 0.6)
        self.assertEqual(metrics["total_events"], 5)
        self.assertEqual(metrics["total_labeled_anomalies"], 2)
        self.assertEqual(metrics["total_labeled_normal"], 3)
        self.assertEqual(metrics["total_predicted_alerts"], 2)

    def test_no_labeled_anomalies_gives_zero_recall_not_nan(self) -> None:
        events = [make_event(), make_event()]
        results = [result_for(event, 0) for event in events]
        metrics = evaluate_events(events, results, threshold=25)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["f1_score"], 0.0)

    def test_threshold_boundary_is_inclusive(self) -> None:
        events = [anomalous()]
        results = [result_for(events[0], 25)]
        self.assertEqual(evaluate_events(events, results, threshold=25)["true_positives"], 1)

    def test_values_are_not_rounded(self) -> None:
        events = [anomalous(), make_event(), make_event(), make_event()]
        results = [result_for(events[0], 90), *(result_for(e, 90) for e in events[1:])]
        metrics = evaluate_events(events, results, threshold=25)
        self.assertEqual(metrics["precision"], 0.25)


class IncidentLevelTests(unittest.TestCase):
    def test_incident_detected_by_a_single_event(self) -> None:
        events = [
            anomalous(incident_id="inc-a"),
            anomalous(incident_id="inc-a"),
        ]
        results = [result_for(events[0], 0), result_for(events[1], 80)]
        metrics = evaluate_incidents(events, results, threshold=25)

        self.assertEqual(metrics["total_labeled_incidents"], 1)
        self.assertEqual(metrics["detected_incidents"], 1)
        self.assertEqual(metrics["incident_recall"], 1.0)
        self.assertEqual(metrics["detected_incident_ids"], ["inc-a"])
        self.assertEqual(metrics["missed_incident_ids"], [])

    def test_incident_detected_by_multiple_events_counts_once(self) -> None:
        events = [anomalous(incident_id="inc-a"), anomalous(incident_id="inc-a")]
        results = [result_for(event, 80) for event in events]
        metrics = evaluate_incidents(events, results, threshold=25)
        self.assertEqual(metrics["detected_incidents"], 1)

    def test_completely_missed_incident(self) -> None:
        events = [anomalous(incident_id="inc-b"), anomalous(incident_id="inc-b")]
        results = [result_for(event, 10) for event in events]
        metrics = evaluate_incidents(events, results, threshold=25)

        self.assertEqual(metrics["detected_incidents"], 0)
        self.assertEqual(metrics["missed_incidents"], 1)
        self.assertEqual(metrics["incident_recall"], 0.0)
        self.assertEqual(metrics["missed_incident_ids"], ["inc-b"])

    def test_anomalous_event_without_incident_id_is_excluded(self) -> None:
        lonely = make_event(is_anomaly=True, scenario="privilege_escalation", incident_id=None)
        metrics = evaluate_incidents([lonely], [result_for(lonely, 90)], threshold=25)
        self.assertEqual(metrics["total_labeled_incidents"], 0)
        self.assertEqual(metrics["incident_recall"], 0.0)

    def test_normal_events_never_form_incidents(self) -> None:
        normal = make_event()
        metrics = evaluate_incidents([normal], [result_for(normal, 90)], threshold=25)
        self.assertEqual(metrics["total_labeled_incidents"], 0)
        self.assertEqual(metrics["false_positive_event_count"], 1)

    def test_false_positive_events_are_counted(self) -> None:
        events = [make_event(), make_event(), anomalous()]
        results = [result_for(events[0], 90), result_for(events[1], 0), result_for(events[2], 90)]
        metrics = evaluate_incidents(events, results, threshold=25)
        self.assertEqual(metrics["false_positive_event_count"], 1)

    def test_incident_ids_are_sorted(self) -> None:
        events = [
            anomalous(incident_id="inc-c"),
            anomalous(incident_id="inc-a"),
            anomalous(incident_id="inc-b"),
        ]
        results = [result_for(event, 80) for event in events]
        metrics = evaluate_incidents(events, results, threshold=25)
        self.assertEqual(metrics["detected_incident_ids"], ["inc-a", "inc-b", "inc-c"])


class ScenarioLevelTests(unittest.TestCase):
    def test_detected_scenario(self) -> None:
        events = [anomalous(scenario="privilege_escalation")]
        metrics = evaluate_scenarios(events, [result_for(events[0], 70)], threshold=25)

        self.assertEqual(metrics["total_scenarios"], 1)
        self.assertEqual(metrics["detected_scenarios"], 1)
        self.assertEqual(metrics["scenario_recall"], 1.0)
        self.assertEqual(metrics["detected_scenario_names"], ["privilege_escalation"])
        entry = metrics["scenarios"][0]
        self.assertTrue(entry["detected"])
        self.assertEqual(entry["maximum_score"], 70)

    def test_missed_scenario(self) -> None:
        events = [anomalous(scenario="unexpected_secret_access")]
        metrics = evaluate_scenarios(events, [result_for(events[0], 10)], threshold=25)

        self.assertEqual(metrics["detected_scenarios"], 0)
        self.assertEqual(metrics["missed_scenario_names"], ["unexpected_secret_access"])
        self.assertEqual(metrics["scenario_recall"], 0.0)
        entry = metrics["scenarios"][0]
        self.assertFalse(entry["detected"])
        self.assertIsNone(entry["first_alert_timestamp"])

    def test_multiple_events_in_one_scenario(self) -> None:
        events = [
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=1)),
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=2)),
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=3)),
        ]
        results = [
            result_for(events[0], 0),
            result_for(events[1], 60),
            result_for(events[2], 90),
        ]
        metrics = evaluate_scenarios(events, results, threshold=25)
        entry = metrics["scenarios"][0]

        self.assertEqual(entry["total_events"], 3)
        self.assertEqual(entry["alerted_events"], 2)
        self.assertEqual(entry["maximum_score"], 90)

    def test_first_alert_timestamp_is_the_earliest_alerting_event(self) -> None:
        events = [
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=5)),
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=2)),
        ]
        # The later event alerts first in list order; the earlier one also alerts.
        results = [result_for(events[0], 90), result_for(events[1], 90)]
        entry = evaluate_scenarios(events, results, threshold=25)["scenarios"][0]
        self.assertEqual(entry["first_alert_timestamp"], timestamp(day=1, hour=2))

    def test_first_alert_timestamp_ignores_non_alerting_events(self) -> None:
        events = [
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=2)),
            anomalous(scenario="bulk_data_download", timestamp=timestamp(day=1, hour=6)),
        ]
        results = [result_for(events[0], 0), result_for(events[1], 90)]
        entry = evaluate_scenarios(events, results, threshold=25)["scenarios"][0]
        self.assertEqual(entry["first_alert_timestamp"], timestamp(day=1, hour=6))

    def test_normal_events_are_excluded(self) -> None:
        normal = make_event()
        metrics = evaluate_scenarios([normal], [result_for(normal, 90)], threshold=25)
        self.assertEqual(metrics["total_scenarios"], 0)
        self.assertEqual(metrics["scenarios"], [])
        self.assertEqual(metrics["scenario_recall"], 0.0)

    def test_scenarios_are_sorted(self) -> None:
        events = [
            anomalous(scenario="privilege_escalation"),
            anomalous(scenario="bulk_data_download"),
            anomalous(scenario="new_region_login"),
        ]
        results = [result_for(event, 80) for event in events]
        metrics = evaluate_scenarios(events, results, threshold=25)
        self.assertEqual(
            [entry["scenario"] for entry in metrics["scenarios"]],
            ["bulk_data_download", "new_region_login", "privilege_escalation"],
        )
        self.assertEqual(
            metrics["detected_scenario_names"],
            ["bulk_data_download", "new_region_login", "privilege_escalation"],
        )


if __name__ == "__main__":
    unittest.main()

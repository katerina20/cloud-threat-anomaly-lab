"""Evaluation metrics for detector results.

This package is the **only** place allowed to read the synthetic ground-truth
fields ``is_anomaly``, ``scenario``, and ``incident_id``. Everything here runs
strictly after detection has finished, on results that were produced without any
access to those labels.
"""

from __future__ import annotations

from datetime import datetime
from typing import Sequence

from ..detection.models import DetectionResult
from ..schema import SecurityEvent


#: The generator's label for non-attack activity. Never an attack scenario.
NORMAL_SCENARIO = "normal"


class EvaluationError(Exception):
    """Raised when events and detection results cannot be aligned."""


def safe_divide(numerator: float, denominator: float) -> float:
    """Divide, returning 0.0 for a zero denominator instead of NaN or infinity."""
    if denominator == 0:
        return 0.0
    return numerator / denominator


def align_results(
    events: Sequence[SecurityEvent],
    results: Sequence[DetectionResult],
) -> dict[str, DetectionResult]:
    """Map event_id to its result, failing loudly if the two do not correspond."""
    event_ids = [event.event_id for event in events]
    result_ids = [result.event_id for result in results]

    if len(set(event_ids)) != len(event_ids):
        raise EvaluationError("events contain duplicate event_id values")
    if len(set(result_ids)) != len(result_ids):
        raise EvaluationError("results contain duplicate event_id values")
    if len(result_ids) != len(event_ids):
        raise EvaluationError(
            f"expected one result per event: {len(event_ids)} events, {len(result_ids)} results"
        )

    unknown = set(result_ids) - set(event_ids)
    if unknown:
        raise EvaluationError(
            f"results refer to unknown event_id values: {', '.join(sorted(unknown))}"
        )
    missing = set(event_ids) - set(result_ids)
    if missing:
        raise EvaluationError(
            f"events have no detection result: {', '.join(sorted(missing))}"
        )

    return {result.event_id: result for result in results}


def _is_alert(result: DetectionResult, threshold: int) -> bool:
    return result.risk_score >= threshold


def evaluate_events(
    events: Sequence[SecurityEvent],
    results: Sequence[DetectionResult],
    threshold: int,
) -> dict[str, float | int]:
    """Event-level confusion matrix and derived rates. Values are not rounded."""
    by_event = align_results(events, results)

    true_positives = false_positives = true_negatives = false_negatives = 0
    for event in events:
        predicted = _is_alert(by_event[event.event_id], threshold)
        if event.is_anomaly and predicted:
            true_positives += 1
        elif event.is_anomaly:
            false_negatives += 1
        elif predicted:
            false_positives += 1
        else:
            true_negatives += 1

    precision = safe_divide(true_positives, true_positives + false_positives)
    recall = safe_divide(true_positives, true_positives + false_negatives)

    return {
        "true_positives": true_positives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "false_negatives": false_negatives,
        "precision": precision,
        "recall": recall,
        "f1_score": safe_divide(2 * precision * recall, precision + recall),
        "false_positive_rate": safe_divide(false_positives, false_positives + true_negatives),
        "specificity": safe_divide(true_negatives, true_negatives + false_positives),
        "accuracy": safe_divide(true_positives + true_negatives, len(events)),
        "total_events": len(events),
        "total_labeled_anomalies": true_positives + false_negatives,
        "total_labeled_normal": true_negatives + false_positives,
        "total_predicted_alerts": true_positives + false_positives,
    }


def evaluate_incidents(
    events: Sequence[SecurityEvent],
    results: Sequence[DetectionResult],
    threshold: int,
) -> dict[str, object]:
    """Incident-level recall over labeled anomalous incidents.

    An incident counts as detected when at least one of its events reaches the
    threshold. There is deliberately no incident-level precision: normal events
    carry no incident_id, so any "false-positive incident" would be invented.
    ``false_positive_event_count`` is reported instead to keep that gap visible.
    """
    by_event = align_results(events, results)

    detected: set[str] = set()
    known: set[str] = set()
    for event in events:
        if not event.is_anomaly or event.incident_id is None:
            continue
        known.add(event.incident_id)
        if _is_alert(by_event[event.event_id], threshold):
            detected.add(event.incident_id)

    missed = known - detected
    false_positive_events = sum(
        1
        for event in events
        if not event.is_anomaly and _is_alert(by_event[event.event_id], threshold)
    )

    return {
        "total_labeled_incidents": len(known),
        "detected_incidents": len(detected),
        "missed_incidents": len(missed),
        "incident_recall": safe_divide(len(detected), len(known)),
        "detected_incident_ids": sorted(detected),
        "missed_incident_ids": sorted(missed),
        "false_positive_event_count": false_positive_events,
    }


def evaluate_scenarios(
    events: Sequence[SecurityEvent],
    results: Sequence[DetectionResult],
    threshold: int,
) -> dict[str, object]:
    """Per-scenario recall over labeled attack scenarios."""
    by_event = align_results(events, results)

    grouped: dict[str, list[SecurityEvent]] = {}
    for event in events:
        if not event.is_anomaly or event.scenario == NORMAL_SCENARIO:
            continue
        grouped.setdefault(event.scenario, []).append(event)

    breakdown: list[dict[str, object]] = []
    detected_names: list[str] = []
    missed_names: list[str] = []

    for scenario in sorted(grouped):
        scenario_events = grouped[scenario]
        alerted = [
            event
            for event in scenario_events
            if _is_alert(by_event[event.event_id], threshold)
        ]
        detected = bool(alerted)
        (detected_names if detected else missed_names).append(scenario)

        first_alert = (
            min(alerted, key=lambda event: datetime.fromisoformat(event.timestamp)).timestamp
            if alerted
            else None
        )
        breakdown.append(
            {
                "scenario": scenario,
                "total_events": len(scenario_events),
                "alerted_events": len(alerted),
                "detected": detected,
                "maximum_score": max(
                    by_event[event.event_id].risk_score for event in scenario_events
                ),
                "first_alert_timestamp": first_alert,
            }
        )

    return {
        "total_scenarios": len(grouped),
        "detected_scenarios": len(detected_names),
        "missed_scenarios": len(missed_names),
        "scenario_recall": safe_divide(len(detected_names), len(grouped)),
        "detected_scenario_names": detected_names,
        "missed_scenario_names": missed_names,
        "scenarios": breakdown,
    }

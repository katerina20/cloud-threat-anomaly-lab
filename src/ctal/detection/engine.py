"""Sequential rule-based detection engine and the shared JSONL/JSON helpers.

The input/output helpers, threshold validation, chronological ordering, and
summary building in this module are shared by every detector, not just the
rule-based one.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Iterable, Sequence

from ..schema import SecurityEvent
from .baseline import BaselineStore
from .models import (
    DETECTOR_RULE,
    MAX_RISK_SCORE,
    MIN_RISK_SCORE,
    SEVERITY_ORDER,
    DetectionResult,
    EventFeatures,
    severity_for_score,
)
from .rules import RULE_EVALUATORS, RuleEvaluator, aggregate_score, evaluate_rules


#: Results at or above this score are reported as alerts (medium and above).
DEFAULT_ALERT_THRESHOLD = 25


class DetectionInputError(Exception):
    """Raised for user-facing input problems (bad path, JSON, or schema)."""


def validate_threshold(threshold: int) -> int:
    """Ensure an alert threshold is inside the valid score range."""
    if not isinstance(threshold, int) or isinstance(threshold, bool):
        raise ValueError("threshold must be an int")
    if not MIN_RISK_SCORE <= threshold <= MAX_RISK_SCORE:
        raise ValueError(f"threshold must be between {MIN_RISK_SCORE} and {MAX_RISK_SCORE}")
    return threshold


def stable_chronological_order(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
    """CTAL's single chronological ordering contract, shared by every detector.

    Events are ordered by parsed timestamp; events with **identical** timestamps
    keep their original input order (Python's sort is stable). Arbitrary
    identifiers (``event_id``), ground-truth fields, actor identity, and actions
    never influence processing order, so changing UUID values can never change
    sequential behavior.

    For exact timestamp ties, source order is the only available ordering
    signal: deliberately reordering tied source rows is a semantic input change
    and may legitimately change sequential behavioral analysis.

    The input is materialized exactly once, events are never mutated, and the
    result is a new list.
    """
    return sorted(events, key=lambda event: datetime.fromisoformat(event.timestamp))


def select_alerts(
    results: Iterable[DetectionResult],
    threshold: int,
) -> list[DetectionResult]:
    """Filter results down to those at or above ``threshold``."""
    validate_threshold(threshold)
    return [result for result in results if result.risk_score >= threshold]


class RuleBasedDetectionEngine:
    """Scores events chronologically against transparent rules.

    Baseline state is created per :meth:`process` call, so repeated runs on the
    same engine instance produce identical results.
    """

    def __init__(
        self,
        alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
        evaluators: Sequence[RuleEvaluator] = RULE_EVALUATORS,
    ) -> None:
        self.alert_threshold = validate_threshold(alert_threshold)
        self._evaluators = tuple(evaluators)

    def score_event(
        self,
        features: EventFeatures,
        baseline_store: BaselineStore,
    ) -> tuple[int, tuple[str, ...], tuple[str, ...]]:
        """Score one event against the actor's baseline as it stands right now."""
        baseline = baseline_store.get(features.actor_id)
        matches = evaluate_rules(features, baseline, self._evaluators)
        score = aggregate_score(matches)
        matched_rules = tuple(match.rule_id for match in matches)
        reasons = tuple(match.reason for match in matches)
        return score, matched_rules, reasons

    def process(self, events: Iterable[SecurityEvent]) -> list[DetectionResult]:
        """Return one DetectionResult per event, in chronological order."""
        baseline_store = BaselineStore()
        results: list[DetectionResult] = []

        for event in stable_chronological_order(events):
            features = EventFeatures.from_event(event)
            score, matched_rules, reasons = self.score_event(features, baseline_store)
            results.append(
                DetectionResult(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    actor_id=event.actor_id,
                    # Contextual metadata only: never read by any rule.
                    incident_id=event.incident_id,
                    risk_score=score,
                    severity=severity_for_score(score),
                    matched_rules=matched_rules,
                    reasons=reasons,
                    action=event.action,
                    environment=event.environment,
                    resource_id=event.resource_id,
                    source_ip=event.source_ip,
                    source_region=event.source_region,
                )
            )
            # Update the baseline only after scoring, never before.
            baseline_store.observe(features)

        return results

    def alerts(
        self,
        results: Iterable[DetectionResult],
        threshold: int | None = None,
    ) -> list[DetectionResult]:
        """Filter results down to those at or above the alert threshold."""
        effective = self.alert_threshold if threshold is None else threshold
        return select_alerts(results, effective)


# --------------------------------------------------------------------------
# JSONL input / output helpers
# --------------------------------------------------------------------------


def parse_events_text(text: str, source: str = "input") -> list[SecurityEvent]:
    """Parse and validate SecurityEvent JSONL from an in-memory string.

    ``source`` labels error messages (a file path, or e.g. "upload"). This is
    the single JSONL validation path: file- and upload-based loading both go
    through it.
    """
    events: list[SecurityEvent] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise DetectionInputError(
                f"{source}:{line_number}: invalid JSON ({exc.msg})"
            ) from exc
        if not isinstance(payload, dict):
            raise DetectionInputError(
                f"{source}:{line_number}: expected a JSON object, got {type(payload).__name__}"
            )
        try:
            events.append(SecurityEvent(**payload))
        except TypeError as exc:
            raise DetectionInputError(
                f"{source}:{line_number}: event does not match the SecurityEvent schema ({exc})"
            ) from exc
        except ValueError as exc:
            raise DetectionInputError(f"{source}:{line_number}: invalid event ({exc})") from exc
    return events


def read_events(input_path: Path) -> list[SecurityEvent]:
    """Load and validate SecurityEvent objects from a JSONL file."""
    try:
        text = input_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise DetectionInputError(f"input file not found: {input_path}") from exc
    except OSError as exc:
        raise DetectionInputError(f"could not read input file {input_path}: {exc}") from exc
    return parse_events_text(text, source=str(input_path))


def write_alerts(alerts: Iterable[DetectionResult], output_path: Path) -> int:
    """Write alert results to JSONL and return how many were written."""
    alert_list = list(alerts)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    # newline="" keeps the explicit "\n" below from being translated to CRLF on
    # Windows, so committed artifacts hash identically on every platform.
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        for alert in alert_list:
            handle.write(json.dumps(alert.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
    return len(alert_list)


def build_summary(
    results: Sequence[DetectionResult],
    alerts: Sequence[DetectionResult],
    threshold: int,
    detector: str = DETECTOR_RULE,
) -> dict[str, object]:
    """Build the detection summary report. Contains no NaN values."""
    alerts_by_severity = {severity: 0 for severity in SEVERITY_ORDER}
    for alert in alerts:
        alerts_by_severity[alert.severity] += 1

    matched_rule_counts: dict[str, int] = {}
    for alert in alerts:
        for rule_id in alert.matched_rules:
            matched_rule_counts[rule_id] = matched_rule_counts.get(rule_id, 0) + 1

    scores = [alert.risk_score for alert in alerts]
    average_score = round(sum(scores) / len(scores), 2) if scores else 0
    maximum_score = max(scores) if scores else 0

    return {
        "detector": detector,
        "total_events": len(results),
        "total_alerts": len(alerts),
        "alerts_by_severity": alerts_by_severity,
        "matched_rule_counts": dict(sorted(matched_rule_counts.items())),
        "average_alert_score": average_score,
        "maximum_alert_score": maximum_score,
        "alert_threshold": threshold,
    }


def write_summary(summary: dict[str, object], summary_path: Path) -> None:
    """Write the summary report as formatted JSON."""
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )

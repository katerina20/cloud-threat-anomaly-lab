"""Detector selection and single-detector file orchestration.

This module is the one place that knows about every detector, which keeps
``engine.py`` and ``statistical_engine.py`` independent of each other.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Protocol

from ..schema import SecurityEvent
from .baseline_policy import (
    DEFAULT_BASELINE_GATE_THRESHOLD,
    BaselineUpdatePolicy,
    cli_policy_name,
    validate_gate_threshold,
    validate_policy,
)
from .engine import (
    DEFAULT_ALERT_THRESHOLD,
    DetectionInputError,
    RuleBasedDetectionEngine,
    build_summary,
    read_events,
    validate_threshold,
    write_alerts,
    write_summary,
)
from .models import DETECTOR_NAMES, DETECTOR_RULE, DETECTOR_STATISTICAL, DetectionResult
from .statistical_engine import StatisticalDetectionEngine, build_baseline_update_summary


class DetectionEngine(Protocol):
    """The behavior every detector shares."""

    alert_threshold: int

    def process(self, events: Iterable[SecurityEvent]) -> list[DetectionResult]: ...

    def alerts(
        self,
        results: Iterable[DetectionResult],
        threshold: int | None = None,
    ) -> list[DetectionResult]: ...


def build_detector(
    detector: str,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    baseline_update_policy: BaselineUpdatePolicy = BaselineUpdatePolicy.ALWAYS,
    baseline_gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
) -> DetectionEngine:
    """Construct a detector by name.

    The baseline options belong to the statistical detector only. Their default
    values are accepted alongside the rule detector (argparse always supplies
    them), but a non-default value with the rule detector is a user error and is
    reported as one rather than silently ignored.
    """
    validate_threshold(threshold)
    validate_policy(baseline_update_policy)
    validate_gate_threshold(baseline_gate_threshold)
    if detector == DETECTOR_RULE:
        if baseline_update_policy is not BaselineUpdatePolicy.ALWAYS:
            raise DetectionInputError(
                f"baseline update policy {cli_policy_name(baseline_update_policy)!r} applies "
                "only to the statistical detector; the rule detector keeps no statistical "
                "baseline (use --detector statistical)"
            )
        if baseline_gate_threshold != DEFAULT_BASELINE_GATE_THRESHOLD:
            raise DetectionInputError(
                f"baseline gate threshold {baseline_gate_threshold} applies only to the "
                "statistical detector; the rule detector keeps no statistical baseline "
                "(use --detector statistical)"
            )
        return RuleBasedDetectionEngine(alert_threshold=threshold)
    if detector == DETECTOR_STATISTICAL:
        return StatisticalDetectionEngine(
            alert_threshold=threshold,
            baseline_update_policy=baseline_update_policy,
            baseline_gate_threshold=baseline_gate_threshold,
        )
    supported = ", ".join(DETECTOR_NAMES)
    raise DetectionInputError(f"unsupported detector {detector!r}; choose one of: {supported}")


def detect_file(
    input_path: Path,
    alerts_path: Path,
    summary_path: Path,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    detector: str = DETECTOR_RULE,
    baseline_update_policy: BaselineUpdatePolicy = BaselineUpdatePolicy.ALWAYS,
    baseline_gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
) -> dict[str, object]:
    """Run one detector over a JSONL file and write the alert and summary outputs."""
    validate_threshold(threshold)
    engine = build_detector(detector, threshold, baseline_update_policy, baseline_gate_threshold)
    events = read_events(input_path)
    results = engine.process(events)
    alerts = engine.alerts(results)

    write_alerts(alerts, alerts_path)
    summary = build_summary(results, alerts, threshold, detector)
    if detector == DETECTOR_STATISTICAL:
        summary.update(
            build_baseline_update_summary(
                baseline_update_policy, baseline_gate_threshold, results
            )
        )
    write_summary(summary, summary_path)
    return summary

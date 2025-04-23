"""Detector selection and single-detector file orchestration.

This module is the one place that knows about every detector, which keeps
``engine.py`` and ``statistical_engine.py`` independent of each other.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Protocol

from ..schema import SecurityEvent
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
from .statistical_engine import StatisticalDetectionEngine


class DetectionEngine(Protocol):
    """The behavior every detector shares."""

    alert_threshold: int

    def process(self, events: Iterable[SecurityEvent]) -> list[DetectionResult]: ...

    def alerts(
        self,
        results: Iterable[DetectionResult],
        threshold: int | None = None,
    ) -> list[DetectionResult]: ...


def build_detector(detector: str, threshold: int = DEFAULT_ALERT_THRESHOLD) -> DetectionEngine:
    """Construct a detector by name."""
    validate_threshold(threshold)
    if detector == DETECTOR_RULE:
        return RuleBasedDetectionEngine(alert_threshold=threshold)
    if detector == DETECTOR_STATISTICAL:
        return StatisticalDetectionEngine(alert_threshold=threshold)
    supported = ", ".join(DETECTOR_NAMES)
    raise DetectionInputError(f"unsupported detector {detector!r}; choose one of: {supported}")


def detect_file(
    input_path: Path,
    alerts_path: Path,
    summary_path: Path,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    detector: str = DETECTOR_RULE,
) -> dict[str, object]:
    """Run one detector over a JSONL file and write the alert and summary outputs."""
    validate_threshold(threshold)
    engine = build_detector(detector, threshold)
    events = read_events(input_path)
    results = engine.process(events)
    alerts = engine.alerts(results)

    write_alerts(alerts, alerts_path)
    summary = build_summary(results, alerts, threshold, detector)
    write_summary(summary, summary_path)
    return summary

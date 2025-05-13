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
from .models import (
    DETECTOR_ISOLATION_FOREST,
    DETECTOR_NAMES,
    DETECTOR_RULE,
    DETECTOR_STATISTICAL,
    DetectionResult,
)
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


def _reject_statistical_options(
    detector: str,
    baseline_update_policy: BaselineUpdatePolicy,
    baseline_gate_threshold: int,
) -> None:
    """Fail when statistical-only baseline options accompany another detector.

    Default values are accepted (argparse always supplies them); a non-default
    value would otherwise be silently ignored, which is worse than an error.
    """
    if baseline_update_policy is not BaselineUpdatePolicy.ALWAYS:
        raise DetectionInputError(
            f"baseline update policy {cli_policy_name(baseline_update_policy)!r} applies "
            f"only to the statistical detector; the {detector} detector keeps no "
            "statistical baseline (use --detector statistical)"
        )
    if baseline_gate_threshold != DEFAULT_BASELINE_GATE_THRESHOLD:
        raise DetectionInputError(
            f"baseline gate threshold {baseline_gate_threshold} applies only to the "
            f"statistical detector; the {detector} detector keeps no statistical "
            "baseline (use --detector statistical)"
        )


def build_detector(
    detector: str,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    baseline_update_policy: BaselineUpdatePolicy = BaselineUpdatePolicy.ALWAYS,
    baseline_gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
    model_path: Path | None = None,
) -> DetectionEngine:
    """Construct a detector by name.

    The baseline options belong to the statistical detector only, and
    ``model_path`` belongs to the Isolation Forest detector only; non-default
    values with any other detector are user errors, reported as such rather
    than silently ignored. scikit-learn is imported only when the Isolation
    Forest detector is actually requested.
    """
    validate_threshold(threshold)
    validate_policy(baseline_update_policy)
    validate_gate_threshold(baseline_gate_threshold)
    if detector != DETECTOR_ISOLATION_FOREST and model_path is not None:
        raise DetectionInputError(
            f"a model artifact applies only to the {DETECTOR_ISOLATION_FOREST} detector; "
            f"remove --model or use --detector {DETECTOR_ISOLATION_FOREST}"
        )
    if detector == DETECTOR_RULE:
        _reject_statistical_options(detector, baseline_update_policy, baseline_gate_threshold)
        return RuleBasedDetectionEngine(alert_threshold=threshold)
    if detector == DETECTOR_STATISTICAL:
        return StatisticalDetectionEngine(
            alert_threshold=threshold,
            baseline_update_policy=baseline_update_policy,
            baseline_gate_threshold=baseline_gate_threshold,
        )
    if detector == DETECTOR_ISOLATION_FOREST:
        _reject_statistical_options(detector, baseline_update_policy, baseline_gate_threshold)
        if model_path is None:
            raise DetectionInputError(
                f"the {DETECTOR_ISOLATION_FOREST} detector requires a trained model "
                "artifact; pass --model (train one with: ctal train). Model artifacts "
                "use pickle-compatible serialization — load only artifacts from "
                "trusted sources."
            )
        # Imported lazily so that rule and statistical detection never require
        # the optional ML dependency stack.
        from ..ml.model import IsolationForestDetectionEngine
        from ..ml.persistence import load_model_bundle

        bundle = load_model_bundle(model_path)
        return IsolationForestDetectionEngine(bundle, alert_threshold=threshold)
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
    model_path: Path | None = None,
) -> dict[str, object]:
    """Run one detector over a JSONL file and write the alert and summary outputs."""
    validate_threshold(threshold)
    engine = build_detector(
        detector,
        threshold,
        baseline_update_policy,
        baseline_gate_threshold,
        model_path=model_path,
    )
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
    if detector == DETECTOR_ISOLATION_FOREST:
        from ..ml.model import IsolationForestDetectionEngine

        assert isinstance(engine, IsolationForestDetectionEngine)
        bundle = engine.bundle
        assert model_path is not None
        summary["model"] = {
            "path": model_path.as_posix(),
            "model_format_version": bundle.model_format_version,
            "feature_schema_version": bundle.feature_schema_version,
            "training_event_count": bundle.training_event_count,
            "training_row_count": bundle.training_row_count,
            "training_sha256": bundle.training_sha256,
            "tail_start_quantile": bundle.calibration.tail_start_quantile,
        }
    write_summary(summary, summary_path)
    return summary

"""Data models for the explainable detectors.

``EventFeatures`` is the only view of an event the rules are allowed to see. It
deliberately omits the synthetic ground-truth fields (``is_anomaly``,
``scenario``, ``incident_id``) so that label leakage is impossible by
construction rather than by convention.

``StatisticalFeatures`` narrows that projection further, down to just the
identity and numeric metrics the statistical detector is allowed to analyse. It
is derived from ``EventFeatures``, so the labels are stripped in exactly one
place.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ..schema import SecurityEvent


MIN_RISK_SCORE = 0
MAX_RISK_SCORE = 100

SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"

#: Severity order from least to most severe; also the reporting order.
SEVERITY_ORDER: tuple[str, ...] = (
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)

#: Inclusive lower bound of each severity band, most severe first.
SEVERITY_THRESHOLDS: tuple[tuple[int, str], ...] = (
    (75, SEVERITY_CRITICAL),
    (50, SEVERITY_HIGH),
    (25, SEVERITY_MEDIUM),
    (0, SEVERITY_LOW),
)

#: Synthetic labels that must never influence a score, severity, or explanation.
GROUND_TRUTH_FIELDS: frozenset[str] = frozenset({"is_anomaly", "scenario", "incident_id"})

#: Detector identifiers understood by the CLI and reports.
DETECTOR_RULE = "rule"
DETECTOR_STATISTICAL = "statistical"
DETECTOR_ISOLATION_FOREST = "isolation-forest"
DETECTOR_NAMES: tuple[str, ...] = (DETECTOR_RULE, DETECTOR_STATISTICAL, DETECTOR_ISOLATION_FOREST)


def severity_for_score(score: int) -> str:
    """Map a risk score onto its severity band."""
    if not MIN_RISK_SCORE <= score <= MAX_RISK_SCORE:
        raise ValueError(f"risk_score must be between {MIN_RISK_SCORE} and {MAX_RISK_SCORE}")
    for minimum, severity in SEVERITY_THRESHOLDS:
        if score >= minimum:
            return severity
    raise AssertionError("severity thresholds must cover the whole score range")


@dataclass(frozen=True, slots=True)
class EventFeatures:
    """Observable, provider-neutral fields a rule may inspect."""

    event_id: str
    timestamp: datetime
    actor_id: str
    actor_type: str
    source_ip: str
    source_region: str
    action: str
    resource_id: str
    resource_type: str
    resource_sensitivity: str
    result: str
    environment: str
    bytes_transferred: int
    request_count_5m: int
    auth_failures_15m: int

    @property
    def hour(self) -> int:
        return self.timestamp.hour

    @classmethod
    def from_event(cls, event: SecurityEvent) -> EventFeatures:
        """Project a ``SecurityEvent`` onto its detectable features only."""
        return cls(
            event_id=event.event_id,
            timestamp=datetime.fromisoformat(event.timestamp),
            actor_id=event.actor_id,
            actor_type=event.actor_type,
            source_ip=event.source_ip,
            source_region=event.source_region,
            action=event.action,
            resource_id=event.resource_id,
            resource_type=event.resource_type,
            resource_sensitivity=event.resource_sensitivity,
            result=event.result,
            environment=event.environment,
            bytes_transferred=event.bytes_transferred,
            request_count_5m=event.request_count_5m,
            auth_failures_15m=event.auth_failures_15m,
        )


@dataclass(frozen=True, slots=True)
class StatisticalFeatures:
    """The only fields the statistical detector may analyse.

    Derived from :class:`EventFeatures`, so ground-truth labels are already gone
    before this narrowing happens. Categorical risk signals (sensitivity,
    environment, IP, region, auth failures) are deliberately absent: they belong
    to the rule-based detector, and excluding them here keeps the two detectors
    complementary rather than overlapping.
    """

    event_id: str
    timestamp: datetime
    actor_id: str
    action: str
    resource_type: str
    request_count_5m: int
    bytes_transferred: int

    @classmethod
    def from_features(cls, features: EventFeatures) -> StatisticalFeatures:
        """Narrow an already label-free projection down to statistical inputs."""
        return cls(
            event_id=features.event_id,
            timestamp=features.timestamp,
            actor_id=features.actor_id,
            action=features.action,
            resource_type=features.resource_type,
            request_count_5m=features.request_count_5m,
            bytes_transferred=features.bytes_transferred,
        )

    @classmethod
    def from_event(cls, event: SecurityEvent) -> StatisticalFeatures:
        """Project a ``SecurityEvent`` onto its statistical inputs only."""
        return cls.from_features(EventFeatures.from_event(event))


@dataclass(frozen=True, slots=True)
class SignalContext:
    """Machine-readable context behind one statistical signal.

    Carries the raw integer metric value alongside the derived statistics, so a
    consumer does not have to parse the human-readable explanation.
    """

    signal_id: str
    metric: str
    value: int
    baseline_median: float
    robust_z: float
    sample_count: int
    baseline_scope: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "metric": self.metric,
            "value": self.value,
            "baseline_median": round(self.baseline_median, 2),
            "robust_z": round(self.robust_z, 2),
            "sample_count": self.sample_count,
            "baseline_scope": self.baseline_scope,
        }


@dataclass(frozen=True, slots=True)
class MLScoreContext:
    """Machine-readable context behind one Isolation Forest result.

    ``contextual_observations`` are analyst-facing hints derived from the
    event's own novelty flags and simple training-baseline comparisons. They
    are deliberately **not** feature importances or model attribution — an
    Isolation Forest score cannot be exactly decomposed per feature here.
    """

    raw_anomaly_score: float
    anomaly_percentile: float
    tail_start_quantile: float
    model_feature_schema_version: int
    training_event_count: int
    training_row_count: int
    unknown_categorical_values: int
    contextual_observations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        from math import isfinite

        if not isfinite(self.raw_anomaly_score):
            raise ValueError("raw_anomaly_score must be finite")
        if not 0.0 <= self.anomaly_percentile <= 1.0:
            raise ValueError("anomaly_percentile must be between 0.0 and 1.0")
        if not 0.0 < self.tail_start_quantile < 1.0:
            raise ValueError("tail_start_quantile must be between 0.0 and 1.0 exclusive")
        if self.unknown_categorical_values < 0:
            raise ValueError("unknown_categorical_values must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_anomaly_score": round(self.raw_anomaly_score, 6),
            "anomaly_percentile": round(self.anomaly_percentile, 6),
            "tail_start_quantile": self.tail_start_quantile,
            "model_feature_schema_version": self.model_feature_schema_version,
            "training_event_count": self.training_event_count,
            "training_row_count": self.training_row_count,
            "unknown_categorical_values": self.unknown_categorical_values,
            "contextual_observations": list(self.contextual_observations),
        }


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """A scored event with the rules and explanations that produced the score."""

    event_id: str
    timestamp: str
    actor_id: str
    incident_id: str | None
    risk_score: int
    severity: str
    matched_rules: tuple[str, ...]
    reasons: tuple[str, ...]
    action: str = ""
    environment: str = ""
    resource_id: str = ""
    source_ip: str = ""
    source_region: str = ""
    #: Structured context for statistical signals. Empty for rule-based
    #: results, which keeps their serialized form unchanged.
    signals: tuple[SignalContext, ...] = ()
    #: Baseline-update diagnostics, set only by the statistical detector. All
    #: four are None for rule-based results, and are then omitted from the
    #: serialized form, which keeps rule alert JSON unchanged.
    baseline_update_policy: str | None = None
    baseline_gate_threshold: int | None = None
    baseline_updated: bool | None = None
    baseline_update_reason: str | None = None
    #: Structured context for Isolation Forest results. None for rule-based and
    #: statistical results, and then omitted from the serialized form.
    ml: MLScoreContext | None = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not isinstance(self.risk_score, int) or isinstance(self.risk_score, bool):
            raise TypeError("risk_score must be an int")
        if not MIN_RISK_SCORE <= self.risk_score <= MAX_RISK_SCORE:
            raise ValueError(f"risk_score must be between {MIN_RISK_SCORE} and {MAX_RISK_SCORE}")
        expected = severity_for_score(self.risk_score)
        if self.severity != expected:
            raise ValueError(f"severity {self.severity!r} does not match risk_score {self.risk_score}")
        if len(self.matched_rules) != len(self.reasons):
            raise ValueError("each matched rule must have exactly one reason")
        if len(set(self.matched_rules)) != len(self.matched_rules):
            raise ValueError("matched_rules must not contain duplicates")
        for signal in self.signals:
            if signal.signal_id not in self.matched_rules:
                raise ValueError(
                    f"signal {signal.signal_id!r} is not present in matched_rules"
                )
        diagnostics = (
            self.baseline_update_policy,
            self.baseline_gate_threshold,
            self.baseline_updated,
            self.baseline_update_reason,
        )
        if any(item is not None for item in diagnostics):
            if any(item is None for item in diagnostics):
                raise ValueError(
                    "baseline-update diagnostics must be set together or not at all"
                )
            if not isinstance(self.baseline_updated, bool):
                raise TypeError("baseline_updated must be a bool")
            if not isinstance(self.baseline_gate_threshold, int) or isinstance(
                self.baseline_gate_threshold, bool
            ):
                raise TypeError("baseline_gate_threshold must be an int")
            if not MIN_RISK_SCORE <= self.baseline_gate_threshold <= MAX_RISK_SCORE:
                raise ValueError(
                    f"baseline_gate_threshold must be between {MIN_RISK_SCORE} "
                    f"and {MAX_RISK_SCORE}"
                )
            if not str(self.baseline_update_policy).strip():
                raise ValueError("baseline_update_policy must be a non-empty string")
            if not str(self.baseline_update_reason).strip():
                raise ValueError("baseline_update_reason must be a non-empty string")

    @property
    def is_alert(self) -> bool:
        return self.severity != SEVERITY_LOW

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "actor_id": self.actor_id,
            "incident_id": self.incident_id,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "matched_rules": list(self.matched_rules),
            "reasons": list(self.reasons),
            "action": self.action,
            "environment": self.environment,
            "resource_id": self.resource_id,
            "source_ip": self.source_ip,
            "source_region": self.source_region,
        }
        if self.signals:
            payload["signals"] = [signal.to_dict() for signal in self.signals]
        if self.baseline_updated is not None:
            payload["baseline_update_policy"] = self.baseline_update_policy
            payload["baseline_gate_threshold"] = self.baseline_gate_threshold
            payload["baseline_updated"] = self.baseline_updated
            payload["baseline_update_reason"] = self.baseline_update_reason
        if self.ml is not None:
            payload["ml"] = self.ml.to_dict()
        return payload

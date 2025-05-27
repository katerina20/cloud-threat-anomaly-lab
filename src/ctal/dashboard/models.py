"""Immutable dashboard-facing view models.

These models flatten detector results and event context into display-ready
rows, so the UI layer never touches detector internals and never renders raw
dataclass reprs. Everything here is standard-library only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, unique
from typing import Any, Mapping

from ..detection.baseline_policy import BaselineUpdatePolicy
from ..detection.models import (
    DETECTOR_ISOLATION_FOREST,
    DETECTOR_RULE,
    DETECTOR_STATISTICAL,
)


@unique
class AnalysisMethod(Enum):
    """The four analysis methods the dashboard can present.

    Values match the ml-benchmark method keys, so benchmark reports and live
    analyses share one vocabulary.
    """

    RULE = "rule"
    STATISTICAL_ALWAYS = "statistical_always"
    STATISTICAL_RISK_GATED = "statistical_risk_gated"
    ISOLATION_FOREST = "isolation_forest"

    @property
    def label(self) -> str:
        return METHOD_LABELS[self]

    @property
    def detector_name(self) -> str:
        """The detector registry name behind this method."""
        if self is AnalysisMethod.RULE:
            return DETECTOR_RULE
        if self is AnalysisMethod.ISOLATION_FOREST:
            return DETECTOR_ISOLATION_FOREST
        return DETECTOR_STATISTICAL

    @property
    def baseline_policy(self) -> BaselineUpdatePolicy | None:
        """The statistical baseline policy, for statistical methods only."""
        if self is AnalysisMethod.STATISTICAL_ALWAYS:
            return BaselineUpdatePolicy.ALWAYS
        if self is AnalysisMethod.STATISTICAL_RISK_GATED:
            return BaselineUpdatePolicy.RISK_GATED
        return None


#: Display labels, reused wherever a method is named.
METHOD_LABELS: dict[AnalysisMethod, str] = {
    AnalysisMethod.RULE: "Rule-based",
    AnalysisMethod.STATISTICAL_ALWAYS: "Statistical — always baseline",
    AnalysisMethod.STATISTICAL_RISK_GATED: "Statistical — risk-gated baseline",
    AnalysisMethod.ISOLATION_FOREST: "Isolation Forest",
}

#: Stable presentation order.
METHOD_ORDER: tuple[AnalysisMethod, ...] = (
    AnalysisMethod.RULE,
    AnalysisMethod.STATISTICAL_ALWAYS,
    AnalysisMethod.STATISTICAL_RISK_GATED,
    AnalysisMethod.ISOLATION_FOREST,
)


@dataclass(frozen=True, slots=True)
class AlertRow:
    """One alert flattened for table display and export.

    ``incident_id`` is contextual metadata from the synthetic dataset only; it
    is never something a detector inferred.
    """

    event_id: str
    timestamp: str
    severity: str
    risk_score: int
    actor_id: str
    actor_type: str
    action: str
    environment: str
    resource_id: str
    resource_type: str
    resource_sensitivity: str
    result: str
    source_ip: str
    source_region: str
    matched: tuple[str, ...]
    reasons: tuple[str, ...]
    detector: str
    incident_id: str | None
    #: Serialized detector-specific context (signals / baseline diagnostics /
    #: ML context), straight from DetectionResult.to_dict extras.
    detail: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Deterministic serialization for exports; no repr values."""
        payload: dict[str, Any] = {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "actor_id": self.actor_id,
            "actor_type": self.actor_type,
            "action": self.action,
            "environment": self.environment,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "resource_sensitivity": self.resource_sensitivity,
            "result": self.result,
            "source_ip": self.source_ip,
            "source_region": self.source_region,
            "matched": list(self.matched),
            "reasons": list(self.reasons),
            "detector": self.detector,
            "incident_id": self.incident_id,
        }
        if self.detail:
            payload.update(dict(self.detail))
        return payload


#: Column order for tabular alert exports (CSV) and table display.
ALERT_TABLE_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "severity",
    "risk_score",
    "actor_id",
    "actor_type",
    "action",
    "environment",
    "resource_type",
    "resource_sensitivity",
    "result",
    "source_region",
    "matched",
    "detector",
    "incident_id",
    "event_id",
)


@dataclass(frozen=True, slots=True)
class DatasetSummary:
    """A label-free operational summary of one event collection."""

    event_count: int
    start_timestamp: str | None
    end_timestamp: str | None
    actor_count: int
    actor_type_counts: Mapping[str, int]
    environment_counts: Mapping[str, int]
    result_counts: Mapping[str, int]
    action_counts: Mapping[str, int]
    resource_type_counts: Mapping[str, int]
    sensitivity_counts: Mapping[str, int]
    source_region_counts: Mapping[str, int]
    total_bytes_transferred: int
    maximum_request_count_5m: int
    maximum_auth_failures_15m: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_count": self.event_count,
            "start_timestamp": self.start_timestamp,
            "end_timestamp": self.end_timestamp,
            "actor_count": self.actor_count,
            "actor_type_counts": dict(self.actor_type_counts),
            "environment_counts": dict(self.environment_counts),
            "result_counts": dict(self.result_counts),
            "action_counts": dict(self.action_counts),
            "resource_type_counts": dict(self.resource_type_counts),
            "sensitivity_counts": dict(self.sensitivity_counts),
            "source_region_counts": dict(self.source_region_counts),
            "total_bytes_transferred": self.total_bytes_transferred,
            "maximum_request_count_5m": self.maximum_request_count_5m,
            "maximum_auth_failures_15m": self.maximum_auth_failures_15m,
        }


@dataclass(frozen=True, slots=True)
class AnalysisView:
    """One completed analysis: results, alerts, and their display rows."""

    method: AnalysisMethod
    alert_threshold: int
    baseline_gate_threshold: int | None
    total_events: int
    summary: Mapping[str, Any]
    alert_rows: tuple[AlertRow, ...]
    dataset_summary: DatasetSummary
    model_metadata: Mapping[str, Any] | None = None

    @property
    def total_alerts(self) -> int:
        return len(self.alert_rows)

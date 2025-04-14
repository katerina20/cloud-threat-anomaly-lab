"""Explainable rule-based threat detection for canonical cloud-security events.

The detector is intentionally transparent: every point of every risk score comes
from a named rule with a fixed weight and a human-readable explanation.

Synthetic ground-truth fields (``is_anomaly``, ``scenario``, ``incident_id``) are
never used as detection features. Rules only receive
:class:`~ctal.detection.models.EventFeatures`, which does not carry them.
"""

from .baseline import HOUR_TOLERANCE, MIN_BASELINE_EVENTS, ActorBaseline, BaselineStore
from .engine import (
    DEFAULT_ALERT_THRESHOLD,
    DetectionInputError,
    RuleBasedDetectionEngine,
    build_summary,
    detect_file,
    read_events,
    validate_threshold,
    write_alerts,
    write_summary,
)
from .models import (
    GROUND_TRUTH_FIELDS,
    MAX_RISK_SCORE,
    MIN_RISK_SCORE,
    SEVERITY_ORDER,
    DetectionResult,
    EventFeatures,
    severity_for_score,
)
from .rules import ALL_RULE_IDS, RuleMatch, aggregate_score, evaluate_rules

__all__ = [
    "ALL_RULE_IDS",
    "ActorBaseline",
    "BaselineStore",
    "DEFAULT_ALERT_THRESHOLD",
    "DetectionInputError",
    "DetectionResult",
    "EventFeatures",
    "GROUND_TRUTH_FIELDS",
    "HOUR_TOLERANCE",
    "MAX_RISK_SCORE",
    "MIN_BASELINE_EVENTS",
    "MIN_RISK_SCORE",
    "RuleBasedDetectionEngine",
    "RuleMatch",
    "SEVERITY_ORDER",
    "aggregate_score",
    "build_summary",
    "detect_file",
    "evaluate_rules",
    "read_events",
    "severity_for_score",
    "validate_threshold",
    "write_alerts",
    "write_summary",
]

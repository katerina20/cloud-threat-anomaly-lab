"""Explainable threat detection for canonical cloud-security events.

Two complementary detectors are available:

- ``rule``: transparent categorical rules with fixed weights.
- ``statistical``: robust sequential outlier detection on numeric metrics.

Both are intentionally transparent: every point of every risk score comes from a
named signal with a fixed weight and a human-readable explanation.

Synthetic ground-truth fields (``is_anomaly``, ``scenario``, ``incident_id``) are
never used as detection features. Rules only receive
:class:`~ctal.detection.models.EventFeatures`, and statistical scoring only
receives :class:`~ctal.detection.models.StatisticalFeatures`; neither carries
them.
"""

from .baseline import HOUR_TOLERANCE, MIN_BASELINE_EVENTS, ActorBaseline, BaselineStore
from .engine import (
    DEFAULT_ALERT_THRESHOLD,
    DetectionInputError,
    RuleBasedDetectionEngine,
    build_summary,
    chronological_key,
    read_events,
    select_alerts,
    validate_threshold,
    write_alerts,
    write_summary,
)
from .models import (
    DETECTOR_NAMES,
    DETECTOR_RULE,
    DETECTOR_STATISTICAL,
    GROUND_TRUTH_FIELDS,
    MAX_RISK_SCORE,
    MIN_RISK_SCORE,
    SEVERITY_ORDER,
    DetectionResult,
    EventFeatures,
    SignalContext,
    StatisticalFeatures,
    severity_for_score,
)
from .registry import DetectionEngine, build_detector, detect_file
from .rules import ALL_RULE_IDS, RuleMatch, aggregate_score, evaluate_rules
from .statistical_baseline import (
    MAX_BASELINE_SAMPLES,
    MIN_STATISTICAL_SAMPLES,
    BaselineSelection,
    StatisticalBaselineStore,
)
from .statistical_engine import (
    ALL_SIGNAL_IDS,
    ROBUST_Z_BANDS,
    SIGNAL_DATA_TRANSFER_OUTLIER,
    SIGNAL_REQUEST_VELOCITY_OUTLIER,
    StatisticalDetectionEngine,
)

__all__ = [
    "ALL_RULE_IDS",
    "ALL_SIGNAL_IDS",
    "ActorBaseline",
    "BaselineSelection",
    "BaselineStore",
    "DEFAULT_ALERT_THRESHOLD",
    "DETECTOR_NAMES",
    "DETECTOR_RULE",
    "DETECTOR_STATISTICAL",
    "DetectionEngine",
    "DetectionInputError",
    "DetectionResult",
    "EventFeatures",
    "GROUND_TRUTH_FIELDS",
    "HOUR_TOLERANCE",
    "MAX_BASELINE_SAMPLES",
    "MAX_RISK_SCORE",
    "MIN_BASELINE_EVENTS",
    "MIN_RISK_SCORE",
    "MIN_STATISTICAL_SAMPLES",
    "ROBUST_Z_BANDS",
    "RuleBasedDetectionEngine",
    "RuleMatch",
    "SEVERITY_ORDER",
    "SIGNAL_DATA_TRANSFER_OUTLIER",
    "SIGNAL_REQUEST_VELOCITY_OUTLIER",
    "SignalContext",
    "StatisticalBaselineStore",
    "StatisticalDetectionEngine",
    "StatisticalFeatures",
    "aggregate_score",
    "build_detector",
    "build_summary",
    "chronological_key",
    "detect_file",
    "evaluate_rules",
    "read_events",
    "select_alerts",
    "severity_for_score",
    "validate_threshold",
    "write_alerts",
    "write_summary",
]

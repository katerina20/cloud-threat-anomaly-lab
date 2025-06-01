"""Detector execution and conversion into dashboard view models.

Everything here reuses the existing detection APIs — no scoring logic, no
evaluation formulas, and no JSONL validation are re-implemented for the UI.
Uploaded content is parsed strictly in memory and never written to disk.
"""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..detection.baseline_policy import DEFAULT_BASELINE_GATE_THRESHOLD
from ..detection.engine import (
    DEFAULT_ALERT_THRESHOLD,
    DetectionInputError,
    build_summary,
    stable_chronological_order,
    parse_events_text,
    validate_threshold,
)
from ..detection.models import (
    DETECTOR_STATISTICAL,
    DetectionResult,
)
from ..detection.registry import build_detector
from ..detection.statistical_engine import build_baseline_update_summary
from ..schema import SecurityEvent
from .errors import TRUSTED_ARTIFACT_WARNING
from .models import AlertRow, AnalysisMethod, AnalysisView, DatasetSummary


#: Default upload ceiling; configurable via the launcher.
DEFAULT_MAX_UPLOAD_MB = 25


def upload_fingerprint(data: bytes) -> str:
    """Stable session-state key for one uploaded payload."""
    return sha256(data).hexdigest()


def parse_uploaded_events(
    data: bytes,
    max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB,
    source: str = "upload",
) -> list[SecurityEvent]:
    """Validate an uploaded JSONL payload entirely in memory.

    The size limit guards the in-memory analysis, and validation goes through
    the exact same path as ``ctal detect`` input files. Nothing is written to
    disk.
    """
    if max_upload_mb < 1:
        raise DetectionInputError("maximum upload size must be at least 1 MB")
    limit = max_upload_mb * 1024 * 1024
    if len(data) > limit:
        raise DetectionInputError(
            f"uploaded file is {len(data):,} bytes, above the configured limit "
            f"of {max_upload_mb} MB"
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DetectionInputError(
            f"{source}: file is not valid UTF-8 text (JSONL expected)"
        ) from exc
    events = parse_events_text(text, source=source)
    if not events:
        raise DetectionInputError(f"{source}: file contains no events")
    return events


# --------------------------------------------------------------------------
# Dataset summary (label-free)
# --------------------------------------------------------------------------


def _sorted_counts(counter: Counter[str]) -> dict[str, int]:
    """Counts ordered by descending count, then name — deterministic ties."""
    return dict(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def summarize_dataset(events: Sequence[SecurityEvent]) -> DatasetSummary:
    """A pure operational summary. Never reads ground-truth labels."""
    ordered = stable_chronological_order(events)
    actor_types: Counter[str] = Counter()
    environments: Counter[str] = Counter()
    results: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    resource_types: Counter[str] = Counter()
    sensitivities: Counter[str] = Counter()
    regions: Counter[str] = Counter()
    actors: set[str] = set()
    total_bytes = 0
    max_requests = 0
    max_auth_failures = 0

    for event in ordered:
        actors.add(event.actor_id)
        actor_types[event.actor_type] += 1
        environments[event.environment] += 1
        results[event.result] += 1
        actions[event.action] += 1
        resource_types[event.resource_type] += 1
        sensitivities[event.resource_sensitivity] += 1
        regions[event.source_region] += 1
        total_bytes += event.bytes_transferred
        max_requests = max(max_requests, event.request_count_5m)
        max_auth_failures = max(max_auth_failures, event.auth_failures_15m)

    return DatasetSummary(
        event_count=len(ordered),
        start_timestamp=ordered[0].timestamp if ordered else None,
        end_timestamp=ordered[-1].timestamp if ordered else None,
        actor_count=len(actors),
        actor_type_counts=_sorted_counts(actor_types),
        environment_counts=_sorted_counts(environments),
        result_counts=_sorted_counts(results),
        action_counts=_sorted_counts(actions),
        resource_type_counts=_sorted_counts(resource_types),
        sensitivity_counts=_sorted_counts(sensitivities),
        source_region_counts=_sorted_counts(regions),
        total_bytes_transferred=total_bytes,
        maximum_request_count_5m=max_requests,
        maximum_auth_failures_15m=max_auth_failures,
    )


# --------------------------------------------------------------------------
# Alert rows
# --------------------------------------------------------------------------

#: DetectionResult serialization keys that are detector-specific detail.
_DETAIL_KEYS: tuple[str, ...] = (
    "signals",
    "baseline_update_policy",
    "baseline_gate_threshold",
    "baseline_updated",
    "baseline_update_reason",
    "ml",
)

#: Keys of the shared alert payload that are not detail.
_CORE_ALERT_KEYS: frozenset[str] = frozenset(
    {
        "event_id",
        "timestamp",
        "actor_id",
        "incident_id",
        "risk_score",
        "severity",
        "matched_rules",
        "reasons",
        "action",
        "environment",
        "resource_id",
        "source_ip",
        "source_region",
    }
)


def alert_row_from_payload(
    payload: Mapping[str, Any],
    events_by_id: Mapping[str, SecurityEvent],
    detector_label: str,
) -> AlertRow:
    """Build one display row from a serialized DetectionResult payload.

    Event context absent from the result (actor type, resource type,
    sensitivity, result) is joined from the source event when available.
    """
    event = events_by_id.get(str(payload["event_id"]))
    detail = {
        key: payload[key] for key in _DETAIL_KEYS if key in payload
    }
    return AlertRow(
        event_id=str(payload["event_id"]),
        timestamp=str(payload["timestamp"]),
        severity=str(payload["severity"]),
        risk_score=int(payload["risk_score"]),
        actor_id=str(payload["actor_id"]),
        actor_type=event.actor_type if event else "",
        action=str(payload.get("action", "")),
        environment=str(payload.get("environment", "")),
        resource_id=str(payload.get("resource_id", "")),
        resource_type=event.resource_type if event else "",
        resource_sensitivity=event.resource_sensitivity if event else "",
        result=event.result if event else "",
        source_ip=str(payload.get("source_ip", "")),
        source_region=str(payload.get("source_region", "")),
        matched=tuple(str(item) for item in payload.get("matched_rules", ())),
        reasons=tuple(str(item) for item in payload.get("reasons", ())),
        detector=detector_label,
        incident_id=payload.get("incident_id"),
        detail=detail,
    )


def alert_rows_from_results(
    alerts: Sequence[DetectionResult],
    events: Sequence[SecurityEvent],
    detector_label: str,
) -> tuple[AlertRow, ...]:
    """Display rows for live detection results, joined with event context."""
    events_by_id = {event.event_id: event for event in events}
    return tuple(
        alert_row_from_payload(alert.to_dict(), events_by_id, detector_label)
        for alert in alerts
    )


# --------------------------------------------------------------------------
# Analysis execution
# --------------------------------------------------------------------------


def run_analysis(
    events: Sequence[SecurityEvent],
    method: AnalysisMethod,
    alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
    baseline_gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
    model_bundle: Any | None = None,
) -> AnalysisView:
    """Run one existing detector over in-memory events and package the view.

    Statistical baseline options apply only to the statistical methods, and the
    trusted model bundle applies only to the Isolation Forest — exactly the
    same constraints the CLI enforces.
    """
    validate_threshold(alert_threshold)

    if method is AnalysisMethod.ISOLATION_FOREST:
        if model_bundle is None:
            raise DetectionInputError(
                "Isolation Forest analysis requires a trusted server-local model, "
                "configured with --model or CTAL_DASHBOARD_MODEL_PATH. "
                f"{TRUSTED_ARTIFACT_WARNING}"
            )
        from ..ml.model import IsolationForestDetectionEngine

        engine: Any = IsolationForestDetectionEngine(
            model_bundle, alert_threshold=alert_threshold
        )
    else:
        policy = method.baseline_policy
        if policy is None:
            engine = build_detector(method.detector_name, alert_threshold)
        else:
            engine = build_detector(
                method.detector_name,
                alert_threshold,
                baseline_update_policy=policy,
                baseline_gate_threshold=baseline_gate_threshold,
            )

    results = engine.process(events)
    alerts = engine.alerts(results)

    summary = build_summary(results, alerts, alert_threshold, method.detector_name)
    if method.detector_name == DETECTOR_STATISTICAL:
        policy = method.baseline_policy
        assert policy is not None
        summary.update(
            build_baseline_update_summary(policy, baseline_gate_threshold, results)
        )
    summary["method"] = method.value

    model_metadata: Mapping[str, Any] | None = None
    if method is AnalysisMethod.ISOLATION_FOREST:
        model_metadata = model_bundle.metadata()

    return AnalysisView(
        method=method,
        alert_threshold=alert_threshold,
        baseline_gate_threshold=(
            baseline_gate_threshold if method.baseline_policy is not None else None
        ),
        total_events=len(results),
        summary=summary,
        alert_rows=alert_rows_from_results(alerts, events, method.label),
        dataset_summary=summarize_dataset(events),
        model_metadata=model_metadata,
    )


def load_trusted_model(model_path: Path) -> Any:
    """Load a trusted, server-local model bundle for dashboard analysis.

    The dashboard never deserializes a browser-uploaded model; this function is
    reachable only through the --model CLI argument or the
    CTAL_DASHBOARD_MODEL_PATH environment variable, and it delegates to the
    existing verified loading path. {warning}
    """
    from ..ml.persistence import load_model_bundle

    return load_model_bundle(model_path)


load_trusted_model.__doc__ = (load_trusted_model.__doc__ or "").format(
    warning=TRUSTED_ARTIFACT_WARNING
)

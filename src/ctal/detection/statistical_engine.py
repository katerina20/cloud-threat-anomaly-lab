"""Sequential statistical behavioral detection.

This detector answers one narrow question: is this event's numeric activity
unusually large compared with what this actor has done before?

It is complementary to the rule-based detector rather than a reimplementation of
it. Categorical signals (new IP, new region, privilege changes, secret access)
belong to the rules; this module only measures request velocity and transfer
volume against the actor's own history.

Nothing here is machine learning. It is robust descriptive statistics with fixed,
published thresholds.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

from ..schema import SecurityEvent
from .baseline_policy import (
    DEFAULT_BASELINE_GATE_THRESHOLD,
    BaselineUpdatePolicy,
    decide_baseline_update,
    validate_gate_threshold,
    validate_policy,
)
from .engine import (
    DEFAULT_ALERT_THRESHOLD,
    stable_chronological_order,
    select_alerts,
    validate_threshold,
)
from .models import (
    MAX_RISK_SCORE,
    DetectionResult,
    SignalContext,
    StatisticalFeatures,
    severity_for_score,
)
from .statistical_baseline import (
    MAX_BASELINE_SAMPLES,
    METRIC_BYTES_TRANSFERRED,
    METRIC_REQUEST_COUNT,
    MIN_STATISTICAL_SAMPLES,
    SCOPE_LABELS,
    BaselineSelection,
    StatisticalBaselineStore,
    metric_applies,
    metric_value,
)
from .statistics import format_bytes, format_count, robust_deviation


SIGNAL_REQUEST_VELOCITY_OUTLIER = "statistical_request_velocity_outlier"
SIGNAL_DATA_TRANSFER_OUTLIER = "statistical_data_transfer_outlier"

#: Robust z-score bands and their weights, strongest first. Only the highest
#: matching band applies to a metric, so one metric contributes one weight.
ROBUST_Z_BANDS: tuple[tuple[float, int], ...] = (
    (8.0, 40),
    (5.0, 30),
    (3.5, 20),
)

#: Below this deviation an event is not reported as a statistical outlier.
ROBUST_Z_MIN = ROBUST_Z_BANDS[-1][0]


def weight_for_robust_z(robust_z: float) -> int:
    """Return the weight for a robust z-score, or 0 when it is unremarkable."""
    for minimum, weight in ROBUST_Z_BANDS:
        if robust_z >= minimum:
            return weight
    return 0


def _describe_requests(value: float) -> str:
    return f"{format_count(value)} requests in 5 minutes"


@dataclass(frozen=True, slots=True)
class MetricSignalSpec:
    """Binds a metric to its signal id and its human-readable phrasing."""

    metric: str
    signal_id: str
    subject: str
    format_current: Callable[[float], str]
    format_median: Callable[[float], str]


#: Evaluation order; fixes the order of matched signals and explanations.
SIGNAL_SPECS: tuple[MetricSignalSpec, ...] = (
    MetricSignalSpec(
        metric=METRIC_REQUEST_COUNT,
        signal_id=SIGNAL_REQUEST_VELOCITY_OUTLIER,
        subject="Request velocity",
        format_current=_describe_requests,
        format_median=format_count,
    ),
    MetricSignalSpec(
        metric=METRIC_BYTES_TRANSFERRED,
        signal_id=SIGNAL_DATA_TRANSFER_OUTLIER,
        subject="Data transfer volume",
        format_current=format_bytes,
        format_median=format_bytes,
    ),
)

#: Every statistical signal id, in evaluation order.
ALL_SIGNAL_IDS: tuple[str, ...] = tuple(spec.signal_id for spec in SIGNAL_SPECS)


@dataclass(frozen=True, slots=True)
class StatisticalMatch:
    """One triggered statistical signal with its weight, reason, and context."""

    signal_id: str
    weight: int
    reason: str
    context: SignalContext


def build_reason(
    spec: MetricSignalSpec,
    value: int,
    baseline_median: float,
    robust_z: float,
    selection: BaselineSelection,
) -> str:
    """Compose the single explanation for one statistical signal."""
    return (
        f"{spec.subject} is a statistical outlier: "
        f"{spec.format_current(value)} versus a historical median of "
        f"{spec.format_median(baseline_median)}; "
        f"robust z-score {robust_z:.2f} using {selection.sample_count} prior "
        f"{SCOPE_LABELS[selection.scope]} observations."
    )


def evaluate_metric(
    spec: MetricSignalSpec,
    features: StatisticalFeatures,
    store: StatisticalBaselineStore,
) -> StatisticalMatch | None:
    """Score one metric for one event against the best available baseline."""
    value = metric_value(spec.metric, features)
    if not metric_applies(spec.metric, value):
        return None

    selection = store.select(spec.metric, features)
    if selection is None:
        # No opinion: too little history is not evidence of anomaly.
        return None

    deviation = robust_deviation(value, selection.values)
    weight = weight_for_robust_z(deviation.robust_z)
    if weight == 0:
        return None

    return StatisticalMatch(
        signal_id=spec.signal_id,
        weight=weight,
        reason=build_reason(spec, value, deviation.baseline_median, deviation.robust_z, selection),
        context=SignalContext(
            signal_id=spec.signal_id,
            metric=spec.metric,
            value=value,
            baseline_median=deviation.baseline_median,
            robust_z=deviation.robust_z,
            sample_count=deviation.sample_count,
            baseline_scope=selection.scope,
        ),
    )


def evaluate_signals(
    features: StatisticalFeatures,
    store: StatisticalBaselineStore,
    specs: Sequence[MetricSignalSpec] = SIGNAL_SPECS,
) -> tuple[StatisticalMatch, ...]:
    """Evaluate every metric in declaration order and collect the matches."""
    matches = [
        match
        for match in (evaluate_metric(spec, features, store) for spec in specs)
        if match is not None
    ]
    return tuple(matches)


def aggregate_score(matches: Sequence[StatisticalMatch]) -> int:
    """Sum signal weights and cap the result at the maximum risk score."""
    return min(sum(match.weight for match in matches), MAX_RISK_SCORE)


class StatisticalDetectionEngine:
    """Scores events chronologically against robust per-actor numeric baselines.

    Baseline state is created per :meth:`process` call, so repeated runs on the
    same engine instance produce identical results. The baseline update policy
    and gate threshold are fixed at construction time and never change during a
    run.
    """

    def __init__(
        self,
        alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
        specs: Sequence[MetricSignalSpec] = SIGNAL_SPECS,
        min_samples: int = MIN_STATISTICAL_SAMPLES,
        max_samples: int = MAX_BASELINE_SAMPLES,
        baseline_update_policy: BaselineUpdatePolicy = BaselineUpdatePolicy.ALWAYS,
        baseline_gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
    ) -> None:
        self.alert_threshold = validate_threshold(alert_threshold)
        self._specs = tuple(specs)
        self._min_samples = min_samples
        self._max_samples = max_samples
        self.baseline_update_policy = validate_policy(baseline_update_policy)
        self.baseline_gate_threshold = validate_gate_threshold(baseline_gate_threshold)

    def _new_store(self) -> StatisticalBaselineStore:
        return StatisticalBaselineStore(
            min_samples=self._min_samples,
            max_samples=self._max_samples,
        )

    def process(self, events: Iterable[SecurityEvent]) -> list[DetectionResult]:
        """Return one DetectionResult per event, in chronological order."""
        store = self._new_store()
        results: list[DetectionResult] = []

        for event in stable_chronological_order(events):
            features = StatisticalFeatures.from_event(event)
            matches = evaluate_signals(features, store, self._specs)
            score = aggregate_score(matches)
            # The update decision uses only this event's statistical score and
            # the fixed policy configuration — never labels, never the future.
            decision = decide_baseline_update(
                self.baseline_update_policy, score, self.baseline_gate_threshold
            )
            results.append(
                DetectionResult(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    actor_id=event.actor_id,
                    # Contextual metadata only: never read while scoring.
                    incident_id=event.incident_id,
                    risk_score=score,
                    severity=severity_for_score(score),
                    matched_rules=tuple(match.signal_id for match in matches),
                    reasons=tuple(match.reason for match in matches),
                    action=event.action,
                    environment=event.environment,
                    resource_id=event.resource_id,
                    source_ip=event.source_ip,
                    source_region=event.source_region,
                    signals=tuple(match.context for match in matches),
                    baseline_update_policy=self.baseline_update_policy.value,
                    baseline_gate_threshold=self.baseline_gate_threshold,
                    baseline_updated=decision.updated,
                    baseline_update_reason=decision.reason,
                )
            )
            # Update the baseline only after scoring, never before — and only
            # when the policy accepts the event.
            if decision.updated:
                store.observe(features)

        return results

    def alerts(
        self,
        results: Iterable[DetectionResult],
        threshold: int | None = None,
    ) -> list[DetectionResult]:
        """Filter results down to those at or above the alert threshold."""
        effective = self.alert_threshold if threshold is None else threshold
        return select_alerts(results, effective)

    def baseline_update_summary(self, results: Sequence[DetectionResult]) -> dict[str, object]:
        """Run-level baseline-update counters for results this engine produced."""
        return build_baseline_update_summary(
            self.baseline_update_policy, self.baseline_gate_threshold, results
        )


def build_baseline_update_summary(
    policy: BaselineUpdatePolicy,
    gate_threshold: int,
    results: Sequence[DetectionResult],
) -> dict[str, object]:
    """Summarize baseline-update decisions across one run's results.

    Counting interpretation: the policy decision is counted for **every**
    processed event, whether or not the event carried an eligible numeric
    metric (an event with ``bytes_transferred == 0`` still contributes its
    request count, so in practice every accepted event adds at least one
    observation). ``applied + skipped`` therefore always equals the number of
    processed events. Division is guarded: an empty run reports a rate of 0.0,
    never NaN.
    """
    validate_policy(policy)
    validate_gate_threshold(gate_threshold)
    applied = sum(1 for result in results if result.baseline_updated is True)
    skipped = sum(1 for result in results if result.baseline_updated is False)
    total = len(results)
    rate = round(applied / total, 4) if total else 0.0
    return {
        "baseline_update_policy": policy.value,
        "baseline_gate_threshold": gate_threshold,
        "baseline_updates_applied": applied,
        "baseline_updates_skipped": skipped,
        "baseline_update_rate": rate,
    }

"""Sequential numeric baselines for the statistical detector.

Histories are kept per metric at three levels of specificity and are consulted
from most specific to least. As with the rule-based baseline, an event is scored
against history as it stood *before* that event, and folded in afterwards.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Deque

from .models import StatisticalFeatures


#: Prior observations a scope needs before it may be used for scoring. Below
#: this, a "deviation" would be noise rather than evidence.
MIN_STATISTICAL_SAMPLES = 8

#: Upper bound on retained observations per scope, so an online detector's
#: memory does not grow without limit. The most recent values are kept.
MAX_BASELINE_SAMPLES = 200

METRIC_REQUEST_COUNT = "request_count_5m"
METRIC_BYTES_TRANSFERRED = "bytes_transferred"
METRICS: tuple[str, ...] = (METRIC_REQUEST_COUNT, METRIC_BYTES_TRANSFERRED)

SCOPE_ACTOR_ACTION = "actor_action"
SCOPE_ACTOR_RESOURCE_TYPE = "actor_resource_type"
SCOPE_ACTOR = "actor"

#: Most specific first. Selection stops at the first scope with enough history.
SCOPE_PRIORITY: tuple[str, ...] = (
    SCOPE_ACTOR_ACTION,
    SCOPE_ACTOR_RESOURCE_TYPE,
    SCOPE_ACTOR,
)

#: Human-readable scope names used inside explanations.
SCOPE_LABELS: dict[str, str] = {
    SCOPE_ACTOR_ACTION: "actor/action",
    SCOPE_ACTOR_RESOURCE_TYPE: "actor/resource-type",
    SCOPE_ACTOR: "actor",
}


def metric_value(metric: str, features: StatisticalFeatures) -> int:
    """Read one metric from the statistical projection."""
    if metric == METRIC_REQUEST_COUNT:
        value = features.request_count_5m
    elif metric == METRIC_BYTES_TRANSFERRED:
        value = features.bytes_transferred
    else:
        raise ValueError(f"unsupported metric: {metric}")
    if value < 0:
        raise ValueError(f"{metric} must be non-negative, got {value}")
    return value


def metric_applies(metric: str, value: int) -> bool:
    """Whether ``value`` counts for ``metric``, both as history and as a candidate.

    Most events transfer no bytes at all. Letting those zeros into transfer-size
    history would drag the median to zero and make any ordinary download look
    extreme; and a zero-byte event is itself never a transfer outlier. The same
    predicate governs both directions, so history and scoring cannot disagree.
    """
    if value < 0:
        return False
    if metric == METRIC_BYTES_TRANSFERRED:
        return value > 0
    return True


def scope_key(scope: str, features: StatisticalFeatures) -> tuple[str, ...]:
    """Build the identity of one baseline scope for an event."""
    if scope == SCOPE_ACTOR_ACTION:
        return (features.actor_id, features.action)
    if scope == SCOPE_ACTOR_RESOURCE_TYPE:
        return (features.actor_id, features.resource_type)
    if scope == SCOPE_ACTOR:
        return (features.actor_id,)
    raise ValueError(f"unsupported baseline scope: {scope}")


@dataclass(frozen=True, slots=True)
class BaselineSelection:
    """The scope chosen for a metric, with the history it will be scored against."""

    scope: str
    values: tuple[int, ...]

    @property
    def sample_count(self) -> int:
        return len(self.values)


class StatisticalBaselineStore:
    """Per-run numeric histories, keyed by (metric, scope, scope identity).

    Created inside a single ``process`` call so that no mutable state is shared
    between runs or between engine instances.
    """

    def __init__(
        self,
        min_samples: int = MIN_STATISTICAL_SAMPLES,
        max_samples: int = MAX_BASELINE_SAMPLES,
    ) -> None:
        if min_samples < 1:
            raise ValueError("min_samples must be at least 1")
        if max_samples < min_samples:
            raise ValueError("max_samples must be at least min_samples")
        self.min_samples = min_samples
        self.max_samples = max_samples
        self._histories: dict[tuple[str, str, tuple[str, ...]], Deque[int]] = {}

    def history(self, metric: str, scope: str, features: StatisticalFeatures) -> tuple[int, ...]:
        """Return the retained history for one metric and scope."""
        key = (metric, scope, scope_key(scope, features))
        stored = self._histories.get(key)
        return tuple(stored) if stored else ()

    def select(self, metric: str, features: StatisticalFeatures) -> BaselineSelection | None:
        """Pick the most specific scope with enough history, or None.

        Returning None means "no opinion". The detector must not treat an absent
        baseline as evidence of anomaly, and must never widen to cross-actor
        history: another actor's volumes say nothing about this actor's normal.
        """
        for scope in SCOPE_PRIORITY:
            values = self.history(metric, scope, features)
            if len(values) >= self.min_samples:
                return BaselineSelection(scope=scope, values=values)
        return None

    def observe(self, features: StatisticalFeatures) -> None:
        """Fold an already-scored event into every scope it belongs to."""
        for metric in METRICS:
            value = metric_value(metric, features)
            if not metric_applies(metric, value):
                continue
            for scope in SCOPE_PRIORITY:
                key = (metric, scope, scope_key(scope, features))
                bucket = self._histories.get(key)
                if bucket is None:
                    bucket = deque(maxlen=self.max_samples)
                    self._histories[key] = bucket
                bucket.append(value)

    def scope_count(self) -> int:
        return len(self._histories)

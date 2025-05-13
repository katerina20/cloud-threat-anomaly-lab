"""The ML feature contract: what the Isolation Forest is allowed to see.

Like the rule and statistical detectors, the model never receives a
``SecurityEvent``. It receives :class:`MLFeatureRecord`, an immutable projection
that structurally lacks the ground-truth labels (``is_anomaly``, ``scenario``,
``incident_id``) **and** the high-cardinality identifiers (``event_id``,
``actor_id``, ``resource_id``, ``source_ip``, raw timestamp). Identifiers
influence the vector only indirectly:

- ``actor_id`` keys the behavioral profile that produces the novelty flags and
  the history count;
- ``source_ip`` and ``resource_id`` are reduced to 0/1 "unseen for this actor"
  flags;
- ``source_region`` likewise enters only through its novelty flag, never as a
  categorical value;
- the timestamp enters only as the cyclical hour-of-day encoding.

Column order is fixed and versioned. Any change to the fields, their order, or
their semantics must bump :data:`ML_FEATURE_SCHEMA_VERSION`, which is checked
when a persisted model is loaded.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from math import cos, isfinite, log1p, pi, sin

from ..detection.models import EventFeatures


#: Bumped whenever the feature fields, order, or semantics change.
ML_FEATURE_SCHEMA_VERSION = 1

#: Numeric model inputs, in column order.
NUMERIC_COLUMNS: tuple[str, ...] = (
    "request_count_log1p",
    "bytes_transferred_log1p",
    "auth_failures_15m",
    "hour_sin",
    "hour_cos",
    "actor_history_count_log1p",
)

#: Categorical model inputs (one-hot encoded), in column order.
CATEGORICAL_COLUMNS: tuple[str, ...] = (
    "actor_type",
    "action",
    "resource_type",
    "resource_sensitivity",
    "result",
    "environment",
)

#: Actor-relative novelty flags, numeric 0/1, in column order.
NOVELTY_COLUMNS: tuple[str, ...] = (
    "source_ip_unseen_for_actor",
    "source_region_unseen_for_actor",
    "action_unseen_for_actor",
    "resource_unseen_for_actor",
    "resource_type_unseen_for_actor",
    "environment_unseen_for_actor",
)

#: The full model vector, in the exact column order fed to the pipeline.
ML_FEATURE_COLUMNS: tuple[str, ...] = NUMERIC_COLUMNS + CATEGORICAL_COLUMNS + NOVELTY_COLUMNS

#: Column indices consumed by the preprocessing pipeline.
CATEGORICAL_COLUMN_INDICES: tuple[int, ...] = tuple(
    ML_FEATURE_COLUMNS.index(name) for name in CATEGORICAL_COLUMNS
)
PASSTHROUGH_COLUMN_INDICES: tuple[int, ...] = tuple(
    index
    for index, name in enumerate(ML_FEATURE_COLUMNS)
    if name not in CATEGORICAL_COLUMNS
)


@dataclass(frozen=True, slots=True)
class NoveltyFlags:
    """Whether each attribute of one event is unseen in the actor's history."""

    source_ip_unseen: bool
    source_region_unseen: bool
    action_unseen: bool
    resource_unseen: bool
    resource_type_unseen: bool
    environment_unseen: bool


@dataclass(frozen=True, slots=True)
class MLFeatureRecord:
    """One immutable model input row. Field order is the column order."""

    request_count_log1p: float
    bytes_transferred_log1p: float
    auth_failures_15m: float
    hour_sin: float
    hour_cos: float
    actor_history_count_log1p: float
    actor_type: str
    action: str
    resource_type: str
    resource_sensitivity: str
    result: str
    environment: str
    source_ip_unseen_for_actor: int
    source_region_unseen_for_actor: int
    action_unseen_for_actor: int
    resource_unseen_for_actor: int
    resource_type_unseen_for_actor: int
    environment_unseen_for_actor: int

    def __post_init__(self) -> None:
        for name in NUMERIC_COLUMNS:
            value = getattr(self, name)
            if not isinstance(value, float) or not isfinite(value):
                raise ValueError(f"{name} must be a finite float, got {value!r}")
        if self.auth_failures_15m < 0:
            raise ValueError("auth_failures_15m must be non-negative")
        for name in CATEGORICAL_COLUMNS:
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
        for name in NOVELTY_COLUMNS:
            value = getattr(self, name)
            if value not in (0, 1) or isinstance(value, bool):
                raise ValueError(f"{name} must be 0 or 1, got {value!r}")

    @classmethod
    def from_features(
        cls,
        features: EventFeatures,
        novelty: NoveltyFlags,
        actor_history_count: int,
    ) -> MLFeatureRecord:
        """Build one row from a label-free projection plus profile context.

        ``EventFeatures`` already lacks the ground-truth labels, so they are
        stripped in exactly one place; this narrowing additionally drops every
        raw identifier.
        """
        for name in ("request_count_5m", "bytes_transferred", "auth_failures_15m"):
            value = getattr(features, name)
            if value < 0:
                raise ValueError(f"{name} must be non-negative, got {value}")
        if actor_history_count < 0:
            raise ValueError(f"actor_history_count must be non-negative, got {actor_history_count}")

        hour_angle = 2.0 * pi * features.hour / 24.0
        return cls(
            request_count_log1p=log1p(features.request_count_5m),
            bytes_transferred_log1p=log1p(features.bytes_transferred),
            auth_failures_15m=float(features.auth_failures_15m),
            hour_sin=sin(hour_angle),
            hour_cos=cos(hour_angle),
            actor_history_count_log1p=log1p(actor_history_count),
            actor_type=features.actor_type,
            action=features.action,
            resource_type=features.resource_type,
            resource_sensitivity=features.resource_sensitivity,
            result=features.result,
            environment=features.environment,
            source_ip_unseen_for_actor=int(novelty.source_ip_unseen),
            source_region_unseen_for_actor=int(novelty.source_region_unseen),
            action_unseen_for_actor=int(novelty.action_unseen),
            resource_unseen_for_actor=int(novelty.resource_unseen),
            resource_type_unseen_for_actor=int(novelty.resource_type_unseen),
            environment_unseen_for_actor=int(novelty.environment_unseen),
        )

    def to_row(self) -> list[object]:
        """The row in exact :data:`ML_FEATURE_COLUMNS` order."""
        return [getattr(self, name) for name in ML_FEATURE_COLUMNS]


#: Sanity guard: the dataclass field order *is* the column order.
assert tuple(field.name for field in fields(MLFeatureRecord)) == ML_FEATURE_COLUMNS

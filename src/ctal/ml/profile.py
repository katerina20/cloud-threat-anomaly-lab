"""Behavioral profiles for ML novelty features, and training-row extraction.

The profile answers one question per attribute: has this actor been observed
with this value before? During training the profile is built chronologically —
each event's novelty flags are computed against strictly prior training events,
then the event is folded in — so no future event can leak into an earlier row.

After training the profile is **frozen**. Inference computes novelty against the
frozen training profile only and never updates it: this milestone is frozen
holdout inference, not online learning.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

from ..detection.engine import stable_chronological_order
from ..detection.models import EventFeatures
from ..detection.statistics import median
from ..schema import SecurityEvent
from .features import MLFeatureRecord, NoveltyFlags


#: Prior observations an actor needs before their events become training rows.
#: Earlier events still update the profile; they are just not fitted, because a
#: cold-start row would mark almost everything as novel and teach the model
#: that novelty is normal.
MIN_ML_ACTOR_HISTORY = 3


class _ActorHistory:
    """Mutable per-actor observation sets used while a profile is being built."""

    __slots__ = (
        "source_ips",
        "source_regions",
        "actions",
        "resources",
        "resource_types",
        "environments",
        "event_count",
    )

    def __init__(self) -> None:
        self.source_ips: set[str] = set()
        self.source_regions: set[str] = set()
        self.actions: set[str] = set()
        self.resources: set[str] = set()
        self.resource_types: set[str] = set()
        self.environments: set[str] = set()
        self.event_count = 0


def _novelty_against(history: _ActorHistory | FrozenActorHistory | None, features: EventFeatures) -> NoveltyFlags:
    if history is None:
        return NoveltyFlags(
            source_ip_unseen=True,
            source_region_unseen=True,
            action_unseen=True,
            resource_unseen=True,
            resource_type_unseen=True,
            environment_unseen=True,
        )
    return NoveltyFlags(
        source_ip_unseen=features.source_ip not in history.source_ips,
        source_region_unseen=features.source_region not in history.source_regions,
        action_unseen=features.action not in history.actions,
        resource_unseen=features.resource_id not in history.resources,
        resource_type_unseen=features.resource_type not in history.resource_types,
        environment_unseen=features.environment not in history.environments,
    )


class BehavioralProfileStore:
    """Per-actor observation history, mutable only while training."""

    def __init__(self) -> None:
        self._actors: dict[str, _ActorHistory] = {}

    def novelty(self, features: EventFeatures) -> NoveltyFlags:
        """Novelty of one event against this actor's observations so far."""
        return _novelty_against(self._actors.get(features.actor_id), features)

    def history_count(self, actor_id: str) -> int:
        history = self._actors.get(actor_id)
        return history.event_count if history else 0

    def observe(self, features: EventFeatures) -> None:
        """Fold one event into the actor's history."""
        history = self._actors.get(features.actor_id)
        if history is None:
            history = _ActorHistory()
            self._actors[features.actor_id] = history
        history.source_ips.add(features.source_ip)
        history.source_regions.add(features.source_region)
        history.actions.add(features.action)
        history.resources.add(features.resource_id)
        history.resource_types.add(features.resource_type)
        history.environments.add(features.environment)
        history.event_count += 1

    @property
    def actor_count(self) -> int:
        return len(self._actors)

    def freeze(self) -> FrozenBehavioralProfile:
        """An immutable snapshot for inference. The store itself is discarded.

        Actor histories become frozensets. The outer mapping stays a plain dict
        so the profile can be persisted with joblib, and is never mutated after
        construction — the frozen profile exposes no mutating method.
        """
        return FrozenBehavioralProfile(
            actors={
                actor_id: FrozenActorHistory(
                    source_ips=frozenset(history.source_ips),
                    source_regions=frozenset(history.source_regions),
                    actions=frozenset(history.actions),
                    resources=frozenset(history.resources),
                    resource_types=frozenset(history.resource_types),
                    environments=frozenset(history.environments),
                    event_count=history.event_count,
                )
                for actor_id, history in self._actors.items()
            }
        )


@dataclass(frozen=True, slots=True)
class FrozenActorHistory:
    """One actor's training observations, immutable for inference."""

    source_ips: frozenset[str]
    source_regions: frozenset[str]
    actions: frozenset[str]
    resources: frozenset[str]
    resource_types: frozenset[str]
    environments: frozenset[str]
    event_count: int


@dataclass(frozen=True, slots=True)
class FrozenBehavioralProfile:
    """The completed training profile. It only answers queries; it never learns."""

    actors: Mapping[str, FrozenActorHistory]

    def novelty(self, features: EventFeatures) -> NoveltyFlags:
        return _novelty_against(self.actors.get(features.actor_id), features)

    def history_count(self, actor_id: str) -> int:
        history = self.actors.get(actor_id)
        return history.event_count if history else 0

    @property
    def actor_count(self) -> int:
        return len(self.actors)


@dataclass(frozen=True, slots=True)
class TrainingExtraction:
    """Everything training feature extraction produced, plus its bookkeeping."""

    #: Rows eligible for model fitting, in chronological order.
    fit_records: tuple[MLFeatureRecord, ...]
    total_events: int
    skipped_cold_start: int
    actor_count: int
    training_start: str | None
    training_end: str | None
    profile: FrozenBehavioralProfile
    #: Raw-value references used only for contextual observations, never by the
    #: model itself.
    request_count_median: float
    bytes_transferred_median: float
    hour_counts: Mapping[int, int]

    @property
    def training_row_count(self) -> int:
        return len(self.fit_records)


def extract_training_records(events: Iterable[SecurityEvent]) -> TrainingExtraction:
    """Build training rows chronologically, then freeze the profile.

    For every event, in timestamp order: compute novelty against prior training
    observations only, build the feature row, and only then update the profile.
    Rows from actors with fewer than :data:`MIN_ML_ACTOR_HISTORY` prior
    observations are excluded from fitting but still update the profile.
    Labels are never read; anomalous training events are *not* filtered out.
    """
    ordered = stable_chronological_order(events)
    store = BehavioralProfileStore()
    fit_records: list[MLFeatureRecord] = []
    skipped = 0
    request_counts: list[float] = []
    positive_bytes: list[float] = []
    hour_counts: Counter[int] = Counter()

    for event in ordered:
        features = EventFeatures.from_event(event)
        history_count = store.history_count(features.actor_id)
        record = MLFeatureRecord.from_features(
            features, store.novelty(features), history_count
        )
        if history_count >= MIN_ML_ACTOR_HISTORY:
            fit_records.append(record)
        else:
            skipped += 1
        store.observe(features)
        request_counts.append(float(features.request_count_5m))
        if features.bytes_transferred > 0:
            positive_bytes.append(float(features.bytes_transferred))
        hour_counts[features.hour] += 1

    return TrainingExtraction(
        fit_records=tuple(fit_records),
        total_events=len(ordered),
        skipped_cold_start=skipped,
        actor_count=store.actor_count,
        training_start=ordered[0].timestamp if ordered else None,
        training_end=ordered[-1].timestamp if ordered else None,
        profile=store.freeze(),
        request_count_median=median(request_counts) if request_counts else 0.0,
        bytes_transferred_median=median(positive_bytes) if positive_bytes else 0.0,
        hour_counts=dict(hour_counts),
    )


def extract_inference_records(
    ordered_events: Sequence[SecurityEvent],
    profile: FrozenBehavioralProfile,
) -> list[MLFeatureRecord]:
    """Feature rows for already-ordered evaluation events.

    Every row is computed against the same frozen training profile; evaluation
    events never update it, so evaluation order cannot influence any row.
    """
    records: list[MLFeatureRecord] = []
    for event in ordered_events:
        features = EventFeatures.from_event(event)
        records.append(
            MLFeatureRecord.from_features(
                features,
                profile.novelty(features),
                profile.history_count(features.actor_id),
            )
        )
    return records

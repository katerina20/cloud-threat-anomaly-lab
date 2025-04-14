"""Sequential per-actor behavioral baselines.

Baselines are built strictly from events that were observed *before* the event
currently being scored. The engine scores an event first and only then calls
:meth:`BaselineStore.observe`, so no future information can reach a rule.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import EventFeatures


#: Number of prior events an actor needs before baseline-dependent rules apply.
#: Without this floor every actor's first event would look "new" and alert.
MIN_BASELINE_EVENTS = 3

#: Slack allowed around the observed activity-hour range, in hours.
HOUR_TOLERANCE = 1


@dataclass(slots=True)
class ActorBaseline:
    """Everything the detector remembers about one actor's past behavior."""

    event_count: int = 0
    source_ips: set[str] = field(default_factory=set)
    source_regions: set[str] = field(default_factory=set)
    actions: set[str] = field(default_factory=set)
    resource_ids: set[str] = field(default_factory=set)
    resource_types: set[str] = field(default_factory=set)
    environments: set[str] = field(default_factory=set)
    action_resource_pairs: set[tuple[str, str]] = field(default_factory=set)
    activity_hours: set[int] = field(default_factory=set)

    def has_sufficient_history(self) -> bool:
        """True once baseline-dependent rules are allowed to fire."""
        return self.event_count >= MIN_BASELINE_EVENTS

    def hour_range(self) -> tuple[int, int] | None:
        """Observed activity-hour range, or None when no hours are known."""
        if not self.activity_hours:
            return None
        return min(self.activity_hours), max(self.activity_hours)

    def is_unusual_hour(self, hour: int) -> bool:
        """True when ``hour`` falls outside the tolerated activity-hour range."""
        observed = self.hour_range()
        if observed is None:
            return False
        earliest, latest = observed
        return hour < earliest - HOUR_TOLERANCE or hour > latest + HOUR_TOLERANCE

    def observe(self, features: EventFeatures) -> None:
        """Fold an already-scored event into this actor's history."""
        self.event_count += 1
        self.source_ips.add(features.source_ip)
        self.source_regions.add(features.source_region)
        self.actions.add(features.action)
        self.resource_ids.add(features.resource_id)
        self.resource_types.add(features.resource_type)
        self.environments.add(features.environment)
        self.action_resource_pairs.add((features.action, features.resource_id))
        self.activity_hours.add(features.hour)


class BaselineStore:
    """Per-run collection of actor baselines.

    Instances are created inside a single detection run so that no mutable
    state is shared across runs.
    """

    def __init__(self) -> None:
        self._baselines: dict[str, ActorBaseline] = {}

    def get(self, actor_id: str) -> ActorBaseline:
        """Return the actor's baseline, creating an empty one on first sight."""
        return self._baselines.setdefault(actor_id, ActorBaseline())

    def observe(self, features: EventFeatures) -> None:
        self.get(features.actor_id).observe(features)

    def actor_count(self) -> int:
        return len(self._baselines)

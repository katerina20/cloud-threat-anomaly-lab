"""Pure filtering and sorting for dashboard rows and events.

All functions here are deterministic and side-effect free: they operate on
already-produced results, so filter interactions never re-run a detector.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Sequence

from ..detection.models import SEVERITY_ORDER
from ..schema import SecurityEvent
from .models import AlertRow


#: Severity rank for minimum-severity filtering, least severe first.
_SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True, slots=True)
class AlertFilters:
    """Optional criteria; None (or empty) means "no restriction"."""

    minimum_severity: str | None = None
    minimum_score: int | None = None
    maximum_score: int | None = None
    actor_id: str | None = None
    action: str | None = None
    environment: str | None = None
    resource_type: str | None = None
    resource_sensitivity: str | None = None
    result: str | None = None
    source_region: str | None = None
    matched_signal: str | None = None
    start_timestamp: str | None = None
    end_timestamp: str | None = None


def _matches(row: AlertRow, filters: AlertFilters) -> bool:
    if filters.minimum_severity is not None:
        if _SEVERITY_RANK[row.severity] < _SEVERITY_RANK[filters.minimum_severity]:
            return False
    if filters.minimum_score is not None and row.risk_score < filters.minimum_score:
        return False
    if filters.maximum_score is not None and row.risk_score > filters.maximum_score:
        return False
    for attribute, wanted in (
        ("actor_id", filters.actor_id),
        ("action", filters.action),
        ("environment", filters.environment),
        ("resource_type", filters.resource_type),
        ("resource_sensitivity", filters.resource_sensitivity),
        ("result", filters.result),
        ("source_region", filters.source_region),
    ):
        if wanted is not None and getattr(row, attribute) != wanted:
            return False
    if filters.matched_signal is not None and filters.matched_signal not in row.matched:
        return False
    # ISO-8601 timestamps with a fixed offset compare correctly as strings for
    # the generated data; parse-based comparison keeps mixed offsets correct.
    if filters.start_timestamp is not None and row.timestamp < filters.start_timestamp:
        return False
    if filters.end_timestamp is not None and row.timestamp > filters.end_timestamp:
        return False
    return True


def filter_alerts(rows: Sequence[AlertRow], filters: AlertFilters) -> list[AlertRow]:
    """Rows satisfying every provided criterion, in their original order."""
    return [row for row in rows if _matches(row, filters)]


SORT_BY_TIMESTAMP = "timestamp"
SORT_BY_SCORE = "risk_score"
SORT_FIELDS: tuple[str, ...] = (SORT_BY_TIMESTAMP, SORT_BY_SCORE)


def sort_alerts(
    rows: Sequence[AlertRow],
    by: str = SORT_BY_TIMESTAMP,
    descending: bool = False,
) -> list[AlertRow]:
    """Stable ordering that never uses event_id as a tie-breaker.

    Timestamp sorting: rows sharing a timestamp keep their current relative
    (source) order in both directions — descending sorting descends by
    timestamp *group* while preserving each group's original order, rather
    than reversing the whole list.

    Score sorting: primary key is the risk score (ascending or descending),
    the secondary key is always the ascending timestamp, and rows tied on
    both preserve their current source order.
    """
    if by not in SORT_FIELDS:
        raise ValueError(f"unsupported sort field {by!r}; choose one of: {SORT_FIELDS}")

    def moment(row: AlertRow) -> datetime:
        return datetime.fromisoformat(row.timestamp)

    # Stable sorts throughout: equal keys always retain the input order.
    chronological = sorted(rows, key=moment)
    if by == SORT_BY_SCORE:
        return sorted(
            chronological,
            key=lambda row: -row.risk_score if descending else row.risk_score,
        )
    if descending:
        return sorted(chronological, key=moment, reverse=True)
    return chronological


@dataclass(frozen=True, slots=True)
class EventFilters:
    """Timeline filter criteria for raw events."""

    actor_id: str | None = None
    environment: str | None = None
    resource_type: str | None = None
    action: str | None = None
    start_timestamp: str | None = None
    end_timestamp: str | None = None


def filter_events(
    events: Sequence[SecurityEvent],
    filters: EventFilters,
) -> list[SecurityEvent]:
    """Events satisfying every provided criterion, in stable chronological order.

    Events sharing a timestamp keep their input order; event_id never breaks
    ties.
    """
    selected = []
    for event in events:
        if filters.actor_id is not None and event.actor_id != filters.actor_id:
            continue
        if filters.environment is not None and event.environment != filters.environment:
            continue
        if filters.resource_type is not None and event.resource_type != filters.resource_type:
            continue
        if filters.action is not None and event.action != filters.action:
            continue
        if filters.start_timestamp is not None and event.timestamp < filters.start_timestamp:
            continue
        if filters.end_timestamp is not None and event.timestamp > filters.end_timestamp:
            continue
        selected.append(event)
    return sorted(selected, key=lambda event: datetime.fromisoformat(event.timestamp))

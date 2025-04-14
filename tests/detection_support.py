"""Shared event factories for the detection test suites."""

from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone

from ctal.detection.baseline import MIN_BASELINE_EVENTS
from ctal.schema import SecurityEvent


BASE_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)

_counter = itertools.count(1)


def timestamp(day: int = 1, hour: int = 10, minute: int = 0) -> str:
    """Build a deterministic ISO-8601 timestamp inside the lab's time window."""
    moment = BASE_TIME + timedelta(days=day - 1, hours=hour, minutes=minute)
    return moment.isoformat()


def make_event(**overrides: object) -> SecurityEvent:
    """Create a benign baseline event, overriding any field by keyword.

    The defaults are deliberately uninteresting: they match no rule, so any
    score in a test comes only from the fields that test overrides.
    """
    payload: dict[str, object] = {
        "event_id": f"evt-{next(_counter):06d}",
        "timestamp": timestamp(),
        "actor_id": "user-001",
        "actor_type": "human",
        "source_ip": "198.51.100.10",
        "source_region": "us-west",
        "action": "storage.object.read",
        "resource_id": "bucket/dev-artifacts",
        "resource_type": "storage",
        "resource_sensitivity": "medium",
        "result": "success",
        "environment": "development",
        "bytes_transferred": 1_000,
        "request_count_5m": 5,
        "auth_failures_15m": 0,
    }
    payload.update(overrides)
    return SecurityEvent(**payload)  # type: ignore[arg-type]


def make_history(
    count: int = MIN_BASELINE_EVENTS,
    *,
    hour: int = 10,
    **overrides: object,
) -> list[SecurityEvent]:
    """Build ``count`` benign prior events for one actor, one minute apart."""
    return [
        make_event(timestamp=timestamp(hour=hour, minute=index), **overrides)
        for index in range(count)
    ]

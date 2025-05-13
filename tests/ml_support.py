"""Shared helpers for the ML test suites."""

from __future__ import annotations

from importlib.util import find_spec

from ctal.generator import generate_dataset
from ctal.schema import SecurityEvent
from detection_support import make_event, timestamp


HAS_SKLEARN = find_spec("sklearn") is not None
SKLEARN_REQUIRED = "scikit-learn is not installed; install the ml extra to run this test"


def normal_training_events(
    user_count: int = 8,
    days: int = 3,
    seed: int = 7,
) -> list[SecurityEvent]:
    """A small deterministic normal-only training dataset."""
    return generate_dataset(
        user_count=user_count, days=days, seed=seed, include_scenarios=False
    )


def small_config(**overrides: object):
    """A fast Isolation Forest configuration for tests."""
    from ctal.ml.model import IsolationForestConfig

    defaults: dict[str, object] = {"n_estimators": 25, "random_state": 42}
    defaults.update(overrides)
    return IsolationForestConfig(**defaults)  # type: ignore[arg-type]


def train_small_bundle(events: list[SecurityEvent] | None = None, **config_overrides: object):
    """Train a small bundle on the deterministic training dataset."""
    from ctal.ml.model import train_isolation_forest

    return train_isolation_forest(
        events if events is not None else normal_training_events(),
        small_config(**config_overrides),
    )


def actor_sequence(
    actor_id: str = "user-001",
    count: int = 15,
    day: int = 1,
    **overrides: object,
) -> list[SecurityEvent]:
    """Deterministic single-actor events with unique, increasing timestamps."""
    return [
        make_event(
            timestamp=timestamp(day=day, hour=10, minute=index),
            actor_id=actor_id,
            request_count_5m=5 + (index % 3),
            bytes_transferred=1_000_000 + (index * 1_000),
            **overrides,
        )
        for index in range(count)
    ]

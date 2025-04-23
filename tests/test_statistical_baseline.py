from __future__ import annotations

import unittest

from ctal.detection.models import StatisticalFeatures
from ctal.detection.statistical_baseline import (
    MAX_BASELINE_SAMPLES,
    METRIC_BYTES_TRANSFERRED,
    METRIC_REQUEST_COUNT,
    MIN_STATISTICAL_SAMPLES,
    SCOPE_ACTOR,
    SCOPE_ACTOR_ACTION,
    SCOPE_ACTOR_RESOURCE_TYPE,
    StatisticalBaselineStore,
    metric_applies,
    metric_value,
    scope_key,
)
from detection_support import make_event


def features(**overrides: object) -> StatisticalFeatures:
    return StatisticalFeatures.from_event(make_event(**overrides))


def fill(
    store: StatisticalBaselineStore,
    count: int,
    **overrides: object,
) -> None:
    for _ in range(count):
        store.observe(features(**overrides))


class MetricAccessTests(unittest.TestCase):
    def test_reads_supported_metrics(self) -> None:
        item = features(request_count_5m=12, bytes_transferred=345)
        self.assertEqual(metric_value(METRIC_REQUEST_COUNT, item), 12)
        self.assertEqual(metric_value(METRIC_BYTES_TRANSFERRED, item), 345)

    def test_unsupported_metric_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            metric_value("auth_failures_15m", features())

    def test_zero_bytes_do_not_apply(self) -> None:
        self.assertFalse(metric_applies(METRIC_BYTES_TRANSFERRED, 0))
        self.assertTrue(metric_applies(METRIC_BYTES_TRANSFERRED, 1))

    def test_zero_requests_still_apply(self) -> None:
        self.assertTrue(metric_applies(METRIC_REQUEST_COUNT, 0))

    def test_negative_values_never_apply(self) -> None:
        self.assertFalse(metric_applies(METRIC_REQUEST_COUNT, -1))
        self.assertFalse(metric_applies(METRIC_BYTES_TRANSFERRED, -1))


class ScopeKeyTests(unittest.TestCase):
    def test_scope_keys_are_distinct_and_stable(self) -> None:
        item = features(actor_id="user-001", action="storage.object.read", resource_type="storage")
        self.assertEqual(scope_key(SCOPE_ACTOR_ACTION, item), ("user-001", "storage.object.read"))
        self.assertEqual(scope_key(SCOPE_ACTOR_RESOURCE_TYPE, item), ("user-001", "storage"))
        self.assertEqual(scope_key(SCOPE_ACTOR, item), ("user-001",))

    def test_unsupported_scope_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            scope_key("global", features())


class SelectionTests(unittest.TestCase):
    def test_no_selection_before_minimum_samples(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES - 1)
        self.assertIsNone(store.select(METRIC_REQUEST_COUNT, features()))

    def test_selection_once_minimum_samples_reached(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES)
        selection = store.select(METRIC_REQUEST_COUNT, features())
        self.assertIsNotNone(selection)
        assert selection is not None
        self.assertEqual(selection.sample_count, MIN_STATISTICAL_SAMPLES)

    def test_actor_action_scope_is_preferred(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES, action="storage.object.read")
        selection = store.select(METRIC_REQUEST_COUNT, features(action="storage.object.read"))
        assert selection is not None
        self.assertEqual(selection.scope, SCOPE_ACTOR_ACTION)

    def test_falls_back_to_actor_resource_type(self) -> None:
        store = StatisticalBaselineStore()
        # Same actor and resource_type, but a spread of actions so that no
        # single actor/action scope reaches the minimum.
        for index in range(MIN_STATISTICAL_SAMPLES):
            store.observe(features(action=f"storage.object.read.{index}", resource_type="storage"))
        selection = store.select(
            METRIC_REQUEST_COUNT,
            features(action="storage.object.brand-new", resource_type="storage"),
        )
        assert selection is not None
        self.assertEqual(selection.scope, SCOPE_ACTOR_RESOURCE_TYPE)

    def test_falls_back_to_actor(self) -> None:
        store = StatisticalBaselineStore()
        for index in range(MIN_STATISTICAL_SAMPLES):
            store.observe(
                features(action=f"action.{index}", resource_type=f"type-{index}")
            )
        selection = store.select(
            METRIC_REQUEST_COUNT,
            features(action="action.new", resource_type="type-new"),
        )
        assert selection is not None
        self.assertEqual(selection.scope, SCOPE_ACTOR)

    def test_never_falls_back_to_other_actors(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES * 3, actor_id="user-001")
        # A different actor has no history of their own, and must not inherit
        # anyone else's.
        self.assertIsNone(store.select(METRIC_REQUEST_COUNT, features(actor_id="user-999")))

    def test_selection_is_deterministic(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES)
        first = store.select(METRIC_REQUEST_COUNT, features())
        second = store.select(METRIC_REQUEST_COUNT, features())
        self.assertEqual(first, second)


class ByteHistoryTests(unittest.TestCase):
    def test_zero_byte_events_are_excluded_from_byte_history(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES, bytes_transferred=0)
        self.assertIsNone(store.select(METRIC_BYTES_TRANSFERRED, features()))
        # The same events still populate request-count history.
        self.assertIsNotNone(store.select(METRIC_REQUEST_COUNT, features()))

    def test_zero_byte_events_do_not_dilute_the_median(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES, bytes_transferred=0)
        fill(store, MIN_STATISTICAL_SAMPLES, bytes_transferred=1_000)
        selection = store.select(METRIC_BYTES_TRANSFERRED, features())
        assert selection is not None
        self.assertEqual(set(selection.values), {1_000})


class HistoryBoundsTests(unittest.TestCase):
    def test_history_is_capped_at_max_samples(self) -> None:
        store = StatisticalBaselineStore(min_samples=3, max_samples=5)
        for index in range(20):
            store.observe(features(request_count_5m=index))
        selection = store.select(METRIC_REQUEST_COUNT, features())
        assert selection is not None
        self.assertEqual(selection.sample_count, 5)
        # The most recent values are the ones retained.
        self.assertEqual(selection.values, (15, 16, 17, 18, 19))

    def test_default_max_samples_is_enforced(self) -> None:
        store = StatisticalBaselineStore()
        for index in range(MAX_BASELINE_SAMPLES + 50):
            store.observe(features(request_count_5m=index))
        selection = store.select(METRIC_REQUEST_COUNT, features())
        assert selection is not None
        self.assertEqual(selection.sample_count, MAX_BASELINE_SAMPLES)

    def test_invalid_bounds_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            StatisticalBaselineStore(min_samples=0)
        with self.assertRaises(ValueError):
            StatisticalBaselineStore(min_samples=10, max_samples=5)


class ObservationOrderingTests(unittest.TestCase):
    def test_current_event_is_not_visible_before_update(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES, request_count_5m=5)
        current = features(request_count_5m=999)
        selection = store.select(METRIC_REQUEST_COUNT, current)
        assert selection is not None
        self.assertNotIn(999, selection.values)

    def test_current_event_is_visible_after_update(self) -> None:
        store = StatisticalBaselineStore()
        fill(store, MIN_STATISTICAL_SAMPLES, request_count_5m=5)
        current = features(request_count_5m=999)
        store.observe(current)
        selection = store.select(METRIC_REQUEST_COUNT, current)
        assert selection is not None
        self.assertIn(999, selection.values)

    def test_observation_populates_every_scope(self) -> None:
        store = StatisticalBaselineStore()
        item = features()
        store.observe(item)
        for scope in (SCOPE_ACTOR_ACTION, SCOPE_ACTOR_RESOURCE_TYPE, SCOPE_ACTOR):
            with self.subTest(scope=scope):
                self.assertEqual(len(store.history(METRIC_REQUEST_COUNT, scope, item)), 1)


if __name__ == "__main__":
    unittest.main()

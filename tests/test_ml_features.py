"""The ML feature contract: stable ordering, structural leakage-freedom,
transforms, and validation."""

from __future__ import annotations

import math
import unittest
from dataclasses import fields, replace

from ctal.detection.models import GROUND_TRUTH_FIELDS, EventFeatures
from ctal.ml.features import (
    CATEGORICAL_COLUMNS,
    ML_FEATURE_COLUMNS,
    ML_FEATURE_SCHEMA_VERSION,
    NOVELTY_COLUMNS,
    NUMERIC_COLUMNS,
    MLFeatureRecord,
    NoveltyFlags,
)
from detection_support import make_event


ALL_NOVEL = NoveltyFlags(
    source_ip_unseen=True,
    source_region_unseen=True,
    action_unseen=True,
    resource_unseen=True,
    resource_type_unseen=True,
    environment_unseen=True,
)
NONE_NOVEL = NoveltyFlags(
    source_ip_unseen=False,
    source_region_unseen=False,
    action_unseen=False,
    resource_unseen=False,
    resource_type_unseen=False,
    environment_unseen=False,
)


def record(novelty: NoveltyFlags = NONE_NOVEL, history: int = 5, **overrides: object) -> MLFeatureRecord:
    features = EventFeatures.from_event(make_event(**overrides))
    return MLFeatureRecord.from_features(features, novelty, history)


class FeatureContractTests(unittest.TestCase):
    def test_exact_stable_column_ordering(self) -> None:
        self.assertEqual(
            ML_FEATURE_COLUMNS,
            (
                "request_count_log1p",
                "bytes_transferred_log1p",
                "auth_failures_15m",
                "hour_sin",
                "hour_cos",
                "actor_history_count_log1p",
                "actor_type",
                "action",
                "resource_type",
                "resource_sensitivity",
                "result",
                "environment",
                "source_ip_unseen_for_actor",
                "source_region_unseen_for_actor",
                "action_unseen_for_actor",
                "resource_unseen_for_actor",
                "resource_type_unseen_for_actor",
                "environment_unseen_for_actor",
            ),
        )
        self.assertEqual(ML_FEATURE_COLUMNS, NUMERIC_COLUMNS + CATEGORICAL_COLUMNS + NOVELTY_COLUMNS)

    def test_dataclass_field_order_is_the_column_order(self) -> None:
        self.assertEqual(tuple(field.name for field in fields(MLFeatureRecord)), ML_FEATURE_COLUMNS)

    def test_schema_version_is_declared(self) -> None:
        self.assertEqual(ML_FEATURE_SCHEMA_VERSION, 1)

    def test_no_ground_truth_attributes(self) -> None:
        names = set(ML_FEATURE_COLUMNS)
        self.assertEqual(names & GROUND_TRUTH_FIELDS, set())
        item = record()
        for field_name in GROUND_TRUTH_FIELDS:
            with self.subTest(field=field_name):
                self.assertFalse(hasattr(item, field_name))

    def test_no_identifiers_in_the_vector(self) -> None:
        item = record()
        for field_name in ("event_id", "actor_id", "source_ip", "resource_id", "timestamp"):
            with self.subTest(field=field_name):
                self.assertNotIn(field_name, ML_FEATURE_COLUMNS)
                self.assertFalse(hasattr(item, field_name))

    def test_source_region_is_not_a_direct_categorical(self) -> None:
        self.assertNotIn("source_region", ML_FEATURE_COLUMNS)
        self.assertIn("source_region_unseen_for_actor", ML_FEATURE_COLUMNS)

    def test_identifier_values_never_appear_in_the_row(self) -> None:
        event = make_event(
            event_id="evt-secret-id",
            actor_id="user-777",
            source_ip="198.51.100.99",
            resource_id="bucket/very-specific",
        )
        row = MLFeatureRecord.from_features(
            EventFeatures.from_event(event), ALL_NOVEL, 0
        ).to_row()
        for identifier in ("evt-secret-id", "user-777", "198.51.100.99", "bucket/very-specific"):
            with self.subTest(identifier=identifier):
                self.assertNotIn(identifier, row)


class TransformTests(unittest.TestCase):
    def test_log_transforms(self) -> None:
        item = record(request_count_5m=9, bytes_transferred=999)
        self.assertAlmostEqual(item.request_count_log1p, math.log1p(9))
        self.assertAlmostEqual(item.bytes_transferred_log1p, math.log1p(999))

    def test_hour_sine_cosine(self) -> None:
        item = record(timestamp="2026-01-01T06:00:00+00:00")
        angle = 2 * math.pi * 6 / 24
        self.assertAlmostEqual(item.hour_sin, math.sin(angle))
        self.assertAlmostEqual(item.hour_cos, math.cos(angle))

    def test_midnight_and_noon_are_distinct(self) -> None:
        midnight = record(timestamp="2026-01-01T00:30:00+00:00")
        noon = record(timestamp="2026-01-01T12:30:00+00:00")
        self.assertNotEqual(
            (midnight.hour_sin, midnight.hour_cos), (noon.hour_sin, noon.hour_cos)
        )

    def test_history_count_is_log_transformed(self) -> None:
        self.assertAlmostEqual(record(history=0).actor_history_count_log1p, 0.0)
        self.assertAlmostEqual(record(history=7).actor_history_count_log1p, math.log1p(7))

    def test_novelty_flags_become_zero_one(self) -> None:
        novel = record(ALL_NOVEL)
        known = record(NONE_NOVEL)
        for name in NOVELTY_COLUMNS:
            with self.subTest(column=name):
                self.assertEqual(getattr(novel, name), 1)
                self.assertEqual(getattr(known, name), 0)


class ValidationTests(unittest.TestCase):
    def _features_with(self, **overrides: object) -> EventFeatures:
        base = EventFeatures.from_event(make_event())
        return replace(base, **overrides)  # type: ignore[arg-type]

    def test_negative_values_are_rejected(self) -> None:
        for field_name in ("request_count_5m", "bytes_transferred", "auth_failures_15m"):
            with self.subTest(field=field_name):
                broken = self._features_with(**{field_name: -1})
                with self.assertRaises(ValueError):
                    MLFeatureRecord.from_features(broken, NONE_NOVEL, 0)

    def test_negative_history_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            record(history=-1)

    def test_all_numeric_values_are_finite(self) -> None:
        item = record(ALL_NOVEL, request_count_5m=0, bytes_transferred=0)
        for name in NUMERIC_COLUMNS:
            with self.subTest(column=name):
                self.assertTrue(math.isfinite(getattr(item, name)))

    def test_non_finite_values_are_rejected(self) -> None:
        valid = record()
        for bad in (math.nan, math.inf, -math.inf):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                replace(valid, request_count_log1p=bad)

    def test_novelty_values_must_be_zero_or_one(self) -> None:
        valid = record()
        with self.assertRaises(ValueError):
            replace(valid, source_ip_unseen_for_actor=2)

    def test_row_matches_column_order(self) -> None:
        item = record()
        row = item.to_row()
        self.assertEqual(len(row), len(ML_FEATURE_COLUMNS))
        for index, name in enumerate(ML_FEATURE_COLUMNS):
            self.assertEqual(row[index], getattr(item, name))


if __name__ == "__main__":
    unittest.main()

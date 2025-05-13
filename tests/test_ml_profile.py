"""Chronological training-profile construction, cold-start handling, and the
frozen inference profile."""

from __future__ import annotations

import unittest

from ctal.detection.models import EventFeatures
from ctal.ml.profile import (
    MIN_ML_ACTOR_HISTORY,
    BehavioralProfileStore,
    extract_inference_records,
    extract_training_records,
)
from detection_support import make_event, timestamp
from ml_support import actor_sequence


def features(**overrides: object) -> EventFeatures:
    return EventFeatures.from_event(make_event(**overrides))


class ProfileNoveltyTests(unittest.TestCase):
    def test_first_event_is_entirely_novel(self) -> None:
        store = BehavioralProfileStore()
        novelty = store.novelty(features())
        self.assertTrue(novelty.source_ip_unseen)
        self.assertTrue(novelty.source_region_unseen)
        self.assertTrue(novelty.action_unseen)
        self.assertTrue(novelty.resource_unseen)
        self.assertTrue(novelty.resource_type_unseen)
        self.assertTrue(novelty.environment_unseen)
        self.assertEqual(store.history_count("user-001"), 0)

    def test_observed_values_become_known(self) -> None:
        store = BehavioralProfileStore()
        item = features()
        store.observe(item)
        novelty = store.novelty(item)
        self.assertFalse(novelty.source_ip_unseen)
        self.assertFalse(novelty.source_region_unseen)
        self.assertFalse(novelty.action_unseen)
        self.assertFalse(novelty.resource_unseen)
        self.assertFalse(novelty.resource_type_unseen)
        self.assertFalse(novelty.environment_unseen)
        self.assertEqual(store.history_count("user-001"), 1)

    def test_partial_novelty(self) -> None:
        store = BehavioralProfileStore()
        store.observe(features(source_ip="198.51.100.10"))
        novelty = store.novelty(features(source_ip="203.0.113.99"))
        self.assertTrue(novelty.source_ip_unseen)
        self.assertFalse(novelty.action_unseen)

    def test_actor_histories_are_isolated(self) -> None:
        store = BehavioralProfileStore()
        for _ in range(5):
            store.observe(features(actor_id="user-001"))
        novelty = store.novelty(features(actor_id="user-002"))
        self.assertTrue(novelty.source_ip_unseen)
        self.assertTrue(novelty.action_unseen)
        self.assertEqual(store.history_count("user-002"), 0)


class TrainingExtractionTests(unittest.TestCase):
    def test_features_are_calculated_before_the_profile_update(self) -> None:
        # Every event in this sequence is identical, so any novelty on row N
        # can only come from history *before* event N.
        extraction = extract_training_records(actor_sequence(count=6))
        first_fitted = extraction.fit_records[0]
        # The first fitted row follows MIN_ML_ACTOR_HISTORY identical events,
        # so nothing about it is novel.
        self.assertEqual(first_fitted.source_ip_unseen_for_actor, 0)
        self.assertEqual(first_fitted.action_unseen_for_actor, 0)

    def test_future_events_do_not_affect_earlier_features(self) -> None:
        events = actor_sequence(count=10)
        full = extract_training_records(events)
        prefix = extract_training_records(events[:6])
        self.assertEqual(
            list(full.fit_records[: len(prefix.fit_records)]), list(prefix.fit_records)
        )

    def test_extraction_is_chronological_regardless_of_input_order(self) -> None:
        events = actor_sequence(count=10)
        ordered = extract_training_records(events)
        shuffled = extract_training_records(list(reversed(events)))
        self.assertEqual(ordered.fit_records, shuffled.fit_records)
        self.assertEqual(ordered.training_start, shuffled.training_start)

    def test_bookkeeping_counts(self) -> None:
        extraction = extract_training_records(actor_sequence(count=10))
        self.assertEqual(extraction.total_events, 10)
        self.assertEqual(extraction.skipped_cold_start, MIN_ML_ACTOR_HISTORY)
        self.assertEqual(extraction.training_row_count, 10 - MIN_ML_ACTOR_HISTORY)
        self.assertEqual(extraction.actor_count, 1)
        self.assertEqual(extraction.training_start, timestamp(day=1, hour=10, minute=0))
        self.assertEqual(extraction.training_end, timestamp(day=1, hour=10, minute=9))

    def test_labels_are_ignored_not_filtered(self) -> None:
        # A labeled anomalous training event must still be extracted and fitted;
        # training never filters by is_anomaly.
        events = actor_sequence(count=10)
        events[7] = make_event(
            timestamp=timestamp(day=1, hour=10, minute=7),
            actor_id="user-001",
            request_count_5m=6,
            bytes_transferred=1_007_000,
            is_anomaly=True,
            scenario="bulk_data_download",
            incident_id="inc-x",
        )
        extraction = extract_training_records(events)
        self.assertEqual(extraction.total_events, 10)
        self.assertEqual(extraction.training_row_count, 10 - MIN_ML_ACTOR_HISTORY)


class ColdStartTests(unittest.TestCase):
    def test_rows_before_minimum_history_are_skipped(self) -> None:
        extraction = extract_training_records(actor_sequence(count=MIN_ML_ACTOR_HISTORY))
        self.assertEqual(extraction.fit_records, ())
        self.assertEqual(extraction.skipped_cold_start, MIN_ML_ACTOR_HISTORY)

    def test_skipped_events_still_update_the_profile(self) -> None:
        # The first fitted row sees the cold-start events as prior history: its
        # history count equals MIN_ML_ACTOR_HISTORY and nothing is novel.
        extraction = extract_training_records(actor_sequence(count=MIN_ML_ACTOR_HISTORY + 1))
        self.assertEqual(len(extraction.fit_records), 1)
        row = extraction.fit_records[0]
        self.assertEqual(row.source_ip_unseen_for_actor, 0)
        self.assertGreater(row.actor_history_count_log1p, 0.0)
        profile = extraction.profile
        self.assertEqual(profile.history_count("user-001"), MIN_ML_ACTOR_HISTORY + 1)

    def test_eligible_rows_are_fitted(self) -> None:
        extraction = extract_training_records(actor_sequence(count=20))
        self.assertEqual(extraction.training_row_count, 20 - MIN_ML_ACTOR_HISTORY)


class FrozenProfileTests(unittest.TestCase):
    def test_profile_is_frozen_after_training(self) -> None:
        profile = extract_training_records(actor_sequence(count=5)).profile
        self.assertFalse(hasattr(profile, "observe"))
        with self.assertRaises(AttributeError):
            profile.actors = {}  # type: ignore[misc]

    def test_evaluation_events_do_not_update_the_profile(self) -> None:
        profile = extract_training_records(actor_sequence(count=5)).profile
        unseen = [
            make_event(
                timestamp=timestamp(day=9, hour=1, minute=index),
                actor_id="user-999",
                source_ip="203.0.113.5",
            )
            for index in range(3)
        ]
        first_pass = extract_inference_records(unseen, profile)
        second_pass = extract_inference_records(unseen, profile)
        # If inference updated the profile, the repeated actor would stop being
        # novel on the second pass (or on later events of the first pass).
        self.assertEqual(first_pass, second_pass)
        for record in first_pass:
            self.assertEqual(record.source_ip_unseen_for_actor, 1)
            self.assertEqual(record.actor_history_count_log1p, 0.0)
        self.assertEqual(profile.history_count("user-999"), 0)

    def test_known_actor_novelty_is_relative_to_training_only(self) -> None:
        profile = extract_training_records(actor_sequence(count=5)).profile
        known = make_event(timestamp=timestamp(day=9), actor_id="user-001")
        new_ip = make_event(
            timestamp=timestamp(day=9, minute=1), actor_id="user-001", source_ip="203.0.113.77"
        )
        records = extract_inference_records([known, new_ip], profile)
        self.assertEqual(records[0].source_ip_unseen_for_actor, 0)
        self.assertEqual(records[1].source_ip_unseen_for_actor, 1)


if __name__ == "__main__":
    unittest.main()

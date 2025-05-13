"""Isolation Forest configuration, reproducibility, unknown categories, and
explanations."""

from __future__ import annotations

import unittest

from ctal.detection.engine import DetectionInputError
from detection_support import make_event, timestamp
from ml_support import (
    HAS_SKLEARN,
    SKLEARN_REQUIRED,
    actor_sequence,
    normal_training_events,
    small_config,
    train_small_bundle,
)


class ConfigurationTests(unittest.TestCase):
    def test_defaults(self) -> None:
        from ctal.ml.model import IsolationForestConfig

        config = IsolationForestConfig()
        self.assertEqual(config.n_estimators, 200)
        self.assertEqual(config.max_samples, "auto")
        self.assertEqual(config.contamination, "auto")
        self.assertEqual(config.random_state, 42)
        self.assertEqual(config.n_jobs, 1)
        self.assertEqual(config.tail_start_quantile, 0.98)

    def test_invalid_values_are_rejected(self) -> None:
        from ctal.ml.model import IsolationForestConfig

        invalid: list[dict[str, object]] = [
            {"n_estimators": 0},
            {"n_estimators": "many"},
            {"max_samples": "half"},
            {"max_samples": -1},
            {"contamination": 0.9},
            {"contamination": "lots"},
            {"random_state": "seed"},
            {"n_jobs": 0},
            {"tail_start_quantile": 0.4},
            {"tail_start_quantile": 1.0},
        ]
        for overrides in invalid:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                IsolationForestConfig(**overrides)  # type: ignore[arg-type]

    def test_to_dict_is_json_friendly(self) -> None:
        import json

        payload = small_config().to_dict()
        self.assertEqual(json.loads(json.dumps(payload)), payload)


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class TrainingTests(unittest.TestCase):
    def test_insufficient_training_rows_fail_clearly(self) -> None:
        from ctal.ml.model import train_isolation_forest

        with self.assertRaises(DetectionInputError) as caught:
            train_isolation_forest(actor_sequence(count=5), small_config())
        self.assertIn("insufficient training data", str(caught.exception))

    def test_bundle_records_training_statistics(self) -> None:
        events = normal_training_events()
        bundle = train_small_bundle(events)
        self.assertEqual(bundle.training_event_count, len(events))
        self.assertEqual(
            bundle.training_event_count,
            bundle.training_row_count + bundle.skipped_cold_start_count,
        )
        self.assertEqual(len(bundle.calibration.scores), bundle.training_row_count)
        self.assertEqual(bundle.actor_count, 8)
        self.assertIsNotNone(bundle.training_start)
        self.assertIsNotNone(bundle.training_end)


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class ReproducibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.events = normal_training_events()
        cls.bundle = train_small_bundle(cls.events)
        cls.evaluation = actor_sequence(actor_id="user-002", count=6, day=9)

    def test_same_input_and_random_state_produce_identical_scores(self) -> None:
        again = train_small_bundle(self.events)
        self.assertEqual(self.bundle.calibration.scores, again.calibration.scores)

    def test_reordered_input_is_normalized_chronologically(self) -> None:
        shuffled = train_small_bundle(list(reversed(self.events)))
        self.assertEqual(self.bundle.calibration.scores, shuffled.calibration.scores)

    def test_different_random_state_may_change_scores_but_stays_valid(self) -> None:
        other = train_small_bundle(self.events, random_state=7)
        self.assertEqual(len(other.calibration.scores), len(self.bundle.calibration.scores))

    def test_inference_is_deterministic(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        engine = IsolationForestDetectionEngine(self.bundle)
        first = [result.to_dict() for result in engine.process(self.evaluation)]
        second = [result.to_dict() for result in engine.process(self.evaluation)]
        self.assertEqual(first, second)

    def test_independent_engines_share_no_state(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        one = IsolationForestDetectionEngine(self.bundle)
        two = IsolationForestDetectionEngine(train_small_bundle(self.events))
        self.assertEqual(
            [result.to_dict() for result in one.process(self.evaluation)],
            [result.to_dict() for result in two.process(self.evaluation)],
        )

    def test_events_are_not_mutated(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        before = [event.to_dict() for event in self.evaluation]
        IsolationForestDetectionEngine(self.bundle).process(self.evaluation)
        self.assertEqual([event.to_dict() for event in self.evaluation], before)

    def test_inference_does_not_update_model_or_profile(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        engine = IsolationForestDetectionEngine(self.bundle)
        scores_before = self.bundle.calibration.scores
        profile_actor_count = self.bundle.profile.actor_count
        known_history_before = self.bundle.profile.history_count("user-002")
        unknown = actor_sequence(actor_id="user-unseen", count=4, day=9)
        engine.process(self.evaluation + unknown)
        self.assertEqual(self.bundle.calibration.scores, scores_before)
        self.assertEqual(self.bundle.profile.actor_count, profile_actor_count)
        self.assertEqual(self.bundle.profile.history_count("user-002"), known_history_before)
        self.assertEqual(self.bundle.profile.history_count("user-unseen"), 0)

    def test_one_result_per_event_in_chronological_order(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        results = IsolationForestDetectionEngine(self.bundle).process(
            list(reversed(self.evaluation))
        )
        self.assertEqual(len(results), len(self.evaluation))
        timestamps = [result.timestamp for result in results]
        self.assertEqual(timestamps, sorted(timestamps))


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class UnknownCategoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # A controlled training vocabulary: one actor type, one action, one
        # resource type, one environment.
        cls.bundle = train_small_bundle(actor_sequence(count=20))

    def _score_single(self, **overrides: object):
        from ctal.ml.model import IsolationForestDetectionEngine

        event = make_event(timestamp=timestamp(day=9), **overrides)
        return IsolationForestDetectionEngine(self.bundle).process([event])[0]

    def test_unseen_action_does_not_crash(self) -> None:
        result = self._score_single(action="quantum.entangle")
        assert result.ml is not None
        self.assertGreaterEqual(result.ml.unknown_categorical_values, 1)

    def test_unseen_resource_type_does_not_crash(self) -> None:
        result = self._score_single(resource_type="mainframe")
        assert result.ml is not None
        self.assertGreaterEqual(result.ml.unknown_categorical_values, 1)

    def test_unseen_actor_type_does_not_crash(self) -> None:
        # "workload" is schema-valid but absent from this training vocabulary.
        result = self._score_single(actor_type="workload")
        assert result.ml is not None
        self.assertGreaterEqual(result.ml.unknown_categorical_values, 1)

    def test_unseen_environment_does_not_crash(self) -> None:
        # Training used "development" only; "production" is schema-valid.
        result = self._score_single(environment="production")
        assert result.ml is not None
        self.assertGreaterEqual(result.ml.unknown_categorical_values, 1)

    def test_known_categories_count_zero_unknowns(self) -> None:
        result = self._score_single()
        assert result.ml is not None
        self.assertEqual(result.ml.unknown_categorical_values, 0)


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class ExplanationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        # A lower tail quantile keeps this small training set's calibrated tail
        # wide enough that the extreme outlier below reliably alerts. (Beyond
        # the training range, tree-depth saturation caps how extreme a raw
        # score can get, so on ~100 training rows an outlier may not clear a
        # 0.98 empirical tail.)
        cls.bundle = train_small_bundle(tail_start_quantile=0.9)
        # An unknown actor with extreme volume at an unusual hour.
        outlier = make_event(
            timestamp="2026-01-20T03:14:00+00:00",
            actor_id="user-999",
            source_ip="203.0.113.200",
            action="storage.object.download",
            request_count_5m=5_000,
            bytes_transferred=5_000_000_000,
            auth_failures_15m=3,
        )
        cls.result = IsolationForestDetectionEngine(cls.bundle).process([outlier])[0]

    def test_outlier_alerts_with_the_stable_signal_id(self) -> None:
        self.assertGreaterEqual(self.result.risk_score, 25)
        self.assertEqual(self.result.matched_rules, ("isolation_forest_outlier",))

    def test_primary_reason_states_the_percentile(self) -> None:
        self.assertEqual(len(self.result.reasons), 1)
        reason = self.result.reasons[0]
        self.assertIn("Isolation Forest classified this event in the calibrated anomaly tail", reason)
        self.assertIn("percentile relative to the training baseline", reason)

    def test_contextual_observations_use_the_required_wording(self) -> None:
        assert self.result.ml is not None
        observations = self.result.ml.contextual_observations
        self.assertTrue(observations)
        for observation in observations:
            self.assertTrue(observation.startswith("Contextual observation:"))

    def test_no_claim_of_exact_attribution(self) -> None:
        assert self.result.ml is not None
        text = " ".join(self.result.reasons + self.result.ml.contextual_observations).lower()
        for forbidden in ("feature importance", "shap", "caused the score", "attribution"):
            with self.subTest(term=forbidden):
                self.assertNotIn(forbidden, text)

    def test_at_most_three_observations(self) -> None:
        assert self.result.ml is not None
        self.assertLessEqual(len(self.result.ml.contextual_observations), 3)

    def test_observation_order_is_deterministic(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        outlier = make_event(
            timestamp="2026-01-20T03:14:00+00:00",
            actor_id="user-999",
            request_count_5m=5_000,
        )
        first = IsolationForestDetectionEngine(self.bundle).process([outlier])[0]
        second = IsolationForestDetectionEngine(self.bundle).process([outlier])[0]
        assert first.ml is not None and second.ml is not None
        self.assertEqual(first.ml.contextual_observations, second.ml.contextual_observations)

    def test_ml_context_serialization(self) -> None:
        payload = self.result.to_dict()
        self.assertIn("ml", payload)
        ml = payload["ml"]
        for key in (
            "raw_anomaly_score",
            "anomaly_percentile",
            "tail_start_quantile",
            "model_feature_schema_version",
            "training_event_count",
            "training_row_count",
            "unknown_categorical_values",
            "contextual_observations",
        ):
            with self.subTest(key=key):
                self.assertIn(key, ml)
        self.assertIsInstance(ml["contextual_observations"], list)

    def test_non_alerting_results_have_context_but_no_signal(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        # An event drawn from the same distribution as training, for a known
        # actor: expected to stay out of the calibrated tail.
        ordinary = self.bundle_ordinary_result()
        self.assertEqual(ordinary.matched_rules, ())
        self.assertEqual(ordinary.reasons, ())
        assert ordinary.ml is not None
        self.assertEqual(ordinary.ml.contextual_observations, ())

    @classmethod
    def bundle_ordinary_result(cls):
        from ctal.ml.model import IsolationForestDetectionEngine

        training = normal_training_events()
        template = max(training, key=lambda event: event.timestamp)
        ordinary = make_event(
            timestamp="2026-01-20T10:00:00+00:00",
            actor_id=template.actor_id,
            actor_type=template.actor_type,
            source_ip=template.source_ip,
            source_region=template.source_region,
            action=template.action,
            resource_id=template.resource_id,
            resource_type=template.resource_type,
            resource_sensitivity=template.resource_sensitivity,
            result="success",
            environment=template.environment,
            request_count_5m=5,
            bytes_transferred=template.bytes_transferred,
        )
        results = IsolationForestDetectionEngine(cls.bundle).process([ordinary])
        return results[0]


class MissingDependencyTests(unittest.TestCase):
    def test_missing_sklearn_produces_installation_message(self) -> None:
        from unittest import mock

        from ctal.ml.errors import MLDependencyError
        from ctal.ml import model

        with mock.patch.object(model, "sklearn_components") as fake:
            fake.side_effect = MLDependencyError(
                "Isolation Forest support requires scikit-learn, which is not "
                "installed. Install the ML extra: pip install 'cloud-threat-anomaly-lab[ml]'"
            )
            with self.assertRaises(MLDependencyError) as caught:
                model.train_isolation_forest(actor_sequence(count=20), small_config())
        self.assertIn("cloud-threat-anomaly-lab[ml]", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

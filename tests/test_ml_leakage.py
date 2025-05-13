"""Ground-truth and identifier isolation for the ML detector.

Datasets differing only in labels (``is_anomaly``, ``scenario``,
``incident_id``) or in opaque UUID values (``event_id``) must be completely
indistinguishable to feature extraction, model fitting, calibration, and
inference.
"""

from __future__ import annotations

import unittest

from ctal.ml.profile import extract_training_records
from ctal.schema import SecurityEvent
from detection_support import make_event, timestamp
from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED, small_config


def build_events(
    labeled: bool = False,
    event_id_prefix: str = "evt-a",
) -> list[SecurityEvent]:
    """One actor's history plus escalating outliers, all with unique timestamps.

    ``labeled`` marks the outliers as anomalous; ``event_id_prefix`` varies the
    opaque event UUIDs. Everything semantically observable stays identical.
    """
    events = [
        make_event(
            event_id=f"{event_id_prefix}-{index:03d}",
            timestamp=timestamp(day=1, hour=10, minute=index),
            request_count_5m=5 + (index % 3),
            bytes_transferred=1_000_000 + (index * 1_000),
        )
        for index in range(15)
    ]
    labels: dict[str, object] = (
        {"is_anomaly": True, "scenario": "bulk_data_download", "incident_id": "inc-leak"}
        if labeled
        else {}
    )
    for index in range(3):
        events.append(
            make_event(
                event_id=f"{event_id_prefix}-outlier-{index}",
                timestamp=timestamp(day=2, hour=3, minute=index),
                source_ip="203.0.113.55",
                request_count_5m=900 + index * 100,
                bytes_transferred=2_000_000_000 + index * 500_000_000,
                **labels,
            )
        )
    return events


class FeatureLeakageTests(unittest.TestCase):
    def test_labels_do_not_change_training_features(self) -> None:
        unlabeled = extract_training_records(build_events(labeled=False))
        labeled = extract_training_records(build_events(labeled=True))
        self.assertEqual(unlabeled.fit_records, labeled.fit_records)
        self.assertEqual(unlabeled.skipped_cold_start, labeled.skipped_cold_start)

    def test_event_ids_do_not_change_training_features(self) -> None:
        first = extract_training_records(build_events(event_id_prefix="evt-a"))
        second = extract_training_records(build_events(event_id_prefix="evt-zz"))
        self.assertEqual(first.fit_records, second.fit_records)


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class ModelLeakageTests(unittest.TestCase):
    @staticmethod
    def _train(labeled: bool, event_id_prefix: str = "evt-a"):
        from ctal.ml.model import train_isolation_forest

        return train_isolation_forest(
            build_events(labeled=labeled, event_id_prefix=event_id_prefix),
            small_config(),
        )

    @staticmethod
    def _fingerprint(results) -> list[tuple]:
        return [
            (
                result.risk_score,
                result.severity,
                result.matched_rules,
                result.reasons,
                result.ml.raw_anomaly_score if result.ml else None,
                result.ml.anomaly_percentile if result.ml else None,
                result.ml.contextual_observations if result.ml else None,
            )
            for result in results
        ]

    def test_labels_do_not_change_fitted_scores_or_calibration(self) -> None:
        unlabeled = self._train(labeled=False)
        labeled = self._train(labeled=True)
        self.assertEqual(unlabeled.calibration.scores, labeled.calibration.scores)
        self.assertEqual(unlabeled.known_categories, labeled.known_categories)

    def test_event_ids_do_not_change_fitted_scores(self) -> None:
        first = self._train(labeled=False, event_id_prefix="evt-a")
        second = self._train(labeled=False, event_id_prefix="evt-b")
        self.assertEqual(first.calibration.scores, second.calibration.scores)

    def test_labels_do_not_change_inference_results(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        bundle = self._train(labeled=False)
        engine = IsolationForestDetectionEngine(bundle)
        unlabeled_eval = build_events(labeled=False, event_id_prefix="evt-e")
        labeled_eval = build_events(labeled=True, event_id_prefix="evt-e")

        first = self._fingerprint(engine.process(unlabeled_eval))
        second = self._fingerprint(engine.process(labeled_eval))
        self.assertEqual(first, second)

    def test_uuid_changes_do_not_change_inference_results(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        bundle = self._train(labeled=False)
        engine = IsolationForestDetectionEngine(bundle)
        first = self._fingerprint(engine.process(build_events(event_id_prefix="evt-e")))
        second = self._fingerprint(engine.process(build_events(event_id_prefix="evt-f")))
        self.assertEqual(first, second)

    def test_alert_decisions_are_identical(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine

        bundle = self._train(labeled=False)
        engine = IsolationForestDetectionEngine(bundle)
        unlabeled_alerts = engine.alerts(engine.process(build_events(labeled=False, event_id_prefix="evt-e")))
        labeled_alerts = engine.alerts(engine.process(build_events(labeled=True, event_id_prefix="evt-e")))
        self.assertEqual(
            [(alert.timestamp, alert.risk_score) for alert in unlabeled_alerts],
            [(alert.timestamp, alert.risk_score) for alert in labeled_alerts],
        )

    def test_training_on_labeled_data_matches_unlabeled_end_to_end(self) -> None:
        # The full chain: labeled training data -> identical model -> identical
        # holdout inference.
        from ctal.ml.model import IsolationForestDetectionEngine

        evaluation = build_events(labeled=False, event_id_prefix="evt-hold")
        from_unlabeled = IsolationForestDetectionEngine(self._train(labeled=False))
        from_labeled = IsolationForestDetectionEngine(self._train(labeled=True))
        self.assertEqual(
            self._fingerprint(from_unlabeled.process(evaluation)),
            self._fingerprint(from_labeled.process(evaluation)),
        )


if __name__ == "__main__":
    unittest.main()

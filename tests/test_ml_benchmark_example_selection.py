"""Isolation Forest benchmark example-selection: presentation reproducibility.

The example alerts shown in the ML benchmark report must be selected by risk
score with evaluation-input order as the only tie-break. Arbitrary event
identifiers must never decide which examples appear. Detector metrics must never
depend on example selection.
"""

from __future__ import annotations

import unittest

from ctal.detection.models import DetectionResult, MLScoreContext, severity_for_score
from ctal.evaluation.ml_benchmark import _example_alerts
from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED


def _ml_context(percentile: float = 0.99) -> MLScoreContext:
    return MLScoreContext(
        raw_anomaly_score=-0.1,
        anomaly_percentile=percentile,
        tail_start_quantile=0.98,
        model_feature_schema_version=1,
        training_event_count=100,
        training_row_count=90,
        unknown_categorical_values=0,
        contextual_observations=(),
    )


def _result(event_id: str, score: int, timestamp: str = "2026-01-01T00:00:00+00:00") -> DetectionResult:
    return DetectionResult(
        event_id=event_id,
        timestamp=timestamp,
        actor_id="user-001",
        incident_id=None,
        risk_score=score,
        severity=severity_for_score(score),
        matched_rules=("isolation_forest_outlier",) if score else (),
        reasons=("reason",) if score else (),
        ml=_ml_context(),
    )


class ExampleOrderingTests(unittest.TestCase):
    def test_examples_are_ordered_by_descending_risk(self) -> None:
        results = [
            _result("evt-a", 40),
            _result("evt-b", 100),
            _result("evt-c", 60),
        ]
        examples = _example_alerts(results, threshold=25)
        self.assertEqual([e["risk_score"] for e in examples], [100, 60, 40])

    def test_equal_scores_preserve_evaluation_input_order(self) -> None:
        # All equal score: order must follow the input sequence, not the ids.
        results = [
            _result("evt-zzz", 100),
            _result("evt-aaa", 100),
            _result("evt-mmm", 100),
        ]
        examples = _example_alerts(results, threshold=25)
        self.assertEqual([e["event_id"] for e in examples], ["evt-zzz", "evt-aaa", "evt-mmm"])

    def test_event_ids_do_not_change_selection(self) -> None:
        # Same scores and order, different ids -> same positions/scores selected.
        base = [_result(f"evt-{i}", 100) for i in range(5)]
        renamed = [_result(f"x{i:08d}-uuid", 100) for i in range(5)]
        base_examples = _example_alerts(base, threshold=25)
        renamed_examples = _example_alerts(renamed, threshold=25)
        # The selected slice (first 3 in input order) is positionally identical.
        self.assertEqual(len(base_examples), 3)
        self.assertEqual(
            [b["risk_score"] for b in base_examples],
            [r["risk_score"] for r in renamed_examples],
        )
        self.assertEqual([e["event_id"] for e in renamed_examples],
                         ["x00000000-uuid", "x00000001-uuid", "x00000002-uuid"])

    def test_changing_input_order_may_change_equal_score_selection(self) -> None:
        forward = [_result(f"evt-{i}", 100) for i in range(5)]
        reversed_order = list(reversed(forward))
        forward_ids = [e["event_id"] for e in _example_alerts(forward, threshold=25)]
        reversed_ids = [e["event_id"] for e in _example_alerts(reversed_order, threshold=25)]
        self.assertNotEqual(forward_ids, reversed_ids)

    def test_below_threshold_results_are_excluded(self) -> None:
        results = [_result("evt-a", 100), _result("evt-b", 10)]
        examples = _example_alerts(results, threshold=25)
        self.assertEqual([e["event_id"] for e in examples], ["evt-a"])

    def test_mixed_scores_stable_within_ties(self) -> None:
        results = [
            _result("evt-1", 100),
            _result("evt-2", 100),
            _result("evt-3", 90),
            _result("evt-4", 100),
        ]
        examples = _example_alerts(results, threshold=25)
        # 100s first in input order, then the 90.
        self.assertEqual([e["event_id"] for e in examples], ["evt-1", "evt-2", "evt-4"])


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class FullPipelineLeakageTests(unittest.TestCase):
    """End-to-end: event ids must not change example semantics or metrics.

    The generator assigns random UUID event/incident ids, so the dataset is
    generated exactly once and the "mutated" variant replaces only ``event_id``.
    Every other field (including ``incident_id``) is held fixed, isolating the
    effect of the identifier under test.
    """

    @classmethod
    def setUpClass(cls) -> None:
        from ctal.generator import generate_dataset
        from ml_support import train_small_bundle

        training = generate_dataset(user_count=8, days=3, seed=7, include_scenarios=False)
        cls.bundle = train_small_bundle(training)
        cls.evaluation = generate_dataset(user_count=8, days=4, seed=99)

    def _run(self, mutate_ids: bool):
        from dataclasses import replace

        from ctal.evaluation.ml_benchmark import run_ml_benchmark

        evaluation = self.evaluation
        if mutate_ids:
            evaluation = [
                replace(event, event_id=f"evt-mutated-{index:05d}")
                for index, event in enumerate(evaluation)
            ]
        return run_ml_benchmark(self.bundle, evaluation, threshold=25)

    def test_metrics_and_example_semantics_are_identifier_independent(self) -> None:
        original = self._run(mutate_ids=False)
        mutated = self._run(mutate_ids=True)

        forest_o = original["detectors"]["isolation_forest"]
        forest_m = mutated["detectors"]["isolation_forest"]

        # Metrics identical.
        self.assertEqual(forest_o["event_level"], forest_m["event_level"])
        self.assertEqual(forest_o["incident_level"], forest_m["incident_level"])
        self.assertEqual(forest_o["scenario_level"], forest_m["scenario_level"])

        # Example semantics (score, percentile, timestamp) identical; only the
        # opaque event_id string differs.
        examples_o = forest_o["example_alerts"]
        examples_m = forest_m["example_alerts"]
        self.assertEqual(len(examples_o), len(examples_m))
        for a, b in zip(examples_o, examples_m):
            self.assertEqual(a["risk_score"], b["risk_score"])
            self.assertEqual(a["timestamp"], b["timestamp"])
            self.assertEqual(a["anomaly_percentile"], b["anomaly_percentile"])


if __name__ == "__main__":
    unittest.main()

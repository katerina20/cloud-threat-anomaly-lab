"""Empirical percentile calibration and the risk-score mapping."""

from __future__ import annotations

import math
import unittest

from ctal.ml.calibration import (
    DEFAULT_TAIL_START_QUANTILE,
    EmpiricalCalibration,
    validate_tail_start_quantile,
)


def calibration(scores: list[float], quantile: float = DEFAULT_TAIL_START_QUANTILE) -> EmpiricalCalibration:
    return EmpiricalCalibration.from_raw_scores(scores, quantile)


class QuantileValidationTests(unittest.TestCase):
    def test_valid_quantiles(self) -> None:
        for value in (0.5, 0.9, 0.98, 0.999):
            with self.subTest(value=value):
                self.assertEqual(validate_tail_start_quantile(value), value)

    def test_invalid_quantiles_are_rejected(self) -> None:
        for value in (0.49, 1.0, 1.5, -0.1, 0.0, math.nan, math.inf, "0.98", True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_tail_start_quantile(value)  # type: ignore[arg-type]

    def test_default_quantile(self) -> None:
        self.assertEqual(DEFAULT_TAIL_START_QUANTILE, 0.98)


class PercentileTests(unittest.TestCase):
    def test_percentile_boundaries(self) -> None:
        cal = calibration([1.0, 2.0, 3.0, 4.0])
        self.assertEqual(cal.percentile(0.5), 0.0)
        self.assertEqual(cal.percentile(4.0), 1.0)
        self.assertEqual(cal.percentile(9.9), 1.0)
        self.assertEqual(cal.percentile(2.0), 0.5)

    def test_duplicate_scores_are_deterministic(self) -> None:
        cal = calibration([1.0, 2.0, 2.0, 2.0, 3.0])
        # bisect_right counts every equal value as at-or-below.
        self.assertEqual(cal.percentile(2.0), 4 / 5)
        self.assertEqual(cal.percentile(1.999), 1 / 5)

    def test_scores_are_sorted_by_the_factory(self) -> None:
        cal = calibration([3.0, 1.0, 2.0])
        self.assertEqual(cal.scores, (1.0, 2.0, 3.0))

    def test_empty_calibration_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            calibration([])

    def test_non_finite_scores_are_rejected(self) -> None:
        for bad in (math.nan, math.inf, -math.inf):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                calibration([1.0, bad])

    def test_non_finite_lookup_is_rejected(self) -> None:
        cal = calibration([1.0, 2.0])
        with self.assertRaises(ValueError):
            cal.percentile(math.nan)

    def test_unsorted_direct_construction_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EmpiricalCalibration(scores=(2.0, 1.0), tail_start_quantile=0.98)


class RiskMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cal = calibration([float(value) for value in range(100)], 0.98)

    def test_percentile_below_tail_stays_below_alert_threshold(self) -> None:
        for percentile in (0.0, 0.25, 0.5, 0.9, 0.979):
            with self.subTest(percentile=percentile):
                self.assertLess(self.cal.risk_score(percentile), 25)

    def test_tail_start_maps_to_25(self) -> None:
        self.assertEqual(self.cal.risk_score(0.98), 25)

    def test_maximum_percentile_maps_to_100(self) -> None:
        self.assertEqual(self.cal.risk_score(1.0), 100)

    def test_score_above_tail_is_at_least_25(self) -> None:
        self.assertGreaterEqual(self.cal.risk_score(0.99), 25)

    def test_zero_percentile_maps_to_zero(self) -> None:
        self.assertEqual(self.cal.risk_score(0.0), 0)

    def test_mapping_is_monotonic(self) -> None:
        percentiles = [index / 1000 for index in range(1001)]
        scores = [self.cal.risk_score(p) for p in percentiles]
        for earlier, later in zip(scores, scores[1:]):
            self.assertLessEqual(earlier, later)

    def test_scores_stay_in_range_for_every_quantile(self) -> None:
        for quantile in (0.5, 0.75, 0.98, 0.999):
            cal = calibration([1.0, 2.0], quantile)
            for percentile in (0.0, 0.4999, 0.5, 0.97, 0.98, 0.999, 1.0):
                score = cal.risk_score(percentile)
                with self.subTest(quantile=quantile, percentile=percentile):
                    self.assertGreaterEqual(score, 0)
                    self.assertLessEqual(score, 100)
                    self.assertTrue(math.isfinite(score))

    def test_invalid_percentiles_are_rejected(self) -> None:
        for bad in (-0.1, 1.1, math.nan, math.inf):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                self.cal.risk_score(bad)

    def test_risk_for_raw_score_round_trip(self) -> None:
        percentile, risk = self.cal.risk_for_raw_score(99.0)
        self.assertEqual(percentile, 1.0)
        self.assertEqual(risk, 100)
        percentile, risk = self.cal.risk_for_raw_score(-5.0)
        self.assertEqual(percentile, 0.0)
        self.assertEqual(risk, 0)


if __name__ == "__main__":
    unittest.main()

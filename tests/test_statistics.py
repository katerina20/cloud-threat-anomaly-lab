from __future__ import annotations

import math
import unittest

from ctal.detection.statistics import (
    MIN_ROBUST_SCALE,
    format_bytes,
    format_count,
    median,
    median_absolute_deviation,
    robust_deviation,
    robust_scale,
    robust_upper_z,
)


class MedianTests(unittest.TestCase):
    def test_odd_length(self) -> None:
        self.assertEqual(median([5, 1, 3]), 3.0)

    def test_even_length_averages_middle_pair(self) -> None:
        self.assertEqual(median([1, 2, 3, 4]), 2.5)

    def test_single_value(self) -> None:
        self.assertEqual(median([7]), 7.0)

    def test_does_not_mutate_input(self) -> None:
        values = [3, 1, 2]
        median(values)
        self.assertEqual(values, [3, 1, 2])

    def test_empty_history_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            median([])


class MedianAbsoluteDeviationTests(unittest.TestCase):
    def test_known_mad(self) -> None:
        # median is 3; deviations are [2, 1, 0, 1, 2]; their median is 1.
        self.assertEqual(median_absolute_deviation([1, 2, 3, 4, 5]), 1.0)

    def test_identical_values_have_zero_mad(self) -> None:
        self.assertEqual(median_absolute_deviation([4, 4, 4, 4]), 0.0)

    def test_explicit_center_is_used(self) -> None:
        self.assertEqual(median_absolute_deviation([1, 2, 3], center=3.0), 1.0)

    def test_empty_history_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            median_absolute_deviation([])


class RobustScaleTests(unittest.TestCase):
    def test_zero_mad_falls_back_to_scale_floor(self) -> None:
        self.assertEqual(robust_scale(0.0), MIN_ROBUST_SCALE)

    def test_large_mad_scales_up(self) -> None:
        self.assertAlmostEqual(robust_scale(1.0), 1 / 0.67448975, places=6)

    def test_negative_mad_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            robust_scale(-1.0)


class RobustUpperZTests(unittest.TestCase):
    def test_value_at_median_scores_zero(self) -> None:
        self.assertEqual(robust_upper_z(10, [8, 9, 10, 11, 12]), 0.0)

    def test_value_below_median_scores_zero(self) -> None:
        # One-sided: quieter than usual is not a threat signal.
        self.assertEqual(robust_upper_z(1, [50, 60, 70, 80]), 0.0)

    def test_moderate_outlier_scores_moderately(self) -> None:
        score = robust_upper_z(60, [5, 6, 7, 5, 6, 7, 8, 6])
        self.assertGreater(score, 3.5)
        self.assertLess(score, 20.0)

    def test_extreme_outlier_scores_higher_than_high_outlier(self) -> None:
        history = [5, 6, 7, 5, 6, 7, 8, 6]
        self.assertGreater(robust_upper_z(5_000, history), robust_upper_z(500, history))

    def test_identical_history_is_stable(self) -> None:
        score = robust_upper_z(100, [4] * 10)
        self.assertTrue(math.isfinite(score))
        self.assertGreater(score, 0.0)

    def test_zero_current_value_against_positive_history(self) -> None:
        self.assertEqual(robust_upper_z(0, [10, 20, 30]), 0.0)

    def test_all_zero_history_is_stable(self) -> None:
        score = robust_upper_z(0, [0, 0, 0])
        self.assertEqual(score, 0.0)

    def test_never_returns_nan_or_infinity(self) -> None:
        cases = [
            (0, [0, 0, 0]),
            (10**12, [1] * 10),
            (1, [0] * 10),
            (5, [5]),
            (10**9, [0, 0, 1]),
        ]
        for current, history in cases:
            with self.subTest(current=current, history=history):
                score = robust_upper_z(current, history)
                self.assertFalse(math.isnan(score))
                self.assertFalse(math.isinf(score))
                self.assertGreaterEqual(score, 0.0)

    def test_negative_current_value_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            robust_upper_z(-1, [1, 2, 3])

    def test_negative_history_value_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            robust_upper_z(1, [1, -2, 3])

    def test_empty_history_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            robust_upper_z(1, [])

    def test_log_transform_compresses_multiplicative_growth(self) -> None:
        # Without log1p, a 10x jump on large numbers would dwarf the same
        # relative jump on small ones. In log space they score comparably --
        # not identically, because log1p's +1 offset still matters at small
        # magnitudes.
        small = robust_upper_z(100, [10] * 12)
        large = robust_upper_z(10_000_000, [1_000_000] * 12)
        self.assertLess(abs(small - large), 1.0)


class RobustDeviationTests(unittest.TestCase):
    def test_reports_raw_median_and_sample_count(self) -> None:
        deviation = robust_deviation(500, [5, 6, 7, 5, 6, 7, 8, 6])
        self.assertEqual(deviation.baseline_median, 6.0)
        self.assertEqual(deviation.sample_count, 8)
        self.assertGreater(deviation.robust_z, 3.5)

    def test_matches_robust_upper_z(self) -> None:
        history = [1, 2, 3, 4, 5, 6, 7, 8]
        self.assertEqual(robust_deviation(99, history).robust_z, robust_upper_z(99, history))


class FormatBytesTests(unittest.TestCase):
    def test_known_formats(self) -> None:
        cases = {
            0: "0 B",
            999: "999 B",
            1_000: "1.00 KB",
            2_400_000: "2.40 MB",
            1_500_000_000: "1.50 GB",
            2_000_000_000_000: "2.00 TB",
            3_000_000_000_000_000: "3.00 PB",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(format_bytes(value), expected)

    def test_float_median_is_formatted(self) -> None:
        self.assertEqual(format_bytes(3_430_000.5), "3.43 MB")

    def test_beyond_petabytes_stays_in_petabytes(self) -> None:
        self.assertEqual(format_bytes(5_000_000_000_000_000_000), "5000.00 PB")

    def test_negative_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            format_bytes(-1)


class FormatCountTests(unittest.TestCase):
    def test_integral_values_stay_bare(self) -> None:
        self.assertEqual(format_count(7.0), "7")
        self.assertEqual(format_count(420), "420")

    def test_fractional_values_use_two_decimals(self) -> None:
        self.assertEqual(format_count(5.5), "5.50")

    def test_negative_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            format_count(-1)


if __name__ == "__main__":
    unittest.main()

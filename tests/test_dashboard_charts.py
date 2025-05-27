"""Plotly figure construction: empty states, determinism, and finiteness."""

from __future__ import annotations

import math
import unittest

from dashboard_support import HAS_UI, UI_REQUIRED
from detection_support import timestamp


def _figure_values(figure) -> list[float]:
    values: list[float] = []
    for trace in figure.data:
        for axis in ("x", "y"):
            for value in getattr(trace, axis, None) or ():
                if isinstance(value, (int, float)):
                    values.append(float(value))
    return values


@unittest.skipUnless(HAS_UI, UI_REQUIRED)
class ChartTests(unittest.TestCase):
    def test_empty_inputs_produce_an_explicit_empty_state(self) -> None:
        from ctal.dashboard import charts

        cases = [
            charts.severity_bar({}),
            charts.counts_bar({}, "t", "x"),
            charts.events_over_time([]),
            charts.timeline_scatter([]),
            charts.comparison_bar("metric", {}),
            charts.ablation_trajectory([], {}, "t", "y"),
        ]
        for figure in cases:
            with self.subTest(figure=figure.layout.title.text):
                self.assertEqual(len(figure.data), 0)
                self.assertTrue(figure.layout.annotations)

    def test_severity_bar_orders_by_severity_and_includes_text(self) -> None:
        from ctal.dashboard import charts

        figure = charts.severity_bar({"critical": 2, "medium": 5})
        trace = figure.data[0]
        self.assertEqual(list(trace.x), ["low", "medium", "high", "critical"])
        self.assertEqual(list(trace.y), [0, 5, 0, 2])
        self.assertIn("medium: 5", trace.text)

    def test_counts_bar_orders_deterministically(self) -> None:
        from ctal.dashboard import charts

        figure = charts.counts_bar({"b": 2, "a": 2, "c": 9}, "Top", "Name")
        trace = figure.data[0]
        # Horizontal bar renders bottom-up, so the top item is last.
        self.assertEqual(list(trace.y), ["b", "a", "c"])

    def test_events_over_time_buckets_by_hour(self) -> None:
        from ctal.dashboard import charts

        figure = charts.events_over_time(
            [
                timestamp(day=1, hour=9, minute=5),
                timestamp(day=1, hour=9, minute=45),
                timestamp(day=1, hour=11),
            ]
        )
        trace = figure.data[0]
        self.assertEqual(list(trace.x), ["2026-01-01 09:00", "2026-01-01 11:00"])
        self.assertEqual(list(trace.y), [2, 1])

    def test_timeline_scatter_names_severity_in_traces(self) -> None:
        from ctal.dashboard import charts

        figure = charts.timeline_scatter(
            [
                (timestamp(day=1), 0, "event", "user-001 — read — no alert"),
                (timestamp(day=1, hour=11), 70, "high", "user-002 — download — HIGH"),
                (timestamp(day=1, hour=12), 90, "critical", "user-002 — exec — CRITICAL"),
            ]
        )
        names = [trace.name for trace in figure.data]
        self.assertEqual(names, ["scored event (no alert)", "high alert", "critical alert"])

    def test_comparison_bar_preserves_method_order(self) -> None:
        from ctal.dashboard import charts

        figure = charts.comparison_bar("Alerts", {"Rule": 12, "Statistical": 4})
        self.assertEqual(list(figure.data[0].x), ["Rule", "Statistical"])

    def test_ablation_trajectory_lines(self) -> None:
        from ctal.dashboard import charts

        figure = charts.ablation_trajectory(
            ["event 1", "event 2"],
            {"Always": [70, 50], "Risk-gated": [70, 70]},
            "scores",
            "Risk score",
        )
        self.assertEqual([trace.name for trace in figure.data], ["Always", "Risk-gated"])
        self.assertEqual(list(figure.data[0].y), [70, 50])

    def test_mismatched_trajectory_series_is_rejected(self) -> None:
        from ctal.dashboard import charts

        with self.assertRaises(ValueError):
            charts.ablation_trajectory(["a"], {"s": [1, 2]}, "t", "y")

    def test_non_finite_values_are_rejected(self) -> None:
        from ctal.dashboard import charts

        with self.assertRaises(ValueError):
            charts.comparison_bar("m", {"a": float("nan")})
        with self.assertRaises(ValueError):
            charts.timeline_scatter([(timestamp(), float("inf"), "high", "x")])

    def test_no_chart_contains_nan_or_infinity(self) -> None:
        from ctal.dashboard import charts

        figures = [
            charts.severity_bar({"medium": 3}),
            charts.counts_bar({"a": 1}, "t", "x"),
            charts.events_over_time([timestamp()]),
            charts.timeline_scatter([(timestamp(), 30, "medium", "hover")]),
            charts.comparison_bar("m", {"a": 0.5}, percentage=True),
        ]
        for figure in figures:
            for value in _figure_values(figure):
                self.assertTrue(math.isfinite(value))


if __name__ == "__main__":
    unittest.main()

"""Stable chronological ordering: UUID independence for exact timestamp ties.

CTAL processes events by timestamp and preserves original input order for
exact timestamp ties. These tests prove that arbitrary event identifiers never
determine behavioral order anywhere — and, separately, that deliberately
reordering tied source rows *is* a semantic input change.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from ctal.detection.engine import (
    RuleBasedDetectionEngine,
    parse_events_text,
    stable_chronological_order,
)
from ctal.detection.baseline_policy import BaselineUpdatePolicy
from ctal.detection.statistical_engine import StatisticalDetectionEngine
from ctal.schema import SecurityEvent
from detection_support import make_event, make_history, timestamp
from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED, small_config


def swap_ids(events: list[SecurityEvent], mapping: dict[str, str]) -> list[SecurityEvent]:
    """The same events with only their event_id values replaced."""
    swapped = []
    for event in events:
        payload = event.to_dict()
        payload["event_id"] = mapping.get(event.event_id, event.event_id)
        swapped.append(SecurityEvent(**payload))
    return swapped


def result_fingerprint(results) -> list[tuple]:
    """Everything semantically relevant, excluding identifier context."""
    return [
        (
            result.timestamp,
            result.risk_score,
            result.severity,
            result.matched_rules,
            result.reasons,
            tuple(signal.to_dict().items() for signal in result.signals),
            result.baseline_updated,
            result.baseline_update_reason,
        )
        for result in results
    ]


class OrderingContractTests(unittest.TestCase):
    def test_equal_timestamps_preserve_input_order(self) -> None:
        tied = [
            make_event(event_id="evt-zz", timestamp=timestamp(day=1)),
            make_event(event_id="evt-aa", timestamp=timestamp(day=1)),
            make_event(event_id="evt-mm", timestamp=timestamp(day=1)),
        ]
        ordered = stable_chronological_order(tied)
        self.assertEqual([event.event_id for event in ordered], ["evt-zz", "evt-aa", "evt-mm"])

    def test_distinct_timestamps_sort_chronologically(self) -> None:
        events = [
            make_event(event_id="evt-late", timestamp=timestamp(day=3)),
            make_event(event_id="evt-early", timestamp=timestamp(day=1)),
        ]
        ordered = stable_chronological_order(events)
        self.assertEqual([event.event_id for event in ordered], ["evt-early", "evt-late"])

    def test_timestamps_are_compared_as_parsed_instants(self) -> None:
        # The same instant written with different UTC offsets must tie (and
        # keep input order), which string comparison would get wrong.
        events = [
            make_event(event_id="evt-first", timestamp="2026-01-01T12:00:00+02:00"),
            make_event(event_id="evt-second", timestamp="2026-01-01T10:00:00+00:00"),
        ]
        ordered = stable_chronological_order(events)
        self.assertEqual([event.event_id for event in ordered], ["evt-first", "evt-second"])

    def test_input_is_not_mutated_and_accepts_iterables(self) -> None:
        events = [make_event(timestamp=timestamp(day=2)), make_event(timestamp=timestamp(day=1))]
        before = [event.to_dict() for event in events]
        ordered = stable_chronological_order(iter(events))
        self.assertEqual(len(ordered), 2)
        self.assertEqual([event.to_dict() for event in events], before)

    def test_uuid_values_never_change_the_order(self) -> None:
        tied = [
            make_event(event_id="evt-b", timestamp=timestamp(day=1), action="one.a"),
            make_event(event_id="evt-a", timestamp=timestamp(day=1), action="two.b"),
        ]
        renamed = swap_ids(tied, {"evt-b": "evt-zzz", "evt-a": "evt-aaa"})
        self.assertEqual(
            [event.action for event in stable_chronological_order(tied)],
            [event.action for event in stable_chronological_order(renamed)],
        )


def rule_tie_sequence(first_id: str = "evt-t1", second_id: str = "evt-t2"):
    """History plus two same-timestamp events where order decides which one
    triggers the new-IP rule: whichever is processed first introduces IP B."""
    events = make_history(3)
    moment = timestamp(day=2, hour=10)
    events.append(make_event(event_id=first_id, timestamp=moment, source_ip="203.0.113.7"))
    events.append(make_event(event_id=second_id, timestamp=moment, source_ip="203.0.113.7"))
    return events


class RuleUuidIndependenceTests(unittest.TestCase):
    def test_uuid_swap_does_not_change_scores(self) -> None:
        original = rule_tie_sequence("evt-aaa", "evt-zzz")
        # Opposite lexical order for the same source rows.
        swapped = rule_tie_sequence("evt-zzz", "evt-aaa")
        engine = RuleBasedDetectionEngine()
        self.assertEqual(
            result_fingerprint(engine.process(original)),
            result_fingerprint(engine.process(swapped)),
        )

    def test_first_source_row_scores_first(self) -> None:
        results = RuleBasedDetectionEngine().process(rule_tie_sequence())[-2:]
        # The first tied source row sees IP B as new; the second sees it in the
        # baseline already — proving scoring precedes the baseline update and
        # follows source order.
        self.assertIn("new_source_ip", results[0].matched_rules)
        self.assertNotIn("new_source_ip", results[1].matched_rules)
        self.assertEqual(results[0].event_id, "evt-t1")
        self.assertEqual(results[1].event_id, "evt-t2")


def statistical_tie_sequence(first_id: str = "evt-t1", second_id: str = "evt-t2"):
    """Quiet history plus two same-timestamp transfers; under the always
    policy, whichever is scored first inflates the baseline for the second."""
    events = [
        make_event(
            timestamp=timestamp(day=1, hour=10, minute=index),
            request_count_5m=5,
            bytes_transferred=1_000_000 * (1 + index % 5),
        )
        for index in range(10)
    ]
    moment = timestamp(day=2, hour=10)
    events.append(
        make_event(event_id=first_id, timestamp=moment, bytes_transferred=2_000_000_000)
    )
    events.append(
        make_event(event_id=second_id, timestamp=moment, bytes_transferred=4_000_000_000)
    )
    return events


class StatisticalUuidIndependenceTests(unittest.TestCase):
    def _assert_identical(self, policy: BaselineUpdatePolicy) -> None:
        engine = StatisticalDetectionEngine(
            baseline_update_policy=policy, baseline_gate_threshold=25
        )
        original = statistical_tie_sequence("evt-aaa", "evt-zzz")
        swapped = statistical_tie_sequence("evt-zzz", "evt-aaa")
        first = engine.process(original)
        second = engine.process(swapped)
        self.assertEqual(result_fingerprint(first), result_fingerprint(second))
        summary_a = engine.baseline_update_summary(first)
        summary_b = engine.baseline_update_summary(second)
        self.assertEqual(summary_a, summary_b)

    def test_always_policy_is_uuid_independent(self) -> None:
        self._assert_identical(BaselineUpdatePolicy.ALWAYS)

    def test_risk_gated_policy_is_uuid_independent(self) -> None:
        self._assert_identical(BaselineUpdatePolicy.RISK_GATED)

    def test_tied_results_follow_source_order(self) -> None:
        results = StatisticalDetectionEngine().process(statistical_tie_sequence())[-2:]
        self.assertEqual([result.event_id for result in results], ["evt-t1", "evt-t2"])


class InputOrderSensitivityTests(unittest.TestCase):
    """Source order is a *defined semantic input* for exact timestamp ties:
    changing arbitrary IDs never changes behavior, but deliberately swapping
    tied source rows with different semantics may — and that is expected."""

    def test_swapping_tied_source_rows_changes_sequential_behavior(self) -> None:
        events = statistical_tie_sequence()
        swapped = events[:-2] + [events[-1], events[-2]]
        original_results = StatisticalDetectionEngine().process(events)
        swapped_results = StatisticalDetectionEngine().process(swapped)
        # The tied pair now processes in the other order, so the second
        # transfer is scored against a different baseline.
        self.assertNotEqual(
            result_fingerprint(original_results), result_fingerprint(swapped_results)
        )
        # And the emitted order follows the new source order.
        self.assertEqual(
            [result.event_id for result in swapped_results[-2:]], ["evt-t2", "evt-t1"]
        )

    def test_swapping_semantically_identical_tied_rows_changes_nothing(self) -> None:
        events = make_history(3)
        moment = timestamp(day=2, hour=10)
        twin_payload: dict[str, object] = {"timestamp": moment, "source_ip": "203.0.113.9"}
        events.append(make_event(event_id="evt-one", **twin_payload))
        events.append(make_event(event_id="evt-two", **twin_payload))
        swapped = events[:-2] + [events[-1], events[-2]]
        engine = RuleBasedDetectionEngine()
        self.assertEqual(
            result_fingerprint(engine.process(events)),
            result_fingerprint(engine.process(swapped)),
        )


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class MlUuidIndependenceTests(unittest.TestCase):
    @staticmethod
    def _training_events(first_id: str, second_id: str):
        """One actor's history plus two same-timestamp events whose order
        decides which row carries the source-IP novelty flag."""
        events = [
            make_event(
                timestamp=timestamp(day=1, hour=10, minute=index),
                request_count_5m=5,
                bytes_transferred=1_000_000,
            )
            for index in range(12)
        ]
        moment = timestamp(day=2, hour=10)
        events.append(make_event(event_id=first_id, timestamp=moment, source_ip="203.0.113.10"))
        events.append(make_event(event_id=second_id, timestamp=moment, source_ip="203.0.113.10"))
        return events

    def test_training_features_and_calibration_are_uuid_independent(self) -> None:
        from ctal.ml.model import train_isolation_forest
        from ctal.ml.profile import extract_training_records

        original = self._training_events("evt-aaa", "evt-zzz")
        swapped = self._training_events("evt-zzz", "evt-aaa")

        first = extract_training_records(original)
        second = extract_training_records(swapped)
        self.assertEqual(first.fit_records, second.fit_records)
        self.assertEqual(first.skipped_cold_start, second.skipped_cold_start)

        bundle_a = train_isolation_forest(original, small_config())
        bundle_b = train_isolation_forest(swapped, small_config())
        self.assertEqual(bundle_a.calibration.scores, bundle_b.calibration.scores)

    def test_tied_training_rows_follow_source_order(self) -> None:
        from ctal.ml.profile import extract_training_records

        extraction = extract_training_records(self._training_events("evt-t1", "evt-t2"))
        first_tied, second_tied = extraction.fit_records[-2:]
        # The first tied source row introduces the new IP; the second sees it.
        self.assertEqual(first_tied.source_ip_unseen_for_actor, 1)
        self.assertEqual(second_tied.source_ip_unseen_for_actor, 0)

    def test_inference_is_uuid_independent_and_source_ordered(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine, train_isolation_forest

        bundle = train_isolation_forest(self._training_events("evt-a", "evt-b"), small_config())
        engine = IsolationForestDetectionEngine(bundle)

        def evaluation(first_id: str, second_id: str):
            moment = timestamp(day=9, hour=3)
            return [
                make_event(
                    event_id=first_id,
                    timestamp=moment,
                    request_count_5m=900,
                    action="tie.busy",
                ),
                make_event(
                    event_id=second_id,
                    timestamp=moment,
                    request_count_5m=2,
                    action="tie.quiet",
                ),
            ]

        first = engine.process(evaluation("evt-aaa", "evt-zzz"))
        second = engine.process(evaluation("evt-zzz", "evt-aaa"))
        self.assertEqual(
            [(r.timestamp, r.action, r.risk_score, r.severity, r.matched_rules, r.reasons,
              r.ml.raw_anomaly_score if r.ml else None) for r in first],
            [(r.timestamp, r.action, r.risk_score, r.severity, r.matched_rules, r.reasons,
              r.ml.raw_anomaly_score if r.ml else None) for r in second],
        )
        # Result sequence follows source order for the tie in both runs,
        # regardless of the UUIDs' lexical order.
        self.assertEqual([r.action for r in first], ["tie.busy", "tie.quiet"])
        self.assertEqual([r.action for r in second], ["tie.busy", "tie.quiet"])


class EvaluationUuidIndependenceTests(unittest.TestCase):
    @staticmethod
    def _labeled_events(first_id: str, second_id: str):
        events = statistical_tie_sequence(first_id, second_id)
        relabeled = []
        for event in events:
            payload = event.to_dict()
            if payload["event_id"] in (first_id, second_id):
                payload.update(
                    is_anomaly=True, scenario="bulk_data_download", incident_id="inc-tie"
                )
            relabeled.append(SecurityEvent(**payload))
        return relabeled

    def test_benchmark_metrics_are_uuid_independent(self) -> None:
        from ctal.evaluation.benchmark import run_benchmark

        def stripped(report: dict) -> dict:
            copy = json.loads(json.dumps(report))
            for detector in copy["detectors"].values():
                detector.pop("processing_duration_ms")
            return copy

        first = run_benchmark(self._labeled_events("evt-aaa", "evt-zzz"), dataset_path="x")
        second = run_benchmark(self._labeled_events("evt-zzz", "evt-aaa"), dataset_path="x")
        self.assertEqual(stripped(first), stripped(second))

    def test_ablation_metrics_and_trajectory_order_are_uuid_independent(self) -> None:
        from ctal.evaluation.ablation import run_ablation

        def stripped(report: dict) -> dict:
            copy = json.loads(json.dumps(report))
            for policy in copy["policies"].values():
                policy.pop("processing_duration_ms")
            for block in copy["score_trajectories"].values():
                for entry in block["events"]:
                    entry.pop("event_id")
            return copy

        first = run_ablation(self._labeled_events("evt-aaa", "evt-zzz"), dataset_path="x")
        second = run_ablation(self._labeled_events("evt-zzz", "evt-aaa"), dataset_path="x")
        self.assertEqual(stripped(first), stripped(second))
        # Trajectory entries follow source order for the tie, not UUID order.
        trajectory = first["score_trajectories"]["bulk_data_download"]["events"]
        self.assertEqual(
            [entry["event_id"] for entry in trajectory], ["evt-aaa", "evt-zzz"]
        )
        swapped_trajectory = second["score_trajectories"]["bulk_data_download"]["events"]
        self.assertEqual(
            [entry["event_id"] for entry in swapped_trajectory], ["evt-zzz", "evt-aaa"]
        )


class GeneratorOrderingTests(unittest.TestCase):
    def test_uuid_lexical_order_does_not_control_output_order(self) -> None:
        # Two runs with the same seed but oppositely ordered fake UUIDs must
        # produce the same semantic event sequence. seed 42 with 25 users and
        # 7 days is known to contain at least one same-timestamp collision, so
        # this would fail under (timestamp, event_id) sorting.
        from ctal import generator

        def run(descending: bool):
            counter = iter(range(100_000))

            def fake_event_id() -> str:
                index = next(counter)
                index = 99_999 - index if descending else index
                return f"evt-{index:06d}"

            with mock.patch.object(generator, "_event_id", side_effect=fake_event_id):
                return generator.generate_dataset(user_count=25, days=7, seed=42)

        ascending_run = run(descending=False)
        descending_run = run(descending=True)

        def semantic(events) -> list[str]:
            stripped = []
            for event in events:
                payload = event.to_dict()
                payload.pop("event_id")
                payload.pop("incident_id")
                stripped.append(json.dumps(payload, sort_keys=True))
            return stripped

        timestamps = [event.timestamp for event in ascending_run]
        self.assertGreater(len(timestamps) - len(set(timestamps)), 0, "needs a tie")
        # Order-sensitive comparison: same semantic sequence, position by position.
        self.assertEqual(semantic(ascending_run), semantic(descending_run))

    def test_generated_output_is_chronologically_sorted(self) -> None:
        from ctal.generator import generate_dataset

        events = generate_dataset(user_count=8, days=2, seed=42)
        timestamps = [event.timestamp for event in events]
        self.assertEqual(timestamps, sorted(timestamps))


class DashboardOrderingTests(unittest.TestCase):
    @staticmethod
    def _tied_rows():
        from dashboard_support import make_alert_row

        moment = timestamp(day=2, hour=9)
        return [
            make_alert_row(event_id="evt-zz", timestamp=timestamp(day=1), risk_score=40),
            make_alert_row(event_id="evt-mm", timestamp=moment, risk_score=50),
            make_alert_row(event_id="evt-aa", timestamp=moment, risk_score=50),
        ]

    def test_same_timestamp_alerts_retain_source_order(self) -> None:
        from ctal.dashboard.filters import SORT_BY_TIMESTAMP, sort_alerts

        ordered = sort_alerts(self._tied_rows(), by=SORT_BY_TIMESTAMP)
        self.assertEqual(
            [row.event_id for row in ordered], ["evt-zz", "evt-mm", "evt-aa"]
        )

    def test_uuid_changes_do_not_reorder_alert_rows(self) -> None:
        from dataclasses import replace

        from ctal.dashboard.filters import SORT_BY_TIMESTAMP, sort_alerts

        rows = self._tied_rows()
        renamed = [
            replace(row, event_id=f"evt-renamed-{9 - index}")
            for index, row in enumerate(rows)
        ]
        self.assertEqual(
            [row.timestamp for row in sort_alerts(rows, by=SORT_BY_TIMESTAMP)],
            [row.timestamp for row in sort_alerts(renamed, by=SORT_BY_TIMESTAMP)],
        )
        self.assertEqual(
            [row.risk_score for row in sort_alerts(renamed, by=SORT_BY_TIMESTAMP)],
            [40, 50, 50],
        )

    def test_descending_timestamp_uses_stable_group_semantics(self) -> None:
        from ctal.dashboard.filters import SORT_BY_TIMESTAMP, sort_alerts

        descending = sort_alerts(self._tied_rows(), by=SORT_BY_TIMESTAMP, descending=True)
        # Timestamps descend, but the tied pair keeps its original relative
        # order — the list is NOT a plain reversal of the ascending order.
        self.assertEqual(
            [row.event_id for row in descending], ["evt-mm", "evt-aa", "evt-zz"]
        )

    def test_filtering_preserves_tie_order(self) -> None:
        from ctal.dashboard.filters import AlertFilters, filter_alerts

        filtered = filter_alerts(self._tied_rows(), AlertFilters(minimum_score=50))
        self.assertEqual([row.event_id for row in filtered], ["evt-mm", "evt-aa"])

    def test_timeline_points_are_not_reordered_by_identifiers(self) -> None:
        import unittest as _unittest

        from dashboard_support import HAS_UI

        if not HAS_UI:
            raise _unittest.SkipTest("plotly not installed")
        from ctal.dashboard import charts

        moment = timestamp(day=1, hour=9)
        points = [
            (moment, 70, "high", "zulu — first source row"),
            (moment, 60, "high", "alpha — second source row"),
        ]
        figure = charts.timeline_scatter(points)
        trace = next(t for t in figure.data if t.name == "high alert")
        self.assertEqual(list(trace.text), ["zulu — first source row", "alpha — second source row"])

    def test_exports_use_the_displayed_stable_order(self) -> None:
        from ctal.dashboard.exports import alerts_to_csv, alerts_to_jsonl
        from ctal.dashboard.filters import SORT_BY_TIMESTAMP, sort_alerts

        ordered = sort_alerts(self._tied_rows(), by=SORT_BY_TIMESTAMP)
        lines = alerts_to_jsonl(ordered).decode("utf-8").splitlines()
        self.assertEqual(
            [json.loads(line)["event_id"] for line in lines],
            ["evt-zz", "evt-mm", "evt-aa"],
        )
        csv_lines = alerts_to_csv(ordered).decode("utf-8").splitlines()
        self.assertIn("evt-zz", csv_lines[1])

    def test_no_source_position_field_leaks_into_exports(self) -> None:
        from ctal.dashboard.exports import alerts_to_jsonl

        payload = json.loads(alerts_to_jsonl(self._tied_rows()[:1]).decode("utf-8"))
        for key in payload:
            self.assertNotIn("position", key)
            self.assertNotIn("index", key)


class JsonlParsingOrderTests(unittest.TestCase):
    def test_source_line_order_is_preserved(self) -> None:
        moment = timestamp(day=1)
        lines = [
            json.dumps(make_event(event_id="evt-zz", timestamp=moment).to_dict()),
            "",
            json.dumps(make_event(event_id="evt-aa", timestamp=moment).to_dict()),
            "   ",
            json.dumps(make_event(event_id="evt-mm", timestamp=moment).to_dict()),
        ]
        events = parse_events_text("\n".join(lines))
        self.assertEqual([event.event_id for event in events], ["evt-zz", "evt-aa", "evt-mm"])


if __name__ == "__main__":
    unittest.main()

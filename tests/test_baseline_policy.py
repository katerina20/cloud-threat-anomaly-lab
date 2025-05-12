"""Baseline update policies: configuration, always/risk-gated behavior,
contamination resistance, leakage, and engine-state guarantees."""

from __future__ import annotations

import json
import unittest

from ctal.detection.baseline_policy import (
    ALWAYS_UPDATE_REASON,
    CLI_POLICY_NAMES,
    DEFAULT_BASELINE_GATE_THRESHOLD,
    BaselineUpdatePolicy,
    cli_policy_name,
    decide_baseline_update,
    policy_from_cli_name,
    validate_gate_threshold,
    validate_policy,
)
from ctal.detection.models import DetectionResult
from ctal.detection.statistical_baseline import MIN_STATISTICAL_SAMPLES
from ctal.detection.statistical_engine import (
    SIGNAL_DATA_TRANSFER_OUTLIER,
    StatisticalDetectionEngine,
    build_baseline_update_summary,
)
from ctal.generator import generate_dataset
from detection_support import make_event, timestamp


def quiet_history(count: int = MIN_STATISTICAL_SAMPLES, **overrides: object) -> list:
    """Baseline events with small, steady request and byte volumes."""
    return [
        make_event(
            timestamp=timestamp(day=1, hour=10, minute=index),
            request_count_5m=5 + (index % 3),
            bytes_transferred=1_000_000 + (index * 1_000),
            **overrides,
        )
        for index in range(count)
    ]


def outlier_event(minute: int = 0, **overrides: object):
    """An event extreme enough to score 70 after a quiet history."""
    payload: dict[str, object] = {
        "timestamp": timestamp(day=2, hour=10, minute=minute),
        "request_count_5m": 5_000,
        "bytes_transferred": 5_000_000_000,
    }
    payload.update(overrides)
    return make_event(**payload)


def transfer_z(result: DetectionResult) -> float | None:
    """The transfer signal's robust z on one result, or None when absent."""
    for signal in result.signals:
        if signal.signal_id == SIGNAL_DATA_TRANSFER_OUTLIER:
            return signal.robust_z
    return None


class PolicyConfigurationTests(unittest.TestCase):
    def test_default_policy_is_always(self) -> None:
        engine = StatisticalDetectionEngine()
        self.assertIs(engine.baseline_update_policy, BaselineUpdatePolicy.ALWAYS)
        self.assertEqual(engine.baseline_gate_threshold, DEFAULT_BASELINE_GATE_THRESHOLD)

    def test_explicit_always_policy_is_accepted(self) -> None:
        engine = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.ALWAYS
        )
        self.assertIs(engine.baseline_update_policy, BaselineUpdatePolicy.ALWAYS)

    def test_explicit_risk_gated_policy_is_accepted(self) -> None:
        engine = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
            baseline_gate_threshold=25,
        )
        self.assertIs(engine.baseline_update_policy, BaselineUpdatePolicy.RISK_GATED)
        self.assertEqual(engine.baseline_gate_threshold, 25)

    def test_arbitrary_strings_are_not_policies(self) -> None:
        # The policy is a typed enum; the internal string value is not accepted.
        for bogus in ("always", "risk_gated", "risk-gated", "quarantine", None, 1):
            with self.subTest(policy=bogus), self.assertRaises(ValueError):
                StatisticalDetectionEngine(baseline_update_policy=bogus)  # type: ignore[arg-type]

    def test_validate_policy_accepts_members_only(self) -> None:
        for member in BaselineUpdatePolicy:
            self.assertIs(validate_policy(member), member)
        with self.assertRaises(ValueError):
            validate_policy("always")  # type: ignore[arg-type]

    def test_invalid_gate_thresholds_are_rejected(self) -> None:
        for threshold in (-1, 101, 1000, True, 25.0, "25"):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                validate_gate_threshold(threshold)  # type: ignore[arg-type]

    def test_engine_rejects_invalid_gate_thresholds(self) -> None:
        for threshold in (-1, 101):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                StatisticalDetectionEngine(baseline_gate_threshold=threshold)

    def test_gate_threshold_bounds_are_valid(self) -> None:
        self.assertEqual(validate_gate_threshold(0), 0)
        self.assertEqual(validate_gate_threshold(100), 100)

    def test_cli_name_round_trip(self) -> None:
        self.assertEqual(CLI_POLICY_NAMES, ("always", "risk-gated"))
        for name in CLI_POLICY_NAMES:
            with self.subTest(name=name):
                self.assertEqual(cli_policy_name(policy_from_cli_name(name)), name)

    def test_internal_value_is_not_a_cli_name(self) -> None:
        with self.assertRaises(ValueError):
            policy_from_cli_name("risk_gated")

    def test_configuration_serialization_is_deterministic(self) -> None:
        results = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED
        ).process(quiet_history())
        first = json.dumps(
            build_baseline_update_summary(BaselineUpdatePolicy.RISK_GATED, 25, results),
            sort_keys=True,
        )
        second = json.dumps(
            build_baseline_update_summary(BaselineUpdatePolicy.RISK_GATED, 25, results),
            sort_keys=True,
        )
        self.assertEqual(first, second)
        self.assertIn('"baseline_update_policy": "risk_gated"', first)

    def test_enum_values_are_stable(self) -> None:
        self.assertEqual(BaselineUpdatePolicy.ALWAYS.value, "always")
        self.assertEqual(BaselineUpdatePolicy.RISK_GATED.value, "risk_gated")


class UpdateDecisionTests(unittest.TestCase):
    """Boundary semantics of the gate, tested directly on the decision helper."""

    def test_always_accepts_every_score(self) -> None:
        for score in (0, 25, 70, 100):
            with self.subTest(score=score):
                decision = decide_baseline_update(BaselineUpdatePolicy.ALWAYS, score, 25)
                self.assertTrue(decision.updated)
                self.assertEqual(decision.reason, ALWAYS_UPDATE_REASON)

    def test_risk_gated_updates_below_the_gate(self) -> None:
        decision = decide_baseline_update(BaselineUpdatePolicy.RISK_GATED, 0, 25)
        self.assertTrue(decision.updated)
        self.assertEqual(
            decision.reason,
            "Baseline updated because risk score 0 is below the baseline gate threshold 25.",
        )

    def test_risk_gated_withholds_at_the_gate(self) -> None:
        decision = decide_baseline_update(BaselineUpdatePolicy.RISK_GATED, 25, 25)
        self.assertFalse(decision.updated)

    def test_risk_gated_withholds_above_the_gate(self) -> None:
        decision = decide_baseline_update(BaselineUpdatePolicy.RISK_GATED, 70, 25)
        self.assertFalse(decision.updated)
        self.assertEqual(
            decision.reason,
            "Baseline not updated because risk score 70 meets or exceeds the baseline "
            "gate threshold 25.",
        )

    def test_gate_zero_withholds_score_zero(self) -> None:
        self.assertFalse(decide_baseline_update(BaselineUpdatePolicy.RISK_GATED, 0, 0).updated)

    def test_gate_100_withholds_only_score_100(self) -> None:
        self.assertTrue(decide_baseline_update(BaselineUpdatePolicy.RISK_GATED, 99, 100).updated)
        self.assertFalse(decide_baseline_update(BaselineUpdatePolicy.RISK_GATED, 100, 100).updated)

    def test_unsupported_policy_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            decide_baseline_update("always", 0, 25)  # type: ignore[arg-type]


class AlwaysPolicyTests(unittest.TestCase):
    def test_every_scored_event_updates_the_baseline(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=42)
        engine = StatisticalDetectionEngine()
        results = engine.process(events)
        self.assertTrue(all(result.baseline_updated is True for result in results))
        self.assertTrue(
            all(result.baseline_update_reason == ALWAYS_UPDATE_REASON for result in results)
        )

    def test_no_updates_are_skipped(self) -> None:
        events = generate_dataset(user_count=8, days=2, seed=42)
        engine = StatisticalDetectionEngine()
        results = engine.process(events)
        summary = engine.baseline_update_summary(results)
        self.assertEqual(summary["baseline_updates_applied"], len(results))
        self.assertEqual(summary["baseline_updates_skipped"], 0)
        self.assertEqual(summary["baseline_update_rate"], 1.0)

    def test_current_event_is_scored_before_it_updates(self) -> None:
        # The outlier must be scored against history that excludes itself.
        events = [*quiet_history(), outlier_event()]
        result = StatisticalDetectionEngine().process(events)[-1]
        self.assertGreaterEqual(result.risk_score, 70)
        self.assertTrue(result.baseline_updated)

    def test_default_engine_matches_explicit_always_engine(self) -> None:
        events = generate_dataset(user_count=8, days=3, seed=42)
        default = [r.to_dict() for r in StatisticalDetectionEngine().process(events)]
        explicit = [
            r.to_dict()
            for r in StatisticalDetectionEngine(
                baseline_update_policy=BaselineUpdatePolicy.ALWAYS,
                baseline_gate_threshold=DEFAULT_BASELINE_GATE_THRESHOLD,
            ).process(events)
        ]
        self.assertEqual(default, explicit)

    def test_gate_threshold_does_not_affect_always_scoring(self) -> None:
        # Under the always policy the gate threshold is configuration metadata
        # only; scoring is identical at both extremes.
        events = generate_dataset(user_count=8, days=3, seed=42)

        def scored(gate: int) -> list[tuple]:
            return [
                (r.risk_score, r.severity, r.matched_rules, r.reasons, r.baseline_updated)
                for r in StatisticalDetectionEngine(
                    baseline_update_policy=BaselineUpdatePolicy.ALWAYS,
                    baseline_gate_threshold=gate,
                ).process(events)
            ]

        self.assertEqual(scored(0), scored(100))


class RiskGatedPolicyTests(unittest.TestCase):
    def _engine(self, gate: int = 25) -> StatisticalDetectionEngine:
        return StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
            baseline_gate_threshold=gate,
        )

    def test_low_risk_events_update_the_baseline(self) -> None:
        results = self._engine().process(quiet_history())
        self.assertTrue(all(result.baseline_updated is True for result in results))

    def test_score_equal_to_the_gate_is_withheld(self) -> None:
        events = [*quiet_history(), outlier_event()]
        result = self._engine(gate=80).process(events)[-1]
        self.assertEqual(result.risk_score, 80)
        self.assertFalse(result.baseline_updated)
        self.assertEqual(
            result.baseline_update_reason,
            "Baseline not updated because risk score 80 meets or exceeds the baseline "
            "gate threshold 80.",
        )

    def test_score_above_the_gate_is_withheld(self) -> None:
        events = [*quiet_history(), outlier_event()]
        result = self._engine(gate=25).process(events)[-1]
        self.assertGreater(result.risk_score, 25)
        self.assertFalse(result.baseline_updated)

    def test_score_below_the_gate_updates(self) -> None:
        events = [*quiet_history(), outlier_event()]
        result = self._engine(gate=81).process(events)[-1]
        self.assertEqual(result.risk_score, 80)
        self.assertTrue(result.baseline_updated)

    def test_gate_zero_withholds_every_event(self) -> None:
        engine = self._engine(gate=0)
        results = engine.process(quiet_history())
        self.assertTrue(all(result.baseline_updated is False for result in results))
        summary = engine.baseline_update_summary(results)
        self.assertEqual(summary["baseline_updates_applied"], 0)
        self.assertEqual(summary["baseline_updates_skipped"], len(results))

    def test_gate_100_withholds_nothing_below_100(self) -> None:
        # Two metrics cap this detector at 80, so nothing reaches 100 here.
        events = [*quiet_history(), outlier_event()]
        results = self._engine(gate=100).process(events)
        self.assertTrue(all(result.baseline_updated is True for result in results))

    def test_cold_start_events_update_when_gate_is_positive(self) -> None:
        # No history means score 0; the general rule accepts it — there is no
        # separate cold-start exception.
        results = self._engine(gate=25).process(quiet_history())
        first = results[0]
        self.assertEqual(first.risk_score, 0)
        self.assertTrue(first.baseline_updated)
        self.assertEqual(
            first.baseline_update_reason,
            "Baseline updated because risk score 0 is below the baseline gate threshold 25.",
        )

    def test_withheld_events_are_absent_from_future_baselines(self) -> None:
        # Two identical outliers: if the first is withheld, the second is scored
        # against exactly the same history and must get exactly the same score.
        events = [*quiet_history(), outlier_event(minute=0), outlier_event(minute=1)]
        first, second = self._engine(gate=25).process(events)[-2:]
        self.assertFalse(first.baseline_updated)
        self.assertEqual(first.risk_score, second.risk_score)
        self.assertEqual(transfer_z(first), transfer_z(second))

    def test_accepted_events_are_present_in_future_baselines(self) -> None:
        # With the gate above the outlier's score the first outlier is accepted,
        # so the identical second outlier is compared against a widened history
        # and must look less extreme.
        events = [*quiet_history(), outlier_event(minute=0), outlier_event(minute=1)]
        first, second = self._engine(gate=100).process(events)[-2:]
        self.assertTrue(first.baseline_updated)
        first_z, second_z = transfer_z(first), transfer_z(second)
        assert first_z is not None and second_z is not None
        self.assertLess(second_z, first_z)

    def test_counts_add_up_to_total_events(self) -> None:
        events = generate_dataset(user_count=8, days=3, seed=42)
        engine = self._engine(gate=25)
        results = engine.process(events)
        summary = engine.baseline_update_summary(results)
        applied = summary["baseline_updates_applied"]
        skipped = summary["baseline_updates_skipped"]
        assert isinstance(applied, int) and isinstance(skipped, int)
        self.assertEqual(applied + skipped, len(results))


def contamination_sequence(**outlier_labels: object) -> list:
    """A quiet history followed by strictly escalating transfer outliers.

    The history has genuine multiplicative spread (1-5 MB), so its MAD sits
    above the scale floor and contamination is measurable once outliers enter.
    """
    events = [
        make_event(
            timestamp=timestamp(day=1, hour=10, minute=index),
            request_count_5m=5,
            bytes_transferred=1_000_000 * (1 + index % 5),
        )
        for index in range(10)
    ]
    sizes = (1_500_000_000, 3_000_000_000, 6_000_000_000, 12_000_000_000)
    for index, size in enumerate(sizes):
        events.append(
            make_event(
                timestamp=timestamp(day=2, hour=10, minute=index),
                request_count_5m=5,
                bytes_transferred=size,
                **outlier_labels,
            )
        )
    return events


class ControlledContaminationTests(unittest.TestCase):
    """A deterministic escalating-outlier sequence, without labels, shows the
    contamination effect under the always policy and its mitigation under the
    risk-gated policy."""

    @classmethod
    def setUpClass(cls) -> None:
        events = contamination_sequence()
        cls.always = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.ALWAYS
        ).process(events)[-4:]
        cls.risk_gated = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
            baseline_gate_threshold=25,
        ).process(events)[-4:]

    def test_always_policy_admits_the_first_outlier(self) -> None:
        self.assertGreaterEqual(self.always[0].risk_score, 25)
        self.assertTrue(self.always[0].baseline_updated)

    def test_risk_gated_policy_withholds_the_first_outlier(self) -> None:
        self.assertGreaterEqual(self.risk_gated[0].risk_score, 25)
        self.assertFalse(self.risk_gated[0].baseline_updated)

    def test_later_robust_z_scores_differ_between_policies(self) -> None:
        always_z = [transfer_z(result) for result in self.always]
        risk_gated_z = [transfer_z(result) for result in self.risk_gated]
        self.assertNotEqual(always_z[1:], risk_gated_z[1:])

    def test_later_events_stay_at_least_as_anomalous_under_risk_gating(self) -> None:
        for index, (always, risk_gated) in enumerate(zip(self.always, self.risk_gated)):
            with self.subTest(index=index):
                always_z, risk_gated_z = transfer_z(always), transfer_z(risk_gated)
                assert always_z is not None and risk_gated_z is not None
                self.assertGreaterEqual(risk_gated_z, always_z)
                self.assertGreaterEqual(risk_gated.risk_score, always.risk_score)
        final_always, final_risk_gated = transfer_z(self.always[-1]), transfer_z(self.risk_gated[-1])
        assert final_always is not None and final_risk_gated is not None
        self.assertGreater(final_risk_gated, final_always)

    def test_always_policy_shows_z_decay_on_this_sequence(self) -> None:
        always_z = [transfer_z(result) for result in self.always]
        decreases = sum(
            1
            for earlier, later in zip(always_z, always_z[1:])
            if earlier is not None and later is not None and later < earlier
        )
        self.assertGreater(decreases, 0)

    def test_risk_gated_z_never_decays_on_this_sequence(self) -> None:
        risk_gated_z = [transfer_z(result) for result in self.risk_gated]
        for earlier, later in zip(risk_gated_z, risk_gated_z[1:]):
            assert earlier is not None and later is not None
            self.assertGreaterEqual(later, earlier)

    def test_no_labels_were_involved(self) -> None:
        # The sequence is built from unlabeled events; the divergence between
        # the policies comes from scores alone.
        for event in contamination_sequence():
            self.assertFalse(event.is_anomaly)
            self.assertIsNone(event.incident_id)


class GroundTruthLeakageTests(unittest.TestCase):
    """Datasets that differ only in labels must be indistinguishable to both
    policies, including every baseline update decision."""

    @staticmethod
    def _run(policy: BaselineUpdatePolicy, labeled: bool):
        labels: dict[str, object] = (
            {
                "is_anomaly": True,
                "scenario": "bulk_data_download",
                "incident_id": "inc-leak-check",
            }
            if labeled
            else {}
        )
        engine = StatisticalDetectionEngine(
            baseline_update_policy=policy, baseline_gate_threshold=25
        )
        return engine, engine.process(contamination_sequence(**labels))

    def _assert_identical(self, policy: BaselineUpdatePolicy) -> None:
        engine_a, unlabeled = self._run(policy, labeled=False)
        engine_b, labeled = self._run(policy, labeled=True)

        def fingerprint(results: list[DetectionResult]) -> list[tuple]:
            return [
                (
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

        self.assertEqual(fingerprint(unlabeled), fingerprint(labeled))

        summary_a = engine_a.baseline_update_summary(unlabeled)
        summary_b = engine_b.baseline_update_summary(labeled)
        self.assertEqual(summary_a, summary_b)

    def test_labels_change_nothing_under_always(self) -> None:
        self._assert_identical(BaselineUpdatePolicy.ALWAYS)

    def test_labels_change_nothing_under_risk_gated(self) -> None:
        self._assert_identical(BaselineUpdatePolicy.RISK_GATED)

    def test_labels_do_not_change_future_results(self) -> None:
        # A trailing normal event is scored against whatever baseline the run
        # produced; labels on earlier events must not move it.
        def trailing_result(labeled: bool) -> tuple:
            labels: dict[str, object] = (
                {"is_anomaly": True, "scenario": "bulk_data_download", "incident_id": "inc-9"}
                if labeled
                else {}
            )
            events = contamination_sequence(**labels)
            events.append(
                make_event(
                    event_id="evt-trailing",
                    timestamp=timestamp(day=3, hour=10),
                    request_count_5m=5,
                    bytes_transferred=3_000_000,
                )
            )
            result = StatisticalDetectionEngine(
                baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
                baseline_gate_threshold=25,
            ).process(events)[-1]
            return (result.risk_score, result.severity, result.matched_rules, result.reasons)

        self.assertEqual(trailing_result(labeled=False), trailing_result(labeled=True))


class EngineStateTests(unittest.TestCase):
    def test_independent_process_calls_start_fresh(self) -> None:
        events = contamination_sequence()
        engine = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED
        )
        first = [result.to_dict() for result in engine.process(events)]
        second = [result.to_dict() for result in engine.process(events)]
        self.assertEqual(first, second)

    def test_policy_state_does_not_leak_between_instances(self) -> None:
        events = contamination_sequence()
        gated = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED
        )
        gated.process(events)
        # A fresh always engine after a risk-gated run behaves like one that
        # never coexisted with it.
        fresh = [result.to_dict() for result in StatisticalDetectionEngine().process(events)]
        again = [result.to_dict() for result in StatisticalDetectionEngine().process(events)]
        self.assertEqual(fresh, again)

    def test_processing_is_chronological_regardless_of_input_order(self) -> None:
        events = contamination_sequence()
        shuffled = list(reversed(events))
        engine = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED
        )
        ordered = [result.to_dict() for result in engine.process(events)]
        reordered = [result.to_dict() for result in engine.process(shuffled)]
        self.assertEqual(ordered, reordered)
        timestamps = [result["timestamp"] for result in ordered]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_input_events_are_not_mutated(self) -> None:
        events = contamination_sequence()
        before = [event.to_dict() for event in events]
        StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED
        ).process(events)
        self.assertEqual([event.to_dict() for event in events], before)

    def test_rule_results_carry_no_baseline_diagnostics(self) -> None:
        from ctal.detection.engine import RuleBasedDetectionEngine

        result = RuleBasedDetectionEngine().process(quiet_history())[0]
        self.assertIsNone(result.baseline_updated)
        self.assertIsNone(result.baseline_update_policy)
        self.assertNotIn("baseline_updated", result.to_dict())

    def test_statistical_result_serializes_its_diagnostics(self) -> None:
        result = StatisticalDetectionEngine(
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
            baseline_gate_threshold=25,
        ).process(quiet_history())[0]
        payload = result.to_dict()
        self.assertEqual(payload["baseline_update_policy"], "risk_gated")
        self.assertEqual(payload["baseline_gate_threshold"], 25)
        self.assertIs(payload["baseline_updated"], True)
        self.assertTrue(str(payload["baseline_update_reason"]).strip())

    def test_partial_diagnostics_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            DetectionResult(
                event_id="evt-x",
                timestamp=timestamp(),
                actor_id="user-001",
                incident_id=None,
                risk_score=0,
                severity="low",
                matched_rules=(),
                reasons=(),
                baseline_updated=True,
            )


if __name__ == "__main__":
    unittest.main()

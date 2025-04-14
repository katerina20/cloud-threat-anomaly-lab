from __future__ import annotations

import unittest

from ctal.detection import rules
from ctal.detection.baseline import MIN_BASELINE_EVENTS, ActorBaseline
from ctal.detection.models import (
    MAX_RISK_SCORE,
    DetectionResult,
    EventFeatures,
    severity_for_score,
)
from detection_support import make_event


def features(**overrides: object) -> EventFeatures:
    return EventFeatures.from_event(make_event(**overrides))


def baseline_with_history(
    events: int = MIN_BASELINE_EVENTS,
    *,
    ips: set[str] | None = None,
    regions: set[str] | None = None,
    hours: set[int] | None = None,
    resources: set[str] | None = None,
) -> ActorBaseline:
    return ActorBaseline(
        event_count=events,
        source_ips=ips if ips is not None else {"198.51.100.10"},
        source_regions=regions if regions is not None else {"us-west"},
        resource_ids=resources if resources is not None else {"bucket/dev-artifacts"},
        activity_hours=hours if hours is not None else {9, 10, 11},
    )


class SeverityMappingTests(unittest.TestCase):
    def test_severity_thresholds(self) -> None:
        cases = {
            0: "low",
            24: "low",
            25: "medium",
            49: "medium",
            50: "high",
            74: "high",
            75: "critical",
            100: "critical",
        }
        for score, expected in cases.items():
            with self.subTest(score=score):
                self.assertEqual(severity_for_score(score), expected)

    def test_severity_rejects_out_of_range_scores(self) -> None:
        for score in (-1, 101):
            with self.subTest(score=score), self.assertRaises(ValueError):
                severity_for_score(score)


class ScoreAggregationTests(unittest.TestCase):
    def test_score_is_capped_at_100(self) -> None:
        matches = [rules.RuleMatch(f"rule_{index}", 40, "reason") for index in range(5)]
        self.assertEqual(rules.aggregate_score(matches), MAX_RISK_SCORE)

    def test_score_sums_weights_below_cap(self) -> None:
        matches = [
            rules.RuleMatch("a", 20, "reason"),
            rules.RuleMatch("b", 15, "reason"),
        ]
        self.assertEqual(rules.aggregate_score(matches), 35)

    def test_no_matches_scores_zero(self) -> None:
        self.assertEqual(rules.aggregate_score([]), 0)


class DetectionResultValidationTests(unittest.TestCase):
    def _result(self, **overrides: object) -> DetectionResult:
        payload: dict[str, object] = {
            "event_id": "evt-1",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "actor_id": "user-001",
            "incident_id": None,
            "risk_score": 30,
            "severity": "medium",
            "matched_rules": ("new_source_ip",),
            "reasons": ("because",),
        }
        payload.update(overrides)
        return DetectionResult(**payload)  # type: ignore[arg-type]

    def test_valid_result_is_accepted(self) -> None:
        self.assertEqual(self._result().severity, "medium")

    def test_score_above_maximum_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._result(risk_score=101, severity="critical")

    def test_negative_score_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._result(risk_score=-1, severity="low")

    def test_severity_must_match_score(self) -> None:
        with self.assertRaises(ValueError):
            self._result(risk_score=30, severity="critical")

    def test_every_rule_needs_exactly_one_reason(self) -> None:
        with self.assertRaises(ValueError):
            self._result(matched_rules=("a", "b"), reasons=("only one",))

    def test_duplicate_rules_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self._result(matched_rules=("a", "a"), reasons=("one", "two"))


class NewSourceIpRuleTests(unittest.TestCase):
    def test_fires_for_unseen_ip_with_sufficient_history(self) -> None:
        matches = rules.rule_new_source_ip(
            features(source_ip="203.0.113.41"), baseline_with_history()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].rule_id, "new_source_ip")
        self.assertEqual(matches[0].weight, 20)
        self.assertIn("203.0.113.41", matches[0].reason)

    def test_silent_before_minimum_history(self) -> None:
        for count in range(MIN_BASELINE_EVENTS):
            with self.subTest(event_count=count):
                matches = rules.rule_new_source_ip(
                    features(source_ip="203.0.113.41"), baseline_with_history(events=count)
                )
                self.assertEqual(matches, ())

    def test_silent_for_known_ip(self) -> None:
        matches = rules.rule_new_source_ip(
            features(source_ip="198.51.100.10"), baseline_with_history()
        )
        self.assertEqual(matches, ())


class NewSourceRegionRuleTests(unittest.TestCase):
    def test_fires_for_unseen_region(self) -> None:
        matches = rules.rule_new_source_region(
            features(source_region="eu-west"), baseline_with_history()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 15)
        self.assertIn("eu-west", matches[0].reason)

    def test_silent_before_minimum_history(self) -> None:
        matches = rules.rule_new_source_region(
            features(source_region="eu-west"), baseline_with_history(events=2)
        )
        self.assertEqual(matches, ())

    def test_silent_for_known_region(self) -> None:
        matches = rules.rule_new_source_region(
            features(source_region="us-west"), baseline_with_history()
        )
        self.assertEqual(matches, ())


class UnusualActivityHourRuleTests(unittest.TestCase):
    def test_fires_outside_observed_hour_range(self) -> None:
        matches = rules.rule_unusual_activity_hour(
            features(timestamp="2026-01-01T03:00:00+00:00"), baseline_with_history()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 10)

    def test_one_hour_tolerance_is_allowed(self) -> None:
        for hour in (8, 12):
            with self.subTest(hour=hour):
                matches = rules.rule_unusual_activity_hour(
                    features(timestamp=f"2026-01-01T{hour:02d}:00:00+00:00"),
                    baseline_with_history(hours={9, 10, 11}),
                )
                self.assertEqual(matches, ())

    def test_silent_before_minimum_history(self) -> None:
        matches = rules.rule_unusual_activity_hour(
            features(timestamp="2026-01-01T03:00:00+00:00"), baseline_with_history(events=2)
        )
        self.assertEqual(matches, ())

    def test_silent_without_hour_history(self) -> None:
        matches = rules.rule_unusual_activity_hour(
            features(timestamp="2026-01-01T03:00:00+00:00"),
            baseline_with_history(hours=set()),
        )
        self.assertEqual(matches, ())


class AuthenticationFailureRuleTests(unittest.TestCase):
    def test_moderate_burst_scores_15(self) -> None:
        for failures in (3, 4):
            with self.subTest(failures=failures):
                matches = rules.rule_authentication_failure_burst(
                    features(auth_failures_15m=failures), ActorBaseline()
                )
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].weight, 15)
                self.assertIn(str(failures), matches[0].reason)

    def test_severe_burst_scores_25(self) -> None:
        matches = rules.rule_authentication_failure_burst(
            features(auth_failures_15m=9), ActorBaseline()
        )
        self.assertEqual(matches[0].weight, 25)
        self.assertIn("9", matches[0].reason)

    def test_silent_below_threshold(self) -> None:
        matches = rules.rule_authentication_failure_burst(
            features(auth_failures_15m=2), ActorBaseline()
        )
        self.assertEqual(matches, ())

    def test_fires_without_any_baseline_history(self) -> None:
        matches = rules.rule_authentication_failure_burst(
            features(auth_failures_15m=5), ActorBaseline()
        )
        self.assertEqual(len(matches), 1)


class SuccessfulLoginAfterFailuresRuleTests(unittest.TestCase):
    def test_fires_on_success_after_five_failures(self) -> None:
        matches = rules.rule_successful_login_after_failures(
            features(action="auth.login", result="success", auth_failures_15m=5),
            ActorBaseline(),
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 25)

    def test_silent_when_login_failed(self) -> None:
        matches = rules.rule_successful_login_after_failures(
            features(action="auth.login", result="failure", auth_failures_15m=5),
            ActorBaseline(),
        )
        self.assertEqual(matches, ())

    def test_silent_with_too_few_failures(self) -> None:
        matches = rules.rule_successful_login_after_failures(
            features(action="auth.login", result="success", auth_failures_15m=4),
            ActorBaseline(),
        )
        self.assertEqual(matches, ())

    def test_silent_for_other_actions(self) -> None:
        matches = rules.rule_successful_login_after_failures(
            features(action="storage.object.read", result="success", auth_failures_15m=5),
            ActorBaseline(),
        )
        self.assertEqual(matches, ())


class PrivilegeEscalationRuleTests(unittest.TestCase):
    def test_fires_for_enumerated_action(self) -> None:
        matches = rules.rule_privilege_escalation(
            features(action="iam.role.update", resource_id="identity/role/global-admin"),
            ActorBaseline(),
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 30)

    def test_all_enumerated_actions_fire(self) -> None:
        for action in rules.PRIVILEGE_ESCALATION_ACTIONS:
            with self.subTest(action=action):
                matches = rules.rule_privilege_escalation(features(action=action), ActorBaseline())
                self.assertEqual(len(matches), 1)

    def test_read_only_iam_action_does_not_fire(self) -> None:
        # Guards against broad substring matching on "iam." or "role".
        for action in ("iam.role.read", "iam.role.list"):
            with self.subTest(action=action):
                matches = rules.rule_privilege_escalation(features(action=action), ActorBaseline())
                self.assertEqual(matches, ())


class PrivilegedKubernetesRuleTests(unittest.TestCase):
    def test_fires_for_production_exec(self) -> None:
        matches = rules.rule_privileged_kubernetes_execution(
            features(action="kubernetes.pod.exec", environment="production"), ActorBaseline()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 30)

    def test_silent_outside_production(self) -> None:
        matches = rules.rule_privileged_kubernetes_execution(
            features(action="kubernetes.pod.exec", environment="staging"), ActorBaseline()
        )
        self.assertEqual(matches, ())

    def test_silent_for_pod_listing(self) -> None:
        matches = rules.rule_privileged_kubernetes_execution(
            features(action="kubernetes.pod.list", environment="production"), ActorBaseline()
        )
        self.assertEqual(matches, ())


class SensitiveSecretAccessRuleTests(unittest.TestCase):
    def _secret_features(self, **overrides: object) -> EventFeatures:
        payload: dict[str, object] = {
            "action": "secrets.read",
            "resource_id": "secret/prod/database-password",
            "resource_type": "secret",
            "resource_sensitivity": "critical",
            "environment": "production",
        }
        payload.update(overrides)
        return features(**payload)

    def test_service_account_access_scores_25(self) -> None:
        matches = rules.rule_sensitive_secret_access(
            self._secret_features(actor_type="service_account"), ActorBaseline()
        )
        self.assertEqual([match.rule_id for match in matches], ["sensitive_secret_access"])
        self.assertEqual(matches[0].weight, 25)

    def test_human_access_adds_separate_signal(self) -> None:
        matches = rules.rule_sensitive_secret_access(
            self._secret_features(actor_type="human"), ActorBaseline()
        )
        self.assertEqual(
            [match.rule_id for match in matches],
            ["sensitive_secret_access", "human_access_to_production_secret"],
        )
        self.assertEqual([match.weight for match in matches], [25, 10])

    def test_silent_for_non_critical_secret(self) -> None:
        matches = rules.rule_sensitive_secret_access(
            self._secret_features(resource_sensitivity="medium"), ActorBaseline()
        )
        self.assertEqual(matches, ())

    def test_silent_outside_production(self) -> None:
        matches = rules.rule_sensitive_secret_access(
            self._secret_features(environment="staging"), ActorBaseline()
        )
        self.assertEqual(matches, ())


class RequestVelocityRuleTests(unittest.TestCase):
    def test_high_velocity_scores_20(self) -> None:
        matches = rules.rule_high_request_velocity(features(request_count_5m=100), ActorBaseline())
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 20)

    def test_extreme_velocity_scores_30_only_once(self) -> None:
        matches = rules.rule_high_request_velocity(features(request_count_5m=350), ActorBaseline())
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 30)

    def test_silent_below_threshold(self) -> None:
        matches = rules.rule_high_request_velocity(features(request_count_5m=99), ActorBaseline())
        self.assertEqual(matches, ())


class LargeDataTransferRuleTests(unittest.TestCase):
    def test_large_transfer_scores_25(self) -> None:
        matches = rules.rule_large_data_transfer(
            features(bytes_transferred=500_000_000), ActorBaseline()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 25)

    def test_massive_transfer_scores_35_only_once(self) -> None:
        matches = rules.rule_large_data_transfer(
            features(bytes_transferred=1_500_000_000), ActorBaseline()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 35)

    def test_silent_below_threshold(self) -> None:
        matches = rules.rule_large_data_transfer(
            features(bytes_transferred=499_999_999), ActorBaseline()
        )
        self.assertEqual(matches, ())


class FirstTimeSensitiveResourceRuleTests(unittest.TestCase):
    def _sensitive(self, **overrides: object) -> EventFeatures:
        payload: dict[str, object] = {
            "resource_id": "bucket/prod-customer-exports",
            "resource_sensitivity": "critical",
            "environment": "production",
        }
        payload.update(overrides)
        return features(**payload)

    def test_fires_for_unseen_sensitive_production_resource(self) -> None:
        matches = rules.rule_first_time_sensitive_resource_access(
            self._sensitive(), baseline_with_history()
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].weight, 20)

    def test_silent_before_minimum_history(self) -> None:
        matches = rules.rule_first_time_sensitive_resource_access(
            self._sensitive(), baseline_with_history(events=2)
        )
        self.assertEqual(matches, ())

    def test_silent_for_known_resource(self) -> None:
        matches = rules.rule_first_time_sensitive_resource_access(
            self._sensitive(),
            baseline_with_history(resources={"bucket/prod-customer-exports"}),
        )
        self.assertEqual(matches, ())

    def test_silent_for_low_sensitivity_resource(self) -> None:
        matches = rules.rule_first_time_sensitive_resource_access(
            self._sensitive(resource_sensitivity="low"), baseline_with_history()
        )
        self.assertEqual(matches, ())

    def test_silent_outside_production(self) -> None:
        matches = rules.rule_first_time_sensitive_resource_access(
            self._sensitive(environment="staging"), baseline_with_history()
        )
        self.assertEqual(matches, ())


class CriticalResourceFailureRuleTests(unittest.TestCase):
    def test_fires_for_denied_critical_production_access(self) -> None:
        for result in ("failure", "denied"):
            with self.subTest(result=result):
                matches = rules.rule_critical_resource_access_failure(
                    features(
                        result=result,
                        resource_sensitivity="critical",
                        environment="production",
                    ),
                    ActorBaseline(),
                )
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].weight, 10)

    def test_silent_on_success(self) -> None:
        matches = rules.rule_critical_resource_access_failure(
            features(result="success", resource_sensitivity="critical", environment="production"),
            ActorBaseline(),
        )
        self.assertEqual(matches, ())


class RuleOrderingTests(unittest.TestCase):
    def test_matched_rules_follow_declaration_order(self) -> None:
        event = features(
            source_ip="203.0.113.41",
            source_region="eu-west",
            action="secrets.read",
            resource_id="secret/prod/database-password",
            resource_type="secret",
            resource_sensitivity="critical",
            environment="production",
            actor_type="human",
            request_count_5m=150,
        )
        matches = rules.evaluate_rules(event, baseline_with_history())
        self.assertEqual(
            [match.rule_id for match in matches],
            [
                "new_source_ip",
                "new_source_region",
                "sensitive_secret_access",
                "human_access_to_production_secret",
                "high_request_velocity",
                "first_time_sensitive_resource_access",
            ],
        )

    def test_evaluation_is_repeatable(self) -> None:
        event = features(source_ip="203.0.113.41", source_region="eu-west")
        first = rules.evaluate_rules(event, baseline_with_history())
        second = rules.evaluate_rules(event, baseline_with_history())
        self.assertEqual(first, second)

    def test_every_declared_rule_id_is_reachable(self) -> None:
        self.assertEqual(len(set(rules.ALL_RULE_IDS)), len(rules.ALL_RULE_IDS))


if __name__ == "__main__":
    unittest.main()

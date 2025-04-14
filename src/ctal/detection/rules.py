"""Transparent detection rules.

Every rule is a small pure function of ``(EventFeatures, ActorBaseline)`` that
returns zero or more :class:`RuleMatch` objects. Each match carries its own
weight and a single human-readable explanation, so a score can always be traced
back to the exact conditions that produced it.

Rules never see ``is_anomaly``, ``scenario``, or ``incident_id``: those fields
are not part of :class:`~ctal.detection.models.EventFeatures`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Sequence

from .baseline import ActorBaseline
from .models import MAX_RISK_SCORE, EventFeatures


# --------------------------------------------------------------------------
# Rule identifiers
# --------------------------------------------------------------------------

RULE_NEW_SOURCE_IP = "new_source_ip"
RULE_NEW_SOURCE_REGION = "new_source_region"
RULE_UNUSUAL_ACTIVITY_HOUR = "unusual_activity_hour"
RULE_AUTHENTICATION_FAILURE_BURST = "authentication_failure_burst"
RULE_SUCCESSFUL_LOGIN_AFTER_FAILURES = "successful_login_after_failures"
RULE_PRIVILEGE_ESCALATION = "privilege_escalation"
RULE_PRIVILEGED_KUBERNETES_EXECUTION = "privileged_kubernetes_execution"
RULE_SENSITIVE_SECRET_ACCESS = "sensitive_secret_access"
RULE_HUMAN_ACCESS_TO_PRODUCTION_SECRET = "human_access_to_production_secret"
RULE_HIGH_REQUEST_VELOCITY = "high_request_velocity"
RULE_LARGE_DATA_TRANSFER = "large_data_transfer"
RULE_FIRST_TIME_SENSITIVE_RESOURCE_ACCESS = "first_time_sensitive_resource_access"
RULE_CRITICAL_RESOURCE_ACCESS_FAILURE = "critical_resource_access_failure"


# --------------------------------------------------------------------------
# Weights (single source of truth for scoring)
# --------------------------------------------------------------------------

WEIGHT_NEW_SOURCE_IP = 20
WEIGHT_NEW_SOURCE_REGION = 15
WEIGHT_UNUSUAL_ACTIVITY_HOUR = 10
WEIGHT_AUTH_FAILURE_BURST = 15
WEIGHT_AUTH_FAILURE_BURST_SEVERE = 25
WEIGHT_SUCCESSFUL_LOGIN_AFTER_FAILURES = 25
WEIGHT_PRIVILEGE_ESCALATION = 30
WEIGHT_PRIVILEGED_KUBERNETES_EXECUTION = 30
WEIGHT_SENSITIVE_SECRET_ACCESS = 25
WEIGHT_HUMAN_ACCESS_TO_PRODUCTION_SECRET = 10
WEIGHT_HIGH_REQUEST_VELOCITY = 20
WEIGHT_EXTREME_REQUEST_VELOCITY = 30
WEIGHT_LARGE_DATA_TRANSFER = 25
WEIGHT_MASSIVE_DATA_TRANSFER = 35
WEIGHT_FIRST_TIME_SENSITIVE_RESOURCE_ACCESS = 20
WEIGHT_CRITICAL_RESOURCE_ACCESS_FAILURE = 10


# --------------------------------------------------------------------------
# Trigger thresholds and enumerated vocabularies
# --------------------------------------------------------------------------

AUTH_FAILURE_BURST_MIN = 3
AUTH_FAILURE_BURST_SEVERE_MIN = 5
SUCCESSFUL_LOGIN_FAILURE_MIN = 5
REQUEST_VELOCITY_HIGH_MIN = 100
REQUEST_VELOCITY_EXTREME_MIN = 300
DATA_TRANSFER_LARGE_MIN = 500_000_000
DATA_TRANSFER_MASSIVE_MIN = 1_000_000_000

LOGIN_ACTION = "auth.login"
SECRET_READ_ACTION = "secrets.read"
KUBERNETES_EXEC_ACTION = "kubernetes.pod.exec"

PRODUCTION_ENVIRONMENT = "production"
HUMAN_ACTOR_TYPE = "human"

#: Explicitly enumerated privilege-changing actions. Substring matching is
#: avoided on purpose: it would silently capture unrelated future actions.
PRIVILEGE_ESCALATION_ACTIONS: frozenset[str] = frozenset(
    {
        "iam.role.update",
        "iam.role.create",
        "iam.policy.attach",
        "iam.policy.update",
        "iam.user.create",
        "iam.access_key.create",
    }
)

SENSITIVE_LEVELS: frozenset[str] = frozenset({"high", "critical"})
CRITICAL_LEVEL = "critical"
UNSUCCESSFUL_RESULTS: frozenset[str] = frozenset({"failure", "denied"})
SUCCESS_RESULT = "success"


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """One triggered rule with its weight and its single explanation."""

    rule_id: str
    weight: int
    reason: str


RuleEvaluator = Callable[[EventFeatures, ActorBaseline], tuple[RuleMatch, ...]]

_NO_MATCH: tuple[RuleMatch, ...] = ()


# --------------------------------------------------------------------------
# Baseline-dependent rules
# --------------------------------------------------------------------------


def rule_new_source_ip(features: EventFeatures, baseline: ActorBaseline) -> tuple[RuleMatch, ...]:
    if not baseline.has_sufficient_history():
        return _NO_MATCH
    if features.source_ip in baseline.source_ips:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_NEW_SOURCE_IP,
            weight=WEIGHT_NEW_SOURCE_IP,
            reason=(
                f"Source IP {features.source_ip} has not previously been observed "
                f"for this actor."
            ),
        ),
    )


def rule_new_source_region(features: EventFeatures, baseline: ActorBaseline) -> tuple[RuleMatch, ...]:
    if not baseline.has_sufficient_history():
        return _NO_MATCH
    if features.source_region in baseline.source_regions:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_NEW_SOURCE_REGION,
            weight=WEIGHT_NEW_SOURCE_REGION,
            reason=(
                f"Source region {features.source_region} has not previously been "
                f"observed for this actor."
            ),
        ),
    )


def rule_unusual_activity_hour(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if not baseline.has_sufficient_history():
        return _NO_MATCH
    observed = baseline.hour_range()
    if observed is None or not baseline.is_unusual_hour(features.hour):
        return _NO_MATCH
    earliest, latest = observed
    return (
        RuleMatch(
            rule_id=RULE_UNUSUAL_ACTIVITY_HOUR,
            weight=WEIGHT_UNUSUAL_ACTIVITY_HOUR,
            reason=(
                f"Activity at hour {features.hour:02d} falls outside this actor's "
                f"previously observed hours {earliest:02d}-{latest:02d}."
            ),
        ),
    )


def rule_first_time_sensitive_resource_access(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if not baseline.has_sufficient_history():
        return _NO_MATCH
    if features.resource_id in baseline.resource_ids:
        return _NO_MATCH
    if features.resource_sensitivity not in SENSITIVE_LEVELS:
        return _NO_MATCH
    if features.environment != PRODUCTION_ENVIRONMENT:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_FIRST_TIME_SENSITIVE_RESOURCE_ACCESS,
            weight=WEIGHT_FIRST_TIME_SENSITIVE_RESOURCE_ACCESS,
            reason=(
                f"First observed access by this actor to {features.resource_sensitivity}-"
                f"sensitivity production resource {features.resource_id}."
            ),
        ),
    )


# --------------------------------------------------------------------------
# Baseline-independent rules
# --------------------------------------------------------------------------


def rule_authentication_failure_burst(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    failures = features.auth_failures_15m
    if failures < AUTH_FAILURE_BURST_MIN:
        return _NO_MATCH
    weight = (
        WEIGHT_AUTH_FAILURE_BURST_SEVERE
        if failures >= AUTH_FAILURE_BURST_SEVERE_MIN
        else WEIGHT_AUTH_FAILURE_BURST
    )
    return (
        RuleMatch(
            rule_id=RULE_AUTHENTICATION_FAILURE_BURST,
            weight=weight,
            reason=(
                f"{failures} authentication failures observed for this actor in the "
                f"preceding 15 minutes."
            ),
        ),
    )


def rule_successful_login_after_failures(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if features.action != LOGIN_ACTION:
        return _NO_MATCH
    if features.result != SUCCESS_RESULT:
        return _NO_MATCH
    if features.auth_failures_15m < SUCCESSFUL_LOGIN_FAILURE_MIN:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_SUCCESSFUL_LOGIN_AFTER_FAILURES,
            weight=WEIGHT_SUCCESSFUL_LOGIN_AFTER_FAILURES,
            reason=(
                f"Successful login followed {features.auth_failures_15m} authentication "
                f"failures within 15 minutes."
            ),
        ),
    )


def rule_privilege_escalation(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if features.action not in PRIVILEGE_ESCALATION_ACTIONS:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_PRIVILEGE_ESCALATION,
            weight=WEIGHT_PRIVILEGE_ESCALATION,
            reason=(
                f"Privilege-changing action {features.action} performed on "
                f"{features.resource_id}."
            ),
        ),
    )


def rule_privileged_kubernetes_execution(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if features.action != KUBERNETES_EXEC_ACTION:
        return _NO_MATCH
    if features.environment != PRODUCTION_ENVIRONMENT:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_PRIVILEGED_KUBERNETES_EXECUTION,
            weight=WEIGHT_PRIVILEGED_KUBERNETES_EXECUTION,
            reason=(
                f"Interactive Kubernetes execution on production workload "
                f"{features.resource_id}."
            ),
        ),
    )


def rule_sensitive_secret_access(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if features.action != SECRET_READ_ACTION:
        return _NO_MATCH
    if features.resource_sensitivity != CRITICAL_LEVEL:
        return _NO_MATCH
    if features.environment != PRODUCTION_ENVIRONMENT:
        return _NO_MATCH

    matches = [
        RuleMatch(
            rule_id=RULE_SENSITIVE_SECRET_ACCESS,
            weight=WEIGHT_SENSITIVE_SECRET_ACCESS,
            reason=f"Critical production secret {features.resource_id} was read.",
        )
    ]
    if features.actor_type == HUMAN_ACTOR_TYPE:
        matches.append(
            RuleMatch(
                rule_id=RULE_HUMAN_ACCESS_TO_PRODUCTION_SECRET,
                weight=WEIGHT_HUMAN_ACCESS_TO_PRODUCTION_SECRET,
                reason=(
                    f"Human actor read a critical production secret, which is normally "
                    f"accessed by workloads."
                ),
            )
        )
    return tuple(matches)


def rule_high_request_velocity(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    requests = features.request_count_5m
    if requests >= REQUEST_VELOCITY_EXTREME_MIN:
        weight = WEIGHT_EXTREME_REQUEST_VELOCITY
    elif requests >= REQUEST_VELOCITY_HIGH_MIN:
        weight = WEIGHT_HIGH_REQUEST_VELOCITY
    else:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_HIGH_REQUEST_VELOCITY,
            weight=weight,
            reason=f"{requests} requests issued in a 5-minute window.",
        ),
    )


def rule_large_data_transfer(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    transferred = features.bytes_transferred
    if transferred >= DATA_TRANSFER_MASSIVE_MIN:
        weight = WEIGHT_MASSIVE_DATA_TRANSFER
    elif transferred >= DATA_TRANSFER_LARGE_MIN:
        weight = WEIGHT_LARGE_DATA_TRANSFER
    else:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_LARGE_DATA_TRANSFER,
            weight=weight,
            reason=f"{transferred:,} bytes transferred in a single event.",
        ),
    )


def rule_critical_resource_access_failure(
    features: EventFeatures, baseline: ActorBaseline
) -> tuple[RuleMatch, ...]:
    if features.result not in UNSUCCESSFUL_RESULTS:
        return _NO_MATCH
    if features.resource_sensitivity != CRITICAL_LEVEL:
        return _NO_MATCH
    if features.environment != PRODUCTION_ENVIRONMENT:
        return _NO_MATCH
    return (
        RuleMatch(
            rule_id=RULE_CRITICAL_RESOURCE_ACCESS_FAILURE,
            weight=WEIGHT_CRITICAL_RESOURCE_ACCESS_FAILURE,
            reason=(
                f"Access to critical production resource {features.resource_id} ended "
                f"with result '{features.result}'."
            ),
        ),
    )


#: Evaluation order. This tuple alone fixes the order of ``matched_rules`` and
#: ``reasons`` in every result, which keeps output diffable and deterministic.
RULE_EVALUATORS: tuple[RuleEvaluator, ...] = (
    rule_new_source_ip,
    rule_new_source_region,
    rule_unusual_activity_hour,
    rule_authentication_failure_burst,
    rule_successful_login_after_failures,
    rule_privilege_escalation,
    rule_privileged_kubernetes_execution,
    rule_sensitive_secret_access,
    rule_high_request_velocity,
    rule_large_data_transfer,
    rule_first_time_sensitive_resource_access,
    rule_critical_resource_access_failure,
)

#: Every rule id the engine can emit, in evaluation order.
ALL_RULE_IDS: tuple[str, ...] = (
    RULE_NEW_SOURCE_IP,
    RULE_NEW_SOURCE_REGION,
    RULE_UNUSUAL_ACTIVITY_HOUR,
    RULE_AUTHENTICATION_FAILURE_BURST,
    RULE_SUCCESSFUL_LOGIN_AFTER_FAILURES,
    RULE_PRIVILEGE_ESCALATION,
    RULE_PRIVILEGED_KUBERNETES_EXECUTION,
    RULE_SENSITIVE_SECRET_ACCESS,
    RULE_HUMAN_ACCESS_TO_PRODUCTION_SECRET,
    RULE_HIGH_REQUEST_VELOCITY,
    RULE_LARGE_DATA_TRANSFER,
    RULE_FIRST_TIME_SENSITIVE_RESOURCE_ACCESS,
    RULE_CRITICAL_RESOURCE_ACCESS_FAILURE,
)


def evaluate_rules(
    features: EventFeatures,
    baseline: ActorBaseline,
    evaluators: Sequence[RuleEvaluator] = RULE_EVALUATORS,
) -> tuple[RuleMatch, ...]:
    """Run every evaluator in declaration order and collect the matches."""
    matches: list[RuleMatch] = []
    for evaluator in evaluators:
        matches.extend(evaluator(features, baseline))
    return tuple(matches)


def aggregate_score(matches: Sequence[RuleMatch]) -> int:
    """Sum rule weights and cap the result at the maximum risk score."""
    return min(sum(match.weight for match in matches), MAX_RISK_SCORE)

"""Baseline update policies for the statistical detector.

A policy decides one thing: after an event has been scored, does that event's
numeric activity enter the actor's statistical baseline?

Two policies exist:

- ``ALWAYS`` preserves the original online behavior exactly: every scored event
  updates the baseline, including alerting ones. This is the default.
- ``RISK_GATED`` is an experimental contamination-resistance policy: an event
  whose statistical risk score meets or exceeds a gate threshold is withheld
  from the baseline entirely.

The decision is event-level, not per-metric: withholding an event withholds
*all* of its metrics, so a normal metric on an otherwise suspicious event is
also excluded. The gate uses only the statistical risk score produced for the
current event — never ground-truth labels, never rule-based signals, and never
any future event.

Neither policy is presented as optimal. ``ALWAYS`` lets suspicious events
contaminate their own future baseline; ``RISK_GATED`` risks a stale baseline
that never absorbs a genuine change in behavior. The ``ctal ablation`` command
exists to measure that tradeoff, not to hide it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, unique

from .models import MAX_RISK_SCORE, MIN_RISK_SCORE


#: Default risk score at or above which the risk-gated policy withholds an
#: event from the baseline. It happens to equal the default alert threshold,
#: but the two are separate decisions: the alert threshold controls which
#: results are *reported*, the gate threshold controls which events update
#: statistical *history*.
DEFAULT_BASELINE_GATE_THRESHOLD = 25


@unique
class BaselineUpdatePolicy(Enum):
    """How the statistical detector folds scored events into its baseline."""

    #: Every scored event updates the baseline (the original behavior).
    ALWAYS = "always"
    #: Events scoring at or above the gate threshold are withheld.
    RISK_GATED = "risk_gated"


#: CLI spellings, in declaration order. The CLI uses a dash where the internal
#: value uses an underscore.
CLI_POLICY_ALWAYS = "always"
CLI_POLICY_RISK_GATED = "risk-gated"
CLI_POLICY_NAMES: tuple[str, ...] = (CLI_POLICY_ALWAYS, CLI_POLICY_RISK_GATED)

_CLI_TO_POLICY: dict[str, BaselineUpdatePolicy] = {
    CLI_POLICY_ALWAYS: BaselineUpdatePolicy.ALWAYS,
    CLI_POLICY_RISK_GATED: BaselineUpdatePolicy.RISK_GATED,
}
_POLICY_TO_CLI: dict[BaselineUpdatePolicy, str] = {
    policy: name for name, policy in _CLI_TO_POLICY.items()
}


def policy_from_cli_name(name: str) -> BaselineUpdatePolicy:
    """Map a CLI policy spelling onto its enum member."""
    try:
        return _CLI_TO_POLICY[name]
    except KeyError:
        supported = ", ".join(CLI_POLICY_NAMES)
        raise ValueError(
            f"unsupported baseline update policy {name!r}; choose one of: {supported}"
        ) from None


def cli_policy_name(policy: BaselineUpdatePolicy) -> str:
    """Map a policy onto its CLI spelling."""
    return _POLICY_TO_CLI[validate_policy(policy)]


def validate_policy(policy: BaselineUpdatePolicy) -> BaselineUpdatePolicy:
    """Ensure a policy is an actual enum member, not an arbitrary string."""
    if not isinstance(policy, BaselineUpdatePolicy):
        supported = ", ".join(member.value for member in BaselineUpdatePolicy)
        raise ValueError(
            f"unsupported baseline update policy {policy!r}; choose one of: {supported}"
        )
    return policy


def validate_gate_threshold(threshold: int) -> int:
    """Ensure a baseline gate threshold is an integer inside the score range.

    Boundary semantics: a gate of 0 withholds every event (every score is
    ``>= 0``); a gate of 100 withholds only score-100 events.
    """
    if not isinstance(threshold, int) or isinstance(threshold, bool):
        raise ValueError("baseline gate threshold must be an int")
    if not MIN_RISK_SCORE <= threshold <= MAX_RISK_SCORE:
        raise ValueError(
            f"baseline gate threshold must be between {MIN_RISK_SCORE} and {MAX_RISK_SCORE}"
        )
    return threshold


ALWAYS_UPDATE_REASON = "Baseline updated because the always policy accepts every scored event."


@dataclass(frozen=True, slots=True)
class BaselineUpdateDecision:
    """Whether one scored event enters the baseline, and the stated reason."""

    updated: bool
    reason: str


def decide_baseline_update(
    policy: BaselineUpdatePolicy,
    risk_score: int,
    gate_threshold: int,
) -> BaselineUpdateDecision:
    """Apply one policy to one already-scored event.

    The only inputs are the policy configuration and the statistical risk score
    of the current event. Cold-start events score 0 and therefore update under
    the risk-gated policy whenever the gate threshold is greater than 0 — there
    is no separate cold-start exception.
    """
    if policy is BaselineUpdatePolicy.ALWAYS:
        return BaselineUpdateDecision(updated=True, reason=ALWAYS_UPDATE_REASON)
    if policy is BaselineUpdatePolicy.RISK_GATED:
        if risk_score < gate_threshold:
            return BaselineUpdateDecision(
                updated=True,
                reason=(
                    f"Baseline updated because risk score {risk_score} is below "
                    f"the baseline gate threshold {gate_threshold}."
                ),
            )
        return BaselineUpdateDecision(
            updated=False,
            reason=(
                f"Baseline not updated because risk score {risk_score} meets or "
                f"exceeds the baseline gate threshold {gate_threshold}."
            ),
        )
    raise ValueError(f"unsupported baseline update policy: {policy!r}")

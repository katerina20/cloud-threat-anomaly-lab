"""Reproducible ablation of statistical baseline-update policies.

One dataset, one alert threshold, one gate threshold, two fresh statistical
detectors that differ **only** in their baseline update policy. Everything else
is held fixed, so any difference between the two result sets is attributable to
the update policy alone.

Like the rest of this package, this module reads the synthetic ground-truth
labels — but strictly *after* both detection runs have finished, to group score
trajectories and compute diagnostic indicators. The detectors themselves never
see a label.

Terminology is deliberate: score decreases across an escalating attack sequence
are *consistent with* baseline contamination, not proof of it, and reduced
score decay under the risk-gated policy is an observation about this dataset,
not a claim of production effectiveness.
"""

from __future__ import annotations

import json
from pathlib import Path
from time import perf_counter
from typing import Sequence

from ..detection.baseline_policy import (
    DEFAULT_BASELINE_GATE_THRESHOLD,
    BaselineUpdatePolicy,
    validate_gate_threshold,
)
from ..detection.engine import (
    DEFAULT_ALERT_THRESHOLD,
    build_summary,
    stable_chronological_order,
    read_events,
    validate_threshold,
)
from ..detection.models import DETECTOR_STATISTICAL, DetectionResult
from ..detection.statistical_engine import (
    StatisticalDetectionEngine,
    build_baseline_update_summary,
)
from ..schema import SecurityEvent
from .benchmark import round_floats
from .metrics import (
    NORMAL_SCENARIO,
    align_results,
    evaluate_events,
    evaluate_incidents,
    evaluate_scenarios,
)


#: The two policies under comparison, in reporting order.
ABLATION_POLICIES: tuple[BaselineUpdatePolicy, ...] = (
    BaselineUpdatePolicy.ALWAYS,
    BaselineUpdatePolicy.RISK_GATED,
)

#: Display names for the Markdown report.
POLICY_LABELS: dict[str, str] = {
    BaselineUpdatePolicy.ALWAYS.value: "Always",
    BaselineUpdatePolicy.RISK_GATED.value: "Risk-gated",
}

#: Stated on every ablation report. Constraints of the experiment, not fine print.
ABLATION_LIMITATIONS: tuple[str, ...] = (
    "The dataset is synthetic and was produced by this repository's own generator.",
    "Policy behavior is evaluated on a single synthetic activity distribution; results "
    "would shift with different generator parameters.",
    "Ground-truth labels (is_anomaly, scenario, incident_id) are used only after "
    "detection, to group trajectories and evaluate results — never as detector inputs.",
    "The risk gate uses the detector's own risk score, so any scoring blind spot is also "
    "a gating blind spot.",
    "The gate threshold of 25 is a judgement default, not an empirically calibrated value.",
    "The gate is event-level: withholding a suspicious event also excludes its normal "
    "metric observations from the baseline.",
    "Risk-gated baselines may become stale, because genuine behavior change that scores "
    "highly is never absorbed.",
    "A persistent attacker may still reshape the baseline through events that score below "
    "the gate threshold.",
    "This experiment does not establish production effectiveness on real cloud telemetry.",
    "No analyst feedback loop is implemented; the gate decision is never reviewed or "
    "corrected.",
    "No rule-based signals influence the statistical gate; the two detectors remain fully "
    "independent.",
)

#: Metrics whose risk-gated-minus-always difference is reported.
_COMPARISON_SPEC: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("total_alerts", ("alert_summary", "total_alerts")),
    ("true_positives", ("event_level", "true_positives")),
    ("false_positives", ("event_level", "false_positives")),
    ("false_negatives", ("event_level", "false_negatives")),
    ("precision", ("event_level", "precision")),
    ("event_recall", ("event_level", "recall")),
    ("f1_score", ("event_level", "f1_score")),
    ("incident_recall", ("incident_level", "incident_recall")),
    ("scenario_recall", ("scenario_level", "scenario_recall")),
    ("baseline_updates_skipped", ("baseline_updates", "baseline_updates_skipped")),
)


def _lookup(block: dict[str, object], path: tuple[str, ...]) -> float:
    value: object = block
    for key in path:
        assert isinstance(value, dict)
        value = value[key]
    assert isinstance(value, (int, float)) and not isinstance(value, bool)
    return value


def run_policy(
    policy: BaselineUpdatePolicy,
    events: Sequence[SecurityEvent],
    threshold: int,
    gate_threshold: int,
) -> tuple[dict[str, object], list[DetectionResult]]:
    """Run one fresh statistical engine under ``policy`` and evaluate it."""
    engine = StatisticalDetectionEngine(
        alert_threshold=threshold,
        baseline_update_policy=policy,
        baseline_gate_threshold=gate_threshold,
    )
    started = perf_counter()
    results = engine.process(events)
    duration_ms = (perf_counter() - started) * 1000.0

    alerts = engine.alerts(results)
    block: dict[str, object] = {
        "event_level": round_floats(evaluate_events(events, results, threshold)),
        "incident_level": round_floats(evaluate_incidents(events, results, threshold)),
        "scenario_level": round_floats(evaluate_scenarios(events, results, threshold)),
        "alert_summary": build_summary(results, alerts, threshold, DETECTOR_STATISTICAL),
        "baseline_updates": build_baseline_update_summary(policy, gate_threshold, results),
        # Informational only: wall-clock timing is not a controlled measurement.
        "processing_duration_ms": round(duration_ms, 3),
    }
    return block, results


def _trajectory_entry(
    event: SecurityEvent,
    always: DetectionResult,
    risk_gated: DetectionResult,
) -> dict[str, object]:
    """One chronological trajectory row comparing both policies on one event."""
    return {
        "event_id": event.event_id,
        "timestamp": event.timestamp,
        "incident_id": event.incident_id,
        "always_policy_score": always.risk_score,
        "risk_gated_policy_score": risk_gated.risk_score,
        "always_policy_severity": always.severity,
        "risk_gated_policy_severity": risk_gated.severity,
        "always_policy_baseline_updated": always.baseline_updated,
        "risk_gated_policy_baseline_updated": risk_gated.baseline_updated,
        "always_policy_matched_signals": list(always.matched_rules),
        "risk_gated_policy_matched_signals": list(risk_gated.matched_rules),
        "always_policy_robust_z": {
            signal.signal_id: round(signal.robust_z, 2) for signal in always.signals
        },
        "risk_gated_policy_robust_z": {
            signal.signal_id: round(signal.robust_z, 2) for signal in risk_gated.signals
        },
    }


def contamination_indicators(results: Sequence[DetectionResult]) -> dict[str, object]:
    """Diagnostic score-trajectory indicators for one scenario under one policy.

    ``score_decrease_count`` counts adjacent chronological event pairs whose
    later score is lower than the earlier one. ``robust_z_decrease_count``
    counts the same kind of decrease per signal, only across pairs where both
    events carry a robust z for the same signal (``comparable_robust_z_pairs``
    makes that denominator explicit). These are diagnostic indicators, not
    formal proof of contamination.
    """
    scores = [result.risk_score for result in results]
    score_decreases = sum(
        1 for earlier, later in zip(scores, scores[1:]) if later < earlier
    )

    z_decreases = 0
    comparable_pairs = 0
    for earlier, later in zip(results, results[1:]):
        earlier_z = {signal.signal_id: signal.robust_z for signal in earlier.signals}
        later_z = {signal.signal_id: signal.robust_z for signal in later.signals}
        for signal_id in earlier_z:
            if signal_id in later_z:
                comparable_pairs += 1
                if later_z[signal_id] < earlier_z[signal_id]:
                    z_decreases += 1

    return {
        "event_count": len(results),
        "first_event_score": scores[0],
        "last_event_score": scores[-1],
        "minimum_score": min(scores),
        "maximum_score": max(scores),
        "score_decrease_count": score_decreases,
        "robust_z_decrease_count": z_decreases,
        "comparable_robust_z_pairs": comparable_pairs,
        "skipped_baseline_updates": sum(
            1 for result in results if result.baseline_updated is False
        ),
    }


def build_score_trajectories(
    events: Sequence[SecurityEvent],
    always_results: Sequence[DetectionResult],
    risk_gated_results: Sequence[DetectionResult],
) -> dict[str, object]:
    """Chronological per-scenario score trajectories under both policies.

    Labels are read here — after detection — purely to group the already-scored
    events. There is no scenario-specific logic: every labeled non-normal
    scenario is reported the same way, and contamination indicators are added
    for every scenario with at least two events.
    """
    always_by_event = align_results(events, always_results)
    risk_gated_by_event = align_results(events, risk_gated_results)

    grouped: dict[str, list[SecurityEvent]] = {}
    for event in events:  # events are already in chronological order
        if not event.is_anomaly or event.scenario == NORMAL_SCENARIO:
            continue
        grouped.setdefault(event.scenario, []).append(event)

    trajectories: dict[str, object] = {}
    for scenario in sorted(grouped):
        scenario_events = grouped[scenario]
        entries = [
            _trajectory_entry(
                event,
                always_by_event[event.event_id],
                risk_gated_by_event[event.event_id],
            )
            for event in scenario_events
        ]
        block: dict[str, object] = {"events": entries}
        if len(scenario_events) >= 2:
            block["contamination_indicators"] = {
                BaselineUpdatePolicy.ALWAYS.value: contamination_indicators(
                    [always_by_event[event.event_id] for event in scenario_events]
                ),
                BaselineUpdatePolicy.RISK_GATED.value: contamination_indicators(
                    [risk_gated_by_event[event.event_id] for event in scenario_events]
                ),
            }
        trajectories[scenario] = block
    return trajectories


def build_comparison(policies: dict[str, dict[str, object]]) -> dict[str, object]:
    """Risk-gated-minus-always differences for the headline metrics.

    Differences are reported as signed numbers and never described as
    improvements; a zero difference means the policies behaved identically on
    that metric.
    """
    always = policies[BaselineUpdatePolicy.ALWAYS.value]
    risk_gated = policies[BaselineUpdatePolicy.RISK_GATED.value]
    comparison: dict[str, object] = {}
    for name, path in _COMPARISON_SPEC:
        difference = _lookup(risk_gated, path) - _lookup(always, path)
        comparison[name] = round_floats(difference)
    return comparison


def run_ablation(
    events: Sequence[SecurityEvent],
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
    dataset_path: str | None = None,
) -> dict[str, object]:
    """Compare the baseline update policies over one ordered event collection."""
    validate_threshold(threshold)
    validate_gate_threshold(gate_threshold)
    ordered = stable_chronological_order(events)

    policies: dict[str, dict[str, object]] = {}
    results_by_policy: dict[str, list[DetectionResult]] = {}
    for policy in ABLATION_POLICIES:
        block, results = run_policy(policy, ordered, threshold, gate_threshold)
        policies[policy.value] = block
        results_by_policy[policy.value] = results

    return {
        "dataset": {
            "path": dataset_path,
            "total_events": len(ordered),
            "labeled_anomalies": sum(1 for event in ordered if event.is_anomaly),
            "labeled_normal": sum(1 for event in ordered if not event.is_anomaly),
        },
        "configuration": {
            "detector": DETECTOR_STATISTICAL,
            "alert_threshold": threshold,
            "baseline_gate_threshold": gate_threshold,
            "policies": [policy.value for policy in ABLATION_POLICIES],
        },
        "policies": policies,
        "comparison": build_comparison(policies),
        "score_trajectories": build_score_trajectories(
            ordered,
            results_by_policy[BaselineUpdatePolicy.ALWAYS.value],
            results_by_policy[BaselineUpdatePolicy.RISK_GATED.value],
        ),
        "limitations": list(ABLATION_LIMITATIONS),
    }


# --------------------------------------------------------------------------
# Report serialization
# --------------------------------------------------------------------------


def write_ablation_json(report: dict[str, object], output_path: Path) -> None:
    """Write the JSON ablation report, rejecting NaN and Infinity outright."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def _signed(value: object) -> str:
    if isinstance(value, float):
        return f"{value:+.4f}"
    assert isinstance(value, int)
    return f"{value:+d}"


def _format_z_map(z_map: dict[str, object]) -> str:
    if not z_map:
        return "-"
    return "; ".join(f"{signal_id}={z_map[signal_id]}" for signal_id in sorted(z_map))


def _updated_mark(updated: object) -> str:
    return "yes" if updated else "no"


def render_ablation_markdown(report: dict[str, object]) -> str:
    """Render the ablation report as human-readable Markdown."""
    dataset = report["dataset"]
    configuration = report["configuration"]
    policies = report["policies"]
    comparison = report["comparison"]
    trajectories = report["score_trajectories"]
    assert isinstance(dataset, dict) and isinstance(configuration, dict)
    assert isinstance(policies, dict) and isinstance(comparison, dict)
    assert isinstance(trajectories, dict)

    always = policies[BaselineUpdatePolicy.ALWAYS.value]
    risk_gated = policies[BaselineUpdatePolicy.RISK_GATED.value]
    gate = configuration["baseline_gate_threshold"]

    lines: list[str] = ["# CTAL Statistical Baseline Policy Ablation", ""]

    lines += ["## Research Question", ""]
    lines += [
        "Does withholding statistically suspicious events from an online behavioral "
        "baseline reduce the score-decay effect caused by suspicious events entering "
        "their own future baseline?",
        "",
        "Under the default always policy, every scored event — including alerting ones — "
        "enters the actor's statistical baseline. A sequence of escalating attack events "
        "can therefore make each later event look less anomalous than the one before it. "
        "This ablation holds everything fixed except the baseline update policy and "
        "reports the observed score trajectories under both policies.",
        "",
    ]

    lines += ["## Dataset", ""]
    lines += [f"- Path: `{dataset['path']}`"]
    lines += [f"- Total events: {dataset['total_events']}"]
    lines += [f"- Labeled anomalies: {dataset['labeled_anomalies']}"]
    lines += [f"- Labeled normal: {dataset['labeled_normal']}", ""]

    lines += ["## Configuration", ""]
    lines += ["- Detector: statistical (both runs)"]
    lines += [f"- Alert threshold: {configuration['alert_threshold']}"]
    lines += [f"- Baseline gate threshold: {gate}"]
    lines += [
        "- The alert threshold controls which results are written as alerts; the baseline "
        "gate threshold controls whether an event updates statistical history. They are "
        "separate decisions that happen to share a default value.",
        "- Both runs use the same ordered events, thresholds, signal weights, and fresh "
        "independent detector instances.",
        "- Labels are used only after detection, for evaluation and trajectory grouping.",
        "",
    ]

    lines += ["## Policy Definitions", ""]
    lines += [
        "- **Always**: every scored event updates the baseline, including alerting ones. "
        "This is the default and preserves the original detector behavior exactly.",
        f"- **Risk-gated**: an event is scored first; if its statistical risk score is "
        f"below {gate} it updates the baseline, and if it meets or exceeds {gate} it is "
        "withheld from the baseline entirely. The gate is event-level, so a normal metric "
        "on a withheld event is also excluded. The decision uses only the detector's own "
        "score for the current event — never labels and never future events.",
        "",
    ]

    lines += ["## Evaluation Comparison", ""]
    lines += [
        "| Metric | Always | Risk-gated | Difference |",
        "|---|---:|---:|---:|",
    ]

    def row(label: str, always_text: str, risk_gated_text: str, difference: object) -> str:
        return f"| {label} | {always_text} | {risk_gated_text} | {_signed(difference)} |"

    lines += [
        row(
            "Alerts",
            str(always["alert_summary"]["total_alerts"]),
            str(risk_gated["alert_summary"]["total_alerts"]),
            comparison["total_alerts"],
        ),
        row(
            "True positives",
            str(always["event_level"]["true_positives"]),
            str(risk_gated["event_level"]["true_positives"]),
            comparison["true_positives"],
        ),
        row(
            "False positives",
            str(always["event_level"]["false_positives"]),
            str(risk_gated["event_level"]["false_positives"]),
            comparison["false_positives"],
        ),
        row(
            "False negatives",
            str(always["event_level"]["false_negatives"]),
            str(risk_gated["event_level"]["false_negatives"]),
            comparison["false_negatives"],
        ),
        row(
            "Precision",
            _percent(always["event_level"]["precision"]),
            _percent(risk_gated["event_level"]["precision"]),
            comparison["precision"],
        ),
        row(
            "Event recall",
            _percent(always["event_level"]["recall"]),
            _percent(risk_gated["event_level"]["recall"]),
            comparison["event_recall"],
        ),
        row(
            "F1 score",
            f"{always['event_level']['f1_score']:.4f}",
            f"{risk_gated['event_level']['f1_score']:.4f}",
            comparison["f1_score"],
        ),
        row(
            "Incident recall",
            _percent(always["incident_level"]["incident_recall"]),
            _percent(risk_gated["incident_level"]["incident_recall"]),
            comparison["incident_recall"],
        ),
        row(
            "Scenario recall",
            _percent(always["scenario_level"]["scenario_recall"]),
            _percent(risk_gated["scenario_level"]["scenario_recall"]),
            comparison["scenario_recall"],
        ),
        row(
            "Baseline updates skipped",
            str(always["baseline_updates"]["baseline_updates_skipped"]),
            str(risk_gated["baseline_updates"]["baseline_updates_skipped"]),
            comparison["baseline_updates_skipped"],
        ),
        "",
        "Differences are risk-gated minus always. A difference of 0 means the policies "
        "behaved identically on that metric.",
        "",
    ]

    lines += ["## Scenario Score Trajectories", ""]
    if not trajectories:
        lines += ["The dataset contains no labeled non-normal scenarios.", ""]
    for scenario, block in trajectories.items():
        assert isinstance(block, dict)
        entries = block["events"]
        assert isinstance(entries, list)
        lines += [f"### {scenario}", ""]
        lines += [
            "| # | Timestamp | Always score | Risk-gated score | Always updated baseline "
            "| Risk-gated updated baseline | Always robust z | Risk-gated robust z |",
            "|---:|---|---:|---:|---|---|---|---|",
        ]
        for index, entry in enumerate(entries, start=1):
            assert isinstance(entry, dict)
            lines += [
                f"| {index} "
                f"| {entry['timestamp']} "
                f"| {entry['always_policy_score']} ({entry['always_policy_severity']}) "
                f"| {entry['risk_gated_policy_score']} ({entry['risk_gated_policy_severity']}) "
                f"| {_updated_mark(entry['always_policy_baseline_updated'])} "
                f"| {_updated_mark(entry['risk_gated_policy_baseline_updated'])} "
                f"| {_format_z_map(entry['always_policy_robust_z'])} "
                f"| {_format_z_map(entry['risk_gated_policy_robust_z'])} |"
            ]
        lines += [""]

    lines += ["## Observed Contamination Indicators", ""]
    indicator_rows: list[str] = []
    for scenario, block in trajectories.items():
        assert isinstance(block, dict)
        indicators = block.get("contamination_indicators")
        if not isinstance(indicators, dict):
            continue
        for policy_value in (
            BaselineUpdatePolicy.ALWAYS.value,
            BaselineUpdatePolicy.RISK_GATED.value,
        ):
            data = indicators[policy_value]
            assert isinstance(data, dict)
            indicator_rows += [
                f"| {scenario} | {POLICY_LABELS[policy_value]} | {data['event_count']} "
                f"| {data['first_event_score']} | {data['last_event_score']} "
                f"| {data['minimum_score']} | {data['maximum_score']} "
                f"| {data['score_decrease_count']} | {data['robust_z_decrease_count']} "
                f"| {data['skipped_baseline_updates']} |"
            ]
    if indicator_rows:
        lines += [
            "| Scenario | Policy | Events | First score | Last score | Min | Max "
            "| Score decreases | Robust-z decreases | Skipped updates |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        lines += indicator_rows
        lines += [""]
    else:
        lines += ["No labeled scenario has two or more events, so no indicators apply.", ""]
    lines += [
        "A score decrease across an escalating sequence is *consistent with* baseline "
        "contamination, but a decrease alone does not prove contamination — baselines "
        "also shift for legitimate reasons. These indicators describe the observed score "
        "trajectory only.",
        "",
    ]

    lines += ["## Interpretation", ""]
    lines += _interpretation_lines(trajectories, comparison)
    lines += [""]

    lines += ["## Known Limitations", ""]
    limitations = report["limitations"]
    assert isinstance(limitations, list)
    lines += [f"- {item}" for item in limitations]
    lines += [""]

    return "\n".join(lines)


def _interpretation_lines(
    trajectories: dict[str, object],
    comparison: dict[str, object],
) -> list[str]:
    """Deterministic, restrained interpretation derived only from the numbers."""
    lines: list[str] = []
    for scenario, block in trajectories.items():
        assert isinstance(block, dict)
        indicators = block.get("contamination_indicators")
        if not isinstance(indicators, dict):
            continue
        always = indicators[BaselineUpdatePolicy.ALWAYS.value]
        risk_gated = indicators[BaselineUpdatePolicy.RISK_GATED.value]
        assert isinstance(always, dict) and isinstance(risk_gated, dict)
        always_decreases = always["score_decrease_count"]
        risk_gated_decreases = risk_gated["score_decrease_count"]
        assert isinstance(always_decreases, int) and isinstance(risk_gated_decreases, int)
        if risk_gated_decreases < always_decreases:
            lines += [
                f"- In `{scenario}`, the observed score trajectory decreases "
                f"{always_decreases} time(s) under the always policy and "
                f"{risk_gated_decreases} time(s) under the risk-gated policy. The always-"
                "policy decay is consistent with baseline contamination, and the risk-"
                "gated policy shows reduced score decay on this dataset."
            ]
        elif risk_gated_decreases == always_decreases:
            lines += [
                f"- In `{scenario}`, both policies show the same number of score "
                f"decreases ({always_decreases}); the update policy made no observable "
                "difference to this scenario's score trajectory."
            ]
        else:
            lines += [
                f"- In `{scenario}`, the observed score trajectory decreases more often "
                f"under the risk-gated policy ({risk_gated_decreases}) than under the "
                f"always policy ({always_decreases})."
            ]

    def _delta_sentence(label: str, key: str) -> str:
        value = comparison[key]
        assert isinstance(value, (int, float))
        if value == 0:
            return f"- {label} is identical under both policies."
        direction = "higher" if value > 0 else "lower"
        return (
            f"- {label} is {direction} under the risk-gated policy "
            f"({_signed(value)} versus always)."
        )

    lines += [_delta_sentence("The alert count", "total_alerts")]
    lines += [_delta_sentence("The true-positive count", "true_positives")]
    lines += [_delta_sentence("The false-positive count", "false_positives")]
    lines += [
        "- These observations describe one synthetic dataset at one threshold "
        "configuration. They do not establish that either policy is superior in general.",
    ]
    return lines


def write_ablation_markdown(report: dict[str, object], output_path: Path) -> None:
    """Write the Markdown ablation report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_ablation_markdown(report), encoding="utf-8", newline="\n")


def ablation_file(
    input_path: Path,
    json_path: Path,
    markdown_path: Path,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    gate_threshold: int = DEFAULT_BASELINE_GATE_THRESHOLD,
) -> dict[str, object]:
    """Run the policy ablation over a JSONL file and write both reports."""
    validate_threshold(threshold)
    validate_gate_threshold(gate_threshold)
    events = read_events(input_path)
    # as_posix keeps the recorded path identical on Windows and Linux, so the
    # committed report does not churn depending on who regenerated it.
    report = run_ablation(
        events,
        threshold=threshold,
        gate_threshold=gate_threshold,
        dataset_path=input_path.as_posix(),
    )
    write_ablation_json(report, json_path)
    write_ablation_markdown(report, markdown_path)
    return report

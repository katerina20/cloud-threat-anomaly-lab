"""Holdout benchmark: rule, statistical, and Isolation Forest detection.

The Isolation Forest is trained on a **separate** baseline dataset, frozen, and
then evaluated on the same event stream as the other detectors. Ground-truth
labels are read only here, strictly after every detector has produced its
results. Nothing in this module tunes any model, threshold, or quantile using
labels, and no detector is ranked as universally best.
"""

from __future__ import annotations

import json
from pathlib import Path
from time import perf_counter
from typing import Any, Sequence

from ..detection.baseline_policy import (
    DEFAULT_BASELINE_GATE_THRESHOLD,
    BaselineUpdatePolicy,
)
from ..detection.engine import (
    DEFAULT_ALERT_THRESHOLD,
    RuleBasedDetectionEngine,
    build_summary,
    stable_chronological_order,
    read_events,
    validate_threshold,
)
from ..detection.models import DetectionResult
from ..detection.statistical_engine import StatisticalDetectionEngine
from ..ml.model import (
    IsolationForestConfig,
    IsolationForestDetectionEngine,
    IsolationForestModelBundle,
    train_isolation_forest,
)
from ..ml.persistence import save_model_bundle, sha256_of_file
from ..schema import SecurityEvent
from .benchmark import round_floats
from .metrics import evaluate_events, evaluate_incidents, evaluate_scenarios


#: Method keys, in stable reporting order.
ML_BENCHMARK_RULE = "rule"
ML_BENCHMARK_STATISTICAL_ALWAYS = "statistical_always"
ML_BENCHMARK_STATISTICAL_RISK_GATED = "statistical_risk_gated"
ML_BENCHMARK_ISOLATION_FOREST = "isolation_forest"
ML_BENCHMARK_DETECTORS: tuple[str, ...] = (
    ML_BENCHMARK_RULE,
    ML_BENCHMARK_STATISTICAL_ALWAYS,
    ML_BENCHMARK_STATISTICAL_RISK_GATED,
    ML_BENCHMARK_ISOLATION_FOREST,
)

#: Display names for the Markdown report.
ML_BENCHMARK_LABELS: dict[str, str] = {
    ML_BENCHMARK_RULE: "Rule",
    ML_BENCHMARK_STATISTICAL_ALWAYS: "Statistical Always",
    ML_BENCHMARK_STATISTICAL_RISK_GATED: "Statistical Risk-gated",
    ML_BENCHMARK_ISOLATION_FOREST: "Isolation Forest",
}

#: Stated on every report. Constraints of the experiment, not fine print.
ML_BENCHMARK_LIMITATIONS: tuple[str, ...] = (
    "Both datasets are synthetic and were produced by this repository's own generator.",
    "The training dataset is generated as normal-only activity; a real training baseline "
    "would be a period believed to be sufficiently clean and may contain undetected threats.",
    "Ground-truth labels (is_anomaly, scenario, incident_id) are used only after inference, "
    "for evaluation — never as model, calibration, or threshold inputs.",
    "The Isolation Forest is not trained or tuned using attack labels; no label-based "
    "hyperparameter or threshold search was performed.",
    "The 0-100 ML risk score is an empirical percentile calibration against the training "
    "baseline, not a probability that an event is malicious.",
    "The tail-start quantile is a design parameter, not an empirically calibrated value.",
    "One synthetic activity distribution does not establish production effectiveness.",
    "Categorical behavior (actions, resource types, environments) may differ substantially "
    "in real cloud environments.",
    "Inference is frozen: the model and profile do not adapt to legitimate behavioral "
    "drift, which would degrade a long-running deployment.",
    "Contextual observations attached to ML alerts are analyst hints, not exact model "
    "attribution.",
    "joblib model files are pickle-compatible and must be treated as trusted artifacts.",
)


def _build_method_engine(method: str, threshold: int, bundle: IsolationForestModelBundle):
    if method == ML_BENCHMARK_RULE:
        return RuleBasedDetectionEngine(alert_threshold=threshold)
    if method == ML_BENCHMARK_STATISTICAL_ALWAYS:
        return StatisticalDetectionEngine(alert_threshold=threshold)
    if method == ML_BENCHMARK_STATISTICAL_RISK_GATED:
        return StatisticalDetectionEngine(
            alert_threshold=threshold,
            baseline_update_policy=BaselineUpdatePolicy.RISK_GATED,
            baseline_gate_threshold=DEFAULT_BASELINE_GATE_THRESHOLD,
        )
    if method == ML_BENCHMARK_ISOLATION_FOREST:
        return IsolationForestDetectionEngine(bundle, alert_threshold=threshold)
    raise ValueError(f"unsupported ml-benchmark method: {method}")


def _percentile_distribution(results: Sequence[DetectionResult]) -> dict[str, float]:
    """Deterministic summary of the anomaly-percentile distribution."""
    values = sorted(
        result.ml.anomaly_percentile for result in results if result.ml is not None
    )
    if not values:
        return {}

    def at(quantile: float) -> float:
        index = min(len(values) - 1, int(quantile * len(values)))
        return values[index]

    return {
        "minimum": round(values[0], 6),
        "p50": round(at(0.50), 6),
        "p90": round(at(0.90), 6),
        "p99": round(at(0.99), 6),
        "maximum": round(values[-1], 6),
        "mean": round(sum(values) / len(values), 6),
    }


def _isolation_forest_extras(
    results: Sequence[DetectionResult],
    bundle: IsolationForestModelBundle,
) -> dict[str, object]:
    tail = bundle.calibration.tail_start_quantile
    percentiles = [r.ml.anomaly_percentile for r in results if r.ml is not None]
    return {
        "anomaly_percentile_distribution": _percentile_distribution(results),
        "share_at_or_above_tail": round_floats(
            sum(1 for p in percentiles if p >= tail) / len(percentiles)
        )
        if percentiles
        else 0.0,
        "calibration": {
            "tail_start_quantile": tail,
            "training_score_count": len(bundle.calibration.scores),
            "training_event_count": bundle.training_event_count,
            "training_row_count": bundle.training_row_count,
            "skipped_cold_start_count": bundle.skipped_cold_start_count,
        },
        "unknown_categorical_values": sum(
            r.ml.unknown_categorical_values for r in results if r.ml is not None
        ),
        "feature_schema_version": bundle.feature_schema_version,
    }


def _example_alerts(
    results: Sequence[DetectionResult],
    threshold: int,
    limit: int = 3,
) -> list[dict[str, object]]:
    """The strongest ML alerts, deterministically ordered.

    Selection is presentation-only and must never depend on arbitrary event
    identifiers. Results arrive already in evaluation-input order (the shared
    ``stable_chronological_order`` used for processing), so a stable sort on
    descending risk score alone keeps the highest-risk alerts first while
    preserving evaluation-input order for equal scores. This makes the committed
    report reproducible without letting UUID values decide which examples show.
    """
    alerts = [result for result in results if result.risk_score >= threshold]
    alerts.sort(key=lambda result: -result.risk_score)
    examples: list[dict[str, object]] = []
    for result in alerts[:limit]:
        assert result.ml is not None
        examples.append(
            {
                "event_id": result.event_id,
                "timestamp": result.timestamp,
                "actor_id": result.actor_id,
                "action": result.action,
                "risk_score": result.risk_score,
                "severity": result.severity,
                "anomaly_percentile": round(result.ml.anomaly_percentile, 6),
                "reasons": list(result.reasons),
                "contextual_observations": list(result.ml.contextual_observations),
            }
        )
    return examples


def benchmark_method(
    method: str,
    events: Sequence[SecurityEvent],
    threshold: int,
    bundle: IsolationForestModelBundle,
) -> dict[str, object]:
    """Run one method over the evaluation events and evaluate it against labels."""
    engine = _build_method_engine(method, threshold, bundle)

    started = perf_counter()
    results = engine.process(events)
    duration_ms = (perf_counter() - started) * 1000.0

    alerts = engine.alerts(results)
    block: dict[str, object] = {
        "event_level": round_floats(evaluate_events(events, results, threshold)),
        "incident_level": round_floats(evaluate_incidents(events, results, threshold)),
        "scenario_level": round_floats(evaluate_scenarios(events, results, threshold)),
        "alert_summary": build_summary(results, alerts, threshold, method),
        # Informational only: wall-clock timing is not a controlled measurement.
        "processing_duration_ms": round(duration_ms, 3),
    }
    if method == ML_BENCHMARK_ISOLATION_FOREST:
        block["isolation_forest"] = _isolation_forest_extras(results, bundle)
        block["example_alerts"] = _example_alerts(results, threshold)
    return block


def build_scenario_comparison(detectors: dict[str, dict[str, object]]) -> dict[str, object]:
    """Per-scenario detection outcome for every method."""
    scenario_names = sorted(
        {
            str(entry["scenario"])
            for method in detectors.values()
            for entry in method["scenario_level"]["scenarios"]  # type: ignore[index]
        }
    )
    comparison: dict[str, object] = {}
    for scenario in scenario_names:
        per_method: dict[str, object] = {}
        for method_name in ML_BENCHMARK_DETECTORS:
            entry = next(
                item
                for item in detectors[method_name]["scenario_level"]["scenarios"]  # type: ignore[index]
                if item["scenario"] == scenario
            )
            per_method[method_name] = {
                "detected": entry["detected"],
                "alerted_events": entry["alerted_events"],
                "total_events": entry["total_events"],
                "maximum_score": entry["maximum_score"],
            }
        comparison[scenario] = per_method
    return comparison


def run_ml_benchmark(
    bundle: IsolationForestModelBundle,
    evaluation_events: Sequence[SecurityEvent],
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    training_dataset_path: str | None = None,
    evaluation_dataset_path: str | None = None,
) -> dict[str, object]:
    """Benchmark all four methods on one ordered evaluation collection."""
    validate_threshold(threshold)
    ordered = stable_chronological_order(evaluation_events)

    detectors: dict[str, dict[str, object]] = {
        method: benchmark_method(method, ordered, threshold, bundle)
        for method in ML_BENCHMARK_DETECTORS
    }

    return {
        "training_dataset": {
            "path": training_dataset_path,
            "sha256": bundle.training_sha256,
            "total_events": bundle.training_event_count,
            "training_rows": bundle.training_row_count,
            "skipped_cold_start_rows": bundle.skipped_cold_start_count,
            "actor_count": bundle.actor_count,
            "training_start": bundle.training_start,
            "training_end": bundle.training_end,
        },
        "evaluation_dataset": {
            "path": evaluation_dataset_path,
            "total_events": len(ordered),
            "labeled_anomalies": sum(1 for event in ordered if event.is_anomaly),
            "labeled_normal": sum(1 for event in ordered if not event.is_anomaly),
        },
        "configuration": {
            "alert_threshold": threshold,
            "isolation_forest": bundle.config.to_dict(),
            "baseline_gate_threshold": DEFAULT_BASELINE_GATE_THRESHOLD,
            "detectors": list(ML_BENCHMARK_DETECTORS),
        },
        "detectors": detectors,
        "scenario_comparison": build_scenario_comparison(detectors),
        "limitations": list(ML_BENCHMARK_LIMITATIONS),
    }


# --------------------------------------------------------------------------
# Report serialization
# --------------------------------------------------------------------------


def write_ml_benchmark_json(report: dict[str, object], output_path: Path) -> None:
    """Write the JSON report, rejecting NaN and Infinity outright."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def _interpretation_lines(report: dict[str, object]) -> list[str]:
    """Deterministic, restrained observations derived only from the numbers."""
    detectors = report["detectors"]
    assert isinstance(detectors, dict)
    lines: list[str] = []
    for method in ML_BENCHMARK_DETECTORS:
        block = detectors[method]
        event = block["event_level"]
        scenario = block["scenario_level"]
        lines.append(
            f"- {ML_BENCHMARK_LABELS[method]}: {block['alert_summary']['total_alerts']} "
            f"alert(s), {event['true_positives']} true positive(s), "
            f"{event['false_positives']} false positive(s), "
            f"{scenario['detected_scenarios']} of {scenario['total_scenarios']} "
            "scenario(s) detected."
        )
    lines += [
        "- The methods answer different questions (known-bad patterns, per-actor volume "
        "deviation, global behavioral outlierness against a separate baseline), so equal "
        "or differing counts here do not rank one approach as universally better.",
        "- All figures describe one synthetic evaluation dataset at one threshold.",
    ]
    return lines


def render_ml_benchmark_markdown(report: dict[str, object]) -> str:
    """Render the holdout benchmark report as human-readable Markdown."""
    training = report["training_dataset"]
    evaluation = report["evaluation_dataset"]
    configuration = report["configuration"]
    detectors = report["detectors"]
    scenario_comparison = report["scenario_comparison"]
    assert isinstance(training, dict) and isinstance(evaluation, dict)
    assert isinstance(configuration, dict) and isinstance(detectors, dict)
    assert isinstance(scenario_comparison, dict)

    forest = detectors[ML_BENCHMARK_ISOLATION_FOREST]
    lines: list[str] = ["# CTAL Holdout Anomaly Detection Benchmark", ""]

    lines += ["## Research Question", ""]
    lines += [
        "How do transparent rules, robust statistics, and an unsupervised Isolation "
        "Forest behave on the same synthetic cloud-security evaluation dataset when the "
        "ML model is trained on a separate normal-activity baseline?",
        "",
    ]

    lines += ["## Training Dataset", ""]
    lines += [f"- Path: `{training['path']}`"]
    lines += [f"- SHA-256: `{training['sha256']}`"]
    lines += [f"- Total events: {training['total_events']}"]
    lines += [f"- Rows fitted: {training['training_rows']}"]
    lines += [f"- Cold-start rows skipped: {training['skipped_cold_start_rows']}"]
    lines += [f"- Actors: {training['actor_count']}"]
    lines += [
        "- Generated as normal-only synthetic activity. A real deployment would instead "
        "need a representative baseline period believed to be sufficiently clean.",
        "",
    ]

    lines += ["## Evaluation Dataset", ""]
    lines += [f"- Path: `{evaluation['path']}`"]
    lines += [f"- Total events: {evaluation['total_events']}"]
    lines += [f"- Labeled anomalies: {evaluation['labeled_anomalies']}"]
    lines += [f"- Labeled normal: {evaluation['labeled_normal']}"]
    lines += [
        "- Labels are used only for this evaluation, never as model or detector inputs.",
        "",
    ]

    lines += ["## Isolation Forest Configuration", ""]
    forest_config = configuration["isolation_forest"]
    assert isinstance(forest_config, dict)
    lines += [f"- {key}: `{forest_config[key]}`" for key in sorted(forest_config)]
    lines += [
        "- The risk score is an empirical percentile calibration against the training "
        "baseline, not a probability that an event is malicious.",
        "",
    ]

    lines += ["## Detector Comparison", ""]
    names = list(ML_BENCHMARK_DETECTORS)
    header = "| Metric | " + " | ".join(ML_BENCHMARK_LABELS[n] for n in names) + " |"
    lines += [header, "|---|" + "---:|" * len(names)]

    def row(label: str, render) -> str:
        cells = " | ".join(render(detectors[name]) for name in names)
        return f"| {label} | {cells} |"

    lines += [row("Alerts", lambda d: str(d["alert_summary"]["total_alerts"]))]
    lines += [row("True positives", lambda d: str(d["event_level"]["true_positives"]))]
    lines += [row("False positives", lambda d: str(d["event_level"]["false_positives"]))]
    lines += [row("False negatives", lambda d: str(d["event_level"]["false_negatives"]))]
    lines += [row("Precision", lambda d: _percent(d["event_level"]["precision"]))]
    lines += [row("Event recall", lambda d: _percent(d["event_level"]["recall"]))]
    lines += [row("F1", lambda d: f"{d['event_level']['f1_score']:.4f}")]
    lines += [
        row("False-positive rate", lambda d: _percent(d["event_level"]["false_positive_rate"]))
    ]
    lines += [row("Incident recall", lambda d: _percent(d["incident_level"]["incident_recall"]))]
    lines += [row("Scenario recall", lambda d: _percent(d["scenario_level"]["scenario_recall"]))]
    lines += [row("Processing time (ms)", lambda d: f"{d['processing_duration_ms']:.1f}")]
    lines += [""]

    lines += ["## Scenario Breakdown", ""]
    scenario_header = "| Scenario | Events | " + " | ".join(
        ML_BENCHMARK_LABELS[n] for n in names
    ) + " |"
    lines += [scenario_header, "|---|---:|" + "---:|" * len(names)]
    for scenario, per_method in scenario_comparison.items():
        assert isinstance(per_method, dict)
        first = per_method[names[0]]
        assert isinstance(first, dict)
        cells = []
        for name in names:
            entry = per_method[name]
            assert isinstance(entry, dict)
            mark = "yes" if entry["detected"] else "no"
            cells.append(
                f"{mark} ({entry['alerted_events']}/{entry['total_events']}, "
                f"max {entry['maximum_score']})"
            )
        lines += [f"| {scenario} | {first['total_events']} | " + " | ".join(cells) + " |"]
    lines += [""]

    lines += ["## Isolation Forest Alert Examples", ""]
    examples = forest.get("example_alerts", [])
    assert isinstance(examples, list)
    if not examples:
        lines += ["The Isolation Forest produced no alerts at this threshold.", ""]
    for example in examples:
        assert isinstance(example, dict)
        lines += [
            f"### {example['event_id']}",
            "",
            f"- Timestamp: {example['timestamp']}",
            f"- Actor: {example['actor_id']}",
            f"- Action: `{example['action']}`",
            f"- Risk score: {example['risk_score']} ({example['severity']})",
        ]
        reasons = example["reasons"]
        observations = example["contextual_observations"]
        assert isinstance(reasons, list) and isinstance(observations, list)
        lines += [f"- {reason}" for reason in reasons]
        lines += [f"- {observation}" for observation in observations]
        lines += [""]

    lines += ["## Contextual Explanation Caveat", ""]
    lines += [
        "Isolation Forest scores are produced by an ensemble of randomized trees and are "
        "not inherently feature-attributable. The contextual observations above are "
        "deterministic analyst hints computed from the event's own novelty flags and "
        "simple training-baseline comparisons. They help inspect an event; they do not "
        "prove which features drove the ensemble's score, and they are not feature "
        "importances, SHAP values, or causal explanations.",
        "",
    ]

    lines += ["## Interpretation", ""]
    lines += _interpretation_lines(report)
    lines += [""]

    lines += ["## Known Limitations", ""]
    limitations = report["limitations"]
    assert isinstance(limitations, list)
    lines += [f"- {item}" for item in limitations]
    lines += [""]

    return "\n".join(lines)


def write_ml_benchmark_markdown(report: dict[str, object], output_path: Path) -> None:
    """Write the Markdown report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_ml_benchmark_markdown(report), encoding="utf-8", newline="\n")


def ml_benchmark_file(
    training_input_path: Path,
    input_path: Path,
    json_path: Path,
    markdown_path: Path,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    config: IsolationForestConfig | None = None,
    model_out: Path | None = None,
) -> dict[str, object]:
    """Train on one file, evaluate four methods on another, write both reports.

    The model is trained in memory and discarded unless ``model_out`` is given.
    """
    validate_threshold(threshold)
    config = config or IsolationForestConfig()

    training_events = read_events(training_input_path)
    training_sha256 = sha256_of_file(training_input_path)
    bundle = train_isolation_forest(training_events, config, training_sha256=training_sha256)

    evaluation_events = read_events(input_path)
    # as_posix keeps recorded paths identical on Windows and Linux.
    report = run_ml_benchmark(
        bundle,
        evaluation_events,
        threshold=threshold,
        training_dataset_path=training_input_path.as_posix(),
        evaluation_dataset_path=input_path.as_posix(),
    )
    write_ml_benchmark_json(report, json_path)
    write_ml_benchmark_markdown(report, markdown_path)
    if model_out is not None:
        save_model_bundle(bundle, model_out)
    return report

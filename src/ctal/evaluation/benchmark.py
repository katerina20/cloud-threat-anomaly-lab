"""Reproducible side-by-side benchmarking of the available detectors.

Both detectors see the same events, in the same order, at the same threshold.
Results are reported factually. This benchmark measures behavior on one synthetic
dataset; it is not evidence of production performance, and no detector is ranked
as universally better.
"""

from __future__ import annotations

import json
from pathlib import Path
from time import perf_counter
from typing import Any, Sequence

from ..detection.baseline import MIN_BASELINE_EVENTS
from ..detection.engine import (
    DEFAULT_ALERT_THRESHOLD,
    build_summary,
    stable_chronological_order,
    read_events,
    validate_threshold,
)
from ..detection.models import DETECTOR_RULE, DETECTOR_STATISTICAL
from ..detection.registry import build_detector
from ..detection.statistical_baseline import MAX_BASELINE_SAMPLES, MIN_STATISTICAL_SAMPLES
from ..detection.statistical_engine import ROBUST_Z_BANDS
from ..schema import SecurityEvent
from .metrics import evaluate_events, evaluate_incidents, evaluate_scenarios


#: The detectors this benchmark compares. Deliberately excludes the Isolation
#: Forest detector, which needs a separate training dataset and is benchmarked
#: by ``ctal ml-benchmark`` instead.
BENCHMARK_DETECTORS: tuple[str, ...] = (DETECTOR_RULE, DETECTOR_STATISTICAL)

#: Display names for the report tables.
DETECTOR_LABELS: dict[str, str] = {
    DETECTOR_RULE: "Rule-based",
    DETECTOR_STATISTICAL: "Statistical",
}

#: Section headings, which are title-cased unlike the table column labels.
DETECTOR_SECTION_TITLES: dict[str, str] = {
    DETECTOR_RULE: "Rule-Based",
    DETECTOR_STATISTICAL: "Statistical",
}

#: Stated on every report. These are constraints of the method, not caveats to
#: be buried.
LIMITATIONS: tuple[str, ...] = (
    "The dataset is synthetic and was produced by this repository's own generator.",
    "Ground-truth labels (is_anomaly, scenario, incident_id) are used only for evaluation, "
    "never as detector inputs.",
    "These results are not evidence of production performance on real cloud telemetry.",
    "Statistical baselines are updated with every scored event, including alerting ones.",
    "Suspicious events therefore contaminate future online baselines and can mask a "
    "sustained attack.",
    "One alert threshold is applied to both detectors, which may not be each detector's "
    "best operating point.",
    "Results depend on the synthetic activity distribution and would shift with different "
    "generator parameters.",
    "The statistical detector currently analyses only request velocity and transfer volume.",
)

#: Digits used when serializing derived float metrics.
METRIC_DIGITS = 4


def round_floats(value: Any, digits: int = METRIC_DIGITS) -> Any:
    """Recursively round floats for stable, readable serialization."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        return round(value, digits)
    if isinstance(value, dict):
        return {key: round_floats(item, digits) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [round_floats(item, digits) for item in value]
    return value


def methodology() -> dict[str, object]:
    """The constants that define how each detector reaches a score."""
    return {
        "rule": {
            "min_baseline_events": MIN_BASELINE_EVENTS,
        },
        "statistical": {
            "min_statistical_samples": MIN_STATISTICAL_SAMPLES,
            "max_baseline_samples": MAX_BASELINE_SAMPLES,
            "robust_z_bands": [
                {"min_robust_z": minimum, "weight": weight}
                for minimum, weight in ROBUST_Z_BANDS
            ],
        },
    }


def benchmark_detector(
    detector: str,
    events: Sequence[SecurityEvent],
    threshold: int,
) -> dict[str, object]:
    """Run one detector over ``events`` and evaluate it against the labels."""
    engine = build_detector(detector, threshold)

    started = perf_counter()
    results = engine.process(events)
    duration_ms = (perf_counter() - started) * 1000.0

    alerts = engine.alerts(results)
    return {
        "event_level": round_floats(evaluate_events(events, results, threshold)),
        "incident_level": round_floats(evaluate_incidents(events, results, threshold)),
        "scenario_level": round_floats(evaluate_scenarios(events, results, threshold)),
        "alert_summary": build_summary(results, alerts, threshold, detector),
        # Informational only: wall-clock timing is not a controlled measurement.
        "processing_duration_ms": round(duration_ms, 3),
    }


def run_benchmark(
    events: Sequence[SecurityEvent],
    threshold: int = DEFAULT_ALERT_THRESHOLD,
    dataset_path: str | None = None,
    detectors: Sequence[str] = BENCHMARK_DETECTORS,
) -> dict[str, object]:
    """Benchmark every detector over one ordered event collection."""
    validate_threshold(threshold)
    ordered = stable_chronological_order(events)

    return {
        "dataset": {
            "path": dataset_path,
            "total_events": len(ordered),
            "labeled_anomalies": sum(1 for event in ordered if event.is_anomaly),
            "labeled_normal": sum(1 for event in ordered if not event.is_anomaly),
        },
        "configuration": {
            "alert_threshold": threshold,
            "detectors": list(detectors),
        },
        "methodology": methodology(),
        "detectors": {
            detector: benchmark_detector(detector, ordered, threshold)
            for detector in detectors
        },
        "limitations": list(LIMITATIONS),
    }


# --------------------------------------------------------------------------
# Report serialization
# --------------------------------------------------------------------------


def write_benchmark_json(report: dict[str, object], output_path: Path) -> None:
    """Write the JSON benchmark report, rejecting NaN and Infinity outright."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    # allow_nan=False turns any NaN or Infinity into a loud error rather than
    # invalid JSON that silently spreads.
    output_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_markdown(report: dict[str, object]) -> str:
    """Render the benchmark report as human-readable Markdown."""
    dataset = report["dataset"]
    configuration = report["configuration"]
    detectors = report["detectors"]
    assert isinstance(dataset, dict) and isinstance(configuration, dict)
    assert isinstance(detectors, dict)

    names = list(configuration["detectors"])
    lines: list[str] = ["# CTAL Detection Benchmark", ""]

    lines += ["## Dataset", ""]
    lines += [f"- Path: `{dataset['path']}`"]
    lines += [f"- Total events: {dataset['total_events']}"]
    lines += [f"- Labeled anomalies: {dataset['labeled_anomalies']}"]
    lines += [f"- Labeled normal: {dataset['labeled_normal']}", ""]

    lines += ["## Configuration", ""]
    lines += [f"- Alert threshold: {configuration['alert_threshold']}"]
    lines += [f"- Detectors: {', '.join(DETECTOR_LABELS.get(n, n) for n in names)}"]
    lines += [
        "- Labels are used only for evaluation. Neither detector reads is_anomaly, "
        "scenario, or incident_id.",
        "",
    ]

    lines += ["## Detector Comparison", ""]
    header = "| Metric | " + " | ".join(DETECTOR_LABELS.get(n, n) for n in names) + " |"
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
    lines += [row("F1 score", lambda d: f"{d['event_level']['f1_score']:.4f}")]
    lines += [
        row("False-positive rate", lambda d: _percent(d["event_level"]["false_positive_rate"]))
    ]
    lines += [row("Incident recall", lambda d: _percent(d["incident_level"]["incident_recall"]))]
    lines += [row("Scenario recall", lambda d: _percent(d["scenario_level"]["scenario_recall"]))]
    lines += [
        row(
            "Processing time (ms)",
            lambda d: f"{d['processing_duration_ms']:.1f}",
        )
    ]
    lines += [""]

    for name in names:
        detector = detectors[name]
        summary = detector["alert_summary"]
        incident = detector["incident_level"]
        lines += [f"## {DETECTOR_SECTION_TITLES.get(name, name)} Results", ""]
        lines += [f"- Alerts: {summary['total_alerts']} of {summary['total_events']} events"]
        by_severity = summary["alerts_by_severity"]
        severity_text = ", ".join(f"{key}: {value}" for key, value in by_severity.items())
        lines += [f"- Alerts by severity: {severity_text}"]
        lines += [f"- Average alert score: {summary['average_alert_score']}"]
        lines += [f"- Maximum alert score: {summary['maximum_alert_score']}"]
        lines += [
            f"- Incidents detected: {incident['detected_incidents']} of "
            f"{incident['total_labeled_incidents']}"
        ]
        lines += [f"- False-positive events: {incident['false_positive_event_count']}", ""]
        counts = summary["matched_rule_counts"]
        if counts:
            lines += ["Matched signals:", ""]
            lines += [f"- `{key}`: {value}" for key, value in counts.items()]
            lines += [""]
        else:
            lines += ["No signals matched at this threshold.", ""]

    lines += ["## Scenario Breakdown", ""]
    scenario_header = "| Scenario | Events | " + " | ".join(
        f"{DETECTOR_LABELS.get(n, n)} alerted / max score" for n in names
    ) + " |"
    lines += [scenario_header, "|---|---:|" + "---:|" * len(names)]

    scenario_names = sorted(
        {
            str(entry["scenario"])
            for name in names
            for entry in detectors[name]["scenario_level"]["scenarios"]
        }
    )
    for scenario in scenario_names:
        cells = []
        total_events = 0
        for name in names:
            entry = next(
                item
                for item in detectors[name]["scenario_level"]["scenarios"]
                if item["scenario"] == scenario
            )
            total_events = int(entry["total_events"])
            mark = "yes" if entry["detected"] else "no"
            cells.append(f"{mark} ({entry['alerted_events']}/{entry['total_events']}, max {entry['maximum_score']})")
        lines += [f"| {scenario} | {total_events} | " + " | ".join(cells) + " |"]
    lines += [""]

    lines += ["## Known Limitations", ""]
    limitations = report["limitations"]
    assert isinstance(limitations, list)
    lines += [f"- {item}" for item in limitations]
    lines += [""]

    return "\n".join(lines)


def write_benchmark_markdown(report: dict[str, object], output_path: Path) -> None:
    """Write the Markdown benchmark report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown(report), encoding="utf-8", newline="\n")


def benchmark_file(
    input_path: Path,
    json_path: Path,
    markdown_path: Path,
    threshold: int = DEFAULT_ALERT_THRESHOLD,
) -> dict[str, object]:
    """Benchmark every detector over a JSONL file and write both reports."""
    validate_threshold(threshold)
    events = read_events(input_path)
    # as_posix keeps the recorded path identical on Windows and Linux, so the
    # committed report does not churn depending on who regenerated it.
    report = run_benchmark(events, threshold, dataset_path=input_path.as_posix())
    write_benchmark_json(report, json_path)
    write_benchmark_markdown(report, markdown_path)
    return report

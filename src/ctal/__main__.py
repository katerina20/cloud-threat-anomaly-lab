from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from .detection import DEFAULT_ALERT_THRESHOLD, DetectionInputError, detect_file
from .detection.baseline_policy import (
    CLI_POLICY_ALWAYS,
    CLI_POLICY_NAMES,
    DEFAULT_BASELINE_GATE_THRESHOLD,
    policy_from_cli_name,
)
from .detection.models import DETECTOR_NAMES, DETECTOR_RULE, MAX_RISK_SCORE, MIN_RISK_SCORE
from .evaluation import ablation_file, benchmark_file
from .generator import generate_dataset, write_jsonl


def _threshold(value: str) -> int:
    """argparse type for --threshold; reports errors without a traceback."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"threshold must be an integer, got {value!r}") from None
    if not MIN_RISK_SCORE <= parsed <= MAX_RISK_SCORE:
        raise argparse.ArgumentTypeError(
            f"threshold must be between {MIN_RISK_SCORE} and {MAX_RISK_SCORE}, got {parsed}"
        )
    return parsed


def _gate_threshold(value: str) -> int:
    """argparse type for --baseline-gate-threshold; errors without a traceback."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"baseline gate threshold must be an integer, got {value!r}"
        ) from None
    if not MIN_RISK_SCORE <= parsed <= MAX_RISK_SCORE:
        raise argparse.ArgumentTypeError(
            f"baseline gate threshold must be between {MIN_RISK_SCORE} and "
            f"{MAX_RISK_SCORE}, got {parsed}"
        )
    return parsed


def _add_gate_threshold_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--baseline-gate-threshold",
        type=_gate_threshold,
        default=DEFAULT_BASELINE_GATE_THRESHOLD,
        help=(
            f"Risk score at or above which the risk-gated policy withholds an event "
            f"from the statistical baseline ({MIN_RISK_SCORE}-{MAX_RISK_SCORE}, "
            f"default {DEFAULT_BASELINE_GATE_THRESHOLD}). Separate from --threshold, "
            f"which controls alert output."
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctal",
        description="Cloud Threat Anomaly Lab utilities.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser(
        "generate",
        help="Generate a deterministic synthetic cloud-security dataset.",
    )
    generate.add_argument("--users", type=int, default=25, help="Number of actor profiles.")
    generate.add_argument("--days", type=int, default=7, help="Number of days.")
    generate.add_argument("--seed", type=int, default=42, help="Random seed.")
    generate.add_argument(
        "--start",
        type=str,
        default=None,
        help="ISO-8601 start timestamp; default: 2026-01-01T00:00:00+00:00",
    )
    generate.add_argument(
        "--out",
        type=Path,
        default=Path("datasets/demo.jsonl"),
        help="Output JSONL path.",
    )

    detect = subparsers.add_parser(
        "detect",
        help="Score a dataset with the explainable rule-based detector.",
    )
    detect.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Input JSONL path containing SecurityEvent records.",
    )
    detect.add_argument(
        "--out",
        type=Path,
        default=Path("reports/alerts.jsonl"),
        help="Alert JSONL output path.",
    )
    detect.add_argument(
        "--summary",
        type=Path,
        default=Path("reports/detection-summary.json"),
        help="Summary JSON output path.",
    )
    detect.add_argument(
        "--threshold",
        type=_threshold,
        default=DEFAULT_ALERT_THRESHOLD,
        help=(
            f"Minimum risk score reported as an alert "
            f"({MIN_RISK_SCORE}-{MAX_RISK_SCORE}, default {DEFAULT_ALERT_THRESHOLD})."
        ),
    )
    detect.add_argument(
        "--detector",
        choices=DETECTOR_NAMES,
        default=DETECTOR_RULE,
        help=f"Detector to run (default {DETECTOR_RULE}).",
    )
    detect.add_argument(
        "--baseline-policy",
        choices=CLI_POLICY_NAMES,
        default=CLI_POLICY_ALWAYS,
        help=(
            f"Statistical baseline update policy (statistical detector only, "
            f"default {CLI_POLICY_ALWAYS})."
        ),
    )
    _add_gate_threshold_argument(detect)

    benchmark = subparsers.add_parser(
        "benchmark",
        help="Compare every detector on the same dataset and write reports.",
    )
    benchmark.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Input JSONL path containing labeled SecurityEvent records.",
    )
    benchmark.add_argument(
        "--out",
        type=Path,
        default=Path("reports/benchmark.json"),
        help="JSON benchmark report output path.",
    )
    benchmark.add_argument(
        "--markdown",
        type=Path,
        default=Path("reports/benchmark.md"),
        help="Markdown benchmark report output path.",
    )
    benchmark.add_argument(
        "--threshold",
        type=_threshold,
        default=DEFAULT_ALERT_THRESHOLD,
        help=(
            f"Alert threshold applied to every detector "
            f"({MIN_RISK_SCORE}-{MAX_RISK_SCORE}, default {DEFAULT_ALERT_THRESHOLD})."
        ),
    )

    ablation = subparsers.add_parser(
        "ablation",
        help="Compare statistical baseline-update policies on one dataset.",
    )
    ablation.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Input JSONL path containing labeled SecurityEvent records.",
    )
    ablation.add_argument(
        "--out",
        type=Path,
        default=Path("reports/baseline-ablation.json"),
        help="JSON ablation report output path.",
    )
    ablation.add_argument(
        "--markdown",
        type=Path,
        default=Path("reports/baseline-ablation.md"),
        help="Markdown ablation report output path.",
    )
    ablation.add_argument(
        "--threshold",
        type=_threshold,
        default=DEFAULT_ALERT_THRESHOLD,
        help=(
            f"Alert threshold applied to both policy runs "
            f"({MIN_RISK_SCORE}-{MAX_RISK_SCORE}, default {DEFAULT_ALERT_THRESHOLD})."
        ),
    )
    _add_gate_threshold_argument(ablation)
    return parser


def _run_generate(args: argparse.Namespace) -> None:
    start = datetime.fromisoformat(args.start) if args.start else None
    events = generate_dataset(
        user_count=args.users,
        days=args.days,
        seed=args.seed,
        start=start,
    )
    summary = write_jsonl(events, args.out)
    print(json.dumps({"output": str(args.out), **summary}, indent=2))


def _run_detect(args: argparse.Namespace) -> None:
    summary = detect_file(
        input_path=args.input,
        alerts_path=args.out,
        summary_path=args.summary,
        threshold=args.threshold,
        detector=args.detector,
        baseline_update_policy=policy_from_cli_name(args.baseline_policy),
        baseline_gate_threshold=args.baseline_gate_threshold,
    )
    payload = {
        "input": str(args.input),
        "alerts_output": str(args.out),
        "summary_output": str(args.summary),
        **summary,
    }
    print(json.dumps(payload, indent=2, sort_keys=True))


def _run_benchmark(args: argparse.Namespace) -> None:
    report = benchmark_file(
        input_path=args.input,
        json_path=args.out,
        markdown_path=args.markdown,
        threshold=args.threshold,
    )
    detectors = report["detectors"]
    assert isinstance(detectors, dict)
    payload = {
        "input": str(args.input),
        "json_output": str(args.out),
        "markdown_output": str(args.markdown),
        "alert_threshold": args.threshold,
        "detectors": {
            name: {
                "total_alerts": detector["alert_summary"]["total_alerts"],
                "precision": detector["event_level"]["precision"],
                "recall": detector["event_level"]["recall"],
                "incident_recall": detector["incident_level"]["incident_recall"],
                "scenario_recall": detector["scenario_level"]["scenario_recall"],
            }
            for name, detector in detectors.items()
        },
    }
    print(json.dumps(payload, indent=2, sort_keys=True))


def _run_ablation(args: argparse.Namespace) -> None:
    report = ablation_file(
        input_path=args.input,
        json_path=args.out,
        markdown_path=args.markdown,
        threshold=args.threshold,
        gate_threshold=args.baseline_gate_threshold,
    )
    policies = report["policies"]
    assert isinstance(policies, dict)
    payload = {
        "input": str(args.input),
        "json_output": str(args.out),
        "markdown_output": str(args.markdown),
        "alert_threshold": args.threshold,
        "baseline_gate_threshold": args.baseline_gate_threshold,
        "policies": {
            name: {
                "total_alerts": policy["alert_summary"]["total_alerts"],
                "true_positives": policy["event_level"]["true_positives"],
                "false_positives": policy["event_level"]["false_positives"],
                "event_recall": policy["event_level"]["recall"],
                "baseline_updates_applied": policy["baseline_updates"][
                    "baseline_updates_applied"
                ],
                "baseline_updates_skipped": policy["baseline_updates"][
                    "baseline_updates_skipped"
                ],
            }
            for name, policy in policies.items()
        },
        "comparison": report["comparison"],
    }
    print(json.dumps(payload, indent=2, sort_keys=True))


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "generate":
            _run_generate(args)
        elif args.command == "detect":
            _run_detect(args)
        elif args.command == "benchmark":
            _run_benchmark(args)
        elif args.command == "ablation":
            _run_ablation(args)
    except DetectionInputError as exc:
        parser.exit(2, f"ctal {args.command}: error: {exc}\n")


if __name__ == "__main__":
    main()

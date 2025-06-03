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
from .detection.models import (
    DETECTOR_ISOLATION_FOREST,
    DETECTOR_NAMES,
    DETECTOR_RULE,
    MAX_RISK_SCORE,
    MIN_RISK_SCORE,
)
from .evaluation import ablation_file, benchmark_file, ml_benchmark_file
from .generator import generate_dataset, write_jsonl


#: Repeated wherever a model artifact is read or written.
_TRUSTED_ARTIFACT_HELP = (
    "Model artifacts use pickle-compatible serialization. "
    "Load only artifacts from trusted sources."
)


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


def _port(value: str) -> int:
    """argparse type for --port; reports errors without a traceback."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"port must be an integer, got {value!r}") from None
    if not 1 <= parsed <= 65535:
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535, got {parsed}")
    return parsed


def _positive_int(value: str) -> int:
    """argparse type for strictly positive integer options."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}") from None
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {parsed}")
    return parsed


def _tail_quantile(value: str) -> float:
    """argparse type for --tail-start-quantile; errors without a traceback."""
    from .ml.calibration import validate_tail_start_quantile

    try:
        return validate_tail_start_quantile(float(value))
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"tail start quantile must be a number at least 0.5 and below 1.0, got {value!r}"
        ) from None


def _add_tail_quantile_argument(parser: argparse.ArgumentParser) -> None:
    from .ml.calibration import DEFAULT_TAIL_START_QUANTILE

    parser.add_argument(
        "--tail-start-quantile",
        type=_tail_quantile,
        default=DEFAULT_TAIL_START_QUANTILE,
        help=(
            "Training-score percentile at which the calibrated risk mapping "
            f"enters the alerting tail (0.5-0.999..., default {DEFAULT_TAIL_START_QUANTILE})."
        ),
    )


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
    from . import PROJECT_NAME, __version__

    parser = argparse.ArgumentParser(
        prog="ctal",
        description=(
            f"{PROJECT_NAME} (CTAL): an open-source research and demonstration lab for "
            "explainable cloud-security anomaly detection on synthetic data. Not a SIEM "
            "and not production-ready."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ctal ({PROJECT_NAME}) {__version__}",
        help="Show the CTAL version and exit.",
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
    generate.add_argument(
        "--normal-only",
        action="store_true",
        help=(
            "Generate only normal activity, with no injected attack scenarios. "
            "Useful as a known-clean synthetic ML training baseline."
        ),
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
    detect.add_argument(
        "--model",
        type=Path,
        default=None,
        help=(
            f"Trained model artifact ({DETECTOR_ISOLATION_FOREST} detector only; "
            f"required for it). {_TRUSTED_ARTIFACT_HELP}"
        ),
    )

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

    train = subparsers.add_parser(
        "train",
        help="Train an Isolation Forest model on a baseline dataset.",
        description=(
            "Train an unsupervised Isolation Forest on a synthetic baseline "
            f"dataset. Requires the ML extra (scikit-learn). {_TRUSTED_ARTIFACT_HELP}"
        ),
    )
    train.add_argument(
        "--detector",
        choices=(DETECTOR_ISOLATION_FOREST,),
        default=DETECTOR_ISOLATION_FOREST,
        help=f"Trainable detector (only {DETECTOR_ISOLATION_FOREST}).",
    )
    train.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Training JSONL path containing SecurityEvent records; labels are ignored.",
    )
    train.add_argument(
        "--model",
        type=Path,
        required=True,
        help=f"Output path for the model artifact. {_TRUSTED_ARTIFACT_HELP}",
    )
    train.add_argument(
        "--metadata",
        type=Path,
        default=None,
        help=(
            "Output path for human-readable JSON metadata "
            "(default: <model>-metadata.json next to the model)."
        ),
    )
    train.add_argument(
        "--n-estimators",
        type=_positive_int,
        default=200,
        help="Number of trees in the Isolation Forest (default 200).",
    )
    train.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for reproducible training (default 42).",
    )
    _add_tail_quantile_argument(train)

    ml_benchmark = subparsers.add_parser(
        "ml-benchmark",
        help="Holdout benchmark: rule, statistical, and Isolation Forest detectors.",
        description=(
            "Train an Isolation Forest on a separate baseline dataset, freeze it, "
            "then compare four detection methods on the same evaluation dataset. "
            "Requires the ML extra (scikit-learn)."
        ),
    )
    ml_benchmark.add_argument(
        "--training-input",
        type=Path,
        required=True,
        help="Training JSONL path for the Isolation Forest; labels are ignored.",
    )
    ml_benchmark.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Evaluation JSONL path containing labeled SecurityEvent records.",
    )
    ml_benchmark.add_argument(
        "--out",
        type=Path,
        default=Path("reports/ml-benchmark.json"),
        help="JSON report output path.",
    )
    ml_benchmark.add_argument(
        "--markdown",
        type=Path,
        default=Path("reports/ml-benchmark.md"),
        help="Markdown report output path.",
    )
    ml_benchmark.add_argument(
        "--threshold",
        type=_threshold,
        default=DEFAULT_ALERT_THRESHOLD,
        help=(
            f"Alert threshold applied to every method "
            f"({MIN_RISK_SCORE}-{MAX_RISK_SCORE}, default {DEFAULT_ALERT_THRESHOLD})."
        ),
    )
    ml_benchmark.add_argument(
        "--n-estimators",
        type=_positive_int,
        default=200,
        help="Number of trees in the Isolation Forest (default 200).",
    )
    ml_benchmark.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for reproducible training (default 42).",
    )
    _add_tail_quantile_argument(ml_benchmark)
    ml_benchmark.add_argument(
        "--model-out",
        type=Path,
        default=None,
        help=(
            "Optionally persist the trained model artifact to this path "
            f"(none written by default). {_TRUSTED_ARTIFACT_HELP}"
        ),
    )

    dashboard = subparsers.add_parser(
        "dashboard",
        help="Launch the local Streamlit investigation dashboard.",
        description=(
            "Launch the local Streamlit investigation dashboard. Requires the UI "
            "extra (streamlit, plotly): pip install 'cloud-threat-anomaly-lab[ui]'. "
            f"{_TRUSTED_ARTIFACT_HELP}"
        ),
    )
    dashboard.add_argument(
        "--demo",
        action="store_true",
        help="Open in demo mode, using the committed synthetic demo artifacts.",
    )
    dashboard.add_argument(
        "--model",
        type=Path,
        default=None,
        help=(
            "Trusted server-local Isolation Forest model artifact enabling live "
            f"ML analysis. {_TRUSTED_ARTIFACT_HELP}"
        ),
    )
    dashboard.add_argument(
        "--demo-root",
        type=Path,
        default=None,
        help="Repository root containing the committed demo artifacts.",
    )
    dashboard.add_argument(
        "--port",
        type=_port,
        default=8501,
        help="Streamlit server port (default 8501).",
    )
    dashboard.add_argument(
        "--address",
        type=str,
        default="localhost",
        help="Streamlit bind address (default localhost).",
    )
    dashboard.add_argument(
        "--headless",
        action="store_true",
        help="Run without opening a browser window.",
    )
    dashboard.add_argument(
        "--max-upload-mb",
        type=_positive_int,
        default=25,
        help="Maximum accepted upload size in megabytes (default 25).",
    )
    return parser


def _run_generate(args: argparse.Namespace) -> None:
    start = datetime.fromisoformat(args.start) if args.start else None
    events = generate_dataset(
        user_count=args.users,
        days=args.days,
        seed=args.seed,
        start=start,
        include_scenarios=not args.normal_only,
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
        model_path=args.model,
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


def _run_train(args: argparse.Namespace) -> None:
    # Imported lazily so every non-ML command works without scikit-learn.
    from .detection.engine import read_events
    from .ml.model import IsolationForestConfig, train_isolation_forest
    from .ml.persistence import default_metadata_path, save_model_bundle, sha256_of_file

    try:
        config = IsolationForestConfig(
            n_estimators=args.n_estimators,
            random_state=args.random_state,
            tail_start_quantile=args.tail_start_quantile,
        )
    except ValueError as exc:
        raise DetectionInputError(f"invalid Isolation Forest configuration: {exc}") from exc

    events = read_events(args.input)
    training_sha256 = sha256_of_file(args.input)
    bundle = train_isolation_forest(events, config, training_sha256=training_sha256)
    metadata_path = args.metadata or default_metadata_path(args.model)
    save_model_bundle(bundle, args.model, metadata_path)

    payload = {
        "detector": args.detector,
        "input": str(args.input),
        "model_output": str(args.model),
        "metadata_output": str(metadata_path),
        "training_sha256": training_sha256,
        "total_events": bundle.training_event_count,
        "training_rows": bundle.training_row_count,
        "skipped_cold_start_rows": bundle.skipped_cold_start_count,
        "actor_count": bundle.actor_count,
        "feature_schema_version": bundle.feature_schema_version,
        "model_format_version": bundle.model_format_version,
        "configuration": bundle.config.to_dict(),
    }
    print(json.dumps(payload, indent=2, sort_keys=True))


def _run_ml_benchmark(args: argparse.Namespace) -> None:
    from .ml.model import IsolationForestConfig

    try:
        config = IsolationForestConfig(
            n_estimators=args.n_estimators,
            random_state=args.random_state,
            tail_start_quantile=args.tail_start_quantile,
        )
    except ValueError as exc:
        raise DetectionInputError(f"invalid Isolation Forest configuration: {exc}") from exc

    report = ml_benchmark_file(
        training_input_path=args.training_input,
        input_path=args.input,
        json_path=args.out,
        markdown_path=args.markdown,
        threshold=args.threshold,
        config=config,
        model_out=args.model_out,
    )
    detectors = report["detectors"]
    assert isinstance(detectors, dict)
    payload = {
        "training_input": str(args.training_input),
        "input": str(args.input),
        "json_output": str(args.out),
        "markdown_output": str(args.markdown),
        "alert_threshold": args.threshold,
        "detectors": {
            name: {
                "total_alerts": method["alert_summary"]["total_alerts"],
                "precision": method["event_level"]["precision"],
                "recall": method["event_level"]["recall"],
                "incident_recall": method["incident_level"]["incident_recall"],
                "scenario_recall": method["scenario_level"]["scenario_recall"],
            }
            for name, method in detectors.items()
        },
    }
    print(json.dumps(payload, indent=2, sort_keys=True))


def _run_dashboard(args: argparse.Namespace) -> None:
    # Imported lazily so every non-dashboard command works without the UI extra.
    from .dashboard.launcher import launch_dashboard

    exit_code = launch_dashboard(
        demo=args.demo,
        model_path=args.model,
        demo_root=args.demo_root,
        port=args.port,
        address=args.address,
        headless=args.headless,
        max_upload_mb=args.max_upload_mb,
    )
    if exit_code != 0:
        raise SystemExit(exit_code)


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
        elif args.command == "train":
            _run_train(args)
        elif args.command == "ml-benchmark":
            _run_ml_benchmark(args)
        elif args.command == "dashboard":
            _run_dashboard(args)
    except DetectionInputError as exc:
        parser.exit(2, f"ctal {args.command}: error: {exc}\n")


if __name__ == "__main__":
    main()

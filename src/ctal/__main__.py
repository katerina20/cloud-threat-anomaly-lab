from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from .detection import DEFAULT_ALERT_THRESHOLD, DetectionInputError, detect_file
from .detection.models import MAX_RISK_SCORE, MIN_RISK_SCORE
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
    )
    payload = {
        "input": str(args.input),
        "alerts_output": str(args.out),
        "summary_output": str(args.summary),
        **summary,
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
    except DetectionInputError as exc:
        parser.exit(2, f"ctal {args.command}: error: {exc}\n")


if __name__ == "__main__":
    main()

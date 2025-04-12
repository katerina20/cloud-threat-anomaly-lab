from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from .generator import generate_dataset, write_jsonl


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
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "generate":
        start = datetime.fromisoformat(args.start) if args.start else None
        events = generate_dataset(
            user_count=args.users,
            days=args.days,
            seed=args.seed,
            start=start,
        )
        summary = write_jsonl(events, args.out)
        print(json.dumps({"output": str(args.out), **summary}, indent=2))


if __name__ == "__main__":
    main()

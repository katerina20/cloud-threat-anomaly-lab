"""Discovery and loading of the committed demo datasets and reports.

Demo mode reads the repository's committed artifacts as-is. Nothing is ever
regenerated or silently substituted: if an artifact is missing, the error names
every missing file. The Isolation Forest demo results are the committed
precomputed reports, so demo mode needs no binary model artifact.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..detection.engine import DetectionInputError, read_events
from ..schema import SecurityEvent
from .errors import DemoArtifactError
from .models import AlertRow, AnalysisMethod
from .service import alert_row_from_payload


#: Environment variable naming the repository root for demo discovery.
DEMO_ROOT_ENV = "CTAL_DEMO_ROOT"

#: Every artifact demo mode requires, relative to the repository root.
DEMO_ARTIFACTS: tuple[str, ...] = (
    "datasets/demo.jsonl",
    "reports/demo-alerts.jsonl",
    "reports/demo-detection-summary.json",
    "reports/demo-statistical-alerts.jsonl",
    "reports/demo-statistical-summary.json",
    "reports/demo-statistical-risk-gated-alerts.jsonl",
    "reports/demo-statistical-risk-gated-summary.json",
    "reports/demo-isolation-forest-alerts.jsonl",
    "reports/demo-isolation-forest-summary.json",
    "reports/demo-benchmark.json",
    "reports/demo-baseline-ablation.json",
    "reports/demo-ml-benchmark.json",
)

#: Alert JSONL and summary per analysis method, relative to the root.
_METHOD_ARTIFACTS: dict[AnalysisMethod, tuple[str, str]] = {
    AnalysisMethod.RULE: (
        "reports/demo-alerts.jsonl",
        "reports/demo-detection-summary.json",
    ),
    AnalysisMethod.STATISTICAL_ALWAYS: (
        "reports/demo-statistical-alerts.jsonl",
        "reports/demo-statistical-summary.json",
    ),
    AnalysisMethod.STATISTICAL_RISK_GATED: (
        "reports/demo-statistical-risk-gated-alerts.jsonl",
        "reports/demo-statistical-risk-gated-summary.json",
    ),
    AnalysisMethod.ISOLATION_FOREST: (
        "reports/demo-isolation-forest-alerts.jsonl",
        "reports/demo-isolation-forest-summary.json",
    ),
}


def _missing_artifacts(root: Path) -> list[str]:
    return [relative for relative in DEMO_ARTIFACTS if not (root / relative).is_file()]


def _candidate_roots(explicit: Path | None) -> list[Path]:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    env_root = os.environ.get(DEMO_ROOT_ENV)
    if env_root:
        candidates.append(Path(env_root))
    # Walk upward from the working directory, then from the installed package.
    for start in (Path.cwd(), Path(__file__).resolve()):
        candidates.extend(start.parents if start.is_file() else [start, *start.parents])
    return candidates


def discover_demo_root(explicit: Path | None = None) -> Path:
    """Locate the repository root containing every committed demo artifact.

    Search order: the explicit argument, the ``CTAL_DEMO_ROOT`` environment
    variable, then upward from the working directory and the installed package.
    An explicit-but-incomplete root fails with the full missing list rather
    than silently falling back elsewhere.
    """
    explicit_candidates: list[Path] = []
    if explicit is not None:
        explicit_candidates.append(explicit)
    env_root = os.environ.get(DEMO_ROOT_ENV)
    if env_root:
        explicit_candidates.append(Path(env_root))

    for candidate in explicit_candidates:
        missing = _missing_artifacts(candidate)
        if not missing:
            return candidate
        raise DemoArtifactError(
            f"demo artifacts missing under {candidate}: " + ", ".join(sorted(missing))
        )

    searched: list[Path] = []
    for candidate in _candidate_roots(None):
        searched.append(candidate)
        if not _missing_artifacts(candidate):
            return candidate
    raise DemoArtifactError(
        "could not locate the CTAL demo artifacts; run from the repository root "
        f"or set {DEMO_ROOT_ENV}. Required files: " + ", ".join(DEMO_ARTIFACTS)
    )


def _load_json(path: Path, required_keys: Sequence[str]) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DemoArtifactError(f"could not read demo artifact {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise DemoArtifactError(f"{path} is not valid JSON ({exc.msg})") from exc
    if not isinstance(payload, dict):
        raise DemoArtifactError(f"{path} must contain a JSON object")
    missing = [key for key in required_keys if key not in payload]
    if missing:
        raise DemoArtifactError(
            f"{path} does not match the expected report schema; missing keys: "
            + ", ".join(sorted(missing))
        )
    return payload


def _load_alert_payloads(path: Path) -> list[dict[str, Any]]:
    payloads: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DemoArtifactError(f"could not read demo artifact {path}: {exc}") from exc
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise DemoArtifactError(
                f"{path}:{line_number} is not valid JSON ({exc.msg})"
            ) from exc
        if not isinstance(payload, dict) or "event_id" not in payload:
            raise DemoArtifactError(
                f"{path}:{line_number} does not look like a serialized alert"
            )
        payloads.append(payload)
    return payloads


@dataclass(frozen=True, slots=True)
class DemoData:
    """Every committed artifact demo mode presents, loaded read-only."""

    root: Path
    events: tuple[SecurityEvent, ...]
    alert_rows: Mapping[AnalysisMethod, tuple[AlertRow, ...]]
    summaries: Mapping[AnalysisMethod, Mapping[str, Any]]
    benchmark_report: Mapping[str, Any]
    ablation_report: Mapping[str, Any]
    ml_benchmark_report: Mapping[str, Any]


def load_demo_data(explicit_root: Path | None = None) -> DemoData:
    """Load and validate every committed demo artifact."""
    root = discover_demo_root(explicit_root)
    try:
        events = tuple(read_events(root / "datasets/demo.jsonl"))
    except DetectionInputError as exc:
        raise DemoArtifactError(str(exc)) from exc
    events_by_id = {event.event_id: event for event in events}

    alert_rows: dict[AnalysisMethod, tuple[AlertRow, ...]] = {}
    summaries: dict[AnalysisMethod, dict[str, Any]] = {}
    for method, (alerts_relative, summary_relative) in _METHOD_ARTIFACTS.items():
        payloads = _load_alert_payloads(root / alerts_relative)
        alert_rows[method] = tuple(
            alert_row_from_payload(payload, events_by_id, method.label)
            for payload in payloads
        )
        summaries[method] = _load_json(
            root / summary_relative,
            required_keys=("detector", "total_events", "total_alerts"),
        )

    return DemoData(
        root=root,
        events=events,
        alert_rows=alert_rows,
        summaries=summaries,
        benchmark_report=_load_json(
            root / "reports/demo-benchmark.json",
            required_keys=("dataset", "configuration", "detectors", "limitations"),
        ),
        ablation_report=_load_json(
            root / "reports/demo-baseline-ablation.json",
            required_keys=(
                "dataset",
                "configuration",
                "policies",
                "comparison",
                "score_trajectories",
                "limitations",
            ),
        ),
        ml_benchmark_report=_load_json(
            root / "reports/demo-ml-benchmark.json",
            required_keys=(
                "training_dataset",
                "evaluation_dataset",
                "configuration",
                "detectors",
                "scenario_comparison",
                "limitations",
            ),
        ),
    )

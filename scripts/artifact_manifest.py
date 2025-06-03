"""Generate and verify the CTAL v0.1.0 reproducibility manifest.

The manifest pins the SHA-256 of every release-relevant committed artifact plus
the configuration constants that determine how those artifacts are produced. It
lets anyone confirm that a checkout's demo datasets and reports are exactly the
released bytes.

The manifest deliberately excludes anything non-deterministic across
regenerations: wall-clock timestamps, processing durations, absolute paths, and
hashes of uncommitted temporary model binaries.

This module imports only the Python standard library and pure-Python CTAL
constants; it never requires scikit-learn, so verification runs in a core-only
environment.

    python scripts/artifact_manifest.py            # verify (default)
    python scripts/artifact_manifest.py --generate # (re)write the manifest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = _REPO_ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from ctal import _FALLBACK_VERSION  # noqa: E402
from ctal.detection.baseline import MIN_BASELINE_EVENTS  # noqa: E402
from ctal.detection.baseline_policy import (  # noqa: E402
    CLI_POLICY_ALWAYS,
    DEFAULT_BASELINE_GATE_THRESHOLD,
)
from ctal.detection.engine import DEFAULT_ALERT_THRESHOLD  # noqa: E402
from ctal.detection.statistical_baseline import (  # noqa: E402
    MAX_BASELINE_SAMPLES,
    MIN_STATISTICAL_SAMPLES,
)
from ctal.ml.features import ML_FEATURE_SCHEMA_VERSION  # noqa: E402
from ctal.ml.model import MODEL_FORMAT_VERSION, IsolationForestConfig  # noqa: E402

#: Location of the committed manifest, relative to the repository root.
MANIFEST_RELATIVE = "release/v0.1.0-artifact-manifest.json"

RELEASE_VERSION = _FALLBACK_VERSION
PYTHON_REQUIRES = ">=3.11"

#: Committed datasets and their (semantic-only) regeneration commands. The
#: generator assigns random UUID event/incident identifiers, so these datasets
#: reproduce semantically but not byte-for-byte; they are the fixed committed
#: inputs from which every report below is byte-reproducible.
DATASET_ARTIFACTS: dict[str, dict[str, object]] = {
    "datasets/demo.jsonl": {
        "generation_command": "ctal generate --users 20 --days 7 --seed 42",
        "seed": 42,
        "byte_reproducible": False,
        "reproducibility": "semantic-only (event_id/incident_id are random UUIDs)",
    },
    "datasets/demo-ml-training.jsonl": {
        "generation_command": (
            "ctal generate --users 40 --days 14 --seed 31415 --normal-only"
        ),
        "seed": 31415,
        "byte_reproducible": False,
        "reproducibility": "semantic-only (event_id/incident_id are random UUIDs)",
    },
}

#: Every release-relevant committed artifact whose bytes are pinned, in stable
#: order. Reports are byte-reproducible from the committed datasets except for
#: the ``processing_duration_ms`` fields noted below.
RELEASE_ARTIFACTS: tuple[str, ...] = (
    "datasets/demo.jsonl",
    "datasets/demo-summary.json",
    "datasets/demo-ml-training.jsonl",
    "datasets/demo-ml-training-summary.json",
    "reports/demo-alerts.jsonl",
    "reports/demo-detection-summary.json",
    "reports/demo-statistical-alerts.jsonl",
    "reports/demo-statistical-summary.json",
    "reports/demo-statistical-risk-gated-alerts.jsonl",
    "reports/demo-statistical-risk-gated-summary.json",
    "reports/demo-isolation-forest-alerts.jsonl",
    "reports/demo-isolation-forest-summary.json",
    "reports/demo-benchmark.json",
    "reports/demo-benchmark.md",
    "reports/demo-baseline-ablation.json",
    "reports/demo-baseline-ablation.md",
    "reports/demo-ml-benchmark.json",
    "reports/demo-ml-benchmark.md",
)

#: Reports carrying non-deterministic ``processing_duration_ms`` timing fields;
#: byte-reproducible only after those fields are excluded from comparison.
TIMING_SENSITIVE_ARTIFACTS: tuple[str, ...] = (
    "reports/demo-benchmark.json",
    "reports/demo-benchmark.md",
    "reports/demo-baseline-ablation.json",
    "reports/demo-baseline-ablation.md",
    "reports/demo-ml-benchmark.json",
    "reports/demo-ml-benchmark.md",
)


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_path() -> Path:
    return _REPO_ROOT / MANIFEST_RELATIVE


def build_manifest() -> dict[str, object]:
    """Assemble the manifest dictionary from the current committed artifacts."""
    forest = IsolationForestConfig()
    artifacts: dict[str, dict[str, object]] = {}
    for relative in RELEASE_ARTIFACTS:
        path = _REPO_ROOT / relative
        if not path.is_file():
            raise FileNotFoundError(f"release artifact missing: {relative}")
        artifacts[relative] = {
            "sha256": sha256_of(path),
            "bytes": path.stat().st_size,
        }

    return {
        "release_version": RELEASE_VERSION,
        "python_requires": PYTHON_REQUIRES,
        "feature_schema_version": ML_FEATURE_SCHEMA_VERSION,
        "model_format_version": MODEL_FORMAT_VERSION,
        "configuration": {
            "primary_alert_threshold": DEFAULT_ALERT_THRESHOLD,
            "baseline_policy_default": CLI_POLICY_ALWAYS,
            "baseline_gate_threshold_default": DEFAULT_BASELINE_GATE_THRESHOLD,
            "min_baseline_events": MIN_BASELINE_EVENTS,
            "min_statistical_samples": MIN_STATISTICAL_SAMPLES,
            "max_baseline_samples": MAX_BASELINE_SAMPLES,
            "isolation_forest": {
                "n_estimators": forest.n_estimators,
                "max_samples": forest.max_samples,
                "contamination": forest.contamination,
                "random_state": forest.random_state,
                "tail_start_quantile": forest.tail_start_quantile,
            },
        },
        "datasets": DATASET_ARTIFACTS,
        "timing_sensitive_artifacts": list(TIMING_SENSITIVE_ARTIFACTS),
        "artifacts": artifacts,
    }


def write_manifest(manifest: dict[str, object]) -> Path:
    path = manifest_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return path


def verify_manifest() -> list[str]:
    """Recompute artifact hashes and return a list of human-readable problems."""
    path = manifest_path()
    if not path.is_file():
        return [f"manifest not found: {MANIFEST_RELATIVE}"]
    manifest = json.loads(path.read_text(encoding="utf-8"))

    problems: list[str] = []
    if manifest.get("release_version") != RELEASE_VERSION:
        problems.append(
            f"manifest release_version {manifest.get('release_version')!r} "
            f"!= {RELEASE_VERSION!r}"
        )

    recorded = manifest.get("artifacts", {})
    recorded_names = set(recorded)
    expected_names = set(RELEASE_ARTIFACTS)
    for missing in sorted(expected_names - recorded_names):
        problems.append(f"artifact not listed in manifest: {missing}")
    for extra in sorted(recorded_names - expected_names):
        problems.append(f"manifest lists unknown artifact: {extra}")

    for relative in RELEASE_ARTIFACTS:
        path = _REPO_ROOT / relative
        entry = recorded.get(relative)
        if entry is None:
            continue
        if not path.is_file():
            problems.append(f"artifact missing on disk: {relative}")
            continue
        actual = sha256_of(path)
        if actual != entry.get("sha256"):
            problems.append(
                f"sha256 mismatch for {relative}: manifest {entry.get('sha256')}, "
                f"disk {actual}"
            )
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--generate",
        action="store_true",
        help="Rewrite the manifest from the current committed artifacts.",
    )
    args = parser.parse_args()

    if args.generate:
        written = write_manifest(build_manifest())
        print(f"Wrote {written.relative_to(_REPO_ROOT).as_posix()} "
              f"({len(RELEASE_ARTIFACTS)} artifacts).")
        return 0

    problems = verify_manifest()
    if problems:
        print("Artifact manifest verification FAILED:")
        for item in problems:
            print(f"  - {item}")
        print("If this change is intended, regenerate with: "
              "python scripts/artifact_manifest.py --generate")
        return 1
    print(f"Artifact manifest verified ({len(RELEASE_ARTIFACTS)} artifacts, "
          f"release {RELEASE_VERSION}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

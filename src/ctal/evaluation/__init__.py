"""Evaluation and benchmarking for CTAL detectors.

This package is the only part of CTAL permitted to read the synthetic
ground-truth fields ``is_anomaly``, ``scenario``, and ``incident_id``. It runs
strictly after detection, on results produced without any access to them.

Keeping evaluation in a separate package from ``ctal.detection`` is what makes
the leakage boundary reviewable: detection code never imports this package.
"""

from .benchmark import (
    DETECTOR_LABELS,
    LIMITATIONS,
    benchmark_detector,
    benchmark_file,
    render_markdown,
    round_floats,
    run_benchmark,
    write_benchmark_json,
    write_benchmark_markdown,
)
from .metrics import (
    NORMAL_SCENARIO,
    EvaluationError,
    align_results,
    evaluate_events,
    evaluate_incidents,
    evaluate_scenarios,
    safe_divide,
)

__all__ = [
    "DETECTOR_LABELS",
    "EvaluationError",
    "LIMITATIONS",
    "NORMAL_SCENARIO",
    "align_results",
    "benchmark_detector",
    "benchmark_file",
    "evaluate_events",
    "evaluate_incidents",
    "evaluate_scenarios",
    "render_markdown",
    "round_floats",
    "run_benchmark",
    "safe_divide",
    "write_benchmark_json",
    "write_benchmark_markdown",
]

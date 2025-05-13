"""Evaluation and benchmarking for CTAL detectors.

This package is the only part of CTAL permitted to read the synthetic
ground-truth fields ``is_anomaly``, ``scenario``, and ``incident_id``. It runs
strictly after detection, on results produced without any access to them.

Keeping evaluation in a separate package from ``ctal.detection`` is what makes
the leakage boundary reviewable: detection code never imports this package.
"""

from .ablation import (
    ABLATION_LIMITATIONS,
    ABLATION_POLICIES,
    POLICY_LABELS,
    ablation_file,
    build_score_trajectories,
    contamination_indicators,
    render_ablation_markdown,
    run_ablation,
    write_ablation_json,
    write_ablation_markdown,
)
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
from .ml_benchmark import (
    ML_BENCHMARK_DETECTORS,
    ML_BENCHMARK_LABELS,
    ML_BENCHMARK_LIMITATIONS,
    ml_benchmark_file,
    render_ml_benchmark_markdown,
    run_ml_benchmark,
    write_ml_benchmark_json,
    write_ml_benchmark_markdown,
)

__all__ = [
    "ABLATION_LIMITATIONS",
    "ABLATION_POLICIES",
    "DETECTOR_LABELS",
    "EvaluationError",
    "LIMITATIONS",
    "ML_BENCHMARK_DETECTORS",
    "ML_BENCHMARK_LABELS",
    "ML_BENCHMARK_LIMITATIONS",
    "NORMAL_SCENARIO",
    "POLICY_LABELS",
    "ablation_file",
    "align_results",
    "benchmark_detector",
    "benchmark_file",
    "build_score_trajectories",
    "contamination_indicators",
    "evaluate_events",
    "evaluate_incidents",
    "evaluate_scenarios",
    "ml_benchmark_file",
    "render_ablation_markdown",
    "render_markdown",
    "render_ml_benchmark_markdown",
    "round_floats",
    "run_ablation",
    "run_benchmark",
    "run_ml_benchmark",
    "safe_divide",
    "write_ablation_json",
    "write_ablation_markdown",
    "write_benchmark_json",
    "write_benchmark_markdown",
    "write_ml_benchmark_json",
    "write_ml_benchmark_markdown",
]

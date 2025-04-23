"""Robust statistics for sequential behavioral detection.

Cloud-security metrics are heavily right-skewed: most events are small and a few
are enormous. Ordinary mean/standard-deviation scoring copes badly with that,
because the very outliers we want to find drag the mean and inflate the standard
deviation, masking themselves.

This module therefore works with the median and the median absolute deviation
(MAD) in ``log1p`` space, and reports only upper-tail deviation.

The module is named ``statistics`` to describe its role in this package. Python
resolves imports absolutely, so it never shadows the standard-library
``statistics`` module for other modules; the median and MAD helpers below are
implemented here directly and this file imports no stdlib ``statistics``.
"""

from __future__ import annotations

from dataclasses import dataclass
from math import log1p
from typing import Sequence


#: Scales a MAD onto a standard-deviation-like footing for a normal
#: distribution: MAD * 1/0.67448975 ~= sigma.
MAD_TO_SIGMA_FACTOR = 0.67448975

#: Floor for the robust scale. Without it, a history of identical values yields
#: MAD 0, which would make every deviation infinite.
MIN_ROBUST_SCALE = 0.1

BYTE_STEP = 1000.0
BYTE_UNITS: tuple[str, ...] = ("B", "KB", "MB", "GB", "TB", "PB")


def median(values: Sequence[float]) -> float:
    """Return the median of ``values``."""
    if not values:
        raise ValueError("median requires at least one value")
    ordered = sorted(values)
    count = len(ordered)
    middle = count // 2
    if count % 2 == 1:
        return float(ordered[middle])
    return (float(ordered[middle - 1]) + float(ordered[middle])) / 2.0


def median_absolute_deviation(values: Sequence[float], center: float | None = None) -> float:
    """Return the median absolute deviation of ``values`` around ``center``."""
    if not values:
        raise ValueError("median_absolute_deviation requires at least one value")
    midpoint = median(values) if center is None else center
    return median([abs(value - midpoint) for value in values])


def robust_scale(mad: float) -> float:
    """Convert a MAD into a robust scale, never below the scale floor."""
    if mad < 0:
        raise ValueError("mad must be non-negative")
    return max(mad / MAD_TO_SIGMA_FACTOR, MIN_ROBUST_SCALE)


def _validate_metric_value(value: float, label: str) -> None:
    if value < 0:
        raise ValueError(f"{label} must be non-negative, got {value}")


def robust_upper_z(current_value: float, history: Sequence[float]) -> float:
    """One-sided upper-tail robust z-score of ``current_value`` against ``history``.

    Values are compared in ``log1p`` space. Only the upper tail is scored: a
    value at or below the historical median returns 0.0, because "less activity
    than usual" is not a threat signal for these metrics.
    """
    if not history:
        raise ValueError("robust_upper_z requires at least one historical value")
    _validate_metric_value(current_value, "current_value")
    for value in history:
        _validate_metric_value(value, "historical value")

    transformed = [log1p(value) for value in history]
    center = median(transformed)
    scale = robust_scale(median_absolute_deviation(transformed, center))
    deviation = (log1p(current_value) - center) / scale
    return max(0.0, deviation)


@dataclass(frozen=True, slots=True)
class RobustDeviation:
    """An upper-tail deviation plus the context needed to explain it."""

    robust_z: float
    baseline_median: float
    sample_count: int


def robust_deviation(current_value: float, history: Sequence[float]) -> RobustDeviation:
    """Score ``current_value`` and report the raw-space median it was compared with.

    The median is reported in raw units (not log space) so explanations can state
    a number a human recognises.
    """
    return RobustDeviation(
        robust_z=robust_upper_z(current_value, history),
        baseline_median=median(history),
        sample_count=len(history),
    )


def format_bytes(value: float) -> str:
    """Format a byte count deterministically, e.g. ``1.50 GB``.

    Uses decimal (1000-based) units and never depends on locale.
    """
    _validate_metric_value(value, "byte value")
    if value < BYTE_STEP:
        return f"{int(value)} B"
    scaled = float(value)
    for unit in BYTE_UNITS[1:]:
        scaled /= BYTE_STEP
        if scaled < BYTE_STEP:
            return f"{scaled:.2f} {unit}"
    return f"{scaled:.2f} {BYTE_UNITS[-1]}"


def format_count(value: float) -> str:
    """Format a count deterministically: ``7`` stays ``7``, ``7.5`` stays ``7.5``."""
    _validate_metric_value(value, "count")
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.2f}"

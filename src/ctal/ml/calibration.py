"""Empirical calibration of raw Isolation Forest scores into CTAL risk scores.

The calibration reference is the sorted distribution of raw anomaly scores that
the fitted model assigned to its **own training rows**. An inference score is
first converted to its empirical percentile within that distribution, then
mapped onto the 0-100 risk scale so that only the calibrated tail crosses the
default alert threshold of 25.

This risk score is an empirical percentile calibration against the training
baseline. It is **not** a probability that an event is malicious, and no
ground-truth label plays any part in it.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from math import isfinite
from typing import Iterable

from ..detection.models import MAX_RISK_SCORE, MIN_RISK_SCORE


#: Percentile at which the risk mapping enters the alerting tail. Everything
#: below it stays under risk score 25; the quantile itself maps to exactly 25.
DEFAULT_TAIL_START_QUANTILE = 0.98


def validate_tail_start_quantile(quantile: float) -> float:
    """Ensure a tail-start quantile is a finite float in [0.5, 1.0)."""
    if isinstance(quantile, bool) or not isinstance(quantile, (int, float)):
        raise ValueError("tail_start_quantile must be a number")
    value = float(quantile)
    if not isfinite(value) or not 0.5 <= value < 1.0:
        raise ValueError(
            f"tail_start_quantile must be at least 0.5 and below 1.0, got {quantile}"
        )
    return value


@dataclass(frozen=True, slots=True)
class EmpiricalCalibration:
    """Sorted training anomaly scores plus the tail-start quantile."""

    #: Ascending raw anomaly scores from the training rows.
    scores: tuple[float, ...]
    tail_start_quantile: float

    def __post_init__(self) -> None:
        if not self.scores:
            raise ValueError("calibration requires at least one training score")
        previous = None
        for score in self.scores:
            if not isfinite(score):
                raise ValueError("calibration scores must be finite")
            if previous is not None and score < previous:
                raise ValueError("calibration scores must be sorted ascending")
            previous = score
        validate_tail_start_quantile(self.tail_start_quantile)

    @classmethod
    def from_raw_scores(
        cls,
        raw_scores: Iterable[float],
        tail_start_quantile: float = DEFAULT_TAIL_START_QUANTILE,
    ) -> EmpiricalCalibration:
        return cls(
            scores=tuple(sorted(float(score) for score in raw_scores)),
            tail_start_quantile=validate_tail_start_quantile(tail_start_quantile),
        )

    def percentile(self, raw_score: float) -> float:
        """Empirical percentile rank of one raw score, in [0.0, 1.0].

        Uses ``bisect_right``, so a score equal to a training value counts all
        equal training values as at-or-below it — duplicates are handled
        deterministically. A score below every training score maps to 0.0; a
        score at or above the maximum maps to 1.0.
        """
        if not isfinite(raw_score):
            raise ValueError("raw_score must be finite")
        return bisect_right(self.scores, raw_score) / len(self.scores)

    def risk_score(self, percentile: float) -> int:
        """Map an empirical percentile onto the 0-100 CTAL risk scale.

        Below the tail-start quantile the score stays in 0-24 (never alerting
        at the default threshold); the quantile itself maps to exactly 25 and
        percentile 1.0 maps to 100. The mapping is monotonic.
        """
        if not isfinite(percentile) or not 0.0 <= percentile <= 1.0:
            raise ValueError(f"percentile must be between 0.0 and 1.0, got {percentile}")
        quantile = self.tail_start_quantile
        if percentile < quantile:
            score = round(24 * percentile / quantile)
        else:
            score = 25 + round(75 * (percentile - quantile) / (1 - quantile))
        return max(MIN_RISK_SCORE, min(MAX_RISK_SCORE, score))

    def risk_for_raw_score(self, raw_score: float) -> tuple[float, int]:
        """Percentile and risk score for one raw anomaly score."""
        percentile = self.percentile(raw_score)
        return percentile, self.risk_score(percentile)

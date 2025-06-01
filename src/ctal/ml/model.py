"""Isolation Forest training and frozen holdout inference.

scikit-learn is imported lazily inside :func:`sklearn_components`, so importing
this module (or anything else in CTAL) never requires the ML extra. A clear
installation message is raised only when ML functionality is actually used.

The detector is unsupervised and fully independent of the rule and statistical
scores: it is trained on a separate baseline dataset, its profile and estimator
are frozen before evaluation, and evaluation events never update either.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from platform import python_version
from typing import Any, Iterable, Sequence

from ..detection.engine import (
    DEFAULT_ALERT_THRESHOLD,
    DetectionInputError,
    stable_chronological_order,
    select_alerts,
    validate_threshold,
)
from ..detection.models import (
    DetectionResult,
    EventFeatures,
    MLScoreContext,
    severity_for_score,
)
from ..schema import SecurityEvent
from .calibration import (
    DEFAULT_TAIL_START_QUANTILE,
    EmpiricalCalibration,
    validate_tail_start_quantile,
)
from .errors import ML_INSTALL_HINT, MLDependencyError
from .features import (
    CATEGORICAL_COLUMN_INDICES,
    CATEGORICAL_COLUMNS,
    ML_FEATURE_SCHEMA_VERSION,
    PASSTHROUGH_COLUMN_INDICES,
    MLFeatureRecord,
    NoveltyFlags,
)
from .profile import (
    FrozenBehavioralProfile,
    extract_inference_records,
    extract_training_records,
)


#: Matched-signal identifier for calibrated-tail events.
SIGNAL_ISOLATION_FOREST_OUTLIER = "isolation_forest_outlier"

#: Risk score at which the signal fires: the floor of the ``medium`` severity
#: band and the default alert threshold.
ISOLATION_FOREST_SIGNAL_THRESHOLD = 25

#: Bumped whenever the persisted bundle layout changes incompatibly.
MODEL_FORMAT_VERSION = 1

#: Fewest fitted rows accepted for training. Below this, both the forest and
#: the empirical calibration would be fitted to noise.
MIN_ML_TRAINING_ROWS = 8

#: A raw metric is called "unusually large" in a contextual observation when it
#: is at least this many times the training median.
OBSERVATION_MEDIAN_MULTIPLIER = 10.0

#: An hour of day is called "rare" in a contextual observation when it covers
#: less than this share of training events.
OBSERVATION_RARE_HOUR_SHARE = 0.01


def sklearn_components() -> dict[str, Any]:
    """Import the scikit-learn stack, or explain how to install it."""
    try:
        import numpy
        from sklearn.compose import ColumnTransformer
        from sklearn.ensemble import IsolationForest
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import OneHotEncoder
        import sklearn
    except ImportError as exc:
        raise MLDependencyError(
            "Isolation Forest support requires scikit-learn, which is not "
            f"installed. Install the ML extra: {ML_INSTALL_HINT}"
        ) from exc
    return {
        "numpy": numpy,
        "ColumnTransformer": ColumnTransformer,
        "IsolationForest": IsolationForest,
        "Pipeline": Pipeline,
        "OneHotEncoder": OneHotEncoder,
        "sklearn_version": sklearn.__version__,
    }


@dataclass(frozen=True, slots=True)
class IsolationForestConfig:
    """Immutable Isolation Forest configuration.

    ``n_jobs`` defaults to 1 to favor reproducibility, and no label-based
    hyperparameter search is performed anywhere in CTAL.
    """

    n_estimators: int = 200
    max_samples: str | int | float = "auto"
    contamination: str | float = "auto"
    random_state: int = 42
    n_jobs: int = 1
    tail_start_quantile: float = DEFAULT_TAIL_START_QUANTILE

    def __post_init__(self) -> None:
        if not isinstance(self.n_estimators, int) or isinstance(self.n_estimators, bool):
            raise ValueError("n_estimators must be an int")
        if self.n_estimators < 1:
            raise ValueError(f"n_estimators must be at least 1, got {self.n_estimators}")
        if isinstance(self.max_samples, str):
            if self.max_samples != "auto":
                raise ValueError(f"max_samples must be 'auto' or a positive number, got {self.max_samples!r}")
        elif isinstance(self.max_samples, bool) or self.max_samples <= 0:
            raise ValueError(f"max_samples must be 'auto' or a positive number, got {self.max_samples!r}")
        if isinstance(self.contamination, str):
            if self.contamination != "auto":
                raise ValueError(f"contamination must be 'auto' or a float in (0, 0.5], got {self.contamination!r}")
        elif not 0.0 < float(self.contamination) <= 0.5:
            raise ValueError(f"contamination must be 'auto' or a float in (0, 0.5], got {self.contamination!r}")
        if not isinstance(self.random_state, int) or isinstance(self.random_state, bool):
            raise ValueError("random_state must be an int")
        if not isinstance(self.n_jobs, int) or isinstance(self.n_jobs, bool) or self.n_jobs == 0:
            raise ValueError("n_jobs must be a non-zero int")
        validate_tail_start_quantile(self.tail_start_quantile)

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "contamination": self.contamination,
            "random_state": self.random_state,
            "n_jobs": self.n_jobs,
            "tail_start_quantile": self.tail_start_quantile,
        }


def build_pipeline(config: IsolationForestConfig) -> Any:
    """The preprocessing + model pipeline over the fixed feature columns.

    Categorical columns are one-hot encoded with unknown categories ignored, so
    a value never seen in training becomes an all-zero block instead of an
    error. Numeric and novelty columns pass through unchanged: the log
    transforms already happened in the feature contract.
    """
    components = sklearn_components()
    preprocess = components["ColumnTransformer"](
        transformers=[
            (
                "categorical",
                components["OneHotEncoder"](handle_unknown="ignore", sparse_output=False),
                list(CATEGORICAL_COLUMN_INDICES),
            ),
            ("numeric", "passthrough", list(PASSTHROUGH_COLUMN_INDICES)),
        ]
    )
    model = components["IsolationForest"](
        n_estimators=config.n_estimators,
        max_samples=config.max_samples,
        contamination=config.contamination,
        random_state=config.random_state,
        n_jobs=config.n_jobs,
    )
    return components["Pipeline"]([("preprocess", preprocess), ("model", model)])


def records_to_matrix(records: Sequence[MLFeatureRecord]) -> Any:
    """Stack feature records into the object matrix the pipeline consumes."""
    numpy = sklearn_components()["numpy"]
    return numpy.array([record.to_row() for record in records], dtype=object)


def raw_anomaly_scores(pipeline: Any, records: Sequence[MLFeatureRecord]) -> list[float]:
    """Raw anomaly scores where **larger means more anomalous**.

    ``score_samples`` returns larger-is-more-normal values, so the sign is
    flipped. No label is involved at any point.
    """
    if not records:
        return []
    return [-float(value) for value in pipeline.score_samples(records_to_matrix(records))]


def known_categories_from_records(
    records: Sequence[MLFeatureRecord],
) -> dict[str, tuple[str, ...]]:
    """Sorted training vocabulary per categorical column."""
    return {
        column: tuple(sorted({getattr(record, column) for record in records}))
        for column in CATEGORICAL_COLUMNS
    }


def count_unknown_categories(
    record: MLFeatureRecord,
    known_categories: dict[str, tuple[str, ...]],
) -> int:
    """How many of one record's categorical values were never seen in training."""
    return sum(
        1
        for column in CATEGORICAL_COLUMNS
        if getattr(record, column) not in known_categories.get(column, ())
    )


@dataclass(slots=True)
class IsolationForestModelBundle:
    """A fitted model plus everything needed for frozen, calibrated inference.

    Instances are treated as immutable after training: nothing in CTAL mutates
    a bundle, and inference only reads from it.
    """

    pipeline: Any
    config: IsolationForestConfig
    profile: FrozenBehavioralProfile
    calibration: EmpiricalCalibration
    feature_schema_version: int
    model_format_version: int
    training_event_count: int
    training_row_count: int
    skipped_cold_start_count: int
    actor_count: int
    training_start: str | None
    training_end: str | None
    training_sha256: str | None
    request_count_median: float
    bytes_transferred_median: float
    hour_counts: dict[int, int]
    known_categories: dict[str, tuple[str, ...]]
    sklearn_version: str
    python_version: str
    created_at: str

    def metadata(self) -> dict[str, Any]:
        """Human-readable bundle metadata. Contains no estimator internals."""
        return {
            "model_format_version": self.model_format_version,
            "feature_schema_version": self.feature_schema_version,
            "configuration": self.config.to_dict(),
            "training_event_count": self.training_event_count,
            "training_row_count": self.training_row_count,
            "skipped_cold_start_count": self.skipped_cold_start_count,
            "actor_count": self.actor_count,
            "training_start": self.training_start,
            "training_end": self.training_end,
            "training_sha256": self.training_sha256,
            "sklearn_version": self.sklearn_version,
            "python_version": self.python_version,
            "created_at": self.created_at,
        }


def train_isolation_forest(
    events: Iterable[SecurityEvent],
    config: IsolationForestConfig | None = None,
    training_sha256: str | None = None,
) -> IsolationForestModelBundle:
    """Train a fresh Isolation Forest on a baseline dataset.

    Events are processed chronologically, labels are ignored entirely (events
    are not filtered by ``is_anomaly``), and the resulting profile, estimator,
    and calibration are frozen into the returned bundle.
    """
    config = config or IsolationForestConfig()
    components = sklearn_components()
    extraction = extract_training_records(events)

    if extraction.training_row_count < MIN_ML_TRAINING_ROWS:
        raise DetectionInputError(
            f"insufficient training data: {extraction.training_row_count} eligible "
            f"training row(s) after cold-start exclusion, need at least "
            f"{MIN_ML_TRAINING_ROWS} (total events: {extraction.total_events})"
        )

    pipeline = build_pipeline(config)
    pipeline.fit(records_to_matrix(extraction.fit_records))
    training_scores = raw_anomaly_scores(pipeline, extraction.fit_records)

    return IsolationForestModelBundle(
        pipeline=pipeline,
        config=config,
        profile=extraction.profile,
        calibration=EmpiricalCalibration.from_raw_scores(
            training_scores, config.tail_start_quantile
        ),
        feature_schema_version=ML_FEATURE_SCHEMA_VERSION,
        model_format_version=MODEL_FORMAT_VERSION,
        training_event_count=extraction.total_events,
        training_row_count=extraction.training_row_count,
        skipped_cold_start_count=extraction.skipped_cold_start,
        actor_count=extraction.actor_count,
        training_start=extraction.training_start,
        training_end=extraction.training_end,
        training_sha256=training_sha256,
        request_count_median=extraction.request_count_median,
        bytes_transferred_median=extraction.bytes_transferred_median,
        hour_counts=dict(extraction.hour_counts),
        known_categories=known_categories_from_records(extraction.fit_records),
        sklearn_version=components["sklearn_version"],
        python_version=python_version(),
        created_at=datetime.now(timezone.utc).isoformat(),
    )


# --------------------------------------------------------------------------
# Explanations
# --------------------------------------------------------------------------


def build_primary_reason(percentile: float) -> str:
    """The single model explanation attached to an alerting result."""
    return (
        "Isolation Forest classified this event in the calibrated anomaly tail: "
        f"{percentile * 100:.1f}th percentile relative to the training baseline."
    )


def build_contextual_observations(
    features: EventFeatures,
    novelty: NoveltyFlags,
    bundle: IsolationForestModelBundle,
    limit: int = 3,
) -> tuple[str, ...]:
    """Up to ``limit`` deterministic contextual observations for one event.

    These are analyst-facing hints computed from the event's own novelty flags
    and simple comparisons against the training baseline. They are **not**
    feature importances, SHAP values, or any other exact model attribution —
    they help inspect an event without claiming to explain the ensemble.
    """
    candidates: list[tuple[bool, str]] = [
        (
            novelty.source_ip_unseen,
            "Contextual observation: source IP not previously observed for this "
            "actor in the training baseline.",
        ),
        (
            novelty.source_region_unseen,
            "Contextual observation: source region not previously observed for "
            "this actor in the training baseline.",
        ),
        (
            novelty.action_unseen,
            "Contextual observation: action not previously observed for this "
            "actor in the training baseline.",
        ),
        (
            novelty.resource_unseen,
            "Contextual observation: resource not previously observed for this "
            "actor in the training baseline.",
        ),
        (
            novelty.resource_type_unseen,
            "Contextual observation: resource type not previously observed for "
            "this actor in the training baseline.",
        ),
        (
            novelty.environment_unseen,
            "Contextual observation: environment not previously observed for "
            "this actor in the training baseline.",
        ),
        (
            features.request_count_5m
            >= OBSERVATION_MEDIAN_MULTIPLIER * max(bundle.request_count_median, 1.0),
            "Contextual observation: request_count_5m is unusually large relative "
            f"to the training median of {bundle.request_count_median:g}.",
        ),
        (
            bundle.bytes_transferred_median > 0
            and features.bytes_transferred
            >= OBSERVATION_MEDIAN_MULTIPLIER * bundle.bytes_transferred_median,
            "Contextual observation: bytes_transferred is unusually large relative "
            f"to the training median of {bundle.bytes_transferred_median:g}.",
        ),
        (
            features.auth_failures_15m > 0,
            "Contextual observation: authentication failures present in the "
            "preceding 15 minutes.",
        ),
        (
            bundle.hour_counts.get(features.hour, 0)
            < OBSERVATION_RARE_HOUR_SHARE * max(bundle.training_event_count, 1),
            f"Contextual observation: activity at hour {features.hour:02d}:00, "
            "which is rare in the training baseline.",
        ),
    ]
    selected = [text for matched, text in candidates if matched]
    return tuple(selected[:limit])


# --------------------------------------------------------------------------
# Inference engine
# --------------------------------------------------------------------------


class IsolationForestDetectionEngine:
    """Frozen holdout inference over a trained model bundle.

    Nothing is learned here: the profile, estimator, and calibration are read
    from the bundle and never updated. Because inference has no sequential
    state, events are scored as one batch after chronological ordering, and
    repeated ``process`` calls are trivially identical.
    """

    def __init__(
        self,
        bundle: IsolationForestModelBundle,
        alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
    ) -> None:
        self.alert_threshold = validate_threshold(alert_threshold)
        self.bundle = bundle

    def process(self, events: Iterable[SecurityEvent]) -> list[DetectionResult]:
        """Return one DetectionResult per event, in chronological order."""
        bundle = self.bundle
        ordered = stable_chronological_order(events)
        records = extract_inference_records(ordered, bundle.profile)
        scores = raw_anomaly_scores(bundle.pipeline, records)

        results: list[DetectionResult] = []
        for event, record, raw_score in zip(ordered, records, scores):
            percentile, risk_score = bundle.calibration.risk_for_raw_score(raw_score)
            features = EventFeatures.from_event(event)
            novelty = bundle.profile.novelty(features)

            if risk_score >= ISOLATION_FOREST_SIGNAL_THRESHOLD:
                matched_rules = (SIGNAL_ISOLATION_FOREST_OUTLIER,)
                reasons = (build_primary_reason(percentile),)
                observations = build_contextual_observations(features, novelty, bundle)
            else:
                matched_rules = ()
                reasons = ()
                observations = ()

            results.append(
                DetectionResult(
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                    actor_id=event.actor_id,
                    # Contextual metadata only: never read by the model.
                    incident_id=event.incident_id,
                    risk_score=risk_score,
                    severity=severity_for_score(risk_score),
                    matched_rules=matched_rules,
                    reasons=reasons,
                    action=event.action,
                    environment=event.environment,
                    resource_id=event.resource_id,
                    source_ip=event.source_ip,
                    source_region=event.source_region,
                    ml=MLScoreContext(
                        raw_anomaly_score=raw_score,
                        anomaly_percentile=percentile,
                        tail_start_quantile=bundle.calibration.tail_start_quantile,
                        model_feature_schema_version=bundle.feature_schema_version,
                        training_event_count=bundle.training_event_count,
                        training_row_count=bundle.training_row_count,
                        unknown_categorical_values=count_unknown_categories(
                            record, bundle.known_categories
                        ),
                        contextual_observations=observations,
                    ),
                )
            )
        return results

    def alerts(
        self,
        results: Iterable[DetectionResult],
        threshold: int | None = None,
    ) -> list[DetectionResult]:
        """Filter results down to those at or above the alert threshold."""
        effective = self.alert_threshold if threshold is None else threshold
        return select_alerts(results, effective)

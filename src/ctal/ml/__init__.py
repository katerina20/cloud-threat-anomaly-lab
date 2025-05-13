"""Optional Isolation Forest anomaly detection for CTAL.

This package keeps scikit-learn strictly optional: everything exported here is
standard-library only, and the model itself imports scikit-learn lazily inside
:mod:`ctal.ml.model` / :mod:`ctal.ml.persistence` the moment ML functionality
is actually used. A missing dependency produces a clear installation message
(:class:`MLDependencyError`), never an opaque import failure.

The leakage rules of the rest of CTAL apply unchanged: the model sees only the
:class:`~ctal.ml.features.MLFeatureRecord` projection, which structurally lacks
the ground-truth labels and every high-cardinality identifier, and nothing in
this package imports :mod:`ctal.evaluation`.
"""

from .calibration import (
    DEFAULT_TAIL_START_QUANTILE,
    EmpiricalCalibration,
    validate_tail_start_quantile,
)
from .errors import (
    ML_INSTALL_HINT,
    TRUSTED_ARTIFACT_WARNING,
    MLDependencyError,
    ModelArtifactError,
)
from .features import (
    CATEGORICAL_COLUMNS,
    ML_FEATURE_COLUMNS,
    ML_FEATURE_SCHEMA_VERSION,
    NOVELTY_COLUMNS,
    NUMERIC_COLUMNS,
    MLFeatureRecord,
    NoveltyFlags,
)
from .profile import (
    MIN_ML_ACTOR_HISTORY,
    BehavioralProfileStore,
    FrozenBehavioralProfile,
    TrainingExtraction,
    extract_inference_records,
    extract_training_records,
)

__all__ = [
    "BehavioralProfileStore",
    "CATEGORICAL_COLUMNS",
    "DEFAULT_TAIL_START_QUANTILE",
    "EmpiricalCalibration",
    "FrozenBehavioralProfile",
    "ML_FEATURE_COLUMNS",
    "ML_FEATURE_SCHEMA_VERSION",
    "ML_INSTALL_HINT",
    "MIN_ML_ACTOR_HISTORY",
    "MLDependencyError",
    "MLFeatureRecord",
    "ModelArtifactError",
    "NOVELTY_COLUMNS",
    "NUMERIC_COLUMNS",
    "NoveltyFlags",
    "TRUSTED_ARTIFACT_WARNING",
    "TrainingExtraction",
    "extract_inference_records",
    "extract_training_records",
    "validate_tail_start_quantile",
]

"""User-facing error types for the optional ML functionality.

Both errors subclass :class:`~ctal.detection.engine.DetectionInputError`, so the
CLI reports them as ordinary input problems without a stack trace.
"""

from __future__ import annotations

from ..detection.engine import DetectionInputError


#: Stated in CLI help and documentation wherever model artifacts are loaded.
TRUSTED_ARTIFACT_WARNING = (
    "Model artifacts use pickle-compatible serialization. "
    "Load only artifacts from trusted sources."
)

#: How to install the optional ML dependency stack.
ML_INSTALL_HINT = "pip install 'cloud-threat-anomaly-lab[ml]'"


class MLDependencyError(DetectionInputError):
    """Raised when ML functionality is requested but scikit-learn is absent."""


class ModelArtifactError(DetectionInputError):
    """Raised when a model artifact is missing, corrupted, or incompatible."""

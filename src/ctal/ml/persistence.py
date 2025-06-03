"""Model artifact persistence: joblib bundle plus human-readable metadata.

Security note: model artifacts use pickle-compatible serialization. Loading a
pickle executes code chosen by whoever produced the file, so **load only
artifacts from trusted sources**. Loading verifies the bundle type and both
version numbers, and every failure is reported as a readable error rather than
a stack trace — but no verification makes an untrusted pickle safe.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .errors import ML_INSTALL_HINT, MLDependencyError, ModelArtifactError
from .features import ML_FEATURE_SCHEMA_VERSION
from .model import MODEL_FORMAT_VERSION, IsolationForestModelBundle


def _joblib() -> Any:
    """Import joblib through the scikit-learn dependency stack, lazily."""
    try:
        import joblib
    except ImportError as exc:
        raise MLDependencyError(
            "Model persistence requires joblib (installed with scikit-learn). "
            f"Install the ML extra: {ML_INSTALL_HINT}"
        ) from exc
    return joblib


def sha256_of_file(path: Path) -> str:
    """SHA-256 hex digest of one file's bytes."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_metadata_path(model_path: Path) -> Path:
    """``models/x.joblib`` -> ``models/x-metadata.json``."""
    return model_path.with_name(f"{model_path.stem}-metadata.json")


def save_model_bundle(
    bundle: IsolationForestModelBundle,
    model_path: Path,
    metadata_path: Path | None = None,
) -> dict[str, Any]:
    """Persist the bundle and write its JSON metadata; return the metadata."""
    model_path.parent.mkdir(parents=True, exist_ok=True)
    _joblib().dump(bundle, model_path)

    metadata = bundle.metadata()
    if metadata_path is not None:
        metadata_path.parent.mkdir(parents=True, exist_ok=True)
        metadata_path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return metadata


def load_model_bundle(model_path: Path) -> IsolationForestModelBundle:
    """Load and verify a persisted model bundle.

    Model artifacts use pickle-compatible serialization; load only artifacts
    from trusted sources. Verification below catches accidents (wrong file,
    stale format, incompatible feature schema) — it is not a defense against a
    malicious artifact.
    """
    if not model_path.exists():
        raise ModelArtifactError(f"model file not found: {model_path}")

    joblib = _joblib()
    try:
        loaded = joblib.load(model_path)
    except MLDependencyError:
        raise
    except Exception as exc:
        raise ModelArtifactError(
            f"could not load model artifact {model_path}: the file is corrupted "
            f"or is not a CTAL model bundle ({type(exc).__name__}: {exc})"
        ) from exc

    if not isinstance(loaded, IsolationForestModelBundle):
        raise ModelArtifactError(
            f"{model_path} is not a CTAL Isolation Forest model bundle "
            f"(got {type(loaded).__name__})"
        )
    if loaded.model_format_version != MODEL_FORMAT_VERSION:
        raise ModelArtifactError(
            f"{model_path} uses model format version {loaded.model_format_version}, "
            f"but this version of CTAL requires {MODEL_FORMAT_VERSION}; retrain the model"
        )
    if loaded.feature_schema_version != ML_FEATURE_SCHEMA_VERSION:
        raise ModelArtifactError(
            f"{model_path} was trained with feature schema version "
            f"{loaded.feature_schema_version}, but this version of CTAL uses "
            f"{ML_FEATURE_SCHEMA_VERSION}; retrain the model"
        )
    return loaded

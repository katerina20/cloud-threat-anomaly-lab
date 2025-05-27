"""User-facing error types and shared notices for the dashboard.

Both errors subclass :class:`~ctal.detection.engine.DetectionInputError`, so
the CLI reports them as ordinary input problems without a stack trace.
"""

from __future__ import annotations

from ..detection.engine import DetectionInputError


#: How to install the optional UI dependency stack.
UI_INSTALL_HINT = "pip install 'cloud-threat-anomaly-lab[ui]'"

#: Repeated wherever a model artifact can be configured. Identical wording to
#: the ML package's warning.
TRUSTED_ARTIFACT_WARNING = (
    "Model artifacts use pickle-compatible serialization. "
    "Load only artifacts from trusted sources."
)

#: The dashboard's privacy notice, shown in the sidebar. Wording is deliberate:
#: CTAL does not *intentionally* persist uploads, but it cannot guarantee that
#: Streamlit itself never creates temporary runtime data.
PRIVACY_NOTICE_LINES: tuple[str, ...] = (
    "Analysis runs locally in this Streamlit process.",
    "CTAL does not send events to external AI services and makes no external "
    "network calls of its own.",
    "CTAL does not intentionally persist uploaded event content; uploads are "
    "processed in memory and discarded when the session ends.",
    "Do not upload credentials, secrets, personal data, employer data, or "
    "client data.",
    "The bundled demo dataset is entirely synthetic.",
)


class DashboardDependencyError(DetectionInputError):
    """Raised when the dashboard is requested but UI dependencies are absent."""


class DemoArtifactError(DetectionInputError):
    """Raised when committed demo artifacts are missing or unreadable."""

"""Local Streamlit investigation dashboard for CTAL.

The dashboard is a local analysis and demonstration tool, not a SIEM. This
package keeps the UI extra strictly optional: everything exported here is
standard-library plus CTAL core, and Streamlit/Plotly are imported only inside
:mod:`ctal.dashboard.app` and lazily inside :mod:`ctal.dashboard.charts` and
the launcher's subprocess. Detection logic, evaluation formulas, and JSONL
validation all live in the existing core packages and are only *called* from
here.
"""

from .errors import (
    PRIVACY_NOTICE_LINES,
    TRUSTED_ARTIFACT_WARNING,
    UI_INSTALL_HINT,
    DashboardDependencyError,
    DemoArtifactError,
)
from .models import (
    ALERT_TABLE_COLUMNS,
    METHOD_LABELS,
    METHOD_ORDER,
    AlertRow,
    AnalysisMethod,
    AnalysisView,
    DatasetSummary,
)

__all__ = [
    "ALERT_TABLE_COLUMNS",
    "AlertRow",
    "AnalysisMethod",
    "AnalysisView",
    "DashboardDependencyError",
    "DatasetSummary",
    "DemoArtifactError",
    "METHOD_LABELS",
    "METHOD_ORDER",
    "PRIVACY_NOTICE_LINES",
    "TRUSTED_ARTIFACT_WARNING",
    "UI_INSTALL_HINT",
]

"""Cloud Threat Anomaly Lab."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version as _installed_version

#: Distribution name as declared in pyproject.toml.
DISTRIBUTION_NAME = "cloud-threat-anomaly-lab"

#: Human-facing project name used in CLI banners and citation.
PROJECT_NAME = "Cloud Threat Anomaly Lab"

#: Authoritative fallback used only for a source checkout that was never
#: installed (e.g. running from ``src`` via ``PYTHONPATH``). The installed
#: package metadata below is preferred so there is a single source of truth for
#: a built distribution. A release test asserts this value matches pyproject,
#: CITATION.cff, and the changelog, so the two constants never drift silently.
_FALLBACK_VERSION = "0.1.0"

try:
    __version__ = _installed_version(DISTRIBUTION_NAME)
except PackageNotFoundError:  # running from a source tree without installation
    __version__ = _FALLBACK_VERSION

__all__ = ["DISTRIBUTION_NAME", "PROJECT_NAME", "__version__"]

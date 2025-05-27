"""CLI-to-Streamlit process launch for ``ctal dashboard``.

The launcher builds an explicit argument list (never ``shell=True``, so paths
with spaces are safe), passes dashboard configuration through environment
variables, and propagates the Streamlit process exit code.
"""

from __future__ import annotations

import os
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

from ..detection.engine import DetectionInputError
from .errors import UI_INSTALL_HINT, DashboardDependencyError


#: Environment variables the app reads at startup.
ENV_DEMO_MODE = "CTAL_DASHBOARD_DEMO"
ENV_MODEL_PATH = "CTAL_DASHBOARD_MODEL_PATH"
ENV_MAX_UPLOAD_MB = "CTAL_DASHBOARD_MAX_UPLOAD_MB"

DEFAULT_PORT = 8501
DEFAULT_ADDRESS = "localhost"
DEFAULT_MAX_UPLOAD_MB = 25


def app_path() -> Path:
    """Filesystem path of the Streamlit app script."""
    return Path(__file__).resolve().parent / "app.py"


def validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise DetectionInputError(f"port must be between 1 and 65535, got {port}")
    return port


def validate_max_upload_mb(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise DetectionInputError(f"max upload size must be at least 1 MB, got {value}")
    return value


def build_dashboard_command(
    port: int = DEFAULT_PORT,
    address: str = DEFAULT_ADDRESS,
    headless: bool = False,
    max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB,
) -> list[str]:
    """The exact argument list used to start Streamlit — no shell involved."""
    validate_port(port)
    validate_max_upload_mb(max_upload_mb)
    command = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path()),
        "--server.port",
        str(port),
        "--server.address",
        address,
        "--server.maxUploadSize",
        str(max_upload_mb),
        "--browser.gatherUsageStats",
        "false",
    ]
    if headless:
        command += ["--server.headless", "true"]
    return command


def build_dashboard_environment(
    demo: bool = False,
    model_path: Path | None = None,
    demo_root: Path | None = None,
    max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB,
) -> dict[str, str]:
    """Configuration handed to the app process via environment variables."""
    from .demo import DEMO_ROOT_ENV

    overrides: dict[str, str] = {ENV_MAX_UPLOAD_MB: str(validate_max_upload_mb(max_upload_mb))}
    if demo:
        overrides[ENV_DEMO_MODE] = "1"
    if model_path is not None:
        overrides[ENV_MODEL_PATH] = str(model_path)
    if demo_root is not None:
        overrides[DEMO_ROOT_ENV] = str(demo_root)
    return overrides


def ensure_ui_dependencies() -> None:
    """Fail with an installation hint when the UI extra is absent."""
    missing = [name for name in ("streamlit", "plotly") if find_spec(name) is None]
    if missing:
        raise DashboardDependencyError(
            f"the dashboard requires {' and '.join(missing)}. "
            f"Install dashboard dependencies with: {UI_INSTALL_HINT}"
        )


def launch_dashboard(
    demo: bool = False,
    model_path: Path | None = None,
    demo_root: Path | None = None,
    port: int = DEFAULT_PORT,
    address: str = DEFAULT_ADDRESS,
    headless: bool = False,
    max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB,
) -> int:
    """Start the dashboard and return the Streamlit process exit code."""
    ensure_ui_dependencies()
    if model_path is not None and not model_path.is_file():
        raise DetectionInputError(
            f"trusted model file not found: {model_path}. Model artifacts use "
            "pickle-compatible serialization; load only artifacts from trusted sources."
        )
    command = build_dashboard_command(
        port=port, address=address, headless=headless, max_upload_mb=max_upload_mb
    )
    environment = {
        **os.environ,
        **build_dashboard_environment(
            demo=demo,
            model_path=model_path,
            demo_root=demo_root,
            max_upload_mb=max_upload_mb,
        ),
    }
    completed = subprocess.run(command, env=environment)
    return completed.returncode

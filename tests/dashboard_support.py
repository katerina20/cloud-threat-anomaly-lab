"""Shared helpers for the dashboard test suites."""

from __future__ import annotations

import shutil
from importlib.util import find_spec
from pathlib import Path

from ctal.dashboard.models import AlertRow
from detection_support import timestamp


HAS_UI = find_spec("streamlit") is not None and find_spec("plotly") is not None
UI_REQUIRED = "streamlit/plotly are not installed; install the ui extra to run this test"

REPO_ROOT = Path(__file__).resolve().parent.parent


def make_alert_row(**overrides: object) -> AlertRow:
    """A benign alert row; override any field by keyword."""
    payload: dict[str, object] = {
        "event_id": "evt-row-001",
        "timestamp": timestamp(day=1, hour=10),
        "severity": "medium",
        "risk_score": 30,
        "actor_id": "user-001",
        "actor_type": "human",
        "action": "storage.object.read",
        "environment": "development",
        "resource_id": "bucket/dev-artifacts",
        "resource_type": "storage",
        "resource_sensitivity": "medium",
        "result": "success",
        "source_ip": "198.51.100.10",
        "source_region": "us-west",
        "matched": ("new_source_ip",),
        "reasons": ("Source IP not previously observed.",),
        "detector": "Rule-based",
        "incident_id": None,
    }
    payload.update(overrides)
    return AlertRow(**payload)  # type: ignore[arg-type]


def copy_demo_tree(destination: Path, skip: tuple[str, ...] = ()) -> Path:
    """Copy the committed demo artifacts into a temporary root."""
    from ctal.dashboard.demo import DEMO_ARTIFACTS

    for relative in DEMO_ARTIFACTS:
        if relative in skip:
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / relative, target)
    return destination

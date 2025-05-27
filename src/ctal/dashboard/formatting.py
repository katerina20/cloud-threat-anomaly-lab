"""Display-safe formatting helpers for the dashboard.

Byte and count formatting reuse the detection package's deterministic
formatters, so the UI and the alert explanations always agree.
"""

from __future__ import annotations

from ..detection.statistics import format_bytes, format_count

__all__ = [
    "format_bytes",
    "format_count",
    "format_int",
    "format_percent",
    "format_signals",
    "severity_badge",
]


def format_int(value: int) -> str:
    """Thousands-separated integer, locale-independent (e.g. ``1,234``)."""
    return f"{value:,}"


def format_percent(value: float) -> str:
    """``0.2857`` -> ``28.6%``. Assumes a finite 0-1 ratio."""
    return f"{value * 100:.1f}%"


def format_signals(matched: tuple[str, ...] | list[str]) -> str:
    """Joined signal ids for table cells; explicit empty state."""
    return ", ".join(matched) if matched else "—"


def severity_badge(severity: str) -> str:
    """Severity as explicit text — never color-only."""
    return severity.upper()

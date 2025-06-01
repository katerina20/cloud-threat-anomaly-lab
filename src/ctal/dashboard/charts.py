"""Plotly figure construction for the dashboard.

Plotly is imported lazily inside each function, so importing this module does
not require the UI extra. Every function accepts plain data structures,
handles empty input with an explicit empty state, orders equal values
deterministically, and rejects NaN and Infinity.

Severity is never communicated by color alone: severity names appear in trace
names, hover text, and axis labels alongside the fixed color mapping.
"""

from __future__ import annotations

from datetime import datetime
from math import isfinite
from typing import Any, Mapping, Sequence

from ..detection.models import SEVERITY_ORDER


#: Fixed, colorblind-considerate severity palette (Okabe-Ito derived). Text
#: labels always accompany these colors.
SEVERITY_COLORS: dict[str, str] = {
    "low": "#8C8C8C",
    "medium": "#E69F00",
    "high": "#D55E00",
    "critical": "#B2182B",
}

#: Marker color for unscored / non-alerting events on the timeline.
EVENT_COLOR = "#4477AA"


def _go() -> Any:
    try:
        import plotly.graph_objects as go
    except ImportError as exc:  # pragma: no cover - exercised via launcher path
        from .errors import UI_INSTALL_HINT, DashboardDependencyError

        raise DashboardDependencyError(
            f"charts require plotly. Install dashboard dependencies with: {UI_INSTALL_HINT}"
        ) from exc
    return go


def _require_finite(values: Sequence[float | int], label: str) -> None:
    for value in values:
        if not isfinite(value):
            raise ValueError(f"{label} contains a non-finite value: {value!r}")


def empty_figure(message: str) -> Any:
    """An explicit empty state instead of a blank or broken chart."""
    go = _go()
    figure = go.Figure()
    figure.add_annotation(
        text=message, showarrow=False, xref="paper", yref="paper", x=0.5, y=0.5
    )
    figure.update_xaxes(visible=False)
    figure.update_yaxes(visible=False)
    return figure


def severity_bar(counts: Mapping[str, int], title: str = "Alerts by severity") -> Any:
    """Severity distribution in fixed severity order, with text labels."""
    ordered = [(name, int(counts.get(name, 0))) for name in SEVERITY_ORDER]
    if not any(count for _, count in ordered):
        return empty_figure("No alerts at the current threshold.")
    go = _go()
    figure = go.Figure(
        go.Bar(
            x=[name for name, _ in ordered],
            y=[count for _, count in ordered],
            marker_color=[SEVERITY_COLORS[name] for name, _ in ordered],
            text=[f"{name}: {count}" for name, count in ordered],
            textposition="auto",
        )
    )
    figure.update_layout(
        title=title, xaxis_title="Severity", yaxis_title="Alerts", showlegend=False
    )
    return figure


def counts_bar(
    counts: Mapping[str, int],
    title: str,
    x_label: str,
    limit: int = 10,
) -> Any:
    """Top-N horizontal bar; ties broken by name for deterministic output."""
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]
    if not ordered:
        return empty_figure("No data to display.")
    go = _go()
    # Reverse so the largest value renders at the top of a horizontal bar.
    ordered = list(reversed(ordered))
    figure = go.Figure(
        go.Bar(
            x=[count for _, count in ordered],
            y=[name for name, _ in ordered],
            orientation="h",
            marker_color=EVENT_COLOR,
            text=[str(count) for _, count in ordered],
            textposition="auto",
        )
    )
    figure.update_layout(title=title, xaxis_title="Events", yaxis_title=x_label)
    return figure


def _hour_bucket(timestamp: str) -> str:
    moment = datetime.fromisoformat(timestamp)
    return moment.strftime("%Y-%m-%d %H:00")


def events_over_time(
    timestamps: Sequence[str],
    title: str = "Events over time",
    series_label: str = "Events",
) -> Any:
    """Hourly event volume as a line chart (UTC hour buckets)."""
    if not timestamps:
        return empty_figure("No events in the selected range.")
    buckets: dict[str, int] = {}
    for timestamp in timestamps:
        bucket = _hour_bucket(timestamp)
        buckets[bucket] = buckets.get(bucket, 0) + 1
    ordered = sorted(buckets.items())
    go = _go()
    figure = go.Figure(
        go.Scatter(
            x=[bucket for bucket, _ in ordered],
            y=[count for _, count in ordered],
            mode="lines+markers",
            name=series_label,
            line={"color": EVENT_COLOR},
        )
    )
    figure.update_layout(
        title=title, xaxis_title="Hour (UTC)", yaxis_title=series_label
    )
    return figure


def timeline_scatter(
    points: Sequence[tuple[str, int, str, str]],
    title: str = "Activity timeline",
) -> Any:
    """Chronological scatter of (timestamp, score, severity_class, hover_text).

    ``severity_class`` is ``"event"`` for non-alerting activity or a severity
    name for alerts. Each class is its own named trace, so severity is always
    stated in text as well as color.
    """
    if not points:
        return empty_figure("No activity in the selected range.")
    for _, score, _, _ in points:
        _require_finite([score], "timeline score")

    classes: list[tuple[str, str, str]] = [("event", "scored event (no alert)", EVENT_COLOR)]
    classes += [
        (name, f"{name} alert", SEVERITY_COLORS[name])
        for name in SEVERITY_ORDER
        if name != "low"
    ]
    go = _go()
    figure = go.Figure()
    for class_key, class_label, color in classes:
        # Stable timestamp-only sort: points sharing a timestamp keep the
        # caller's order, so arbitrary identifiers never reorder the timeline.
        selected = sorted(
            (point for point in points if point[2] == class_key),
            key=lambda point: datetime.fromisoformat(point[0]),
        )
        if not selected:
            continue
        figure.add_trace(
            go.Scatter(
                x=[timestamp for timestamp, _, _, _ in selected],
                y=[score for _, score, _, _ in selected],
                mode="markers",
                name=class_label,
                marker={
                    "color": color,
                    "size": 7 if class_key == "event" else 10,
                    "opacity": 0.55 if class_key == "event" else 0.95,
                },
                text=[hover for _, _, _, hover in selected],
                hovertemplate="%{text}<br>%{x}<br>risk score %{y}<extra></extra>",
            )
        )
    figure.update_layout(
        title=title,
        xaxis_title="Timestamp (UTC)",
        yaxis_title="Risk score",
        legend_title="Severity (also stated in hover text)",
    )
    return figure


def comparison_bar(
    metric_label: str,
    values: Mapping[str, float],
    percentage: bool = False,
) -> Any:
    """One metric compared across methods, in the given insertion order."""
    if not values:
        return empty_figure("No comparison data available.")
    _require_finite(list(values.values()), metric_label)
    go = _go()
    figure = go.Figure(
        go.Bar(
            x=list(values.keys()),
            y=[value * 100 if percentage else value for value in values.values()],
            marker_color=EVENT_COLOR,
            text=[
                f"{value * 100:.1f}%" if percentage else f"{value:g}"
                for value in values.values()
            ],
            textposition="auto",
        )
    )
    figure.update_layout(
        title=metric_label,
        yaxis_title=f"{metric_label} (%)" if percentage else metric_label,
        showlegend=False,
    )
    return figure


def ablation_trajectory(
    labels: Sequence[str],
    series: Mapping[str, Sequence[float]],
    title: str,
    y_label: str,
) -> Any:
    """Per-event trajectory lines (e.g. always vs risk-gated scores)."""
    if not labels or not series:
        return empty_figure("No trajectory data available.")
    for name, values in series.items():
        if len(values) != len(labels):
            raise ValueError(f"series {name!r} does not match the label count")
        _require_finite(list(values), name)
    go = _go()
    figure = go.Figure()
    for name in series:
        figure.add_trace(
            go.Scatter(
                x=list(labels),
                y=list(series[name]),
                mode="lines+markers",
                name=name,
            )
        )
    figure.update_layout(title=title, xaxis_title="Event", yaxis_title=y_label)
    return figure

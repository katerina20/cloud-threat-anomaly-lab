"""Streamlit page composition for the CTAL investigation dashboard.

This script is launched by ``ctal dashboard`` (via ``python -m streamlit run``)
and composes pages only: detector execution, filtering, formatting, chart
construction, demo loading, and exports all live in the sibling modules.

Configuration arrives through environment variables set by the launcher:
``CTAL_DASHBOARD_DEMO``, ``CTAL_DASHBOARD_MODEL_PATH``,
``CTAL_DASHBOARD_MAX_UPLOAD_MB``, and ``CTAL_DEMO_ROOT``.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping, Sequence

import streamlit as st

from ctal.dashboard import charts, exports
from ctal.dashboard.demo import DemoData, load_demo_data
from ctal.dashboard.errors import (
    PRIVACY_NOTICE_LINES,
    TRUSTED_ARTIFACT_WARNING,
    DemoArtifactError,
)
from ctal.dashboard.filters import (
    SORT_BY_SCORE,
    SORT_BY_TIMESTAMP,
    AlertFilters,
    EventFilters,
    filter_alerts,
    filter_events,
    sort_alerts,
)
from ctal.dashboard.formatting import (
    format_bytes,
    format_int,
    format_percent,
    format_signals,
    severity_badge,
)
from ctal.dashboard.models import (
    ALERT_TABLE_COLUMNS,
    METHOD_LABELS,
    METHOD_ORDER,
    AlertRow,
    AnalysisMethod,
    DatasetSummary,
)
from ctal.dashboard.service import (
    parse_uploaded_events,
    run_analysis,
    summarize_dataset,
    upload_fingerprint,
)
from ctal.detection.baseline_policy import DEFAULT_BASELINE_GATE_THRESHOLD
from ctal.detection.engine import DEFAULT_ALERT_THRESHOLD, DetectionInputError
from ctal.schema import SecurityEvent


CONTEXTUAL_OBSERVATION_NOTICE = (
    "Contextual observations are not exact Isolation Forest feature attribution."
)

_ALL = "All"


# --------------------------------------------------------------------------
# Configuration and cached resources
# --------------------------------------------------------------------------


def read_config() -> dict[str, Any]:
    return {
        "demo_default": os.environ.get("CTAL_DASHBOARD_DEMO") == "1",
        "model_path": os.environ.get("CTAL_DASHBOARD_MODEL_PATH") or None,
        "max_upload_mb": int(os.environ.get("CTAL_DASHBOARD_MAX_UPLOAD_MB", "25")),
    }


def get_demo_data() -> DemoData | None:
    if "demo_data" not in st.session_state:
        try:
            st.session_state["demo_data"] = load_demo_data()
        except DemoArtifactError as exc:
            st.session_state["demo_data"] = None
            st.session_state["demo_error"] = str(exc)
    return st.session_state["demo_data"]


def get_trusted_model(model_path: str) -> Any | None:
    """Load the server-local trusted model once per session."""
    cache = st.session_state.setdefault("trusted_models", {})
    if model_path not in cache:
        from ctal.dashboard.service import load_trusted_model

        try:
            cache[model_path] = load_trusted_model(Path(model_path))
        except DetectionInputError as exc:
            cache[model_path] = None
            st.session_state["model_error"] = str(exc)
    return cache[model_path]


def get_analysis(
    events: Sequence[SecurityEvent],
    fingerprint: str,
    method: AnalysisMethod,
    threshold: int,
    gate_threshold: int,
    model_bundle: Any | None,
    model_key: str | None,
):
    """Session-cached analysis: reruns only when its inputs change."""
    cache = st.session_state.setdefault("analyses", {})
    key = (
        fingerprint,
        method.value,
        threshold,
        gate_threshold if method.baseline_policy is not None else None,
        model_key if method is AnalysisMethod.ISOLATION_FOREST else None,
    )
    if key not in cache:
        cache[key] = run_analysis(
            events,
            method,
            alert_threshold=threshold,
            baseline_gate_threshold=gate_threshold,
            model_bundle=model_bundle,
        )
    return cache[key]


# --------------------------------------------------------------------------
# Shared render helpers
# --------------------------------------------------------------------------


def render_privacy_notice() -> None:
    with st.sidebar.expander("Privacy and local processing", expanded=False):
        for line in PRIVACY_NOTICE_LINES:
            st.markdown(f"- {line}")


def render_model_status(config: Mapping[str, Any]) -> Any | None:
    model_path = config["model_path"]
    st.sidebar.subheader("Trusted Isolation Forest model")
    if not model_path:
        st.sidebar.info(
            "No trusted model configured. Live Isolation Forest analysis is "
            "disabled: the dashboard never accepts a model upload from the "
            "browser. Configure a server-local artifact with --model or "
            "CTAL_DASHBOARD_MODEL_PATH."
        )
        return None
    bundle = get_trusted_model(model_path)
    if bundle is None:
        st.sidebar.error(st.session_state.get("model_error", "model could not be loaded"))
        return None
    st.sidebar.caption(f"Model: `{model_path}`")
    st.sidebar.warning(TRUSTED_ARTIFACT_WARNING)
    with st.sidebar.expander("Model metadata"):
        st.json(bundle.metadata())
    return bundle


def alert_table_payload(rows: Sequence[AlertRow]) -> list[dict[str, Any]]:
    """Display-safe table rows in the fixed column order."""
    table = []
    for row in rows:
        payload = row.to_dict()
        table.append(
            {
                column: (
                    format_signals(payload[column])
                    if column == "matched"
                    else severity_badge(payload[column])
                    if column == "severity"
                    else "" if payload[column] is None else payload[column]
                )
                for column in ALERT_TABLE_COLUMNS
            }
        )
    return table


def unique_values(rows: Sequence[AlertRow], attribute: str) -> list[str]:
    return sorted({getattr(row, attribute) for row in rows if getattr(row, attribute)})


def render_overview(
    events: Sequence[SecurityEvent],
    dataset_summary: DatasetSummary,
    rows: Sequence[AlertRow],
    detector_label: str,
    threshold: int,
    gate_threshold: int | None,
    model_metadata: Mapping[str, Any] | None,
) -> None:
    st.subheader("Overview")
    severity_counts: dict[str, int] = {}
    for row in rows:
        severity_counts[row.severity] = severity_counts.get(row.severity, 0) + 1
    production_events = dataset_summary.environment_counts.get("production", 0)
    critical_events = dataset_summary.sensitivity_counts.get("critical", 0)

    first = st.columns(4)
    first[0].metric("Total events", format_int(dataset_summary.event_count))
    first[1].metric(f"Alerts (threshold {threshold})", format_int(len(rows)))
    first[2].metric(
        "High and critical alerts",
        format_int(severity_counts.get("high", 0) + severity_counts.get("critical", 0)),
    )
    first[3].metric("Unique actors", format_int(dataset_summary.actor_count))

    second = st.columns(4)
    second[0].metric("Source regions", format_int(len(dataset_summary.source_region_counts)))
    second[1].metric("Production events", format_int(production_events))
    second[2].metric("Critical-resource events", format_int(critical_events))
    second[3].metric("Total transferred", format_bytes(dataset_summary.total_bytes_transferred))

    st.caption(
        f"Detector: {detector_label} — alert threshold {threshold}"
        + (f" — baseline gate threshold {gate_threshold}" if gate_threshold is not None else "")
        + (
            f" — time range {dataset_summary.start_timestamp} to "
            f"{dataset_summary.end_timestamp} (UTC)"
            if dataset_summary.start_timestamp
            else ""
        )
    )
    if model_metadata is not None:
        with st.expander("Trusted model metadata"):
            st.json(dict(model_metadata))

    left, right = st.columns(2)
    left.plotly_chart(
        charts.severity_bar(severity_counts), use_container_width=True, key=f"ov-sev-{detector_label}"
    )
    right.plotly_chart(
        charts.events_over_time([event.timestamp for event in events]),
        use_container_width=True,
        key=f"ov-events-{detector_label}",
    )
    left.plotly_chart(
        charts.events_over_time(
            [row.timestamp for row in rows], "Alerts over time", "Alerts"
        ),
        use_container_width=True,
        key=f"ov-alerts-{detector_label}",
    )
    right.plotly_chart(
        charts.counts_bar(
            dataset_summary.environment_counts, "Events by environment", "Environment"
        ),
        use_container_width=True,
        key=f"ov-env-{detector_label}",
    )
    left.plotly_chart(
        charts.counts_bar(dataset_summary.action_counts, "Top actions", "Action"),
        use_container_width=True,
        key=f"ov-actions-{detector_label}",
    )
    alert_actors: dict[str, int] = {}
    for row in rows:
        alert_actors[row.actor_id] = alert_actors.get(row.actor_id, 0) + 1
    right.plotly_chart(
        charts.counts_bar(alert_actors, "Top affected actors (by alerts)", "Actor"),
        use_container_width=True,
        key=f"ov-actors-{detector_label}",
    )
    left.plotly_chart(
        charts.counts_bar(
            dataset_summary.resource_type_counts, "Top resource types", "Resource type"
        ),
        use_container_width=True,
        key=f"ov-resources-{detector_label}",
    )

    st.download_button(
        "Download dataset summary (JSON)",
        data=exports.dataset_summary_to_json(dataset_summary),
        file_name="ctal-dataset-summary.json",
        mime="application/json",
        key=f"dl-dataset-{detector_label}",
    )


def render_alert_detail(row: AlertRow, events_by_id: Mapping[str, SecurityEvent]) -> None:
    st.markdown(f"**{row.timestamp}** — `{row.actor_id}` — {severity_badge(row.severity)} "
                f"(risk score {row.risk_score}) — detector: {row.detector}")
    context = st.columns(3)
    context[0].markdown(
        f"- Action: `{row.action}`\n- Resource: `{row.resource_id}`\n"
        f"- Resource type: `{row.resource_type}`\n- Sensitivity: `{row.resource_sensitivity}`"
    )
    context[1].markdown(
        f"- Environment: `{row.environment}`\n- Result: `{row.result}`\n"
        f"- Actor type: `{row.actor_type}`"
    )
    context[2].markdown(
        f"- Source IP: `{row.source_ip}`\n- Source region: `{row.source_region}`\n"
        f"- Incident ID (synthetic evaluation context only): `{row.incident_id or '—'}`"
    )

    st.markdown("**Matched rules / signals**: " + format_signals(row.matched))
    if row.detector == METHOD_LABELS[AnalysisMethod.ISOLATION_FOREST]:
        for reason in row.reasons:
            st.markdown(f"- Model percentile explanation: {reason}")
        ml_context = row.detail.get("ml", {})
        observations = ml_context.get("contextual_observations", []) if ml_context else []
        if observations:
            st.markdown("**Contextual observations** (separate from the model score):")
            for observation in observations:
                st.markdown(f"- {observation}")
        st.info(CONTEXTUAL_OBSERVATION_NOTICE)
    else:
        for reason in row.reasons:
            st.markdown(f"- {reason}")

    signals = row.detail.get("signals")
    if signals:
        st.markdown("**Statistical signal context**")
        st.table(signals)
    if "baseline_updated" in row.detail:
        st.markdown(
            "**Baseline update diagnostics**: "
            f"policy `{row.detail.get('baseline_update_policy')}`, "
            f"gate threshold {row.detail.get('baseline_gate_threshold')}, "
            f"updated: {row.detail.get('baseline_updated')} — "
            f"{row.detail.get('baseline_update_reason')}"
        )
    ml_context = row.detail.get("ml")
    if ml_context:
        with st.expander("Machine-readable ML context"):
            st.json(ml_context)

    source_event = events_by_id.get(row.event_id)
    with st.expander("Source event JSON"):
        if source_event is not None:
            st.json(source_event.to_dict())
        else:
            st.write("Source event is not available in this view.")


def render_alerts(
    rows: Sequence[AlertRow],
    events_by_id: Mapping[str, SecurityEvent],
    summary: Mapping[str, Any],
    key_prefix: str,
) -> None:
    st.subheader("Alerts")
    if not rows:
        st.info("No alerts at the current threshold. Lower the threshold or switch detector.")
        return

    with st.expander("Filters", expanded=False):
        first = st.columns(4)
        minimum_severity = first[0].selectbox(
            "Minimum severity", [_ALL, "medium", "high", "critical"], key=f"{key_prefix}-sev"
        )
        score_range = first[1].slider("Score range", 0, 100, (0, 100), key=f"{key_prefix}-score")
        actor = first[2].selectbox(
            "Actor", [_ALL, *unique_values(rows, "actor_id")], key=f"{key_prefix}-actor"
        )
        action = first[3].selectbox(
            "Action", [_ALL, *unique_values(rows, "action")], key=f"{key_prefix}-action"
        )
        second = st.columns(4)
        environment = second[0].selectbox(
            "Environment", [_ALL, *unique_values(rows, "environment")], key=f"{key_prefix}-env"
        )
        resource_type = second[1].selectbox(
            "Resource type",
            [_ALL, *unique_values(rows, "resource_type")],
            key=f"{key_prefix}-rtype",
        )
        sensitivity = second[2].selectbox(
            "Resource sensitivity",
            [_ALL, *unique_values(rows, "resource_sensitivity")],
            key=f"{key_prefix}-sens",
        )
        result = second[3].selectbox(
            "Result", [_ALL, *unique_values(rows, "result")], key=f"{key_prefix}-result"
        )
        third = st.columns(4)
        region = third[0].selectbox(
            "Source region",
            [_ALL, *unique_values(rows, "source_region")],
            key=f"{key_prefix}-region",
        )
        signals = sorted({signal for row in rows for signal in row.matched})
        signal = third[1].selectbox(
            "Matched rule / signal", [_ALL, *signals], key=f"{key_prefix}-signal"
        )
        timestamps = sorted({row.timestamp for row in rows})
        time_range = third[2].select_slider(
            "Time range (UTC)",
            options=timestamps,
            value=(timestamps[0], timestamps[-1]),
            key=f"{key_prefix}-time",
        )
        sort_field = third[3].selectbox(
            "Sort by",
            [SORT_BY_TIMESTAMP, SORT_BY_SCORE],
            key=f"{key_prefix}-sortfield",
        )
        descending = third[3].checkbox("Descending", value=False, key=f"{key_prefix}-desc")

    filters = AlertFilters(
        minimum_severity=None if minimum_severity == _ALL else minimum_severity,
        minimum_score=score_range[0],
        maximum_score=score_range[1],
        actor_id=None if actor == _ALL else actor,
        action=None if action == _ALL else action,
        environment=None if environment == _ALL else environment,
        resource_type=None if resource_type == _ALL else resource_type,
        resource_sensitivity=None if sensitivity == _ALL else sensitivity,
        result=None if result == _ALL else result,
        source_region=None if region == _ALL else region,
        matched_signal=None if signal == _ALL else signal,
        start_timestamp=time_range[0],
        end_timestamp=time_range[1],
    )
    filtered = sort_alerts(filter_alerts(rows, filters), by=sort_field, descending=descending)

    if not filtered:
        st.info("No alerts match the current filters.")
        return
    st.caption(f"{len(filtered)} of {len(rows)} alerts match the current filters.")
    st.dataframe(alert_table_payload(filtered), use_container_width=True, hide_index=True)

    downloads = st.columns(3)
    downloads[0].download_button(
        "Download filtered alerts (JSONL)",
        data=exports.alerts_to_jsonl(filtered),
        file_name="ctal-alerts.jsonl",
        mime="application/jsonl",
        key=f"{key_prefix}-dl-jsonl",
    )
    downloads[1].download_button(
        "Download filtered alerts (CSV)",
        data=exports.alerts_to_csv(filtered),
        file_name="ctal-alerts.csv",
        mime="text/csv",
        key=f"{key_prefix}-dl-csv",
    )
    downloads[2].download_button(
        "Download detection summary (JSON)",
        data=exports.summary_to_json(summary),
        file_name="ctal-detection-summary.json",
        mime="application/json",
        key=f"{key_prefix}-dl-summary",
    )

    st.markdown("#### Alert detail")
    labels = [
        f"{row.timestamp} — {row.actor_id} — {severity_badge(row.severity)} ({row.risk_score})"
        f" — {row.event_id}"
        for row in filtered
    ]
    selected = st.selectbox("Select an alert", labels, key=f"{key_prefix}-detail")
    render_alert_detail(filtered[labels.index(selected)], events_by_id)


def render_timeline(
    events: Sequence[SecurityEvent],
    rows: Sequence[AlertRow],
    key_prefix: str,
    allow_incident_grouping: bool,
) -> None:
    st.subheader("Activity Timeline")
    if not events:
        st.info("No events to display.")
        return

    controls = st.columns(5)
    actor = controls[0].selectbox(
        "Actor", [_ALL, *sorted({event.actor_id for event in events})], key=f"{key_prefix}-tl-actor"
    )
    environment = controls[1].selectbox(
        "Environment",
        [_ALL, *sorted({event.environment for event in events})],
        key=f"{key_prefix}-tl-env",
    )
    resource_type = controls[2].selectbox(
        "Resource type",
        [_ALL, *sorted({event.resource_type for event in events})],
        key=f"{key_prefix}-tl-rtype",
    )
    action = controls[3].selectbox(
        "Action", [_ALL, *sorted({event.action for event in events})], key=f"{key_prefix}-tl-action"
    )
    alerts_only = controls[4].checkbox("Alerts only", value=False, key=f"{key_prefix}-tl-alerts")

    timestamps = sorted({event.timestamp for event in events})
    time_range = st.select_slider(
        "Time range (UTC)",
        options=timestamps,
        value=(timestamps[0], timestamps[-1]),
        key=f"{key_prefix}-tl-time",
    )

    selected_events = filter_events(
        events,
        EventFilters(
            actor_id=None if actor == _ALL else actor,
            environment=None if environment == _ALL else environment,
            resource_type=None if resource_type == _ALL else resource_type,
            action=None if action == _ALL else action,
            start_timestamp=time_range[0],
            end_timestamp=time_range[1],
        ),
    )
    selected_ids = {event.event_id for event in selected_events}
    visible_rows = [row for row in rows if row.event_id in selected_ids]
    alert_ids = {row.event_id for row in visible_rows}

    points: list[tuple[str, int, str, str]] = [
        (
            row.timestamp,
            row.risk_score,
            row.severity,
            f"{row.actor_id} — {row.action} — {severity_badge(row.severity)}",
        )
        for row in visible_rows
    ]
    if not alerts_only:
        points += [
            (
                event.timestamp,
                0,
                "event",
                f"{event.actor_id} — {event.action} — no alert",
            )
            for event in selected_events
            if event.event_id not in alert_ids
        ]
    st.plotly_chart(
        charts.timeline_scatter(points), use_container_width=True, key=f"{key_prefix}-tl-chart"
    )
    st.caption(
        "Alert markers use both color and the severity stated in the legend and "
        "hover text. Non-alerting events are drawn at risk score 0."
    )

    if allow_incident_grouping:
        if st.checkbox(
            "Group by synthetic evaluation incident context",
            value=False,
            key=f"{key_prefix}-tl-incidents",
        ):
            st.caption(
                "Synthetic evaluation incident context: incident IDs come from the "
                "synthetic dataset's ground truth, not from any detector."
            )
            incidents: dict[str, list[SecurityEvent]] = {}
            for event in selected_events:
                if event.incident_id:
                    incidents.setdefault(event.incident_id, []).append(event)
            if not incidents:
                st.info("No synthetic incident context in the selected range.")
            else:
                st.table(
                    [
                        {
                            "incident_id": incident_id,
                            "events": len(members),
                            "actors": ", ".join(sorted({m.actor_id for m in members})),
                            "first_event": min(m.timestamp for m in members),
                            "last_event": max(m.timestamp for m in members),
                        }
                        for incident_id, members in sorted(incidents.items())
                    ]
                )


def render_methodology(limitations: Sequence[str] | None) -> None:
    st.subheader("Methodology and Limitations")
    st.markdown(
        "- **Rule-based**: transparent weighted rules over categorical behavior; "
        "see `docs/detection-methodology.md`.\n"
        "- **Statistical**: robust median/MAD outlier scoring of request velocity "
        "and transfer volume against each actor's own history, with configurable "
        "baseline update policies; see `docs/statistical-detection-methodology.md`.\n"
        "- **Isolation Forest**: unsupervised global outlier detection trained on a "
        "separate baseline with frozen holdout inference; see "
        "`docs/isolation-forest-methodology.md`."
    )
    st.info(CONTEXTUAL_OBSERVATION_NOTICE)
    st.warning(TRUSTED_ARTIFACT_WARNING)
    st.markdown("**Privacy**")
    for line in PRIVACY_NOTICE_LINES:
        st.markdown(f"- {line}")
    if limitations:
        st.markdown("**Known limitations (from the committed benchmark report)**")
        for item in limitations:
            st.markdown(f"- {item}")
    st.caption(
        "CTAL is a local analysis and demonstration tool, not a complete SIEM. "
        "All benchmark figures describe synthetic data only."
    )


# --------------------------------------------------------------------------
# Demo mode
# --------------------------------------------------------------------------


def render_demo_comparison(report: Mapping[str, Any]) -> None:
    st.subheader("Detector Comparison — committed holdout benchmark")
    st.caption(
        "Source: reports/demo-ml-benchmark.json. The Isolation Forest was trained "
        "on a separate normal-only baseline generated with a different seed and "
        "population — a cross-population synthetic holdout with real distribution "
        "shift."
    )
    detectors = report["detectors"]
    method_keys = list(report["configuration"]["detectors"])
    labels = {method.value: method.label for method in METHOD_ORDER}

    table = []
    for key in method_keys:
        block = detectors[key]
        event_level = block["event_level"]
        table.append(
            {
                "method": labels.get(key, key),
                "alerts": block["alert_summary"]["total_alerts"],
                "true_positives": event_level["true_positives"],
                "false_positives": event_level["false_positives"],
                "false_negatives": event_level["false_negatives"],
                "precision": format_percent(event_level["precision"]),
                "event_recall": format_percent(event_level["recall"]),
                "f1": f"{event_level['f1_score']:.4f}",
                "false_positive_rate": format_percent(event_level["false_positive_rate"]),
                "incident_recall": format_percent(block["incident_level"]["incident_recall"]),
                "scenario_recall": format_percent(block["scenario_level"]["scenario_recall"]),
            }
        )
    st.dataframe(table, use_container_width=True, hide_index=True)

    left, right = st.columns(2)
    left.plotly_chart(
        charts.comparison_bar(
            "Event recall",
            {labels.get(k, k): detectors[k]["event_level"]["recall"] for k in method_keys},
            percentage=True,
        ),
        use_container_width=True,
        key="cmp-recall",
    )
    right.plotly_chart(
        charts.comparison_bar(
            "Precision",
            {labels.get(k, k): detectors[k]["event_level"]["precision"] for k in method_keys},
            percentage=True,
        ),
        use_container_width=True,
        key="cmp-precision",
    )

    st.markdown(
        "**Reading this benchmark:** the Isolation Forest matched rule-based "
        "*event-level* recall in the committed demo, but did **not** match "
        "rule-based incident or scenario recall, and its precision was "
        "substantially lower under the cross-population synthetic holdout "
        "distribution shift. The methods answer different questions; none of "
        "them is generally inferior or superior."
    )

    st.markdown("#### Scenario comparison")
    scenario_rows = []
    for scenario, per_method in report["scenario_comparison"].items():
        row: dict[str, Any] = {"scenario": scenario}
        for key in method_keys:
            entry = per_method[key]
            detected = "yes" if entry["detected"] else "no"
            row[labels.get(key, key)] = (
                f"{detected} ({entry['alerted_events']}/{entry['total_events']}, "
                f"max {entry['maximum_score']})"
            )
        scenario_rows.append(row)
    st.dataframe(scenario_rows, use_container_width=True, hide_index=True)

    with st.expander("Benchmark limitations (from the committed report)"):
        for item in report["limitations"]:
            st.markdown(f"- {item}")


def render_demo_ablation(report: Mapping[str, Any]) -> None:
    st.subheader("Baseline Ablation — committed policy comparison")
    st.caption("Source: reports/demo-baseline-ablation.json.")
    policies = report["policies"]
    comparison = report["comparison"]

    table = []
    for policy_key, label in (("always", "Always"), ("risk_gated", "Risk-gated")):
        block = policies[policy_key]
        event_level = block["event_level"]
        updates = block["baseline_updates"]
        table.append(
            {
                "policy": label,
                "alerts": block["alert_summary"]["total_alerts"],
                "true_positives": event_level["true_positives"],
                "false_positives": event_level["false_positives"],
                "event_recall": format_percent(event_level["recall"]),
                "baseline_updates_applied": updates["baseline_updates_applied"],
                "baseline_updates_skipped": updates["baseline_updates_skipped"],
            }
        )
    st.dataframe(table, use_container_width=True, hide_index=True)

    for scenario, block in report["score_trajectories"].items():
        indicators = block.get("contamination_indicators")
        if not indicators:
            continue
        entries = block["events"]
        labels = [f"event {index + 1}" for index in range(len(entries))]
        st.markdown(f"#### Score trajectory — `{scenario}`")
        left, right = st.columns(2)
        left.plotly_chart(
            charts.ablation_trajectory(
                labels,
                {
                    "Always policy score": [e["always_policy_score"] for e in entries],
                    "Risk-gated policy score": [e["risk_gated_policy_score"] for e in entries],
                },
                f"{scenario}: risk score per event",
                "Risk score",
            ),
            use_container_width=True,
            key=f"abl-score-{scenario}",
        )
        transfer_signal = "statistical_data_transfer_outlier"
        always_z = [e["always_policy_robust_z"].get(transfer_signal) for e in entries]
        gated_z = [e["risk_gated_policy_robust_z"].get(transfer_signal) for e in entries]
        if all(value is not None for value in always_z + gated_z):
            right.plotly_chart(
                charts.ablation_trajectory(
                    labels,
                    {
                        "Always robust z (transfer)": always_z,
                        "Risk-gated robust z (transfer)": gated_z,
                    },
                    f"{scenario}: transfer robust z per event",
                    "Robust z",
                ),
                use_container_width=True,
                key=f"abl-z-{scenario}",
            )
        st.markdown("**Contamination indicators** (diagnostic, not proof)")
        st.dataframe(
            [
                {"policy": policy_label, **indicators[policy_key]}
                for policy_key, policy_label in (("always", "Always"), ("risk_gated", "Risk-gated"))
            ],
            use_container_width=True,
            hide_index=True,
        )
        always_scores = ", ".join(str(e["always_policy_score"]) for e in entries)
        gated_scores = ", ".join(str(e["risk_gated_policy_score"]) for e in entries)
        st.markdown(
            f"Observed demo trajectories — always policy: {always_scores}; "
            f"risk-gated policy: {gated_scores}."
        )

    st.markdown(
        "**Reading this ablation:** aggregate detection metrics remained identical "
        f"(every comparison difference is {comparison['true_positives']:+d} true "
        f"positives and {comparison['false_positives']:+d} false positives). "
        "Risk-gating changed score *stability*, not which demo events crossed the "
        "alert threshold. The reduced score decay is consistent with reduced "
        "baseline contamination; it does not establish production effectiveness."
    )
    with st.expander("Ablation limitations (from the committed report)"):
        for item in report["limitations"]:
            st.markdown(f"- {item}")


def render_demo_mode() -> None:
    demo = get_demo_data()
    if demo is None:
        st.error(st.session_state.get("demo_error", "demo artifacts unavailable"))
        st.stop()
        return

    st.sidebar.subheader("Demo detector")
    method = st.sidebar.radio(
        "Committed results to explore",
        METHOD_ORDER,
        format_func=lambda item: item.label,
        key="demo-method",
    )
    st.sidebar.caption(
        "Demo mode presents the committed precomputed reports at alert "
        "threshold 25. The Isolation Forest results were precomputed, so no "
        "binary model artifact is required."
    )

    rows = demo.alert_rows[method]
    summary = demo.summaries[method]
    events_by_id = {event.event_id: event for event in demo.events}
    dataset_summary = summarize_dataset(demo.events)
    threshold = int(summary.get("alert_threshold", DEFAULT_ALERT_THRESHOLD))
    gate = summary.get("baseline_gate_threshold")

    tabs = st.tabs(
        [
            "Overview",
            "Alerts",
            "Activity Timeline",
            "Detector Comparison",
            "Baseline Ablation",
            "Methodology and Limitations",
        ]
    )
    with tabs[0]:
        render_overview(
            demo.events, dataset_summary, rows, method.label, threshold,
            int(gate) if isinstance(gate, int) else None, None,
        )
    with tabs[1]:
        render_alerts(rows, events_by_id, summary, key_prefix=f"demo-{method.value}")
    with tabs[2]:
        render_timeline(
            demo.events, rows, key_prefix=f"demo-{method.value}", allow_incident_grouping=True
        )
    with tabs[3]:
        render_demo_comparison(demo.ml_benchmark_report)
    with tabs[4]:
        render_demo_ablation(demo.ablation_report)
    with tabs[5]:
        render_methodology(list(demo.ml_benchmark_report["limitations"]))


# --------------------------------------------------------------------------
# Analyze mode
# --------------------------------------------------------------------------


def render_analyze_comparison(
    events: Sequence[SecurityEvent],
    fingerprint: str,
    threshold: int,
    gate_threshold: int,
    model_bundle: Any | None,
    model_key: str | None,
) -> None:
    st.subheader("Detector Comparison — operational, unlabeled")
    st.caption(
        "Uploaded events carry no trusted ground truth, so precision, recall, F1, "
        "and false-positive counts are not calculated. This compares operational "
        "output only: alert counts, severity distributions, and score ranges."
    )
    methods = [m for m in METHOD_ORDER if m is not AnalysisMethod.ISOLATION_FOREST]
    if model_bundle is not None:
        methods.append(AnalysisMethod.ISOLATION_FOREST)
    else:
        st.info(
            "Isolation Forest is excluded: no trusted server-local model is configured."
        )

    table = []
    alert_counts: dict[str, int] = {}
    for method in methods:
        view = get_analysis(
            events, fingerprint, method, threshold, gate_threshold, model_bundle, model_key
        )
        severity_counts: dict[str, int] = {}
        for row in view.alert_rows:
            severity_counts[row.severity] = severity_counts.get(row.severity, 0) + 1
        scores = [row.risk_score for row in view.alert_rows]
        table.append(
            {
                "method": method.label,
                "alerts": view.total_alerts,
                "medium": severity_counts.get("medium", 0),
                "high": severity_counts.get("high", 0),
                "critical": severity_counts.get("critical", 0),
                "max_score": max(scores) if scores else 0,
                "average_alert_score": view.summary.get("average_alert_score", 0),
            }
        )
        alert_counts[method.label] = view.total_alerts
    st.dataframe(table, use_container_width=True, hide_index=True)
    st.plotly_chart(
        charts.comparison_bar("Alerts by method", alert_counts),
        use_container_width=True,
        key="an-cmp-alerts",
    )


def render_analyze_mode(config: Mapping[str, Any], model_bundle: Any | None) -> None:
    st.sidebar.subheader("Upload")
    uploaded = st.sidebar.file_uploader(
        "SecurityEvent JSONL file",
        type=["jsonl", "json"],
        accept_multiple_files=False,
        help=(
            "Validated in memory against the SecurityEvent schema; not written "
            f"to disk. Size limit: {config['max_upload_mb']} MB."
        ),
        key="upload-jsonl",
    )
    if uploaded is None:
        st.info(
            "Upload a SecurityEvent JSONL file in the sidebar to analyze it, or "
            "switch to demo mode. Generate a synthetic example with: "
            "`ctal generate --users 10 --days 3 --seed 7 --out example.jsonl`"
        )
        return

    data = uploaded.getvalue()
    fingerprint = upload_fingerprint(data)
    parsed_cache = st.session_state.setdefault("uploads", {})
    if fingerprint not in parsed_cache:
        try:
            parsed_cache[fingerprint] = parse_uploaded_events(
                data, max_upload_mb=config["max_upload_mb"], source=uploaded.name
            )
        except DetectionInputError as exc:
            parsed_cache[fingerprint] = None
            st.session_state["upload_error"] = str(exc)
    events = parsed_cache[fingerprint]
    if events is None:
        st.error(
            f"Upload rejected: {st.session_state.get('upload_error', 'invalid file')}. "
            "Fix the reported line and upload again."
        )
        return

    st.sidebar.subheader("Detector")
    available = [m for m in METHOD_ORDER if m is not AnalysisMethod.ISOLATION_FOREST]
    if model_bundle is not None:
        available.append(AnalysisMethod.ISOLATION_FOREST)
    method = st.sidebar.radio(
        "Analysis method",
        available,
        format_func=lambda item: item.label,
        key="analyze-method",
    )
    threshold = st.sidebar.slider(
        "Alert threshold", 0, 100, DEFAULT_ALERT_THRESHOLD, key="analyze-threshold"
    )
    gate_threshold = DEFAULT_BASELINE_GATE_THRESHOLD
    if method is AnalysisMethod.STATISTICAL_RISK_GATED:
        gate_threshold = st.sidebar.slider(
            "Baseline gate threshold",
            0,
            100,
            DEFAULT_BASELINE_GATE_THRESHOLD,
            key="analyze-gate",
            help=(
                "Events scoring at or above this value are withheld from the "
                "statistical baseline. Separate from the alert threshold."
            ),
        )

    model_key = config["model_path"] if model_bundle is not None else None
    try:
        view = get_analysis(
            events, fingerprint, method, threshold, gate_threshold, model_bundle, model_key
        )
    except DetectionInputError as exc:
        st.error(str(exc))
        return

    events_by_id = {event.event_id: event for event in events}
    tabs = st.tabs(
        [
            "Overview",
            "Alerts",
            "Activity Timeline",
            "Detector Comparison",
            "Baseline Ablation",
            "Methodology and Limitations",
        ]
    )
    with tabs[0]:
        render_overview(
            events,
            view.dataset_summary,
            view.alert_rows,
            method.label,
            threshold,
            view.baseline_gate_threshold,
            view.model_metadata,
        )
    with tabs[1]:
        render_alerts(
            view.alert_rows, events_by_id, view.summary, key_prefix=f"an-{method.value}"
        )
    with tabs[2]:
        render_timeline(
            events, view.alert_rows, key_prefix=f"an-{method.value}",
            allow_incident_grouping=False,
        )
    with tabs[3]:
        render_analyze_comparison(
            events, fingerprint, threshold, gate_threshold, model_bundle, model_key
        )
    with tabs[4]:
        st.subheader("Baseline Ablation")
        st.info(
            "The baseline-policy ablation visualization uses the committed demo "
            "report and is available in demo mode. To run the ablation on your "
            "own file, use: `ctal ablation --input <events.jsonl> --out "
            "ablation.json --markdown ablation.md`."
        )
    with tabs[5]:
        render_methodology(None)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def main() -> None:
    st.set_page_config(page_title="CTAL Investigation Dashboard", layout="wide")
    config = read_config()

    st.title("CTAL Investigation Dashboard")
    st.caption(
        "Local exploration of synthetic cloud-security events, alerts, and "
        "detector benchmarks. A demonstration tool, not a SIEM."
    )

    st.sidebar.header("Mode")
    mode = st.sidebar.radio(
        "Data source",
        ["Demo (committed synthetic artifacts)", "Analyze an uploaded JSONL file"],
        index=0 if config["demo_default"] else 1,
        key="mode",
    )
    render_privacy_notice()
    model_bundle = render_model_status(config)

    if mode.startswith("Demo"):
        render_demo_mode()
    else:
        render_analyze_mode(config, model_bundle)


if __name__ == "__main__":
    main()

"""Pure alert and event filtering for the dashboard."""

from __future__ import annotations

import unittest

from ctal.dashboard.filters import (
    SORT_BY_SCORE,
    SORT_BY_TIMESTAMP,
    AlertFilters,
    EventFilters,
    filter_alerts,
    filter_events,
    sort_alerts,
)
from dashboard_support import make_alert_row
from detection_support import make_event, timestamp


ROWS = [
    make_alert_row(
        event_id="evt-a",
        timestamp=timestamp(day=1, hour=9),
        severity="medium",
        risk_score=30,
        actor_id="user-001",
        action="storage.object.read",
        environment="development",
        source_region="us-west",
        matched=("new_source_ip",),
    ),
    make_alert_row(
        event_id="evt-b",
        timestamp=timestamp(day=2, hour=9),
        severity="high",
        risk_score=60,
        actor_id="user-002",
        action="secrets.read",
        environment="production",
        resource_type="secret",
        resource_sensitivity="critical",
        result="denied",
        source_region="eu-west",
        matched=("unexpected_secret_access", "new_source_region"),
    ),
    make_alert_row(
        event_id="evt-c",
        timestamp=timestamp(day=3, hour=9),
        severity="critical",
        risk_score=90,
        actor_id="user-001",
        action="storage.object.download",
        environment="production",
        source_region="us-east",
        matched=("statistical_data_transfer_outlier",),
    ),
]


class FilterTests(unittest.TestCase):
    def test_no_filters_passes_everything(self) -> None:
        self.assertEqual(filter_alerts(ROWS, AlertFilters()), ROWS)

    def test_minimum_severity(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(minimum_severity="high"))
        self.assertEqual([row.event_id for row in selected], ["evt-b", "evt-c"])

    def test_score_range(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(minimum_score=40, maximum_score=70))
        self.assertEqual([row.event_id for row in selected], ["evt-b"])

    def test_actor(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(actor_id="user-001"))
        self.assertEqual([row.event_id for row in selected], ["evt-a", "evt-c"])

    def test_action(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(action="secrets.read"))
        self.assertEqual([row.event_id for row in selected], ["evt-b"])

    def test_environment(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(environment="production"))
        self.assertEqual([row.event_id for row in selected], ["evt-b", "evt-c"])

    def test_resource_type_sensitivity_and_result(self) -> None:
        selected = filter_alerts(
            ROWS,
            AlertFilters(
                resource_type="secret", resource_sensitivity="critical", result="denied"
            ),
        )
        self.assertEqual([row.event_id for row in selected], ["evt-b"])

    def test_region(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(source_region="us-east"))
        self.assertEqual([row.event_id for row in selected], ["evt-c"])

    def test_matched_signal(self) -> None:
        selected = filter_alerts(ROWS, AlertFilters(matched_signal="new_source_region"))
        self.assertEqual([row.event_id for row in selected], ["evt-b"])

    def test_time_range(self) -> None:
        selected = filter_alerts(
            ROWS,
            AlertFilters(
                start_timestamp=timestamp(day=2, hour=0),
                end_timestamp=timestamp(day=2, hour=23),
            ),
        )
        self.assertEqual([row.event_id for row in selected], ["evt-b"])

    def test_combined_filters(self) -> None:
        selected = filter_alerts(
            ROWS,
            AlertFilters(minimum_severity="medium", actor_id="user-001", environment="production"),
        )
        self.assertEqual([row.event_id for row in selected], ["evt-c"])

    def test_empty_result(self) -> None:
        self.assertEqual(filter_alerts(ROWS, AlertFilters(actor_id="user-404")), [])


class SortTests(unittest.TestCase):
    def test_timestamp_sorting(self) -> None:
        ascending = sort_alerts(list(reversed(ROWS)), by=SORT_BY_TIMESTAMP)
        self.assertEqual([row.event_id for row in ascending], ["evt-a", "evt-b", "evt-c"])
        descending = sort_alerts(ROWS, by=SORT_BY_TIMESTAMP, descending=True)
        self.assertEqual([row.event_id for row in descending], ["evt-c", "evt-b", "evt-a"])

    def test_score_sorting(self) -> None:
        ascending = sort_alerts(ROWS, by=SORT_BY_SCORE)
        self.assertEqual([row.risk_score for row in ascending], [30, 60, 90])
        descending = sort_alerts(ROWS, by=SORT_BY_SCORE, descending=True)
        self.assertEqual([row.risk_score for row in descending], [90, 60, 30])

    def test_ties_preserve_source_order_not_event_id_order(self) -> None:
        # evt-z arrives before evt-a: source order wins, lexical UUID order
        # does not.
        tied = [
            make_alert_row(event_id="evt-z", timestamp=timestamp(day=1), risk_score=50),
            make_alert_row(event_id="evt-a", timestamp=timestamp(day=1), risk_score=50),
        ]
        ordered = sort_alerts(tied, by=SORT_BY_SCORE)
        self.assertEqual([row.event_id for row in ordered], ["evt-z", "evt-a"])
        # Source order is a defined semantic input for exact ties: reversing
        # the source rows reverses the tie order.
        swapped = sort_alerts(list(reversed(tied)), by=SORT_BY_SCORE)
        self.assertEqual([row.event_id for row in swapped], ["evt-a", "evt-z"])
        # For a fixed input sequence the ordering is deterministic.
        self.assertEqual(ordered, sort_alerts(tied, by=SORT_BY_SCORE))

    def test_unknown_sort_field_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            sort_alerts(ROWS, by="severity")


class EventFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.events = [
            make_event(timestamp=timestamp(day=1), actor_id="user-001", environment="development"),
            make_event(timestamp=timestamp(day=2), actor_id="user-002", environment="production"),
            make_event(
                timestamp=timestamp(day=3),
                actor_id="user-001",
                environment="production",
                resource_type="secret",
                action="secrets.read",
                resource_id="secret/dev/api-token",
                resource_sensitivity="critical",
            ),
        ]

    def test_event_filters(self) -> None:
        selected = filter_events(
            self.events, EventFilters(actor_id="user-001", environment="production")
        )
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].action, "secrets.read")

    def test_time_range_and_chronological_output(self) -> None:
        selected = filter_events(
            list(reversed(self.events)),
            EventFilters(start_timestamp=timestamp(day=1), end_timestamp=timestamp(day=2)),
        )
        self.assertEqual([event.timestamp for event in selected],
                         [timestamp(day=1), timestamp(day=2)])


if __name__ == "__main__":
    unittest.main()

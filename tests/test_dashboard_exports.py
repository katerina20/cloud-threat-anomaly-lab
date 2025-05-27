"""In-memory export builders: JSONL, CSV, and JSON downloads."""

from __future__ import annotations

import csv
import io
import json
import unittest

from ctal.dashboard.exports import (
    alerts_to_csv,
    alerts_to_jsonl,
    dataset_summary_to_json,
    summary_to_json,
)
from ctal.dashboard.models import ALERT_TABLE_COLUMNS
from ctal.dashboard.service import summarize_dataset
from dashboard_support import make_alert_row
from detection_support import make_event


class JsonlExportTests(unittest.TestCase):
    def test_jsonl_round_trips(self) -> None:
        rows = [make_alert_row(event_id="evt-a"), make_alert_row(event_id="evt-b")]
        payload = alerts_to_jsonl(rows)
        lines = payload.decode("utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        self.assertEqual(first["event_id"], "evt-a")
        self.assertEqual(first["matched"], ["new_source_ip"])

    def test_jsonl_field_ordering_is_deterministic(self) -> None:
        row = make_alert_row()
        self.assertEqual(alerts_to_jsonl([row]), alerts_to_jsonl([row]))
        keys = list(json.loads(alerts_to_jsonl([row]).decode("utf-8")))
        self.assertEqual(keys, sorted(keys))

    def test_empty_jsonl_export(self) -> None:
        self.assertEqual(alerts_to_jsonl([]), b"")

    def test_utf8_content_survives(self) -> None:
        row = make_alert_row(actor_id="аналитик-01")
        self.assertIn("аналитик-01".encode("utf-8"), alerts_to_jsonl([row]))


class CsvExportTests(unittest.TestCase):
    def test_csv_header_and_rows(self) -> None:
        rows = [make_alert_row(event_id="evt-a"), make_alert_row(event_id="evt-b")]
        parsed = list(csv.reader(io.StringIO(alerts_to_csv(rows).decode("utf-8"))))
        self.assertEqual(parsed[0], list(ALERT_TABLE_COLUMNS))
        self.assertEqual(len(parsed), 3)
        self.assertIn("evt-a", parsed[1])

    def test_empty_csv_still_has_a_header(self) -> None:
        parsed = list(csv.reader(io.StringIO(alerts_to_csv([]).decode("utf-8"))))
        self.assertEqual(parsed, [list(ALERT_TABLE_COLUMNS)])

    def test_csv_contains_no_python_reprs(self) -> None:
        text = alerts_to_csv([make_alert_row(matched=("a", "b"))]).decode("utf-8")
        self.assertNotIn("(", text.splitlines()[1])
        self.assertIn("a; b", text)


class JsonExportTests(unittest.TestCase):
    def test_summary_json(self) -> None:
        payload = summary_to_json({"total_alerts": 4, "detector": "rule"})
        parsed = json.loads(payload.decode("utf-8"))
        self.assertEqual(parsed["total_alerts"], 4)

    def test_dataset_summary_json(self) -> None:
        summary = summarize_dataset([make_event(bytes_transferred=10)])
        parsed = json.loads(dataset_summary_to_json(summary).decode("utf-8"))
        self.assertEqual(parsed["event_count"], 1)
        self.assertEqual(parsed["total_bytes_transferred"], 10)

    def test_non_finite_values_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            summary_to_json({"bad": float("nan")})
        with self.assertRaises(ValueError):
            summary_to_json({"bad": float("inf")})


if __name__ == "__main__":
    unittest.main()

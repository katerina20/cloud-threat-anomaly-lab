"""In-memory export builders for browser downloads.

Everything is produced in memory and handed to the browser; nothing is written
to the server filesystem. All serialization is UTF-8, deterministic where
practical, and rejects NaN and Infinity outright.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Mapping, Sequence

from .models import ALERT_TABLE_COLUMNS, AlertRow, DatasetSummary


def _dumps(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False)


def alerts_to_jsonl(rows: Sequence[AlertRow]) -> bytes:
    """Filtered alerts as JSONL, one deterministic object per line."""
    lines = [_dumps(row.to_dict()) for row in rows]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def alerts_to_csv(rows: Sequence[AlertRow]) -> bytes:
    """Filtered alerts as CSV with the fixed table column order."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(ALERT_TABLE_COLUMNS)
    for row in rows:
        payload = row.to_dict()
        writer.writerow(
            [
                "; ".join(payload[column]) if column == "matched" else payload[column]
                for column in ALERT_TABLE_COLUMNS
            ]
        )
    return buffer.getvalue().encode("utf-8")


def summary_to_json(summary: Mapping[str, Any]) -> bytes:
    """The current detection summary as formatted JSON."""
    return (
        json.dumps(dict(summary), indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        + "\n"
    ).encode("utf-8")


def dataset_summary_to_json(summary: DatasetSummary) -> bytes:
    """The dataset summary as formatted JSON."""
    return summary_to_json(summary.to_dict())

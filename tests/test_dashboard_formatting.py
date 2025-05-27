"""Display-safe formatting helpers."""

from __future__ import annotations

import unittest

from ctal.dashboard.formatting import (
    format_bytes,
    format_count,
    format_int,
    format_percent,
    format_signals,
    severity_badge,
)


class FormattingTests(unittest.TestCase):
    def test_format_int_uses_thousands_separators(self) -> None:
        self.assertEqual(format_int(0), "0")
        self.assertEqual(format_int(1234567), "1,234,567")

    def test_format_percent(self) -> None:
        self.assertEqual(format_percent(0.2857), "28.6%")
        self.assertEqual(format_percent(1.0), "100.0%")
        self.assertEqual(format_percent(0.0), "0.0%")

    def test_format_bytes_reuses_the_detection_formatter(self) -> None:
        self.assertEqual(format_bytes(1_500_000_000), "1.50 GB")
        self.assertEqual(format_bytes(999), "999 B")

    def test_format_count_reuses_the_detection_formatter(self) -> None:
        self.assertEqual(format_count(7), "7")

    def test_format_signals(self) -> None:
        self.assertEqual(format_signals(("a", "b")), "a, b")
        self.assertEqual(format_signals(()), "—")

    def test_severity_badge_is_text(self) -> None:
        self.assertEqual(severity_badge("critical"), "CRITICAL")


if __name__ == "__main__":
    unittest.main()

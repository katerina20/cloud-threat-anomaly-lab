"""Dashboard view models: method mapping and serialization."""

from __future__ import annotations

import json
import unittest

from ctal.dashboard.models import (
    ALERT_TABLE_COLUMNS,
    METHOD_LABELS,
    METHOD_ORDER,
    AnalysisMethod,
)
from ctal.detection.baseline_policy import BaselineUpdatePolicy
from dashboard_support import make_alert_row


class AnalysisMethodTests(unittest.TestCase):
    def test_values_match_ml_benchmark_keys(self) -> None:
        self.assertEqual(
            [method.value for method in METHOD_ORDER],
            ["rule", "statistical_always", "statistical_risk_gated", "isolation_forest"],
        )

    def test_detector_names_map_to_the_registry(self) -> None:
        self.assertEqual(AnalysisMethod.RULE.detector_name, "rule")
        self.assertEqual(AnalysisMethod.STATISTICAL_ALWAYS.detector_name, "statistical")
        self.assertEqual(AnalysisMethod.STATISTICAL_RISK_GATED.detector_name, "statistical")
        self.assertEqual(AnalysisMethod.ISOLATION_FOREST.detector_name, "isolation-forest")

    def test_baseline_policies(self) -> None:
        self.assertIsNone(AnalysisMethod.RULE.baseline_policy)
        self.assertIsNone(AnalysisMethod.ISOLATION_FOREST.baseline_policy)
        self.assertIs(
            AnalysisMethod.STATISTICAL_ALWAYS.baseline_policy, BaselineUpdatePolicy.ALWAYS
        )
        self.assertIs(
            AnalysisMethod.STATISTICAL_RISK_GATED.baseline_policy,
            BaselineUpdatePolicy.RISK_GATED,
        )

    def test_every_method_has_a_label(self) -> None:
        for method in AnalysisMethod:
            self.assertTrue(method.label)
            self.assertEqual(method.label, METHOD_LABELS[method])


class AlertRowTests(unittest.TestCase):
    def test_to_dict_is_json_serializable_without_reprs(self) -> None:
        row = make_alert_row(detail={"baseline_updated": True})
        payload = row.to_dict()
        text = json.dumps(payload, allow_nan=False)
        self.assertNotIn("AlertRow(", text)
        self.assertEqual(payload["matched"], ["new_source_ip"])
        self.assertIs(payload["baseline_updated"], True)

    def test_table_columns_exist_on_the_payload(self) -> None:
        payload = make_alert_row().to_dict()
        for column in ALERT_TABLE_COLUMNS:
            with self.subTest(column=column):
                self.assertIn(column, payload)

    def test_rows_are_immutable(self) -> None:
        row = make_alert_row()
        with self.assertRaises(AttributeError):
            row.risk_score = 99  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()

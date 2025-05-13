"""CLI coverage for ctal train and isolation-forest detection."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ctal.generator import write_jsonl
from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED, actor_sequence, normal_training_events
from test_detection_cli import run_cli


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class TrainCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.training = self.temp_dir / "training.jsonl"
        write_jsonl(normal_training_events(), self.training)
        self.model = self.temp_dir / "models" / "model.joblib"

    def _train(self, *extra: str) -> tuple[int, str, str]:
        return run_cli(
            "train",
            "--input",
            str(self.training),
            "--model",
            str(self.model),
            "--n-estimators",
            "25",
            *extra,
        )

    def test_train_smoke_test(self) -> None:
        code, stdout, stderr = self._train()
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(self.model.exists())
        self.assertTrue((self.temp_dir / "models" / "model-metadata.json").exists())

        payload = json.loads(stdout)
        self.assertEqual(payload["detector"], "isolation-forest")
        self.assertEqual(payload["feature_schema_version"], 1)
        self.assertEqual(payload["model_format_version"], 1)
        self.assertEqual(
            payload["total_events"],
            payload["training_rows"] + payload["skipped_cold_start_rows"],
        )
        self.assertEqual(len(payload["training_sha256"]), 64)
        self.assertEqual(payload["configuration"]["n_estimators"], 25)
        # No estimator internals are printed.
        self.assertNotIn("pipeline", payload)

    def test_explicit_metadata_path(self) -> None:
        metadata = self.temp_dir / "elsewhere" / "meta.json"
        code, _, stderr = self._train("--metadata", str(metadata))
        self.assertEqual(code, 0, msg=stderr)
        self.assertTrue(metadata.exists())

    def test_input_and_model_are_required(self) -> None:
        code, _, stderr = run_cli("train", "--input", str(self.training))
        self.assertEqual(code, 2)
        self.assertIn("--model", stderr)
        code, _, stderr = run_cli("train", "--model", str(self.model))
        self.assertEqual(code, 2)
        self.assertIn("--input", stderr)

    def test_missing_training_input_exits_cleanly(self) -> None:
        code, _, stderr = run_cli(
            "train", "--input", str(self.temp_dir / "absent.jsonl"), "--model", str(self.model)
        )
        self.assertEqual(code, 2)
        self.assertIn("input file not found", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_malformed_training_input_exits_cleanly(self) -> None:
        broken = self.temp_dir / "broken.jsonl"
        broken.write_text('{"event_id": "evt-1", oops}\n', encoding="utf-8")
        code, _, stderr = run_cli("train", "--input", str(broken), "--model", str(self.model))
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_insufficient_training_data_exits_cleanly(self) -> None:
        tiny = self.temp_dir / "tiny.jsonl"
        write_jsonl(actor_sequence(count=5), tiny)
        code, _, stderr = run_cli("train", "--input", str(tiny), "--model", str(self.model))
        self.assertEqual(code, 2)
        self.assertIn("insufficient training data", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_invalid_tail_quantile_exits_cleanly(self) -> None:
        for value in ("0.4", "1.0", "abc"):
            with self.subTest(value=value):
                code, _, stderr = self._train("--tail-start-quantile", value)
                self.assertEqual(code, 2)
                self.assertIn("tail start quantile", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_invalid_n_estimators_exits_cleanly(self) -> None:
        code, _, stderr = run_cli(
            "train",
            "--input",
            str(self.training),
            "--model",
            str(self.model),
            "--n-estimators",
            "0",
        )
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)

    def test_missing_ml_dependency_message(self) -> None:
        from ctal.ml.errors import ML_INSTALL_HINT, MLDependencyError

        with mock.patch(
            "ctal.ml.model.sklearn_components",
            side_effect=MLDependencyError(
                "Isolation Forest support requires scikit-learn, which is not "
                f"installed. Install the ML extra: {ML_INSTALL_HINT}"
            ),
        ):
            code, _, stderr = self._train()
        self.assertEqual(code, 2)
        self.assertIn("cloud-threat-anomaly-lab[ml]", stderr)
        self.assertNotIn("Traceback", stderr)


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class DetectIsolationForestCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temp = tempfile.TemporaryDirectory()
        cls.temp_dir = Path(cls._temp.name)
        cls.training = cls.temp_dir / "training.jsonl"
        write_jsonl(normal_training_events(), cls.training)
        cls.model = cls.temp_dir / "model.joblib"
        code, _, stderr = run_cli(
            "train",
            "--input",
            str(cls.training),
            "--model",
            str(cls.model),
            "--n-estimators",
            "25",
        )
        assert code == 0, stderr
        cls.dataset = cls.temp_dir / "events.jsonl"
        from ctal.generator import generate_dataset

        write_jsonl(generate_dataset(user_count=8, days=2, seed=42), cls.dataset)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temp.cleanup()

    def _detect(self, *extra: str) -> tuple[int, dict, str]:
        with tempfile.TemporaryDirectory() as out_dir:
            code, stdout, stderr = run_cli(
                "detect",
                "--input",
                str(self.dataset),
                "--out",
                str(Path(out_dir) / "alerts.jsonl"),
                "--summary",
                str(Path(out_dir) / "summary.json"),
                *extra,
            )
        payload = json.loads(stdout) if code == 0 else {}
        return code, payload, stderr

    def test_detect_with_model(self) -> None:
        code, payload, stderr = self._detect(
            "--detector", "isolation-forest", "--model", str(self.model)
        )
        self.assertEqual(code, 0, msg=stderr)
        self.assertEqual(payload["detector"], "isolation-forest")
        self.assertIn("model", payload)
        self.assertEqual(payload["model"]["feature_schema_version"], 1)
        self.assertGreater(payload["total_events"], 0)
        self.assertIn("matched_rule_counts", payload)

    def test_detect_requires_model(self) -> None:
        code, _, stderr = self._detect("--detector", "isolation-forest")
        self.assertEqual(code, 2)
        self.assertIn("--model", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_detect_missing_model_file(self) -> None:
        code, _, stderr = self._detect(
            "--detector",
            "isolation-forest",
            "--model",
            str(self.temp_dir / "absent.joblib"),
        )
        self.assertEqual(code, 2)
        self.assertIn("model file not found", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_statistical_flags_rejected_for_isolation_forest(self) -> None:
        code, _, stderr = self._detect(
            "--detector",
            "isolation-forest",
            "--model",
            str(self.model),
            "--baseline-policy",
            "risk-gated",
        )
        self.assertEqual(code, 2)
        self.assertIn("statistical", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_model_rejected_for_rule_detector(self) -> None:
        code, _, stderr = self._detect("--detector", "rule", "--model", str(self.model))
        self.assertEqual(code, 2)
        self.assertIn("isolation-forest", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_model_rejected_for_statistical_detector(self) -> None:
        code, _, stderr = self._detect("--detector", "statistical", "--model", str(self.model))
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)

    def test_output_directories_are_created(self) -> None:
        with tempfile.TemporaryDirectory() as out_dir:
            alerts = Path(out_dir) / "deep" / "alerts.jsonl"
            summary = Path(out_dir) / "other" / "summary.json"
            code, _, stderr = run_cli(
                "detect",
                "--input",
                str(self.dataset),
                "--out",
                str(alerts),
                "--summary",
                str(summary),
                "--detector",
                "isolation-forest",
                "--model",
                str(self.model),
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertTrue(alerts.exists())
            self.assertTrue(summary.exists())

    def test_malformed_evaluation_input_exits_cleanly(self) -> None:
        broken = self.temp_dir / "broken-eval.jsonl"
        broken.write_text('{"event_id": "evt-1", oops}\n', encoding="utf-8")
        with tempfile.TemporaryDirectory() as out_dir:
            code, _, stderr = run_cli(
                "detect",
                "--input",
                str(broken),
                "--out",
                str(Path(out_dir) / "a.jsonl"),
                "--summary",
                str(Path(out_dir) / "s.json"),
                "--detector",
                "isolation-forest",
                "--model",
                str(self.model),
            )
        self.assertEqual(code, 2)
        self.assertIn("invalid JSON", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_rule_and_statistical_do_not_load_models(self) -> None:
        # Both must work with no --model and no ML dependency interaction.
        code, payload, stderr = self._detect("--detector", "rule")
        self.assertEqual(code, 0, msg=stderr)
        self.assertNotIn("model", payload)
        code, payload, stderr = self._detect("--detector", "statistical")
        self.assertEqual(code, 0, msg=stderr)
        self.assertNotIn("model", payload)


if __name__ == "__main__":
    unittest.main()

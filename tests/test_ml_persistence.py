"""Model bundle persistence: round trips, metadata, and rejection of bad
artifacts."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ml_support import HAS_SKLEARN, SKLEARN_REQUIRED, actor_sequence, train_small_bundle


@unittest.skipUnless(HAS_SKLEARN, SKLEARN_REQUIRED)
class PersistenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = train_small_bundle()

    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.temp_dir = Path(self._temp.name)
        self.model_path = self.temp_dir / "model.joblib"

    def test_save_and_load_round_trip(self) -> None:
        from ctal.ml.model import IsolationForestDetectionEngine
        from ctal.ml.persistence import load_model_bundle, save_model_bundle

        save_model_bundle(self.bundle, self.model_path)
        loaded = load_model_bundle(self.model_path)

        self.assertEqual(loaded.calibration.scores, self.bundle.calibration.scores)
        self.assertEqual(loaded.config, self.bundle.config)
        self.assertEqual(loaded.training_row_count, self.bundle.training_row_count)
        self.assertEqual(loaded.known_categories, self.bundle.known_categories)

        evaluation = actor_sequence(actor_id="user-042", count=4, day=9)
        original = [r.to_dict() for r in IsolationForestDetectionEngine(self.bundle).process(evaluation)]
        reloaded = [r.to_dict() for r in IsolationForestDetectionEngine(loaded).process(evaluation)]
        self.assertEqual(original, reloaded)

    def test_metadata_json_is_written(self) -> None:
        from ctal.ml.persistence import save_model_bundle

        metadata_path = self.temp_dir / "metadata.json"
        save_model_bundle(self.bundle, self.model_path, metadata_path)
        written = json.loads(metadata_path.read_text(encoding="utf-8"))
        for key in (
            "model_format_version",
            "feature_schema_version",
            "configuration",
            "training_event_count",
            "training_row_count",
            "skipped_cold_start_count",
            "actor_count",
            "training_start",
            "training_end",
            "training_sha256",
            "sklearn_version",
            "python_version",
            "created_at",
        ):
            with self.subTest(key=key):
                self.assertIn(key, written)
        # No estimator internals leak into metadata.
        self.assertNotIn("pipeline", written)

    def test_training_hash_is_retained(self) -> None:
        from ctal.ml.model import train_isolation_forest
        from ctal.ml.persistence import load_model_bundle, save_model_bundle
        from ml_support import normal_training_events, small_config

        bundle = train_isolation_forest(
            normal_training_events(), small_config(), training_sha256="ab" * 32
        )
        save_model_bundle(bundle, self.model_path)
        self.assertEqual(load_model_bundle(self.model_path).training_sha256, "ab" * 32)

    def test_default_metadata_path(self) -> None:
        from ctal.ml.persistence import default_metadata_path

        self.assertEqual(
            default_metadata_path(Path("models/demo.joblib")),
            Path("models/demo-metadata.json"),
        )

    def test_missing_model_file_is_reported(self) -> None:
        from ctal.ml.errors import ModelArtifactError
        from ctal.ml.persistence import load_model_bundle

        with self.assertRaises(ModelArtifactError) as caught:
            load_model_bundle(self.temp_dir / "absent.joblib")
        self.assertIn("not found", str(caught.exception))

    def test_wrong_artifact_type_is_rejected(self) -> None:
        import joblib

        from ctal.ml.errors import ModelArtifactError
        from ctal.ml.persistence import load_model_bundle

        joblib.dump({"not": "a bundle"}, self.model_path)
        with self.assertRaises(ModelArtifactError) as caught:
            load_model_bundle(self.model_path)
        self.assertIn("not a CTAL Isolation Forest model bundle", str(caught.exception))

    def test_incompatible_model_format_is_rejected(self) -> None:
        import joblib

        from ctal.ml.errors import ModelArtifactError
        from ctal.ml.persistence import load_model_bundle
        from ml_support import normal_training_events, small_config
        from ctal.ml.model import train_isolation_forest

        stale = train_isolation_forest(normal_training_events(), small_config())
        stale.model_format_version = 0
        joblib.dump(stale, self.model_path)
        with self.assertRaises(ModelArtifactError) as caught:
            load_model_bundle(self.model_path)
        self.assertIn("model format version", str(caught.exception))

    def test_incompatible_feature_schema_is_rejected(self) -> None:
        import joblib

        from ctal.ml.errors import ModelArtifactError
        from ctal.ml.persistence import load_model_bundle
        from ml_support import normal_training_events, small_config
        from ctal.ml.model import train_isolation_forest

        stale = train_isolation_forest(normal_training_events(), small_config())
        stale.feature_schema_version = 999
        joblib.dump(stale, self.model_path)
        with self.assertRaises(ModelArtifactError) as caught:
            load_model_bundle(self.model_path)
        self.assertIn("feature schema version", str(caught.exception))

    def test_corrupted_artifact_produces_readable_error(self) -> None:
        from ctal.ml.errors import ModelArtifactError
        from ctal.ml.persistence import load_model_bundle

        self.model_path.write_bytes(b"this is not a joblib artifact")
        with self.assertRaises(ModelArtifactError) as caught:
            load_model_bundle(self.model_path)
        self.assertIn("corrupted", str(caught.exception))

    def test_sha256_of_file_is_stable(self) -> None:
        from ctal.ml.persistence import sha256_of_file

        target = self.temp_dir / "data.jsonl"
        target.write_text("hello\n", encoding="utf-8")
        first = sha256_of_file(target)
        self.assertEqual(first, sha256_of_file(target))
        self.assertEqual(len(first), 64)


if __name__ == "__main__":
    unittest.main()

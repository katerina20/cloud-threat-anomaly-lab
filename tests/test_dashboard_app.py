"""UI smoke tests (Streamlit AppTest), model-security checks, and lazy imports."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from dashboard_support import HAS_UI, REPO_ROOT, UI_REQUIRED
from ml_support import HAS_SKLEARN


APP_PATH = REPO_ROOT / "src" / "ctal" / "dashboard" / "app.py"


def _demo_environment() -> dict[str, str]:
    return {
        "CTAL_DASHBOARD_DEMO": "1",
        "CTAL_DEMO_ROOT": str(REPO_ROOT),
        "CTAL_DASHBOARD_MAX_UPLOAD_MB": "25",
    }


@unittest.skipUnless(HAS_UI, UI_REQUIRED)
class DemoAppSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from streamlit.testing.v1 import AppTest

        with mock.patch.dict(os.environ, _demo_environment()):
            cls.at = AppTest.from_file(str(APP_PATH), default_timeout=120)
            cls.at.run()

    def test_no_uncaught_exception(self) -> None:
        self.assertEqual(list(self.at.exception), [])

    def test_title_and_tabs_render(self) -> None:
        self.assertEqual(self.at.title[0].value, "CTAL Investigation Dashboard")
        self.assertEqual(len(self.at.tabs), 6)

    def test_all_sections_render(self) -> None:
        subheaders = {element.value for element in self.at.subheader}
        for expected in (
            "Overview",
            "Alerts",
            "Activity Timeline",
            "Detector Comparison — committed holdout benchmark",
            "Baseline Ablation — committed policy comparison",
            "Methodology and Limitations",
        ):
            with self.subTest(section=expected):
                self.assertIn(expected, subheaders)

    def test_privacy_notice_renders(self) -> None:
        markdown = " ".join(str(element.value) for element in self.at.markdown)
        self.assertIn("external AI services", markdown)
        self.assertIn("does not intentionally persist uploaded event content", markdown)

    def test_trusted_model_notice_without_model(self) -> None:
        sidebar_text = " ".join(str(element.value) for element in self.at.sidebar.info)
        self.assertIn("never accepts a model upload from the browser", sidebar_text)

    def test_comparison_wording_is_restrained(self) -> None:
        markdown = " ".join(str(element.value) for element in self.at.markdown)
        self.assertIn("cross-population synthetic holdout", markdown)
        self.assertIn("event-level", markdown)
        self.assertNotIn("universally superior", markdown)

    def test_ablation_values_come_from_the_report(self) -> None:
        markdown = " ".join(str(element.value) for element in self.at.markdown)
        self.assertIn("always policy: 70, 70, 50, 50", markdown)
        self.assertIn("risk-gated policy: 70, 70, 70, 70", markdown)

    def test_contextual_observation_notice_renders(self) -> None:
        info_text = " ".join(str(element.value) for element in self.at.info)
        self.assertIn(
            "Contextual observations are not exact Isolation Forest feature attribution.",
            info_text,
        )


@unittest.skipUnless(HAS_UI, UI_REQUIRED)
class AnalyzeAppSmokeTests(unittest.TestCase):
    def test_analyze_mode_renders_upload_prompt(self) -> None:
        from streamlit.testing.v1 import AppTest

        environment = {**_demo_environment()}
        environment.pop("CTAL_DASHBOARD_DEMO")
        with mock.patch.dict(os.environ, environment, clear=False):
            os.environ.pop("CTAL_DASHBOARD_DEMO", None)
            at = AppTest.from_file(str(APP_PATH), default_timeout=120)
            at.run()
        self.assertEqual(list(at.exception), [])
        info_text = " ".join(str(element.value) for element in at.info)
        self.assertIn("Upload a SecurityEvent JSONL file", info_text)


class ModelSecurityTests(unittest.TestCase):
    def test_no_browser_model_upload_exists(self) -> None:
        source = APP_PATH.read_text(encoding="utf-8")
        occurrences = source.count("file_uploader")
        self.assertEqual(occurrences, 1, "exactly one uploader: the JSONL event uploader")
        self.assertIn('type=["jsonl", "json"]', source)
        self.assertNotIn("joblib", source.lower())

    def test_only_the_configured_local_model_path_is_used(self) -> None:
        source = APP_PATH.read_text(encoding="utf-8")
        self.assertIn("CTAL_DASHBOARD_MODEL_PATH", source)

    def test_trusted_warning_text_present(self) -> None:
        from ctal.dashboard.errors import TRUSTED_ARTIFACT_WARNING

        self.assertIn("pickle-compatible serialization", TRUSTED_ARTIFACT_WARNING)
        self.assertIn("TRUSTED_ARTIFACT_WARNING", APP_PATH.read_text(encoding="utf-8"))

    def test_missing_model_path_is_reported(self) -> None:
        from ctal.dashboard.service import load_trusted_model
        from ctal.ml.errors import ModelArtifactError

        with self.assertRaises(ModelArtifactError):
            load_trusted_model(Path("absent/model.joblib"))

    @unittest.skipUnless(HAS_SKLEARN, "scikit-learn required")
    def test_incompatible_model_artifact_is_rejected(self) -> None:
        import tempfile

        import joblib

        from ctal.dashboard.service import load_trusted_model
        from ctal.ml.errors import ModelArtifactError

        with tempfile.TemporaryDirectory() as temp_dir:
            bogus = Path(temp_dir) / "bogus.joblib"
            joblib.dump({"not": "a bundle"}, bogus)
            with self.assertRaises(ModelArtifactError):
                load_trusted_model(bogus)

    @unittest.skipUnless(HAS_UI and HAS_SKLEARN, "ui and ml extras required")
    def test_trusted_model_enables_metadata_in_the_sidebar(self) -> None:
        import tempfile

        from streamlit.testing.v1 import AppTest

        from ctal.ml.persistence import save_model_bundle
        from ml_support import train_small_bundle

        with tempfile.TemporaryDirectory() as temp_dir:
            model_path = Path(temp_dir) / "trusted.joblib"
            save_model_bundle(train_small_bundle(), model_path)
            environment = {**_demo_environment(), "CTAL_DASHBOARD_MODEL_PATH": str(model_path)}
            with mock.patch.dict(os.environ, environment):
                at = AppTest.from_file(str(APP_PATH), default_timeout=120)
                at.run()
        self.assertEqual(list(at.exception), [])
        warnings = " ".join(str(element.value) for element in at.sidebar.warning)
        self.assertIn("pickle-compatible serialization", warnings)


class LazyImportTests(unittest.TestCase):
    """Core CTAL packages must not require (or even touch) UI dependencies."""

    def _run_isolated(self, code: str) -> None:
        completed = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")},
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)

    def test_core_imports_do_not_load_ui_or_ml_dependencies(self) -> None:
        self._run_isolated(
            "import sys\n"
            "import ctal\n"
            "import ctal.detection\n"
            "import ctal.evaluation\n"
            "import ctal.ml\n"
            "import ctal.dashboard\n"
            "import ctal.__main__\n"
            "for banned in ('streamlit', 'plotly', 'pandas', 'sklearn', 'numpy', 'joblib'):\n"
            "    assert banned not in sys.modules, banned + ' was imported eagerly'\n"
        )

    def test_dashboard_launcher_import_is_ui_free(self) -> None:
        self._run_isolated(
            "import sys\n"
            "import ctal.dashboard.launcher\n"
            "import ctal.dashboard.charts\n"
            "import ctal.dashboard.service\n"
            "assert 'streamlit' not in sys.modules\n"
            "assert 'plotly' not in sys.modules\n"
        )


if __name__ == "__main__":
    unittest.main()

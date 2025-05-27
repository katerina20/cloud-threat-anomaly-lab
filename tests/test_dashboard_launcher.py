"""Launcher command construction, validation, and process handling."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

from ctal.dashboard.errors import DashboardDependencyError
from ctal.dashboard.launcher import (
    ENV_DEMO_MODE,
    ENV_MAX_UPLOAD_MB,
    ENV_MODEL_PATH,
    app_path,
    build_dashboard_command,
    build_dashboard_environment,
    launch_dashboard,
    validate_max_upload_mb,
    validate_port,
)
from ctal.detection.engine import DetectionInputError
from test_detection_cli import run_cli


class CommandConstructionTests(unittest.TestCase):
    def test_command_runs_streamlit_in_the_current_environment(self) -> None:
        command = build_dashboard_command()
        self.assertEqual(command[:4], [sys.executable, "-m", "streamlit", "run"])
        self.assertEqual(command[4], str(app_path()))
        self.assertTrue(Path(command[4]).is_file())

    def test_command_is_a_list_of_strings(self) -> None:
        # A list argv (never a shell string) keeps paths with spaces safe.
        for item in build_dashboard_command():
            self.assertIsInstance(item, str)

    def test_port_address_and_upload_size(self) -> None:
        command = build_dashboard_command(port=9000, address="127.0.0.1", max_upload_mb=5)
        self.assertIn("--server.port", command)
        self.assertEqual(command[command.index("--server.port") + 1], "9000")
        self.assertEqual(command[command.index("--server.address") + 1], "127.0.0.1")
        self.assertEqual(command[command.index("--server.maxUploadSize") + 1], "5")

    def test_headless_flag(self) -> None:
        self.assertNotIn("--server.headless", build_dashboard_command())
        headless = build_dashboard_command(headless=True)
        self.assertEqual(headless[headless.index("--server.headless") + 1], "true")

    def test_usage_stats_are_disabled(self) -> None:
        command = build_dashboard_command()
        self.assertEqual(command[command.index("--browser.gatherUsageStats") + 1], "false")


class EnvironmentTests(unittest.TestCase):
    def test_demo_flag(self) -> None:
        self.assertEqual(build_dashboard_environment(demo=True)[ENV_DEMO_MODE], "1")
        self.assertNotIn(ENV_DEMO_MODE, build_dashboard_environment(demo=False))

    def test_model_path(self) -> None:
        environment = build_dashboard_environment(model_path=Path("models/a b.joblib"))
        self.assertEqual(environment[ENV_MODEL_PATH], str(Path("models/a b.joblib")))

    def test_max_upload(self) -> None:
        self.assertEqual(build_dashboard_environment(max_upload_mb=7)[ENV_MAX_UPLOAD_MB], "7")

    def test_demo_root(self) -> None:
        from ctal.dashboard.demo import DEMO_ROOT_ENV

        environment = build_dashboard_environment(demo_root=Path("/repo"))
        self.assertEqual(environment[DEMO_ROOT_ENV], str(Path("/repo")))


class ValidationTests(unittest.TestCase):
    def test_port_validation(self) -> None:
        self.assertEqual(validate_port(8501), 8501)
        for bad in (0, -1, 65536, True):
            with self.subTest(port=bad), self.assertRaises(DetectionInputError):
                validate_port(bad)  # type: ignore[arg-type]

    def test_upload_size_validation(self) -> None:
        self.assertEqual(validate_max_upload_mb(1), 1)
        for bad in (0, -5, True):
            with self.subTest(value=bad), self.assertRaises(DetectionInputError):
                validate_max_upload_mb(bad)  # type: ignore[arg-type]


class LaunchTests(unittest.TestCase):
    def test_launch_uses_no_shell_and_propagates_the_exit_code(self) -> None:
        with mock.patch("ctal.dashboard.launcher.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=3)
            code = launch_dashboard(demo=True, headless=True)
        self.assertEqual(code, 3)
        args, kwargs = run.call_args
        self.assertIsInstance(args[0], list)
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs["env"][ENV_DEMO_MODE], "1")

    def test_missing_ui_dependency_message(self) -> None:
        with mock.patch("ctal.dashboard.launcher.find_spec", return_value=None):
            with self.assertRaises(DashboardDependencyError) as caught:
                launch_dashboard()
        self.assertIn("cloud-threat-anomaly-lab[ui]", str(caught.exception))

    def test_missing_model_file_is_rejected_before_launch(self) -> None:
        with self.assertRaises(DetectionInputError) as caught:
            launch_dashboard(model_path=Path("does/not/exist.joblib"))
        self.assertIn("trusted model file not found", str(caught.exception))
        self.assertIn("trusted sources", str(caught.exception))


class DashboardCliTests(unittest.TestCase):
    def test_cli_invokes_the_launcher(self) -> None:
        with mock.patch("ctal.dashboard.launcher.launch_dashboard", return_value=0) as launch:
            code, _, stderr = run_cli("dashboard", "--demo", "--headless")
        self.assertEqual(code, 0, msg=stderr)
        kwargs = launch.call_args.kwargs
        self.assertTrue(kwargs["demo"])
        self.assertTrue(kwargs["headless"])
        self.assertEqual(kwargs["port"], 8501)
        self.assertEqual(kwargs["address"], "localhost")
        self.assertEqual(kwargs["max_upload_mb"], 25)

    def test_cli_propagates_streamlit_exit_code(self) -> None:
        with mock.patch("ctal.dashboard.launcher.launch_dashboard", return_value=7):
            code, _, _ = run_cli("dashboard", "--demo")
        self.assertEqual(code, 7)

    def test_invalid_port_exits_cleanly(self) -> None:
        for port in ("0", "65536", "abc"):
            with self.subTest(port=port):
                code, _, stderr = run_cli("dashboard", "--port", port)
                self.assertEqual(code, 2)
                self.assertIn("port", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_invalid_upload_size_exits_cleanly(self) -> None:
        code, _, stderr = run_cli("dashboard", "--max-upload-mb", "0")
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)

    def test_missing_ui_dependency_exits_cleanly(self) -> None:
        with mock.patch("ctal.dashboard.launcher.find_spec", return_value=None):
            code, _, stderr = run_cli("dashboard", "--demo")
        self.assertEqual(code, 2)
        self.assertIn("cloud-threat-anomaly-lab[ui]", stderr)
        self.assertNotIn("Traceback", stderr)


if __name__ == "__main__":
    unittest.main()

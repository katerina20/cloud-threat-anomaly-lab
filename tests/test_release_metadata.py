"""Release metadata: version consistency, governance files, CLI banner, build config."""

from __future__ import annotations

import contextlib
import io
import tomllib
import unittest
from unittest import mock

import ctal
from ctal.__main__ import main
from release_support import REPO_ROOT

EXPECTED_VERSION = "0.1.0"


def _pyproject() -> dict:
    return tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _citation_version() -> str | None:
    for line in (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("version:"):
            return stripped.split(":", 1)[1].strip().strip('"').strip("'")
    return None


class VersionConsistencyTests(unittest.TestCase):
    def test_fallback_version_matches_expected(self) -> None:
        self.assertEqual(ctal._FALLBACK_VERSION, EXPECTED_VERSION)

    def test_installed_version_is_exposed(self) -> None:
        # Installed (editable) package: __version__ comes from metadata.
        self.assertEqual(ctal.__version__, EXPECTED_VERSION)

    def test_pyproject_version_matches(self) -> None:
        self.assertEqual(_pyproject()["project"]["version"], EXPECTED_VERSION)

    def test_citation_version_matches(self) -> None:
        self.assertEqual(_citation_version(), EXPECTED_VERSION)

    def test_all_sources_agree(self) -> None:
        self.assertEqual(
            {
                ctal._FALLBACK_VERSION,
                ctal.__version__,
                _pyproject()["project"]["version"],
                _citation_version(),
            },
            {EXPECTED_VERSION},
        )


class ChangelogTests(unittest.TestCase):
    def test_changelog_has_release_section(self) -> None:
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"[{EXPECTED_VERSION}]", text)
        self.assertIn("### Added", text)
        self.assertIn("### Security and privacy", text)
        self.assertIn("### Known limitations", text)


class CitationTests(unittest.TestCase):
    def test_citation_has_required_fields(self) -> None:
        text = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
        for field in ("cff-version:", "title:", "authors:", "version:", "license:", "abstract:"):
            with self.subTest(field=field):
                self.assertIn(field, text)

    def test_citation_does_not_invent_identifiers(self) -> None:
        text = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8").lower()
        for forbidden in ("doi:", "orcid"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, text)


class GovernanceFilesTests(unittest.TestCase):
    def test_required_governance_files_exist(self) -> None:
        for name in (
            "LICENSE",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            "CHANGELOG.md",
            "CITATION.cff",
            "MANIFEST.in",
            "docs/reproducibility.md",
            "docs/architecture.md",
            "docs/releases/v0.1.0.md",
            "docs/release-checklist.md",
        ):
            with self.subTest(file=name):
                self.assertTrue((REPO_ROOT / name).is_file(), name)


class BuildConfigTests(unittest.TestCase):
    def test_extras_are_declared(self) -> None:
        extras = _pyproject()["project"]["optional-dependencies"]
        self.assertIn("ml", extras)
        self.assertIn("ui", extras)
        self.assertIn("dev", extras)
        self.assertTrue(any("build" in dep for dep in extras["dev"]))

    def test_console_entry_point(self) -> None:
        self.assertEqual(_pyproject()["project"]["scripts"]["ctal"], "ctal.__main__:main")

    def test_demo_assets_are_declared_as_package_data(self) -> None:
        data = _pyproject()["tool"]["setuptools"]["package-data"]
        self.assertIn("ctal.dashboard.demo_assets", data)

    def test_no_invented_project_urls(self) -> None:
        # We must not fabricate a repository/DOI/issue URL.
        self.assertNotIn("urls", _pyproject()["project"])


class CliBannerTests(unittest.TestCase):
    def _run(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch("sys.argv", ["ctal", *argv]):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    main()
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def test_version_flag(self) -> None:
        code, out, _ = self._run("--version")
        self.assertEqual(code, 0)
        self.assertIn(EXPECTED_VERSION, out)
        self.assertIn("Cloud Threat Anomaly Lab", out)

    def test_top_level_help(self) -> None:
        code, out, _ = self._run("--help")
        self.assertEqual(code, 0)
        for command in ("generate", "detect", "benchmark", "ablation", "train",
                        "ml-benchmark", "dashboard"):
            with self.subTest(command=command):
                self.assertIn(command, out)

    def test_each_subcommand_help(self) -> None:
        for command in ("generate", "detect", "benchmark", "ablation", "train",
                        "ml-benchmark", "dashboard"):
            with self.subTest(command=command):
                code, out, _ = self._run(command, "--help")
                self.assertEqual(code, 0)
                self.assertTrue(out.strip())

    def test_model_commands_warn_about_trusted_artifacts(self) -> None:
        for command in ("train", "ml-benchmark", "dashboard", "detect"):
            with self.subTest(command=command):
                _, out, _ = self._run(command, "--help")
                self.assertIn("trusted", out.lower())

    def test_no_subcommand_errors_without_traceback(self) -> None:
        code, _, err = self._run()
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()

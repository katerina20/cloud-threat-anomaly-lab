"""Developer-facing release preflight for CTAL.

Runs a sequence of pass/fail checks and prints a concise report. Intended to be
run from the repository root:

    python scripts/validate_release.py
    python scripts/validate_release.py --skip-build   # skip build + install stages

The core stages import only the standard library and pure-Python CTAL constants.
scikit-learn and Streamlit are never imported here; the wheel-install smoke test
runs the installed CLI in a separate throwaway virtual environment via subprocess.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import artifact_manifest  # noqa: E402
import sync_demo_assets  # noqa: E402

REQUIRED_FILES = (
    "LICENSE",
    "README.md",
    "CHANGELOG.md",
    "CITATION.cff",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "MANIFEST.in",
    "pyproject.toml",
    "release/v0.1.0-artifact-manifest.json",
    "docs/reproducibility.md",
    "docs/architecture.md",
    "docs/releases/v0.1.0.md",
    "docs/release-checklist.md",
)

_ABS_PATH_RE = re.compile(r"(^[A-Za-z]:[\\/])|(^/home/)|(^/Users/)|(scratchpad)")

_REPO_URL = "https://github.com/katerina20/cloud-threat-anomaly-lab"


def _walk(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)
    else:
        yield value


def _pyproject_version() -> str:
    import tomllib

    data = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _citation_version() -> str | None:
    # Minimal line parse to avoid a runtime YAML dependency.
    for line in (_REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("version:"):
            return stripped.split(":", 1)[1].strip().strip('"').strip("'")
    return None


# --------------------------------------------------------------------------
# Stages: each returns (ok, detail)
# --------------------------------------------------------------------------


def check_version_consistency() -> tuple[bool, str]:
    from ctal import _FALLBACK_VERSION

    pyproject = _pyproject_version()
    citation = _citation_version()
    changelog = (_REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = {
        "pyproject": pyproject,
        "ctal._FALLBACK_VERSION": _FALLBACK_VERSION,
        "CITATION.cff": citation,
    }
    distinct = {v for v in versions.values() if v is not None}
    problems = []
    if len(distinct) != 1:
        problems.append(f"version mismatch: {versions}")
    if citation is None:
        problems.append("CITATION.cff has no version")
    if f"[{pyproject}]" not in changelog and f"## {pyproject}" not in changelog:
        problems.append(f"CHANGELOG.md has no section for {pyproject}")
    if problems:
        return False, "; ".join(problems)
    return True, f"all sources agree on {pyproject}"


def check_metadata_urls() -> tuple[bool, str]:
    import tomllib

    data = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    urls = data.get("project", {}).get("urls", {})
    problems = []
    if urls.get("Repository") != _REPO_URL:
        problems.append(f"pyproject Repository URL is {urls.get('Repository')!r}")
    non_https = [f"{k}={v}" for k, v in urls.items() if not str(v).startswith("https://")]
    if non_https:
        problems.append("non-HTTPS pyproject URLs: " + ", ".join(non_https))
    citation = (_REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    if f'repository-code: "{_REPO_URL}"' not in citation:
        problems.append("CITATION.cff missing repository-code URL")
    if problems:
        return False, "; ".join(problems)
    return True, "pyproject and CITATION.cff URLs consistent and HTTPS"


def check_required_files() -> tuple[bool, str]:
    missing = [name for name in REQUIRED_FILES if not (_REPO_ROOT / name).is_file()]
    if missing:
        return False, "missing: " + ", ".join(missing)
    return True, f"{len(REQUIRED_FILES)} required files present"


def check_artifact_manifest() -> tuple[bool, str]:
    problems = artifact_manifest.verify_manifest()
    if problems:
        return False, "; ".join(problems)
    return True, f"{len(artifact_manifest.RELEASE_ARTIFACTS)} artifacts verified"


def check_packaged_demo_assets() -> tuple[bool, str]:
    drift = sync_demo_assets.check()
    if drift:
        return False, "; ".join(drift)
    return True, "packaged copies match canonical"


def check_reports_valid() -> tuple[bool, str]:
    problems: list[str] = []
    json_paths = list(_REPO_ROOT.glob("reports/*.json"))
    json_paths += list(_REPO_ROOT.glob("datasets/*.json"))
    json_paths.append(_REPO_ROOT / "release/v0.1.0-artifact-manifest.json")
    for path in json_paths:
        text = path.read_text(encoding="utf-8")
        if "NaN" in text or "Infinity" in text:
            problems.append(f"{path.name}: literal NaN/Infinity token")
        data = json.loads(text)
        for value in _walk(data):
            if isinstance(value, float) and not math.isfinite(value):
                problems.append(f"{path.name}: non-finite float")
            if isinstance(value, str) and _ABS_PATH_RE.search(value):
                problems.append(f"{path.name}: absolute/local path: {value[:50]}")
    for path in _REPO_ROOT.glob("reports/*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            for value in _walk(json.loads(line)):
                if isinstance(value, float) and not math.isfinite(value):
                    problems.append(f"{path.name}: non-finite float")
    if problems:
        return False, "; ".join(sorted(set(problems)))
    return True, "no NaN/Infinity or absolute paths in committed artifacts"


def check_no_tracked_models() -> tuple[bool, str]:
    try:
        tracked = subprocess.run(
            ["git", "ls-files"],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        return False, f"could not list tracked files: {exc}"
    binaries = [name for name in tracked if name.endswith((".joblib", ".pkl", ".pickle"))]
    if binaries:
        return False, "tracked model binaries: " + ", ".join(binaries)
    return True, "no tracked model binaries"


def _build(dist_dir: Path) -> tuple[bool, str]:
    result = subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(dist_dir)],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return False, f"build failed:\n{result.stdout[-800:]}\n{result.stderr[-800:]}"
    return True, "ok"


def _inspect_archives(dist_dir: Path) -> tuple[bool, str]:
    import tarfile
    import zipfile

    wheels = list(dist_dir.glob("*.whl"))
    sdists = list(dist_dir.glob("*.tar.gz"))
    if not wheels or not sdists:
        return False, "missing wheel or sdist"

    wheel_zip = zipfile.ZipFile(wheels[0])
    wheel_names = wheel_zip.namelist()
    demo = [n for n in wheel_names if "demo_assets" in n and n.endswith((".json", ".jsonl"))]
    problems = []
    metadata_files = [n for n in wheel_names if n.endswith(".dist-info/METADATA")]
    if not metadata_files:
        problems.append("wheel has no METADATA file")
    else:
        metadata = wheel_zip.read(metadata_files[0]).decode("utf-8")
        if f"Project-URL: Repository, {_REPO_URL}" not in metadata:
            problems.append("wheel METADATA missing Repository project URL")
    if len(demo) != 12:
        problems.append(f"wheel has {len(demo)} demo assets, expected 12")
    if any(n.endswith(".joblib") for n in wheel_names):
        problems.append("wheel contains a .joblib model")
    for pkg in ("ctal/detection/", "ctal/evaluation/", "ctal/ml/", "ctal/dashboard/"):
        if not any(n.startswith(pkg) for n in wheel_names):
            problems.append(f"wheel missing package {pkg}")

    sdist_names = tarfile.open(sdists[0]).getnames()
    if any(n.endswith(".joblib") for n in sdist_names):
        problems.append("sdist contains a .joblib model")
    if not any(n.endswith("demo_assets/datasets/demo.jsonl") for n in sdist_names):
        problems.append("sdist missing packaged demo assets")

    if problems:
        return False, "; ".join(problems)
    return True, f"wheel + sdist contents ok ({len(demo)} demo assets, no models)"


def _wheel_smoke_test(dist_dir: Path) -> tuple[bool, str]:
    wheels = list(dist_dir.glob("*.whl"))
    if not wheels:
        return False, "no wheel to install"
    wheel = wheels[0]

    with tempfile.TemporaryDirectory() as tmp:
        env_dir = Path(tmp) / "venv"
        work_dir = Path(tmp) / "work"  # outside the repository
        work_dir.mkdir()
        venv.create(env_dir, with_pip=True)
        py = env_dir / ("Scripts" if os.name == "nt" else "bin") / (
            "python.exe" if os.name == "nt" else "python"
        )

        install = subprocess.run(
            [str(py), "-m", "pip", "install", str(wheel)],
            capture_output=True,
            text=True,
        )
        if install.returncode != 0:
            return False, f"wheel install failed:\n{install.stderr[-800:]}"

        checks = [
            [str(py), "-c", "import ctal; print(ctal.__version__)"],
            [str(py), "-m", "ctal", "--version"],
            [str(py), "-m", "ctal", "--help"],
            [str(py), "-m", "ctal", "generate", "--users", "8", "--days", "2",
             "--seed", "1", "--out", str(work_dir / "d.jsonl")],
            [str(py), "-m", "ctal", "detect", "--input", str(work_dir / "d.jsonl"),
             "--out", str(work_dir / "a.jsonl"), "--summary", str(work_dir / "s.json")],
            [str(py), "-m", "ctal", "benchmark", "--input", str(work_dir / "d.jsonl"),
             "--out", str(work_dir / "b.json"), "--markdown", str(work_dir / "b.md")],
        ]
        for cmd in checks:
            result = subprocess.run(cmd, cwd=str(work_dir), capture_output=True, text=True)
            if result.returncode != 0:
                return False, f"command failed: {' '.join(cmd[-3:])}\n{result.stderr[-400:]}"

        # Core import must not drag in the optional heavy dependencies.
        probe = (
            "import sys, ctal, ctal.detection, ctal.evaluation\n"
            "bad=[m for m in ('sklearn','streamlit','plotly','numpy','joblib') if m in sys.modules]\n"
            "assert not bad, bad\n"
            "print('lazy-ok')\n"
        )
        result = subprocess.run([str(py), "-c", probe], capture_output=True, text=True)
        if result.returncode != 0:
            return False, f"core import pulled optional deps: {result.stdout} {result.stderr[-300:]}"

    return True, "installed wheel smoke test passed (core-only, outside repo)"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip the build, archive-inspection, and wheel-install stages.",
    )
    args = parser.parse_args()

    stages: list[tuple[str, callable]] = [
        ("version consistency", check_version_consistency),
        ("metadata URLs", check_metadata_urls),
        ("required files", check_required_files),
        ("artifact manifest", check_artifact_manifest),
        ("packaged demo assets", check_packaged_demo_assets),
        ("committed report validity", check_reports_valid),
        ("no tracked model binaries", check_no_tracked_models),
    ]

    results: list[tuple[str, bool, str]] = []
    for name, fn in stages:
        try:
            ok, detail = fn()
        except Exception as exc:  # a crashing check is a failure, reported clearly
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        results.append((name, ok, detail))

    if not args.skip_build:
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp) / "dist"
            dist_dir.mkdir()
            build_ok, build_detail = _build(dist_dir)
            results.append(("package build", build_ok, build_detail))
            if build_ok:
                results.append(("archive contents", *_inspect_archives(dist_dir)))
                results.append(("installed-wheel smoke test", *_wheel_smoke_test(dist_dir)))
    else:
        results.append(("package build", True, "skipped (--skip-build)"))

    print("\nCTAL release validation")
    print("=" * 60)
    all_ok = True
    for name, ok, detail in results:
        mark = "PASS" if ok else "FAIL"
        all_ok = all_ok and ok
        print(f"[{mark}] {name}: {detail}")
    print("=" * 60)
    print("RESULT:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

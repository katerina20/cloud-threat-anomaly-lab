# Contributing

Contributions are welcome through focused issues and pull requests. By participating you
agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development installation

CTAL targets Python 3.11+ and the standard library for its core. Optional detectors and
the dashboard live behind extras.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[ml,ui,dev]"    # core + Isolation Forest + dashboard + build tooling
```

Install only what you need:

- Core (rules, statistics, benchmarks, ablation): `pip install -e .`
- ML (Isolation Forest): `pip install -e ".[ml]"` (adds scikit-learn)
- UI (dashboard): `pip install -e ".[ui]"` (adds streamlit, plotly)
- Release/build tooling: `pip install -e ".[dev]"` (adds `build`)

Core import must never require scikit-learn, streamlit, plotly, numpy, or joblib; these
are imported lazily only when their feature is used. Please keep it that way.

## Running tests

```bash
python -m unittest discover -s tests -v
```

The full suite runs with all extras installed. Add or update tests with every change.

## Clean-room and data rules

- Use only synthetic or clearly public data. All bundled datasets are synthetic.
- Do not submit production logs, personal data, credentials, tokens, secrets, or
  employer/client information in issues, pull requests, code, tests, or fixtures.
- Do not copy employer or client code, schemas, detection rules, queries, screenshots, or
  terminology. See [SECURITY.md](SECURITY.md).
- Capture screenshots only from the synthetic demo (`ctal dashboard --demo`).

## Reports, artifacts, and models

- Committed demo reports are byte-reproducible from the committed datasets (except
  `processing_duration_ms` timing fields). See [docs/reproducibility.md](docs/reproducibility.md).
- If a change intentionally alters a committed report, regenerate it with the documented
  command, keep line endings as LF, and explain the difference in the pull request.
- After changing any committed demo artifact, resynchronize the packaged copies and update
  the artifact manifest:

  ```bash
  python scripts/sync_demo_assets.py
  python scripts/artifact_manifest.py --generate
  ```

- Verify hashes before opening a pull request:

  ```bash
  python scripts/artifact_manifest.py
  python scripts/sync_demo_assets.py --check
  python scripts/validate_release.py        # full release preflight
  ```

- **Never commit binary model files** (`*.joblib`) or trained-model metadata. Models are
  trained to temporary or ignored paths and treated as trusted local artifacts.

## Pull request expectations

- Keep changes small, focused, and documented.
- Explain any new detection assumption and its limitations honestly; do not claim
  production effectiveness or universal detector superiority.
- Do not introduce new core runtime dependencies. Keep release tooling out of the core.
- Ensure `python -m unittest discover -s tests` passes and no report contains `NaN` or
  `Infinity`.

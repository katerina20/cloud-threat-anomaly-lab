# Release checklist

A manual gate for cutting a CTAL release. This milestone does **not** create a tag or a
GitHub release; the last two items are intentionally left unchecked.

Run the automated preflight first — it covers most of the boxes below:

```bash
python scripts/validate_release.py
```

## Preparation

- [ ] Clean test run: `python -m unittest discover -s tests -v` passes.
- [ ] Version consistency: `pyproject.toml`, `ctal.__version__` / `_FALLBACK_VERSION`,
      `CITATION.cff`, and `CHANGELOG.md` all agree (`ctal --version` prints it).
- [ ] Changelog has a dated section for this version.
- [ ] Citation metadata (`CITATION.cff`) is present and parses.
- [ ] Governance files present: `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`,
      `CODE_OF_CONDUCT.md`.

## Artifacts and reports

- [ ] Artifact hashes verify: `python scripts/artifact_manifest.py`.
- [ ] Packaged demo resources in sync: `python scripts/sync_demo_assets.py --check`.
- [ ] Reports reproduce from the committed datasets (timing excluded).
- [ ] No committed report contains `NaN` or `Infinity`.
- [ ] No committed artifact contains an absolute local path.

## Build and packaging

- [ ] Build succeeds: `python -m build` produces a wheel and an sdist.
- [ ] Wheel inspection: contains `ctal` and all subpackages plus the 12 packaged demo
      artifacts; contains no `.joblib`.
- [ ] Sdist inspection: contains the packaged demo artifacts, `LICENSE`, `README.md`,
      `CHANGELOG.md`, `CITATION.cff`, docs; contains no `.joblib`.

## Clean installations (throwaway virtual environments)

- [ ] Clean core install: `pip install <wheel>`; `ctal --version`, `--help`, `generate`,
      rule detect, statistical detect, benchmark, ablation all work; core import pulls in
      no scikit-learn/streamlit/plotly/numpy/joblib.
- [ ] Clean ML install (`.[ml]`): normal-only generation, train to a temporary model,
      Isolation Forest detect, ML benchmark; no binary model committed.
- [ ] Clean UI install (`.[ui]`): dashboard package imports, `ctal dashboard --help`, demo
      artifact discovery from packaged resources, Streamlit AppTest demo mode.
- [ ] Combined install (`.[ml,ui]`): dashboard demo mode; trusted local model support; no
      browser model upload.
- [ ] Installed-package dashboard demo works with the working directory **outside** the
      repository.

## Integrity

- [ ] No binary model tracked (`git ls-files | grep -i joblib` is empty).
- [ ] No private data, credentials, or employer/client information anywhere.
- [ ] Documentation reviewed for accuracy and restrained language.
- [ ] Screenshots (if any) captured using synthetic demo data only.

## Publishing (not part of this milestone)

- [ ] Create the release tag.
- [ ] Create the GitHub release.

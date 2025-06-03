# Reproducibility guide

This guide gives the exact commands to reproduce every CTAL v0.1.0 result, and states
precisely which committed artifacts are byte-reproducible and which are not.

All commands assume a POSIX shell from the repository root. On Windows PowerShell, replace
line continuations and `source .venv/bin/activate` with `.venv\Scripts\activate`.

## What is (and is not) byte-reproducible

| Artifact class | Byte-reproducible? | Why |
|----------------|--------------------|-----|
| Committed **datasets** (`datasets/demo*.jsonl`) | No — semantic only | The generator assigns random UUID `event_id`/`incident_id`. Regeneration reproduces every other field exactly, but not the identifiers, so raw bytes differ. These are the **fixed committed inputs**. |
| Committed **reports** (`reports/*.json`, `*.jsonl`) | Yes, from the committed datasets | Detection, statistics, ablation, and frozen Isolation Forest inference are deterministic given the committed datasets. |
| Timing fields (`processing_duration_ms`) | No | Wall-clock timing varies by machine. Excluded from semantic comparison and from the artifact manifest's configuration section. |

Line endings are always LF. The serializers force LF so hashes are identical on Windows,
macOS, and Linux.

The `reports/demo-benchmark.*`, `reports/demo-baseline-ablation.*`, and
`reports/demo-ml-benchmark.*` files contain `processing_duration_ms`; compare them with
timing excluded (see [Excluding timing](#excluding-timing-from-comparisons)).

## 1. Create a virtual environment

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
```

## 2. Install core dependencies

```bash
pip install -e .
```

## 3. Install ML and UI extras

```bash
pip install -e ".[ml,ui,dev]"
```

## 4. Run all tests

```bash
python -m unittest discover -s tests -v
```

## 5. Generate a normal synthetic dataset (the demo evaluation dataset)

The committed `datasets/demo.jsonl` was produced with:

```bash
ctal generate --users 20 --days 7 --seed 42 --out datasets/demo.jsonl
```

This reproduces the committed dataset **semantically** (801 events, identical fields except
the random UUID identifiers). Do not overwrite the committed file unless you intend to
change it.

## 6. Generate the normal-only ML training dataset

The committed `datasets/demo-ml-training.jsonl` was produced with:

```bash
ctal generate --users 40 --days 14 --seed 31415 --normal-only --out datasets/demo-ml-training.jsonl
```

Semantic-only reproduction (3252 normal events).

## 7. Run rule detection

```bash
ctal detect \
  --input datasets/demo.jsonl \
  --out reports/demo-alerts.jsonl \
  --summary reports/demo-detection-summary.json \
  --threshold 25
```

Byte-identical to the committed rule reports.

## 8. Run statistical-always detection

```bash
ctal detect \
  --detector statistical \
  --input datasets/demo.jsonl \
  --out reports/demo-statistical-alerts.jsonl \
  --summary reports/demo-statistical-summary.json \
  --threshold 25
```

## 9. Run statistical risk-gated detection

```bash
ctal detect \
  --detector statistical \
  --baseline-policy risk-gated \
  --baseline-gate-threshold 25 \
  --input datasets/demo.jsonl \
  --out reports/demo-statistical-risk-gated-alerts.jsonl \
  --summary reports/demo-statistical-risk-gated-summary.json \
  --threshold 25
```

`--baseline-gate-threshold` controls when the risk-gated policy withholds an event from the
statistical baseline. It is separate from `--threshold`, which controls alert output.

## 10. Train a temporary Isolation Forest model

Train to a temporary or ignored path. **Never commit the `.joblib` file.**

```bash
mkdir -p models
ctal train \
  --detector isolation-forest \
  --input datasets/demo-ml-training.jsonl \
  --model models/demo-isolation-forest.joblib \
  --metadata models/demo-isolation-forest-metadata.json \
  --n-estimators 200 \
  --random-state 42 \
  --tail-start-quantile 0.98
```

## 11. Run Isolation Forest detection

```bash
ctal detect \
  --detector isolation-forest \
  --model models/demo-isolation-forest.joblib \
  --input datasets/demo.jsonl \
  --out reports/demo-isolation-forest-alerts.jsonl \
  --summary reports/demo-isolation-forest-summary.json \
  --threshold 25
```

The alert JSONL is byte-identical to the committed file. The summary records the model path
you passed; the committed summary uses the relative path `models/demo-isolation-forest.joblib`
so no local absolute path is embedded.

## 12. Run the rule/statistical benchmark

```bash
ctal benchmark \
  --input datasets/demo.jsonl \
  --out reports/demo-benchmark.json \
  --markdown reports/demo-benchmark.md \
  --threshold 25
```

Byte-identical except `processing_duration_ms`.

## 13. Run baseline-policy ablation

```bash
ctal ablation \
  --input datasets/demo.jsonl \
  --out reports/demo-baseline-ablation.json \
  --markdown reports/demo-baseline-ablation.md \
  --threshold 25 \
  --baseline-gate-threshold 25
```

## 14. Run the four-method ML benchmark

```bash
ctal ml-benchmark \
  --training-input datasets/demo-ml-training.jsonl \
  --input datasets/demo.jsonl \
  --out reports/demo-ml-benchmark.json \
  --markdown reports/demo-ml-benchmark.md \
  --threshold 25 \
  --random-state 42 \
  --tail-start-quantile 0.98
```

Byte-identical except `processing_duration_ms`. The example-alert selection is stable and
identifier-independent: for equal risk scores it preserves evaluation-input order, so
arbitrary UUID values never determine which examples appear.

## 15. Verify artifact hashes

```bash
python scripts/artifact_manifest.py            # recompute and compare SHA-256
python scripts/sync_demo_assets.py --check     # packaged copies match canonical
```

The manifest lives at `release/v0.1.0-artifact-manifest.json`. Regenerate it only when a
committed artifact intentionally changes:

```bash
python scripts/artifact_manifest.py --generate
```

## 16. Launch the dashboard demo

```bash
ctal dashboard --demo
```

Demo mode reads the committed (or packaged) synthetic artifacts. This works from a source
checkout and from an installed wheel outside the repository, because the demo artifacts ship
inside the package.

## 17. Build the wheel and sdist

```bash
python -m build
```

Outputs `dist/*.whl` and `dist/*.tar.gz`. These are build artifacts and are not committed.

## 18. Validate the installed wheel

```bash
python scripts/validate_release.py
```

This runs version-consistency, manifest, packaged-resource, `NaN`/`Infinity`, and no-tracked-
binary-model checks, builds the distributions, inspects their contents, and smoke-tests the
installed wheel in a throwaway environment.

## Excluding timing from comparisons

Reports with `processing_duration_ms` are reproducible only after timing is excluded. To
compare a regenerated JSON report against the committed one:

```bash
python - <<'PY'
import json

def strip_timing(obj):
    if isinstance(obj, dict):
        return {k: (0 if k == "processing_duration_ms" else strip_timing(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_timing(x) for x in obj]
    return obj

a = strip_timing(json.load(open("reports/demo-ml-benchmark.json")))
b = strip_timing(json.load(open("/path/to/regenerated.json")))
print("equal ignoring timing:", a == b)
PY
```

Never commit binary model files, and never instruct anyone to do so. Models are trained to
temporary or ignored paths and treated as trusted local artifacts.

# Cloud Threat Anomaly Lab (CTAL)

**A privacy-safe foundation for explainable cloud threat detection and reproducible benchmarking.**

CTAL defines a stable cloud-security event schema, produces deterministic synthetic datasets
containing normal behavior and labeled attack scenarios, scores those events with three
complementary transparent detectors, and benchmarks them reproducibly. It intentionally does
**not** use employer, client, or production data.

## Release status

**Version 0.1.0 — initial research and demonstration release.** CTAL is an open-source lab
for explainable cloud-security anomaly detection on synthetic data. It is **not** a complete
SIEM, is **not** production-ready, and has **not** been validated on real enterprise
environments. Where performance is mentioned, it always refers to one synthetic dataset at a
stated threshold and detector; see [benchmark limitations](#current-limitations).

- Release notes: [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Reproducibility: [docs/reproducibility.md](docs/reproducibility.md)

## Current scope

### v0.1 foundation
- Canonical JSONL event schema
- Deterministic synthetic data generator
- Normal user and service-account activity
- Six labeled cloud-security scenarios
- Incident IDs for future timeline correlation
- Built-in validation
- Unit tests
- GitHub Actions CI
- Ready-to-use demo dataset

### v0.2 explainable rule-based detection
- Sequential per-actor behavioral baselines
- Twelve transparent, weighted rules
- Risk score (0–100), severity, matched rules, and plain-English explanations
- JSONL alert output and a JSON summary report
- `ctal detect` CLI command
- Standard library only, no ML, no external services

### v0.3 statistical detection and benchmarking
- Robust statistical behavioral detector (median/MAD in log space)
- Hierarchical numeric baselines with bounded history
- Two statistical signals with explanations and machine-readable context
- Detector selection via `ctal detect --detector`
- Event-, incident-, and scenario-level evaluation
- `ctal benchmark` CLI command with JSON and Markdown reports
- Still standard library only, and still not machine learning

### v0.4 baseline update policies and contamination ablation
- Configurable statistical baseline update policies (`always`, `risk-gated`)
- Per-result baseline-update diagnostics and run-level update counters
- `ctal detect --baseline-policy` and `--baseline-gate-threshold`
- `ctal ablation` CLI command comparing the policies with JSON and Markdown reports
- Per-scenario score trajectories and contamination indicators
- Default behavior unchanged: without the new flags, detection works exactly as before

### v0.5 Isolation Forest with frozen holdout inference
- Optional ML extra (`pip install 'cloud-threat-anomaly-lab[ml]'`, scikit-learn only)
- Structurally label-free and identifier-free ML feature contract
- `ctal generate --normal-only` for a known-clean synthetic training baseline
- `ctal train` producing a versioned, hashed model bundle with JSON metadata
- `ctal detect --detector isolation-forest --model ...` frozen holdout inference
- Empirical percentile calibration onto the existing 0-100 risk scale
- Contextual observations that are explicitly not exact model attribution
- `ctal ml-benchmark` comparing four methods on the same evaluation dataset
- Rule and statistical detection remain unchanged and dependency-free

### v0.6 local investigation dashboard
- Optional UI extra (`pip install 'cloud-threat-anomaly-lab[ui]'`, Streamlit + Plotly)
- `ctal dashboard` launcher with demo and analyze modes
- In-memory JSONL upload validated through the existing SecurityEvent schema
- Rule, statistical (both baseline policies), and trusted-model Isolation Forest analysis
- Overview metrics, filterable alert table, alert detail, and activity timeline
- Committed four-method benchmark and baseline-ablation visualizations
- JSONL, CSV, and JSON exports generated in memory
- Privacy-by-design messaging and trusted-model-artifact handling
- A local analysis and demonstration tool — deliberately not a SIEM

## Included scenarios

1. Login from a new region and unseen IP
2. Repeated failed authentication followed by success
3. Privilege escalation
4. Unexpected production-secret access
5. Abnormal bulk data download
6. Privileged Kubernetes pod execution

## Installation

CTAL targets Python 3.11+. The core is standard-library only; optional detectors and the
dashboard live behind extras.

| Install | Command | Adds | Enables |
|---------|---------|------|---------|
| Core | `pip install cloud-threat-anomaly-lab` | — | generate, rule + statistical detect, benchmark, ablation |
| ML | `pip install "cloud-threat-anomaly-lab[ml]"` | scikit-learn | train, Isolation Forest detect, ml-benchmark |
| UI | `pip install "cloud-threat-anomaly-lab[ui]"` | streamlit, plotly | `ctal dashboard` |
| Combined | `pip install "cloud-threat-anomaly-lab[ml,ui]"` | all of the above | trusted-model dashboard analysis |

From a source checkout, replace the package name with `-e .` (for example
`pip install -e ".[ml,ui,dev]"`). Core import never requires scikit-learn, streamlit,
plotly, numpy, or joblib — those load lazily only when their feature is used.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -e .
ctal --version
ctal generate --users 25 --days 7 --seed 42 --out datasets/local-demo.jsonl
ctal detect --input datasets/local-demo.jsonl --out reports/local-alerts.jsonl --summary reports/local-summary.json
```

Or without installing the package:

```bash
PYTHONPATH=src python -m ctal generate   --users 25   --days 7   --seed 42   --out datasets/local-demo.jsonl
```

Run tests:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Detection

`ctal detect` scores every event with the rule-based engine, writes the alerts to JSONL,
and writes a summary report:

```bash
ctal detect \
  --input datasets/demo.jsonl \
  --out reports/demo-alerts.jsonl \
  --summary reports/demo-detection-summary.json \
  --threshold 25
```

| Argument | Description |
|----------|-------------|
| `--input` | Required. JSONL file of `SecurityEvent` records. |
| `--out` | Alert JSONL output path. Default `reports/alerts.jsonl`. |
| `--summary` | Summary JSON output path. Default `reports/detection-summary.json`. |
| `--threshold` | Minimum risk score reported as an alert, 0–100. Default `25`. |

Every event receives a risk score from 0 to 100, built by summing the weights of the rules
it matched and capping the total at 100. Severity follows directly from the score:

| Score | Severity |
|-------|----------|
| 0–24 | `low` |
| 25–49 | `medium` |
| 50–74 | `high` |
| 75–100 | `critical` |

The default threshold of 25 reports `medium` and above.

### Example alert

```json
{
  "event_id": "evt-...",
  "timestamp": "2026-01-06T04:20:00+00:00",
  "actor_id": "service-account-004",
  "incident_id": "inc-...",
  "risk_score": 85,
  "severity": "critical",
  "matched_rules": [
    "new_source_ip",
    "new_source_region",
    "privileged_kubernetes_execution",
    "first_time_sensitive_resource_access"
  ],
  "reasons": [
    "Source IP 203.0.113.199 has not previously been observed for this actor.",
    "Source region eu-west has not previously been observed for this actor.",
    "Interactive Kubernetes execution on production workload cluster/prod/pod/payments.",
    "First observed access by this actor to critical-sensitivity production resource cluster/prod/pod/payments."
  ],
  "action": "kubernetes.pod.exec",
  "environment": "production",
  "resource_id": "cluster/prod/pod/payments",
  "source_ip": "203.0.113.199",
  "source_region": "eu-west"
}
```

### Event ordering

**CTAL processes events by timestamp and preserves original input order for exact
timestamp ties. Arbitrary event identifiers do not determine behavioral baseline
order.** One shared utility (`stable_chronological_order`) implements this contract for
every detector, ML training, evaluation, and the dashboard, so changing UUID values can
never change any score, baseline, novelty feature, or result order.

For exact timestamp ties, source-row order is treated as the available ordering signal.
Changing source-row order may affect sequential behavioral analysis — that is a defined
property, not an accident: two events at the same instant have no other honest ordering
evidence.

### Sequential baselines

The engine processes events in chronological order and keeps a per-actor baseline of
previously seen IPs, regions, actions, resources, resource types, environments,
action/resource pairs, and activity hours.

Each event is scored against the baseline **as it stood before that event**, and only then
folded into it. No future event can influence an earlier score, which keeps results honest
and reproducible.

Because an actor's first few events have nothing to compare against, baseline-dependent
rules (`new_source_ip`, `new_source_region`, `unusual_activity_hour`,
`first_time_sensitive_resource_access`) stay silent until the actor has at least
`MIN_BASELINE_EVENTS = 3` prior events. Direct high-risk rules such as privilege escalation
still fire immediately.

### Ground-truth labels are excluded from detection

**The synthetic labels `is_anomaly`, `scenario`, and `incident_id` are never used as
detector features.** They play no part in any risk score, severity, matched rule, or
explanation.

This is enforced structurally, not by convention: rules never see a `SecurityEvent`. They
receive an `EventFeatures` projection that does not contain those fields at all, so a rule
cannot read them. `incident_id` is copied onto the result afterwards as contextual metadata
for correlation only. The labels exist purely for evaluation and reporting, and a test
asserts that two events differing only in those three fields produce an identical score,
severity, rule list, and explanation.

Full rule and weight reference: [docs/detection-methodology.md](docs/detection-methodology.md).

## Statistical detection

The statistical detector answers a different question from the rules: **is this event's
numeric activity unusually large for this actor's own history?**

```bash
ctal detect \
  --detector statistical \
  --input datasets/demo.jsonl \
  --out reports/demo-statistical-alerts.jsonl \
  --summary reports/demo-statistical-summary.json \
  --threshold 25
```

`--detector` accepts `rule` (the default) or `statistical`. Omitting it keeps the original
rule-based behavior exactly as before.

It is **not** machine learning. There is no model and no training phase — it is robust
descriptive statistics with fixed, published thresholds. For each event it compares
`request_count_5m` and `bytes_transferred` against the actor's prior values using the
median and median absolute deviation in `log1p` space, and scores only the upper tail:

| Robust z | Weight |
|----------|--------|
| >= 3.5 and < 5.0 | +20 |
| >= 5.0 and < 8.0 | +30 |
| >= 8.0 | +40 |

Baselines are selected from the most specific scope with at least 8 prior observations —
`actor + action`, then `actor + resource_type`, then `actor` — and never fall back to other
actors' history. Insufficient history produces no signal rather than an alert.

Example statistical alert reason:

```
Data transfer volume is a statistical outlier: 1.50 GB versus a historical median of
3.43 MB; robust z-score 11.15 using 8 prior actor/resource-type observations.
```

Full method reference:
[docs/statistical-detection-methodology.md](docs/statistical-detection-methodology.md).

### Baseline contamination

The statistical detector is an online learner: each event is scored against the actor's
prior history and then folded into it. When every event enters the baseline — including
alerting ones — an attacker's own activity widens their baseline, and each later attack
event looks *less* anomalous than the one before it. In the bundled demo, the four
`bulk_data_download` events escalate from 1.50 GB to 2.25 GB while their scores fall
(70, 70, 50, 50). This score decay is measurable and is documented rather than hidden.

### Baseline update policies

`ctal detect --detector statistical` accepts a baseline update policy:

- **`always`** (default): every scored event updates the baseline. This preserves the
  original behavior exactly and keeps existing runs reproducible.
- **`risk-gated`** (experimental): each event is scored first; if its statistical risk
  score is below the baseline gate threshold it updates the baseline, otherwise it is
  withheld entirely. The gate uses only the detector's own score for the current event —
  never ground-truth labels, never rule-based signals, never future events.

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

**The alert threshold and the baseline gate threshold are different decisions.**
`--threshold` controls which results are written as alerts; `--baseline-gate-threshold`
controls whether an event's metrics update statistical history. They share a default of
25 but can be set independently. The gate threshold accepts 0–100: a gate of 0 withholds
every event, and a gate of 100 withholds only score-100 events. Cold-start events score
0 and therefore update the baseline whenever the gate is above 0.

The gate is event-level, not per-metric: withholding a suspicious event also excludes
its normal metric observations. Risk-gating is not presented as an optimal policy — a
gated baseline can go stale, and an attacker who stays below the gate can still reshape
it. Every statistical result records `baseline_updated` and a plain-English
`baseline_update_reason`, and every statistical summary reports how many updates were
applied and skipped.

### Rule-based vs statistical vs Isolation Forest

The three detectors are complementary by design, not competing implementations:

| | Rule-based | Statistical | Isolation Forest |
|---|---|---|---|
| Asks | Does this match a known-bad pattern? | Is this unusual for this actor? | Is this a global behavioral outlier versus a separate training baseline? |
| Inputs | Categorical: IP, region, action, sensitivity, environment | Numeric: request velocity, transfer volume | Mixed vector: volumes, hour, categories, actor-relative novelty flags |
| Needs history | 3 prior events (categorical rules only) | 8 prior observations | A separate training dataset (3 prior events per fitted actor row) |
| Learning | None | None (descriptive statistics) | Unsupervised, trained once, frozen at inference |
| Catches | Known attack shapes, even on a first event | Volume anomalies with no rule written for them | Unusual combinations no rule anticipates |
| Misses | Anything without a rule | Attacks that are quiet in both metrics | Events resembling the training baseline; costs precision under distribution shift |

## Benchmarking

`ctal benchmark` runs every detector over the same events at the same threshold and writes
a JSON and a Markdown report:

```bash
ctal benchmark \
  --input datasets/demo.jsonl \
  --out reports/demo-benchmark.json \
  --markdown reports/demo-benchmark.md \
  --threshold 25
```

It evaluates at three levels: **event** (full confusion matrix, precision, recall, F1,
false-positive rate, specificity, accuracy), **incident** (an incident counts as detected
when any of its events alerts), and **scenario** (per-scenario detection and first alert
time).

On the bundled demo dataset the two detectors have visibly different shapes — the rule
detector finds more and produces a false positive; the statistical detector finds less and
produces none. Neither is "better"; which trade-off you want depends on an operating
context this benchmark does not model. See [reports/demo-benchmark.md](reports/demo-benchmark.md).

## Isolation Forest detection (optional ML)

The third detector is an unsupervised Isolation Forest, kept behind an optional
dependency so the rest of CTAL stays standard-library only:

```bash
pip install -e ".[ml]"        # adds scikit-learn
```

Requesting ML functionality without the extra produces a clear installation message; no
other command is affected.

### 1. Generate a normal-only training baseline

```bash
ctal generate \
  --users 40 \
  --days 14 \
  --seed 31415 \
  --normal-only \
  --out datasets/demo-ml-training.jsonl
```

`--normal-only` injects no attack scenarios: every event is labeled normal, with no
incident IDs, while ordinary failed and denied activity still occurs. This creates a
**known-clean synthetic baseline** for the demonstration — a luxury real deployments do
not have. A real training baseline would be a period believed to be sufficiently clean,
and may contain undetected threats.

### 2. Train a model

```bash
ctal train \
  --detector isolation-forest \
  --input datasets/demo-ml-training.jsonl \
  --model models/demo-isolation-forest.joblib \
  --metadata models/demo-isolation-forest-metadata.json \
  --n-estimators 200 \
  --random-state 42 \
  --tail-start-quantile 0.98
```

Training processes events chronologically, ignores all labels, builds per-actor novelty
profiles from strictly prior events, skips each actor's first 3 cold-start rows from
fitting (they still update the profile), and stores the sorted training anomaly-score
distribution as the calibration reference. The bundle records the training file's
SHA-256, both schema versions, and library versions.

> **Model artifacts use pickle-compatible serialization. Load only artifacts from
> trusted sources.** Model files are gitignored (`models/*.joblib`); only the JSON
> metadata is human-readable.

### 3. Run frozen holdout inference

```bash
ctal detect \
  --detector isolation-forest \
  --model models/demo-isolation-forest.joblib \
  --input datasets/demo.jsonl \
  --out reports/demo-isolation-forest-alerts.jsonl \
  --summary reports/demo-isolation-forest-summary.json \
  --threshold 25
```

Inference is **frozen holdout**, not online learning: evaluation events never update the
model, the profile, or the calibration. Novelty flags are computed against the training
profile only.

### Percentile calibration

Raw Isolation Forest scores are not probabilities and have no fixed scale. Each
inference score is converted to its empirical percentile within the *training* score
distribution, then mapped onto CTAL's 0-100 risk scale: percentiles below the tail-start
quantile (default 0.98) stay under 25 (never alerting at the default threshold), the
quantile itself maps to exactly 25, and percentile 1.0 maps to 100. **The result is an
empirical calibration against the training baseline, not a probability that an event is
malicious.**

### Contextual observations, not attribution

Isolation Forest scores are produced by an ensemble of randomized trees and cannot be
exactly decomposed per feature here. Each ML alert therefore carries one primary reason
("Isolation Forest classified this event in the calibrated anomaly tail: 99.4th
percentile relative to the training baseline.") plus up to three deterministic
**contextual observations** (unseen IP/region/action/resource for this actor, unusually
large volume versus the training median, auth failures present, rare training hour).
These help an analyst inspect the event; they do not prove which features drove the
score, and they are not feature importances or SHAP values.

### 4. Holdout benchmark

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

This trains a fresh model in memory (no artifact is written unless `--model-out` is
given) and compares four methods on the same evaluation events: rule, statistical
always, statistical risk-gated, and Isolation Forest.

On the bundled demo the shapes differ sharply. The rule detector finds 12 alerts at
91.7% precision and detects all 6 scenarios. The statistical detectors find the 4 bulk
downloads with perfect precision and nothing else. The Isolation Forest reaches the same
event recall as the rules (78.6%: it catches the bulk downloads, the failed-then-success
burst, and the secret access) — but at 6.6% precision, because 156 normal events also
land in its calibrated tail. That is largely honest distribution shift: the evaluation
world was generated with a different seed and population than the training baseline, so
many actors legitimately differ from their training profiles. It misses the three
single-event categorical scenarios the rules catch instantly (their percentiles land
just below the tail). Neither approach is universally better; see
[reports/demo-ml-benchmark.md](reports/demo-ml-benchmark.md) and
[docs/isolation-forest-methodology.md](docs/isolation-forest-methodology.md).

## Investigation dashboard (optional UI)

A local Streamlit dashboard for exploring events, alerts, explanations, and the
committed benchmarks:

```bash
pip install -e ".[ui]"        # streamlit + plotly
ctal dashboard --demo         # explore the committed synthetic demo artifacts
```

To enable live Isolation Forest analysis, point the dashboard at a **trusted,
server-local** model artifact (the browser can never upload a model):

```bash
pip install -e ".[ui,ml]"
ctal train --detector isolation-forest \
  --input datasets/demo-ml-training.jsonl \
  --model models/local-isolation-forest.joblib
ctal dashboard --model models/local-isolation-forest.joblib
```

> Model artifacts use pickle-compatible serialization. Load only artifacts from
> trusted sources.

**Demo mode** presents the committed demo dataset and precomputed reports — rule,
statistical (both baseline policies), and Isolation Forest alerts, the four-method
holdout benchmark, and the baseline-policy ablation — with no binary model required.

**Analyze mode** accepts one JSONL upload, validates it in memory against the
`SecurityEvent` schema (default limit 25 MB, configurable with `--max-upload-mb`), and
runs the existing detectors on it. Uploaded files carry no trusted ground truth, so the
dashboard shows only operational comparisons there (alert counts, severities, scores) —
never precision or recall.

**Privacy:** analysis runs locally in the Streamlit process; CTAL makes no external
network calls of its own and does not intentionally persist uploaded event content. Do
not upload credentials, secrets, personal data, employer data, or client data.

The benchmark view repeats the committed reports' caveats: the Isolation Forest matched
rule-based *event-level* recall in the demo but not incident or scenario recall, and its
precision was substantially lower under the cross-population synthetic holdout
distribution shift. No method is presented as generally superior.

Full guide: [docs/dashboard-guide.md](docs/dashboard-guide.md).

## Dashboard preview

All screenshots below are captured from `ctal dashboard --demo` and show only the
committed synthetic demo data — never real, employer, client, or production data.
CTAL is not a production SIEM, and the benchmark figures shown do not establish
production effectiveness. See [docs/screenshots/](docs/screenshots/).

### Overview

Summarizes the committed synthetic dataset and detector alert counts by severity.

![CTAL dashboard overview showing synthetic dataset and alert metrics](docs/screenshots/overview.png)

### Alert investigation

Filterable alert table with explainable per-alert detail.

![CTAL alert investigation view using synthetic demo data](docs/screenshots/alerts.png)

### Detector comparison

Compares rule-based, statistical, and Isolation Forest results on the committed
synthetic benchmark.

![CTAL detector comparison on the committed synthetic benchmark](docs/screenshots/detector-comparison.png)

### Baseline-policy ablation

Statistical score trajectories under the `always` versus `risk-gated` baseline
update policies.

![CTAL statistical baseline-policy ablation](docs/screenshots/baseline-ablation.png)

## Baseline-policy ablation

`ctal ablation` runs the statistical detector twice on the same events — once per
baseline update policy, with everything else held fixed — and writes JSON and Markdown
reports comparing them:

```bash
ctal ablation \
  --input datasets/demo.jsonl \
  --out reports/demo-baseline-ablation.json \
  --markdown reports/demo-baseline-ablation.md \
  --threshold 25 \
  --baseline-gate-threshold 25
```

The report includes full event/incident/scenario metrics per policy, per-scenario score
trajectories with robust z-scores, and diagnostic contamination indicators (first/last
score, score-decrease counts, skipped updates).

On the bundled demo, both policies produce the same 4 alerts with no false positives.
The difference is in the trajectory: under `always`, the four escalating
`bulk_data_download` events score 70, 70, 50, 50 with the transfer robust z decaying
from 11.15 to 6.82; under `risk-gated`, all four score 70 and the robust z rises from
11.15 to 11.90 because the attack events never enter the baseline. That is reduced score
decay consistent with baseline contamination under the always policy — on this one
synthetic dataset. It is not evidence that risk-gating is better in general. See
[reports/demo-baseline-ablation.md](reports/demo-baseline-ablation.md) and
[docs/baseline-contamination-ablation.md](docs/baseline-contamination-ablation.md).

### Labels are used only for evaluation

Ground-truth labels are read **only** by `ctal.evaluation`, strictly after detection has
finished. Detection code never imports the evaluation package — that one-way dependency is
what makes the boundary auditable at a glance.

## Current limitations

These are transparent baselines, not a production SIEM:

- Rule weights and statistical thresholds are hand-tuned security judgement, not
  statistically calibrated risk. The baseline gate threshold of 25 is likewise a
  judgement default, not an empirically calibrated value.
- **Under the default `always` policy, every scored event updates the baseline, including
  alerting ones.** Sustained attacker activity therefore contaminates future baselines.
  This is measurable in the demo: the four `bulk_data_download` events get *larger*
  (1.50 GB to 2.25 GB) while their statistical scores *fall* (70, 70, 50, 50), because the
  attacker's own traffic widens their baseline.
- The `risk-gated` policy mitigates that specific decay on the demo dataset, but it is an
  experimental policy with its own failure modes: the event-level gate also withholds
  normal metrics on suspicious events, a gated baseline can go stale when genuine behavior
  changes, and an attacker who keeps each step below the gate can still walk the baseline
  upward. There is still no decay, windowing, or analyst feedback.
- Events are scored individually. There is no cross-event correlation or incident-level
  aggregation, so a slow attack whose steps each fall below the threshold can be missed.
- The statistical detector analyses only request velocity and transfer volume.
- `auth_failures_15m` and `request_count_5m` are trusted as provided, not recomputed.
- Actors are compared only with their own past, never with peer groups.
- New IPs are compared as plain strings, with no subnet, ASN, geo, or VPN awareness.
- No allowlists, suppression, deduplication, or tuning surface.
- The Isolation Forest risk score is an empirical percentile calibration against a
  synthetic normal-only training baseline — not a probability of malice — and its
  tail-start quantile (0.98) is a design parameter, not a calibrated value.
- Frozen ML inference does not adapt to legitimate behavioral drift, and its contextual
  observations are analyst hints, not exact model attribution.
- ML model artifacts are pickle-compatible; load only artifacts from trusted sources.
- Benchmarked on synthetic data only. The labels are the generator's opinion, so these
  numbers say nothing about real-world precision or recall.

## Example event

```json
{
  "event_id": "evt-...",
  "timestamp": "2026-01-05T18:40:00+00:00",
  "actor_id": "user-004",
  "actor_type": "human",
  "source_ip": "203.0.113.41",
  "source_region": "eu-west",
  "action": "secrets.read",
  "resource_id": "secret/prod/database-password",
  "resource_type": "secret",
  "resource_sensitivity": "critical",
  "result": "success",
  "environment": "production",
  "bytes_transferred": 0,
  "request_count_5m": 2,
  "auth_failures_15m": 0,
  "incident_id": "inc-...",
  "is_anomaly": true,
  "scenario": "unexpected_secret_access"
}
```

## Roadmap

### v0.2 — Detection core
- ~~Rule-based detector~~ (shipped)
- ~~Explainable risk score~~ (shipped)

### v0.3 — Statistical detection and benchmarking
- ~~Statistical deviation detector~~ (shipped)
- ~~Precision, recall, F1, false-positive rate~~ (shipped)
- ~~Incident- and scenario-level evaluation~~ (shipped)
- ~~Reproducible detector benchmark~~ (shipped)

### v0.4 — Detection quality
- ~~Configurable baseline update policies (always, risk-gated)~~ (shipped)
- ~~Reproducible baseline-policy ablation with contamination indicators~~ (shipped)

### v0.5 — Unsupervised ML detection
- ~~Isolation Forest with frozen holdout inference~~ (shipped)
- ~~Normal-only training data generation~~ (shipped)
- ~~Empirical percentile calibration and four-method holdout benchmark~~ (shipped)

### v0.6 — Analyst experience
- ~~Local Streamlit investigation dashboard (`ctal dashboard`)~~ (shipped)
- ~~In-memory upload analysis and exports~~ (shipped)
- ~~Dashboard screenshots from the committed synthetic demo~~ (shipped)
- Cross-event and session correlation
- Peer-group baselines
- Threshold calibration per detector (including empirical gate- and tail-quantile
  calibration)
- Training/evaluation actor-population alignment study for the ML detector

### v0.7 — Adapters and privacy
- AWS CloudTrail adapter
- Kubernetes audit-log adapter
- PII masking
- Configurable retention
- MITRE ATT&CK mapping

## Project structure

```
src/ctal/
├── schema.py            # SecurityEvent schema
├── generator.py         # deterministic synthetic data
├── __main__.py          # CLI entry point
├── detection/           # rules, statistics, baseline policies (no label access)
├── ml/                  # Isolation Forest (optional ML extra)
├── evaluation/          # metrics, benchmarks, ablation (the only label reader)
└── dashboard/           # Streamlit app + packaged demo assets (optional UI extra)
datasets/                # committed synthetic datasets
reports/                 # committed reproducible reports
docs/                    # methodology, architecture, reproducibility, releases
release/                 # artifact manifest (SHA-256 of committed artifacts)
scripts/                 # release tooling (manifest, asset sync, validation)
```

Architecture and boundaries: [docs/architecture.md](docs/architecture.md).

## Documentation

- [Architecture](docs/architecture.md) — pipeline and the detection/evaluation boundary
- [Reproducibility guide](docs/reproducibility.md) — exact commands and what is byte-reproducible
- [Release notes v0.1.0](docs/releases/v0.1.0.md) and [changelog](CHANGELOG.md)
- [Release checklist](docs/release-checklist.md)
- Methodology: [rules](docs/detection-methodology.md),
  [statistics](docs/statistical-detection-methodology.md),
  [Isolation Forest](docs/isolation-forest-methodology.md),
  [baseline ablation](docs/baseline-contamination-ablation.md)
- [Event schema](docs/event-schema.md) · [Dashboard guide](docs/dashboard-guide.md)

## Reproducibility and release tooling

```bash
python scripts/artifact_manifest.py        # verify committed artifact SHA-256
python scripts/sync_demo_assets.py --check  # packaged demo copies match canonical
python scripts/validate_release.py          # full release preflight
```

See [docs/reproducibility.md](docs/reproducibility.md) for which artifacts are
byte-reproducible and how timing fields are excluded from comparisons.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately per
[SECURITY.md](SECURITY.md).

## Clean-room development rules

- Use only personal equipment and accounts.
- Use only synthetic or clearly public data.
- Do not copy employer or client code, schemas, rules, queries, screenshots, or terminology.
- Keep design notes and commit history showing independent development.
- Do not claim production readiness or real-world performance until independently validated.

## Citation

If you use CTAL in research or writing, please cite it using the metadata in
[CITATION.cff](CITATION.cff).

## License

Apache License 2.0. See [LICENSE](LICENSE).

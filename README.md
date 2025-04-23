# Cloud Threat Anomaly Lab (CTAL)

**A privacy-safe foundation for explainable cloud threat detection and reproducible benchmarking.**

CTAL defines a stable cloud-security event schema, produces deterministic synthetic datasets
containing normal behavior and labeled attack scenarios, scores those events with two
complementary transparent detectors, and benchmarks them reproducibly. It intentionally does
**not** use employer, client, or production data.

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

## Included scenarios

1. Login from a new region and unseen IP
2. Repeated failed authentication followed by success
3. Privilege escalation
4. Unexpected production-secret access
5. Abnormal bulk data download
6. Privileged Kubernetes pod execution

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -e .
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

### Rule-based vs statistical

The two detectors are complementary by design, not competing implementations:

| | Rule-based | Statistical |
|---|---|---|
| Asks | Does this match a known-bad pattern? | Is this unusual for this actor? |
| Inputs | Categorical: IP, region, action, sensitivity, environment | Numeric: request velocity, transfer volume |
| Needs history | 3 prior events (categorical rules only) | 8 prior observations |
| Catches | Known attack shapes, even on a first event | Volume anomalies with no rule written for them |
| Misses | Anything without a rule | Attacks that are quiet in both metrics |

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

### Labels are used only for evaluation

Ground-truth labels are read **only** by `ctal.evaluation`, strictly after detection has
finished. Detection code never imports the evaluation package — that one-way dependency is
what makes the boundary auditable at a glance.

## Current limitations

These are transparent baselines, not a production SIEM:

- Rule weights and statistical thresholds are hand-tuned security judgement, not
  statistically calibrated risk.
- **Every scored event updates the baseline, including alerting ones.** Sustained attacker
  activity therefore contaminates future baselines. This is measurable in the demo: the four
  `bulk_data_download` events get *larger* (1.50 GB to 2.25 GB) while their statistical
  scores *fall* (70, 70, 50, 50), because the attacker's own traffic widens their baseline.
  There is no quarantine, decay, or windowing.
- Events are scored individually. There is no cross-event correlation or incident-level
  aggregation, so a slow attack whose steps each fall below the threshold can be missed.
- The statistical detector analyses only request velocity and transfer volume.
- `auth_failures_15m` and `request_count_5m` are trusted as provided, not recomputed.
- Actors are compared only with their own past, never with peer groups.
- New IPs are compared as plain strings, with no subnet, ASN, geo, or VPN awareness.
- No allowlists, suppression, deduplication, or tuning surface.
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
- Baseline quarantine so alerting events stop contaminating baselines
- Cross-event and session correlation
- Peer-group baselines
- Isolation Forest
- Threshold calibration per detector

### v0.5 — Analyst experience
- Streamlit dashboard
- File upload and filters
- Severity distribution
- Incident timeline
- Exportable findings

### v0.6 — Adapters and privacy
- AWS CloudTrail adapter
- Kubernetes audit-log adapter
- PII masking
- Configurable retention
- MITRE ATT&CK mapping

## Clean-room development rules

- Use only personal equipment and accounts.
- Use only synthetic or clearly public data.
- Do not copy employer or client code, schemas, rules, queries, screenshots, or terminology.
- Keep design notes and commit history showing independent development.
- Do not claim production readiness or real-world performance until independently validated.

## License

Apache License 2.0.

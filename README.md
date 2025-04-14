# Cloud Threat Anomaly Lab (CTAL)

**A privacy-safe foundation for explainable cloud threat detection and reproducible benchmarking.**

CTAL defines a stable cloud-security event schema, produces deterministic synthetic datasets
containing normal behavior and labeled attack scenarios, and scores those events with a
transparent rule-based detector. It intentionally does **not** use employer, client, or
production data.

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

### Current limitations

This is a transparent baseline, not a production SIEM:

- Weights are hand-tuned security judgement, not statistically calibrated risk.
- Every event updates the baseline, so sustained attacker activity slowly becomes "normal"
  for that actor; there is no baseline decay, windowing, or quarantine.
- Events are scored individually. There is no cross-event correlation or incident-level
  aggregation, so a slow attack whose steps each fall below the threshold can be missed.
- `auth_failures_15m` and `request_count_5m` are trusted as provided, not recomputed.
- Actors are compared only with their own past, never with peer groups.
- New IPs are compared as plain strings, with no subnet, ASN, geo, or VPN awareness.
- No allowlists, suppression, deduplication, or tuning surface.
- Validated on synthetic data only; this says nothing about real-world precision or recall.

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
- Statistical deviation detector
- Isolation Forest
- Precision, recall, F1, false-positive rate

### v0.3 — Analyst experience
- Streamlit dashboard
- File upload and filters
- Severity distribution
- Incident timeline
- Exportable findings

### v0.4 — Adapters and privacy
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

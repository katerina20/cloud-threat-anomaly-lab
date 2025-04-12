# Cloud Threat Anomaly Lab (CTAL)

**A privacy-safe foundation for explainable cloud threat detection and reproducible benchmarking.**

This first milestone defines a stable cloud-security event schema and produces deterministic
synthetic datasets containing normal behavior and labeled attack scenarios. It intentionally
does **not** use employer, client, or production data.

## Current scope: v0.1 foundation

- Canonical JSONL event schema
- Deterministic synthetic data generator
- Normal user and service-account activity
- Six labeled cloud-security scenarios
- Incident IDs for future timeline correlation
- Built-in validation
- Unit tests
- GitHub Actions CI
- Ready-to-use demo dataset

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
```

Or without installing the package:

```bash
PYTHONPATH=src python -m ctal generate   --users 25   --days 7   --seed 42   --out datasets/local-demo.jsonl
```

Run tests:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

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
- Rule-based detector
- Statistical deviation detector
- Isolation Forest
- Explainable risk score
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

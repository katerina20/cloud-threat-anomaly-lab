# Changelog

All notable changes to the Cloud Threat Anomaly Lab (CTAL) are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-07-17

Initial research and demonstration release. CTAL is an open-source cloud-security
anomaly detection lab built on synthetic data. It is **not** a complete SIEM, is
**not** production-ready, and has **not** been validated on real enterprise
environments.

### Added

- Canonical, provider-neutral cloud-security event schema (`SecurityEvent`).
- Deterministic synthetic dataset generation, including a `--normal-only` mode for a
  known-clean training baseline.
- Six synthetic threat scenarios (new-region login, failed-then-success authentication,
  privilege escalation, unexpected production-secret access, bulk data download,
  privileged Kubernetes execution).
- Explainable rule-based detector with per-rule reasons.
- Robust statistical detector (median/MAD in log space) over request velocity and
  transfer volume.
- Configurable statistical baseline update policies (`always`, `risk-gated`) with
  per-result baseline-update diagnostics.
- Optional Isolation Forest detector (ML extra) with frozen holdout inference and
  empirical percentile calibration onto the 0–100 risk scale.
- Evaluation at three levels: event, incident, and scenario.
- Detector benchmark, baseline-policy ablation, and four-method ML holdout benchmark,
  each with JSON and Markdown reports.
- Local Streamlit investigation dashboard (UI extra) with demo and analyze modes.
- Trusted local model-artifact handling with explicit pickle-trust warnings.
- Reproducible, byte-stable demo artifacts committed to the repository and packaged
  inside the wheel for installed-package demo mode.
- `ctal --version`, and a reproducibility artifact manifest with a verification script.

### Security and privacy

- All bundled data is synthetic; the project uses no employer, client, or production data.
- No external AI-service or network calls are made during detection, evaluation, or the
  dashboard.
- Dashboard file uploads are validated and held in memory only; nothing is persisted.
- The dashboard never deserializes a model uploaded through the browser; Isolation Forest
  analysis requires a trusted server-local artifact passed by the operator.
- Trained models use pickle-compatible joblib serialization and must be treated as trusted
  artifacts; this is stated wherever a model is loaded.
- Ground-truth labels (`is_anomaly`, `scenario`, `incident_id`) are isolated from
  detection and are read only by the evaluation package, after detection.
- Chronological ordering is identifier-independent: changing UUID values cannot change any
  score, baseline, feature, or result order.

### Known limitations

- Synthetic data only; results do not establish real-world or production effectiveness.
- No live cloud ingestion, no persistent storage, and no incident correlation/inference.
- No automatic response or remediation.
- Statistical detector has a cold-start period and analyzes only two numeric metrics.
- Online baselines trade contamination against staleness; suspicious events still update
  the `always` baseline.
- The Isolation Forest is sensitive to distribution shift and produced substantially more
  false positives under the committed cross-population synthetic holdout.
- Contextual observations attached to ML alerts are analyst hints, not exact model
  attribution.

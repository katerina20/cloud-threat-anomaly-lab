# Architecture

CTAL is a layered, standard-library-first pipeline. Each stage has a single
responsibility, and one boundary is enforced above all others:

> **Detection never depends on ground-truth labels.** `is_anomaly`, `scenario`, and
> `incident_id` are read only by the evaluation package, only after detection has produced
> its results.

## Data flow

```mermaid
flowchart TD
    subgraph Ingestion
        A[JSONL events] --> B[SecurityEvent schema validation]
        B --> C[stable_chronological_order<br/>identifier-independent]
        C --> D[Feature projection<br/>EventFeatures / label-free]
    end

    subgraph Detection [Detection - no access to labels]
        D --> E[Rule detector]
        D --> F[Statistical detector]
        F --> G{Baseline update policy}
        G -->|always| F
        G -->|risk-gated| F
        D --> H[Isolation Forest<br/>frozen inference]
    end

    subgraph Training [ML training - optional, offline]
        T1[normal-only dataset] --> T2[Feature rows<br/>label-free, id-free]
        T2 --> T3[Fit Isolation Forest]
        T3 --> T4[Empirical percentile<br/>calibration]
        T4 --> T5[(Trusted local<br/>model bundle .joblib)]
        T5 -.trusted, operator-supplied.-> H
    end

    E --> R[DetectionResult<br/>risk_score, severity, reasons]
    F --> R
    H --> R

    subgraph Evaluation [Evaluation - the only reader of labels]
        R --> V1[Event-level metrics]
        R --> V2[Incident-level metrics]
        R --> V3[Scenario-level metrics]
        L[(is_anomaly, scenario,<br/>incident_id)] -. read here only .-> V1
        L -. read here only .-> V2
        L -. read here only .-> V3
    end

    V1 --> W[Reports<br/>JSON + Markdown]
    V2 --> W
    V3 --> W
    R --> W

    W --> DASH[Dashboard<br/>demo + analyze]
    subgraph DemoAssets [Packaged demo artifacts]
        PA[(datasets/ + reports/<br/>byte-identical copies)]
    end
    PA -. demo mode .-> DASH
```

## Stages

1. **Ingestion.** JSONL events are validated through the `SecurityEvent` schema
   (`src/ctal/schema.py`). Events are ordered by `stable_chronological_order`, which sorts
   by timestamp only and preserves input order for exact ties — arbitrary `event_id` values
   never influence order.

2. **Feature projection.** Detectors receive a label-free projection (`EventFeatures` and the
   ML feature rows), which structurally excludes `is_anomaly`, `scenario`, and `incident_id`.
   This is what makes the label boundary a code-level guarantee rather than a convention.

3. **Rule detector** (`src/ctal/detection/rules.py`, `engine.py`). Transparent, weighted
   rules with a human-readable reason per rule.

4. **Statistical detector** (`src/ctal/detection/statistical_*`). Robust median/MAD scoring
   in log space over request velocity and transfer volume, with a configurable **baseline
   update policy** (`always` or `risk-gated`). The policy decides whether a scored event is
   folded into the online baseline.

5. **Isolation Forest** (`src/ctal/ml/`, optional ML extra). Trained offline on a normal-only
   dataset, calibrated to the 0–100 risk scale by empirical percentile, then **frozen**.
   Inference does not adapt. Model bundles are pickle-compatible joblib artifacts and are
   **trusted, operator-supplied, local** files — never committed, never packaged, never
   deserialized from a browser upload.

6. **Evaluation** (`src/ctal/evaluation/`). The only component that reads labels, and only
   after detection. Produces event-, incident-, and scenario-level metrics, benchmarks, and
   the baseline-policy ablation.

7. **Reports.** Deterministic JSON and Markdown, LF line endings, no `NaN`/`Infinity`. Timing
   fields are informational and excluded from reproducibility comparisons.

8. **Dashboard** (`src/ctal/dashboard/`, optional UI extra). A local Streamlit app. Uploads
   are validated and held **in memory only**. Demo mode uses the packaged synthetic
   artifacts, so it works from an installed wheel outside the repository.

## Package layout

```
src/ctal/
├── schema.py            # SecurityEvent schema
├── generator.py         # deterministic synthetic data
├── __main__.py          # CLI (generate, detect, benchmark, ablation, train, ml-benchmark, dashboard)
├── detection/           # rules, statistics, baseline policies, registry  (no label access)
├── ml/                  # Isolation Forest features, model, calibration, persistence (optional)
├── evaluation/          # metrics, benchmark, ablation, ml_benchmark  (the only label reader)
└── dashboard/           # Streamlit app + demo loader
    └── demo_assets/     # packaged, byte-identical copies of datasets/ and reports/
```

## Boundaries enforced by code

- **Labels after detection only.** Detection modules do not import the evaluation package,
  and feature projections omit the label fields.
- **Optional dependencies stay optional.** scikit-learn, streamlit, plotly, numpy, and
  joblib are imported lazily; importing `ctal`, `ctal.detection`, or `ctal.evaluation` never
  pulls them in.
- **Model binaries are local trusted artifacts.** They are trained to temporary/ignored
  paths, never committed or packaged, and loaded only from operator-supplied paths.
- **Dashboard uploads stay in memory.** No upload is written to disk or sent anywhere; the
  browser can never cause model deserialization.
- **Demo mode uses packaged synthetic artifacts.** The wheel ships byte-identical copies so
  `ctal dashboard --demo` works outside the repository, kept in sync by
  `scripts/sync_demo_assets.py`.

This document describes CTAL only. It contains no employer or client architecture.

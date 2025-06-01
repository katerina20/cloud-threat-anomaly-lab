# Dashboard guide (v0.6)

The CTAL investigation dashboard is a **local analysis and demonstration tool** built on
Streamlit. It explores synthetic cloud-security events, detector alerts, and the
committed benchmark reports. It is deliberately not a SIEM: no authentication, no
storage, no live integrations, no remediation.

## 1. Installation

```bash
pip install -e ".[ui]"       # dashboard only (Streamlit + Plotly)
pip install -e ".[ui,ml]"    # dashboard plus live Isolation Forest analysis
```

Every non-dashboard CTAL command works without the UI extra. Requesting the dashboard
without it prints: `Install dashboard dependencies with: pip install
'cloud-threat-anomaly-lab[ui]'`.

## 2. Demo mode

```bash
ctal dashboard --demo
```

Demo mode loads the committed artifacts: `datasets/demo.jsonl`, the per-detector alert
and summary reports (rule, statistical always, statistical risk-gated, Isolation
Forest), `reports/demo-benchmark.json`, `reports/demo-baseline-ablation.json`, and
`reports/demo-ml-benchmark.json`. The Isolation Forest results are the committed
precomputed reports, so **no binary model artifact is needed**. Nothing is regenerated;
if an artifact is missing, the error names every missing file.

Demo discovery does not assume the working directory: it checks an explicit
`--demo-root`, the `CTAL_DEMO_ROOT` environment variable, then walks upward from the
working directory and the installed package.

## 3. Analyze mode

Upload one SecurityEvent JSONL file in the sidebar. The upload is:

- processed entirely in memory (never written to disk by the dashboard);
- validated line-by-line through the same `SecurityEvent` schema path as `ctal detect`;
- limited to `--max-upload-mb` (default 25 MB);
- rejected with an actionable line-numbered message when malformed;
- discarded when the Streamlit session ends.

Generate a synthetic example to try: `ctal generate --users 10 --days 3 --seed 7 --out
example.jsonl`.

## 4. Supported detectors

| Dashboard label | Backing implementation |
|---|---|
| Rule-based | `RuleBasedDetectionEngine` |
| Statistical — always baseline | `StatisticalDetectionEngine` (always policy) |
| Statistical — risk-gated baseline | `StatisticalDetectionEngine` (risk-gated, gate threshold configurable) |
| Isolation Forest | `IsolationForestDetectionEngine` over a trusted local model |

The dashboard maps labels onto the existing detector registry and baseline-policy
constants; no detection logic or configuration value is duplicated in the UI, and
statistical baseline options never affect the rule or Isolation Forest methods.

## 5. Trusted model configuration

Live Isolation Forest analysis requires a **server-local** artifact, configured with:

```bash
ctal dashboard --model models/local-isolation-forest.joblib
# or: CTAL_DASHBOARD_MODEL_PATH=models/local-isolation-forest.joblib
```

The dashboard never deserializes a browser-uploaded model — the only file uploader
accepts event JSONL. The configured path is verified to exist, loaded through the
existing verified loader (bundle type, model format version, feature schema version),
and its metadata is shown in the sidebar together with the standing warning:

> Model artifacts use pickle-compatible serialization. Load only artifacts from trusted
> sources.

Without a configured model, live ML analysis is disabled and the sidebar explains why;
precomputed Isolation Forest demo results remain available in demo mode.

## 6. Dashboard sections

1. **Overview** — headline metrics (events, alerts, high/critical, actors, regions,
   production and critical-resource events, time range, thresholds, model metadata) and
   charts (alerts by severity, events/alerts over time, environments, top actions,
   top affected actors, top resource types).
2. **Alerts** — filterable, sortable alert table with exports and per-alert detail.
3. **Activity Timeline** — chronological event/alert scatter with filters.
4. **Detector Comparison** — the committed four-method benchmark (demo mode) or
   unlabeled operational comparison (analyze mode).
5. **Baseline Ablation** — the committed always-vs-risk-gated policy study (demo mode).
6. **Methodology and Limitations** — method summaries, privacy and model notices, and
   the committed reports' limitations.

## 7. Filters

Alerts filter by minimum severity, score range, actor, action, environment, resource
type, resource sensitivity, result, source region, matched rule/signal, and time range;
sorting is ascending/descending by timestamp or score. Ordering follows CTAL's shared
contract (see "Event ordering" in the README): rows sharing a timestamp keep their
source order in both directions — descending sorting descends by timestamp group
without reversing tied rows — and score sorting uses the ascending timestamp as its
secondary key, preserving source order for full ties. Event identifiers never break
ties, so changing UUIDs never reorders tables, timelines, or exports. The timeline filters by actor, environment, resource
type, action, alerts-only, and time range. Filtering always operates on already-produced
results — changing a filter never re-runs a detector.

## 8. Alert detail

Selecting an alert shows the normalized event context, score and severity, matched
rules/signals, human-readable reasons, statistical signal context and baseline-update
diagnostics when present, the machine-readable ML context when present, and the source
event JSON in a collapsed expander. `incident_id` is displayed as synthetic evaluation
context only.

For Isolation Forest alerts the model percentile explanation and the contextual
observations are shown separately, with the notice: *"Contextual observations are not
exact Isolation Forest feature attribution."* They are never presented as feature
importance, causal factors, SHAP values, or proof of malicious behavior.

## 9. Timeline behavior

Non-alerting events are drawn at risk score 0; medium, high, and critical alerts are
visually distinguished by both color and severity text (legend and hover). Timestamps
are ISO-8601 UTC.

## 10. Synthetic incident context

In demo mode the timeline offers optional grouping by `incident_id`, labeled
**"Synthetic evaluation incident context"** — the IDs come from the generator's ground
truth, not from any detector. Uploaded files get a plain activity timeline; the
dashboard invents no incident groups and implements no correlation heuristics.

## 11. Benchmark interpretation

The Detector Comparison tab renders `reports/demo-ml-benchmark.json`: alerts, confusion
counts, precision, recall, F1, false-positive rate, incident recall, scenario recall,
and the per-scenario table. Read it with the committed caveats: the Isolation Forest
matched rule-based *event-level* recall but not incident or scenario recall, and its
precision was substantially lower under the cross-population synthetic holdout
distribution shift. No method is generally inferior or superior. In analyze mode there
are no trusted labels, so only alert counts, severity distributions, and score
distributions are compared — never precision, recall, F1, or false positives.

## 12. Baseline-ablation interpretation

The Baseline Ablation tab renders `reports/demo-baseline-ablation.json`: policy metrics,
baseline updates applied/skipped, the bulk-download score and robust-z trajectories, and
the contamination indicators. All numbers come from the report, none are hardcoded. On
the demo: aggregate detection metrics remained identical; risk-gating changed score
*stability* (always: 70, 70, 50, 50; risk-gated: 70, 70, 70, 70), which is consistent
with reduced baseline contamination and does not establish production effectiveness.

## 13. Exports

Browser downloads, all generated in memory (nothing is written to the server
filesystem): filtered alerts as JSONL and CSV, the current detection summary as JSON,
and the dataset summary as JSON. All exports are UTF-8, deterministically ordered where
practical, and contain no NaN, Infinity, or Python repr strings. The raw uploaded file
is never offered back as an export.

## 14. Privacy model

- Analysis runs locally in the Streamlit process.
- CTAL makes no external network calls of its own and sends nothing to external AI
  services (Streamlit's own usage statistics are disabled at launch).
- CTAL does not intentionally persist uploaded event content; it cannot guarantee that
  Streamlit itself never creates temporary runtime data.
- Do not upload credentials, secrets, personal data, employer data, or client data.
- The bundled demo dataset is synthetic.

Uploaded data is discarded with the session; it is not cryptographically erased.

## 15. Model-artifact security

joblib artifacts are pickle-compatible: loading one executes code chosen by whoever
produced it. The dashboard therefore only ever loads the server-local path configured at
launch, never a browser upload, and repeats the trusted-source warning wherever a model
is configured. Version checks catch accidents (wrong file, stale schema); they are not a
defense against a malicious artifact.

## 16. Current limitations

- Local single-user tool; no authentication, storage, retention, or multi-user state.
- Uploaded files get operational analysis only — no labeled evaluation.
- Benchmark and ablation visualizations cover the committed demo reports only.
- No cross-event correlation; incident grouping is synthetic ground-truth context.
- All committed figures describe synthetic data and say nothing about production
  performance.

## 17. Troubleshooting

| Symptom | Fix |
|---|---|
| `Install dashboard dependencies with: pip install 'cloud-threat-anomaly-lab[ui]'` | Install the UI extra into the same environment. |
| `demo artifacts missing under ...` | Run from the repository root, pass `--demo-root`, or set `CTAL_DEMO_ROOT`. |
| `trusted model file not found` | Check the `--model` path; train one with `ctal train`. |
| `... uses model format version ... retrain the model` | The artifact predates the current bundle format; retrain. |
| Upload rejected with a line number | Fix that JSONL line; each line must be one valid `SecurityEvent` object. |
| Port already in use | Pass `--port` with a free port. |

## 18. Reproduction

```bash
pip install -e ".[ui,ml]"

# Demo mode (committed artifacts only):
ctal dashboard --demo

# Live Isolation Forest analysis with a locally trained trusted model:
ctal train --detector isolation-forest \
  --input datasets/demo-ml-training.jsonl \
  --model models/local-isolation-forest.joblib
ctal dashboard --model models/local-isolation-forest.joblib

# Headless (no browser auto-open), custom port and upload limit:
ctal dashboard --demo --headless --port 8600 --max-upload-mb 10
```

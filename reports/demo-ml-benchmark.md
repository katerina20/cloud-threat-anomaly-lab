# CTAL Holdout Anomaly Detection Benchmark

## Research Question

How do transparent rules, robust statistics, and an unsupervised Isolation Forest behave on the same synthetic cloud-security evaluation dataset when the ML model is trained on a separate normal-activity baseline?

## Training Dataset

- Path: `datasets/demo-ml-training.jsonl`
- SHA-256: `e788f9cf0a1b3352e6555b324ff9880c45dd37caa963c42ef42cdfb8ab88a6f5`
- Total events: 3252
- Rows fitted: 3132
- Cold-start rows skipped: 120
- Actors: 40
- Generated as normal-only synthetic activity. A real deployment would instead need a representative baseline period believed to be sufficiently clean.

## Evaluation Dataset

- Path: `datasets/demo.jsonl`
- Total events: 801
- Labeled anomalies: 14
- Labeled normal: 787
- Labels are used only for this evaluation, never as model or detector inputs.

## Isolation Forest Configuration

- contamination: `auto`
- max_samples: `auto`
- n_estimators: `200`
- n_jobs: `1`
- random_state: `42`
- tail_start_quantile: `0.98`
- The risk score is an empirical percentile calibration against the training baseline, not a probability that an event is malicious.

## Detector Comparison

| Metric | Rule | Statistical Always | Statistical Risk-gated | Isolation Forest |
|---|---:|---:|---:|---:|
| Alerts | 12 | 4 | 4 | 167 |
| True positives | 11 | 4 | 4 | 11 |
| False positives | 1 | 0 | 0 | 156 |
| False negatives | 3 | 10 | 10 | 3 |
| Precision | 91.7% | 100.0% | 100.0% | 6.6% |
| Event recall | 78.6% | 28.6% | 28.6% | 78.6% |
| F1 | 0.8462 | 0.4444 | 0.4444 | 0.1215 |
| False-positive rate | 0.1% | 0.0% | 0.0% | 19.8% |
| Incident recall | 100.0% | 16.7% | 16.7% | 50.0% |
| Scenario recall | 100.0% | 16.7% | 16.7% | 50.0% |
| Processing time (ms) | 35.4 | 51.9 | 66.2 | 149.2 |

## Scenario Breakdown

| Scenario | Events | Rule | Statistical Always | Statistical Risk-gated | Isolation Forest |
|---|---:|---:|---:|---:|---:|
| bulk_data_download | 4 | yes (4/4, max 100) | yes (4/4, max 70) | yes (4/4, max 70) | yes (4/4, max 90) |
| failed_then_success | 6 | yes (3/6, max 65) | no (0/6, max 0) | no (0/6, max 0) | yes (6/6, max 100) |
| new_region_login | 1 | yes (1/1, max 65) | no (0/1, max 0) | no (0/1, max 0) | no (0/1, max 22) |
| privilege_escalation | 1 | yes (1/1, max 70) | no (0/1, max 0) | no (0/1, max 0) | no (0/1, max 23) |
| privileged_kubernetes_exec | 1 | yes (1/1, max 85) | no (0/1, max 0) | no (0/1, max 0) | no (0/1, max 24) |
| unexpected_secret_access | 1 | yes (1/1, max 65) | no (0/1, max 0) | no (0/1, max 0) | yes (1/1, max 92) |

## Isolation Forest Alert Examples

### evt-00ecdce1-5035-4e15-a80c-7e5e59c3ce67

- Timestamp: 2026-01-07T12:28:38+00:00
- Actor: user-006
- Action: `auth.login`
- Risk score: 100 (critical)
- Isolation Forest classified this event in the calibrated anomaly tail: 100.0th percentile relative to the training baseline.
- Contextual observation: source IP not previously observed for this actor in the training baseline.
- Contextual observation: source region not previously observed for this actor in the training baseline.
- Contextual observation: action not previously observed for this actor in the training baseline.

### evt-5cc810cf-48ae-4317-a794-f17e05cbba8e

- Timestamp: 2026-01-03T03:05:00+00:00
- Actor: user-005
- Action: `auth.login`
- Risk score: 100 (critical)
- Isolation Forest classified this event in the calibrated anomaly tail: 100.0th percentile relative to the training baseline.
- Contextual observation: source IP not previously observed for this actor in the training baseline.
- Contextual observation: source region not previously observed for this actor in the training baseline.
- Contextual observation: action not previously observed for this actor in the training baseline.

### evt-759a0839-8c98-4609-9b52-4c906118ed08

- Timestamp: 2026-01-03T03:09:00+00:00
- Actor: user-005
- Action: `auth.login`
- Risk score: 100 (critical)
- Isolation Forest classified this event in the calibrated anomaly tail: 100.0th percentile relative to the training baseline.
- Contextual observation: source IP not previously observed for this actor in the training baseline.
- Contextual observation: source region not previously observed for this actor in the training baseline.
- Contextual observation: action not previously observed for this actor in the training baseline.

## Contextual Explanation Caveat

Isolation Forest scores are produced by an ensemble of randomized trees and are not inherently feature-attributable. The contextual observations above are deterministic analyst hints computed from the event's own novelty flags and simple training-baseline comparisons. They help inspect an event; they do not prove which features drove the ensemble's score, and they are not feature importances, SHAP values, or causal explanations.

## Interpretation

- Rule: 12 alert(s), 11 true positive(s), 1 false positive(s), 6 of 6 scenario(s) detected.
- Statistical Always: 4 alert(s), 4 true positive(s), 0 false positive(s), 1 of 6 scenario(s) detected.
- Statistical Risk-gated: 4 alert(s), 4 true positive(s), 0 false positive(s), 1 of 6 scenario(s) detected.
- Isolation Forest: 167 alert(s), 11 true positive(s), 156 false positive(s), 3 of 6 scenario(s) detected.
- The methods answer different questions (known-bad patterns, per-actor volume deviation, global behavioral outlierness against a separate baseline), so equal or differing counts here do not rank one approach as universally better.
- All figures describe one synthetic evaluation dataset at one threshold.

## Known Limitations

- Both datasets are synthetic and were produced by this repository's own generator.
- The training dataset is generated as normal-only activity; a real training baseline would be a period believed to be sufficiently clean and may contain undetected threats.
- Ground-truth labels (is_anomaly, scenario, incident_id) are used only after inference, for evaluation — never as model, calibration, or threshold inputs.
- The Isolation Forest is not trained or tuned using attack labels; no label-based hyperparameter or threshold search was performed.
- The 0-100 ML risk score is an empirical percentile calibration against the training baseline, not a probability that an event is malicious.
- The tail-start quantile is a design parameter, not an empirically calibrated value.
- One synthetic activity distribution does not establish production effectiveness.
- Categorical behavior (actions, resource types, environments) may differ substantially in real cloud environments.
- Inference is frozen: the model and profile do not adapt to legitimate behavioral drift, which would degrade a long-running deployment.
- Contextual observations attached to ML alerts are analyst hints, not exact model attribution.
- joblib model files are pickle-compatible and must be treated as trusted artifacts.

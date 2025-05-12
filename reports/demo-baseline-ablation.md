# CTAL Statistical Baseline Policy Ablation

## Research Question

Does withholding statistically suspicious events from an online behavioral baseline reduce the score-decay effect caused by suspicious events entering their own future baseline?

Under the default always policy, every scored event — including alerting ones — enters the actor's statistical baseline. A sequence of escalating attack events can therefore make each later event look less anomalous than the one before it. This ablation holds everything fixed except the baseline update policy and reports the observed score trajectories under both policies.

## Dataset

- Path: `datasets/demo.jsonl`
- Total events: 801
- Labeled anomalies: 14
- Labeled normal: 787

## Configuration

- Detector: statistical (both runs)
- Alert threshold: 25
- Baseline gate threshold: 25
- The alert threshold controls which results are written as alerts; the baseline gate threshold controls whether an event updates statistical history. They are separate decisions that happen to share a default value.
- Both runs use the same ordered events, thresholds, signal weights, and fresh independent detector instances.
- Labels are used only after detection, for evaluation and trajectory grouping.

## Policy Definitions

- **Always**: every scored event updates the baseline, including alerting ones. This is the default and preserves the original detector behavior exactly.
- **Risk-gated**: an event is scored first; if its statistical risk score is below 25 it updates the baseline, and if it meets or exceeds 25 it is withheld from the baseline entirely. The gate is event-level, so a normal metric on a withheld event is also excluded. The decision uses only the detector's own score for the current event — never labels and never future events.

## Evaluation Comparison

| Metric | Always | Risk-gated | Difference |
|---|---:|---:|---:|
| Alerts | 4 | 4 | +0 |
| True positives | 4 | 4 | +0 |
| False positives | 0 | 0 | +0 |
| False negatives | 10 | 10 | +0 |
| Precision | 100.0% | 100.0% | +0.0000 |
| Event recall | 28.6% | 28.6% | +0.0000 |
| F1 score | 0.4444 | 0.4444 | +0.0000 |
| Incident recall | 16.7% | 16.7% | +0.0000 |
| Scenario recall | 16.7% | 16.7% | +0.0000 |
| Baseline updates skipped | 0 | 4 | +4 |

Differences are risk-gated minus always. A difference of 0 means the policies behaved identically on that metric.

## Scenario Score Trajectories

### bulk_data_download

| # | Timestamp | Always score | Risk-gated score | Always updated baseline | Risk-gated updated baseline | Always robust z | Risk-gated robust z |
|---:|---|---:|---:|---|---|---|---|
| 1 | 2026-01-05T23:00:00+00:00 | 70 (high) | 70 (high) | yes | no | statistical_data_transfer_outlier=11.15; statistical_request_velocity_outlier=5.58 | statistical_data_transfer_outlier=11.15; statistical_request_velocity_outlier=5.58 |
| 2 | 2026-01-05T23:02:00+00:00 | 70 (high) | 70 (high) | yes | no | statistical_data_transfer_outlier=9.31; statistical_request_velocity_outlier=5.16 | statistical_data_transfer_outlier=11.44; statistical_request_velocity_outlier=6.37 |
| 3 | 2026-01-05T23:04:00+00:00 | 50 (high) | 70 (high) | yes | no | statistical_data_transfer_outlier=7.89; statistical_request_velocity_outlier=4.92 | statistical_data_transfer_outlier=11.68; statistical_request_velocity_outlier=6.9 |
| 4 | 2026-01-05T23:06:00+00:00 | 50 (high) | 70 (high) | yes | no | statistical_data_transfer_outlier=6.82; statistical_request_velocity_outlier=4.63 | statistical_data_transfer_outlier=11.9; statistical_request_velocity_outlier=7.31 |

### failed_then_success

| # | Timestamp | Always score | Risk-gated score | Always updated baseline | Risk-gated updated baseline | Always robust z | Risk-gated robust z |
|---:|---|---:|---:|---|---|---|---|
| 1 | 2026-01-03T03:05:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |
| 2 | 2026-01-03T03:06:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |
| 3 | 2026-01-03T03:07:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |
| 4 | 2026-01-03T03:08:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |
| 5 | 2026-01-03T03:09:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |
| 6 | 2026-01-03T03:11:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |

### new_region_login

| # | Timestamp | Always score | Risk-gated score | Always updated baseline | Risk-gated updated baseline | Always robust z | Risk-gated robust z |
|---:|---|---:|---:|---|---|---|---|
| 1 | 2026-01-02T02:15:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |

### privilege_escalation

| # | Timestamp | Always score | Risk-gated score | Always updated baseline | Risk-gated updated baseline | Always robust z | Risk-gated robust z |
|---:|---|---:|---:|---|---|---|---|
| 1 | 2026-01-04T01:40:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |

### privileged_kubernetes_exec

| # | Timestamp | Always score | Risk-gated score | Always updated baseline | Risk-gated updated baseline | Always robust z | Risk-gated robust z |
|---:|---|---:|---:|---|---|---|---|
| 1 | 2026-01-06T04:20:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |

### unexpected_secret_access

| # | Timestamp | Always score | Risk-gated score | Always updated baseline | Risk-gated updated baseline | Always robust z | Risk-gated robust z |
|---:|---|---:|---:|---|---|---|---|
| 1 | 2026-01-04T22:10:00+00:00 | 0 (low) | 0 (low) | yes | yes | - | - |

## Observed Contamination Indicators

| Scenario | Policy | Events | First score | Last score | Min | Max | Score decreases | Robust-z decreases | Skipped updates |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| bulk_data_download | Always | 4 | 70 | 50 | 50 | 70 | 1 | 6 | 0 |
| bulk_data_download | Risk-gated | 4 | 70 | 70 | 70 | 70 | 0 | 0 | 4 |
| failed_then_success | Always | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| failed_then_success | Risk-gated | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

A score decrease across an escalating sequence is *consistent with* baseline contamination, but a decrease alone does not prove contamination — baselines also shift for legitimate reasons. These indicators describe the observed score trajectory only.

## Interpretation

- In `bulk_data_download`, the observed score trajectory decreases 1 time(s) under the always policy and 0 time(s) under the risk-gated policy. The always-policy decay is consistent with baseline contamination, and the risk-gated policy shows reduced score decay on this dataset.
- In `failed_then_success`, both policies show the same number of score decreases (0); the update policy made no observable difference to this scenario's score trajectory.
- The alert count is identical under both policies.
- The true-positive count is identical under both policies.
- The false-positive count is identical under both policies.
- These observations describe one synthetic dataset at one threshold configuration. They do not establish that either policy is superior in general.

## Known Limitations

- The dataset is synthetic and was produced by this repository's own generator.
- Policy behavior is evaluated on a single synthetic activity distribution; results would shift with different generator parameters.
- Ground-truth labels (is_anomaly, scenario, incident_id) are used only after detection, to group trajectories and evaluate results — never as detector inputs.
- The risk gate uses the detector's own risk score, so any scoring blind spot is also a gating blind spot.
- The gate threshold of 25 is a judgement default, not an empirically calibrated value.
- The gate is event-level: withholding a suspicious event also excludes its normal metric observations from the baseline.
- Risk-gated baselines may become stale, because genuine behavior change that scores highly is never absorbed.
- A persistent attacker may still reshape the baseline through events that score below the gate threshold.
- This experiment does not establish production effectiveness on real cloud telemetry.
- No analyst feedback loop is implemented; the gate decision is never reviewed or corrected.
- No rule-based signals influence the statistical gate; the two detectors remain fully independent.

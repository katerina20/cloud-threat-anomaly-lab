# CTAL Detection Benchmark

## Dataset

- Path: `datasets/demo.jsonl`
- Total events: 801
- Labeled anomalies: 14
- Labeled normal: 787

## Configuration

- Alert threshold: 25
- Detectors: Rule-based, Statistical
- Labels are used only for evaluation. Neither detector reads is_anomaly, scenario, or incident_id.

## Detector Comparison

| Metric | Rule-based | Statistical |
|---|---:|---:|
| Alerts | 12 | 4 |
| True positives | 11 | 4 |
| False positives | 1 | 0 |
| False negatives | 3 | 10 |
| Precision | 91.7% | 100.0% |
| Event recall | 78.6% | 28.6% |
| F1 score | 0.8462 | 0.4444 |
| False-positive rate | 0.1% | 0.0% |
| Incident recall | 100.0% | 16.7% |
| Scenario recall | 100.0% | 16.7% |
| Processing time (ms) | 13.3 | 22.4 |

## Rule-Based Results

- Alerts: 12 of 801 events
- Alerts by severity: low: 0, medium: 2, high: 8, critical: 2
- Average alert score: 62.92
- Maximum alert score: 100
- Incidents detected: 6 of 6
- False-positive events: 1

Matched signals:

- `authentication_failure_burst`: 2
- `first_time_sensitive_resource_access`: 7
- `high_request_velocity`: 4
- `human_access_to_production_secret`: 1
- `large_data_transfer`: 4
- `new_source_ip`: 5
- `new_source_region`: 4
- `privilege_escalation`: 1
- `privileged_kubernetes_execution`: 1
- `sensitive_secret_access`: 1
- `successful_login_after_failures`: 1
- `unusual_activity_hour`: 5

## Statistical Results

- Alerts: 4 of 801 events
- Alerts by severity: low: 0, medium: 0, high: 4, critical: 0
- Average alert score: 60.0
- Maximum alert score: 70
- Incidents detected: 1 of 6
- False-positive events: 0

Matched signals:

- `statistical_data_transfer_outlier`: 4
- `statistical_request_velocity_outlier`: 4

## Scenario Breakdown

| Scenario | Events | Rule-based alerted / max score | Statistical alerted / max score |
|---|---:|---:|---:|
| bulk_data_download | 4 | yes (4/4, max 100) | yes (4/4, max 70) |
| failed_then_success | 6 | yes (3/6, max 65) | no (0/6, max 0) |
| new_region_login | 1 | yes (1/1, max 65) | no (0/1, max 0) |
| privilege_escalation | 1 | yes (1/1, max 70) | no (0/1, max 0) |
| privileged_kubernetes_exec | 1 | yes (1/1, max 85) | no (0/1, max 0) |
| unexpected_secret_access | 1 | yes (1/1, max 65) | no (0/1, max 0) |

## Known Limitations

- The dataset is synthetic and was produced by this repository's own generator.
- Ground-truth labels (is_anomaly, scenario, incident_id) are used only for evaluation, never as detector inputs.
- These results are not evidence of production performance on real cloud telemetry.
- Statistical baselines are updated with every scored event, including alerting ones.
- Suspicious events therefore contaminate future online baselines and can mask a sustained attack.
- One alert threshold is applied to both detectors, which may not be each detector's best operating point.
- Results depend on the synthetic activity distribution and would shift with different generator parameters.
- The statistical detector currently analyses only request velocity and transfer volume.

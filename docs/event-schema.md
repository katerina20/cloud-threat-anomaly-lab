# Canonical Security Event Schema

The schema is intentionally cloud-neutral. Future adapters can translate AWS CloudTrail,
Azure Activity Logs, Kubernetes audit logs, or other public formats into this contract.

| Field | Type | Purpose |
|---|---|---|
| `event_id` | string | Unique event identifier beginning with `evt-` |
| `timestamp` | ISO-8601 string | UTC-aware event time |
| `actor_id` | string | Synthetic user, service account, or workload |
| `actor_type` | enum | `human`, `service_account`, or `workload` |
| `source_ip` | string | Synthetic documentation-range IP |
| `source_region` | string | Coarse synthetic region |
| `action` | string | Normalized cloud action |
| `resource_id` | string | Synthetic resource identifier |
| `resource_type` | string | Identity, storage, compute, secret, Kubernetes, etc. |
| `resource_sensitivity` | enum | `low`, `medium`, `high`, or `critical` |
| `result` | enum | `success`, `failure`, or `denied` |
| `environment` | enum | `development`, `staging`, or `production` |
| `bytes_transferred` | integer | Data volume associated with the event |
| `request_count_5m` | integer | Five-minute activity velocity |
| `auth_failures_15m` | integer | Authentication failures in fifteen minutes |
| `incident_id` | nullable string | Groups related anomalous events |
| `is_anomaly` | boolean | Synthetic ground-truth label |
| `scenario` | string | Ground-truth scenario name |

## Design rules

- No real names, emails, customer identifiers, tokens, or credentials.
- IP addresses use documentation networks reserved for examples.
- Ground-truth labels are never intended to be model features.
- Incident IDs support future event correlation and timeline views.
- The schema favors explainability over provider-specific completeness.

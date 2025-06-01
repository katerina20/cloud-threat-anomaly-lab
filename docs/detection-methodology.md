# Detection methodology (v0.2)

This document specifies exactly how the Cloud Threat Anomaly Lab (CTAL) rule-based
detector turns a canonical `SecurityEvent` into a risk score, a severity, a list of
matched rules, and a human-readable explanation.

Everything here is intentionally auditable: there is no model, no training step, no
randomness, and no hidden weight. Every point of every score can be traced to one
named rule.

## Design principles

1. **Explainable by construction.** A score is the sum of named rule weights. Each
   matched rule contributes exactly one explanation string.
2. **No label leakage.** The synthetic ground-truth fields `is_anomaly`, `scenario`,
   and `incident_id` are never used as detection features.
3. **Sequential, not retrospective.** An event is scored using only events that
   occurred before it.
4. **Provider-neutral.** Rules read only canonical schema fields. No AWS, GCP, Azure,
   or Kubernetes-specific log formats are assumed.
5. **Deterministic.** The same input always produces the same output.

## Excluding ground-truth labels

Label exclusion is enforced structurally rather than by convention.

Rules never receive a `SecurityEvent`. The engine first projects each event onto an
`EventFeatures` object (`src/ctal/detection/models.py`), which simply does not contain
`is_anomaly`, `scenario`, or `incident_id`. A rule cannot read a field that is not
there, so leakage is impossible without changing the feature model itself.

`incident_id` is copied onto the `DetectionResult` afterwards, purely as contextual
metadata for correlation and reporting. It never reaches a rule.

The labels remain available in the dataset for evaluation and reporting, which is
their only legitimate use.

## Sequential baselines

The engine orders events by CTAL's shared ordering contract — by timestamp, preserving
original input order for exact timestamp ties; arbitrary event identifiers never
determine processing order (see "Event ordering" in the README) — and then, for each
event:

1. reads the actor's baseline **as it stands before this event**;
2. evaluates every rule against `(features, baseline)`;
3. sums the weights and caps the total;
4. emits a `DetectionResult`;
5. **only then** folds the event into the actor's baseline.

Because step 5 always follows step 3, no future information can influence a score.

Each `ActorBaseline` tracks, per actor:

- number of previously observed events;
- previously seen source IP addresses;
- previously seen source regions;
- previously used actions;
- previously accessed resource IDs;
- previously accessed resource types;
- previously accessed environments;
- previously observed action/resource combinations;
- previously observed activity hours.

Baseline state lives inside a single `process()` call, so no mutable detector state is
shared across runs.

### Minimum baseline history

```
MIN_BASELINE_EVENTS = 3
```

Without a floor, every actor's very first event would look "new" and alert. Until an
actor has at least three prior events, the baseline-dependent rules stay silent:

- `new_source_ip`
- `new_source_region`
- `unusual_activity_hour`
- `first_time_sensitive_resource_access`

Direct high-risk rules (privilege escalation, authentication bursts, production
Kubernetes execution, secret access, velocity, transfer volume, critical failures) do
**not** require history and can fire on an actor's first observed event.

## Rules and weights

Rules are evaluated in the order below, which fixes the order of `matched_rules` and
`reasons` in every result.

| # | Rule ID | Conditions | Weight | Needs baseline |
|---|---------|-----------|--------|----------------|
| A | `new_source_ip` | Source IP never seen before for this actor | +20 | Yes |
| B | `new_source_region` | Source region never seen before for this actor | +15 | Yes |
| C | `unusual_activity_hour` | Hour outside observed min–max range, ±1h tolerance | +10 | Yes |
| D | `authentication_failure_burst` | `auth_failures_15m` 3–4 | +15 | No |
| D | `authentication_failure_burst` | `auth_failures_15m` >= 5 | +25 | No |
| E | `successful_login_after_failures` | `auth.login` + `success` + `auth_failures_15m` >= 5 | +25 | No |
| F | `privilege_escalation` | Action in the enumerated privilege-changing set | +30 | No |
| G | `privileged_kubernetes_execution` | `kubernetes.pod.exec` in `production` | +30 | No |
| H | `sensitive_secret_access` | `secrets.read` + `critical` sensitivity + `production` | +25 | No |
| H | `human_access_to_production_secret` | As above, and `actor_type == human` | +10 | No |
| I | `high_request_velocity` | `request_count_5m` >= 100 | +20 | No |
| I | `high_request_velocity` | `request_count_5m` >= 300 | +30 | No |
| J | `large_data_transfer` | `bytes_transferred` >= 500,000,000 | +25 | No |
| J | `large_data_transfer` | `bytes_transferred` >= 1,000,000,000 | +35 | No |
| K | `first_time_sensitive_resource_access` | Unseen resource + `high`/`critical` + `production` | +20 | Yes |
| L | `critical_resource_access_failure` | `failure`/`denied` + `critical` + `production` | +10 | No |

Notes on specific rules:

- **C (`unusual_activity_hour`)** compares against the actor's observed minimum and
  maximum hour with a one-hour tolerance on each side. It stays silent when no hour
  history exists.
- **D and E** are deliberately combinable: a successful login after five failures
  scores +25 (burst) +25 (success-after-failures) = 50 on those two signals alone.
- **F (`privilege_escalation`)** matches against an explicitly enumerated set:
  `iam.role.update`, `iam.role.create`, `iam.policy.attach`, `iam.policy.update`,
  `iam.user.create`, `iam.access_key.create`. Substring matching (e.g. anything
  containing `iam.`) is avoided on purpose: it would silently capture read-only
  actions like `iam.role.read` and future unrelated actions.
- **H** emits two distinct rule IDs so the extra human-access signal is visible in the
  explanation rather than hidden inside one weight.
- **I and J** are banded: only the highest matching weight applies, never both.

All weights and thresholds are module-level constants in
`src/ctal/detection/rules.py`, so the entire scoring surface can be audited in one file.

## Score aggregation and capping

```
risk_score = min(sum(weights of matched rules), 100)
```

There are no multipliers, decay factors, or random components. Because weights can sum
above 100, the score is capped; a capped score means "at least this severe", not
exactly 100 points of evidence.

## Severity thresholds

| Score | Severity |
|-------|----------|
| 0–24 | `low` |
| 25–49 | `medium` |
| 50–74 | `high` |
| 75–100 | `critical` |

Severity is always derived from the final score; `DetectionResult` rejects any
inconsistent pairing at construction time.

## Alert threshold

The default alert threshold is **25**, so `medium`, `high`, and `critical` results are
reported and `low` results are not. It is configurable via `--threshold` (0–100).
A threshold of 0 reports every scored event.

## Known limitations

This is a transparent baseline, not a production SIEM. Known and accepted limits:

- **Hand-tuned weights.** The weights encode plausible security judgement, not
  statistically calibrated risk. They have not been validated against real incidents.
- **Self-poisoning baselines.** Because every event updates the baseline, sustained
  attacker activity gradually becomes "normal" for that actor. A slow, patient
  intruder erodes the very baseline meant to catch them. There is no quarantine of
  suspicious events and no baseline decay or windowing.
- **Cold start.** The first `MIN_BASELINE_EVENTS` events per actor cannot trigger
  behavioral rules, so early-window attacks are under-scored.
- **Per-event scoring only.** Each event is scored in isolation. There is no
  cross-event correlation, no session reconstruction, and no incident-level
  aggregation. A slow burst spread over hours scores lower than a fast one, and an
  attack's individual steps may each fall below the threshold even when the sequence
  is obviously malicious together.
- **Pre-computed counters.** `auth_failures_15m` and `request_count_5m` are trusted as
  provided in the event. The detector does not compute those windows itself.
- **No peer-group modeling.** An actor is only ever compared with their own past, never
  with comparable actors, so a first-time action that is normal for the team still
  looks new for the individual.
- **Hour range is linear.** The activity-hour range does not model midnight wraparound
  or per-day-of-week patterns.
- **Naive IP handling.** A new IP is a new string. There is no subnet, ASN, geo, or
  known-VPN awareness, so benign IP rotation (DHCP, mobile networks, egress pools)
  produces false positives.
- **No suppression or tuning surface.** There are no allowlists, no per-actor
  exceptions, no alert deduplication, and no rate limiting.
- **Synthetic validation only.** Measured behavior on synthetic data says nothing
  about real-world precision or recall.

## Why a transparent baseline rather than a production SIEM

This milestone deliberately ships rules instead of machine learning.

A rule engine with fixed weights is fully inspectable: every alert states which
conditions fired and what each contributed, and any result can be reproduced by hand.
That makes it a trustworthy reference point. Before claiming that a statistical or
learned detector is an improvement, there must be a baseline it can be measured
against, and that baseline has to be simple enough that its failures are explainable
rather than mysterious.

It also isolates the leakage question. Proving that this detector ignores
`is_anomaly`, `scenario`, and `incident_id` is straightforward and testable. Proving
the same for a trained model is considerably harder, and a benchmark that quietly
learns its own labels measures nothing at all.

A production SIEM would additionally need real-time streaming, cross-event correlation,
threat intelligence, entity resolution, case management, tuning workflows, and
validation against genuine incidents. None of that is in scope here, and this release
does not claim production readiness.

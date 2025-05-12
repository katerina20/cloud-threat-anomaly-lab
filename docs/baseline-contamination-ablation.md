# Baseline contamination ablation (v0.4)

This document specifies the reproducible ablation study behind `ctal ablation`: what
question it asks, what it holds fixed, what it varies, and how far its results may be
interpreted. The companion method reference is
[statistical-detection-methodology.md](statistical-detection-methodology.md), section 11.

The risk-gated policy studied here is **experimental**. Nothing in this document claims
it is proven, production-ready, or generally superior to the default.

## 1. Research question

Does withholding statistically suspicious events from an online behavioral baseline
reduce the score-decay effect caused by suspicious events entering their own future
baseline?

## 2. Hypothesis

Under the default `always` policy, a sequence of escalating attack events progressively
widens the actor's own baseline, so later — larger — attack events receive lower robust
z-scores and lower risk scores. If events scoring at or above a gate threshold are
withheld from the baseline (`risk_gated` policy), the baseline stays closer to the
pre-attack state, and later attack events should score at least as high as they would
have against the uncontaminated history.

## 3. Controlled variables

Both runs use, identically:

- the same input dataset, parsed once and processed in the same chronological order;
- the same statistical signal specifications, robust z bands, and weights;
- the same minimum-sample and maximum-sample baseline bounds;
- the same alert threshold;
- the same baseline gate threshold value (recorded for both runs; the `always` policy
  simply never consults it);
- fresh, independent detector instances (no shared mutable state).

## 4. Independent variable

The baseline update policy: `always` versus `risk_gated`. Nothing else differs between
the two runs.

## 5. Dependent metrics

Per policy: event-level confusion matrix and derived rates (precision, recall, F1,
false-positive rate, specificity, accuracy), incident-level recall, scenario-level
recall, alert counts by severity, average and maximum alert score, matched signal
counts, processing duration (informational only), and baseline updates applied/skipped.

Compared across policies (risk-gated minus always): alerts, true/false positives, false
negatives, precision, event recall, F1, incident recall, scenario recall, and skipped
baseline updates. A difference of zero is reported as identical behavior, never as an
improvement.

## 6. Always-policy behavior

Every scored event updates the baseline, including alerting ones. This is the original
detector behavior, kept as the default so that existing runs remain reproducible. Its
known failure mode is baseline contamination: suspicious events mask their successors.

## 7. Risk-gated behavior

Each event is scored first, against history as it stood before the event. If the
resulting risk score is below the gate threshold, the event's eligible metrics enter the
baseline; if the score meets or exceeds the gate, the whole event is withheld. The gate
is event-level, so normal metrics on a withheld event are also excluded. Cold-start
events score 0 and therefore update whenever the gate is above 0 — no special case, no
label-based warm-up. The decision consumes only the statistical `DetectionResult` for
the current event.

## 8. Score-trajectory diagnostics

Ground-truth labels are read **only inside the evaluation layer, after both detection
runs have finished**, to group already-scored events by scenario. For every labeled
non-normal scenario the report lists its events chronologically with both policies'
scores, severities, baseline-update decisions, matched signals, and robust z-scores.

For every scenario with at least two events, diagnostic contamination indicators are
computed per policy:

- `event_count`, `first_event_score`, `last_event_score`, `minimum_score`,
  `maximum_score`;
- `score_decrease_count` — adjacent chronological event pairs whose later score is lower
  than the earlier one;
- `robust_z_decrease_count` — the same kind of decrease per signal, counted only across
  pairs where both events carry a robust z for the same signal
  (`comparable_robust_z_pairs` makes that denominator explicit);
- `skipped_baseline_updates`.

There is no scenario-specific logic: `bulk_data_download` receives no special handling,
and the same trajectory construction applies to any multi-event labeled scenario.

## 9. Interpretation boundaries

- A score decrease across an escalating sequence is **consistent with** baseline
  contamination; it is not proof. Baselines also shift for legitimate reasons, and a
  score can decrease because an event genuinely is less extreme.
- "Reduced score decay" under risk-gating is an observation about the reported score
  trajectories on one dataset, not a general property of the policy.
- Equal metric values mean the policies behaved identically on that metric; the reports
  never present equality as an improvement.
- Neither policy is ranked as universally better. The always policy risks contamination;
  the risk-gated policy risks staleness. Which failure mode is preferable depends on an
  operating context this experiment does not model.

## 10. Known limitations

- The dataset is synthetic, produced by this repository's own generator, and represents
  a single activity distribution.
- Labels are used only after detection, for evaluation and trajectory grouping.
- The risk gate uses the detector's own score, so scoring blind spots are gating blind
  spots.
- The gate threshold of 25 is a judgement default, not an empirically calibrated value.
- Withholding a whole event also excludes its normal metric observations.
- Risk-gated baselines may become stale when genuine behavior changes score highly.
- A persistent attacker may still reshape the baseline through events scoring below the
  gate.
- The experiment does not establish production effectiveness on real cloud telemetry.
- No analyst feedback loop reviews or corrects gate decisions.
- No rule-based signals influence the statistical gate.

## 11. Reproduction

```bash
# Run both policies and write the reports (committed as reports/demo-baseline-ablation.*):
ctal ablation \
  --input datasets/demo.jsonl \
  --out reports/demo-baseline-ablation.json \
  --markdown reports/demo-baseline-ablation.md \
  --threshold 25 \
  --baseline-gate-threshold 25

# Individual detection runs, if the per-alert output is wanted:
ctal detect --detector statistical \
  --input datasets/demo.jsonl \
  --out reports/demo-statistical-alerts.jsonl \
  --summary reports/demo-statistical-summary.json \
  --threshold 25

ctal detect --detector statistical \
  --baseline-policy risk-gated --baseline-gate-threshold 25 \
  --input datasets/demo.jsonl \
  --out reports/demo-statistical-risk-gated-alerts.jsonl \
  --summary reports/demo-statistical-risk-gated-summary.json \
  --threshold 25
```

Every command is deterministic apart from the recorded wall-clock durations.

## Demo result summary

On `datasets/demo.jsonl` at alert threshold 25 and gate threshold 25, both policies
produce 4 alerts, 4 true positives, 0 false positives, and 10 false negatives — the
aggregate metrics are identical. The difference appears in the `bulk_data_download`
trajectory: always scores 70, 70, 50, 50 with the transfer robust z falling 11.15 →
9.31 → 7.89 → 6.82; risk-gated scores 70, 70, 70, 70 with the transfer robust z rising
11.15 → 11.44 → 11.68 → 11.90 (4 baseline updates skipped). The observed always-policy
decay is consistent with baseline contamination, and the risk-gated policy shows reduced
score decay on this dataset — and nothing more general than that.

# Isolation Forest methodology (v0.5)

This document specifies how CTAL's optional Isolation Forest detector is trained,
calibrated, and evaluated, and exactly how far its results may be interpreted. The
detector is a research baseline. It is **not** production-ready, and its risk score is
**not** a probability that an event is malicious.

For the other detectors, see [detection-methodology.md](detection-methodology.md) and
[statistical-detection-methodology.md](statistical-detection-methodology.md).

## 1. Research purpose

The rule detector encodes known-bad patterns; the statistical detector measures
per-actor volume deviation. The Isolation Forest asks a third question:

> Is this event a global behavioral outlier relative to a separate baseline of normal
> activity?

It is unsupervised: no attack labels are used for training, calibration, thresholds, or
anything else. It remains fully independent of the rule and statistical scores — there
is no hybrid score aggregation.

## 2. Separate training and evaluation datasets

The model is trained on one dataset and evaluated on another. The demo training baseline
(`datasets/demo-ml-training.jsonl`) is generated with `ctal generate --normal-only`
(40 actors, 14 days, seed 31415): normal activity with no injected attack scenarios,
including ordinary failed and denied results. Evaluation runs against the standard demo
dataset, which was generated independently.

The normal-only mode gives the demonstration a **known-clean** baseline. Real
deployments do not have this luxury: a real training baseline is a period *believed* to
be sufficiently clean, and may contain undetected threats that the model would then
learn as normal.

Because the two demo datasets are generated with different seeds and populations, they
are genuinely different synthetic worlds. Some evaluation actors never appear in
training, and overlapping actors may have different home regions or environments. The
resulting distribution shift is visible in the benchmark and reported honestly rather
than smoothed away.

## 3. Ground-truth isolation

`is_anomaly`, `scenario`, and `incident_id` are never available to ML code. The model
consumes only `MLFeatureRecord`, an immutable projection derived from `EventFeatures`
(which already lacks the labels), so leakage is impossible structurally rather than by
convention. Training does **not** filter events by `is_anomaly` — a labeled training
set would be processed identically to an unlabeled one. ML modules never import
`ctal.evaluation`; labels are read only by the evaluation package after all detector
results exist. Tests assert that datasets differing only in labels produce identical
features, fitted scores, calibration, and inference results.

## 4. Identifier exclusion

High-cardinality identifiers are excluded from the model vector:

- `event_id` — never used, not even as an ordering tie-break: CTAL orders events by
  timestamp and preserves original input order for exact ties (see "Event ordering" in
  the README);
- `actor_id` — used only as the key of the behavioral profile;
- `source_ip` and `resource_id` — reduced to actor-relative 0/1 novelty flags;
- `source_region` — enters only through its novelty flag, never as a categorical value;
- the raw timestamp string — enters only as the cyclical hour-of-day encoding.

Identifiers memorized as one-hot categories would let the model learn "who" instead of
"what", and would make results depend on arbitrary UUIDs.

## 5. Feature contract

`MLFeatureRecord` (schema version 1) has a fixed, versioned column order:

| Group | Columns |
|---|---|
| Numeric | `request_count_log1p`, `bytes_transferred_log1p`, `auth_failures_15m`, `hour_sin`, `hour_cos`, `actor_history_count_log1p` |
| Categorical (one-hot) | `actor_type`, `action`, `resource_type`, `resource_sensitivity`, `result`, `environment` |
| Novelty (0/1) | `source_ip_unseen_for_actor`, `source_region_unseen_for_actor`, `action_unseen_for_actor`, `resource_unseen_for_actor`, `resource_type_unseen_for_actor`, `environment_unseen_for_actor` |

Volumes are `log1p`-transformed for the same reason as in the statistical detector
(multiplicative metrics). The hour is encoded as `sin`/`cos` of its 24-hour angle so
23:00 and 01:00 are near each other. All numeric values are validated: no negatives, no
NaN, no infinity. Any change to fields, order, or semantics bumps
`ML_FEATURE_SCHEMA_VERSION`, which is verified when a model is loaded.

## 6. Chronological training-profile construction

Training events are ordered by the shared contract (timestamp, preserving input order
for exact ties — never event identifiers). For each event, in order:

1. compute the novelty flags against the actor's **prior** training observations only;
2. build the feature record;
3. fold the event into the profile.

No future event can influence an earlier row. The profile retains, per actor: observed
source IPs, source regions, actions, resources, resource types, environments, and the
event count.

## 7. Cold-start row exclusion

```
MIN_ML_ACTOR_HISTORY = 3
```

An actor's first three events are excluded from model fitting, because a cold-start row
marks nearly everything as novel and would teach the model that total novelty is normal.
Excluded events still update the profile, so the fourth event sees them as history. The
training summary records total events, fitted rows, skipped cold-start rows, and actor
count. Training requires at least 8 fitted rows (`MIN_ML_TRAINING_ROWS`); below that,
both the forest and the calibration would be fitted to noise, and training fails with a
clear error.

## 8. Frozen inference profile

After training the profile is frozen (immutable snapshot, no update method). Inference
computes novelty flags against this frozen profile only:

- evaluation events **never** update the profile, the estimator, or the calibration;
- an actor absent from training is fully novel on every evaluation event;
- evaluation order cannot influence any result, so inference is a stateless batch.

This milestone is frozen holdout inference, deliberately not online learning. The cost
is stated openly: the model cannot adapt to legitimate behavioral drift.

## 9. One-hot encoding

Categorical columns are one-hot encoded with `OneHotEncoder(handle_unknown="ignore")`:
a category never seen in training becomes an all-zero block rather than an error.
Numeric and novelty columns pass through unchanged. The number of unknown categorical
values handled during evaluation is counted per event and totalled in the benchmark
report. Identifiers are never one-hot categories.

## 10. Isolation Forest configuration

Defaults, exposed through the immutable `IsolationForestConfig`:

| Parameter | Default |
|---|---|
| `n_estimators` | 200 |
| `max_samples` | `"auto"` |
| `contamination` | `"auto"` |
| `random_state` | 42 |
| `n_jobs` | 1 (reproducibility over speed) |
| `tail_start_quantile` | 0.98 |

All values are validated. There is no hyperparameter search of any kind — a label-based
search would be leakage, and an unlabeled one is out of scope.

## 11. Raw anomaly score direction

`IsolationForest.score_samples` returns larger-is-more-normal values. CTAL flips the
sign:

```
raw_anomaly_score = -model.score_samples(X)
```

so that larger always means more anomalous. No labels are involved.

## 12. Empirical percentile calibration

The sorted raw anomaly scores of the model's **own training rows** are stored in the
bundle as the calibration reference. An inference score is ranked against them with
`bisect_right`, yielding an empirical percentile in [0.0, 1.0]. Duplicate training
scores are handled deterministically (every equal value counts as at-or-below). A score
below every training score maps to 0.0; at or above the maximum maps to 1.0. Empty
calibration is rejected at construction.

## 13. Tail-start quantile

```
DEFAULT_TAIL_START_QUANTILE = 0.98        # validated: 0.5 <= q < 1.0
```

The quantile marks where the risk mapping enters the alerting range. It is a **design
parameter**, chosen as a plausible default, not an empirically calibrated value — and
deliberately not tuned against the synthetic labels, which would be leakage.

## 14. Risk-score mapping

For percentile `p` and tail-start quantile `q`:

```
p <  q:   risk_score = round(24 * p / q)
p >= q:   risk_score = 25 + round(75 * (p - q) / (1 - q))
```

capped to 0-100. Percentiles below the tail stay under the default alert threshold of
25; `p == q` maps to exactly 25; `p == 1.0` maps to 100. The mapping is monotonic and
produces no NaN or infinity. The existing severity bands are reused unchanged — there
are no ML-specific severities. **The result is an empirical calibration against the
training baseline, not a probability that the event is malicious**: risk 100 means "as
anomalous as the most anomalous training row or beyond", nothing more.

## 15. Contextual explanations versus exact attribution

An Isolation Forest score is the aggregate of hundreds of randomized trees; it cannot be
exactly decomposed per feature here, and CTAL does not pretend otherwise (no SHAP, no
LIME, no feature importances). Every alerting result carries:

1. one primary reason stating the calibrated percentile, e.g.
   *"Isolation Forest classified this event in the calibrated anomaly tail: 99.4th
   percentile relative to the training baseline."*;
2. up to three **contextual observations**, selected deterministically in a fixed order
   from: unseen source IP / region / action / resource / resource type / environment for
   this actor; request count or transfer volume at least 10x the training median;
   authentication failures present; activity at an hour covering less than 1% of
   training events.

Contextual observations help an analyst inspect the event. **They do not prove which
features drove the ensemble's score.** Treating them as attribution would be
overclaiming, and the reports repeat this caveat.

## 16. Reproducibility

- Fixed `random_state`, `n_jobs=1`, and chronological normalization make training
  deterministic for the same input file.
- Inference is a pure function of the bundle and the event set.
- Tests assert: identical scores for identical input and seed; identical results for
  reordered input; identical model behavior when only labels or UUIDs change; identical
  scoring after a save/load round trip.
- The bundle records the training file's SHA-256, so a model can be tied back to the
  exact bytes it was trained on.
- Only the bundle's `created_at` timestamp varies between otherwise identical runs.

## 17. Model artifact security

Model bundles are persisted with joblib, which is pickle-compatible:

> **Model artifacts use pickle-compatible serialization. Load only artifacts from
> trusted sources.**

Loading verifies the bundle type, the model format version, and the feature schema
version, and reports missing, corrupted, or incompatible artifacts as readable errors —
but no verification makes an untrusted pickle safe to load. Binary artifacts are never
committed to the repository (`models/*.joblib` is gitignored); the demo workflow
retrains from the committed training dataset instead. Human-readable JSON metadata is
written alongside every artifact and contains no estimator internals.

## 18. Event-, incident-, and scenario-level evaluation

`ctal ml-benchmark` trains a fresh model on the training dataset, freezes it, and runs
four methods over the same evaluation events: `rule`, `statistical_always`,
`statistical_risk_gated` (gate 25), and `isolation_forest`. All four are evaluated with
the existing evaluation package at the same threshold — full event-level confusion
matrix, incident-level recall, and per-scenario detection — plus, for the Isolation
Forest, the anomaly-percentile distribution, calibration metadata, unknown-category
count, and example alerts. The report never ranks one method as universally best; the
methods answer different questions.

## 19. Known limitations

- Both demo datasets are synthetic, from this repository's own generator.
- The training baseline is normal-only by construction; real baselines may contain
  undetected threats.
- The training and evaluation worlds are generated independently, so part of the
  observed alert volume is honest distribution shift, not attack detection.
- The tail-start quantile and all forest parameters are design defaults, not calibrated
  values.
- Frozen inference cannot absorb legitimate behavioral drift.
- Single-event categorical anomalies that rules catch instantly may fall just below the
  calibrated tail.
- Contextual observations are hints, not attribution.
- One synthetic distribution establishes nothing about production effectiveness.

## 20. Reproduction

```bash
pip install -e ".[ml]"

ctal generate --users 40 --days 14 --seed 31415 --normal-only \
  --out datasets/demo-ml-training.jsonl

ctal train --detector isolation-forest \
  --input datasets/demo-ml-training.jsonl \
  --model models/demo-isolation-forest.joblib \
  --metadata models/demo-isolation-forest-metadata.json \
  --n-estimators 200 --random-state 42 --tail-start-quantile 0.98

ctal detect --detector isolation-forest \
  --model models/demo-isolation-forest.joblib \
  --input datasets/demo.jsonl \
  --out reports/demo-isolation-forest-alerts.jsonl \
  --summary reports/demo-isolation-forest-summary.json \
  --threshold 25

ctal ml-benchmark \
  --training-input datasets/demo-ml-training.jsonl \
  --input datasets/demo.jsonl \
  --out reports/demo-ml-benchmark.json \
  --markdown reports/demo-ml-benchmark.md \
  --threshold 25 --random-state 42 --tail-start-quantile 0.98
```

Every command is deterministic for the committed input files, apart from recorded
wall-clock durations and the bundle's creation timestamp.

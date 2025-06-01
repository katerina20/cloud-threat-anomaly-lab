# Statistical detection methodology (v0.3–v0.4)

This document specifies how the Cloud Threat Anomaly Lab (CTAL) statistical detector
turns a canonical `SecurityEvent` into a risk score, and how the benchmark evaluates it
against the rule-based detector.

This detector is **not** machine learning. There is no model, no training phase, and no
learned parameters. It is robust descriptive statistics with fixed, published thresholds,
applied to an actor's own history. Every score can be recomputed by hand from the numbers
printed in its explanation.

For the rule-based detector, see [detection-methodology.md](detection-methodology.md).

## What this detector is for

It answers one narrow question:

> Is this event's numeric activity unusually large compared with what this actor has
> done before?

It analyses exactly two metrics:

1. `request_count_5m`
2. `bytes_transferred`

It deliberately does **not** look at source IP, source region, resource sensitivity,
environment, authentication failures, or first-seen categorical behavior. Those are the
rule-based detector's job. Keeping the two detectors disjoint makes the benchmark
meaningful: they are complementary, not two implementations of the same idea.

## 1. Why robust statistics

Cloud-security metrics are heavily right-skewed. Most events are small; a few are
enormous. Mean and standard deviation fail badly on this shape, for a specific reason:
the outlier we are hunting is itself included in the statistics that are supposed to
expose it. One 2 GB download drags the mean upward and inflates the standard deviation,
so the download ends up within "normal" range — it masks itself.

The median and the median absolute deviation (MAD) have a breakdown point of 50%: up to
half the sample can be arbitrarily extreme before the estimate is meaningfully disturbed.
That is the property we need.

## 2. Why the log1p transformation

Activity volumes are multiplicative, not additive. The interesting question is "how many
times larger than usual is this?", not "how many bytes larger?". A 2 GB transfer means
something very different for an actor whose median is 2 MB than for one whose median is
1.5 GB, even though the absolute difference is similar.

Working in `log1p` space (`log(1 + x)`) turns ratios into distances, so a 10x jump scores
comparably regardless of magnitude. `log1p` rather than `log` because these metrics can
legitimately be 0, and `log(0)` is undefined; `log1p(0) == 0` is well behaved.

Note that `log1p`'s `+1` offset still matters at small magnitudes: a 10x jump from 10 to
100 does not score *identically* to one from 1,000,000 to 10,000,000, only comparably.

## 3. Median and MAD methodology

For a current raw value `x` and historical raw values `H`:

1. Transform: `t_i = log1p(h_i)` for each `h_i` in `H`, and `t_x = log1p(x)`.
2. Center: `m = median(t)`.
3. Spread: `MAD = median(|t_i - m|)`.

Both helpers are implemented directly in `src/ctal/detection/statistics.py` and are unit
tested independently of the detector.

## 4. Minimum scale floor

`MAD` is converted to a standard-deviation-like scale:

```
scale = MAD / 0.67448975
scale = max(scale, 0.1)
```

The constant `0.67448975` is the 75th percentile of the standard normal distribution;
dividing by it puts a MAD onto a sigma-like footing for normally distributed data.

The floor of `0.1` exists because a perfectly consistent actor produces `MAD = 0`, which
would make the scale zero and every deviation infinite. The floor means such an actor
needs a genuinely large jump to alert, rather than alerting on any change at all. It also
guarantees no division by zero, and therefore no NaN or infinity anywhere downstream.

## 5. One-sided upper-tail scoring

```
robust_z = max(0, (log1p(x) - m) / scale)
```

Only the upper tail is scored. For these two metrics, "quieter than usual" is not a
threat signal — an actor who transfers less than normal is not exfiltrating data. Scoring
the lower tail would produce alerts on idle actors and nothing else. A value at or below
the historical median scores exactly `0.0`.

## 6. Baseline hierarchy

Numeric histories are kept at three levels of specificity. For each metric, the detector
selects the **first** scope with enough history:

| Order | Scope id | Keyed by |
|-------|----------|----------|
| 1 | `actor_action` | actor_id + action |
| 2 | `actor_resource_type` | actor_id + resource_type |
| 3 | `actor` | actor_id |

More specific is better: an actor's `storage.object.download` volumes are a sharper
comparison than their overall activity. The fallbacks exist so that a new action does not
go unscored when the actor has a usable broader history.

The selected scope is preserved in the result (`baseline_scope`) and stated in the
explanation, so a reader always knows what the comparison was against.

**There is no global cross-actor fallback.** If no scope for this actor has enough
history, the detector produces no signal for that metric. Another actor's volumes say
nothing about this actor's normal, and a service account moving terabytes must not make a
human's first 1 GB download look routine.

## 7. Minimum sample requirement

```
MIN_STATISTICAL_SAMPLES = 8
```

Below this, a "deviation" measures noise, not behavior — a MAD over three points is not a
meaningful spread. Insufficient history yields **no signal**, never an anomaly. Absence of
evidence is not evidence of anomaly; scoring unfamiliar actors as suspicious would make
every new actor alert on arrival.

## 8. Maximum retained sample count

```
MAX_BASELINE_SAMPLES = 200
```

Each `(metric, scope)` history retains at most the latest 200 values in a bounded deque.
This keeps an online detector's memory flat regardless of dataset size, and lets a
baseline track genuine long-term change in behavior.

### Byte-history rules

- Only **positive** byte values enter transfer-size history. Most events transfer nothing;
  letting those zeros in would drag the median to zero and make any ordinary download look
  extreme.
- A current value of zero never produces a transfer outlier signal.
- `request_count_5m` includes all non-negative values, including zero.

## 9. Signal thresholds and 10. weights

Two signals, sharing one band table. Only the highest matching band applies per metric, so
one metric contributes exactly one weight.

| Robust z | Weight |
|----------|--------|
| >= 3.5 and < 5.0 | +20 |
| >= 5.0 and < 8.0 | +30 |
| >= 8.0 | +40 |

| Signal id | Metric |
|-----------|--------|
| `statistical_request_velocity_outlier` | `request_count_5m` |
| `statistical_data_transfer_outlier` | `bytes_transferred` |

Both signals can match one event, giving a maximum of 80 from this detector. Scores are
summed and capped at 100, reusing the same cap and the same severity mapping as the
rule-based detector (`src/ctal/detection/models.py`) — there is exactly one severity
implementation in the codebase.

| Score | Severity |
|-------|----------|
| 0–24 | `low` |
| 25–49 | `medium` |
| 50–74 | `high` |
| 75–100 | `critical` |

Signals are evaluated in a fixed order (request velocity, then data transfer), which fixes
the order of `matched_rules` and `reasons`.

### Explanations

Every matched signal produces exactly one explanation stating the metric, the current raw
value, the historical raw median, the robust z-score, the sample count, and the selected
scope:

```
Data transfer volume is a statistical outlier: 1.50 GB versus a historical median of
2.40 MB; robust z-score 11.08 using 19 prior actor/resource-type observations.
```

Byte values are additionally preserved as raw integers in the machine-readable `signals`
block of each result, so a consumer never has to parse prose. Byte formatting is decimal
(1000-based) and locale-independent.

## 11. Sequential baseline updates and update policies

Events are processed in chronological order under CTAL's shared ordering contract:
ordered by timestamp, with original input order preserved for exact timestamp ties, and
never influenced by event identifiers (see "Event ordering" in the README). For each
event, exactly in this order:

1. Build the statistical projection.
2. Select a baseline scope from **prior** observations only.
3. Score the event.
4. Decide, from the configured update policy and the score just produced, whether this
   event may update the baseline.
5. Emit the `DetectionResult`, which records the decision and its reason.
6. **Only then**, and only if the decision was positive, fold the event into the baseline.

Because scoring always precedes the update decision, the current event never influences
its own score, and no future event can influence an earlier score. The baseline is never
pre-fitted over the whole dataset, and labels never decide what enters it. Baseline state
is created per `process()` call, so runs are independent and repeatable, and the policy
configuration is fixed at engine construction and immutable during a run.

Two update policies exist (`BaselineUpdatePolicy` in
`src/ctal/detection/baseline_policy.py`):

**`always`** (default). Step 4 always answers yes: every scored event updates the
baseline, including alerting ones. This preserves the pre-policy behavior exactly and is
what `ctal detect --detector statistical` does when no policy is given.

**`risk_gated`** (experimental; CLI spelling `risk-gated`). Step 4 compares the event's
statistical risk score with a configurable **baseline gate threshold**
(`DEFAULT_BASELINE_GATE_THRESHOLD = 25`):

- `risk_score < gate` — the event updates the baseline;
- `risk_score >= gate` — the event is withheld from every numeric baseline.

### Threshold semantics

The gate threshold is validated as an integer from 0 through 100. A gate of 0 withholds
every event (every score is `>= 0`); a gate of 100 withholds only score-100 events. The
gate threshold is a **separate decision** from the alert threshold: the alert threshold
controls which results are written as alerts, the gate threshold controls whether an
event updates statistical history. They share a default of 25 but are configured
independently (`--threshold` vs `--baseline-gate-threshold`).

### Cold-start behavior

Events without sufficient statistical history score 0. Under the risk-gated policy a
score-0 event updates the baseline whenever the gate is greater than 0 — through the
general rule, not a special case. There is no separate cold-start exception, and no
label-based "trusted warm-up period": labels never influence what enters the baseline.

### Event-level gate semantics

The gate is **event-level, not per-metric**. Withholding an event withholds all of its
metrics, so a perfectly normal request count on an event whose transfer volume alerted is
also excluded from request-count history. This is a deliberate simplification with a real
cost, not an optimization.

### Update diagnostics

Every statistical result records `baseline_update_policy`, `baseline_gate_threshold`,
`baseline_updated`, and a deterministic `baseline_update_reason`. Statistical summaries
report `baseline_updates_applied`, `baseline_updates_skipped`, and
`baseline_update_rate`; the policy decision is counted for every processed event
(applied + skipped always equals total events), and division is guarded so an empty run
reports a rate of 0.0 rather than NaN. Rule-based results carry none of these fields and
their serialized form is unchanged.

### Why risk-gating is experimental, and the stale-baseline tradeoff

The risk-gated policy is a hypothesis under measurement, not a recommendation:

- **Stale baselines.** A genuine change in behavior that scores highly is never absorbed.
  An actor whose legitimate volumes grow tenfold overnight will keep alerting forever,
  because the baseline can never catch up.
- **Self-referential gating.** The gate uses the detector's own score, so any scoring
  blind spot is also a gating blind spot.
- **Sub-gate ramping.** An attacker who keeps each step below the gate still walks the
  baseline upward; the gate raises the cost of ramping, it does not eliminate it.
- **Uncalibrated threshold.** The default gate of 25 is judgement, not calibration.

The `ctal ablation` command exists to measure this tradeoff transparently; see
[baseline-contamination-ablation.md](baseline-contamination-ablation.md).

## 12. Baseline contamination limitation

**Under the default `always` policy, every scored event enters the baseline, including
alerting ones.**

The consequence is real, and it is visible in the bundled demo. The four
`bulk_data_download` events *escalate* — 1.50 GB, 1.75 GB, 2.00 GB, 2.25 GB — yet their
scores *fall*:

| Event | Bytes | Transfer robust z | Score |
|-------|------:|------------------:|------:|
| 1 | 1.50 GB | 11.15 | 70 |
| 2 | 1.75 GB | 9.31 | 70 |
| 3 | 2.00 GB | 7.89 | 50 |
| 4 | 2.25 GB | 6.82 | 50 |

Each download is larger than the one before it, and each looks *less* anomalous, because
the attacker's own earlier traffic has already entered their baseline. A patient attacker
who ramps up slowly can walk their own baseline upward until nothing they do is an
outlier. This is the honest failure mode of naive online learning, reproduced here rather
than hidden.

The risk-gated policy above reduces this specific score decay on the demo dataset (all
four events score 70 and the transfer robust z rises from 11.15 to 11.90 when the attack
events are withheld), but it carries its own failure modes and is not a general fix; see
section 11 and the ablation document.

Other known limitations:

- **Only two metrics.** Velocity and volume. An attack that is quiet in both is invisible
  to this detector.
- **Per-event scoring.** No correlation across events, sessions, or time windows. A burst
  spread thinly over hours scores lower than a concentrated one.
- **Cold start.** The first 8 events per scope cannot be scored at all.
- **Trusted counters.** `request_count_5m` and `auth_failures_15m` are taken as given in
  the event; the detector does not recompute those windows.
- **No peer groups.** An actor is only ever compared with themselves, never with
  comparable actors.
- **Thresholds are judgement, not calibration.** The 3.5/5.0/8.0 bands and their weights
  are plausible defaults, not values fitted to measured incident data.

## 13. Separation between detection and evaluation

The leakage boundary is enforced structurally, not by convention.

Rules never receive a `SecurityEvent`. They receive `EventFeatures`, which does not
contain `is_anomaly`, `scenario`, or `incident_id`. The statistical detector receives
`StatisticalFeatures`, a further narrowing of `EventFeatures` down to identity plus the two
metrics. A detector cannot read a field that is not on the object it is given.

`incident_id` is copied onto the `DetectionResult` afterwards, purely as contextual
metadata for correlation. It plays no part in baseline selection, statistical calculation,
scoring, or alerting.

The labels live in `ctal.evaluation`, a separate package that runs strictly after detection
has finished. **Detection code never imports the evaluation package.** That one-way
dependency is what makes the boundary reviewable in seconds rather than by auditing every
scoring path.

Tests assert the boundary directly: two datasets differing *only* in `is_anomaly`,
`scenario`, and `incident_id` must produce identical scores, severities, matched signals,
and explanations, for both detectors.

## 14. Event-, incident-, and scenario-level metrics

The benchmark evaluates each detector at three levels, all at the same threshold.

**Event level** — the confusion matrix over individual events. Positive ground truth is
`is_anomaly`; predicted positive is `risk_score >= threshold`. Reports true/false
positives and negatives, precision, recall, F1, false-positive rate, specificity, and
accuracy. Every division is guarded: a zero denominator yields `0.0`, never NaN or
infinity.

**Incident level** — an incident (grouped by `incident_id`) counts as detected when at
least one of its events reaches the threshold. This reflects how an analyst actually
works: catching any step of an intrusion surfaces the whole incident.

There is deliberately **no incident-level precision**. Normal events carry no
`incident_id`, so any "false-positive incident" count would be invented rather than
measured. `false_positive_event_count` is reported alongside instead, so the gap is
explicit rather than flattering.

**Scenario level** — each labeled attack scenario counts as detected when at least one of
its events alerts. Per scenario: event count, alerted count, detected flag, maximum score,
and first alerting timestamp. `normal` is never treated as an attack scenario.

Incident IDs and scenario names are sorted for deterministic output.

## 15. Why the benchmark does not establish production performance

The benchmark compares two detectors on one synthetic dataset generated by this
repository. That is useful for regression testing and for understanding the detectors'
different shapes. It is not evidence about the real world, for several reasons:

- **The labels are the generator's opinion.** The dataset defines what counts as an
  attack; the scenarios were authored, not observed. High recall against them means the
  detector agrees with the generator's author, which is not the same as being right.
- **The distribution is invented.** Real cloud telemetry has bursty, seasonal, multimodal
  activity that this generator does not reproduce. Both detectors' false-positive rates
  here say little about their behavior on real logs.
- **Both detectors share one threshold.** That is the fair comparison for a benchmark, but
  it is not each detector's best operating point, so neither is shown at its best.
- **A single dataset is a single sample.** No confidence intervals, no repeated trials, no
  cross-validation across generator seeds.
- **Timing is informational.** Wall-clock duration is recorded but not a controlled
  measurement; it varies with machine load and says nothing about throughput at scale.

Accordingly the reports state factual comparisons ("the rule detector produced more
false positives"; "both detected the same number of scenarios") and never rank one
detector as universally better. On this dataset the two detectors have visibly different
shapes: the rule detector finds more, with some false positives; the statistical detector
finds less, with none. Which trade-off is preferable depends on an operating context this
benchmark does not model.

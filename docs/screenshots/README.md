# Dashboard screenshots

Documentation screenshots of the CTAL investigation dashboard.

Screenshots committed here must only ever show the bundled synthetic demo
(`ctal dashboard --demo`). Never capture private, employer, client, or otherwise
non-synthetic data.

The following views are captured from the synthetic demo, one image each:

- **Overview** — [`overview.png`](overview.png): dataset totals and alert counts by severity.
- **Alerts** — [`alerts.png`](alerts.png): the filterable alert table with an expanded alert detail.
- **Detector Comparison** — [`detector-comparison.png`](detector-comparison.png): the four-method benchmark view.
- **Baseline Ablation** — [`baseline-ablation.png`](baseline-ablation.png): the `always` vs `risk-gated` score
  trajectories for the bulk-download scenario.

To regenerate them, launch the demo with `ctal dashboard --demo` and capture each tab. Do
not fabricate or edit screenshots.

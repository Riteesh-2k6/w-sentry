# M3 in one page (closed 2026-12-23)

What the frozen 2 s TCN can and cannot do, kept as separate claims. Numbers are means over three training seeds; sources are the registry rows. "Registered" means the rule was committed before the captures existed.

| Claim | Status | Result | Row |
|---|---|---|---|
| Known attacks in new recordings | registered, supported | binary macro-F1 0.942, 0.968; 8-class 0.908, 0.915; benign FPR 0.0019, 0.0012 | E-M3-CMP-2 (HA) |
| Known attacks from a new attacker identity | registered, supported | 0.974, 0.974; 0.932, 0.916; 0.0012, 0.0011 | E-M3-CMP-2 (HB) |
| Known attacks in a new network configuration | registered, supported | 0.958, 0.962; 0.879, 0.888; 0.0014, 0.0014 | E-M3-CMP-2 (HC) |
| Attack from a device that keeps working | registered, supported, narrow | 0.880, 0.856 (bound 0.85, one training seed of three below it in both sets); host FPR 0.006, 0.009; attack recall 0.68, 0.63 | E-M3-CMP-4 (HD1, HD2) |
| Topic abuse from a device that keeps working | expected failure, confirmed | binary head 0 of 23 units in every seed; 8-class head 2 of 12 in one seed of D19, otherwise 0 | E-M3-CMP-4 |
| Attack families absent from training | exploratory, **negative** | recall: SYN flood 0.80, port scan 0.43, host scan 0.06, the other four 0.00 | E-M3-CMP-3 |
| Benign device absent from training | exploratory, **negative** | smart plug 88 % of benign units flagged; PLC poller 0.1 % | E-M3-CMP-3 |
| Better than a classical model | **not shown** | Random Forest on the same windows: +0.017 in A to C (margin 0.02), lower in D. No model leads in every condition | E-M3-CMP-1, -2, -4 |
| Cost, laptop only | measured | binary models: TCN 30 kB, 0.63 ms per decision; Random Forest on windows 1.9 MB, 10 ms; LightGBM on windows 0.47 MB, 0.47 ms. The 8-class tree models are larger (2.3 to 2.4 MB) | E-M3-CMP-1 (`latency_quiet_*.json`) |

- The verdict rule for condition D is the mean over training seeds in both sets, fixed before recording. It is met, so the verdict is "supported"; the spread is reported beside it.
- Per-class precision and recall, confusion matrices and every single decision are in `experiments/results/E-M3-CMP-{2,3,4}/`.
- H1a's first failure and its cause (early stopping) stay in E-M3-TCN-1 and -7.
- **All 66 captures have now been scored.** They may be used for analysis, not as an untouched test of a later model, and not for tuning.
- Not done: edge measurements, calibration, a second dataset.

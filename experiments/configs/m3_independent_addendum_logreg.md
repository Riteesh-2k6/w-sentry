# Addendum to `m3_independent_protocol.md`: Logistic Regression

Registered: this file's first commit, before the two models were trained. Date: 2026-12-22. Owner: Member 3. The protocol (d295fce) is not edited.

Known when written: the seed-17 results of the seven registered models (E-M3-CMP-1), the M3 baseline results of per-flow logistic regression (E-M3-BASE-1: 0.978 binary, 0.727 multi-class), and that some A19
captures exist, scored by no model. No logistic regression has been scored on matched units.

- Added: `logreg_flow` (one flow, 27 features, as `rf_flow`) and `logreg_bin2s` (the 8 x 24 matrix of `tcn_2s`, flattened, as `rf_bin2s`). scikit-learn `LogisticRegression`, C = 1.0,
  class_weight balanced, max_iter 2000 (as E-M3-BASE-1), inputs scaled by the train scaler. Binary and multi-class, seeds 0, 1, 2. The solver is deterministic, so the three seeds are expected to be identical.
- Trained on the same train part. Nothing is chosen on validation, seed 17 or the campaign. A convergence warning is reported, not tuned away.
- Hashes go into `experiments/configs/m3_frozen_logreg.json`, committed before either model is scored on seed 17 or on any campaign capture. `m3_frozen_models.json` is not changed.
- **No part in the registered verdicts.** The two models are listed under "added later", without a verdict.
- **The registered common set does not change**: it stays the units for which the seven registered models have an output. The new models have an output on all of it by construction (`logreg_flow` where `rf_flow` has one,
  `logreg_bin2s` everywhere); this is asserted, and coverage is reported.
- Same units, truth, thresholds, aggregation rule, views and metrics as the protocol. Seed 17 is exploratory.
- Campaign: scored by a separate command after `python -m models.compare.m3 campaign`, on the same sets, into `experiments/results/E-M3-CMP-2-logreg/`, so the registered output is not touched.

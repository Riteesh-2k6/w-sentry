# Model research plan (Member 3)

Date: 2026-12-21. Status: plan; nothing below is a result. Code: `models/`, configs:
`experiments/configs/`, splits: `experiments/splits/`, outputs: `experiments/results/<exp_id>/<model>/`.

## The 12 required experiments (from the V2 brief, Member 3 section)

| # | Experiment | Split level (ADR-004) | Serves RQ |
|---|---|---|---|
| X1 | Binary classification | within-network, capture-level | RQ1 |
| X2 | Multi-class attack classification | within-network, capture-level | RQ1 |
| X3 | Unseen attack-family detection | capture-level, one family held out | RQ4, RQ6 |
| X4 | Unseen device generalization | device-level | RQ2 |
| X5 | Cross-network evaluation | network (testbed configuration) level | RQ2 |
| X6 | Cross-dataset evaluation | dataset level (IoT-23, Gotham 2025 per the audit) | RQ2 |
| X7 | Temporal drift evaluation | later captures as test | RQ1 |
| X8 | Self-supervised pretraining comparison | as X1/X3 with pretraining on unlabelled captures | RQ3 |
| X9 | Sequence-length ablation | as X1 | RQ5 |
| X10 | Model-size ablation | as X1, with edge cost | RQ5 |
| X11 | Feature ablation (and shortcut audit) | as X1/X3 | RQ1 |
| X12 | Device-conditioning ablation | as X1/X4 | RQ2 |

Every run records config, split manifest, schema version, seed and checkpoint hash
(`models/common/results.py`); each required experiment runs with at least three seeds and
reports macro-F1, per-class F1, PR-AUC, ROC-AUC, ECE and Brier with spread (R6).

## Shared input contract

Window = N chronological flows of one device (feature-role columns of
`flow_schema_v0.1.0.json`, 25 features), stride S, device id passed separately
(overview.md section 5). `models/common/data.py` is a minimal loader that follows this
contract; Member 2's label join and sequence builder (`v2-ws2-features`) replace it when
ready. Scaler fitted on the training split only. Windows are cut per split after the
split so none straddles a boundary (R7).

## Model A: TCN (primary supervised detector)

- Hypothesis H-A1: a causal dilated TCN over per-device chronological flow windows
  detects attacks with higher macro-F1 than per-flow classical models under capture-level
  splits, because floods and scans are patterns across consecutive flows (many short
  SYN-only flows, fan-out over ports) that a single flow does not show.
- Hypothesis H-A2: the advantage persists or grows under unseen device (X4) and temporal
  drift (X7) splits, where per-flow models have fitted device-specific scale.
- Null expectation worth stating: on floods, per-flow features (`syn_cnt`, `rst_cnt`,
  `duration`) may already separate attack from benign, so the TCN may only match the
  baselines on X1 and differ on X3/X4.
- Baseline: Random Forest, LightGBM and logistic regression on per-flow features and on
  window-aggregated features (mean/std/min/max per feature plus the last flow). The
  window-aggregated baselines isolate "temporal context" from "learned temporal model".
- Architecture (`models/tcn/model.py`): residual blocks of two causal dilated
  convolutions, dilation 2^i, static left padding (no dynamic shapes, Mazinani 2026),
  output taken at the last step, optional device embedding concatenated before the head.
  Receptive field R = 1 + 2(k-1) sum d_i, printed at the start of every run. Binary head
  (1 logit, BCE with positive weight) and multi-class head (K logits, weighted CE).
- Ablations: sequence length N in {8, 16, 32, 64} with stride N/4 (X9); channels in
  {8, 16, 32, 64} and depth in {2, 3, 4} so R covers N, reporting parameters and MACs
  for Member 4's edge benchmark (X10); feature groups dropped one at a time (flags,
  sizes, timing, counts, `proto`, `dst_port_category`) plus the shortcut audit of
  overview.md R3 (X11); device embedding dim in {0, 4, 8} and per-device normalisation
  off/on (X12).
- Serves X1, X2, X3, X4, X5, X6, X7, X9, X10, X11, X12; the supervised half of X8.
- Known risks: Gao 2026 reports minority-class collapse (Port_Scanning F1 0) for a
  small TCN, so per-class F1 is mandatory; label noise at window edges (window label =
  last flow, `label_mode` in config) is reported as a limitation and tested with
  `label_mode: any`.

## Model B: denoising autoencoder (anomaly signal)

- Hypothesis H-B1: a DAE trained on benign windows scores attack windows of families
  never seen in training above a threshold chosen on benign validation data, so it
  complements the supervised TCN on X3.
- Hypothesis H-B2: per-device thresholds (device-conditioned normality) lower the false
  positive rate on legitimately changing behaviour compared with one global threshold.
- Baseline: Isolation Forest and a one-class SVM on window-aggregated features; the
  supervised TCN's unseen-family score on the same split as the ceiling.
- Architecture (`models/autoencoder/model.py`): MLP encoder/decoder on the flattened
  window, Gaussian noise plus feature masking as corruption, mean squared reconstruction
  error as score with per-feature error kept for attribution, threshold = quantile of
  benign validation scores (`threshold_quantile`). Pseudo-probability for calibration
  metrics is s/(s+threshold), stated in the model card.
- Ablations: window length (X9); bottleneck size (X10); feature groups (X11); global
  versus per-device threshold and device-conditioned input (X12); corruption strength
  (noise, mask probability); threshold quantile sweep with FPR/TPR curves.
- Serves X3 (primary), X4, X7, X12, and the anomaly half of the hybrid study (Model D).
- Caution from the brief: an anomaly is not an attack. Legitimate behaviour changes
  (firmware update, new polling rate) are scripted into the testbed as benign scenarios
  to measure false positives explicitly.

## Model C: transformer with self-supervised pretraining (experimental)

- Hypothesis H-C1: masked feature reconstruction or next-flow prediction on unlabelled
  captures (including public PCAPs through our extractor) improves macro-F1 with few
  labels (10%, 25% of training labels) over the TCN trained from scratch.
- Baseline: the TCN with the same labelled subset, and the TCN with the same pretraining
  objective (so the comparison is objective vs architecture, not both at once).
- Ablations: pretraining data size, masking ratio, encoder depth; fine-tune all versus
  head only.
- Serves X8 only, and only if H-A1 holds; it is not a deployment component.

## Model D: hybrid (TCN + DAE)

- Hypothesis H-D1: combining the TCN probability and the DAE score (late fusion: max,
  or a logistic combiner fitted on validation) raises unseen-family recall at equal
  false-positive rate.
- Baseline: each model alone. Introduced only if X3 shows the two models err on
  different windows (disagreement analysis first).
- Serves X3 and RQ6.

## Classical baselines

Random Forest, LightGBM (XGBoost is interchangeable; LightGBM installs cleanly on the
dev laptop) and logistic regression, each on per-flow and window-aggregated features,
class-weighted, same splits and seeds as the deep models. They run in every experiment
X1 to X12 as the comparison row. They are not the contribution.

## Data available today and what it allows

E001 (benign, 16 flows), E002 (SYN flood, 437 attack flows) and E003 (port scan, 2001
attack flows), each a few minutes long with one attacker device. This supports smoke
tests of the pipeline (`E-SMOKE-1`, `E-SMOKE-2` in `EXPERIMENT_REGISTRY.md`) and nothing
else: the benign side is tiny, the attacker is one device, and the attack family and the
attacker identity coincide, so any detector can shortcut through device behaviour.
X1 to X12 need Member 1's further families (flood_udp, scan_host, arp_spoof, MQTT and
Modbus abuse), many short sessions with varied seeds and rates, benign scenarios with
behaviour changes, and the public datasets from the audit (IoT-23, Gotham 2025) for X6.
Public datasets are only downloaded after the user approves the file and size.

## Experiment protocol

1. Split manifest first (`experiments/splits/`), reviewed against ADR-004.
2. Config committed with seed; three seeds per reported row.
3. Baselines and deep models on the identical split and features.
4. Shortcut audit on every accepted result: drop each feature group, re-test; if one
   feature alone gives the result, say so.
5. Registry row with config, split, seeds, metrics with spread, interpretation and
   limitation; negative results stay.
6. Model card from `models/common/MODEL_CARD_TEMPLATE.md` for every checkpoint handed to
   Member 4.

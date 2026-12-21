# Model card: <model name> <version>

Copy this file next to the checkpoint's results folder (`experiments/results/<exp_id>/<model>/MODEL_CARD.md`)
and fill every field. "n/a" is allowed; blank is not.

## Identity

- Model family and version: <tcn | dae | transformer | rf | lgbm | logreg>, <x.y.z>
- Checkpoint: <path>, sha256 <hash>
- Config: <experiments/configs/....json> (seed <n>); split: <experiments/splits/....json>
- Feature schema: iotv2-flow <version>; extractor <version>
- Git commit: <hash>; trained on <date>, by <member>
- Status: <smoke | prototype | reported | superseded>

## Intended use

- Task: <binary | multi-class | anomaly score>; output contract: DetectionEvent fields
  `binary.p_attack` / `multiclass` / `anomaly.score, anomaly.threshold` (gateway/INTERFACES.md)
- Input: window of N=<n> flows of one device, stride <s>, features <list or "all 25 feature-role columns">,
  scaled with mean/scale stored in the checkpoint; device id <used as embedding | not used>
- Decision use: evidence only; the policy engine decides (ADR-005). Never an action on one event.

## Training data

- Captures (exp ids) and label windows: <list>
- Counts per label, flows and windows, per split: <table>
- Devices present in training: <list>; attack families present: <list>
- Known artefacts (R3): <attacker identity, fixed rates, payload sizes, ...>

## Evaluation

- Split level: <capture | device | network | dataset | temporal>; test captures recorded after training captures: <yes | no>
- Seeds: <list>; metrics are <mean +- std | single run (smoke only)>
- Test: macro-F1 <>, per-class F1 <>, PR-AUC <>, ROC-AUC <>, ECE <>, Brier <>, confusion matrix <path>
- Unseen family / device / network results, if any: <>
- Training-set metrics (never generalisation): <>

## Calibration and thresholds

- Probability source: <sigmoid logit | softmax | s/(s+threshold) for DAE scores>
- Threshold: <value>, chosen on <benign validation quantile q | validation F1 | fixed 0.5>
- Calibration applied: <none | temperature scaling fitted on validation split X>

## Edge cost (Member 4 measures; fill from the benchmark)

- Parameters <>, MACs per window <>, checkpoint bytes <>, inference ms per window on <platform> <>

## Limitations and shortcut audit

- Features dropped one at a time: <table or "not run">
- Minutes of data, imbalance, label noise at window edges, simulation: <state plainly>
- What this model must not be used for: <>

## Changes

- <date>: <what changed, why, by whom>

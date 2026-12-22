# Protocol: confirmatory test of the 2 s time-bin TCN on the seed-17 captures (E-M3-TCN-8)

Registered: commit 978418170c914abd18de108df539baeba13acec0, 2026-12-22T11:26:06Z (pushed to origin/v2-ws3-h1a at 11:26:11Z).

Date: 2026-12-22. Owner: Member 3. Written and committed before any seed-17 capture existed in the repository or in any local
worktree. Nothing below may change after this commit, except by a dated addendum at the end that says what was known when it was written.

## Why a second test

H1a in `m3_tcn_protocol.md` was not supported (0.581 +- 0.011): early stopping scored validation on flood_icmp, a family absent from train,
and kept the weights of epoch 0 or 1. The post hoc rerun with 100 fixed epochs (E-M3-TCN-7) gave 0.960 +- 0.033, but on test captures that
had already been scored. This protocol fixes the training rule and tests once on captures nobody has scored.

Known when this was written: every result of E-M3-TCN-1..7, so success is expected. The seed-13 captures were the test part of those
experiments; here they are validation, and no result on them is evidence for the hypotheses below.

## Hypotheses and decision rules

Every metric is the mean over seeds 0, 1, 2 on the test part (all eight seed-17 captures pooled), at the fixed threshold 0.5 (binary) or
argmax (multi-class). Macro-F1 is over the classes that occur in the test part. Std is the sample std over seeds.

| Id | Role | Hypothesis | Bound |
|---|---|---|---|
| H1a' | primary | The 2 s time-bin TCN separates attack from benign bins on new captures | binary macro-F1 >= 0.90 |
| H1b' | secondary | It names the family on the same captures | multi-class macro-F1 >= 0.80 (the H1b bound) |

- **Supported** if the mean meets the bound, **not supported** otherwise. If the mean meets it but a seed does not: "supported, not in every seed".
- The verdict on H1a' does not depend on H1b'. H1b' cannot rescue a failed H1a'.
- Reported next to the verdicts, deciding nothing: FPR on benign bins, attack recall (any family), ECE (10 bins) over all bins and over attack bins,
  PR-AUC, confusion matrices per seed, recall and F1 per class with the class count, counts per capture and device, epochs run and best epoch.
- All values >= 0.999 in every seed: reported as "at ceiling"; the verdict stands but supports no ranking and no robustness claim.
- If a seed keeps the weights of epoch 0 or 1, the training rule failed again. That is reported; the verdict still stands as measured.

## Split `identity_phase3b_h1a`

Captures are written without the `exp_20261222T` prefix. Whole captures only; no (capture, device) pair is in two parts (ADR-004).

| Part | Captures |
|---|---|
| Train (16) | the 15 train captures of `identity_phase3b_capture`: 041848Z and 043329Z benign, 040908Z and 044005Z SYN flood, 041209Z and 044708Z plug SYN flood, 042225Z poller scan, 054051Z and 055524Z UDP flood, 055148Z and 061632Z host scan, 054831Z and 060201Z auth abuse, 054517Z and 060850Z topic abuse; plus 043017Z ICMP flood |
| Validation (7) | seed 13: 043639Z benign, 044337Z SYN flood, 045023Z plug SYN flood, 055845Z UDP flood, 062001Z host scan, 060526Z auth abuse, 061234Z topic abuse |
| Test (8) | seed 17, not captured yet: flood_tcp, flood_udp, flood_icmp, scan_port, scan_host, mqtt_auth_abuse, mqtt_topic_abuse, and benign (all devices, attacker-01 runs discovery) |

- A test capture is the one whose manifest has `generator_config.ATTACK_SEED` = 17 and the named `attack_family` (`none` for benign). In all of them
  the attacking identity is attacker-01. There must be exactly one per family; the run is refused otherwise.
- A capture may be rejected and repeated only for a failed integrity check by Member 1 (not for anything a model says), before any model has scored it.
  The rejected exp_id and the reason are recorded. After scoring no capture is dropped, replaced or repeated.
- 042651Z (attacker-01 port scan, seed 7) is in no part. It was a scored test capture and is not a seed-13 capture. So, as in E-M3-TCN-1, train has
  scan_port only from the poller against the PLC, and test has it from attacker-01 against the broker.
- 041627Z (an ICMP flood under the older light benign phase) is in no part; the phase3b splits never used it.
- Validation has no flood_icmp and no scan_port, because each has one usable capture. Early stopping cannot see those two families; both are in train.
- flood_icmp is in train once and in test once. It was never found when absent from train, so its recall is the least certain number here.

## Fixed configuration

Identical to E-M3-TCN-1 except for the split and the early-stopping rows.

| Item | Value |
|---|---|
| Representation | 2 s bins, windows of 8, stride 1, label of the last bin; `timebin_schema_v0.1.0.json`, 23 features plus the activity mask |
| Model | `models/tcn/model.py`, 3 residual blocks of 16 channels, kernel 3, dilations 1/2/4, dropout 0.1, no device input |
| Training | Adam, lr 0.001, weight decay 0.0001, batch 256, inverse-frequency class weights from train |
| Scaling | mean and std from train only, observed bins only |
| Early stopping | after each epoch, macro-F1 on validation (classes that occur there; threshold 0.5 or argmax). Stop after 25 epochs without a strictly higher value; at most 100 epochs. Weights of the best epoch are kept, the earliest one on a tie. Same rule for both tasks |
| Seeds | 0, 1, 2 (initialisation, dropout, batch order); one CPU thread (`OMP_NUM_THREADS=1`) |
| Tuning | none; no value is chosen from validation except the epoch |

Patience is 25, not the 15 of E-M3-TCN-1, because macro-F1 over about 60 attack bins moves in larger steps than a loss. 100 epochs is unchanged.

## Procedure

1. Pilot (E-M3-TCN-8-pilot): same train and validation parts, no seed-17 data, to check that early stopping ends at a trained model. Not confirmatory.
2. Confirmatory (E-M3-TCN-8): once per task and seed, six runs, after the eight captures pass Member 1's integrity checks. A run is repeated only if it
   crashed before writing metrics. No metric on a seed-17 capture is computed by any model of this track before that.
3. A change after the pilot needs an addendum committed before any seed-17 capture is scored. A change after scoring is a new experiment id and is post hoc.

## Limits, whatever the result

One testbed, one attack tool set, fixed rates, the same devices in train and test. A pass says the detector works on a new recording of known
families from known devices. It says nothing about unseen devices (H2 failed), unseen families, other networks or drift. The std covers training seeds, not captures;
each family has one test capture and roughly 4 to 16 attack bins. The DAE is NOT VALIDATED and not run.

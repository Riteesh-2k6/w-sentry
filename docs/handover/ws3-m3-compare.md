# Hand-over: matched comparison of frozen models (`v2-ws3-m3-compare`)

Date: 2026-12-22, updated 2026-12-23. Owner: Member 3. Registry: E-M3-CMP-1 and -3 (done, exploratory), E-M3-CMP-2 and -4 (done, registered). Protocol: `experiments/configs/m3_independent_protocol.md`,
commit `d295fce`, 2026-12-22T12:38:45Z.

## State

- 42 models (seven models, two heads, three seeds) are trained on the train part of `identity_phase3b_h1a` and frozen. Their hashes were committed in `f541832`,
  before seed 17 or any campaign capture was scored with this code.
- On seed 17 the 2 s TCN is **not** the best binary detector: a random forest on the same 2 s windows scores higher in all three seeds. The capture-level interval includes 0,
  so this is a direction, not a result. On multi-class the TCN leads on the common set and ties with that forest on all units.
- The independent campaign is not scored. One command does it when the six sets are listed.

## Unit

One decision per (capture, device, 2 s interval counted from the first packet), idle intervals included; truth is the 2 s bin label. If a model has several outputs in
the interval, the one with the highest attack score decides. Common set: units for which all seven models have an output. Full rules: protocol, section 3.

## Seed 17 (E-M3-CMP-1), exploratory

Eight captures, one per family, 64 attack units, already scored by the 2 s TCN in E-M3-TCN-8. The seed-17 UDP flood ran at 19.4 packets/s against a mean of 25.0
in phase 3 (flagged by the 20% rule), the ICMP flood at 17.9 against 22.0 (19% lower, not flagged).

Macro-F1 over the classes present. Mean, with the sample std over three training seeds in brackets. That std says nothing about other captures.
Common set: 2566 benign and 54 attack units. All units: 5455 and 64, no output counted as benign.

| Model | Binary, common | Multi, common | Binary FPR, common | Binary, all units | Multi, all units | Attack recall, all units (binary) | Units covered |
|---|---|---|---|---|---|---|---|
| `tcn_2s` | 0.970 (0.002) | 0.950 (0.004) | 0.0023 (0.0007) | 0.975 (0.002) | 0.934 (0.010) | 0.990 | 100.0% |
| `tcn_1s` | 0.964 (0.010) | 0.889 (0.015) | 0.0018 (0.0009) | 0.968 (0.011) | 0.894 (0.008) | 0.953 | 100.0% |
| `tcn_flow8` | 0.937 (0.010) | 0.696 (0.071) | 0.0039 (0.0004) | 0.902 (0.009) | 0.685 (0.071) | 0.781 | 47.5% |
| `rf_flow` | 0.981 (0.000) | 0.844 (0.000) | 0.0004 (0.0000) | 0.939 (0.000) | 0.797 (0.000) | 0.797 | 49.9% |
| `lgbm_flow` | 0.976 (0.000) | 0.844 (0.000) | 0.0008 (0.0000) | 0.935 (0.000) | 0.797 (0.000) | 0.797 | 49.9% |
| `rf_bin2s` | 0.990 (0.005) | 0.907 (0.011) | 0.0001 (0.0002) | 0.992 (0.004) | 0.937 (0.011) | 0.974 | 100.0% |
| `lgbm_bin2s` | 0.957 (0.000) | 0.878 (0.000) | 0.0016 (0.0000) | 0.960 (0.000) | 0.908 (0.000) | 0.906 | 100.0% |

The `tcn_2s` confusion matrices on all units equal those of E-M3-TCN-8 in all six runs. LightGBM has no random part, so its 0.000 is by construction.

Difference D to `tcn_2s` on the same units. The interval resamples the eight captures (10000 times). Eight clusters are few and such intervals tend to be too narrow. For multi-class it is
not computed: each family sits in one capture, so a resample drops whole classes.

| Model | Binary, common: D, seeds, 95% capture bootstrap | Binary, all: D, bootstrap | Multi, common: D | Multi, all: D |
|---|---|---|---|---|
| `tcn_1s` | -0.006 (+0.004, -0.010, -0.010) [-0.041, +0.021] | -0.007 [-0.036, +0.017] | -0.061 | -0.039 |
| `tcn_flow8` | -0.033 (-0.026, -0.042, -0.031) [-0.082, -0.012] | -0.073 [-0.161, -0.021] | -0.254 | -0.249 |
| `rf_flow` | +0.011 (+0.009, +0.012, +0.012) [-0.028, +0.043] | -0.036 [-0.130, +0.039] | -0.106 | -0.137 |
| `lgbm_flow` | +0.006 (+0.004, +0.007, +0.007) [-0.030, +0.038] | -0.040 [-0.131, +0.033] | -0.106 | -0.137 |
| `rf_bin2s` | +0.020 (+0.023, +0.017, +0.021) [-0.004, +0.040] | +0.017 [-0.003, +0.038] | -0.043 | +0.004 |
| `lgbm_bin2s` | -0.013 (-0.015, -0.012, -0.012) [-0.057, +0.011] | -0.015 [-0.057, +0.009] | -0.072 | -0.025 |

Recall / precision per class, multi-class, common set (units in brackets; `-` where a seed never predicts the class):

| Model | benign (2566) | flood_tcp (6) | flood_udp (11) | flood_icmp (2) | scan_port (3) | scan_host (10) | mqtt_auth_abuse (11) | mqtt_topic_abuse (11) |
|---|---|---|---|---|---|---|---|---|
| `tcn_2s` | 1.00 / 1.00 | 1.00 / 0.90 | 1.00 / 0.95 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 0.94 | 1.00 / 0.89 | 1.00 / 0.62 |
| `tcn_1s` | 0.99 / 1.00 | 1.00 / 0.90 | 1.00 / 0.89 | 1.00 / 0.67 | 1.00 / 0.92 | 1.00 / 0.97 | 1.00 / 0.85 | 0.73 / 0.49 |
| `tcn_flow8` | 0.99 / 1.00 | 1.00 / 0.73 | 1.00 / 0.92 | 0.00 / - | 0.22 / - | 1.00 / 0.43 | 1.00 / 0.97 | 0.91 / 0.94 |
| `rf_flow` | 0.96 / 1.00 | 1.00 / 1.00 | 1.00 / 0.92 | 0.50 / 1.00 | 1.00 / 1.00 | 1.00 / 0.08 | 1.00 / 1.00 | 1.00 / 1.00 |
| `lgbm_flow` | 0.96 / 1.00 | 1.00 / 1.00 | 1.00 / 0.92 | 0.50 / 1.00 | 1.00 / 1.00 | 1.00 / 0.08 | 1.00 / 1.00 | 1.00 / 1.00 |
| `rf_bin2s` | 1.00 / 1.00 | 0.94 / 0.85 | 1.00 / 1.00 | 0.50 / 1.00 | 0.67 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 0.91 / 0.89 |
| `lgbm_bin2s` | 1.00 / 1.00 | 1.00 / 0.75 | 1.00 / 1.00 | 0.50 / 1.00 | 0.33 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |

What the errors look like:

- Coverage: the flow models have no output for 50% (`rf_flow`, `lgbm_flow`) and 53% (`tcn_flow8`) of benign units, 4 of 6 `flood_icmp` units (one flow, known only when it ends) and 6 of 16
  `scan_host` units. The other families lose none. The bin models lose nothing. This is why the flow models drop from the common set to all units.
- `rf_flow` and `lgbm_flow` give the same multi-class decision on every unit: `scan_host` precision 0.08, benign ARP discovery called a sweep, as in E-M3-BASE-1.
- `tcn_flow8` never finds `flood_icmp` and calls `scan_port` a SYN flood (all three units in two seeds, one of three in the other). Its validation macro-F1 was 0.99, on a part that has neither family.
- `tcn_2s` calls benign attacker-01 intervals `mqtt_topic_abuse` (precision 0.62 common, 0.46 all units). `rf_bin2s` and `lgbm_bin2s` do not (0.89, 1.00) on the same inputs,
  so the inputs hold the information (counts and places below). No model was changed for it.
- `rf_bin2s` and `lgbm_bin2s` have train macro-F1 1.000 (at ceiling, fitted exactly).
- Sensitivity, "last output" instead of "highest attack score": `rf_flow` 0.981 to 0.943 and `lgbm_flow` 0.976 to 0.939 (binary, common), `tcn_1s` multi-class 0.889 to 0.930. So the
  per-flow models are above `tcn_2s` in binary under one rule and below it under the other. The binary order of the bin models does not change.

## Logistic regression (added later, exploratory, no verdict)

Text: `m3_independent_addendum_logreg.md`; hashes committed in `8dbaa5b` before scoring; results in `E-M3-CMP-1-logreg/`. Same units and the same common set. The solver has no random part, so the three seeds are identical and have no std.

| Model | Binary, common | Multi, common | Binary FPR, common | Binary, all | Multi, all | Attack recall, all (binary) | D to `tcn_2s`, binary common / all |
|---|---|---|---|---|---|---|---|
| `logreg_flow` | 0.860 | 0.652 | 0.0070 | 0.826 | 0.602 | 0.641 | -0.110 / -0.149 |
| `logreg_bin2s` | 0.950 | 0.886 | 0.0031 | 0.938 | 0.909 | 0.953 | -0.020 / -0.037 |

A linear model on the 2 s windows is 0.02 below the TCN in binary and close to LightGBM on the same windows. `logreg_flow` never finds `scan_port` and calls benign ARP discovery a sweep, like the other per-flow models.

## MQTT topic abuse: who makes the false positives (seed 17, all units)

`python -m models.compare.topic_errors` reads the saved decisions. 11 topic-abuse units. "End of phase": the unit is the last with traffic before a pause of its device, or lies in the first 7 units of the pause.
"After the attack": an attack unit is among the 7 before it. Every false positive of every model is a benign unit.

| Model | Found, of 11 | False positives, seeds 0 / 1 / 2 | End of phase | After the attack | Other | Devices |
|---|---|---|---|---|---|---|
| `tcn_2s` | 11 / 11 / 11 | 22 / 11 / 9 | 19 / 8 / 6 | 3 / 3 / 3 | 0 / 0 / 0 | attacker-01 only |
| `tcn_1s` | 8 / 8 / 8 | 12 / 24 / 10 | 11 / 6 / 3 | 0 / 0 / 1 | 1 / 18 / 6 | attacker-01 25, smart-plug-01 21 |
| `tcn_flow8` | 10 / 10 / 10 | 1 / 1 / 0 | 0 | 0 | 1 / 1 / 0 | smart-plug-01, coap-client-01 |
| `rf_flow`, `lgbm_flow` | 11 / 11 / 11 | 0 / 0 / 0 | 0 | 0 | 0 | |
| `rf_bin2s` | 10 / 10 / 10 | 2 / 2 / 0 | 2 / 2 / 0 | 0 | 0 | attacker-01 |
| `lgbm_bin2s` | 11 / 11 / 11 | 0 / 0 / 0 | 0 | 0 | 0 | |
| `logreg_flow` | 11 | 8 | 1 | 0 | 7 | temp-sensor-01 |
| `logreg_bin2s` | 10 | 12 | 2 | 0 | 10 | temp-sensor-01 7, attacker-01 5 |

- The claim in `docs/model-cards/mqtt_topic_abuse_errors.md` (branch `v2-ws3-m3-analysis`) is **confirmed**: on the same windows the forest makes 2 / 2 / 0 and LightGBM 0 / 0 / 0 of these errors, the TCN 22 / 11 / 9.
- It is not a property of the windows, and not only of the 2 s TCN: the 1 s TCN and both linear models make them too, partly on other devices. The tree models are the exception.
- On the common set the TCN has 7 / 7 / 6: most of its errors lie in idle units, where the flow models have no output. So the common set flatters it here.
- Eleven true units in one capture. No model was changed.

## Cost

Seed-0 models, binary latency (multi-class in `latency.json`), median and p95 of 200 calls after 20 warm-up calls, one thread. **Laptop CPU, not an edge device and no
real-time claim.** The table was measured with other jobs running. Two runs on the quiet machine (2026-12-23, `latency_quiet_1.json`, `latency_quiet_2.json`) give, for batch 1 / one tick, median: `tcn_2s` 0.63, 0.64 / 1.02, 1.06 ms;
`tcn_1s` 0.65, 0.63 / 1.25, 1.20; `tcn_flow8` 0.60, 0.62 / 1.28, 1.31; LightGBM 0.46 to 0.48 / 0.52 to 0.69; Random Forest 9.9 to 10.1 / 9.8 to 10.3. The TCN is a little slower than in the busy run, probably because of the balanced
power plan; quote the quiet runs.

| Model | File, KB (binary / multi) | Parameters or tree nodes | MACs or nodes visited per input | Inputs per 2 s tick, mean / p95 | Batch 1, ms | One tick (p95 batch), ms |
|---|---|---|---|---|---|---|
| `tcn_2s` | 30 / 30 | 5505 / 5624 | 43024 / 43136 | 8.0 / 8 | 0.51, 0.59 | 0.91, 1.11 |
| `tcn_1s` | 30 / 30 | 5505 / 5624 | 43024 / 43136 | 15.9 / 16 | 0.48, 0.57 | 1.07, 1.33 |
| `tcn_flow8` | 31 / 31 | 5697 / 5816 | 44560 / 44672 | 16.02 / 30 | 0.49, 0.59 | 1.08, 1.39 |
| `rf_flow` | 1488 / 1741 | 10960 / 9232 | 1129 / 1448 | 16.47 / 30 | 10.08, 11.52 | 10.05, 11.67 |
| `lgbm_flow` | 536 / 2353 | 9072 / 37008 | 1116 / 6190 | 16.47 / 30 | 0.44, 0.57 | 0.65, 0.79 |
| `rf_bin2s` | 1907 / 2308 | 13090 / 11666 | 1182 / 1647 | 8.0 / 8 | 9.89, 11.31 | 9.97, 11.39 |
| `lgbm_bin2s` | 456 / 2268 | 7518 / 35334 | 927 / 5492 | 8.0 / 8 | 0.45, 0.60 | 0.50, 0.62 |

MACs and nodes visited are not the same operation and cannot be divided by each other. The forest's 10 ms is the same for 1 and 30 inputs, so it is a fixed cost per scikit-learn call.
Feature extraction is separate: the offline Python extractor needs about 1.6 ms (2 s bins) or 1.0 ms (flows) per captured second, over whole captures.

### Memory (`python -m models.compare.footprint`, no timing)

| Model | File, KB (binary / multi) | Parameters or tree nodes | MACs or nodes visited per input | Memory to load and predict, MB |
|---|---|---|---|---|
| `tcn_2s` | 30 / 30 | 5505 / 5624 | 43024 / 43136 | 2.9 / 2.9 |
| `tcn_1s` | 30 / 30 | 5505 / 5624 | 43024 / 43136 | 2.9 / 2.9 |
| `tcn_flow8` | 31 / 31 | 5697 / 5816 | 44560 / 44672 | 2.9 / 2.9 |
| `rf_flow` | 1488 / 1741 | 10960 / 9232 | 1129 / 1448 | 2.5 / 3.3 |
| `lgbm_flow` | 536 / 2353 | 9072 / 37008 | 1116 / 6190 | 2.8 / 6.9 |
| `rf_bin2s` | 1907 / 2308 | 13090 / 11666 | 1182 / 1647 | 3.1 / 4.2 |
| `lgbm_bin2s` | 456 / 2268 | 7518 / 35334 | 927 / 5492 | 2.5 / 6.4 |
| `logreg_flow` | 2.0 / 2.8 | 28 / 224 | 27 / 216 | < 0.1 / < 0.1 |
| `logreg_bin2s` | 2.5 / 7.8 | 193 / 1544 | 192 / 1536 | < 0.1 / < 0.1 |

Peak private memory of a fresh process above its state just before the checkpoint is read; nine inputs, one thread, median of three. "< 0.1": below the peak the process had already reached, so only an upper bound.
Not in the table, because no model causes them: about 65 MB that NumPy and torch reserve at their first operation, and the rest of a process of 304 to 312 MB (Python, torch, scikit-learn). In this Python
process the choice of model changes memory by at most 7 MB. A runtime without these libraries would look different and was not measured.

## Same samples, labels, split and columns

`models/tests/test_m3_matched.py` checks it for all nine models: one ordered unit list (5519 units, rebuilt from the PCAPs, SHA-256 of the key columns `5f59273a...2212a`), true classes equal to the row sums of every saved confusion matrix,
every confusion matrix recomputed from the saved decisions, the same ordered train and validation capture lists as the split file in all 54 runs, the same ordered feature columns and labels per representation, and in the
checkpoint files the same scaler for models with the same representation and bin length, which also means the same training rows.

## Held-out evaluation (E-M3-CMP-3), exploratory

Protocol `m3_heldout_protocol.md` (ba0173b, before any training). 12 splits, 648 fits, seeds 0, 1, 2; every capture had been scored before, so there are no verdicts. In every split no test capture is in train or validation **and** the held-out
device or family is in neither; `models/tests/test_m3_heldout.py` asserts it for each file, and the runner asserts it again on the rows it trains on. `identity_phase3b_device_held_out.json` breaks the first rule (same 23 captures in train and test) and is not used.
Words (fixed before the runs): found >= 0.80, missed <= 0.20, partly between; "flagged with everything else" is found with a benign FPR above 0.05. Details, common-set view and multi-class head: `experiments/results/E-M3-CMP-3/summary.json`.

Detection recall of the held-out family (binary head, all units, mean over seeds), all its phase-3 captures; in brackets the range over captures:

| Model | flood_tcp (42) | flood_udp (44) | flood_icmp (12) | scan_port (10) | scan_host (64) | mqtt_auth_abuse (44) | mqtt_topic_abuse (44) |
|---|---|---|---|---|---|---|---|
| `tcn_2s` | 0.80 [0.67, 0.89] found | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.43 [0.42, 0.44] partly | 0.06 [0.04, 0.08] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `tcn_1s` | 0.98 [0.83, 1.00] found | 0.13 [0.09, 0.15] missed | 0.03 [0.00, 0.06] missed | 0.50 [0.44, 0.56] partly | 0.05 [0.02, 0.06] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `tcn_flow8` | 1.00 [1.00, 1.00] found | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 1.00 [1.00, 1.00] found | 0.09 [0.06, 0.12] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `rf_flow` | 1.00 [1.00, 1.00] found | 0.06 [0.00, 0.12] missed | 0.00 [0.00, 0.00] missed | 0.30 [0.25, 0.33] partly | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `lgbm_flow` | 1.00 [1.00, 1.00] found | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.20 [0.00, 0.33] partly | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `rf_bin2s` | 0.79 [0.61, 1.00] partly | 0.39 [0.33, 0.48] partly | 0.08 [0.00, 0.17] missed | 0.90 [0.75, 1.00] found | 0.16 [0.06, 0.19] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `lgbm_bin2s` | 0.00 [0.00, 0.00] missed | 0.05 [0.00, 0.09] missed | 0.00 [0.00, 0.00] missed | 0.90 [0.75, 1.00] found | 0.45 [0.44, 0.50] partly | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `logreg_flow` | 1.00 [1.00, 1.00] found | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.70 [0.00, 1.00] partly | 0.47 [0.44, 0.50] partly | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |
| `logreg_bin2s` | 1.00 [1.00, 1.00] found | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed | 0.00 [0.00, 0.00] missed |

The same on the identical seed-17 units, held out / reference (frozen model that has seen the family):

| Model | flood_tcp (6) | flood_udp (11) | flood_icmp (6) | scan_port (3) | scan_host (16) | mqtt_auth_abuse (11) | mqtt_topic_abuse (11) | Highest benign FPR of the seven |
|---|---|---|---|---|---|---|---|---|
| `tcn_2s` | 0.83 / 1.00 | 0.00 / 1.00 | 0.00 / 1.00 | 0.44 / 1.00 | 0.04 / 1.00 | 0.00 / 1.00 | 0.00 / 0.94 | 0.0014 |
| `tcn_1s` | 1.00 / 1.00 | 0.09 / 1.00 | 0.00 / 1.00 | 0.44 / 1.00 | 0.06 / 1.00 | 0.00 / 1.00 | 0.00 / 0.73 | 0.0015 |
| `tcn_flow8` | 1.00 / 1.00 | 0.00 / 1.00 | 0.00 / 0.00 | 1.00 / 1.00 | 0.10 / 0.62 | 0.00 / 1.00 | 0.00 / 0.82 | 0.0024 |
| `rf_flow` | 1.00 / 1.00 | 0.00 / 1.00 | 0.00 / 0.17 | 0.33 / 1.00 | 0.00 / 0.50 | 0.00 / 1.00 | 0.00 / 1.00 | 0.0003 |
| `lgbm_flow` | 1.00 / 1.00 | 0.00 / 1.00 | 0.00 / 0.17 | 0.33 / 1.00 | 0.00 / 0.50 | 0.00 / 1.00 | 0.00 / 1.00 | 0.0007 |
| `rf_bin2s` | 0.83 / 0.89 | 0.39 / 1.00 | 0.00 / 0.83 | 1.00 / 1.00 | 0.19 / 1.00 | 0.00 / 1.00 | 0.00 / 1.00 | 0.0002 |
| `lgbm_bin2s` | 0.00 / 1.00 | 0.00 / 1.00 | 0.00 / 0.67 | 1.00 / 1.00 | 0.44 / 1.00 | 0.00 / 0.91 | 0.00 / 0.73 | 0.0007 |
| `logreg_flow` | 1.00 / 1.00 | 0.00 / 1.00 | 0.00 / 0.17 | 1.00 / 1.00 | 0.50 / 0.50 | 0.00 / 1.00 | 0.00 / 0.09 | 0.0068 |
| `logreg_bin2s` | 1.00 / 1.00 | 0.00 / 0.91 | 0.00 / 0.83 | 0.00 / 1.00 | 0.00 / 1.00 | 0.00 / 1.00 | 0.00 / 0.91 | 0.0031 |

Held-out device, its own units only, held out / reference:

| Model | smart-plug-01: recall (18) | smart-plug-01: benign FPR (903) | smart-plug-01: reading | plc-poller-01: benign FPR (771) | attacker-01: recall (64) | attacker-01: benign FPR (615) |
|---|---|---|---|---|---|---|
| `tcn_2s` | 1.00 (0.00) / 1.00 | 0.882 (0.004) / 0.000 | flagged with everything else | 0.001 (0.001) / 0.000 | 0.21 (0.09) / 0.99 | 0.269 (0.317) / 0.010 |
| `tcn_1s` | 0.98 (0.03) / 0.94 | 0.880 (0.013) / 0.001 | flagged with everything else | 0.230 (0.084) / 0.000 | 0.30 (0.04) / 0.95 | 0.269 (0.432) / 0.007 |
| `tcn_flow8` | 1.00 (0.00) / 1.00 | 0.859 (0.008) / 0.016 | flagged with everything else | 0.057 (0.099) / 0.000 | 0.14 (0.00) / 0.78 | 0.000 (0.000) / 0.000 |
| `rf_flow` | 1.00 (0.00) / 1.00 | 0.116 (0.000) / 0.000 | flagged with everything else | 0.000 (0.001) / 0.000 | 0.14 (0.00) / 0.80 | 0.000 (0.000) / 0.000 |
| `lgbm_flow` | 1.00 (0.00) / 1.00 | 0.148 (0.000) / 0.000 | flagged with everything else | 0.000 (0.000) / 0.000 | 0.25 (0.00) / 0.80 | 0.016 (0.000) / 0.000 |
| `rf_bin2s` | 0.81 (0.03) / 0.65 | 0.055 (0.020) / 0.000 | flagged with everything else | 0.000 (0.000) / 0.000 | 0.30 (0.01) / 0.97 | 0.274 (0.323) / 0.001 |
| `lgbm_bin2s` | 0.06 (0.00) / 0.06 | 0.112 (0.000) / 0.000 | missed | 0.000 (0.000) / 0.000 | 0.14 (0.00) / 0.91 | 0.000 (0.000) / 0.007 |
| `logreg_flow` | 1.00 (0.00) / 1.00 | 0.341 (0.000) / 0.017 | flagged with everything else | 0.000 (0.000) / 0.000 | 0.14 (0.00) / 0.64 | 0.000 (0.000) / 0.002 |
| `logreg_bin2s` | 1.00 (0.00) / 0.94 | 0.542 (0.000) / 0.002 | flagged with everything else | 0.000 (0.000) / 0.000 | 0.31 (0.00) / 0.95 | 0.616 (0.000) / 0.018 |

attacker-01 held out, recall per family (only `flood_tcp` and `scan_port` are known families):

| Model | flood_tcp (6) | flood_udp (11) | flood_icmp (6) | scan_port (3) | scan_host (16) | mqtt_auth_abuse (11) | mqtt_topic_abuse (11) |
|---|---|---|---|---|---|---|---|
| `tcn_2s` | 0.89 | 0.00 | 0.00 | 1.00 | 0.00 | 0.45 | 0.03 |
| `tcn_1s` | 0.89 | 0.00 | 0.06 | 1.00 | 0.00 | 0.91 | 0.03 |
| `tcn_flow8` | 1.00 | 0.00 | 0.00 | 1.00 | 0.00 | 0.00 | 0.00 |
| `rf_flow` | 1.00 | 0.00 | 0.00 | 1.00 | 0.00 | 0.00 | 0.00 |
| `lgbm_flow` | 1.00 | 0.00 | 0.17 | 1.00 | 0.00 | 0.55 | 0.00 |
| `rf_bin2s` | 0.89 | 0.00 | 0.00 | 1.00 | 0.00 | 1.00 | 0.00 |
| `lgbm_bin2s` | 1.00 | 0.00 | 0.00 | 1.00 | 0.00 | 0.00 | 0.00 |
| `logreg_flow` | 1.00 | 0.00 | 0.00 | 1.00 | 0.00 | 0.00 | 0.00 |
| `logreg_bin2s` | 1.00 | 0.00 | 0.00 | 1.00 | 0.00 | 1.00 | 0.00 |

Brackets in the device table are the std over three training seeds. The reference is the same model trained on the same captures with the device's rows kept (plug, poller), or the frozen model (attacker-01).

What it shows:

- **An attack family that is not in training is mostly missed.** All nine models miss both MQTT abuses completely and miss the ICMP flood; eight miss the UDP flood (the forest on 2 s windows finds 39%). On the seed-17 units `tcn_2s` falls from
  1.00 to 0.00 for the UDP flood, the ICMP flood (6 units) and authentication abuse, and from 0.94 to 0.00 for topic abuse.
- What is found resembles a known family: a SYN flood when port scans are known (seven of nine models), a port scan when SYN floods are known (three of nine). `tcn_2s` is at the edge for the SYN flood: 0.802 against the limit 0.80, seeds 0.93, 0.67, 0.81.
- **A benign device that is not in training can be condemned as a whole.** With smart-plug-01 held out `tcn_2s` calls 88% of its benign units attacks (0% when it was seen). The three TCNs are the worst (86 to 88%), the linear models flag 34 and 54%, the tree models 5.5 to 15%.
  E-M3-TCN-2 also had 88%, on a split with shared captures; it is the same on disjoint ones, so sharing did not cause it.
- This depends on the device: with plc-poller-01 held out `tcn_2s` flags 0.1%, `tcn_1s` 23%. The poller's recall is not interpretable (3 units) and is left out of the table.
- attacker-01 held out is not a device effect: five of its seven families are then unknown. The two known ones are still found (0.89 to 1.00). Its benign FPR depends on the training seed: 0.62, 0.002, 0.19 for `tcn_2s`.
- No model is best throughout: `rf_bin2s` flags the unseen plug least (5.5%) but the unseen attacker's benign units at 27%; `lgbm_bin2s` misses the SYN flood that most others find.
- One testbed, one capture per family and seed, and units inside a capture are not independent.


## Before the campaign is scored (scorer audit)

`python -m models.compare.m3 preflight [EXP_ID ...]` runs every check **without loading a model**; `campaign` runs the same first and then scores all sets or none:

- PCAP hash, a fresh extraction and label join against the files the models read (a stale `flows.csv` stops the run), recorded in the summary; capture later than the registration.
- Every label window belongs to an inventory device; every attack capture has attack units of exactly its family and attacker; a benign capture has none. NaN in an input or output is an error.
- Smoke captures, a manifest whose `condition` or `capture_set` contradicts the set, a wrong attacker also in benign captures, a missing device entry, wrong addresses for the condition, and a capture listed twice are refused.
- A capture that spans more than its requested duration plus 60 s is refused, and so is every capture of a registry row that is failed or named `-fail` / `-rej`. The second check reads `EXPERIMENT_REGISTRY.md` of the worktree it runs in, so
  the testbed's registry rows must be merged there first.
- A value that equals its bound meets it (tolerance 1e-9; no rule change).
- Results are computed for all sets, written to `E-M3-CMP-2.partial`, renamed, and only then printed. If either folder exists the command refuses. **Do not delete it to run again.**
- Seed-17 output after these changes is byte-identical to the committed files.
- Preflight on the two A19 captures that exist (125135Z, 125446Z): passed. The two smoke captures: refused.

## Run the campaign (E-M3-CMP-2)

Scored once on 2026-12-22, 20:40Z: HA, HB and HC supported in both sets. Do not run it again.

Member 1 lists the sets in `experiments/configs/m3_campaign_sets.json` (format in protocol section 1; names A19, A23, B19, B23, C19, C23), commits the manifests and puts each PCAP at
`dataset/raw/<exp_id>/<exp_id>.pcap`. Then, from the root of a worktree that has the checkpoints and the phase-3 `dataset/processed`:

```
OMP_NUM_THREADS=1 PYTHONPATH=. <venv>/Scripts/python.exe -m models.compare.m3 preflight
OMP_NUM_THREADS=1 PYTHONPATH=. <venv>/Scripts/python.exe -m models.compare.m3 campaign
OMP_NUM_THREADS=1 PYTHONPATH=. <venv>/Scripts/python.exe -m models.compare.logreg campaign
```

`E-M3-CMP-2/` holds `metrics_<set>.json`, `units_<set>.csv.gz` (every decision), `sensitivity_last_output_<set>.json` and `summary.json` with both variance components, HA, HB, HC and the architecture verdicts.
Read it with `m3_testbed_addendum.md`: condition A differs from phase 3 in the flood sender too, not only in its seeds.

## Condition D (E-M3-CMP-4)

Scored once on 2026-12-23: passed. Numbers and limits are in the registry row and in `E-M3-CMP-4/summary.json`; the text below describes the scorer.

Protocol `m3_same_device_protocol.md` (204ed2f) with `m3_testbed_addendum.md` (fc200b6) and `m3_same_device_addendum_logreg.md` (both logistic regressions beside the result, no verdict). Sets go into `experiments/configs/m3_same_device_sets.json`. The scorer is written and tested, nothing is scored:

```
... -m models.compare.m3_same_device preflight [EXP_ID ...]     # any single D capture, as soon as it exists
... -m models.compare.m3_same_device score                      # once, both sets, all or nothing
```

It refuses a pair that is not registered, an attacker container in the inventory, a wrong device seed, a window without `attacker_port_range` inside 1024-32767, a target or port other than the protocol table, and a capture where the host starts no benign flow during its attack.
`score` refuses to start before `E-M3-CMP-2/` exists. The "last output" sensitivity, with every decision, is in `E-M3-CMP-4/sensitivity_last_output/`.

Latency: `... -m models.compare.latency` (30 s, overwrites `experiments/results/E-M3-CMP-1/latency.json`). Not rerun while captures are being recorded.

## Know before using this

- **Checkpoints exist only in this worktree** (git-ignored, 40 MB): `models/tcn/checkpoints/{E-M3-CMP-models,E-M3-TCN-8}/` and `models/baselines/checkpoints/E-M3-CMP-models/`. A backup of the first 42 is
  in the main checkout's `models/`; the 12 logistic regressions (`models/baselines/checkpoints/E-M3-CMP-models-logreg/`) and the held-out models are not in it. Copy them before the worktree is removed. Retraining a TCN reproduces to about 1e-3, not the hash, and the scorer would refuse it.
- A condition C capture must list all phase-3 devices under their ids, each with a new address. A condition B attacker needs a new device id as well as a new address.
- Flow models use the initiator as the device (`data.device_rule: "initiator"`, new option in `models/common/data.py`, default unchanged). `tcn_flow8` is therefore not the model of E-M3-TCN-6.
- An ICMP reply of the broker to the UDP flood is labelled attack per flow but lies in a benign unit, so all three flow models get one false positive there on seed 17.
- Tests: `models/tests/test_m3_{compare,matched,heldout,same_device}.py`. `models/tests`, `feature-extractor/tests` and `gateway/tests` have to be run separately (two files share a name). With the phase-1
  flows in the shared store, which have an old schema, `test_common.py` fails on 2001 against 2000 `scan_port` flows, on `v2` without this change too; without them it is skipped.

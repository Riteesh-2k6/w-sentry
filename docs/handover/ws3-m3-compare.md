# Hand-over: matched comparison of frozen models (`v2-ws3-m3-compare`)

Date: 2026-12-22. Owner: Member 3. Registry: E-M3-CMP-1 (done, exploratory), E-M3-CMP-2 (planned). Protocol: `experiments/configs/m3_independent_protocol.md`,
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
  so the inputs hold the information. No model was changed for it.
- `rf_bin2s` and `lgbm_bin2s` have train macro-F1 1.000 (at ceiling, fitted exactly).
- Sensitivity, "last output" instead of "highest attack score": `rf_flow` 0.981 to 0.943 and `lgbm_flow` 0.976 to 0.939 (binary, common), `tcn_1s` multi-class 0.889 to 0.930. So the
  per-flow models are above `tcn_2s` in binary under one rule and below it under the other. The binary order of the bin models does not change.

## Cost

Seed-0 models, binary latency (multi-class in `latency.json`), median and p95 of 200 calls after 20 warm-up calls, one thread. **Laptop CPU with other jobs running, not an edge device and no
real-time claim.** Rerun on a quiet machine before quoting.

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

## Run the campaign (E-M3-CMP-2)

Member 1 lists the sets in `experiments/configs/m3_campaign_sets.json` (format in protocol section 1; names A19, A23, B19, B23, C19, C23), commits the manifests and puts each PCAP at
`dataset/raw/<exp_id>/<exp_id>.pcap`. Then, from the root of a worktree that has the checkpoints and the phase-3 `dataset/processed`:

```
OMP_NUM_THREADS=1 PYTHONPATH=. <venv>/Scripts/python.exe -m models.compare.m3 campaign
```

About 5 minutes (37 s per set here, plus extraction). It checks checkpoint and PCAP hashes, one capture per family, seed, attacker and network of each condition, and that every capture is later than the registration; extracts flows if
missing; writes `experiments/results/E-M3-CMP-2/`: `metrics_<set>.json`, `units_<set>.csv.gz` (every decision), `sensitivity_last_output_<set>.json`, and `summary.json` with
both variance components, HA, HB, HC and the architecture verdicts. It refuses fewer than six sets and a second scoring. It was run end to end with old captures as stand-ins, outside the repository.

Latency: `... -m models.compare.latency` (30 s, overwrites `experiments/results/E-M3-CMP-1/latency.json`).

## Know before using this

- **Checkpoints exist only in this worktree** (git-ignored, 40 MB): `models/tcn/checkpoints/{E-M3-CMP-models,E-M3-TCN-8}/` and `models/baselines/checkpoints/E-M3-CMP-models/`. Copy them before the worktree is
  removed. Retraining a TCN reproduces to about 1e-3, not the hash, and the scorer would refuse it.
- A condition C device must have the ids `broker`, `gateway` and `temp-sensor-01`; the check compares their addresses. A condition B attacker needs a new device id as well as a new address.
- Flow models use the initiator as the device (`data.device_rule: "initiator"`, new option in `models/common/data.py`, default unchanged). `tcn_flow8` is therefore not the model of E-M3-TCN-6.
- An ICMP reply of the broker to the UDP flood is labelled attack per flow but lies in a benign unit, so all three flow models get one false positive there on seed 17.
- Tests: `models/tests/test_m3_compare.py` (6). `models/tests`, `feature-extractor/tests` and `gateway/tests` have to be run separately (two files share a name). With the phase-1
  flows in the shared store, which have an old schema, `test_common.py` fails on 2001 against 2000 `scan_port` flows, on `v2` without this change too; without them it is skipped.

# Real temporal windows on Edge-IIoTset

**Conclusion: real temporal order does not help.** Same-stream context helps RF (rf_real beats rf_row: +1.2 points macro-F1 on attack type from flow rows, +1.9 points (5/5 folds) from packet rows), but four rows drawn at random from the same stream and split side work as well as or better than the four real predecessors. In both attack-type settings, hybrid_real beats hybrid_random in only 1 of 5 folds. The gain comes from aggregating rows of one stream, not from order. The CNN-BiLSTM-attention hybrid trails a single-row RF in every setting and is unstable across folds (fold 4 drops by 6 to 13 points).

## Setup
- Data: Edge-IIoTset raw PCAPs (`scripts/extract_temporal.py`). One stream per PCAP: the busiest endpoint (all attack streams are the victim 192.168.0.128, so host IP does not separate attack types). The stream is cut into blocks of 200 packets, at most 150 blocks (flows) or 15 (packets) spaced evenly over the capture. Each block runs through `chunk_rows` alone, so no extractor state crosses a block or a split. Rows are averages of 10 packets (flows) or single packets. IAT is dropped.
- MITM (class 2) has only 401 stream packets (2 blocks) and is excluded: no claim about Spoofing. Edge has no Jamming. So the "5-class" task is really Normal / DoS_Flood / Intrusion_Probe.
- Folds (`src/data/temporal.py`): 5 folds. Attack captures rotate contiguous runs of time blocks. Normal captures go whole to one fold (2 of the 10 sensors held out per fold). Fold k is test, k+1 is val, the rest is train, with seed k. Windows never cross a capture, stream or block (`tests/test_temporal.py`).
- Conditions, all scored on the same target rows: repeat (target row x5, no context), real (4 real predecessors), random (4 random rows of the same stream and split side), shuffled (current `windows()` practice, 5-class only), RF on one row, and RF on the flattened real window. The hybrid uses the `run_step0.py` config. Metrics come from `src/eval/metrics.py`.
- Labels: `class` = 5-class taxonomy. `attack` = one class per attack capture (13), with normal pooled.

## Results (percent, mean ± sample std over 5 folds)

### class

| model | folds | macro_f1 | balanced_accuracy | roc_auc | accuracy | far |
| --- | --- | --- | --- | --- | --- | --- |
| rf_row | 5 | 99.49 ± 1.01 | 99.56 ± 0.83 | 99.93 ± 0.17 | 99.47 ± 1.09 | 0.88 ± 1.96 |
| rf_real | 5 | 99.56 ± 0.89 | 99.62 ± 0.74 | 100.00 ± 0.01 | 99.53 ± 0.99 | 0.83 ± 1.86 |
| hybrid_repeat | 5 | 97.98 ± 4.26 | 98.31 ± 3.48 | 99.77 ± 0.51 | 97.66 ± 5.02 | 4.47 ± 9.99 |
| hybrid_real | 5 | 99.48 ± 1.16 | 99.56 ± 0.98 | 99.72 ± 0.62 | 99.43 ± 1.28 | 1.04 ± 2.33 |
| hybrid_random | 5 | 97.97 ± 4.51 | 98.35 ± 3.66 | 99.71 ± 0.66 | 97.60 ± 5.34 | 4.78 ± 10.67 |
| hybrid_shuffled | 5 | 99.43 ± 0.90 | 99.49 ± 0.72 | 99.80 ± 0.44 | 99.44 ± 0.95 | 0.75 ± 1.65 |

Paired by fold (macro-F1, percentage points):

| comparison | folds won | mean macro-F1 diff | per fold |
| --- | --- | --- | --- |
| hybrid_real vs hybrid_repeat | 5/5 | +1.50 | +0.08, +0.10, +0.08, +0.20, +7.03 |
| hybrid_real vs hybrid_random | 3/5 | +1.51 | +0.00, +0.04, +0.01, +0.00, +7.49 |
| rf_real vs rf_row | 4/5 | +0.07 | +0.01, -0.01, +0.02, +0.06, +0.28 |
| hybrid_real vs rf_row | 4/5 | -0.01 | +0.08, +0.07, +0.02, +0.05, -0.29 |

### attack

| model | folds | macro_f1 | balanced_accuracy | roc_auc | accuracy | far |
| --- | --- | --- | --- | --- | --- | --- |
| rf_row | 5 | 97.88 ± 3.25 | 98.97 ± 0.86 | 99.97 ± 0.06 | 97.82 ± 4.03 | 3.54 ± 7.90 |
| rf_real | 5 | 99.08 ± 1.09 | 99.44 ± 0.40 | 99.97 ± 0.08 | 99.24 ± 1.17 | 0.95 ± 2.13 |
| hybrid_repeat | 5 | 95.99 ± 5.22 | 97.71 ± 1.81 | 99.79 ± 0.42 | 94.12 ± 10.94 | 9.96 ± 22.06 |
| hybrid_real | 5 | 94.47 ± 6.50 | 96.49 ± 4.33 | 99.62 ± 0.71 | 93.43 ± 10.64 | 9.95 ± 22.14 |
| hybrid_random | 5 | 94.46 ± 8.09 | 95.76 ± 7.01 | 99.28 ± 1.47 | 93.62 ± 10.66 | 10.01 ± 22.36 |

Paired by fold (macro-F1, percentage points):

| comparison | folds won | mean macro-F1 diff | per fold |
| --- | --- | --- | --- |
| hybrid_real vs hybrid_repeat | 4/5 | -1.52 | +0.88, +0.78, +0.91, -11.11, +0.91 |
| hybrid_real vs hybrid_random | 1/5 | +0.01 | -0.47, -0.53, -0.58, +5.74, -4.11 |
| rf_real vs rf_row | 4/5 | +1.20 | +0.33, +0.41, -0.00, +0.15, +5.11 |
| hybrid_real vs rf_row | 2/5 | -3.42 | +0.01, -0.22, +0.11, -12.46, -4.52 |

### attack_packets

| model | folds | macro_f1 | balanced_accuracy | roc_auc | accuracy | far |
| --- | --- | --- | --- | --- | --- | --- |
| rf_row | 5 | 96.17 ± 2.62 | 96.72 ± 1.45 | 99.62 ± 0.44 | 96.71 ± 3.63 | 3.21 ± 6.95 |
| rf_real | 5 | 98.06 ± 2.22 | 98.39 ± 1.47 | 99.83 ± 0.26 | 98.52 ± 1.95 | 1.19 ± 2.61 |
| hybrid_repeat | 5 | 91.76 ± 3.73 | 92.95 ± 2.36 | 99.63 ± 0.41 | 92.71 ± 7.08 | 7.24 ± 14.94 |
| hybrid_real | 5 | 92.50 ± 6.49 | 93.82 ± 5.22 | 99.52 ± 0.63 | 92.37 ± 9.49 | 9.36 ± 20.10 |
| hybrid_random | 5 | 92.91 ± 8.12 | 94.42 ± 6.53 | 99.14 ± 1.64 | 92.44 ± 10.74 | 10.08 ± 22.25 |

Paired by fold (macro-F1, percentage points):

| comparison | folds won | mean macro-F1 diff | per fold |
| --- | --- | --- | --- |
| hybrid_real vs hybrid_repeat | 4/5 | +0.74 | +3.57, +3.23, +2.64, -6.00, +0.27 |
| hybrid_real vs hybrid_random | 1/5 | -0.41 | -2.11, -0.49, -1.87, +2.99, -0.58 |
| rf_real vs rf_row | 5/5 | +1.88 | +2.05, +1.71, +1.75, +1.36, +2.54 |
| hybrid_real vs rf_row | 2/5 | -3.67 | +0.49, +0.13, -0.24, -13.02, -5.72 |

## Caveats
- The 5-class task is saturated: single-row RF reaches 99.5 macro-F1. The best single-feature probe scores 0.95 (Tot size) on flows and 0.69 (Max) on packets.
- Labels come from the capture, so "which capture" cannot be removed. This inflates every condition equally.
- Hybrid runs were CPU-bound (the GPU sat idle). hybrid_shuffled was dropped from the attack settings for run time.
- CICIoT2023: only Recon-PingSweep and Uploading_Attack PCAPs are local. A replication needs the per-attack PCAP folders from the CIC (UNB) CICIoT2023 download page. At minimum it needs one benign capture plus a few each of the DDoS, Recon and Web families. Each would also need an entry in `ATTACKS` in extract_temporal.py mapped through `CIC_LABEL_MAP`. Not downloaded; the size should be checked on the listing first.

Blind-spot scores vs experiment 4 (exp4 features).
Models: rf, xgb (hybrid: seed 0 only).

| dataset | family | novelty | novelty_z | nn_normal | sibling | rf AUROC | rf alerted | xgb AUROC | xgb alerted |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| wsn | Blackhole | 0.63 | -1.62 | 0.102 | 0.06 | 0.722 | 0.842 | 0.473 | 0.924 |
| wsn | Flooding | 7.22 | +0.59 | 0.966 | 1.78 | 0.735 | 0.002 | 0.562 | 0.007 |
| wsn | Grayhole | 3.89 | +0.03 | 0.450 | 0.74 | 0.908 | 0.396 | 0.450 | 0.402 |
| wsn | TDMA | 11.44 | +1.01 | 0.571 | 1.11 | 0.958 | 0.457 | 0.943 | 0.476 |
| cic | BruteForce | 967.43 | +0.51 | 0.324 | 0.82 | 0.992 | 0.486 | 0.992 | 0.529 |
| cic | DDoS | 13.84 | -1.69 | 0.003 | 0.21 | 0.603 | 0.999 | 0.564 | 1.000 |
| cic | DoS | 29.15 | -1.31 | 0.003 | 0.01 | 0.558 | 0.999 | 0.646 | 1.000 |
| cic | Mirai | 4064.25 | +1.26 | 0.003 | 0.70 | 0.975 | 0.998 | 0.922 | 1.000 |
| cic | Recon | 615.00 | +0.28 | 0.374 | 0.75 | 0.990 | 0.527 | 0.989 | 0.581 |
| cic | Spoofing | 1226.73 | +0.63 | 0.583 | 1.04 | 0.987 | 0.251 | 0.985 | 0.222 |
| cic | Web | 671.14 | +0.32 | 0.284 | 0.77 | 0.992 | 0.653 | 0.992 | 0.700 |
| edge | DDoS | 13.90 | +0.33 | 0.028 | 0.46 | 0.727 | 0.998 | 0.725 | 0.996 |
| edge | Injection | 4.00 | +0.04 | 0.032 | 0.06 | 0.842 | 0.956 | 0.841 | 0.964 |
| edge | MITM | 0.00 | -1.92 | 0.302 | 1.00 | 0.886 | 0.706 | 0.861 | 1.000 |
| edge | Malware | 59.48 | +0.67 | 0.021 | 0.36 | 0.863 | 0.987 | 0.781 | 0.863 |
| edge | Scanning | 139.28 | +0.88 | 0.003 | 0.68 | 0.857 | 0.997 | 0.686 | 0.954 |

Spearman rho [95% bootstrap CI], all 16 families, then within each dataset:

| score | target | model | all | wsn | cic | edge |
| --- | --- | --- | --- | --- | --- | --- |
| novelty | auroc_unknown | rf | +0.56 [+0.05, +0.78] | +0.80 | +0.36 | -0.20 |
| novelty | auroc_unknown | xgb | +0.64 [+0.21, +0.88] | +0.80 | +0.39 | -0.90 |
| novelty_z | auroc_unknown | rf | +0.41 [-0.11, +0.75] | +0.80 | +0.36 | -0.20 |
| novelty_z | auroc_unknown | xgb | +0.35 [-0.14, +0.67] | +0.80 | +0.39 | -0.90 |
| novelty_z | detect_at_5pct_fpr | rf | +0.44 [-0.12, +0.76] | +0.40 | +0.41 | +0.40 |
| novelty_z | detect_at_5pct_fpr | xgb | +0.47 [-0.07, +0.83] | +0.40 | +0.59 | +0.30 |
| sibling | auroc_unknown | rf | +0.63 [+0.12, +0.90] | +0.40 | +0.75 | +0.50 |
| sibling | auroc_unknown | xgb | +0.43 [-0.08, +0.78] | +0.60 | +0.71 | +0.00 |
| nn_normal | alerted_as_attack | rf | -0.97 [-1.00, -0.89] | -0.80 | -0.90 | -0.70 |
| nn_normal | alerted_as_attack | xgb | -0.82 [-0.99, -0.45] | -0.80 | -0.95 | +0.80 |

Leave one dataset out: one threshold on the score, fit on two datasets, families correctly called on the third (correct / total):

| score | outcome | model | wsn | cic | edge | total |
| --- | --- | --- | --- | --- | --- | --- |
| novelty_z | missed: AUROC < 0.8 | rf | 2/4 | 4/7 | 3/5 | 9/16 |
| novelty_z | missed: AUROC < 0.8 | xgb | 2/4 | 3/7 | 1/5 | 6/16 |
| nn_normal | silent: alerted < 0.5 | rf | 4/4 | 6/7 | 5/5 | 15/16 |
| nn_normal | silent: alerted < 0.5 | xgb | 2/4 | 7/7 | 5/5 | 14/16 |

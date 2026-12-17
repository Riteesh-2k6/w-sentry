Blind-spot scores vs experiment 4 (Edge shortcut columns dropped).

| dataset | family | novelty | nn_normal | rf AUROC | rf detect@5% | rf alerted |
| --- | --- | --- | --- | --- | --- | --- |
| wsn | Blackhole | 0.63 | 0.102 | 0.722 | 0.402 | 0.842 |
| wsn | Flooding | 7.22 | 0.966 | 0.735 | 0.238 | 0.002 |
| wsn | Grayhole | 3.89 | 0.450 | 0.908 | 0.723 | 0.396 |
| wsn | TDMA | 11.44 | 0.571 | 0.958 | 0.926 | 0.457 |
| cic | BruteForce | 967.43 | 0.324 | 0.992 | 1.000 | 0.486 |
| cic | DDoS | 13.84 | 0.003 | 0.603 | 0.030 | 0.999 |
| cic | DoS | 29.15 | 0.003 | 0.558 | 0.135 | 0.999 |
| cic | Mirai | 4064.25 | 0.003 | 0.975 | 0.993 | 0.998 |
| cic | Recon | 615.00 | 0.374 | 0.990 | 0.994 | 0.527 |
| cic | Spoofing | 1226.73 | 0.583 | 0.987 | 0.994 | 0.251 |
| cic | Web | 671.14 | 0.284 | 0.992 | 1.000 | 0.653 |
| edge | DDoS | 1.12 | 0.043 | 0.727 | 0.300 | 0.998 |
| edge | Injection | 13.52 | 0.099 | 0.842 | 0.262 | 0.956 |
| edge | MITM | 1.00 | 0.302 | 0.886 | 0.170 | 0.706 |
| edge | Malware | 64.11 | 0.057 | 0.863 | 0.422 | 0.987 |
| edge | Scanning | 1636.97 | 0.016 | 0.857 | 0.224 | 0.997 |

Spearman rho [95% bootstrap CI], all 16 families, then within each dataset:

| score | target | model | all | wsn | cic | edge |
| --- | --- | --- | --- | --- | --- | --- |
| novelty | auroc_unknown | rf | +0.51 [+0.09, +0.78] | +0.80 | +0.36 | -0.10 |
| novelty | auroc_unknown | xgb | +0.55 [+0.09, +0.82] | +0.80 | +0.39 | -0.70 |
| novelty | detect_at_5pct_fpr | rf | +0.42 [-0.08, +0.75] | +0.40 | +0.41 | +0.30 |
| novelty | detect_at_5pct_fpr | xgb | +0.37 [-0.13, +0.78] | +0.40 | +0.59 | +0.10 |
| nn_normal | alerted_as_attack | rf | -0.98 [-1.00, -0.91] | -0.80 | -0.90 | -0.90 |
| nn_normal | alerted_as_attack | xgb | -0.84 [-0.99, -0.47] | -0.80 | -0.95 | +0.50 |

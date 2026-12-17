Temporal windows on Edge-IIoTset, label=attack, percent, mean ± sample std over 5 blocked folds.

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

Temporal windows on Edge-IIoTset, label=class, percent, mean ± sample std over 5 blocked folds.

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
